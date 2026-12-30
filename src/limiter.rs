//! Token-bucket rate limiting, keyed (`RateLimiter` in FrostWire).
//!
//! Sans-IO: the caller passes the monotonic time in milliseconds. A bucket starts full, refills
//! `refill_per_sec` tokens per second up to `capacity`, and a request that finds fewer tokens than
//! it costs is refused. The number of buckets is bounded: a new key is refused when the table is
//! full, so a flood of distinct keys cannot grow memory.
//!
//! ```
//! use icebridge::limiter::RateLimiter;
//!
//! let mut l: RateLimiter<u8> = RateLimiter::new(2.0, 1.0, 8, 60_000);
//! assert!(l.try_acquire(1, 0));
//! assert!(l.try_acquire(1, 0));
//! assert!(!l.try_acquire(1, 0)); // empty
//! assert!(l.try_acquire(1, 1_000)); // one token came back
//! ```

use std::collections::HashMap;
use std::hash::Hash;

/// One key's bucket.
struct Bucket {
    /// Tokens now (as of `last_seen_ms`).
    tokens: f64,
    /// Last time the bucket was touched, milliseconds.
    last_seen_ms: u64,
}

/// A bounded table of token buckets.
///
/// ```
/// use icebridge::limiter::RateLimiter;
/// let mut per_ip: RateLimiter<std::net::IpAddr> = RateLimiter::new(10.0, 2.0, 4096, 60_000);
/// assert!(per_ip.try_acquire("10.0.0.1".parse().expect("ip"), 0));
/// ```
pub struct RateLimiter<K> {
    /// Bucket size and initial fill.
    capacity: f64,
    /// Tokens added per second.
    refill_per_sec: f64,
    /// Most buckets held.
    max_buckets: usize,
    /// Buckets untouched this long are dropped by the periodic sweep.
    idle_ms: u64,
    /// Next time the sweep may run.
    next_cleanup_ms: u64,
    /// The buckets.
    buckets: HashMap<K, Bucket>,
    /// Requests allowed so far.
    allowed: u64,
    /// Requests refused so far.
    rejected: u64,
}

impl<K: Hash + Eq> RateLimiter<K> {
    /// Create a limiter. `capacity` and `refill_per_sec` must be positive and finite, and
    /// `max_buckets` and `idle_ms` non-zero; invalid values are clamped to the smallest valid one
    /// rather than panicking.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let l: RateLimiter<u8> = RateLimiter::new(10.0, 2.0, 4096, 60_000);
    /// assert_eq!(l.bucket_count(), 0);
    /// ```
    #[must_use]
    pub fn new(capacity: f64, refill_per_sec: f64, max_buckets: usize, idle_ms: u64) -> Self {
        let pos = |v: f64| {
            if v.is_finite() && v > 0.0 {
                v
            } else {
                f64::MIN_POSITIVE
            }
        };
        Self {
            capacity: pos(capacity),
            refill_per_sec: pos(refill_per_sec),
            max_buckets: max_buckets.max(1),
            idle_ms: idle_ms.max(1),
            next_cleanup_ms: 0,
            buckets: HashMap::new(),
            allowed: 0,
            rejected: 0,
        }
    }

    /// Reserve the whole table up front for packet admission.
    pub(crate) fn preallocated(mut self) -> Self {
        self.buckets.reserve(self.max_buckets);
        self
    }

    /// Consume one token for `key` at time `now_ms`; false when rate limited or the table is full.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let mut l = RateLimiter::new(1.0, 1.0, 1, 1000);
    /// assert!(l.try_acquire("a", 0));
    /// assert!(!l.try_acquire("b", 0)); // table of one bucket is full
    /// ```
    pub fn try_acquire(&mut self, key: K, now_ms: u64) -> bool {
        self.try_acquire_n(key, 1, now_ms)
    }

    /// Consume `tokens` for `key` at time `now_ms` (bytes, for a byte budget); false when rate
    /// limited, when the table is full, or when `tokens` is zero or more than the capacity.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let mut l = RateLimiter::new(100.0, 10.0, 8, 1000);
    /// assert!(l.try_acquire_n("a", 60, 0));
    /// assert!(!l.try_acquire_n("a", 60, 0)); // 40 left
    /// assert!(l.try_acquire_n("a", 60, 2_000)); // refilled by 20
    /// assert!(!l.try_acquire_n("a", 0, 0) && !l.try_acquire_n("a", 101, 0));
    /// ```
    pub fn try_acquire_n(&mut self, key: K, tokens: u32, now_ms: u64) -> bool {
        if tokens == 0 || f64::from(tokens) > self.capacity {
            self.rejected += 1;
            return false;
        }
        if now_ms >= self.next_cleanup_ms {
            self.evict_idle(now_ms, self.idle_ms);
            self.next_cleanup_ms = now_ms.saturating_add(self.idle_ms.min(60_000));
        }
        let (capacity, refill) = (self.capacity, self.refill_per_sec);
        let full = self.buckets.len() >= self.max_buckets;
        let bucket = match self.buckets.entry(key) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(_) if full => {
                self.rejected += 1;
                return false;
            }
            std::collections::hash_map::Entry::Vacant(e) => e.insert(Bucket {
                tokens: capacity,
                last_seen_ms: now_ms,
            }),
        };
        // Time cannot go backwards for a bucket: clamp a smaller `now_ms` to no elapsed time.
        #[allow(clippy::cast_precision_loss)]
        let elapsed_sec = now_ms.saturating_sub(bucket.last_seen_ms) as f64 / 1000.0;
        bucket.last_seen_ms = now_ms.max(bucket.last_seen_ms);
        bucket.tokens = (bucket.tokens + elapsed_sec * refill).min(capacity);
        let cost = f64::from(tokens);
        let ok = bucket.tokens >= cost;
        if ok {
            bucket.tokens -= cost;
            self.allowed += 1;
        } else {
            self.rejected += 1;
        }
        ok
    }

    /// Whether `key` could take one token at `now_ms`, without taking it or creating a bucket. A
    /// key without a bucket counts as having one, even when the table is full. Use it to refuse a
    /// source that is over its own quota before charging a budget shared with other sources.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let mut l = RateLimiter::new(1.0, 1.0, 8, 60_000);
    /// assert!(l.has_token(&"a", 0));
    /// assert!(l.try_acquire("a", 0));
    /// assert!(!l.has_token(&"a", 0));
    /// assert!(l.has_token(&"a", 1_000));
    /// assert_eq!(l.bucket_count(), 1);
    /// ```
    #[must_use]
    pub fn has_token(&self, key: &K, now_ms: u64) -> bool {
        self.remaining(key, now_ms)
            .is_none_or(|tokens| tokens >= 1.0)
    }

    /// Refilled balance without touching the bucket, or None for a new key.
    pub(crate) fn remaining(&self, key: &K, now_ms: u64) -> Option<f64> {
        self.buckets.get(key).map(|b| {
            #[allow(clippy::cast_precision_loss)]
            let elapsed_sec = now_ms.saturating_sub(b.last_seen_ms) as f64 / 1000.0;
            (b.tokens + elapsed_sec * self.refill_per_sec).min(self.capacity)
        })
    }

    /// Drop buckets untouched for more than `idle_ms`; returns how many.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let mut l = RateLimiter::new(1.0, 1.0, 8, 1000);
    /// l.try_acquire(1u8, 0);
    /// assert_eq!(l.evict_idle(5_000, 1_000), 1);
    /// ```
    pub fn evict_idle(&mut self, now_ms: u64, idle_ms: u64) -> usize {
        let before = self.buckets.len();
        self.buckets
            .retain(|_, b| now_ms.saturating_sub(b.last_seen_ms) <= idle_ms);
        before - self.buckets.len()
    }

    /// Number of buckets held.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let mut l = RateLimiter::new(1.0, 1.0, 8, 1000);
    /// l.try_acquire(1u8, 0);
    /// assert_eq!(l.bucket_count(), 1);
    /// ```
    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Requests allowed and refused since creation.
    ///
    /// ```
    /// use icebridge::limiter::RateLimiter;
    /// let mut l = RateLimiter::new(1.0, 1.0, 8, 1000);
    /// l.try_acquire(1u8, 0);
    /// l.try_acquire(1u8, 0);
    /// assert_eq!(l.totals(), (1, 1));
    /// ```
    #[must_use]
    pub fn totals(&self) -> (u64, u64) {
        (self.allowed, self.rejected)
    }
}
