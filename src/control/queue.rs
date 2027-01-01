//! The inbound message queue behind `GET /poll`: messages for local clients wait here until a
//! client collects them (`InboundMessageQueue`).
//!
//! Messages for this node's own key go to the shared queue; messages for a client that registered
//! as a consumer (`POST /consumer`) wait in that client's queue. Everything is bounded: 256
//! consumers, 4096 messages, 16 MiB, 512 messages per queue, 256 KiB per message.
//!
//! ```
//! use icebridge::control::queue::InboundQueue;
//!
//! let q = InboundQueue::new();
//! assert!(q.offer_shared(&[1; 32], b"IBP1\0\x01hello"));
//! let polled = q.poll(None, 10);
//! assert_eq!((polled[0].protocol_id, polled[0].payload.as_slice()), (1, &b"hello"[..]));
//! ```

use crate::wire::mesh;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Most messages in one queue.
pub const DEFAULT_MAX_SIZE: usize = 512;
/// Most registered consumers.
pub const MAX_CONSUMERS: usize = 256;
/// Most messages over all queues.
pub const MAX_MESSAGES: usize = 4096;
/// Largest message payload.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Most bytes over all queues.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

/// A message waiting for a client.
///
/// ```
/// use icebridge::control::queue::InboundQueue;
/// let q = InboundQueue::new();
/// q.offer_shared(&[1; 32], b"x");
/// let m = &q.poll(None, 1)[0];
/// assert_eq!((m.source, m.protocol_id), ([1; 32], 1));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inbound {
    /// The key of the peer it came from.
    pub source: [u8; 32],
    /// The application payload (the IBP1 envelope removed).
    pub payload: Vec<u8>,
    /// Wall-clock milliseconds when it was queued.
    pub received_ms: i64,
    /// The IBP1 protocol id.
    pub protocol_id: u16,
}

/// The queue state.
#[derive(Default)]
struct State {
    /// Queues by target; the shared queue is under `None`.
    queues: HashMap<Option<[u8; 32]>, VecDeque<Inbound>>,
    /// Only the current waiter for a queue may drain it, even after removal and re-registration.
    waiters: HashMap<Option<[u8; 32]>, u64>,
    /// Sequence shared across queues so re-registration cannot reuse a waiting poll's ID.
    next_waiter: u64,
    /// Registered consumers.
    consumers: HashSet<[u8; 32]>,
    /// Whether the shared queue accepts messages.
    shared_enabled: bool,
    /// Messages held.
    messages: usize,
    /// Bytes held.
    bytes: usize,
}

impl State {
    /// Whether this queue accepts messages and waiting polls.
    fn enabled(&self, key: Option<[u8; 32]>) -> bool {
        key.map_or(self.shared_enabled, |k| self.consumers.contains(&k))
    }

    /// Take a bounded batch and update the global limits.
    fn drain(&mut self, key: Option<[u8; 32]>, max: usize) -> Vec<Inbound> {
        let mut out = Vec::new();
        let mut bytes = 0;
        let mut taken_bytes = 0;
        if let Some(queue) = self.queues.get_mut(&key) {
            while out.len() < max.min(256) {
                let Some(front) = queue.front() else { break };
                if bytes + front.payload.len() > MAX_PAYLOAD_BYTES {
                    break;
                }
                bytes += front.payload.len();
                taken_bytes += 32 + front.payload.len();
                if let Some(m) = queue.pop_front() {
                    out.push(m);
                }
            }
            if queue.is_empty() {
                self.queues.remove(&key);
            }
        }
        self.messages -= out.len();
        self.bytes -= taken_bytes;
        out
    }
}

/// The queues. Cheap to share: all methods take `&self`.
///
/// ```
/// use icebridge::control::queue::InboundQueue;
/// let q = std::sync::Arc::new(InboundQueue::new());
/// let other = q.clone();
/// q.offer_shared(&[1; 32], b"x");
/// assert_eq!(other.len(), 1);
/// ```
pub struct InboundQueue {
    /// State.
    state: Mutex<State>,
    /// Signals delivery, cancellation or shutdown.
    changed: Condvar,
    /// Most messages per queue.
    max_per_queue: usize,
}

impl Default for InboundQueue {
    /// An empty queue set with the default per-queue bound.
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// assert_eq!(InboundQueue::default().len(), 0);
    /// ```
    fn default() -> Self {
        Self::new()
    }
}

/// Wall-clock milliseconds.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl InboundQueue {
    /// Empty queues with [`DEFAULT_MAX_SIZE`] messages per queue.
    ///
    /// ```
    /// assert_eq!(icebridge::control::queue::InboundQueue::new().len(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_size(DEFAULT_MAX_SIZE)
    }

    /// Empty queues holding at most `max` messages each (at least one).
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::with_max_size(1);
    /// assert!(q.offer_shared(&[1; 32], b"a"));
    /// assert!(!q.offer_shared(&[1; 32], b"b"));
    /// ```
    #[must_use]
    pub fn with_max_size(max: usize) -> Self {
        Self {
            state: Mutex::new(State {
                shared_enabled: true,
                ..State::default()
            }),
            changed: Condvar::new(),
            max_per_queue: max.max(1),
        }
    }

    /// Lock the state, recovering from a panic elsewhere (it is plain data).
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Messages held over all queues.
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::new();
    /// q.offer_shared(&[1; 32], b"x");
    /// assert_eq!(q.len(), 1);
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().messages
    }

    /// Whether no message is held.
    ///
    /// ```
    /// assert!(icebridge::control::queue::InboundQueue::new().is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Register `pub` as a consumer with its own queue. False at the consumer limit.
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// assert!(InboundQueue::new().register_consumer(&[1; 32]));
    /// ```
    pub fn register_consumer(&self, public: &[u8; 32]) -> bool {
        let mut s = self.lock();
        if !s.consumers.contains(public) && s.consumers.len() >= MAX_CONSUMERS {
            return false;
        }
        s.consumers.insert(*public);
        true
    }

    /// Remove a consumer. False while it still has messages waiting.
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::new();
    /// q.register_consumer(&[1; 32]);
    /// assert!(q.offer_from_rudp(Some(&[1; 32]), &[2; 32], b"x"));
    /// assert!(!q.unregister_consumer(&[1; 32])); // a message is waiting
    /// q.poll(Some(&[1; 32]), 10);
    /// assert!(q.unregister_consumer(&[1; 32]));
    /// ```
    pub fn unregister_consumer(&self, public: &[u8; 32]) -> bool {
        let mut s = self.lock();
        if s.queues.contains_key(&Some(*public)) {
            return false;
        }
        s.consumers.remove(public);
        self.cancel_waiter(&mut s, Some(*public));
        true
    }

    /// Allow or stop messages for the shared queue. Stopping is refused while it holds messages.
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::new();
    /// assert!(q.set_shared_enabled(false));
    /// assert!(!q.offer_shared(&[1; 32], b"x"));
    /// ```
    pub fn set_shared_enabled(&self, enabled: bool) -> bool {
        let mut s = self.lock();
        if !enabled && s.queues.contains_key(&None) {
            return false;
        }
        s.shared_enabled = enabled;
        if !enabled {
            self.cancel_waiter(&mut s, None);
        }
        true
    }

    /// Queue a message for this node's own key (the shared queue).
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// assert!(InboundQueue::new().offer_shared(&[1; 32], b"payload"));
    /// ```
    pub fn offer_shared(&self, source: &[u8; 32], payload: &[u8]) -> bool {
        self.offer(None, source, payload)
    }

    /// Queue a message for `target`: its own queue if it is a registered consumer, the shared one
    /// otherwise (including when no target is given).
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::new();
    /// q.register_consumer(&[1; 32]);
    /// q.offer_from_rudp(Some(&[1; 32]), &[2; 32], b"mine");
    /// q.offer_from_rudp(Some(&[9; 32]), &[2; 32], b"nobody's"); // not a consumer: shared
    /// assert_eq!(q.poll(Some(&[1; 32]), 10).len(), 1);
    /// assert_eq!(q.poll(None, 10).len(), 1);
    /// ```
    pub fn offer_from_rudp(
        &self,
        target: Option<&[u8; 32]>,
        source: &[u8; 32],
        payload: &[u8],
    ) -> bool {
        self.offer_to_consumer(target, source, payload)
            .unwrap_or_else(|| self.offer_shared(source, payload))
    }

    /// A full consumer queue refuses the message without falling through to another app.
    pub(super) fn offer_to_consumer(
        &self,
        target: Option<&[u8; 32]>,
        source: &[u8; 32],
        payload: &[u8],
    ) -> Option<bool> {
        let target = target?;
        if !self.lock().consumers.contains(target) {
            return None;
        }
        Some(self.offer_for_target(target, source, payload))
    }

    /// Queue a message for exactly `target`'s queue (which must be a registered consumer).
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::new();
    /// assert!(!q.offer_for_target(&[1; 32], &[2; 32], b"x")); // not registered
    /// q.register_consumer(&[1; 32]);
    /// assert!(q.offer_for_target(&[1; 32], &[2; 32], b"x"));
    /// ```
    pub fn offer_for_target(&self, target: &[u8; 32], source: &[u8; 32], payload: &[u8]) -> bool {
        self.offer(Some(*target), source, payload)
    }

    /// Queue a message, unwrapping an IBP1 envelope if there is one (otherwise the payload is a
    /// search message as is).
    fn offer(&self, key: Option<[u8; 32]>, source: &[u8; 32], payload: &[u8]) -> bool {
        let mut s = self.lock();
        if !s.enabled(key)
            || payload.is_empty()
            || payload.len() > MAX_PAYLOAD_BYTES
            || s.messages >= MAX_MESSAGES
            || s.bytes + payload.len() + 32 > MAX_BYTES
        {
            return false;
        }
        let (protocol_id, app) = match mesh::MeshView::decode(payload) {
            Ok(v) => (v.protocol_id(), v.payload()),
            Err(_) => (mesh::SEARCH, payload),
        };
        let queue = s.queues.entry(key).or_default();
        if queue.len() >= self.max_per_queue {
            return false;
        }
        queue.push_back(Inbound {
            source: *source,
            payload: app.to_vec(),
            received_ms: now_ms(),
            protocol_id,
        });
        s.messages += 1;
        s.bytes += 32 + app.len();
        if s.waiters.contains_key(&key) {
            self.changed.notify_all();
        }
        true
    }

    /// Take up to `max` (at most 256) messages from the shared queue, or from `target`'s, stopping
    /// before the batch would exceed 256 KiB of payload.
    ///
    /// ```
    /// use icebridge::control::queue::InboundQueue;
    /// let q = InboundQueue::new();
    /// for i in 0..5u8 { q.offer_shared(&[1; 32], &[i + 1]); }
    /// assert_eq!(q.poll(None, 2).len(), 2);
    /// assert_eq!(q.poll(None, 100).len(), 3);
    /// assert!(q.poll(None, 100).is_empty());
    /// ```
    pub fn poll(&self, target: Option<&[u8; 32]>, max: usize) -> Vec<Inbound> {
        self.poll_wait(target.copied(), max, Duration::ZERO, || true)
    }

    /// Revoke the current poll before waking it.
    fn cancel_waiter(&self, s: &mut State, key: Option<[u8; 32]>) {
        if s.waiters.remove(&key).is_some() {
            self.changed.notify_all();
        }
    }

    /// Synchronize with entering the wait so no poll misses the server's stop signal.
    pub(super) fn wake_on_shutdown(&self) {
        let _guard = self.lock();
        self.changed.notify_all();
    }

    /// Check ownership and client liveness under the same lock as the drain.
    pub(super) fn poll_wait(
        &self,
        key: Option<[u8; 32]>,
        max: usize,
        wait: Duration,
        live: impl Fn() -> bool,
    ) -> Vec<Inbound> {
        let mut s = self.lock();
        self.cancel_waiter(&mut s, key);
        if !wait.is_zero() && s.enabled(key) && !s.queues.contains_key(&key) {
            s.next_waiter = s.next_waiter.wrapping_add(1);
            let id = s.next_waiter;
            s.waiters.insert(key, id);
            let (mut state, _) = self
                .changed
                .wait_timeout_while(s, wait, |state| {
                    state.waiters.get(&key) == Some(&id)
                        && !state.queues.contains_key(&key)
                        && live()
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.waiters.get(&key) != Some(&id) {
                return Vec::new();
            }
            state.waiters.remove(&key);
            s = state;
        }
        if s.queues.contains_key(&key) && !live() {
            return Vec::new();
        }
        s.drain(key, max)
    }
}
