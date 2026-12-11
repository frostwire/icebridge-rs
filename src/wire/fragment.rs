//! Bounded reassembly of fragmented messages (`FragmentReassembler`).
//!
//! A fragmented message travels as `DATA_FRAG` packets plus one `DATA_END`; each payload is
//! `groupId u32 | index u32 | total u32 | chunk`. This module has no clock: callers pass the time
//! in nanoseconds when a group is created and ask [`Reassembler::has_expired`] with the time now.
//!
//! Limits: 256 fragments per group, 256 KiB assembled, 64 pending groups, 30 s group lifetime.
//!
//! ```
//! use icebridge::wire::fragment::{Outcome, Reassembler};
//!
//! let mut r: Reassembler<u32> = Reassembler::new();
//! assert_eq!(r.accept(1, 1, 2, true, b"b", 0), Outcome::Retained);
//! assert_eq!(r.accept(1, 0, 2, false, b"a", 0), Outcome::Complete);
//! assert_eq!(r.completed(&1), Some(&b"ab"[..]));
//! ```

use std::collections::HashMap;
use std::hash::Hash;

/// Most fragments in one group.
pub const MAX_FRAGMENTS_PER_GROUP: u32 = crate::kernels::MAX_FRAGMENTS_PER_GROUP;
/// Largest assembled message.
pub const MAX_ASSEMBLED_SIZE: usize = crate::kernels::MAX_ASSEMBLED_SIZE;
/// Most groups held at once.
pub const MAX_PENDING_GROUPS: usize = 64;
/// How long an incomplete group may live, in milliseconds.
pub const GROUP_TIMEOUT_MS: u64 = 30_000;

/// The result of offering one fragment.
///
/// ```
/// use icebridge::wire::fragment::Outcome;
/// assert_ne!(Outcome::Rejected, Outcome::Complete);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The fragment broke a rule and was not stored.
    Rejected,
    /// Stored; more fragments are needed.
    Retained,
    /// All fragments are present; read the message with [`Reassembler::completed`].
    Complete,
}

/// One group in flight.
struct Group {
    /// Fragment slots, `None` until received.
    fragments: Vec<Option<Vec<u8>>>,
    /// Creation time in nanoseconds.
    created_ns: u64,
    /// Fragments present.
    count: usize,
    /// Bytes held.
    bytes: usize,
    /// The assembled message once complete.
    completed: Option<Vec<u8>>,
}

/// Bounded fragment reassembly, keyed by `K` (session plus group id).
///
/// ```
/// use icebridge::wire::fragment::Reassembler;
/// let r: Reassembler<u8> = Reassembler::new();
/// assert_eq!(r.pending_group_count(), 0);
/// ```
pub struct Reassembler<K> {
    /// Groups by key.
    groups: HashMap<K, Group>,
}

impl<K: Hash + Eq> Default for Reassembler<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Hash + Eq> Reassembler<K> {
    /// An empty reassembler.
    ///
    /// ```
    /// use icebridge::wire::fragment::Reassembler;
    /// assert_eq!(Reassembler::<u8>::new().pending_group_count(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
        }
    }

    /// Offer one fragment. `index` and `total` are the raw wire integers; `last` is true for a
    /// `DATA_END` packet. `now_ns` stamps a newly created group.
    ///
    /// ```
    /// use icebridge::wire::fragment::{Outcome, Reassembler};
    /// let mut r = Reassembler::new();
    /// // A fragment index equal to the total is rejected.
    /// assert_eq!(r.accept(1u8, 2, 2, true, b"x", 0), Outcome::Rejected);
    /// assert_eq!(r.accept(1u8, 0, 1, true, b"x", 0), Outcome::Complete);
    /// ```
    pub fn accept(
        &mut self,
        key: K,
        index: u32,
        total: u32,
        last: bool,
        chunk: &[u8],
        now_ns: u64,
    ) -> Outcome {
        // proven in verify/Proof.lean (`fragment_header_ok_spec`)
        if !crate::kernels::fragment_header_ok(index, total, last, chunk.len()) {
            return Outcome::Rejected;
        }
        let total = total as usize;
        let index = index as usize;
        use std::collections::hash_map::Entry;
        let full = self.groups.len() >= MAX_PENDING_GROUPS;
        let group = match self.groups.entry(key) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(_) if full => return Outcome::Rejected,
            Entry::Vacant(e) => e.insert(Group {
                fragments: vec![None; total],
                created_ns: now_ns,
                count: 0,
                bytes: 0,
                completed: None,
            }),
        };
        Self::fill(group, index, total, chunk)
    }

    /// Store a chunk in a group and report the state.
    fn fill(group: &mut Group, index: usize, total: usize, chunk: &[u8]) -> Outcome {
        if group.fragments.len() != total {
            return Outcome::Rejected;
        }
        match &group.fragments[index] {
            Some(existing) if existing.as_slice() != chunk => return Outcome::Rejected,
            Some(_) => {}
            None => {
                // proven in verify/Proof.lean (`assembled_fits_spec`)
                if !crate::kernels::assembled_fits(group.bytes, chunk.len()) {
                    return Outcome::Rejected;
                }
                group.fragments[index] = Some(chunk.to_vec());
                group.bytes += chunk.len();
                group.count += 1;
            }
        }
        if group.count == total {
            if group.completed.is_none() {
                let mut all = Vec::with_capacity(group.bytes);
                for f in group.fragments.iter().flatten() {
                    all.extend_from_slice(f);
                }
                group.completed = Some(all);
            }
            Outcome::Complete
        } else {
            Outcome::Retained
        }
    }

    /// The assembled message of a complete group.
    ///
    /// ```
    /// use icebridge::wire::fragment::Reassembler;
    /// let mut r = Reassembler::new();
    /// r.accept(1u8, 0, 1, true, b"x", 0);
    /// assert_eq!(r.completed(&1), Some(&b"x"[..]));
    /// assert_eq!(r.completed(&2), None);
    /// ```
    #[must_use]
    pub fn completed(&self, key: &K) -> Option<&[u8]> {
        self.groups.get(key)?.completed.as_deref()
    }

    /// Forget a group (call after delivering it).
    ///
    /// ```
    /// use icebridge::wire::fragment::Reassembler;
    /// let mut r = Reassembler::new();
    /// r.accept(1u8, 0, 1, true, b"x", 0);
    /// r.release(&1);
    /// assert_eq!(r.completed(&1), None);
    /// ```
    pub fn release(&mut self, key: &K) {
        self.groups.remove(key);
    }

    /// Forget every group whose key satisfies `belongs` (a closed session).
    ///
    /// ```
    /// use icebridge::wire::fragment::Reassembler;
    /// let mut r = Reassembler::new();
    /// r.accept(1u8, 0, 2, false, b"x", 0);
    /// r.remove_where(|k| *k == 1);
    /// assert_eq!(r.pending_group_count(), 0);
    /// ```
    pub fn remove_where(&mut self, mut belongs: impl FnMut(&K) -> bool) {
        self.groups.retain(|k, _| !belongs(k));
    }

    /// Whether any group matching `belongs` is older than [`GROUP_TIMEOUT_MS`] at `now_ns`.
    ///
    /// ```
    /// use icebridge::wire::fragment::Reassembler;
    /// let mut r = Reassembler::new();
    /// r.accept(1u8, 0, 2, false, b"x", 0);
    /// assert!(!r.has_expired(1_000_000_000, |_| true));
    /// assert!(r.has_expired(31_000_000_000, |_| true));
    /// ```
    pub fn has_expired(&self, now_ns: u64, mut belongs: impl FnMut(&K) -> bool) -> bool {
        self.groups.iter().any(|(k, g)| {
            belongs(k) && now_ns.saturating_sub(g.created_ns) / 1_000_000 > GROUP_TIMEOUT_MS
        })
    }

    /// Number of groups held.
    ///
    /// ```
    /// use icebridge::wire::fragment::Reassembler;
    /// let mut r = Reassembler::new();
    /// r.accept(1u8, 0, 2, false, b"x", 0);
    /// assert_eq!(r.pending_group_count(), 1);
    /// ```
    #[must_use]
    pub fn pending_group_count(&self) -> usize {
        self.groups.len()
    }
}
