//! What a node knows about the peers it has talked to: capabilities, the keyword digests they
//! announced, how recently they answered, and who is worth forwarding a search to
//! (`PeerDirectory` and `NodeCapabilities` in FrostWire).
//!
//! Only an identity that meets the proof-of-work difficulty may become a verified entry, so a
//! flood of free keys cannot crowd the table. Time is passed in by the caller, as everywhere in
//! this crate.
//!
//! ```
//! use icebridge::app::directory::{caps, Directory};
//!
//! let mut dir = Directory::new(16, 0); // difficulty 0 accepts any key
//! dir.apply_peer_meta(&[1; 32], caps::RELAY | caps::SEARCH, 1_000);
//! assert_eq!(dir.live_count(1_000), 1);
//! assert!(dir.get(&[1; 32]).is_some_and(|e| e.capabilities & caps::RELAY != 0));
//! ```

use super::digest::{tokenize, IndexDigest, QueryHashes};
use crate::identity::{leading_zero_bits, Identity};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};

/// Capability bit flags a node advertises (`NodeCapabilities`).
pub mod caps {
    /// No capabilities.
    pub const NONE: u64 = 0;
    /// Forwards mesh traffic for others.
    pub const RELAY: u64 = 1 << 0;
    /// Answers searches.
    pub const SEARCH: u64 = 1 << 1;
    /// Keeps a keyword index.
    pub const INDEX: u64 = 1 << 2;
    /// Stores content.
    pub const STORE: u64 = 1 << 3;
    /// Takes part in the BitTorrent DHT.
    pub const DHT: u64 = 1 << 4;
    /// Shares torrents.
    pub const TORRENT: u64 = 1 << 5;
    /// Runs AI tasks.
    pub const AI: u64 = 1 << 6;
    /// Serves its whole catalog to anyone.
    pub const PUBLIC_CATALOG: u64 = 1 << 7;
    /// A client that searches and shares.
    pub const DEFAULT_PEER: u64 = SEARCH | INDEX | TORRENT | DHT;
    /// A pure forwarder.
    pub const DEFAULT_FORWARDER: u64 = RELAY | DHT;
    /// Both: forwards and shares.
    pub const DEFAULT_BOTH: u64 = RELAY | SEARCH | INDEX | TORRENT | DHT;

    /// Whether every bit of `flag` is set in `capabilities`.
    ///
    /// ```
    /// use icebridge::app::directory::caps;
    /// assert!(caps::has(caps::DEFAULT_BOTH, caps::RELAY));
    /// assert!(!caps::has(caps::DEFAULT_PEER, caps::RELAY));
    /// assert!(caps::has(0, caps::NONE));
    /// ```
    #[must_use]
    pub const fn has(capabilities: u64, flag: u64) -> bool {
        capabilities & flag == flag
    }

    /// The default capabilities of a role name (`FORWARDER`, `CLIENT`, anything else is `BOTH`),
    /// compared case-insensitively without locale rules.
    ///
    /// ```
    /// use icebridge::app::directory::caps;
    /// assert_eq!(caps::from_role("forwarder"), caps::DEFAULT_FORWARDER);
    /// assert_eq!(caps::from_role("CLIENT"), caps::DEFAULT_PEER);
    /// assert_eq!(caps::from_role(""), caps::DEFAULT_BOTH);
    /// ```
    #[must_use]
    pub fn from_role(role: &str) -> u64 {
        match role.to_ascii_uppercase().as_str() {
            "FORWARDER" => DEFAULT_FORWARDER,
            "CLIENT" => DEFAULT_PEER,
            _ => DEFAULT_BOTH,
        }
    }
}

/// Failures after which a peer is no longer live.
pub const MAX_FAILURES: u32 = 5;
/// Milliseconds a peer stays live after it was last heard from.
pub const CONTACT_TTL_MS: u64 = 10 * 60_000;
/// Milliseconds a peer that was only announced stays live.
pub const AFFIRM_TTL_MS: u64 = 5 * 60_000;
/// Entries the directory keeps by default.
pub const DEFAULT_MAX_ENTRIES: usize = 1024;

/// What the directory knows about one peer.
///
/// ```
/// use icebridge::app::directory::{caps, Directory};
/// let mut d = Directory::new(4, 0);
/// d.apply_peer_meta(&[1; 32], caps::RELAY, 0);
/// let entry = d.get(&[1; 32]).unwrap();
/// assert!(entry.verified && !entry.spam && entry.failures == 0);
/// ```
#[derive(Clone, Debug)]
pub struct PeerEntry {
    /// The peer's Ed25519 key.
    pub public: [u8; 32],
    /// Capability flags ([`caps`]).
    pub capabilities: u64,
    /// Whether the peer proved a key that meets the difficulty and has been heard from.
    pub verified: bool,
    /// Whether the peer is known to send spam.
    pub spam: bool,
    /// Local trust added to the weight when sampling (a karma or web-of-trust score).
    pub trust: f64,
    /// The keyword digest it announced.
    pub index_digest: Option<IndexDigest>,
    /// The aggregated digest of its cluster, if it is an ultrapeer.
    pub cluster_digest: Option<IndexDigest>,
    /// Milliseconds timestamp of the last contact (0 when never).
    pub last_contact_ms: u64,
    /// Consecutive failures.
    pub failures: u32,
    /// Milliseconds timestamp of the last update.
    pub last_updated_ms: u64,
}

impl PeerEntry {
    /// Eviction uses the insertion time until a later contact occurs.
    fn last_activity_ms(&self) -> u64 {
        self.last_contact_ms.max(self.last_updated_ms)
    }

    /// Whether the entry is recent enough and has not failed repeatedly.
    fn is_live(&self, now_ms: u64) -> bool {
        if self.failures >= MAX_FAILURES {
            return false;
        }
        let (since, ttl) = if self.last_contact_ms > 0 {
            (self.last_contact_ms, CONTACT_TTL_MS)
        } else {
            (self.last_updated_ms, AFFIRM_TTL_MS)
        };
        now_ms.saturating_sub(since) <= ttl
    }
}

/// The peer table.
///
/// ```
/// use icebridge::app::directory::Directory;
/// let d = Directory::new(1024, 20);
/// assert!(d.is_empty());
/// ```
#[derive(Debug)]
pub struct Directory {
    /// Entries by key.
    entries: HashMap<[u8; 32], PeerEntry>,
    /// Maximum number of peers before the directory evicts the least recently active peer.
    max_entries: usize,
    /// Leading zero bits of `SHA-1(key)` a key needs to become verified.
    difficulty: u32,
}

impl Directory {
    /// A directory of at most `max_entries` peers (at least one) that verifies only keys with
    /// `difficulty` leading zero bits in `SHA-1(key)`.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// assert_eq!(Directory::new(8, 0).len(), 0);
    /// ```
    #[must_use]
    pub fn new(max_entries: usize, difficulty: u32) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            difficulty,
        }
    }

    /// Number of entries.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// d.mark_contact(&[1; 32], 5); // unknown peers are not created by contact
    /// assert!(d.is_empty() && d.len() == 0);
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are no entries.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// assert!(Directory::new(8, 0).is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry for `key`.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// assert!(Directory::new(8, 0).get(&[1; 32]).is_none());
    /// ```
    #[must_use]
    pub fn get(&self, key: &[u8; 32]) -> Option<&PeerEntry> {
        self.entries.get(key)
    }

    /// Whether the key may become a verified entry: it meets the proof-of-work difficulty.
    fn may_verify(&self, key: &[u8; 32]) -> bool {
        leading_zero_bits(Sha1::digest(key).as_slice()) >= self.difficulty
    }

    /// Insert a verified entry, evicting the least recently active peer if full.
    fn insert(&mut self, key: [u8; 32], capabilities: u64, now_ms: u64) -> &mut PeerEntry {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            if let Some(oldest) = self
                .entries
                .values()
                .min_by_key(|e| e.last_activity_ms())
                .map(|e| e.public)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.entry(key).or_insert(PeerEntry {
            public: key,
            capabilities,
            verified: true,
            spam: false,
            trust: 0.0,
            index_digest: None,
            cluster_digest: None,
            last_contact_ms: now_ms,
            failures: 0,
            last_updated_ms: now_ms,
        })
    }

    /// Note that `key` was just heard from: resets its failures. Unknown keys are not created.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// d.apply_peer_meta(&[1; 32], 0, 0);
    /// d.record_failure(&[1; 32]);
    /// d.mark_contact(&[1; 32], 50);
    /// assert_eq!(d.get(&[1; 32]).map(|e| (e.failures, e.last_contact_ms)), Some((0, 50)));
    /// ```
    pub fn mark_contact(&mut self, key: &[u8; 32], now_ms: u64) {
        if let Some(e) = self.entries.get_mut(key) {
            e.last_contact_ms = now_ms;
            e.failures = 0;
        }
    }

    /// Count a failed attempt to reach `key`.
    ///
    /// ```
    /// use icebridge::app::directory::{Directory, MAX_FAILURES};
    /// let mut d = Directory::new(8, 0);
    /// d.apply_peer_meta(&[1; 32], 0, 0);
    /// for _ in 0..MAX_FAILURES { d.record_failure(&[1; 32]); }
    /// assert_eq!(d.live_count(1), 0);
    /// ```
    pub fn record_failure(&mut self, key: &[u8; 32]) {
        if let Some(e) = self.entries.get_mut(key) {
            e.failures += 1;
        }
    }

    /// Mark or unmark a peer as a spammer (spammers are never sampled or routed to).
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// d.apply_peer_meta(&[1; 32], 0, 0);
    /// d.set_spam(&[1; 32], true);
    /// assert!(d.is_spam(&[1; 32]));
    /// ```
    pub fn set_spam(&mut self, key: &[u8; 32], spam: bool) {
        if let Some(e) = self.entries.get_mut(key) {
            e.spam = spam;
        }
    }

    /// Whether `key` is a known spammer.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// assert!(!Directory::new(8, 0).is_spam(&[1; 32]));
    /// ```
    #[must_use]
    pub fn is_spam(&self, key: &[u8; 32]) -> bool {
        self.entries.get(key).is_some_and(|e| e.spam)
    }

    /// Set the local trust of a known peer.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// d.apply_peer_meta(&[1; 32], 0, 0);
    /// d.set_trust(&[1; 32], 2.5);
    /// assert_eq!(d.get(&[1; 32]).map(|e| e.trust), Some(2.5));
    /// ```
    pub fn set_trust(&mut self, key: &[u8; 32], trust: f64) {
        if let Some(e) = self.entries.get_mut(key) {
            e.trust = trust;
        }
    }

    /// Record the capabilities a peer announced (`NODE_META`). A key below the difficulty is
    /// ignored; an unknown key becomes a verified entry.
    ///
    /// ```
    /// use icebridge::app::directory::{caps, Directory};
    /// let mut d = Directory::new(8, 0);
    /// d.apply_peer_meta(&[1; 32], caps::RELAY, 10);
    /// d.apply_peer_meta(&[1; 32], caps::SEARCH, 20);
    /// assert_eq!(d.get(&[1; 32]).map(|e| e.capabilities), Some(caps::SEARCH));
    /// let mut hard = Directory::new(8, 40);
    /// hard.apply_peer_meta(&[1; 32], caps::RELAY, 10);
    /// assert!(hard.is_empty());
    /// ```
    pub fn apply_peer_meta(&mut self, key: &[u8; 32], capabilities: u64, now_ms: u64) {
        if !self.may_verify(key) {
            return;
        }
        match self.entries.get_mut(key) {
            Some(e) => {
                e.capabilities = capabilities;
                e.verified = true;
                if e.last_contact_ms == 0 {
                    e.last_contact_ms = now_ms;
                }
            }
            None => {
                self.insert(*key, capabilities, now_ms);
            }
        }
    }

    /// Record the keyword digest a peer announced (`INDEX_DIGEST`). A malformed frame changes
    /// nothing; an empty `frame` clears a known peer's digest. A valid digest verifies the peer
    /// (it arrived on an authenticated session) and creates an unknown one.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// let digest = IndexDigest::build(&["ubuntu"], 4096).to_bytes();
    /// d.set_index_digest(&[1; 32], &digest, 5);
    /// assert!(d.get(&[1; 32]).is_some_and(|e| e.index_digest.is_some()));
    /// d.set_index_digest(&[1; 32], b"junk", 6); // ignored
    /// assert!(d.get(&[1; 32]).is_some_and(|e| e.index_digest.is_some()));
    /// d.set_index_digest(&[1; 32], &[], 7); // cleared
    /// assert!(d.get(&[1; 32]).is_some_and(|e| e.index_digest.is_none()));
    /// ```
    pub fn set_index_digest(&mut self, key: &[u8; 32], frame: &[u8], now_ms: u64) {
        if !self.may_verify(key) {
            return;
        }
        let parsed = if frame.is_empty() {
            None
        } else {
            match IndexDigest::from_bytes(frame) {
                Some(d) => Some(d),
                None => return,
            }
        };
        match self.entries.get_mut(key) {
            Some(e) => {
                if parsed.is_some() {
                    e.verified = true;
                    if e.last_contact_ms == 0 {
                        e.last_contact_ms = now_ms;
                    }
                }
                e.index_digest = parsed;
            }
            None => {
                if parsed.is_some() {
                    self.insert(*key, caps::NONE, now_ms).index_digest = parsed;
                }
            }
        }
    }

    /// Record the aggregated digest of a peer's cluster (`CLUSTER_DIGEST`); malformed frames and
    /// keys below the difficulty change nothing.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// let cluster = IndexDigest::aggregate(&[IndexDigest::build(&["ubuntu"], 4096)]);
    /// d.set_cluster_digest(&[1; 32], &cluster.to_bytes(), 5);
    /// assert!(d.cluster_allows(&[1; 32], &["ubuntu".to_string()]));
    /// assert!(!d.cluster_allows(&[1; 32], &["zzzzzzzz".to_string()]));
    /// ```
    pub fn set_cluster_digest(&mut self, key: &[u8; 32], frame: &[u8], now_ms: u64) {
        let Some(parsed) = IndexDigest::from_bytes(frame) else {
            return;
        };
        if !self.may_verify(key) {
            return;
        }
        match self.entries.get_mut(key) {
            Some(e) => {
                e.verified = true;
                if e.last_contact_ms == 0 {
                    e.last_contact_ms = now_ms;
                }
                e.cluster_digest = Some(parsed);
            }
            None => self.insert(*key, caps::NONE, now_ms).cluster_digest = Some(parsed),
        }
    }

    /// Whether a forward to `key` should go ahead for a query: true unless the peer announced a
    /// cluster digest that does not route it.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// let d = Directory::new(8, 0);
    /// assert!(d.cluster_allows(&[9; 32], &["anything".to_string()])); // unknown peers are allowed
    /// assert!(d.cluster_allows(&[9; 32], &[])); // so is an empty query
    /// ```
    #[must_use]
    pub fn cluster_allows(&self, key: &[u8; 32], query_tokens: &[String]) -> bool {
        query_tokens.is_empty()
            || self
                .cluster_digest(key)
                .is_none_or(|d| d.routes(query_tokens))
    }

    /// Check a relay against the same hashes used to select holders.
    pub(crate) fn cluster_allows_query(&self, key: &[u8; 32], query: &QueryHashes) -> bool {
        query.is_empty()
            || self
                .cluster_digest(key)
                .is_none_or(|d| query.routing_score(d).is_some())
    }

    /// The relay's advertised cluster filter, if available.
    fn cluster_digest(&self, key: &[u8; 32]) -> Option<&IndexDigest> {
        self.entries.get(key)?.cluster_digest.as_ref()
    }

    /// Verified, live, non-spam entries with every capability in `required`, minus `exclude`.
    fn eligible<'a>(
        &'a self,
        exclude: &'a HashSet<[u8; 32]>,
        required: u64,
        now_ms: u64,
    ) -> impl Iterator<Item = &'a PeerEntry> {
        self.entries.values().filter(move |e| {
            e.verified
                && !e.spam
                && caps::has(e.capabilities, required)
                && e.is_live(now_ms)
                && !exclude.contains(&e.public)
        })
    }

    /// Verified entries that are live.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// let mut d = Directory::new(8, 0);
    /// d.apply_peer_meta(&[1; 32], 0, 1_000);
    /// assert_eq!(d.live_count(1_000), 1);
    /// assert_eq!(d.live_count(1_000 + 10 * 60_000 + 1), 0);
    /// ```
    #[must_use]
    pub fn live_count(&self, now_ms: u64) -> usize {
        self.entries
            .values()
            .filter(|e| e.verified && e.is_live(now_ms))
            .count()
    }

    /// Verified, live entries that announced a keyword digest.
    ///
    /// ```
    /// use icebridge::app::directory::Directory;
    /// assert_eq!(Directory::new(8, 0).digest_count(0), 0);
    /// ```
    #[must_use]
    pub fn digest_count(&self, now_ms: u64) -> usize {
        self.entries
            .values()
            .filter(|e| e.verified && e.index_digest.is_some() && e.is_live(now_ms))
            .count()
    }

    /// The digests of live verified leaves (non-relays), the input of a cluster digest.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// use icebridge::app::directory::{caps, Directory};
    /// let mut d = Directory::new(8, 0);
    /// d.set_index_digest(&[1; 32], &IndexDigest::build(&["alpha"], 64).to_bytes(), 0);
    /// d.apply_peer_meta(&[1; 32], caps::SEARCH, 0);
    /// d.set_index_digest(&[2; 32], &IndexDigest::build(&["bravo"], 64).to_bytes(), 0);
    /// d.apply_peer_meta(&[2; 32], caps::RELAY, 0); // a relay is not a leaf
    /// assert_eq!(d.leaf_index_digests(0).len(), 1);
    /// ```
    #[must_use]
    pub fn leaf_index_digests(&self, now_ms: u64) -> Vec<IndexDigest> {
        self.entries
            .values()
            .filter(|e| e.verified && e.is_live(now_ms) && !caps::has(e.capabilities, caps::RELAY))
            .filter_map(|e| e.index_digest.clone())
            .collect()
    }

    /// Live peers whose digest routes the query, best match first (digest match count, then
    /// trust); at most `limit`. Unlike a random sample this returns nothing when nothing matches.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// use icebridge::app::directory::Directory;
    /// use std::collections::HashSet;
    /// let mut d = Directory::new(8, 0);
    /// d.set_index_digest(&[1; 32], &IndexDigest::build(&["ubuntu desktop"], 4096).to_bytes(), 0);
    /// d.set_index_digest(&[2; 32], &IndexDigest::build(&["fedora"], 4096).to_bytes(), 0);
    /// let found = d.matching_holders("ubuntu desktop", 5, &HashSet::new(), 0);
    /// assert_eq!(found, vec![[1u8; 32]]);
    /// ```
    #[must_use]
    pub fn matching_holders(
        &self,
        keywords: &str,
        limit: usize,
        exclude: &HashSet<[u8; 32]>,
        now_ms: u64,
    ) -> Vec<[u8; 32]> {
        self.holders_for_query(
            &QueryHashes::new(&tokenize(keywords)),
            limit,
            exclude,
            now_ms,
        )
    }

    /// Rank eligible holders using one hit count per digest.
    pub(crate) fn holders_for_query(
        &self,
        query: &QueryHashes,
        limit: usize,
        exclude: &HashSet<[u8; 32]>,
        now_ms: u64,
    ) -> Vec<[u8; 32]> {
        if limit == 0 || query.is_empty() {
            return Vec::new();
        }
        let mut matched: Vec<(&PeerEntry, usize)> = self
            .eligible(exclude, caps::NONE, now_ms)
            .filter_map(|e| {
                let d = e.index_digest.as_ref()?;
                Some((e, query.routing_score(d)?))
            })
            .collect();
        matched.sort_by(|(a, sa), (b, sb)| {
            sb.cmp(sa)
                .then(b.trust.total_cmp(&a.trust))
                .then(a.public.cmp(&b.public))
        });
        matched
            .into_iter()
            .take(limit)
            .map(|(e, _)| e.public)
            .collect()
    }

    /// A weighted random sample of up to `limit` live verified peers with the `required`
    /// capabilities, minus `exclude`: each peer's key is `u^(1/weight)` for a uniform `u` and a
    /// weight of one plus its trust, and the largest keys win. `rng` supplies uniform `u64`s.
    ///
    /// ```
    /// use icebridge::app::directory::{caps, Directory};
    /// use std::collections::HashSet;
    /// let mut d = Directory::new(8, 0);
    /// for i in 1..=5u8 { d.apply_peer_meta(&[i; 32], caps::RELAY, 0); }
    /// let mut state = 1u64;
    /// let mut rng = move || { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); state };
    /// let picked = d.sample_verified(3, &HashSet::new(), caps::RELAY, 0, &mut rng);
    /// assert_eq!(picked.len(), 3);
    /// ```
    #[must_use]
    pub fn sample_verified(
        &self,
        limit: usize,
        exclude: &HashSet<[u8; 32]>,
        required: u64,
        now_ms: u64,
        rng: &mut dyn FnMut() -> u64,
    ) -> Vec<[u8; 32]> {
        let mut keyed: Vec<(f64, [u8; 32])> = self
            .eligible(exclude, required, now_ms)
            .map(|e| {
                let weight = 1.0 + e.trust.max(0.0);
                // 53 random bits make a uniform double in [0, 1).
                let u = (rng() >> 11) as f64 / (1u64 << 53) as f64;
                (u.powf(1.0 / weight), e.public)
            })
            .collect();
        keyed.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        keyed.into_iter().take(limit).map(|(_, k)| k).collect()
    }
}

/// Whether `identity` meets `difficulty` leading zero bits of `SHA-1(public)`.
///
/// ```
/// use icebridge::app::directory::meets_difficulty;
/// use icebridge::identity::Identity;
/// assert!(meets_difficulty(Identity::from_seed(&[1; 32]).public(), 0));
/// assert!(!meets_difficulty(Identity::from_seed(&[1; 32]).public(), 64));
/// ```
#[must_use]
pub fn meets_difficulty(public: &[u8; 32], difficulty: u32) -> bool {
    leading_zero_bits(Sha1::digest(public).as_slice()) >= difficulty
}

impl Identity {
    /// The difficulty this identity's key meets: the leading zero bits of `SHA-1(public)`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// assert!(Identity::from_seed(&[1; 32]).difficulty() < 160);
    /// ```
    #[must_use]
    pub fn difficulty(&self) -> u32 {
        leading_zero_bits(Sha1::digest(self.public()).as_slice())
    }
}
