//! The registry of peers a node knows: where they listen and what role they play
//! (`PeerRegistry` and `PeerRecord` in FrostWire).
//!
//! ```
//! use icebridge::registry::{PeerRecord, PeerRegistry, Role};
//!
//! let mut r = PeerRegistry::new(100, 50.0);
//! let rec = PeerRecord::new([1; 32], "10.0.0.1".into(), 6889, Role::Forwarder, 1_000, None);
//! assert!(r.register(rec, 1_000));
//! assert!(r.lookup(&[1; 32]).is_some());
//! assert_eq!(r.lookup_forwarders(4, &mut |n| n.saturating_sub(1)).len(), 1);
//! ```

use crate::limiter::RateLimiter;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// What a node does on the mesh.
///
/// ```
/// use icebridge::registry::Role;
/// assert_ne!(Role::Client, Role::Forwarder);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Accepts inbound associations and forwards traffic.
    Forwarder,
    /// Only initiates; routes through forwarders.
    Client,
    /// Both.
    Both,
}

impl Role {
    /// The name of the role in records, on the control API and on the command line.
    ///
    /// ```
    /// use icebridge::registry::Role;
    /// assert_eq!(Role::Forwarder.name(), "FORWARDER");
    /// ```
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Forwarder => "FORWARDER",
            Self::Client => "CLIENT",
            Self::Both => "BOTH",
        }
    }

    /// The role with exactly this name.
    ///
    /// ```
    /// use icebridge::registry::Role;
    /// assert_eq!(Role::from_name("BOTH"), Some(Role::Both));
    /// assert_eq!(Role::from_name("both"), None);
    /// ```
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Forwarder, Self::Client, Self::Both]
            .into_iter()
            .find(|role| role.name() == name)
    }
}

/// A known peer.
///
/// ```
/// use icebridge::registry::{PeerRecord, Role};
/// let r = PeerRecord::new([1; 32], "10.0.0.1".into(), 6889, Role::Both, 0, Some("1.1.0".into()));
/// assert_eq!(r.version, "1.1.0");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    /// The peer's Ed25519 key.
    pub public: [u8; 32],
    /// Host as announced (an IP literal, or a name that cannot be dialed by the core).
    pub host: String,
    /// rUDP port.
    pub rudp_port: u16,
    /// Role.
    pub role: Role,
    /// Last time seen, wall-clock milliseconds.
    pub last_seen_ms: u64,
    /// Announced software version, possibly empty.
    pub version: String,
}

impl PeerRecord {
    /// Build a record; a `None` version is stored as an empty string.
    ///
    /// ```
    /// use icebridge::registry::{PeerRecord, Role};
    /// let r = PeerRecord::new([0; 32], "h".into(), 1, Role::Client, 0, None);
    /// assert_eq!(r.version, "");
    /// ```
    #[must_use]
    pub fn new(
        public: [u8; 32],
        host: String,
        rudp_port: u16,
        role: Role,
        last_seen_ms: u64,
        version: Option<String>,
    ) -> Self {
        Self {
            public,
            host,
            rudp_port,
            role,
            last_seen_ms,
            version: version.unwrap_or_default(),
        }
    }

    /// Whether this peer relays for others.
    ///
    /// ```
    /// use icebridge::registry::{PeerRecord, Role};
    /// assert!(PeerRecord::new([0; 32], "h".into(), 1, Role::Both, 0, None).can_forward());
    /// assert!(!PeerRecord::new([0; 32], "h".into(), 1, Role::Client, 0, None).can_forward());
    /// ```
    #[must_use]
    pub fn can_forward(&self) -> bool {
        matches!(self.role, Role::Forwarder | Role::Both)
    }

    /// The dialable address, when the host is an IP literal.
    ///
    /// ```
    /// use icebridge::registry::{PeerRecord, Role};
    /// let r = PeerRecord::new([0; 32], "127.0.0.1".into(), 9, Role::Client, 0, None);
    /// assert_eq!(r.socket_addr().map(|a| a.port()), Some(9));
    /// let named = PeerRecord::new([0; 32], "example.org".into(), 9, Role::Client, 0, None);
    /// assert_eq!(named.socket_addr(), None);
    /// ```
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        if self.rudp_port == 0 {
            return None;
        }
        self.host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.rudp_port))
    }
}

/// At most this many forwarders from one /24 are preferred in a selection.
const MAX_FORWARD_PER_SUBNET: usize = 2;

/// A peer and its local expiry information.
struct Entry {
    /// The record returned to callers.
    record: PeerRecord,
    /// Local activity time, independent of the timestamp in an announcement.
    active_ms: u64,
}

/// The peer table, bounded by `max_peers`, with registrations rate limited per key.
///
/// ```
/// use icebridge::registry::PeerRegistry;
/// let r = PeerRegistry::new(10_000, 50.0);
/// assert!(r.is_empty());
/// ```
pub struct PeerRegistry {
    /// Records by key.
    by_pub: HashMap<[u8; 32], Entry>,
    /// Dialable address to key, for `expected_peer`.
    by_addr: HashMap<SocketAddr, [u8; 32]>,
    /// Most peers held.
    max_peers: usize,
    /// Registration limiter.
    limiter: RateLimiter<[u8; 32]>,
}

impl PeerRegistry {
    /// An empty registry holding up to `max_peers`, accepting `max_qps_per_key` registrations per
    /// second per key.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// assert_eq!(PeerRegistry::new(10, 5.0).len(), 0);
    /// ```
    #[must_use]
    pub fn new(max_peers: usize, max_qps_per_key: f64) -> Self {
        Self {
            by_pub: HashMap::new(),
            by_addr: HashMap::new(),
            max_peers,
            limiter: RateLimiter::new(
                max_qps_per_key,
                max_qps_per_key,
                max_peers.max(1),
                10 * 60_000,
            ),
        }
    }

    /// Number of peers.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// assert_eq!(PeerRegistry::new(10, 5.0).len(), 0);
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_pub.len()
    }

    /// Whether no peer is known.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// assert!(PeerRegistry::new(10, 5.0).is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_pub.is_empty()
    }

    /// Replace the record and keep its address index in sync.
    fn store(&mut self, record: PeerRecord, active_ms: u64) {
        let public = record.public;
        let addr = record.socket_addr();
        if let Some(old) = self.by_pub.insert(public, Entry { record, active_ms }) {
            self.unindex(&old.record);
        }
        if let Some(a) = addr {
            self.by_addr.insert(a, public);
        }
    }

    /// Remove a record's address from the index.
    fn unindex(&mut self, rec: &PeerRecord) {
        if let Some(a) = rec.socket_addr() {
            if self.by_addr.get(&a) == Some(&rec.public) {
                self.by_addr.remove(&a);
            }
        }
    }

    /// Register or refresh a peer announced to us. Refused for an invalid record, a full table or
    /// a rate-limited key. An older record never replaces a newer one.
    ///
    /// ```
    /// use icebridge::registry::{PeerRecord, PeerRegistry, Role};
    /// let mut r = PeerRegistry::new(1, 5.0);
    /// let a = PeerRecord::new([1; 32], "10.0.0.1".into(), 6889, Role::Both, 5, None);
    /// let b = PeerRecord::new([2; 32], "10.0.0.2".into(), 6889, Role::Both, 5, None);
    /// assert!(r.register(a, 5));
    /// assert!(!r.register(b, 5)); // full
    /// ```
    pub fn register(&mut self, mut record: PeerRecord, now_ms: u64) -> bool {
        if record.host.trim().is_empty()
            || record.host.len() > 253
            || record.rudp_port == 0
            || record.version.len() > 64
        {
            return false;
        }
        if !self.by_pub.contains_key(&record.public) && self.by_pub.len() >= self.max_peers {
            return false;
        }
        if !self.limiter.try_acquire(record.public, now_ms) {
            return false;
        }
        if let Some(existing) = self.by_pub.get_mut(&record.public) {
            if record.last_seen_ms < existing.record.last_seen_ms {
                existing.active_ms = now_ms;
                return true;
            }
            if record.version.is_empty() {
                record.version.clone_from(&existing.record.version);
            }
        }
        self.store(record, now_ms);
        true
    }

    /// Record the address a session was observed on. Keeps the role of a known peer, otherwise
    /// adds it as a client. Ignored for an invalid port or a full table.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// let mut r = PeerRegistry::new(10, 5.0);
    /// r.learn_observed_endpoint([3; 32], "10.0.0.3", 6889, 100);
    /// assert_eq!(r.lookup(&[3; 32]).map(|p| p.rudp_port), Some(6889));
    /// ```
    pub fn learn_observed_endpoint(
        &mut self,
        public: [u8; 32],
        host: &str,
        port: u16,
        now_ms: u64,
    ) {
        if host.trim().is_empty() || host.len() > 253 || port == 0 {
            return;
        }
        let (role, version) = match self.lookup(&public) {
            Some(r) => (r.role, Some(r.version.clone())),
            None if self.by_pub.len() >= self.max_peers => return,
            None => (Role::Client, None),
        };
        let rec = PeerRecord::new(public, host.to_owned(), port, role, now_ms, version);
        self.store(rec, now_ms);
    }

    /// Refresh the last-seen time of a known peer.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// let mut r = PeerRegistry::new(10, 5.0);
    /// r.learn_observed_endpoint([3; 32], "10.0.0.3", 6889, 100);
    /// r.touch(&[3; 32], 900);
    /// assert_eq!(r.lookup(&[3; 32]).map(|p| p.last_seen_ms), Some(900));
    /// ```
    pub fn touch(&mut self, public: &[u8; 32], now_ms: u64) {
        if let Some(r) = self.by_pub.get_mut(public) {
            r.record.last_seen_ms = now_ms;
            r.active_ms = now_ms;
        }
    }

    /// The record of a peer.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// assert!(PeerRegistry::new(10, 5.0).lookup(&[9; 32]).is_none());
    /// ```
    #[must_use]
    pub fn lookup(&self, public: &[u8; 32]) -> Option<&PeerRecord> {
        self.by_pub.get(public).map(|e| &e.record)
    }

    /// Restart the lifetime of a known peer, leaving the last-seen time it reports.
    pub(crate) fn keep(&mut self, public: &[u8; 32], now_ms: u64) {
        if let Some(r) = self.by_pub.get_mut(public) {
            r.active_ms = now_ms;
        }
    }

    /// The key of the peer known to listen at `addr`.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// let mut r = PeerRegistry::new(10, 5.0);
    /// r.learn_observed_endpoint([3; 32], "10.0.0.3", 6889, 100);
    /// let a = "10.0.0.3:6889".parse().expect("addr");
    /// assert_eq!(r.expected_peer(&a), Some([3; 32]));
    /// ```
    #[must_use]
    pub fn expected_peer(&self, addr: &SocketAddr) -> Option<[u8; 32]> {
        self.by_addr.get(addr).copied()
    }

    /// Up to `max` forwarders in random order, at most two per /24 first, then the rest.
    /// `random(n)` must return a value in `0..n` (used for the shuffle).
    ///
    /// ```
    /// use icebridge::registry::{PeerRecord, PeerRegistry, Role};
    /// let mut r = PeerRegistry::new(10, 50.0);
    /// for i in 1..=3u8 {
    ///     let rec = PeerRecord::new([i; 32], format!("10.0.0.{i}"), 6889, Role::Forwarder, 1, None);
    ///     r.register(rec, 1);
    /// }
    /// // All three share a /24: two are preferred, the third fills the remaining slot.
    /// assert_eq!(r.lookup_forwarders(3, &mut |_| 0).len(), 3);
    /// assert_eq!(r.lookup_forwarders(2, &mut |_| 0).len(), 2);
    /// ```
    pub fn lookup_forwarders(
        &self,
        max: usize,
        random: &mut dyn FnMut(usize) -> usize,
    ) -> Vec<&PeerRecord> {
        if max == 0 {
            return Vec::new();
        }
        let mut eligible: Vec<&PeerRecord> = self
            .by_pub
            .values()
            .map(|e| &e.record)
            .filter(|r| r.can_forward())
            .collect();
        // Sort first so the shuffle is deterministic for a given random source.
        eligible.sort_by_key(|r| r.public);
        for i in (1..eligible.len()).rev() {
            eligible.swap(i, random(i + 1) % (i + 1));
        }
        let mut result: Vec<&PeerRecord> = Vec::with_capacity(max.min(eligible.len()));
        let mut per_subnet: HashMap<[u8; 3], usize> = HashMap::new();
        for r in &eligible {
            if result.len() >= max {
                break;
            }
            if let Some(net) = subnet24(&r.host) {
                let n = per_subnet.entry(net).or_insert(0);
                if *n >= MAX_FORWARD_PER_SUBNET {
                    continue;
                }
                *n += 1;
            }
            result.push(r);
        }
        for r in &eligible {
            if result.len() >= max {
                break;
            }
            if !result.iter().any(|x| x.public == r.public) {
                result.push(r);
            }
        }
        result
    }

    /// Up to `max` known peers in random order, only those that can forward when
    /// `forwarders_only` (`PeerRegistry.lookupPeers`). `random(n)` must return a value in `0..n`.
    ///
    /// ```
    /// use icebridge::registry::{PeerRecord, PeerRegistry, Role};
    /// let mut r = PeerRegistry::new(10, 50.0);
    /// r.register(PeerRecord::new([1; 32], "10.0.0.1".into(), 6889, Role::Client, 1, None), 1);
    /// r.register(PeerRecord::new([2; 32], "10.0.0.2".into(), 6889, Role::Forwarder, 1, None), 1);
    /// assert_eq!(r.lookup_peers(10, false, &mut |_| 0).len(), 2);
    /// assert_eq!(r.lookup_peers(10, true, &mut |_| 0).len(), 1);
    /// assert!(r.lookup_peers(0, false, &mut |_| 0).is_empty());
    /// ```
    pub fn lookup_peers(
        &self,
        max: usize,
        forwarders_only: bool,
        random: &mut dyn FnMut(usize) -> usize,
    ) -> Vec<&PeerRecord> {
        let mut eligible: Vec<&PeerRecord> = self
            .by_pub
            .values()
            .map(|e| &e.record)
            .filter(|r| !forwarders_only || r.can_forward())
            .collect();
        eligible.sort_by_key(|r| r.public);
        for i in (1..eligible.len()).rev() {
            eligible.swap(i, random(i + 1) % (i + 1));
        }
        eligible.truncate(max);
        eligible
    }

    /// Drop peers last registered, learned or touched locally at least `ttl_ms` ago.
    /// Returns the number removed. A zero TTL disables eviction.
    ///
    /// ```
    /// use icebridge::registry::PeerRegistry;
    /// let mut r = PeerRegistry::new(10, 5.0);
    /// r.learn_observed_endpoint([3; 32], "10.0.0.3", 6889, 100);
    /// assert_eq!(r.evict_stale(10_000, 500), 1);
    /// ```
    pub fn evict_stale(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        if ttl_ms == 0 {
            return 0;
        }
        let stale: Vec<[u8; 32]> = self
            .by_pub
            .values()
            .filter(|e| now_ms.saturating_sub(e.active_ms) >= ttl_ms)
            .map(|e| e.record.public)
            .collect();
        for k in &stale {
            if let Some(r) = self.by_pub.remove(k) {
                self.unindex(&r.record);
            }
        }
        self.limiter.evict_idle(now_ms, ttl_ms.max(60_000));
        stale.len()
    }
}

/// The first three octets of a dotted IPv4 literal.
fn subnet24(host: &str) -> Option<[u8; 3]> {
    let mut it = host.split('.');
    let mut out = [0u8; 3];
    for o in &mut out {
        *o = it.next()?.parse().ok()?;
    }
    let fourth = it.next()?;
    fourth.parse::<u8>().ok()?;
    it.next().is_none().then_some(out)
}
