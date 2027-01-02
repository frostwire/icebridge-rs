//! The application layer of a node: answers the requests other peers send (search, catalog
//! browse, torrent metadata), keeps the peer [`Directory`] fed by announcements, forwards searches
//! through the mesh, and tracks the requests this node makes itself.
//!
//! Sans-IO like the rest of the crate: the driver passes each payload the transport delivers
//! (an IBP1 envelope, from an authenticated peer) with the current time, and sends whatever
//! [`Service::take_outbound`] returns. The rules mirror FrostWire's
//! `IncomingSearchRequestHandler` and `RelaySearchService`: the same limits, the same replay and
//! rate checks, the same chunking of responses.
//!
//! ```
//! use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
//! use icebridge::identity::Identity;
//!
//! struct Index;
//! impl LocalIndex for Index {
//!     fn search(&self, _keywords: &str, _limit: usize) -> Vec<LocalTorrent> { vec![] }
//!     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
//!     fn torrent_bytes(&self, _info_hash: &[u8; 20]) -> Option<Vec<u8>> { None }
//! }
//! let service = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 7);
//! assert!(service.directory().is_empty());
//! ```

use super::catalog::{self, BrowseRequest, Entry};
use super::digest::{tokenize, IndexDigest, QueryHashes};
use super::directory::{caps, Directory, DEFAULT_MAX_ENTRIES};
use super::metadata::{self, MetadataChunk, MetadataRequest};
use super::search::{Collector, Row, SearchRequest, SearchResponse, MAX_STREAM_BYTES};
use super::{within_skew, MAX_TIMESTAMP_SKEW_SEC};
use crate::identity::Identity;
use crate::limiter::RateLimiter;
use crate::wire::{mesh, node_meta};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Largest request payload a node looks at.
pub const MAX_REQUEST_BYTES: usize = 24 * 1024;
/// Entries of the replay table.
pub const MAX_REPLAY_ENTRIES: usize = 4096;
/// Hops a search may take in all (`softMax`, which Java's `applyForRole` sets to seven at startup).
pub const SOFT_MAX_HOPS: i32 = 7;
/// Torrents whose signed chunks are cached for repeat requests.
pub const TORRENT_CACHE_ENTRIES: usize = 32;
/// Milliseconds a cached torrent stays valid.
pub const TORRENT_CACHE_TTL_MS: u64 = 300_000;
/// Most holders whose responses one search collects (Java's `MAX_HOLDERS`).
pub const MAX_HOLDERS: usize = 32;
/// Response bytes one search accepts over all its holders (Java's `MAX_SEARCH_BYTES`). Each holder
/// gets at most [`MAX_STREAM_BYTES`] of them.
pub const MAX_SEARCH_BYTES: usize = 2 * 1024 * 1024;
/// Response bytes all the pending searches of one node may hold together.
pub const MAX_HELD_SEARCH_BYTES: usize = 4 * MAX_SEARCH_BYTES;

/// A torrent in the local index.
///
/// Search results omit torrents whose name exceeds 2048 UTF-16 units or whose
/// matched file path exceeds 8192 UTF-16 units.
///
/// ```
/// use icebridge::app::service::LocalTorrent;
/// let t = LocalTorrent { info_hash: [1; 20], name: "n".into(), size_bytes: 1, file_count: 1,
///     publisher: [2; 32], publisher_node_id: None, matched_file: None };
/// assert_eq!(t.name, "n");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTorrent {
    /// Info hash.
    pub info_hash: [u8; 20],
    /// Display name.
    pub name: String,
    /// Size in bytes.
    pub size_bytes: i64,
    /// Number of files.
    pub file_count: i32,
    /// The key of the publisher of the torrent.
    pub publisher: [u8; 32],
    /// The publisher's DHT node id, if known.
    pub publisher_node_id: Option<[u8; 20]>,
    /// The file that matched the query, if the match was inside the torrent.
    pub matched_file: Option<String>,
}

/// What a node shares: the index behind searches, the catalog and torrent metadata.
///
/// ```
/// use icebridge::app::service::{LocalIndex, LocalTorrent};
/// struct Index;
/// impl LocalIndex for Index {
///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
/// }
/// assert!(Index.is_publicly_shared(&[0; 20])); // the default
/// ```
pub trait LocalIndex {
    /// The best `limit` torrents for a keyword query.
    fn search(&self, keywords: &str, limit: usize) -> Vec<LocalTorrent>;

    /// Every shared torrent (for a catalog browse).
    fn list_all(&self) -> Vec<LocalTorrent>;

    /// The `.torrent` bytes of a shared torrent.
    fn torrent_bytes(&self, info_hash: &[u8; 20]) -> Option<Vec<u8>>;

    /// Whether the torrent may be revealed to other peers. Defaults to true: an index that holds
    /// private items should filter them out itself or override this.
    fn is_publicly_shared(&self, _info_hash: &[u8; 20]) -> bool {
        true
    }
}

/// Behaviour switches of a [`Service`].
///
/// ```
/// use icebridge::app::service::ServiceConfig;
/// let cfg = ServiceConfig { public_catalog: true, ..ServiceConfig::default() };
/// assert!(cfg.public_catalog);
/// ```
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Forward searches that still have hops left (false for a leaf that only searches).
    pub forwarding_enabled: bool,
    /// Serve the whole catalog to any peer that asks.
    pub public_catalog: bool,
    /// Suppress empty answers even for direct single-hop searches.
    pub suppress_empty_answers: bool,
    /// Most peers one search is forwarded to (the search peer fanout).
    pub max_forward_targets: usize,
    /// BitTorrent endpoints advertised in search rows.
    pub seeder_endpoints: Vec<String>,
    /// Proof-of-work difficulty a peer key needs to become a verified directory entry.
    pub identity_difficulty: u32,
    /// Most peers the directory keeps.
    pub max_directory_entries: usize,
}

impl Default for ServiceConfig {
    /// Forwarding on, no public catalog, fanout 8, difficulty 20 (what released FrostWire mints).
    ///
    /// ```
    /// use icebridge::app::service::ServiceConfig;
    /// let c = ServiceConfig::default();
    /// assert!(c.forwarding_enabled && !c.public_catalog && c.max_forward_targets == 8);
    /// ```
    fn default() -> Self {
        Self {
            forwarding_enabled: true,
            public_catalog: false,
            suppress_empty_answers: false,
            max_forward_targets: 8,
            seeder_endpoints: Vec::new(),
            identity_difficulty: 20,
            max_directory_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

/// A message the node should send: an IBP1 envelope for a peer, routed through the mesh when the
/// peer is not directly connected.
///
/// ```
/// use icebridge::app::service::Outbound;
/// let o = Outbound { target: [1; 32], payload: b"IBP1\0\x01x".to_vec() };
/// assert_eq!(o.payload.len(), 7);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    /// The destination peer's key.
    pub target: [u8; 32],
    /// The IBP1 envelope.
    pub payload: Vec<u8>,
}

/// Something the node learned from the answers to its own requests.
///
/// ```
/// use icebridge::app::service::Event;
/// let e = Event::TorrentRefused { holder: [1; 32], info_hash: [2; 20], code: "NOT_FOUND".into() };
/// assert!(matches!(e, Event::TorrentRefused { .. }));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A holder's complete, verified answer to a search.
    SearchResults {
        /// The nonce [`Service::search`] returned.
        nonce: [u8; 32],
        /// The key that signed the answer.
        responder: [u8; 32],
        /// The rows, in order.
        rows: Vec<Row>,
    },
    /// A peer's complete catalog (every page arrived and verified).
    Catalog {
        /// The peer.
        peer: [u8; 32],
        /// The entries, pages merged in order, the first row kept per info hash.
        entries: Vec<Entry>,
    },
    /// A fetched `.torrent`.
    Torrent {
        /// The holder.
        holder: [u8; 32],
        /// The info hash.
        info_hash: [u8; 20],
        /// The bytes, verified against the holder's digest.
        bytes: Vec<u8>,
    },
    /// The holder's chunks contradicted each other (different digests or contents for the same
    /// chunk, or chunks past the final one); the fetch was abandoned.
    TorrentFailed {
        /// The holder.
        holder: [u8; 32],
        /// The info hash.
        info_hash: [u8; 20],
    },
    /// The holder answered that it cannot serve the torrent.
    TorrentRefused {
        /// The holder.
        holder: [u8; 32],
        /// The info hash.
        info_hash: [u8; 20],
        /// The error code (`NOT_FOUND`, `TOO_LARGE`).
        code: String,
    },
}

/// A search this node sent and is waiting on.
struct PendingSearch {
    /// The peer asked and the request it got, by that request's nonce. Every peer gets its own
    /// nonce, as Java signs one request per peer, so an answer names the peer that was asked.
    asked: HashMap<[u8; 32], ([u8; 32], SearchRequest)>,
    /// One stream collector per request nonce and answering holder, kept once complete so that
    /// a repeated chunk is recognized.
    holders: HashMap<([u8; 32], [u8; 32]), Collector>,
    /// Bytes stored over all holders.
    bytes: usize,
    /// When the search stops accepting answers, milliseconds.
    expires_ms: u64,
}

/// A catalog browse in flight.
struct PendingBrowse {
    /// Nonces of every request sent for this browse.
    nonces: Vec<Vec<u8>>,
    /// Pages received, by page number.
    pages: BTreeMap<i32, Vec<Entry>>,
    /// Pages the catalog has, once known.
    expected: Option<i32>,
    /// When the browse is dropped, milliseconds.
    expires_ms: u64,
}

/// A metadata fetch in flight.
struct PendingFetch {
    /// Nonces of every request sent for this fetch.
    nonces: Vec<Vec<u8>>,
    /// Chunks received, by index.
    chunks: BTreeMap<i32, MetadataChunk>,
    /// When the fetch is dropped, milliseconds.
    expires_ms: u64,
}

/// A torrent's signed chunks, kept for repeat requests.
struct CachedTorrent {
    /// The signed data chunks.
    chunks: Vec<MetadataChunk>,
    /// When the cache entry expires, milliseconds.
    expires_ms: u64,
}

/// A request already admitted, for replay protection.
struct Admitted {
    /// When the entry can be forgotten, milliseconds.
    expires_ms: u64,
    /// Whether the search was answered and so may be forwarded.
    ready: bool,
    /// Whether it was forwarded already.
    forwarded: bool,
}

/// The application layer. See the [module documentation](self).
///
/// ```
/// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
/// use icebridge::identity::Identity;
/// struct Index;
/// impl LocalIndex for Index {
///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
/// }
/// let mut service = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
/// assert!(service.take_outbound().is_empty() && service.take_events().is_empty());
/// ```
pub struct Service<I: LocalIndex> {
    /// This node's identity.
    identity: Identity,
    /// What it shares.
    index: I,
    /// Behaviour switches.
    config: ServiceConfig,
    /// Known peers.
    directory: Directory,
    /// Random numbers for sampling forward targets (a xorshift state).
    rng: u64,
    /// The full startup seed, independent of changes to the sampling state.
    nonce_seed: u64,
    /// Shared by searches, catalog browses and metadata fetches.
    nonce_counter: u64,
    /// Searches answered or forwarded recently, by `requester:nonce`.
    replay: HashMap<Vec<u8>, Admitted>,
    /// Browse and metadata requests admitted recently.
    admitted: HashMap<Vec<u8>, u64>,
    /// Per-requester request rate.
    per_requester: RateLimiter<[u8; 32]>,
    /// Per-requester search rate (the search service's own limiter).
    search_rate: RateLimiter<[u8; 32]>,
    /// All inbound search requests.
    search_ingress: RateLimiter<u8>,
    /// All inbound browse and metadata requests.
    request_ingress: RateLimiter<u8>,
    /// Bytes of torrent metadata read from the index per second.
    metadata_work: RateLimiter<u8>,
    /// Bytes this node sends in answers per second.
    outbound_bytes: RateLimiter<u8>,
    /// Signed torrent chunks.
    torrent_cache: HashMap<[u8; 20], CachedTorrent>,
    /// Searches this node sent.
    searches: HashMap<[u8; 32], PendingSearch>,
    /// Browses this node sent, by target.
    browses: HashMap<[u8; 32], PendingBrowse>,
    /// Fetches this node sent, by holder and info hash.
    fetches: HashMap<([u8; 32], [u8; 20]), PendingFetch>,
    /// Messages to send.
    outbox: Vec<Outbound>,
    /// Results for the caller.
    events: Vec<Event>,
    /// Paired with the driver's service mutex. A waiter holds a clone while unlocked.
    pub(super) event_ready: std::sync::Arc<std::sync::Condvar>,
}

/// Wrap a payload in an IBP1 envelope.
fn envelope(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; mesh::HEADER_LENGTH + payload.len()];
    // The payload is never empty here and the buffer is sized for it.
    let n = mesh::encode(&mut out, protocol, payload).unwrap_or(0);
    out.truncate(n);
    out
}

/// The publisher of every row, when there is at least one row and they all name the same one
/// (Java's `holderPubFromRows`).
fn common_publisher(rows: &[Row]) -> Option<[u8; 32]> {
    let first = rows.first()?.publisher;
    rows.iter().all(|r| r.publisher == first).then_some(first)
}

/// The remaining hop budget a forwarded search gets (`IceBridgeTopology.clampRemainingTtl`).
///
/// ```
/// use icebridge::app::service::clamp_remaining_ttl;
/// assert_eq!(clamp_remaining_ttl(0, 2), 2);
/// assert_eq!(clamp_remaining_ttl(3, 6), 4); // the soft maximum of seven hops
/// assert_eq!(clamp_remaining_ttl(0, 0), 0);
/// ```
#[must_use]
pub fn clamp_remaining_ttl(hops_so_far: i32, requested: i32) -> i32 {
    if requested <= 0 {
        return 0;
    }
    let hops = hops_so_far.max(0);
    requested.min(SOFT_MAX_HOPS.saturating_sub(hops)).max(0)
}

impl<I: LocalIndex> Service<I> {
    /// A service for `identity` sharing `index`.
    /// Supply a fresh cryptographically random `seed` on every start. Reusing it with
    /// the same identity repeats the request nonces. It also seeds forward-target sampling.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// assert_eq!(s.public(), Identity::from_seed(&[1; 32]).public());
    /// ```
    #[must_use]
    pub fn new(identity: Identity, index: I, config: ServiceConfig, seed: u64) -> Self {
        let directory = Directory::new(config.max_directory_entries, config.identity_difficulty);
        Self {
            identity,
            index,
            directory,
            config,
            rng: seed | 1,
            nonce_seed: seed,
            nonce_counter: 0,
            replay: HashMap::new(),
            admitted: HashMap::new(),
            per_requester: RateLimiter::new(30.0, 0.5, 4096, 600_000),
            search_rate: RateLimiter::new(5.0, 5.0, 4096, 600_000),
            search_ingress: RateLimiter::new(100.0, 100.0, 1, 60_000),
            request_ingress: RateLimiter::new(100.0, 100.0, 1, 60_000),
            metadata_work: RateLimiter::new(
                (4 * metadata::MAX_TORRENT_BYTES) as f64,
                metadata::MAX_TORRENT_BYTES as f64,
                1,
                60_000,
            ),
            outbound_bytes: RateLimiter::new(2.0 * 1024.0 * 1024.0, 1024.0 * 1024.0, 1, 60_000),
            torrent_cache: HashMap::new(),
            searches: HashMap::new(),
            browses: HashMap::new(),
            fetches: HashMap::new(),
            outbox: Vec::new(),
            events: Vec::new(),
            event_ready: Default::default(),
        }
    }

    /// This node's public key.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// assert_eq!(s.public().len(), 32);
    /// ```
    #[must_use]
    pub fn public(&self) -> &[u8; 32] {
        self.identity.public()
    }

    /// The peer directory.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// assert!(s.directory().is_empty());
    /// ```
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// The directory, for the driver to feed from the registry and sessions.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig { identity_difficulty: 0, ..ServiceConfig::default() }, 1);
    /// s.directory_mut().apply_peer_meta(&[2; 32], 0, 0);
    /// assert_eq!(s.directory().len(), 1);
    /// ```
    pub fn directory_mut(&mut self) -> &mut Directory {
        &mut self.directory
    }

    /// The local index.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index(u8);
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let s = Service::new(Identity::from_seed(&[1; 32]), Index(7), ServiceConfig::default(), 1);
    /// assert_eq!(s.index().0, 7);
    /// ```
    #[must_use]
    pub fn index(&self) -> &I {
        &self.index
    }

    /// The messages to send since the last call.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// assert!(s.take_outbound().is_empty());
    /// ```
    pub fn take_outbound(&mut self) -> Vec<Outbound> {
        std::mem::take(&mut self.outbox)
    }

    /// The results of this node's own requests since the last call.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// assert!(s.take_events().is_empty());
    /// ```
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// One waiter drains the entire queue.
    fn push_event(&mut self, event: Event) {
        self.events.push(event);
        self.event_ready.notify_one();
    }

    /// Use xorshift64* only for sampling forward targets.
    fn next_random(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Queue an envelope for a peer, charging the outbound byte budget; false when over budget.
    fn send(&mut self, target: [u8; 32], protocol: u16, payload: &[u8], now_ms: u64) -> bool {
        let wire = envelope(protocol, payload);
        let cost = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        if !self.outbound_bytes.try_acquire_n(0, cost, now_ms) {
            return false;
        }
        self.outbox.push(Outbound {
            target,
            payload: wire,
        });
        true
    }

    /// Queue a request without charging the answer budget (a request is not an answer).
    fn send_request(&mut self, target: [u8; 32], protocol: u16, payload: &[u8]) {
        self.outbox.push(Outbound {
            target,
            payload: envelope(protocol, payload),
        });
    }

    /// Admit a browse or metadata request once: not seen before, table not full, requester under
    /// its rate.
    fn admit(&mut self, kind: &str, requester: &[u8; 32], nonce: &[u8], now_ms: u64) -> bool {
        self.admitted.retain(|_, expiry| *expiry > now_ms);
        let mut key = kind.as_bytes().to_vec();
        key.push(b':');
        key.extend_from_slice(requester);
        key.extend_from_slice(nonce);
        if self.admitted.contains_key(&key)
            || self.admitted.len() >= MAX_REPLAY_ENTRIES
            || !self.per_requester.try_acquire(*requester, now_ms)
        {
            return false;
        }
        self.admitted
            .insert(key, now_ms + (2 * MAX_TIMESTAMP_SKEW_SEC as u64 + 1) * 1000);
        true
    }

    /// A payload delivered by the transport from the authenticated peer `source`. `now_ms` is
    /// monotonic milliseconds and `wall_sec` Unix seconds. Answers and forwards are queued for
    /// [`Service::take_outbound`]; results of this node's own requests for
    /// [`Service::take_events`]. Always returns true: whether or not the payload made sense it was
    /// consumed (the transport acknowledges it either way, as Java's listener does).
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// assert!(s.on_message(&[2; 32], b"not an envelope", 0, 0));
    /// assert!(s.take_outbound().is_empty());
    /// ```
    pub fn on_message(
        &mut self,
        source: &[u8; 32],
        payload: &[u8],
        now_ms: u64,
        wall_sec: i64,
    ) -> bool {
        if payload.len() > MAX_REQUEST_BYTES.max(MAX_STREAM_BYTES) {
            return true;
        }
        let Ok(view) = mesh::MeshView::decode(payload) else {
            return true;
        };
        let (protocol, body) = (mesh::effective(view.protocol_id()), view.payload());
        self.directory.mark_contact(source, now_ms);
        match protocol {
            mesh::INDEX_DIGEST => self.directory.set_index_digest(source, body, now_ms),
            mesh::CLUSTER_DIGEST => self.directory.set_cluster_digest(source, body, now_ms),
            mesh::NODE_META => {
                if let Some(c) = node_meta::decode(body) {
                    self.directory.apply_peer_meta(source, c, now_ms);
                }
            }
            mesh::SEARCH => self.on_search_payload(source, body, now_ms, wall_sec),
            mesh::CATALOG => self.on_catalog_payload(source, body, now_ms, wall_sec),
            mesh::METADATA => self.on_metadata_payload(source, body, now_ms, wall_sec),
            _ => {}
        }
        true
    }

    /// A SEARCH payload is a request (answer it) or a response to ours (collect it).
    fn on_search_payload(&mut self, source: &[u8; 32], body: &[u8], now_ms: u64, wall_sec: i64) {
        if body.len() > MAX_REQUEST_BYTES {
            self.on_search_response(body, now_ms, wall_sec);
            return;
        }
        if let Some(request) = SearchRequest::from_json(body) {
            self.on_search_request(source, request, now_ms, wall_sec);
        } else {
            self.on_search_response(body, now_ms, wall_sec);
        }
    }

    /// Answer a search request, then forward it.
    fn on_search_request(
        &mut self,
        source: &[u8; 32],
        request: SearchRequest,
        now_ms: u64,
        wall_sec: i64,
    ) {
        if request.ttl <= 0 || self.directory.is_spam(&request.requester) {
            return;
        }
        let own = *self.identity.public();
        if request.is_loop(&own)
            || !within_skew(wall_sec, request.timestamp)
            || !self.search_ingress.try_acquire(0, now_ms)
            || !request.verify()
        {
            return;
        }
        self.replay.retain(|_, a| a.expires_ms > now_ms);
        let mut key = request.requester.to_vec();
        key.extend_from_slice(&request.nonce);
        if self.replay.contains_key(&key)
            || self.replay.len() >= MAX_REPLAY_ENTRIES
            || !self.search_rate.try_acquire(request.requester, now_ms)
        {
            return;
        }
        self.replay.insert(
            key.clone(),
            Admitted {
                expires_ms: now_ms + (2 * MAX_TIMESTAMP_SKEW_SEC as u64 + 1) * 1000,
                ready: false,
                forwarded: false,
            },
        );
        let limit = request.limit.clamp(1, super::search::MAX_LIMIT) as usize;
        let found = self.index.search(
            &request.keywords,
            limit.saturating_mul(4).max(limit).min(200),
        );
        let rows: Vec<Row> = found
            .into_iter()
            .filter(|t| self.index.is_publicly_shared(&t.info_hash))
            .map(|t| Row {
                info_hash: t.info_hash,
                name: t.name,
                size_bytes: t.size_bytes,
                file_count: t.file_count,
                publisher: t.publisher,
                publisher_node_id: t.publisher_node_id,
                matched_file: t.matched_file,
                seeder_endpoints: self.config.seeder_endpoints.clone(),
                public_catalog: self.config.public_catalog,
            })
            .filter(Row::is_valid)
            .take(limit)
            .collect();
        if let Some(a) = self.replay.get_mut(&key) {
            a.ready = true;
        }
        // Only a direct single-hop answer can close the requester's wait. Java starts the path with
        // the requester's own key.
        let direct = request.ttl == 1 && request.path.iter().all(|hop| *hop == request.requester);
        if !rows.is_empty() || (direct && !self.config.suppress_empty_answers) {
            for chunk in SearchResponse::stream(&self.identity, &request.nonce, wall_sec, rows) {
                let json = chunk.to_json();
                if !self.send(request.requester, mesh::SEARCH, json.as_bytes(), now_ms) {
                    break;
                }
            }
        }
        if request.ttl > 1 && self.config.forwarding_enabled {
            let claimed = self
                .replay
                .get_mut(&key)
                .is_some_and(|a| a.ready && !std::mem::replace(&mut a.forwarded, true));
            if claimed {
                self.forward(source, &request, now_ms);
            }
        }
    }

    /// Pass a search on to peers likely to hold a match, then relays, then anyone
    /// (`IncomingSearchRequestHandler.forwardRequest`).
    fn forward(&mut self, source: &[u8; 32], request: &SearchRequest, now_ms: u64) {
        let own = *self.identity.public();
        let new_ttl = clamp_remaining_ttl(request.path.len() as i32, request.ttl - 1);
        if new_ttl <= 0 || request.is_loop(&own) {
            return;
        }
        let m = self.config.max_forward_targets;
        let mut exclude: HashSet<[u8; 32]> = request.path.iter().copied().collect();
        exclude.extend([*source, request.requester, own]);
        let query = QueryHashes::new(&tokenize(&request.keywords));
        let holder_budget = (m / 4).max(1).min(m);
        let mut sampled = self
            .directory
            .holders_for_query(&query, holder_budget, &exclude, now_ms);
        exclude.extend(sampled.iter().copied());
        if sampled.len() < m {
            let want = m - sampled.len();
            let mut rng = self.next_random();
            let mut draw = move || {
                rng ^= rng >> 12;
                rng ^= rng << 25;
                rng ^= rng >> 27;
                rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
            };
            let relays = self.directory.sample_verified(
                want.max(want * 4),
                &exclude,
                caps::RELAY,
                now_ms,
                &mut draw,
            );
            for relay in relays {
                if sampled.len() >= m {
                    break;
                }
                if !self.directory.cluster_allows_query(&relay, &query) {
                    continue;
                }
                exclude.insert(relay);
                sampled.push(relay);
            }
            if sampled.len() < m {
                let rest = self.directory.sample_verified(
                    m - sampled.len(),
                    &exclude,
                    caps::NONE,
                    now_ms,
                    &mut draw,
                );
                sampled.extend(rest);
            }
            self.rng = rng.max(1);
        }
        let Some(next) = request.with_next_hop(&own, new_ttl) else {
            return;
        };
        let json = next.to_json();
        for peer in sampled.into_iter().take(m) {
            self.send(peer, mesh::SEARCH, json.as_bytes(), now_ms);
        }
    }

    /// A catalog payload is a browse request (serve it) or a page for one of ours.
    fn on_catalog_payload(&mut self, source: &[u8; 32], body: &[u8], now_ms: u64, wall_sec: i64) {
        if body.len() <= MAX_REQUEST_BYTES {
            if let Some(request) = BrowseRequest::from_json(body) {
                self.on_browse_request(&request, now_ms, wall_sec);
                return;
            }
        }
        self.on_catalog_page(source, body, now_ms);
    }

    /// Serve this node's catalog to a peer that asked for it.
    fn on_browse_request(&mut self, request: &BrowseRequest, now_ms: u64, wall_sec: i64) {
        if !self.config.public_catalog
            || request.target != *self.identity.public()
            || request.nonce.len() != 32
            || !within_skew(wall_sec, request.timestamp)
            || !self.request_ingress.try_acquire(0, now_ms)
            || !request.verify()
            || !self.admit("browse", &request.requester, &request.nonce, now_ms)
        {
            return;
        }
        let entries: Vec<Entry> = self
            .index
            .list_all()
            .into_iter()
            .filter(|t| self.index.is_publicly_shared(&t.info_hash))
            .take(super::search::MAX_LIMIT as usize)
            .map(|t| Entry {
                info_hash_hex: super::hex(&t.info_hash),
                name: catalog::catalog_name(&t.name),
                size_bytes: t.size_bytes,
                file_count: t.file_count,
            })
            .collect();
        for page in catalog::build_pages(&self.identity, wall_sec, &entries, &request.nonce) {
            if !self.send(request.requester, mesh::CATALOG, page.as_bytes(), now_ms) {
                break;
            }
        }
    }

    /// Fold a catalog page into the browse it answers.
    fn on_catalog_page(&mut self, _source: &[u8; 32], body: &[u8], now_ms: u64) {
        self.browses.retain(|_, b| b.expires_ms > now_ms);
        let targets: Vec<[u8; 32]> = self.browses.keys().copied().collect();
        for target in targets {
            let Some(pending) = self.browses.get_mut(&target) else {
                continue;
            };
            let Some(page) = catalog::decode_and_verify_page(body, &pending.nonces, &target) else {
                continue;
            };
            match pending.expected {
                None => pending.expected = Some(page.pages),
                Some(n) if n != page.pages => return,
                Some(_) => {}
            }
            pending.pages.entry(page.page).or_insert(page.entries);
            if pending.pages.len() as i32 == pending.expected.unwrap_or(i32::MAX) {
                let mut seen = HashSet::new();
                let entries = catalog::merge(&pending.pages)
                    .into_iter()
                    .filter(|e| seen.insert(e.info_hash_hex.clone()))
                    .collect();
                self.browses.remove(&target);
                self.push_event(Event::Catalog {
                    peer: target,
                    entries,
                });
            }
            return;
        }
    }

    /// A METADATA payload is a request (serve it) or a chunk for one of ours.
    fn on_metadata_payload(&mut self, source: &[u8; 32], body: &[u8], now_ms: u64, wall_sec: i64) {
        if body.len() <= MAX_REQUEST_BYTES {
            if let Some(request) = MetadataRequest::from_json(body) {
                self.on_metadata_request(&request, now_ms, wall_sec);
                return;
            }
        }
        self.on_metadata_chunk(source, body, now_ms);
    }

    /// Serve a torrent's metadata, chunk by chunk, skipping chunks the requester has.
    fn on_metadata_request(&mut self, request: &MetadataRequest, now_ms: u64, wall_sec: i64) {
        if request.nonce.len() != 32
            || !within_skew(wall_sec, request.timestamp)
            || !self.request_ingress.try_acquire(0, now_ms)
            || !request.verify()
            || !self.admit("metadata", &request.requester, &request.nonce, now_ms)
        {
            return;
        }
        let target = request.requester;
        let ih = request.info_hash;
        let error = |s: &mut Self, code: &str| {
            let chunk =
                MetadataChunk::error(&s.identity, request.nonce.clone(), ih, wall_sec, code);
            s.send(target, mesh::METADATA, chunk.to_json().as_bytes(), now_ms);
        };
        if !self.index.is_publicly_shared(&ih) {
            self.torrent_cache.remove(&ih);
            error(self, metadata::ERR_NOT_FOUND);
            return;
        }
        self.torrent_cache.retain(|_, c| c.expires_ms > now_ms);
        if !self.torrent_cache.contains_key(&ih) {
            if !self.metadata_work.try_acquire_n(
                0,
                u32::try_from(metadata::MAX_TORRENT_BYTES).unwrap_or(u32::MAX),
                now_ms,
            ) {
                return;
            }
            let Some(bytes) = self.index.torrent_bytes(&ih) else {
                error(self, metadata::ERR_NOT_FOUND);
                return;
            };
            if bytes.len() > metadata::MAX_TORRENT_BYTES {
                error(self, metadata::ERR_TOO_LARGE);
                return;
            }
            let Some(unsigned) = metadata::build_chunks(&request.nonce, &ih, wall_sec, &bytes)
            else {
                error(self, metadata::ERR_NOT_FOUND);
                return;
            };
            if self.torrent_cache.len() >= TORRENT_CACHE_ENTRIES {
                if let Some(oldest) = self
                    .torrent_cache
                    .iter()
                    .min_by_key(|(_, c)| c.expires_ms)
                    .map(|(k, _)| *k)
                {
                    self.torrent_cache.remove(&oldest);
                }
            }
            self.torrent_cache.insert(
                ih,
                CachedTorrent {
                    chunks: metadata::sign_chunks(&self.identity, unsigned),
                    expires_ms: now_ms + TORRENT_CACHE_TTL_MS,
                },
            );
        }
        let chunks: Vec<MetadataChunk> = self
            .torrent_cache
            .get(&ih)
            .map(|c| c.chunks.clone())
            .unwrap_or_default();
        for chunk in chunks {
            if request.has_chunk(chunk.chunk_index as usize) {
                continue;
            }
            let Some(stamped) = chunk.with_nonce_timestamp(request.nonce.clone(), wall_sec) else {
                continue;
            };
            if !self.send(target, mesh::METADATA, stamped.to_json().as_bytes(), now_ms) {
                return;
            }
        }
    }

    /// Fold a metadata chunk into the fetch it answers.
    fn on_metadata_chunk(&mut self, _source: &[u8; 32], body: &[u8], now_ms: u64) {
        let Some(chunk) = MetadataChunk::from_json(body) else {
            return;
        };
        self.fetches.retain(|_, f| f.expires_ms > now_ms);
        let key = self
            .fetches
            .iter()
            .find(|((holder, ih), f)| {
                *ih == chunk.info_hash && f.nonces.contains(&chunk.nonce) && chunk.verify(holder)
            })
            .map(|(k, _)| *k);
        let Some(key) = key else { return };
        let Some(fetch) = self.fetches.get_mut(&key) else {
            return;
        };
        if let Some(code) = chunk.error.clone() {
            self.fetches.remove(&key);
            self.push_event(Event::TorrentRefused {
                holder: key.0,
                info_hash: key.1,
                code,
            });
            return;
        }
        // A re-request's answer is the same signed content under a newer nonce: restamp it so that
        // assembly sees one nonce.
        let first_nonce = fetch.nonces[0].clone();
        let Some(chunk) = chunk.with_nonce_timestamp(first_nonce, chunk.timestamp) else {
            return;
        };
        let final_index = fetch
            .chunks
            .values()
            .find(|c| c.final_chunk)
            .map(|c| c.chunk_index);
        let conflict = match fetch.chunks.get(&chunk.chunk_index) {
            Some(prior) => {
                if prior.canonical_bytes() == chunk.canonical_bytes() && prior.data == chunk.data {
                    return;
                }
                true
            }
            None => {
                fetch
                    .chunks
                    .values()
                    .any(|c| c.payload_digest != chunk.payload_digest)
                    || final_index.is_some_and(|f| {
                        chunk.chunk_index > f || (chunk.final_chunk && chunk.chunk_index != f)
                    })
                    || (chunk.final_chunk && fetch.chunks.keys().any(|&i| i > chunk.chunk_index))
            }
        };
        if conflict {
            self.fetches.remove(&key);
            self.push_event(Event::TorrentFailed {
                holder: key.0,
                info_hash: key.1,
            });
            return;
        }
        fetch.chunks.insert(chunk.chunk_index, chunk);
        let list: Vec<MetadataChunk> = fetch.chunks.values().cloned().collect();
        if let Some(bytes) = metadata::assemble(&list) {
            self.fetches.remove(&key);
            self.push_event(Event::Torrent {
                holder: key.0,
                info_hash: key.1,
                bytes,
            });
        }
    }

    /// Collect an answer to one of this node's searches.
    fn on_search_response(&mut self, body: &[u8], now_ms: u64, wall_sec: i64) {
        let Some(response) = SearchResponse::from_json(body) else {
            return;
        };
        let Ok(nonce) = <[u8; 32]>::try_from(response.nonce.as_slice()) else {
            return;
        };
        // Anyone can send a response: one for no live search stops at this walk.
        let Some(id) = self
            .searches
            .iter()
            .find(|(_, s)| s.expires_ms > now_ms && s.asked.contains_key(&nonce))
            .map(|(&id, _)| id)
        else {
            return;
        };
        self.searches.retain(|_, s| s.expires_ms > now_ms);
        let held: usize = self.searches.values().map(|s| s.bytes).sum();
        let Some(pending) = self.searches.get_mut(&id) else {
            return;
        };
        if !within_skew(wall_sec, response.timestamp) {
            return;
        }
        let Some((asked, request)) = pending.asked.get(&nonce) else {
            return;
        };
        // Two signature checks at most: the peer asked, then (for a forwarded answer) the one
        // publisher all the rows name. The mesh source is not used: for a relayed message it is
        // the forwarder's key, not the signer's.
        let publisher = common_publisher(&response.rows).filter(|p| p != asked);
        let holder = [Some(*asked), publisher]
            .into_iter()
            .flatten()
            .find(|h| response.verify_for(request, h, wall_sec));
        let Some(holder) = holder else { return };
        let limit = request.limit.clamp(1, 100) as usize;
        self.directory.mark_contact(&holder, now_ms);
        let key = (nonce, holder);
        let room = MAX_SEARCH_BYTES.saturating_sub(pending.bytes);
        // Refused before a collector exists, so a response with no room takes no holder slot.
        if body.len() > room.min(MAX_HELD_SEARCH_BYTES.saturating_sub(held)) {
            return;
        }
        if !pending.holders.contains_key(&key) {
            if pending.holders.len() >= MAX_HOLDERS {
                return;
            }
            let Some(c) = Collector::new(limit, room.min(MAX_STREAM_BYTES)) else {
                return;
            };
            pending.holders.insert(key, c);
        }
        let Some(collector) = pending.holders.get_mut(&key) else {
            return;
        };
        let (was_complete, before) = (collector.is_complete(), collector.byte_count());
        // A stream that breaks a rule stays in its slot, refused for good, as in Java.
        if !collector.add(&response, body.len()) {
            return;
        }
        // A repeated chunk stores nothing and is not charged.
        pending.bytes += collector.byte_count() - before;
        if was_complete || !collector.is_complete() {
            return;
        }
        let rows: Vec<Row> = collector
            .responses()
            .iter()
            .flat_map(|r| r.rows.iter().cloned())
            .collect();
        self.push_event(Event::SearchResults {
            nonce: id,
            responder: holder,
            rows,
        });
    }

    /// Search `targets`: sign a request for each and queue it. Answers arrive as
    /// [`Event::SearchResults`] until `timeout_ms` has passed, one per holder and request, carrying
    /// the returned nonce. Returns `None` when the keywords, limit or ttl are invalid.
    ///
    /// Each target gets its own request nonce (the first target's is the one returned), as Java
    /// signs one request per peer. A holder reached through two targets may therefore answer
    /// twice. An answer counts when the target asked signed it, or when every row names one
    /// publisher and that publisher signed it (a forwarded answer). The answers of one search hold
    /// at most [`MAX_SEARCH_BYTES`] and [`MAX_HOLDERS`] holders, and all pending searches together
    /// at most [`MAX_HELD_SEARCH_BYTES`]; what is over is dropped.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// let nonce = s.search("ubuntu", 25, 2, &[[2; 32], [3; 32]], 0, 100, 10_000).unwrap();
    /// assert_eq!(s.take_outbound().len(), 2);
    /// assert_eq!(nonce.len(), 32);
    /// assert!(s.search("ubuntu", 0, 2, &[[2; 32]], 0, 100, 10_000).is_none());
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn search(
        &mut self,
        keywords: &str,
        limit: i32,
        ttl: i32,
        targets: &[[u8; 32]],
        now_ms: u64,
        wall_sec: i64,
        timeout_ms: u64,
    ) -> Option<[u8; 32]> {
        if !(1..=super::search::MAX_LIMIT).contains(&limit)
            || !(0..=8).contains(&ttl)
            || keywords.len() > 1024
        {
            return None;
        }
        let id = self.random_nonce();
        let mut asked = HashMap::new();
        let mut seen = HashSet::new();
        for &target in targets.iter().filter(|t| seen.insert(**t)) {
            let nonce = if asked.is_empty() {
                id
            } else {
                self.random_nonce()
            };
            let request =
                SearchRequest::sign(&self.identity, keywords, limit, ttl, nonce, wall_sec);
            self.send_request(target, mesh::SEARCH, request.to_json().as_bytes());
            asked.insert(nonce, (target, request));
        }
        self.searches.insert(
            id,
            PendingSearch {
                asked,
                holders: HashMap::new(),
                bytes: 0,
                expires_ms: now_ms + timeout_ms,
            },
        );
        Some(id)
    }

    /// Bind each request nonce to the secret identity seed and this service run.
    fn random_nonce(&mut self) -> [u8; 32] {
        let counter = self.nonce_counter;
        self.nonce_counter = counter.wrapping_add(1);
        Sha256::new()
            .chain_update(b"icebridge/app/nonce/v1")
            .chain_update(self.identity.seed())
            .chain_update(self.nonce_seed.to_be_bytes())
            .chain_update(counter.to_be_bytes())
            .finalize()
            .into()
    }

    /// Ask `target` for its catalog. The answer arrives as [`Event::Catalog`] once every page has
    /// verified. A second call for the same target re-sends the request and keeps accepting pages
    /// bound to the earlier nonces.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// s.browse(&[2; 32], 0, 100, 10_000);
    /// assert_eq!(s.take_outbound().len(), 1);
    /// ```
    pub fn browse(&mut self, target: &[u8; 32], now_ms: u64, wall_sec: i64, timeout_ms: u64) {
        let nonce = self.random_nonce().to_vec();
        let request = BrowseRequest::sign(&self.identity, target, nonce.clone(), wall_sec);
        self.send_request(*target, mesh::CATALOG, request.to_json().as_bytes());
        let entry = self.browses.entry(*target).or_insert(PendingBrowse {
            nonces: Vec::new(),
            pages: BTreeMap::new(),
            expected: None,
            expires_ms: 0,
        });
        entry.nonces.push(nonce);
        entry.expires_ms = now_ms + timeout_ms;
    }

    /// Ask `holder` for the `.torrent` of `info_hash`. The answer arrives as [`Event::Torrent`] or
    /// [`Event::TorrentRefused`]. A second call re-sends the request with a bitmap of the chunks
    /// already received, and keeps accepting chunks bound to the earlier nonces.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// s.fetch_metadata(&[2; 32], &[3; 20], 0, 100, 10_000);
    /// s.fetch_metadata(&[2; 32], &[3; 20], 5, 100, 10_000); // a re-request
    /// assert_eq!(s.take_outbound().len(), 2);
    /// ```
    pub fn fetch_metadata(
        &mut self,
        holder: &[u8; 32],
        info_hash: &[u8; 20],
        now_ms: u64,
        wall_sec: i64,
        timeout_ms: u64,
    ) {
        let nonce = self.random_nonce().to_vec();
        let fetch = self
            .fetches
            .entry((*holder, *info_hash))
            .or_insert(PendingFetch {
                nonces: Vec::new(),
                chunks: BTreeMap::new(),
                expires_ms: 0,
            });
        fetch.nonces.push(nonce.clone());
        fetch.expires_ms = now_ms + timeout_ms;
        let have = (!fetch.chunks.is_empty()).then(|| {
            let top = fetch.chunks.keys().max().copied().unwrap_or(0) as usize;
            let mut bitmap = vec![0u8; top / 8 + 1];
            for &i in fetch.chunks.keys() {
                bitmap[i as usize / 8] |= 1 << (i % 8);
            }
            bitmap
        });
        let request = MetadataRequest::sign(&self.identity, *info_hash, nonce, wall_sec, have);
        self.send_request(*holder, mesh::METADATA, request.to_json().as_bytes());
    }

    /// Announce this node's keyword digest and capabilities to `peer` (`INDEX_DIGEST` and
    /// `NODE_META`), with a digest built from `texts`.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// s.announce(&[2; 32], 0b11, &["ubuntu desktop"]);
    /// assert_eq!(s.take_outbound().len(), 2);
    /// ```
    pub fn announce(&mut self, peer: &[u8; 32], capabilities: u64, texts: &[&str]) {
        let digest = IndexDigest::build(texts, super::digest::DEFAULT_BYTES);
        self.send_request(*peer, mesh::NODE_META, &node_meta::encode(capabilities));
        self.send_request(*peer, mesh::INDEX_DIGEST, &digest.to_bytes());
    }

    /// Announce the aggregate digest of the live leaves this node knows to `peer`
    /// (`CLUSTER_DIGEST`), for an ultrapeer that routes for a cluster.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// s.announce_cluster(&[2; 32], 0);
    /// assert_eq!(s.take_outbound().len(), 1);
    /// ```
    pub fn announce_cluster(&mut self, peer: &[u8; 32], now_ms: u64) {
        let leaves = self.directory.leaf_index_digests(now_ms);
        let cluster = IndexDigest::aggregate(&leaves);
        self.send_request(*peer, mesh::CLUSTER_DIGEST, &cluster.to_bytes());
    }

    /// Forget expired replay entries, cached torrents, pending requests and idle rate-limit
    /// buckets. Call now and then; nothing depends on it for correctness.
    ///
    /// ```
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let mut s = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
    /// s.search("x y z", 5, 1, &[[2; 32]], 0, 0, 100).unwrap();
    /// s.evict_idle(1_000_000);
    /// ```
    pub fn evict_idle(&mut self, now_ms: u64) {
        self.replay.retain(|_, a| a.expires_ms > now_ms);
        self.admitted.retain(|_, e| *e > now_ms);
        self.torrent_cache.retain(|_, c| c.expires_ms > now_ms);
        self.searches.retain(|_, s| s.expires_ms > now_ms);
        self.browses.retain(|_, b| b.expires_ms > now_ms);
        self.fetches.retain(|_, f| f.expires_ms > now_ms);
        self.per_requester.evict_idle(now_ms, 600_000);
        self.search_rate.evict_idle(now_ms, 600_000);
    }
}
