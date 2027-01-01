//! The rUDP node: sessions, handshakes, reliable delivery, fragmentation, path validation, relay
//! forwarding and admission control (`RudpSessionManager` in FrostWire), as a sans-IO state machine.
//!
//! Feed it datagrams with [`Node::on_datagram`] and time with [`Node::on_timeout`]; it answers by
//! calling the [`Host`]. Ask [`Node::next_deadline_ns`] when to call `on_timeout` next: there is no
//! polling, and a node with nothing to retransmit and no session to expire has no deadline.
//!
//! ```
//! use icebridge::host::Host;
//! use icebridge::identity::Identity;
//! use icebridge::node::{Config, Node};
//! use std::net::SocketAddr;
//!
//! struct Null;
//! impl Host for Null {
//!     fn now_ns(&self) -> u64 { 0 }
//!     fn wall_ms(&self) -> u64 { 0 }
//!     fn fill_random(&mut self, buf: &mut [u8]) { buf.fill(7) }
//!     fn transmit(&mut self, _to: SocketAddr, _datagram: &[u8]) {}
//!     fn on_message(&mut self, _source: &[u8; 32], _payload: &[u8]) -> bool { true }
//! }
//! let node = Node::new(Identity::from_seed(&[1; 32]), Config::default());
//! assert_eq!(node.session_count(), 0);
//! assert_eq!(node.next_deadline_ns(), None);
//! # let _ = Null;
//! ```

use crate::auth::{self, PacketMeta, SIGNATURE_LENGTH};
use crate::host::Host;
use crate::identity::{leading_zero_bits, node_id_of, Identity};
use crate::limiter::RateLimiter;
use crate::registry::PeerRegistry;
use crate::session::{Pending, Session, Totals, MAX_PENDING_PACKETS, MAX_RETAINED_BYTES};
use crate::wire::fragment::{Outcome, Reassembler, MAX_ASSEMBLED_SIZE};
use crate::wire::packet::{
    self, PacketType, PacketView, HEADER_SIZE, MAX_FRAGMENT_PAYLOAD, MAX_WIRE_PAYLOAD,
};
use crate::wire::relay::{self, RelayView};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

/// Unwrap an `Option`, or return `$ret` from the enclosing function. The lookups it guards are
/// repeated defensive reads of state that an earlier line of the same function has just checked.
macro_rules! some_or {
    ($e:expr) => {
        match $e {
            Some(v) => v,
            None => return,
        }
    };
    ($e:expr, $ret:expr) => {
        match $e {
            Some(v) => v,
            None => return $ret,
        }
    };
}

/// Retransmission base interval.
const RETRANSMIT_INTERVAL_MS: u64 = 500;
/// A packet or an unauthenticated session older than this is abandoned.
const RETRANSMIT_TIMEOUT_MS: u64 = 15_000;
/// An authenticated session silent for this long is dropped.
const SESSION_IDLE_MS: u64 = 120_000;
/// Registry liveness refresh cadence for a stable session, wall-clock milliseconds.
const REGISTRY_TOUCH_INTERVAL_MS: u64 = 30_000;
/// Allow for both session idle expiry and the delay between registry touches.
const PEER_TTL_MS: u64 = 300_000;
/// Minimum time between scans for silent peers.
const REGISTRY_SWEEP_INTERVAL_MS: u64 = 30_000;
/// Retransmissions before the association is abandoned.
const MAX_RETRIES: u32 = 5;
/// Packets in flight per session.
const SEND_WINDOW: usize = 32;
/// Sessions allowed from one /24 (IPv4) or /64 (IPv6).
const MAX_SESSIONS_PER_SUBNET: usize = 256;
/// Bytes retained across all sessions.
const MAX_PENDING_BYTES: u64 = 16 * 1024 * 1024;
/// Packets pending across all sessions.
const MAX_PENDING_PACKETS_GLOBAL: usize = 16_384;
/// Hard cap on sessions whatever the configuration says.
const MAX_GLOBAL_SESSIONS: usize = 4096;
/// Fragment header: group id, index, total.
const FRAG_HEADER_SIZE: usize = 12;
/// Largest hop budget a relay frame may carry.
pub const MAX_MESH_HOP_TTL: u8 = 6;
/// A path challenge must be answered within this time.
const PATH_CHALLENGE_NS: u64 = 5_000_000_000;
/// Unfinished inbound handshakes kept for one peer key. The oldest makes way for a new one, so a
/// replayed HELLO cannot hold the place a restarted peer needs.
const MAX_HANDSHAKES_PER_KEY: usize = 4;
/// How far a key that already has a session may go past the session cap and the subnet cap while
/// it replaces that session. At the limit the oldest unfinished inbound handshake is dropped.
const MAX_REPLACEMENT_OVERFLOW: usize = 32;
/// HELLO_ACKs one dial may have checked: a peer answers each of our few HELLOs once.
const MAX_ACKS_PER_DIAL: u8 = 16;
/// Peer limit per search or mesh hop for nodes that forward for others
/// (Java's FORWARDER and BOTH roles).
///
/// ```
/// use icebridge::node::{Config, FORWARDER_FANOUT};
/// use icebridge::registry::Role;
/// assert_eq!(Config::embedded(Role::Forwarder).mesh_fanout, FORWARDER_FANOUT);
/// ```
pub const FORWARDER_FANOUT: usize = 32;

/// Mesh forwarding fan-out.
const MESH_BROADCAST_FANOUT: usize = 6;

/// Node settings.
///
/// ```
/// use icebridge::node::Config;
/// let c = Config::default();
/// assert_eq!(c.identity_difficulty, 20); // FrostWire mints identities at 20 bits
/// assert_eq!(c.max_sessions, 1024);
/// ```
#[derive(Clone, Debug)]
pub struct Config {
    /// Leading zero bits of `SHA-1(pub)` a peer must show (FrostWire's mint is 20). 0 disables.
    pub identity_difficulty: u32,
    /// Most sessions (capped at 4096). A peer replacing its own session may pass it by 32 for the
    /// length of the handshake.
    pub max_sessions: usize,
    /// The UDP endpoint the driver bound, so the node recognises traffic addressed to itself.
    pub local_addr: Option<SocketAddr>,
    /// Hop budget for mesh floods.
    pub mesh_hop_ttl: u8,
    /// Maximum forwarders sampled for an unknown destination.
    pub mesh_fanout: usize,
    /// Most peers in the registry.
    pub max_peers: usize,
    /// Registrations per second per key.
    pub max_qps_per_key: f64,
    /// Global burst and packets per second allowed before signature verification (default 2000).
    /// Each session IP shares a burst of half that limit, refilling at a quarter of the limit
    /// per second. It can borrow while more than half the global burst remains. Unfinished
    /// handshakes have a separate share per IP. Bursts hold at least one packet.
    pub packet_rate_global: f64,
    /// Verify the signatures of a burst of datagrams together in [`Node::on_datagrams`]: about 2.5
    /// times less CPU per packet than one by one. Off by default (see [`crate::identity::verify_batch`]
    /// for the one semantic difference).
    pub batch_verify: bool,
    /// When to acknowledge received data. FrostWire acknowledges every packet; acknowledgements
    /// are cumulative, so batching them is wire-compatible and saves one signature per packet.
    pub ack_policy: AckPolicy,
}

/// When a node acknowledges data it has accepted. Each session counts from its first
/// unacknowledged packet. A duplicate gets an immediate reply. Sending data that carries
/// the latest acknowledgement also clears the wait.
/// Both delays are capped at 200 ms to leave time for network travel before peers retry at 500 ms.
///
/// ```
/// use icebridge::node::{AckPolicy, Config};
/// let relay = Config {
///     ack_policy: AckPolicy::RELAY,
///     ..Config::default()
/// };
/// assert_ne!(relay.ack_policy, AckPolicy::Immediate);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckPolicy {
    /// One signed DATA_ACK per accepted packet, as the Java node does.
    Immediate,
    /// Like [`Timed`](Self::Timed), but the UDP driver also flushes at the end of each receive burst.
    Delayed {
        /// Accepted packets that force an acknowledgement.
        every: u32,
        /// Maximum wait in milliseconds.
        max_delay_ms: u64,
    },
    /// Send one cumulative DATA_ACK when the count or time limit is reached, even across bursts.
    Timed {
        /// Accepted packets that force an acknowledgement.
        every: u32,
        /// Maximum wait in milliseconds.
        max_delay_ms: u64,
    },
}

impl AckPolicy {
    /// The standalone relay profile confirms eight packets at once or waits up to 100 ms.
    pub const RELAY: Self = Self::Timed {
        every: 8,
        max_delay_ms: 100,
    };

    /// Packet count and maximum delay for a session that can batch acknowledgements.
    fn limits(self) -> Option<(u32, u64)> {
        match self {
            Self::Immediate => None,
            Self::Delayed {
                every,
                max_delay_ms,
            }
            | Self::Timed {
                every,
                max_delay_ms,
            } => Some((every, max_delay_ms.min(200))),
        }
    }
}

impl Config {
    /// Desktop settings from IceBridgeConfig and IceBridgeTopology.applyForRole.
    ///
    /// ```
    /// use icebridge::{node::Config, registry::Role};
    /// assert_eq!(Config::embedded(Role::Both).mesh_fanout, 32);
    /// ```
    #[must_use]
    pub fn embedded(role: crate::registry::Role) -> Self {
        Self {
            mesh_fanout: match role {
                crate::registry::Role::Client => MESH_BROADCAST_FANOUT,
                crate::registry::Role::Both | crate::registry::Role::Forwarder => FORWARDER_FANOUT,
            },
            max_qps_per_key: 30.0,
            ..Self::default()
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            identity_difficulty: 20,
            max_sessions: 1024,
            local_addr: None,
            mesh_hop_ttl: 3,
            mesh_fanout: MESH_BROADCAST_FANOUT,
            max_peers: 10_000,
            max_qps_per_key: 50.0,
            packet_rate_global: 2000.0,
            batch_verify: false,
            ack_policy: AckPolicy::Immediate,
        }
    }
}

/// Counters, as `IceBridgeMetrics` keeps them.
///
/// ```
/// use icebridge::node::Metrics;
/// assert_eq!(Metrics::default().packets_in, 0);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    /// Datagrams accepted for processing.
    pub packets_in: u64,
    /// Bytes of those datagrams.
    pub bytes_in: u64,
    /// Datagrams sent.
    pub packets_out: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// HELLOs refused (rate limit, proof of work, table full).
    pub hello_rejected: u64,
    /// Relay frames acknowledged and dropped, because nobody could take them.
    pub relay_dropped: u64,
    /// Relay frames acknowledged without forwarding at the application's request.
    pub relay_filtered: u64,
}

/// State of a handshake started with [`Node::probe`].
///
/// ```
/// use icebridge::node::ProbeState;
/// assert_ne!(ProbeState::None, ProbeState::Pending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    /// No handshake exists.
    None,
    /// HELLO sent, not finished.
    Pending,
    /// The endpoint proved possession of this key.
    Established([u8; 32]),
}

/// A keyed hasher for tables whose keys a remote peer may choose: a per-node secret defeats
/// crafted collisions, and one multiply-fold per key is far cheaper than SipHash.
#[derive(Clone, Copy)]
struct SeededState(u64);

/// The hasher built by [`SeededState`].
struct SeededHasher(u64);

impl std::hash::BuildHasher for SeededState {
    type Hasher = SeededHasher;
    fn build_hasher(&self) -> SeededHasher {
        SeededHasher(self.0)
    }
}

impl std::hash::Hasher for SeededHasher {
    fn finish(&self) -> u64 {
        // Fold the high half in: multiplication leaves the low bits weak.
        self.0 ^ (self.0 >> 32)
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.write_u64(u64::from(b)));
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(29);
    }
}

/// Sessions keyed by connection id with the seeded hasher.
type SessionMap = HashMap<u64, Session, SeededState>;

/// Shared verification budget and the shares that protect it under load.
struct PacketBudget {
    /// All sessions together.
    global: RateLimiter<()>,
    /// A HELLO can claim another peer's IP until its handshake finishes.
    per_ip: RateLimiter<(IpAddr, bool)>,
    /// Borrow only above this balance.
    reserve: f64,
}

impl PacketBudget {
    /// Leave room for recently closed sessions until the limiter's idle sweep.
    fn new(rate: f64) -> Self {
        let reserve = rate / 2.0;
        Self {
            global: RateLimiter::new(rate.max(1.0), rate, 1, 60_000).preallocated(),
            per_ip: RateLimiter::new(
                reserve.max(1.0),
                rate / 4.0,
                4 * MAX_GLOBAL_SESSIONS,
                60_000,
            )
            .preallocated(),
            reserve,
        }
    }

    /// Charge the session address because the datagram source is still unverified.
    fn admit(&mut self, session: &Session, now_ms: u64) -> bool {
        let key = (session.remote_addr.ip(), session.authenticated);
        (self.per_ip.try_acquire(key, now_ms)
            || self
                .global
                .remaining(&(), now_ms)
                .is_none_or(|left| left > self.reserve))
            && self.global.try_acquire((), now_ms)
    }
}

/// The transport node.
///
/// ```
/// use icebridge::identity::Identity;
/// use icebridge::node::{Config, Node};
/// use icebridge::testing::RecordingHost;
/// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
/// let mut host = RecordingHost::default();
/// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
/// assert_eq!(node.session_count(), 0);
/// # let _ = (&mut host, peer);
/// ```
pub struct Node {
    /// Our identity.
    identity: Identity,
    /// Settings.
    cfg: Config,
    /// Known peers.
    registry: PeerRegistry,
    /// Monotonic time of the last registry scan.
    last_registry_sweep_ms: u64,
    /// Sessions by connection id.
    sessions: SessionMap,
    /// Session ids by remote address.
    by_addr: HashMap<SocketAddr, u64>,
    /// Last number given out by `next_order`.
    handshake_order: u64,
    /// Session ids by peer key.
    by_pub: HashMap<[u8; 32], Vec<u64>>,
    /// Fragment reassembly, keyed by (connection id, group id).
    reassembler: Reassembler<(u64, u32)>,
    /// Inbound HELLOs per source address.
    hello_per_ip: RateLimiter<IpAddr>,
    /// Inbound HELLOs overall.
    hello_in: RateLimiter<()>,
    /// Outbound HELLOs overall.
    hello_out: RateLimiter<()>,
    /// HELLO_ACKs answering our own dials, apart from what strangers can use up.
    hello_ack_in: RateLimiter<()>,
    /// Admission before signature verification.
    packet_budget: PacketBudget,
    /// Retained packets and bytes across sessions.
    totals: Totals,
    /// Session deadlines: (milliseconds, connection id).
    timers: BTreeSet<(u64, u64)>,
    /// Counters.
    metrics: Metrics,
    /// Shut down.
    closed: bool,
    /// Session cap in force.
    max_sessions: usize,
    /// One (deadline in ms, connection id) per waiting session. A fixed delay keeps these ordered.
    ack_pending: VecDeque<(u64, u64)>,
    /// Signed messages of the burst being batch-verified, back to back.
    batch_msgs: Vec<u8>,
    /// The candidates of that burst.
    batch_cands: Vec<Candidate>,
}

/// One received datagram of a burst for [`Node::on_datagrams`].
///
/// ```
/// use icebridge::node::Datagram;
/// let d = Datagram { from: "10.0.0.1:6889".parse().expect("addr"), data: b"bytes" };
/// assert_eq!(d.data.len(), 5);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    /// The sender's address.
    pub from: SocketAddr,
    /// The datagram's bytes.
    pub data: &'a [u8],
}

/// A protected packet of a burst whose signature is being verified in a batch.
struct Candidate {
    /// Index in the burst.
    index: usize,
    /// Connection id.
    cid: u64,
    /// The signed message's range in `batch_msgs`.
    msg: std::ops::Range<usize>,
    /// The signature.
    sig: [u8; 64],
    /// The peer and transcript the message was built for, to detect a session replaced meanwhile.
    peer: [u8; 32],
    /// The transcript.
    transcript: [u8; 32],
    /// Whether the signature verified.
    valid: bool,
}

/// A packet being processed, already authenticated where it needs to be.
#[derive(Clone, Copy)]
struct Pkt<'a> {
    /// Type.
    ty: PacketType,
    /// Connection id.
    cid: u64,
    /// Sequence number.
    seq: u32,
    /// Cumulative ack.
    ack: u32,
    /// Payload (signature already removed for protected packets).
    body: &'a [u8],
}

impl Node {
    /// Create a node. The session table is seeded from `identity`'s public key mixed with the
    /// address of a fresh allocation, so its hash order differs per process.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert_eq!(node.public().len(), 32);
    /// # let _ = (&mut host, peer);
    /// ```
    #[must_use]
    pub fn new(identity: Identity, cfg: Config) -> Self {
        let seed = {
            let mut s = 0u64;
            for chunk in identity.public().chunks(8) {
                let mut b = [0u8; 8];
                b.copy_from_slice(chunk);
                s ^= u64::from_le_bytes(b);
            }
            let probe = Box::new(0u8);
            s ^ (std::ptr::addr_of!(*probe) as usize as u64).rotate_left(17)
        };
        let max_sessions = cfg.max_sessions.min(MAX_GLOBAL_SESSIONS);
        let packet_rate = cfg.packet_rate_global;
        Self {
            registry: PeerRegistry::new(cfg.max_peers, cfg.max_qps_per_key),
            last_registry_sweep_ms: 0,
            identity,
            cfg,
            sessions: HashMap::with_hasher(SeededState(seed | 1)),
            by_addr: HashMap::new(),
            handshake_order: 0,
            by_pub: HashMap::new(),
            reassembler: Reassembler::new(),
            hello_per_ip: RateLimiter::new(10.0, 2.0, 4096, 60_000),
            hello_in: RateLimiter::new(200.0, 50.0, 1, 60_000),
            hello_out: RateLimiter::new(200.0, 50.0, 1, 60_000),
            hello_ack_in: RateLimiter::new(200.0, 50.0, 1, 60_000),
            packet_budget: PacketBudget::new(packet_rate),
            totals: Totals::default(),
            timers: BTreeSet::new(),
            metrics: Metrics::default(),
            closed: false,
            max_sessions,
            ack_pending: VecDeque::new(),
            batch_msgs: Vec::new(),
            batch_cands: Vec::new(),
        }
    }

    /// Our public key.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert_eq!(node.public(), Identity::from_seed(&[1; 32]).public());
    /// # let _ = (&mut host, peer);
    /// ```
    #[must_use]
    pub fn public(&self) -> &[u8; 32] {
        self.identity.public()
    }

    /// The peer registry.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert!(node.registry().is_empty());
    /// # let _ = (&mut host, peer);
    /// ```
    #[must_use]
    pub fn registry(&self) -> &PeerRegistry {
        &self.registry
    }

    /// The peer registry, mutable (registrations from the control surface or discovery).
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.registry_mut().learn_observed_endpoint([2; 32], "10.0.0.2", 6889, 0);
    /// assert_eq!(node.registry().len(), 1);
    /// # let _ = (&mut host, peer);
    /// ```
    pub fn registry_mut(&mut self) -> &mut PeerRegistry {
        &mut self.registry
    }

    /// Number of sessions.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.connect(&mut host, peer);
    /// assert_eq!(node.session_count(), 1);
    /// ```
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Packets queued for retransmission across all sessions (handshake packets included).
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// let node = Node::new(Identity::from_seed(&[1; 32]), Config::default());
    /// assert_eq!(node.pending_packets(), 0);
    /// ```
    #[must_use]
    pub fn pending_packets(&self) -> usize {
        self.totals.packets
    }

    /// Counters so far.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.connect(&mut host, peer);
    /// assert_eq!(node.metrics().packets_out, 1); // the HELLO
    /// ```
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        self.metrics
    }

    /// Cap sessions (at most 4096); ignores 0.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.set_max_sessions(1);
    /// assert!(node.connect(&mut host, peer).is_some());
    /// let other: std::net::SocketAddr = "10.1.0.9:6889".parse().expect("addr");
    /// assert!(node.connect(&mut host, other).is_none()); // table full
    /// # let _ = &mut host;
    /// ```
    pub fn set_max_sessions(&mut self, max: usize) {
        if max > 0 {
            self.max_sessions = max.min(MAX_GLOBAL_SESSIONS);
        }
    }

    /// Whether a session exists for the peer and has finished its handshake.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert!(!node.is_established(&[2; 32]));
    /// # let _ = (&mut host, peer);
    /// ```
    #[must_use]
    pub fn is_established(&self, peer: &[u8; 32]) -> bool {
        self.by_pub.get(peer).is_some_and(|ids| {
            ids.iter()
                .any(|id| self.sessions.get(id).is_some_and(|s| s.authenticated))
        })
    }

    /// The earliest time `on_timeout` has work to do, in monotonic nanoseconds, or `None` when
    /// nothing awaits an acknowledgement and no session can expire.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert_eq!(node.next_deadline_ns(), None);
    /// node.connect(&mut host, peer);
    /// assert!(node.next_deadline_ns().is_some()); // the HELLO awaits an answer
    /// ```
    #[must_use]
    pub fn next_deadline_ns(&self) -> Option<u64> {
        let timer = self.timers.first().map(|&(ms, _)| ms);
        match (timer, self.ack_pending.front().map(|&(ms, _)| ms)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
        .map(|ms| ms.saturating_mul(1_000_000))
    }

    // ---- sending -------------------------------------------------------------------------

    /// Send `payload` to the peer with key `target`: over a session when one exists, by dialing the
    /// registry address otherwise, else flooded through forwarders. True reserves bounded
    /// next-hop ownership; false means nothing was accepted.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// // Nobody is known to forward for [2; 32], so there is nowhere to send it.
    /// assert!(!node.deliver(&mut host, &[2; 32], b"hi"));
    /// # let _ = peer;
    /// ```
    pub fn deliver<H: Host>(&mut self, host: &mut H, target: &[u8; 32], payload: &[u8]) -> bool {
        if self.closed || !valid_payload(payload) {
            return false;
        }
        if target == self.identity.public() {
            let me = *self.identity.public();
            return host.on_message(&me, payload);
        }
        let record = self.registry.lookup(target).map(|r| r.socket_addr());
        if let Some(addr) = record {
            if let Some(a) = addr {
                if self.is_local_endpoint(&a) {
                    return self.deliver_local(host, target, &[0u8; 32], payload);
                }
            }
            if let Some(live) = self.find_session_by_pub(target) {
                if self.queue_data(host, live, payload) {
                    return true;
                }
            } else if let Some(a) = addr {
                if let Some(cid) = self.connect_session(host, a, Some(*target)) {
                    if self.queue_data(host, cid, payload) {
                        return true;
                    }
                }
            }
        }
        if payload.len() > relay::MAX_APP_PAYLOAD {
            return false;
        }
        let ttl = i32::from(self.cfg.mesh_hop_ttl);
        self.forward(host, target, payload, ttl, None)
    }

    /// Start (or reuse) a handshake with whatever is at `address`, pinning no identity. Returns
    /// the connection id, or `None` when no session could be created.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// let cid = node.connect(&mut host, peer);
    /// assert!(cid.is_some());
    /// assert_eq!(host.sent.len(), 1); // the HELLO, 22 + 168 bytes
    /// assert_eq!(host.sent[0].1.len(), 190);
    /// ```
    pub fn connect<H: Host>(&mut self, host: &mut H, address: SocketAddr) -> Option<u64> {
        let expected = self.registry.expected_peer(&address);
        self.connect_session(host, address, expected)
    }

    /// Identity discovery for an `ip:port` only known by address (DHT, LAN beacon, seed list).
    /// The first call opens a handshake; later calls report its state. `cancel` drops a handshake
    /// that never finished.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// use icebridge::node::ProbeState;
    /// assert_eq!(node.probe(&mut host, peer, false), ProbeState::Pending);
    /// assert_eq!(node.probe(&mut host, peer, true), ProbeState::None); // cancelled
    /// ```
    pub fn probe<H: Host>(
        &mut self,
        host: &mut H,
        address: SocketAddr,
        cancel: bool,
    ) -> ProbeState {
        if self.closed || !valid_address(&address) || self.is_local_endpoint(&address) {
            return ProbeState::None;
        }
        let existing = self.by_addr.get(&address).copied();
        let cid = if cancel {
            let cid = some_or!(existing, ProbeState::None);
            if !self.sessions.get(&cid).is_some_and(|s| s.authenticated) {
                self.drop_session(cid);
                return ProbeState::None;
            }
            cid
        } else if let Some(cid) = existing {
            cid
        } else {
            let expected = self.registry.expected_peer(&address);
            match self.connect_session(host, address, expected) {
                Some(cid) => cid,
                None => return ProbeState::None,
            }
        };
        let established = self
            .sessions
            .get(&cid)
            .and_then(|s| s.authenticated.then(|| s.remote_pub().copied()).flatten());
        match (self.sessions.contains_key(&cid), established) {
            (_, Some(key)) => ProbeState::Established(key),
            (true, None) => ProbeState::Pending,
            (false, None) => ProbeState::None,
        }
    }

    /// Send application bytes to `address` over a (possibly new) session.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert!(node.send_data(&mut host, peer, b"hello")); // dials, queues behind the handshake
    /// assert_eq!(host.sent.len(), 1); // only the HELLO yet
    /// ```
    pub fn send_data<H: Host>(
        &mut self,
        host: &mut H,
        address: SocketAddr,
        payload: &[u8],
    ) -> bool {
        if !valid_payload(payload) {
            return false;
        }
        let expected = self.registry.expected_peer(&address);
        match self.connect_session(host, address, expected) {
            Some(cid) => self.queue_data(host, cid, payload),
            None => false,
        }
    }

    /// Send a relay frame for `target` through the node at `address`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// assert!(node.send_relay(&mut host, peer, &[2; 32], b"hi", 3));
    /// assert!(!node.send_relay(&mut host, peer, &[2; 32], b"hi", 9)); // over the hop limit
    /// ```
    pub fn send_relay<H: Host>(
        &mut self,
        host: &mut H,
        address: SocketAddr,
        target: &[u8; 32],
        payload: &[u8],
        ttl: i32,
    ) -> bool {
        if !valid_payload(payload)
            || payload.len() > relay::MAX_APP_PAYLOAD
            || !(0..=i32::from(MAX_MESH_HOP_TTL)).contains(&ttl)
        {
            return false;
        }
        let mut frame = [0u8; relay::HEADER_LENGTH + relay::MAX_APP_PAYLOAD];
        let me = *self.identity.public();
        let Ok(n) = relay::encode(&mut frame, &me, target, ttl, payload) else {
            return false;
        };
        let expected = self.registry.expected_peer(&address);
        match self.connect_session(host, address, expected) {
            Some(cid) => self.queue_reliable(host, cid, PacketType::Relay, &frame[..n]),
            None => false,
        }
    }

    /// Drop every session and refuse further work.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.connect(&mut host, peer);
    /// node.shutdown();
    /// assert_eq!(node.session_count(), 0);
    /// ```
    pub fn shutdown(&mut self) {
        self.closed = true;
        let ids: Vec<u64> = self.sessions.keys().copied().collect();
        for id in ids {
            self.drop_session(id);
        }
    }

    // ---- sessions ------------------------------------------------------------------------

    /// Find or create the session to `address`, sending a HELLO when it is new.
    fn connect_session<H: Host>(
        &mut self,
        host: &mut H,
        address: SocketAddr,
        expected: Option<[u8; 32]>,
    ) -> Option<u64> {
        if self.closed || !valid_address(&address) {
            return None;
        }
        let mut existing = self.by_addr.get(&address).copied();
        if let Some(cid) = existing {
            let exhausted = self
                .sessions
                .get(&cid)
                .is_some_and(|s| !s.has_sequence_capacity(1) && s.pending_count() == 0);
            if exhausted {
                self.drop_session(cid);
                existing = None;
            }
        }
        if let Some(cid) = existing {
            let peer = self
                .sessions
                .get(&cid)
                .and_then(|s| s.remote_pub().copied());
            if let Some(e) = expected {
                if peer != Some(e) {
                    return None;
                }
            }
            return Some(cid);
        }
        let now_ms = host.now_ns() / 1_000_000;
        if !self.can_create(&address)
            || !self.can_queue(None, 1, 2 * (auth::HELLO_PAYLOAD_LENGTH as u64 + 128))
            || !self.hello_out.try_acquire((), now_ms)
        {
            return None;
        }
        let cid = loop {
            let c = host.random_u64();
            if c != 0 && c != u64::MAX && !self.sessions.contains_key(&c) {
                break c;
            }
        };
        let mut nonce = [0u8; 32];
        host.fill_random(&mut nonce);
        let hello = auth::build_hello(
            &self.identity,
            cid,
            expected.as_ref(),
            &nonce,
            host.wall_ms() / 1000,
        );
        let mut session = Session::new(cid, address, expected, true, now_ms);
        session.created_order = self.next_order();
        session.hello = Some(Box::new(hello));
        self.sessions.insert(cid, session);
        self.by_addr.insert(address, cid);
        if let Some(p) = expected {
            self.by_pub.entry(p).or_default().push(cid);
        }
        self.enqueue(host, cid, PacketType::Hello, 0, 0, &hello);
        self.flush(host, cid);
        self.reschedule(cid);
        Some(cid)
    }

    /// Remove a session and everything that points at it.
    fn drop_session(&mut self, cid: u64) {
        let Some(mut s) = self.sessions.remove(&cid) else {
            return;
        };
        if s.ack_unsent > 0 {
            self.cancel_ack(cid);
        }
        if let Some(d) = s.deadline_ms.take() {
            self.timers.remove(&(d, cid));
        }
        if let Some(p) = s.remote_pub() {
            if let Some(ids) = self.by_pub.get_mut(p) {
                ids.retain(|&i| i != cid);
                if ids.is_empty() {
                    self.by_pub.remove(p);
                }
            }
        }
        if self.by_addr.get(&s.remote_addr) == Some(&cid) {
            self.by_addr.remove(&s.remote_addr);
        }
        self.reassembler.remove_where(|k| k.0 == cid);
        s.clear(&mut self.totals);
    }

    /// Sessions bound to a peer key.
    fn sessions_for_pub(&self, peer: &[u8; 32]) -> Vec<u64> {
        self.by_pub.get(peer).cloned().unwrap_or_default()
    }

    /// The best session for a peer: authenticated beats unauthenticated, then most recent.
    fn find_session_by_pub(&self, peer: &[u8; 32]) -> Option<u64> {
        self.newest(self.by_pub.get(peer)?)
    }

    /// Pick the best session among `ids` to send on. An unfinished inbound handshake is never
    /// picked: it may be a replayed HELLO, and what is queued on it would be lost.
    fn newest(&self, ids: &[u64]) -> Option<u64> {
        let mut best: Option<&Session> = None;
        for id in ids {
            let Some(s) = self.sessions.get(id) else {
                continue;
            };
            if !s.authenticated && !s.initiator {
                continue;
            }
            let better = match best {
                None => true,
                Some(b) if s.authenticated != b.authenticated => s.authenticated,
                Some(b) => s.last_activity_ms() >= b.last_activity_ms(),
            };
            if better {
                best = Some(s);
            }
        }
        best.map(|s| s.cid)
    }

    /// Bind a session to a peer key and index it.
    fn bind_pub(&mut self, cid: u64, peer: &[u8; 32]) {
        if let Some(s) = self.sessions.get_mut(&cid) {
            if s.remote_pub().is_none() {
                s.set_remote_pub(peer);
                self.by_pub.entry(*peer).or_default().push(cid);
            }
        }
    }

    // ---- admission -----------------------------------------------------------------------
    /// Whether a new session fits (global and per-subnet limits).
    fn can_create(&self, address: &SocketAddr) -> bool {
        if self.sessions.len() >= self.max_sessions {
            return false;
        }
        self.within_subnet_limit(address, None)
    }

    /// Whether another session from this address's subnet is allowed.
    fn within_subnet_limit(&self, address: &SocketAddr, migrating: Option<u64>) -> bool {
        self.subnet_count(subnet_prefix(&address.ip()), migrating) < MAX_SESSIONS_PER_SUBNET
    }

    /// Sessions from one subnet, not counting `migrating`.
    fn subnet_count(&self, prefix: ([u8; 8], u8), migrating: Option<u64>) -> usize {
        self.sessions
            .values()
            .filter(|s| Some(s.cid) != migrating && subnet_prefix(&s.remote_addr.ip()) == prefix)
            .count()
    }

    /// Whether `count` packets of `bytes` retained bytes fit in the session and globally.
    fn can_queue(&self, cid: Option<u64>, count: usize, bytes: u64) -> bool {
        if self.closed {
            return false;
        }
        if let Some(s) = cid.and_then(|c| self.sessions.get(&c)) {
            if !s.has_sequence_capacity(count)
                || s.pending_count() + count > MAX_PENDING_PACKETS
                || s.retained_bytes() > MAX_RETAINED_BYTES.saturating_sub(bytes)
            {
                return false;
            }
        }
        self.totals.bytes <= MAX_PENDING_BYTES.saturating_sub(bytes)
            && self.totals.packets <= MAX_PENDING_PACKETS_GLOBAL.saturating_sub(count)
    }

    /// Hand a payload to a client at this node's own endpoint. Accepting it shows it is there.
    fn deliver_local<H: Host>(
        &mut self,
        host: &mut H,
        target: &[u8; 32],
        source: &[u8; 32],
        payload: &[u8],
    ) -> bool {
        let accepted = host.deliver_local(target, source, payload);
        if accepted {
            self.registry.keep(target, host.wall_ms());
        }
        accepted
    }

    /// Forget silent peers, at most every 30 s. A peer with a session stays, also when the wall
    /// clock jumps.
    fn sweep_registry<H: Host>(&mut self, host: &H) {
        let now_ms = host.now_ns() / 1_000_000;
        if now_ms.saturating_sub(self.last_registry_sweep_ms) < REGISTRY_SWEEP_INTERVAL_MS {
            return;
        }
        self.last_registry_sweep_ms = now_ms;
        let wall_ms = host.wall_ms();
        for s in self.sessions.values().filter(|s| s.authenticated) {
            if let Some(peer) = s.remote_pub() {
                self.registry.keep(peer, wall_ms);
            }
        }
        self.registry.evict_stale(wall_ms, PEER_TTL_MS);
    }

    /// Whether `address` is this node's own endpoint.
    fn is_local_endpoint(&self, address: &SocketAddr) -> bool {
        let local = some_or!(self.cfg.local_addr, false);
        local.port() == address.port()
            && (address.ip().is_loopback()
                || address.ip().is_unspecified()
                || address.ip() == local.ip())
    }

    /// Whether a peer's identity carries the required proof of work.
    fn accepts_identity(&mut self, peer: &[u8; 32]) -> bool {
        if leading_zero_bits(&node_id_of(peer)) >= self.cfg.identity_difficulty {
            return true;
        }
        self.metrics.hello_rejected += 1;
        false
    }

    /// Rate limits for an inbound HELLO. A source over its own quota is refused before it can
    /// take from the budget all sources share, and gets no bucket until that budget admits it.
    fn allow_hello(&mut self, sender: &SocketAddr, now_ms: u64) -> bool {
        let ip = sender.ip();
        let ok = self.hello_per_ip.has_token(&ip, now_ms)
            && self.hello_in.try_acquire((), now_ms)
            && self.hello_per_ip.try_acquire(ip, now_ms);
        if !ok {
            self.metrics.hello_rejected += 1;
        }
        ok
    }

    /// Admission for a HELLO_ACK: only the answer to a dial of ours still in progress, which is
    /// then charged to a budget of its own. Anything else costs no token.
    fn allow_hello_ack(&mut self, cid: u64, sender: &SocketAddr, now_ms: u64) -> bool {
        let Some(s) = self.sessions.get_mut(&cid) else {
            self.metrics.hello_rejected += 1;
            return false;
        };
        if !s.initiator || s.authenticated || s.remote_addr != *sender {
            return false;
        }
        // Not the per-source limit: strangers behind the same address, or spoofing a full table
        // of others, must not be able to refuse the answer we asked for.
        let ok = s.acks_heard < MAX_ACKS_PER_DIAL && self.hello_ack_in.try_acquire((), now_ms);
        s.acks_heard = s.acks_heard.saturating_add(1);
        if !ok {
            self.metrics.hello_rejected += 1;
        }
        ok
    }

    // ---- queueing and sending ------------------------------------------------------------

    /// Queue a packet for reliable delivery. The caller must have checked `can_queue`.
    fn enqueue<H: Host>(
        &mut self,
        host: &H,
        cid: u64,
        ty: PacketType,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> bool {
        let now_ms = host.now_ns() / 1_000_000;
        let s = some_or!(self.sessions.get_mut(&cid), false);
        s.add_pending(
            Pending {
                ty,
                sequence: seq,
                ack_through: ack,
                payload: payload.to_vec(),
                wire: Vec::new(),
                sent: false,
                first_sent_ms: now_ms,
                last_sent_ms: now_ms,
                retries: 0,
            },
            &mut self.totals,
        )
    }

    /// Queue application data, fragmenting above one fragment.
    fn queue_data<H: Host>(&mut self, host: &mut H, cid: u64, payload: &[u8]) -> bool {
        let count = payload.len().div_ceil(MAX_FRAGMENT_PAYLOAD);
        let bytes = 2
            * (payload.len() as u64
                + count as u64 * (HEADER_SIZE + FRAG_HEADER_SIZE + SIGNATURE_LENGTH) as u64);
        if !self.can_queue(Some(cid), count, bytes) {
            return false;
        }
        if count == 1 {
            let Some((seq, ack)) = self.take_seq(cid) else {
                return false;
            };
            self.enqueue(host, cid, PacketType::Data, seq, ack, payload);
        } else {
            // The group id is random: 32 bits from the host.
            let group = (host.random_u64() >> 32) as u32;
            for i in 0..count {
                let off = i * MAX_FRAGMENT_PAYLOAD;
                let len = MAX_FRAGMENT_PAYLOAD.min(payload.len() - off);
                let mut part = Vec::with_capacity(FRAG_HEADER_SIZE + len);
                part.extend_from_slice(&group.to_be_bytes());
                part.extend_from_slice(&(i as u32).to_be_bytes());
                part.extend_from_slice(&(count as u32).to_be_bytes());
                part.extend_from_slice(&payload[off..off + len]);
                let Some((seq, ack)) = self.take_seq(cid) else {
                    return false;
                };
                let ty = if i == count - 1 {
                    PacketType::DataEnd
                } else {
                    PacketType::DataFrag
                };
                self.enqueue(host, cid, ty, seq, ack, &part);
            }
        }
        self.flush(host, cid);
        self.reschedule(cid);
        true
    }

    /// Queue one reliable packet of a given type.
    fn queue_reliable<H: Host>(
        &mut self,
        host: &mut H,
        cid: u64,
        ty: PacketType,
        payload: &[u8],
    ) -> bool {
        if payload.len() + SIGNATURE_LENGTH > MAX_WIRE_PAYLOAD
            || !self.can_queue(
                Some(cid),
                1,
                2 * (payload.len() + HEADER_SIZE + SIGNATURE_LENGTH) as u64,
            )
        {
            return false;
        }
        let Some((seq, ack)) = self.take_seq(cid) else {
            return false;
        };
        self.enqueue(host, cid, ty, seq, ack, payload);
        self.flush(host, cid);
        self.reschedule(cid);
        true
    }

    /// The next sequence number and the current receive ack of a session.
    fn take_seq(&mut self, cid: u64) -> Option<(u32, u32)> {
        let s = self.sessions.get_mut(&cid)?;
        let seq = s.next_local_sequence()?;
        Some((seq, s.received_through_remote()))
    }

    /// Transmit what the window allows and the handshake state permits.
    fn flush<H: Host>(&mut self, host: &mut H, cid: u64) {
        let now_ms = host.now_ns() / 1_000_000;
        let s = some_or!(self.sessions.get_mut(&cid));
        let mut window = 0;
        let mut failed = false;
        let remote_addr = s.remote_addr;
        let authenticated = s.authenticated;
        let peer = s.remote_pub().copied();
        let transcript = s.transcript;
        let mut highest = 0u32;
        let mut any_sent = false;
        let received = s.received_through_remote();
        let mut carried_ack = false;
        for p in s.pending_mut() {
            if p.sequence != 0 && !authenticated {
                continue;
            }
            if window >= SEND_WINDOW {
                break;
            }
            window += 1;
            if p.sent {
                continue;
            }
            let mut wire = [0u8; HEADER_SIZE + MAX_WIRE_PAYLOAD];
            let Some(n) = seal(
                &self.identity,
                cid,
                p,
                peer.as_ref(),
                transcript.as_ref(),
                &mut wire,
            ) else {
                failed = true;
                break;
            };
            p.wire = wire[..n].to_vec();
            p.sent = true;
            p.last_sent_ms = now_ms;
            highest = highest.max(p.sequence);
            any_sent = true;
            self.metrics.packets_out += 1;
            self.metrics.bytes_out += n as u64;
            host.transmit(remote_addr, &p.wire);
            carried_ack |= p.ack_through == received;
        }
        if any_sent {
            s.mark_sent(highest);
        }
        if carried_ack && s.ack_unsent > 0 {
            s.ack_unsent = 0;
            self.cancel_ack(cid);
        }
        if failed {
            self.drop_session(cid);
        }
    }

    /// Sign and send one control packet outside the retransmission queue.
    fn send_protected<H: Host>(
        &mut self,
        host: &mut H,
        to: SocketAddr,
        meta: &PacketMeta,
        payload: &[u8],
    ) {
        let s = some_or!(self.sessions.get(&meta.cid));
        let (Some(peer), Some(t)) = (s.remote_pub(), s.transcript.as_ref()) else {
            return;
        };
        let mut body = [0u8; MAX_WIRE_PAYLOAD];
        let Ok(len) = auth::protect(&self.identity, peer, t, meta, payload, &mut body) else {
            return;
        };
        let mut wire = [0u8; HEADER_SIZE + MAX_WIRE_PAYLOAD];
        if let Ok(n) = packet::encode(
            &mut wire,
            meta.ty,
            meta.cid,
            meta.sequence,
            meta.ack_through,
            &body[..len],
        ) {
            self.write(host, to, &wire[..n]);
        }
    }

    /// Send an unsigned handshake packet.
    fn send_plain<H: Host>(
        &mut self,
        host: &mut H,
        to: SocketAddr,
        ty: PacketType,
        cid: u64,
        payload: &[u8],
    ) {
        let mut wire = [0u8; HEADER_SIZE + MAX_WIRE_PAYLOAD];
        if let Ok(n) = packet::encode(&mut wire, ty, cid, 0, 0, payload) {
            self.write(host, to, &wire[..n]);
        }
    }

    /// Transmit a datagram and count it.
    fn write<H: Host>(&mut self, host: &mut H, to: SocketAddr, datagram: &[u8]) {
        self.metrics.packets_out += 1;
        self.metrics.bytes_out += datagram.len() as u64;
        host.transmit(to, datagram);
    }

    // ---- receiving -----------------------------------------------------------------------

    /// Process one datagram received from `from`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.on_datagram(&mut host, peer, b"not a packet"); // dropped silently
    /// assert_eq!(node.metrics().packets_in, 0);
    /// ```
    pub fn on_datagram<H: Host>(&mut self, host: &mut H, from: SocketAddr, data: &[u8]) {
        let now_ms = host.now_ns() / 1_000_000;
        self.on_datagram_at(host, from, data, now_ms);
    }

    /// Use the same arrival time for the whole chunk so ACK deadlines stay in queue order.
    fn on_datagram_at<H: Host>(
        &mut self,
        host: &mut H,
        from: SocketAddr,
        data: &[u8],
        now_ms: u64,
    ) {
        if self.closed || !valid_address(&from) {
            return;
        }
        let Ok(view) = PacketView::decode(data) else {
            return;
        };
        self.metrics.packets_in += 1;
        self.metrics.bytes_in += data.len() as u64;
        let ty = view.packet_type();
        if matches!(ty, PacketType::HolePunch | PacketType::HolePunchResponse) {
            return;
        }
        let pkt = Pkt {
            ty,
            cid: view.connection_id(),
            seq: view.sequence(),
            ack: view.ack_through(),
            body: view.payload(),
        };
        if handshake_unsigned(ty) {
            if pkt.seq != 0 || pkt.ack != 0 {
                return;
            }
            if ty == PacketType::Hello {
                if self.allow_hello(&from, now_ms) {
                    self.handle_hello(host, pkt, from);
                }
            } else if self.allow_hello_ack(pkt.cid, &from, now_ms) {
                self.handle_hello_ack(host, pkt, from);
            }
            return;
        }
        // Cheap rejections first, the signature check last.
        let s = some_or!(self.sessions.get(&pkt.cid));
        if s.transcript.is_none() || !s.valid_ack(pkt.ack) {
            return;
        }
        if !self.packet_budget.admit(s, now_ms) {
            return;
        }
        let (Some(key), Some(peer), Some(t)) =
            (s.remote_key(), s.remote_pub(), s.transcript.as_ref())
        else {
            return;
        };
        let meta = PacketMeta {
            ty,
            cid: pkt.cid,
            sequence: pkt.seq,
            ack_through: pkt.ack,
        };
        let body = some_or!(auth::unprotect(
            key,
            peer,
            self.identity.public(),
            t,
            &meta,
            pkt.body
        ));
        let pkt = Pkt { body, ..pkt };
        self.handle_protected(host, pkt, from, now_ms);
    }

    /// A packet whose signature has been verified.
    fn handle_protected<H: Host>(
        &mut self,
        host: &mut H,
        pkt: Pkt<'_>,
        from: SocketAddr,
        now_ms: u64,
    ) {
        if matches!(pkt.ty, PacketType::HelloFinish | PacketType::HelloReady) {
            self.finish_handshake(host, pkt, from);
            return;
        }
        let s = some_or!(self.sessions.get(&pkt.cid));
        if !s.authenticated {
            return;
        }
        let peer = *s.remote_pub().unwrap_or(&[0; 32]);
        self.touch_registry_if_due(host, pkt.cid, &peer);
        if pkt.ty == PacketType::PathResponse {
            let ok = self.sessions.get(&pkt.cid).is_some_and(|s| {
                pkt.seq == 0
                    && pkt.ack == 0
                    && s.candidate == Some(from)
                    && s.path_challenge
                        .as_ref()
                        .is_some_and(|c| c[..] == *pkt.body)
                    && host.now_ns().saturating_sub(s.path_challenge_ns) < PATH_CHALLENGE_NS
            });
            if ok {
                self.rebind_address(host, pkt.cid, from);
                if let Some(s) = self.sessions.get_mut(&pkt.cid) {
                    s.candidate = None;
                    s.path_challenge = None;
                }
            }
            return;
        }
        let remote = self.sessions.get(&pkt.cid).map(|s| s.remote_addr);
        if remote != Some(from) {
            self.challenge_path(host, pkt.cid, from);
            return;
        }
        if pkt.ty == PacketType::PathChallenge {
            if pkt.seq == 0 && pkt.ack == 0 && pkt.body.len() == 32 {
                self.send_protected(
                    host,
                    from,
                    &PacketMeta {
                        ty: PacketType::PathResponse,
                        cid: pkt.cid,
                        sequence: 0,
                        ack_through: 0,
                    },
                    pkt.body,
                );
            }
            return;
        }
        if pkt.ty == PacketType::DataAck {
            let s = some_or!(self.sessions.get_mut(&pkt.cid));
            let previous = s.acked_through_local();
            if pkt.seq == 0 && pkt.body.is_empty() && s.ack_local(pkt.ack, &mut self.totals) {
                if pkt.ack > previous {
                    s.mark_activity(now_ms);
                }
                self.flush(host, pkt.cid);
                self.reschedule(pkt.cid);
            }
            return;
        }
        if pkt.seq == 0 {
            return;
        }
        let s = some_or!(self.sessions.get(&pkt.cid));
        let received = s.received_through_remote();
        if pkt.seq <= received {
            if s.ack_unsent > 0 {
                self.cancel_ack(pkt.cid);
            }
            self.send_ack(host, pkt.cid);
            return;
        }
        if pkt.seq != received.wrapping_add(1) {
            // Ahead of a gap: keep it (the peer's window bounds the buffer) and let the gap fill.
            // Nothing is acknowledged, so the acknowledgements stay what a go-back-N peer sends.
            if matches!(
                pkt.ty,
                PacketType::Data
                    | PacketType::DataFrag
                    | PacketType::DataEnd
                    | PacketType::Relay
                    | PacketType::RelayResponse
            ) {
                let s = some_or!(self.sessions.get_mut(&pkt.cid));
                s.buffer_ahead(pkt.ty, pkt.seq, pkt.ack, pkt.body);
            }
            return;
        }
        if !self.accept_in_order(host, &pkt, &peer, now_ms) {
            return;
        }
        // The gap this packet closed may release packets that arrived early.
        while let Some(next) = self
            .sessions
            .get_mut(&pkt.cid)
            .and_then(Session::take_next_buffered)
        {
            let early = Pkt {
                ty: next.ty,
                cid: pkt.cid,
                seq: next.sequence,
                ack: next.ack_through,
                body: &next.body,
            };
            if !self.accept_in_order(host, &early, &peer, now_ms) {
                if let Some(s) = self.sessions.get_mut(&pkt.cid) {
                    s.clear_buffered();
                }
                break;
            }
        }
        if self.cfg.ack_policy == AckPolicy::Immediate {
            self.send_ack(host, pkt.cid);
        }
        self.flush(host, pkt.cid);
        self.reschedule(pkt.cid);
    }

    /// Deliver the next in-order packet and advance the receive state. False when the packet was
    /// not accepted (invalid, or the application refused it): it is then not acknowledged.
    fn accept_in_order<H: Host>(
        &mut self,
        host: &mut H,
        pkt: &Pkt<'_>,
        peer: &[u8; 32],
        now_ms: u64,
    ) -> bool {
        let s = some_or!(self.sessions.get(&pkt.cid), false);
        if s.fragment_group.is_some()
            && !matches!(pkt.ty, PacketType::DataFrag | PacketType::DataEnd)
        {
            return false;
        }
        let accepted = match pkt.ty {
            PacketType::Data => valid_payload(pkt.body) && host.on_message(peer, pkt.body),
            PacketType::DataFrag | PacketType::DataEnd => {
                self.handle_fragment(host, *pkt, peer, now_ms)
            }
            PacketType::Relay => self.handle_relay(host, pkt.cid, pkt.body),
            PacketType::RelayResponse => {
                pkt.body.len() > 32
                    && pkt.body.len() - 32 <= relay::MAX_APP_PAYLOAD
                    && host.on_message(peer, &pkt.body[32..])
            }
            _ => false,
        };
        if accepted {
            let s = some_or!(self.sessions.get_mut(&pkt.cid), false);
            s.receive_remote(pkt.seq, now_ms);
            s.ack_local(pkt.ack, &mut self.totals);
            // Forwarding may itself have acknowledged earlier packets, so count only now.
            if let Some((every, max_delay_ms)) = self.cfg.ack_policy.limits() {
                s.ack_unsent += 1;
                if s.ack_unsent >= every || max_delay_ms == 0 {
                    if s.ack_unsent > 1 {
                        self.cancel_ack(pkt.cid);
                    }
                    self.send_ack(host, pkt.cid);
                } else if s.ack_unsent == 1 {
                    self.ack_pending.push_back((now_ms + max_delay_ms, pkt.cid));
                }
            }
        }
        accepted
    }

    /// Remove an early acknowledgement or a departing session. Normal expiry just pops the front.
    fn cancel_ack(&mut self, cid: u64) {
        if let Some(i) = self.ack_pending.iter().position(|&(_, id)| id == cid) {
            self.ack_pending.remove(i);
        }
    }

    /// Send the cumulative acknowledgement of a session now.
    fn send_ack<H: Host>(&mut self, host: &mut H, cid: u64) {
        let s = some_or!(self.sessions.get_mut(&cid));
        s.ack_unsent = 0;
        let (to, ack) = (s.remote_addr, s.received_through_remote());
        self.send_protected(
            host,
            to,
            &PacketMeta {
                ty: PacketType::DataAck,
                cid,
                sequence: 0,
                ack_through: ack,
            },
            &[],
        );
    }

    /// Send all waiting acknowledgements now. The UDP driver does this after each burst
    /// only for [`AckPolicy::Delayed`]. Otherwise [`Node::on_timeout`] sends just those due.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// node.flush_acks(&mut host); // nothing is waiting
    /// assert!(host.sent.is_empty());
    /// ```
    pub fn flush_acks<H: Host>(&mut self, host: &mut H) {
        self.flush_due_acks(host, u64::MAX);
    }

    /// Apply the UDP driver's burst boundary without shortening timed waits.
    pub(crate) fn end_burst<H: Host>(&mut self, host: &mut H) {
        if matches!(self.cfg.ack_policy, AckPolicy::Delayed { .. }) {
            self.flush_acks(host);
        }
    }

    /// Drain the queue through the given deadline.
    fn flush_due_acks<H: Host>(&mut self, host: &mut H, now_ms: u64) {
        while let Some(&(due, cid)) = self.ack_pending.front() {
            if due > now_ms {
                break;
            }
            self.ack_pending.pop_front();
            self.send_ack(host, cid);
        }
    }

    /// Refresh the registry entry of an active peer at most every 30 s.
    fn touch_registry_if_due<H: Host>(&mut self, host: &H, cid: u64, peer: &[u8; 32]) {
        let now = host.wall_ms();
        let s = some_or!(self.sessions.get_mut(&cid));
        if now.saturating_sub(s.last_registry_touch_ms) < REGISTRY_TOUCH_INTERVAL_MS {
            return;
        }
        s.last_registry_touch_ms = now;
        self.registry.touch(peer, now);
    }

    /// Process a HELLO (an inbound handshake).
    fn handle_hello<H: Host>(&mut self, host: &mut H, pkt: Pkt<'_>, from: SocketAddr) {
        let hello = pkt.body;
        if let Some(known) = self.sessions.get(&pkt.cid) {
            // A retransmitted HELLO for a session we already answered: repeat the ack.
            if !known.initiator
                && known.remote_addr == from
                && known.hello.as_deref().is_some_and(|h| h[..] == *hello)
            {
                if let Some(ack) = known.ack.as_deref().copied() {
                    self.send_plain(host, from, PacketType::HelloAck, pkt.cid, &ack);
                }
            }
            return;
        }
        let wall_secs = i64::try_from(host.wall_ms() / 1000).unwrap_or(i64::MAX);
        let me = *self.identity.public();
        if !auth::verify_hello_at(pkt.cid, hello, wall_secs) || !auth::intended_for(hello, &me) {
            return;
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&hello[..32]);
        if peer == me || !self.accepts_identity(&peer) {
            return;
        }
        let now_ms = host.now_ns() / 1_000_000;
        let outbound = self.by_addr.get(&from).copied();
        if let Some(o) = outbound.and_then(|c| self.sessions.get(&c)) {
            if o.remote_pub().is_some_and(|p| *p != peer) {
                return;
            }
        }
        // A dial of ours to this address that has not finished is a simultaneous open: the lower
        // key stays the initiator, unless its HELLO has gone unanswered.
        if let Some(o) = outbound.and_then(|c| self.sessions.get(&c)) {
            if !o.authenticated && !self.handshake_stalled(o) && me.as_slice() < peer.as_slice() {
                return;
            }
        }
        // Nothing is dropped or moved here: a HELLO can be replayed by anyone who was sent one,
        // so that waits until the new association authenticates (`supersede`).
        if !self.admit(&from, &peer) {
            self.metrics.hello_rejected += 1;
            return;
        }
        let mut nonce = [0u8; 32];
        host.fill_random(&mut nonce);
        let ack = some_or!(auth::build_ack(&self.identity, pkt.cid, hello, &nonce));
        let mut session = Session::new(pkt.cid, from, Some(peer), false, now_ms);
        session.created_order = self.next_order();
        let mut hello_box = Box::new([0u8; auth::HELLO_PAYLOAD_LENGTH]);
        hello_box.copy_from_slice(hello);
        session.transcript = Some(auth::transcript(hello, &ack));
        session.hello = Some(hello_box);
        session.ack = Some(Box::new(ack));
        // Not in `by_addr` until it authenticates: it must not capture data sent to this
        // address, nor stop a dial or another HELLO.
        self.sessions.insert(pkt.cid, session);
        self.by_pub.entry(peer).or_default().push(pkt.cid);
        self.send_plain(host, from, PacketType::HelloAck, pkt.cid, &ack);
        self.reschedule(pkt.cid);
    }

    /// Drop a session and return the messages it had not delivered.
    fn retire(&mut self, cid: u64) -> Vec<Vec<Pending>> {
        let s = some_or!(self.sessions.get_mut(&cid), Vec::new());
        let data = s.take_data(&mut self.totals);
        self.drop_session(cid);
        data
    }

    /// Make room for one more inbound handshake of `peer`, or refuse it.
    ///
    /// A new key must fit the session and subnet caps. A key that already has a session may pass
    /// them by [`MAX_REPLACEMENT_OVERFLOW`], so that a restarted peer can reconnect to a full
    /// table: there are never more than `max_sessions + 32` sessions, or 288 from one subnet.
    /// An unfinished inbound handshake never holds data, so dropping one loses nothing.
    fn admit(&mut self, from: &SocketAddr, peer: &[u8; 32]) -> bool {
        let known = self.by_pub.contains_key(peer);
        let mine = self.sessions_for_pub(peer);
        let waiting: Vec<u64> = mine.into_iter().filter(|&c| self.is_waiting(c)).collect();
        let excess = (waiting.len() + 1).saturating_sub(MAX_HANDSHAKES_PER_KEY);
        for c in waiting.into_iter().take(excess) {
            self.drop_session(c);
        }
        if self.can_create(from) {
            return true;
        }
        if !known {
            return false;
        }
        while self.sessions.len() >= self.max_sessions + MAX_REPLACEMENT_OVERFLOW {
            let oldest = some_or!(self.oldest_waiting(None), false);
            self.drop_session(oldest);
        }
        let prefix = subnet_prefix(&from.ip());
        while self.subnet_count(prefix, None) >= MAX_SESSIONS_PER_SUBNET + MAX_REPLACEMENT_OVERFLOW
        {
            let oldest = some_or!(self.oldest_waiting(Some(prefix)), false);
            self.drop_session(oldest);
        }
        true
    }

    /// Whether `cid` is an inbound handshake that has not finished.
    fn is_waiting(&self, cid: u64) -> bool {
        self.sessions
            .get(&cid)
            .is_some_and(|s| !s.authenticated && !s.initiator)
    }

    /// The oldest unfinished inbound handshake, from one subnet when `prefix` is given.
    fn oldest_waiting(&self, prefix: Option<([u8; 8], u8)>) -> Option<u64> {
        self.sessions
            .values()
            .filter(|s| !s.authenticated && !s.initiator)
            .filter(|s| prefix.is_none_or(|p| subnet_prefix(&s.remote_addr.ip()) == p))
            .min_by_key(|s| (s.created_ms, s.cid))
            .map(|s| s.cid)
    }

    /// Queue messages taken from replaced associations on `cid`, which has none of its own yet:
    /// oldest first, renumbered. Only whole messages: the first that does not fit ends the move,
    /// so the sequence numbers stay contiguous and no fragment group is cut.
    fn adopt(&mut self, cid: u64, mut messages: Vec<Vec<Pending>>) {
        messages.sort_by_key(|m| m.first().map(|p| p.first_sent_ms));
        for message in messages {
            let bytes = message
                .iter()
                .map(|p| Pending::retained_cost(p.payload.len()))
                .sum();
            if !self.can_queue(Some(cid), message.len(), bytes) {
                return;
            }
            let s = some_or!(self.sessions.get_mut(&cid));
            for p in message {
                let sequence = some_or!(s.next_local_sequence());
                let fresh = Pending {
                    sequence,
                    ack_through: 0,
                    wire: Vec::new(),
                    sent: false,
                    last_sent_ms: p.first_sent_ms,
                    retries: 0,
                    ..p
                };
                s.add_pending(fresh, &mut self.totals);
            }
        }
    }

    /// Whether the inbound handshake `cid` lost a simultaneous open: we hold the lower key and
    /// our own dial to this peer is already answered, or finished while the handshake was under
    /// way. The lower key's dial is the association both ends keep, so this one is not finished.
    /// The peer then never sends on it, and drops it when our HELLO_FINISH reaches it.
    fn crossed_our_dial(&self, cid: u64) -> bool {
        let s = some_or!(self.sessions.get(&cid), false);
        let peer = *some_or!(s.remote_pub(), false);
        *self.identity.public() < peer
            && self.sessions_for_pub(&peer).iter().any(|c| {
                self.sessions.get(c).is_some_and(|o| {
                    o.initiator
                        && o.ack.is_some()
                        && (!o.authenticated || o.authenticated_order > s.created_order)
                })
            })
    }

    /// The inbound handshake `cid` authenticated: its peer holds the private key and wants this
    /// association, so it replaces every other one with that key, and takes over their data.
    fn supersede(&mut self, cid: u64) {
        let s = some_or!(self.sessions.get(&cid));
        let (address, peer) = (s.remote_addr, s.remote_pub().copied());
        let peer = some_or!(peer);
        // A dial to this address by address alone is not yet indexed under the peer's key.
        let anonymous = self.by_addr.get(&address).copied().filter(|c| {
            self.sessions
                .get(c)
                .is_some_and(|o| o.remote_pub().is_none())
        });
        let old: Vec<u64> = self
            .sessions_for_pub(&peer)
            .into_iter()
            .chain(anonymous)
            .filter(|&c| c != cid)
            .collect();
        let moved = old.into_iter().flat_map(|c| self.retire(c)).collect();
        self.adopt(cid, moved);
        let taken = self
            .by_addr
            .get(&address)
            .and_then(|c| self.sessions.get(c))
            .is_some_and(|o| o.authenticated);
        if !taken {
            self.by_addr.insert(address, cid);
        }
    }

    /// Our dial `cid` authenticated: drop the handshakes its peer began before we dialed. A late or
    /// replayed HELLO_FINISH for one of them would otherwise replace this newer association. They
    /// hold no data. A handshake that began after our dial stays: the peer may have
    /// restarted.
    fn forget_older_handshakes(&mut self, cid: u64) {
        let dial = some_or!(self.sessions.get(&cid));
        let (dialed, peer) = (dial.created_order, dial.remote_pub().copied());
        for c in self.sessions_for_pub(&some_or!(peer)) {
            let older = self
                .sessions
                .get(&c)
                .is_some_and(|s| s.created_order < dialed);
            if older && self.is_waiting(c) {
                self.drop_session(c);
            }
        }
    }

    /// The next number in the order of handshake events: sessions created and authenticated.
    fn next_order(&mut self) -> u64 {
        self.handshake_order += 1;
        self.handshake_order
    }

    /// Whether our own HELLO was retransmitted and still unanswered.
    fn handshake_stalled(&self, s: &Session) -> bool {
        s.pending_with(0).is_some_and(|p| p.retries > 0)
    }

    /// Process a HELLO_ACK for a handshake we started.
    fn handle_hello_ack<H: Host>(&mut self, host: &mut H, pkt: Pkt<'_>, from: SocketAddr) {
        let ack = pkt.body;
        let s = some_or!(self.sessions.get(&pkt.cid));
        let hello = some_or!(s.hello.as_deref());
        if !s.initiator
            || s.remote_addr != from
            || s.authenticated
            || !auth::verify_ack(pkt.cid, hello, ack)
        {
            return;
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&ack[..32]);
        if s.remote_pub().is_some_and(|p| *p != peer) {
            return;
        }
        if !self.accepts_identity(&peer) {
            return;
        }
        let s = some_or!(self.sessions.get(&pkt.cid));
        if s.ack.as_deref().is_some_and(|a| a[..] != *ack) {
            return;
        }
        let transcript = s.hello.as_deref().map(|h| auth::transcript(h, ack));
        let finish_pending = s
            .pending_with(0)
            .is_some_and(|p| p.ty == PacketType::HelloFinish);
        self.bind_pub(pkt.cid, &peer);
        if let Some(s) = self.sessions.get_mut(&pkt.cid) {
            let mut ack_box = Box::new([0u8; auth::ACK_PAYLOAD_LENGTH]);
            ack_box.copy_from_slice(ack);
            s.ack = Some(ack_box);
            s.transcript = transcript;
        }
        if finish_pending {
            return;
        }
        if let Some(s) = self.sessions.get_mut(&pkt.cid) {
            s.remove_pending(0, &mut self.totals);
        }
        self.enqueue(host, pkt.cid, PacketType::HelloFinish, 0, 0, &[]);
        self.flush(host, pkt.cid);
        self.reschedule(pkt.cid);
    }

    /// Process HELLO_FINISH (responder) or HELLO_READY (initiator).
    fn finish_handshake<H: Host>(&mut self, host: &mut H, pkt: Pkt<'_>, from: SocketAddr) {
        let now_ms = host.now_ns() / 1_000_000;
        let s = some_or!(self.sessions.get(&pkt.cid));
        if s.remote_addr != from || pkt.seq != 0 || pkt.ack != 0 || !pkt.body.is_empty() {
            return;
        }
        let initiator = s.initiator;
        if pkt.ty == PacketType::HelloFinish && !initiator {
            let done = s.authenticated;
            if !done && self.crossed_our_dial(pkt.cid) {
                return;
            }
            if !done {
                let order = self.next_order();
                if let Some(s) = self.sessions.get_mut(&pkt.cid) {
                    s.authenticate(now_ms);
                    s.authenticated_order = order;
                }
                self.supersede(pkt.cid);
                self.learn_endpoint(host, pkt.cid);
            }
            self.send_protected(
                host,
                from,
                &PacketMeta {
                    ty: PacketType::HelloReady,
                    cid: pkt.cid,
                    sequence: 0,
                    ack_through: 0,
                },
                &[],
            );
            self.flush(host, pkt.cid);
            self.reschedule(pkt.cid);
        } else if pkt.ty == PacketType::HelloReady && initiator {
            if !s.authenticated {
                let order = self.next_order();
                if let Some(s) = self.sessions.get_mut(&pkt.cid) {
                    s.authenticate(now_ms);
                    s.authenticated_order = order;
                    s.remove_pending(0, &mut self.totals);
                }
                self.forget_older_handshakes(pkt.cid);
                self.learn_endpoint(host, pkt.cid);
            }
            self.flush(host, pkt.cid);
            self.reschedule(pkt.cid);
        }
    }

    /// Process a fragment; true when it was accepted (and so is acknowledged).
    fn handle_fragment<H: Host>(
        &mut self,
        host: &mut H,
        pkt: Pkt<'_>,
        peer: &[u8; 32],
        now_ms: u64,
    ) -> bool {
        let raw = pkt.body;
        if raw.len() <= FRAG_HEADER_SIZE {
            return false;
        }
        let group = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let index = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let total = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let s = some_or!(self.sessions.get(&pkt.cid), false);
        if s.fragment_group.is_some_and(|g| g != group) || index != s.next_fragment_index {
            return false;
        }
        let key = (pkt.cid, group);
        let out = self.reassembler.accept(
            key,
            index,
            total,
            pkt.ty == PacketType::DataEnd,
            &raw[FRAG_HEADER_SIZE..],
            host.now_ns(),
        );
        if out == Outcome::Rejected {
            return false;
        }
        let s = some_or!(self.sessions.get_mut(&pkt.cid), false);
        if s.fragment_group.is_none() {
            s.fragment_started_ms = now_ms;
        }
        s.fragment_group = Some(group);
        if out == Outcome::Retained {
            s.next_fragment_index += 1;
            return true;
        }
        let delivered = match self.reassembler.completed(&key) {
            Some(whole) => host.on_message(peer, whole),
            None => false,
        };
        if !delivered {
            return false;
        }
        self.reassembler.release(&key);
        if let Some(s) = self.sessions.get_mut(&pkt.cid) {
            s.fragment_group = None;
            s.next_fragment_index = 0;
        }
        true
    }

    /// Process a relay frame from the session `cid`.
    fn handle_relay<H: Host>(&mut self, host: &mut H, cid: u64, bytes: &[u8]) -> bool {
        let Ok(frame) = RelayView::decode(bytes) else {
            return false;
        };
        let sender = some_or!(
            self.sessions
                .get(&cid)
                .and_then(|s| s.remote_pub().copied()),
            false
        );
        let source = *frame.source_pub();
        if source != sender || frame.hop_ttl() > MAX_MESH_HOP_TTL {
            return false;
        }
        let target = *frame.target_pub();
        let app = frame.app_payload();
        if target == *self.identity.public() {
            return host.on_message(&sender, app);
        }
        if !host.should_relay(app) {
            self.metrics.relay_filtered += 1;
            return true;
        }
        if let Some(rec) = self.registry.lookup(&target) {
            let addr = rec.socket_addr();
            if addr.is_some_and(|a| self.is_local_endpoint(&a)) {
                return self.deliver_local(host, &target, &sender, app);
            }
            let next = match self.find_session_by_pub(&target) {
                Some(n) => Some(n),
                None => addr.and_then(|a| self.connect_session(host, a, Some(target))),
            };
            let next = some_or!(next, self.drop_relay());
            let mut resp = [0u8; 32 + relay::MAX_APP_PAYLOAD];
            resp[..32].copy_from_slice(&source);
            resp[32..32 + app.len()].copy_from_slice(app);
            if self.queue_reliable(
                host,
                next,
                PacketType::RelayResponse,
                &resp[..32 + app.len()],
            ) {
                return true;
            }
            // A peer that is there makes room as it acknowledges: let the sender try again.
            let peer_is_there = self.sessions.get(&next).is_some_and(|s| s.authenticated);
            return !(peer_is_there && self.can_queue(None, 1, 0)) && self.drop_relay();
        }
        let forwarded = frame.hop_ttl() > 0
            && self.forward(
                host,
                &target,
                app,
                i32::from(frame.hop_ttl()) - 1,
                Some(sender),
            );
        forwarded || self.drop_relay()
    }

    /// Accept a relay frame that has nowhere to go. Refusing it would bring it back up to five
    /// times, hold up everything the sender queued behind it, for whatever target, and then end
    /// the sender's session.
    fn drop_relay(&mut self) -> bool {
        self.metrics.relay_dropped += 1;
        true
    }

    /// Flood a payload for `target` to up to `fanout` forwarders; true when one took it.
    fn forward<H: Host>(
        &mut self,
        host: &mut H,
        target: &[u8; 32],
        payload: &[u8],
        ttl: i32,
        exclude: Option<[u8; 32]>,
    ) -> bool {
        let me = *self.identity.public();
        let mut seed = host.random_u64();
        let mut rnd = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % (n as u64).max(1)) as usize
        };
        // Two more than needed: this node and the sender may be among them.
        let fanout = self.cfg.mesh_fanout.min(96);
        let picks: Vec<(Option<SocketAddr>, [u8; 32])> = self
            .registry
            .lookup_forwarders(fanout + 2, &mut rnd)
            .into_iter()
            .filter(|p| p.public != me && Some(p.public) != exclude)
            .take(fanout)
            .map(|p| (p.socket_addr(), p.public))
            .collect();
        let mut accepted = 0;
        for (addr, _) in picks {
            if let Some(a) = addr {
                if self.send_relay(host, a, target, payload, ttl) {
                    accepted += 1;
                }
            }
        }
        accepted > 0
    }

    // ---- path migration ------------------------------------------------------------------
    /// A valid packet arrived from a new address: challenge it before moving the session.
    fn challenge_path<H: Host>(&mut self, host: &mut H, cid: u64, candidate: SocketAddr) {
        let now = host.now_ns();
        let s = some_or!(self.sessions.get(&cid));
        if s.path_challenge.is_some() && now.saturating_sub(s.path_challenge_ns) < PATH_CHALLENGE_NS
        {
            return;
        }
        if self.by_addr.contains_key(&candidate) || !self.within_subnet_limit(&candidate, Some(cid))
        {
            return;
        }
        let mut challenge = [0u8; 32];
        host.fill_random(&mut challenge);
        if let Some(s) = self.sessions.get_mut(&cid) {
            s.path_challenge = Some(challenge);
            s.candidate = Some(candidate);
            s.path_challenge_ns = now;
        }
        self.send_protected(
            host,
            candidate,
            &PacketMeta {
                ty: PacketType::PathChallenge,
                cid,
                sequence: 0,
                ack_through: 0,
            },
            &challenge,
        );
    }

    /// Move a session to a validated address.
    fn rebind_address<H: Host>(&mut self, host: &H, cid: u64, address: SocketAddr) {
        if self.by_addr.get(&address).is_some_and(|&o| o != cid)
            || !self.within_subnet_limit(&address, Some(cid))
        {
            return;
        }
        let s = some_or!(self.sessions.get_mut(&cid));
        let old = s.remote_addr;
        s.remote_addr = address;
        if self.by_addr.get(&old) == Some(&cid) {
            self.by_addr.remove(&old);
        }
        self.by_addr.insert(address, cid);
        self.learn_endpoint(host, cid);
    }

    /// Teach the registry where an authenticated peer is.
    fn learn_endpoint<H: Host>(&mut self, host: &H, cid: u64) {
        let s = some_or!(self.sessions.get(&cid));
        let (addr, Some(peer)) = (s.remote_addr, s.remote_pub().copied()) else {
            return;
        };
        if !addr.ip().is_loopback() {
            self.registry.learn_observed_endpoint(
                peer,
                &addr.ip().to_string(),
                addr.port(),
                host.wall_ms(),
            );
        }
    }

    /// Process a burst of datagrams received back to back, in order. With
    /// [`Config::batch_verify`] the signatures of the protected packets in the burst are verified
    /// together; the packets are then handled one by one in arrival order, exactly as if they had
    /// come through [`Node::on_datagram`].
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Datagram, Node};
    /// use icebridge::testing::RecordingHost;
    /// let cfg = Config { identity_difficulty: 0, batch_verify: true, ..Config::default() };
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), cfg);
    /// let mut host = RecordingHost::default();
    /// let from = "10.0.0.9:6889".parse().expect("addr");
    /// node.on_datagrams(&mut host, &[Datagram { from, data: b"junk" }, Datagram { from, data: b"more" }]);
    /// assert_eq!(node.metrics().packets_in, 0); // neither is an rUDP packet
    /// ```
    pub fn on_datagrams<H: Host>(&mut self, host: &mut H, burst: &[Datagram<'_>]) {
        if !self.cfg.batch_verify || burst.len() < 2 {
            for d in burst {
                self.on_datagram(host, d.from, d.data);
            }
            return;
        }
        for chunk in burst.chunks(crate::identity::MAX_BATCH) {
            self.on_chunk(host, chunk);
        }
    }

    /// One batch of at most `MAX_BATCH` datagrams.
    fn on_chunk<H: Host>(&mut self, host: &mut H, chunk: &[Datagram<'_>]) {
        if self.closed {
            return;
        }
        let now_ms = host.now_ns() / 1_000_000;
        self.batch_msgs.clear();
        self.batch_cands.clear();
        // A rate-limited packet must not be retried on the single-datagram path.
        let mut refused = [false; crate::identity::MAX_BATCH];
        for (index, d) in chunk.iter().enumerate() {
            self.prepare(index, d, now_ms, &mut refused[index]);
        }
        // Verify every candidate together, or one by one when only one or the batch fails.
        let all_ok = self.batch_cands.len() >= 2 && self.verify_candidates();
        for c in &mut self.batch_cands {
            c.valid = all_ok;
        }
        if !all_ok {
            for i in 0..self.batch_cands.len() {
                self.batch_cands[i].valid = self.verify_candidate(i);
            }
        }
        // Handle the burst in order.
        let mut next = 0;
        for (index, d) in chunk.iter().enumerate() {
            let cand = self.batch_cands.get(next).filter(|c| c.index == index);
            let Some(c) = cand else {
                if !refused[index] {
                    self.on_datagram_at(host, d.from, d.data, now_ms);
                }
                continue;
            };
            next += 1;
            let (cid, valid, peer, transcript) = (c.cid, c.valid, c.peer, c.transcript);
            // A session replaced earlier in the burst no longer matches what was verified.
            let live = self
                .sessions
                .get(&cid)
                .is_some_and(|s| s.remote_pub() == Some(&peer) && s.transcript == Some(transcript));
            if !valid || !live {
                continue;
            }
            if let Ok(view) = PacketView::decode(d.data) {
                let body_start = HEADER_SIZE;
                let body_end = d.data.len().saturating_sub(SIGNATURE_LENGTH);
                let pkt = Pkt {
                    ty: view.packet_type(),
                    cid,
                    seq: view.sequence(),
                    ack: view.ack_through(),
                    body: &d.data[body_start..body_end],
                };
                self.handle_protected(host, pkt, d.from, now_ms);
            }
        }
    }

    /// Decide whether datagram `index` joins the batch: a protected packet for a session that
    /// passes the cheap checks. Counts it and charges the packet budget like
    /// [`Node::on_datagram`] would.
    fn prepare(&mut self, index: usize, d: &Datagram<'_>, now_ms: u64, refused: &mut bool) {
        if !valid_address(&d.from) {
            return;
        }
        let Ok(view) = PacketView::decode(d.data) else {
            return;
        };
        let ty = view.packet_type();
        if matches!(ty, PacketType::HolePunch | PacketType::HolePunchResponse)
            || handshake_unsigned(ty)
            || view.payload().len() < SIGNATURE_LENGTH
        {
            return;
        }
        let Some(s) = self.sessions.get(&view.connection_id()) else {
            return;
        };
        let (Some(peer), Some(t)) = (s.remote_pub().copied(), s.transcript) else {
            return;
        };
        if !s.valid_ack(view.ack_through()) || s.remote_key().is_none() {
            return;
        }
        self.metrics.packets_in += 1;
        self.metrics.bytes_in += d.data.len() as u64;
        if !self.packet_budget.admit(s, now_ms) {
            *refused = true;
            return;
        }
        let payload = view.payload();
        let body_len = payload.len() - SIGNATURE_LENGTH;
        let meta = PacketMeta {
            ty,
            cid: view.connection_id(),
            sequence: view.sequence(),
            ack_through: view.ack_through(),
        };
        let start = self.batch_msgs.len();
        auth::signed_packet_message(
            &mut self.batch_msgs,
            &peer,
            self.identity.public(),
            &t,
            &meta,
            &payload[..body_len],
        );
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&payload[body_len..]);
        self.batch_cands.push(Candidate {
            index,
            cid: view.connection_id(),
            msg: start..self.batch_msgs.len(),
            sig,
            peer,
            transcript: t,
            valid: false,
        });
    }

    /// Verify all candidates in one batch.
    fn verify_candidates(&self) -> bool {
        let n = self.batch_cands.len();
        let mut msgs: [&[u8]; crate::identity::MAX_BATCH] = [&[]; crate::identity::MAX_BATCH];
        let mut sigs = [[0u8; 64]; crate::identity::MAX_BATCH];
        let Some(first) = self
            .sessions
            .get(&self.batch_cands[0].cid)
            .and_then(|s| s.remote_key())
        else {
            return false;
        };
        let mut keys: [&crate::identity::PeerKey; crate::identity::MAX_BATCH] =
            [first; crate::identity::MAX_BATCH];
        for (i, c) in self.batch_cands.iter().enumerate() {
            let Some(key) = self.sessions.get(&c.cid).and_then(|s| s.remote_key()) else {
                return false;
            };
            msgs[i] = &self.batch_msgs[c.msg.clone()];
            sigs[i] = c.sig;
            keys[i] = key;
        }
        crate::identity::verify_batch(&msgs[..n], &sigs[..n], &keys[..n])
    }

    /// Verify one candidate by itself (strict).
    fn verify_candidate(&self, i: usize) -> bool {
        let c = &self.batch_cands[i];
        self.sessions
            .get(&c.cid)
            .and_then(|s| s.remote_key())
            .is_some_and(|k| k.verify(&self.batch_msgs[c.msg.clone()], &c.sig))
    }

    // ---- timers --------------------------------------------------------------------------

    /// The earliest moment a session needs attention, milliseconds.
    fn session_deadline(&self, s: &Session) -> u64 {
        let idle_limit = if s.authenticated {
            SESSION_IDLE_MS
        } else {
            RETRANSMIT_TIMEOUT_MS
        };
        let mut d = s.last_activity_ms() + idle_limit + 1;
        if s.fragment_group.is_some() {
            d = d.min(s.fragment_started_ms + crate::wire::fragment::GROUP_TIMEOUT_MS + 1);
        }
        for p in s.pending().take(SEND_WINDOW + 1) {
            d = d.min(p.first_sent_ms + RETRANSMIT_TIMEOUT_MS);
            if p.sent {
                d = d.min(p.last_sent_ms + (RETRANSMIT_INTERVAL_MS << p.retries.min(3)));
            }
        }
        d
    }

    /// Recompute a session's place in the timer set.
    fn reschedule(&mut self, cid: u64) {
        let s = some_or!(self.sessions.get(&cid));
        let new = self.session_deadline(s);
        let old = s.deadline_ms;
        if old == Some(new) {
            return;
        }
        if let Some(o) = old {
            self.timers.remove(&(o, cid));
        }
        self.timers.insert((new, cid));
        if let Some(s) = self.sessions.get_mut(&cid) {
            s.deadline_ms = Some(new);
        }
    }

    /// Run everything due at `host.now_ns()`: retransmit, expire, flush.
    /// Also forgets peers silent for five minutes. That never schedules a wake-up, so an idle
    /// node keeps them until it next runs.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::node::{Config, Node};
    /// use icebridge::testing::RecordingHost;
    /// let mut node = Node::new(Identity::from_seed(&[1; 32]), Config { identity_difficulty: 0, ..Config::default() });
    /// let mut host = RecordingHost::default();
    /// let peer: std::net::SocketAddr = "10.0.0.9:6889".parse().expect("addr");
    /// node.connect(&mut host, peer);
    /// host.now_ns = 20_000_000_000; // 20 s later the unanswered HELLO is abandoned
    /// node.on_timeout(&mut host);
    /// assert_eq!(node.session_count(), 0);
    /// ```
    pub fn on_timeout<H: Host>(&mut self, host: &mut H) {
        if self.closed {
            return;
        }
        let now_ms = host.now_ns() / 1_000_000;
        self.sweep_registry(host);
        while let Some(&(d, cid)) = self.timers.first() {
            if d > now_ms {
                break;
            }
            self.timers.remove(&(d, cid));
            if let Some(s) = self.sessions.get_mut(&cid) {
                s.deadline_ms = None;
            }
            self.service(host, cid, now_ms);
        }
        // A late wake may have expired sessions that owed an acknowledgement.
        self.flush_due_acks(host, now_ms);
    }

    /// One retransmit-and-evict pass over a session.
    fn service<H: Host>(&mut self, host: &mut H, cid: u64, now_ms: u64) {
        let s = some_or!(self.sessions.get_mut(&cid));
        let idle_limit = if s.authenticated {
            SESSION_IDLE_MS
        } else {
            RETRANSMIT_TIMEOUT_MS
        };
        let frag_expired = s.fragment_group.is_some()
            && now_ms.saturating_sub(s.fragment_started_ms)
                > crate::wire::fragment::GROUP_TIMEOUT_MS;
        if now_ms.saturating_sub(s.last_activity_ms()) > idle_limit || frag_expired {
            self.drop_session(cid);
            return;
        }
        let addr = s.remote_addr;
        let mut expired = false;
        let mut resend: Vec<Vec<u8>> = Vec::new();
        for p in s.pending_mut() {
            if now_ms.saturating_sub(p.first_sent_ms) >= RETRANSMIT_TIMEOUT_MS
                || p.retries >= MAX_RETRIES
            {
                expired = true;
                break;
            }
            let backoff = RETRANSMIT_INTERVAL_MS << p.retries.min(3);
            if p.sent && now_ms.saturating_sub(p.last_sent_ms) >= backoff {
                p.retries += 1;
                p.last_sent_ms = now_ms;
                resend.push(p.wire.clone());
            }
        }
        for w in &resend {
            self.write(host, addr, w);
        }
        if expired {
            self.drop_session(cid);
        } else {
            self.flush(host, cid);
            self.reschedule(cid);
        }
    }
}

/// Build the datagram for a pending packet: handshake packets as they are, the rest signed for
/// `peer` under `transcript`. `None` when the keys are missing or the sizes cannot be encoded.
fn seal(
    identity: &Identity,
    cid: u64,
    p: &Pending,
    peer: Option<&[u8; 32]>,
    transcript: Option<&[u8; 32]>,
    wire: &mut [u8; HEADER_SIZE + MAX_WIRE_PAYLOAD],
) -> Option<usize> {
    if handshake_unsigned(p.ty) {
        return packet::encode(wire, p.ty, cid, p.sequence, p.ack_through, &p.payload).ok();
    }
    let meta = PacketMeta {
        ty: p.ty,
        cid,
        sequence: p.sequence,
        ack_through: p.ack_through,
    };
    let mut body = [0u8; MAX_WIRE_PAYLOAD];
    let len = auth::protect(identity, peer?, transcript?, &meta, &p.payload, &mut body).ok()?;
    packet::encode(wire, p.ty, cid, p.sequence, p.ack_through, &body[..len]).ok()
}

/// HELLO and HELLO_ACK travel unsigned at the packet level (their payload carries the signature).
const fn handshake_unsigned(ty: PacketType) -> bool {
    matches!(ty, PacketType::Hello | PacketType::HelloAck)
}

/// Whether a payload may be delivered: non-empty and within the assembly limit.
fn valid_payload(payload: &[u8]) -> bool {
    !payload.is_empty() && payload.len() <= MAX_ASSEMBLED_SIZE
}

/// Whether an address can be a peer: a real port and not unspecified or multicast.
fn valid_address(a: &SocketAddr) -> bool {
    a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast()
}

/// The prefix that groups addresses for the per-subnet limit: /24 for IPv4, /64 for IPv6.
fn subnet_prefix(ip: &IpAddr) -> ([u8; 8], u8) {
    let mut out = [0u8; 8];
    match ip {
        IpAddr::V4(v4) => {
            out[..3].copy_from_slice(&v4.octets()[..3]);
            (out, 4)
        }
        IpAddr::V6(v6) => {
            out.copy_from_slice(&v6.octets()[..8]);
            (out, 6)
        }
    }
}
