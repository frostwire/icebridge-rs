//! Finding other IceBridge nodes on the BitTorrent DHT, and being found there (feature `dht`).
//!
//! [`Discovery`] runs beside a node of [`crate::runtime`]. Each round it looks up the topics of
//! [`crate::rendezvous`] and shakes hands with the addresses it finds, which teaches the node who
//! is there. It reads the role of each new peer from the peer's signed identity record. Every few
//! minutes it announces the node's own port and publishes its own record.
//!
//! An address on the DHT is only a hint: anyone can put one there. Nothing is registered before
//! the handshake has proved the key at that address.
//!
//! ```no_run
//! use icebridge::dht::Rendezvous;
//! use icebridge::discovery::{Discovery, Options};
//! use icebridge::identity::Identity;
//! # fn start(node: std::sync::Arc<icebridge::runtime::Handle>, identity: Identity) -> std::io::Result<()> {
//! let dht = Rendezvous::bind("0.0.0.0:0".parse().expect("address"))?;
//! let discovery = Discovery::start(node, dht, identity, Options::default(), |event| {
//!     eprintln!("{event}");
//! })?;
//! # drop(discovery); Ok(()) }
//! ```

use crate::app::directory::caps;
use crate::dht::Rendezvous;
use crate::identity::Identity;
use crate::identity_record::IdentityRecord;
use crate::node::ProbeState;
use crate::registry::{PeerRecord, Role};
use crate::rendezvous::{
    heartbeat_topic, IDENTITY_REPUBLISH_INTERVAL_SEC, TOPIC_BOOTSTRAP, TOPIC_PEERS, TOPIC_RELAYS,
};
use crate::runtime::Handle;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Well-known entry points of the public DHT.
pub const ROUTERS: [&str; 2] = ["router.bittorrent.com:6881", "dht.libtorrent.org:25401"];

/// Longest one topic is looked up in a round.
const LOOKUP: Duration = Duration::from_secs(5);
/// Most new addresses dialled in a round, and most peers dialled again to stay in touch.
const MAX_DIALLED: usize = 64;
/// How long the dialled addresses have to answer.
const HANDSHAKE: Duration = Duration::from_secs(8);
/// How often a handshake is looked at.
const HANDSHAKE_CHECK: Duration = Duration::from_millis(250);
/// How long an address that did not answer is left alone.
const RETRY: Duration = Duration::from_secs(10 * 60);
/// Time between announcements. Nodes of the DHT forget one after about 30 minutes.
const ANNOUNCE: Duration = Duration::from_secs(IDENTITY_REPUBLISH_INTERVAL_SEC as u64);
/// Most identity records read at the same time.
const RECORD_READS: usize = 16;

/// What a node announces and how often it looks for others.
///
/// ```
/// use icebridge::discovery::Options;
/// use icebridge::registry::Role;
/// let options = Options { bootstrap: true, ..Options::default() };
/// assert_eq!(options.role, Role::Forwarder);
/// assert!(options.public_only);
/// ```
#[derive(Clone, Debug)]
pub struct Options {
    /// The role in the published record. It also chooses the topics: a forwarder announces itself
    /// as a relay, a client as a peer, and `Both` as both.
    pub role: Role,
    /// Announce as a bootstrap point too. Other nodes dial those first, so set it only for a server
    /// that anyone can reach.
    pub bootstrap: bool,
    /// Dial public IPv4 addresses only. Turn it off for a test network.
    pub public_only: bool,
    /// Pause between rounds.
    pub interval: Duration,
    /// `host:port` of the DHT nodes to join through.
    pub routers: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            role: Role::Forwarder,
            bootstrap: false,
            public_only: true,
            interval: Duration::from_secs(60),
            routers: ROUTERS.map(str::to_owned).to_vec(),
        }
    }
}

/// What discovery just did.
///
/// ```
/// use icebridge::discovery::Event;
/// let event = Event::Searched { dht_nodes: 90, found: 600, dialled: 64, connected: 5 };
/// assert_eq!(event.to_string(), "found 600 addresses through 90 DHT nodes, 5 of 64 dialled answered");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A round of lookups and handshakes ended.
    Searched {
        /// DHT nodes in the routing table.
        dht_nodes: usize,
        /// Distinct addresses the topics returned.
        found: usize,
        /// Addresses dialled in this round.
        dialled: usize,
        /// Dialled addresses that proved a key.
        connected: usize,
    },
    /// The node announced itself.
    Announced {
        /// Topics it asked to be listed under. The DHT does not confirm a listing.
        topics: usize,
        /// DHT nodes that confirmed its identity record, at least one.
        records: usize,
    },
    /// Something failed. Discovery tries again in the next round.
    Failed(String),
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Searched {
                dht_nodes,
                found,
                dialled,
                connected,
            } => write!(
                f,
                "found {found} addresses through {dht_nodes} DHT nodes, \
                 {connected} of {dialled} dialled answered"
            ),
            Self::Announced { topics, records } => write!(
                f,
                "announced under {topics} topics, identity record stored by {records} DHT nodes"
            ),
            Self::Failed(why) => write!(f, "{why}"),
        }
    }
}

/// Whether an address from the DHT is worth a packet: a public IPv4 address with a port.
///
/// ```
/// use icebridge::discovery::is_public;
/// assert!(is_public(&"8.8.8.8:6889".parse()?));
/// assert!(!is_public(&"192.168.1.5:6889".parse()?));
/// # Ok::<(), std::net::AddrParseError>(())
/// ```
#[must_use]
pub fn is_public(address: &SocketAddr) -> bool {
    let IpAddr::V4(ip) = address.ip() else {
        return false;
    };
    let [a, b, ..] = ip.octets();
    let carrier_nat = a == 100 && (64..128).contains(&b);
    let benchmark = a == 198 && (18..20).contains(&b);
    address.port() != 0
        && a != 0
        && a < 224
        && !carrier_nat
        && !benchmark
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
}

/// Discovery running on its own thread. Dropping it stops the DHT node at once and ends the thread
/// in the background, usually within a second. Until then the thread keeps its [`Handle`].
///
/// ```no_run
/// use icebridge::discovery::{Discovery, Options};
/// # fn start(node: std::sync::Arc<icebridge::runtime::Handle>, dht: icebridge::dht::Rendezvous, identity: icebridge::identity::Identity) -> std::io::Result<()> {
/// let running = Discovery::start(node, dht, identity, Options::default(), |_| {})?;
/// drop(running);
/// # Ok(()) }
/// ```
pub struct Discovery(Arc<Worker>);

impl Discovery {
    /// Start looking for nodes on behalf of `node`. `identity` must be the one `node` runs with,
    /// since it signs the published record. `report` hears what happens, on discovery's threads.
    ///
    /// # Errors
    ///
    /// The thread could not start.
    ///
    /// ```no_run
    /// use icebridge::discovery::{Discovery, Options};
    /// # fn start(node: std::sync::Arc<icebridge::runtime::Handle>, dht: icebridge::dht::Rendezvous, identity: icebridge::identity::Identity) -> std::io::Result<()> {
    /// let _running = Discovery::start(node, dht, identity, Options::default(), |e| eprintln!("{e}"))?;
    /// # Ok(()) }
    /// ```
    pub fn start(
        node: Arc<Handle>,
        dht: Rendezvous,
        identity: Identity,
        options: Options,
        report: impl Fn(Event) + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        let worker = Arc::new(Worker {
            node,
            dht,
            identity,
            options,
            report: Box::new(report),
            stopped: Mutex::new(false),
            stop: Condvar::new(),
        });
        let running = Arc::clone(&worker);
        std::thread::Builder::new()
            .name("icebridge-discovery".into())
            .spawn(move || running.run())?;
        Ok(Self(worker))
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        *self
            .0
            .stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.0.stop.notify_all();
        self.0.dht.stop();
    }
}

/// The addresses discovery remembers between rounds.
#[derive(Default)]
struct Book {
    /// Answered in the last round. They are dialled again, since a silent session ends.
    peers: Vec<SocketAddr>,
    /// Did not answer, and when.
    silent: HashMap<SocketAddr, Instant>,
}

impl Book {
    /// Whom to dial in this round: the peers, then new addresses in the order given.
    fn choose(&mut self, found: &[SocketAddr], public_only: bool) -> Vec<SocketAddr> {
        self.silent.retain(|_, at| at.elapsed() < RETRY);
        let fresh = found
            .iter()
            .filter(|address| !public_only || is_public(address))
            .filter(|address| !self.silent.contains_key(address) && !self.peers.contains(address))
            .take(MAX_DIALLED);
        self.peers.iter().chain(fresh).copied().collect()
    }

    /// Remember who of the `dialled` answered.
    fn note(&mut self, dialled: &[SocketAddr], answered: impl Iterator<Item = SocketAddr>) {
        let answered: HashSet<_> = answered.collect();
        let now = Instant::now();
        self.silent.extend(
            dialled
                .iter()
                .filter(|address| !answered.contains(address))
                .map(|address| (*address, now)),
        );
        self.peers = answered.into_iter().take(MAX_DIALLED).collect();
    }
}

/// A peer that proved its key.
struct Met {
    /// Where.
    address: SocketAddr,
    /// The key.
    key: [u8; 32],
}

/// Everything a round needs.
struct Worker {
    /// The node that dials and learns.
    node: Arc<Handle>,
    /// The DHT.
    dht: Rendezvous,
    /// Signs the published record.
    identity: Identity,
    /// What was asked for.
    options: Options,
    /// Hears what happens.
    report: Box<dyn Fn(Event) + Send + Sync>,
    /// Set once, when discovery is dropped.
    stopped: Mutex<bool>,
    /// Wakes a pause when `stopped` is set.
    stop: Condvar,
}

impl Worker {
    /// Rounds until stopped.
    fn run(&self) {
        let mut book = Book::default();
        let mut announced: Option<Instant> = None;
        let mut joined = false;
        loop {
            joined = joined || self.join_dht();
            if joined {
                std::thread::scope(|scope| {
                    let due = announced.is_none_or(|at| at.elapsed() >= ANNOUNCE);
                    let announcing = due.then(|| scope.spawn(|| self.announce()));
                    // A round that finds nobody may mean that the network went away: join again.
                    joined = self.search(&mut book);
                    if let Some(result) = announcing.map(|thread| thread.join()) {
                        // A failed one is due again in the next round.
                        announced = matches!(result, Ok(true)).then(Instant::now);
                    }
                });
            }
            if !self.pause(self.options.interval) {
                return;
            }
        }
    }

    /// Wait for `time`. False when discovery stopped.
    fn pause(&self, time: Duration) -> bool {
        let stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        let (stopped, _) = self
            .stop
            .wait_timeout_while(stopped, time, |stopped| !*stopped)
            .unwrap_or_else(PoisonError::into_inner);
        !*stopped
    }

    /// Join through the routers. Whether the DHT node knows others now.
    fn join_dht(&self) -> bool {
        let routers: Vec<&str> = self.options.routers.iter().map(String::as_str).collect();
        let result = self.dht.bootstrap(&routers);
        let joined = self.dht.routing_nodes().unwrap_or(0) > 0;
        if !joined {
            let why = result
                .err()
                .map_or_else(|| "no router answered".into(), |e| e.to_string());
            (self.report)(Event::Failed(format!("cannot join the DHT: {why}")));
        }
        joined
    }

    /// Announce the node under its topics and publish its record, all at once: each takes a
    /// lookup of up to half a minute. Whether the DHT took the record, the only part it confirms.
    fn announce(&self) -> bool {
        let port = self.node.local_addr().port();
        let topics = topics_of(&self.options, now_ms());
        let (asked, stored) = std::thread::scope(|scope| {
            let requests: Vec<_> = topics
                .iter()
                .map(|topic| scope.spawn(|| self.dht.announce(topic, port).is_ok()))
                .collect();
            let stored = self
                .dht
                .publish_identity(&self.identity, &self.record(port));
            let asked = requests.into_iter().all(|r| matches!(r.join(), Ok(true)));
            (asked, stored)
        });
        let event = match stored {
            Ok(_) if !asked => Event::Failed("cannot announce under every topic".into()),
            Ok(0) => Event::Failed("no DHT node stored the identity record".into()),
            Ok(records) => Event::Announced {
                topics: topics.len(),
                records,
            },
            Err(e) => Event::Failed(format!("cannot publish the identity record: {e}")),
        };
        let announced = matches!(event, Event::Announced { .. });
        (self.report)(event);
        announced
    }

    /// The node's signed record.
    fn record(&self, port: u16) -> IdentityRecord {
        let role = self.options.role.name();
        IdentityRecord::create_signed(
            &self.identity,
            self.identity.x25519_public(),
            0,
            i32::from(port),
            role,
            i64::try_from(caps::from_role(role)).unwrap_or(0),
            env!("CARGO_PKG_VERSION"),
            (now_ms() / 1000).max(1),
        )
    }

    /// Look the topics up, dial what they return and register who answers. Whether the DHT
    /// returned anything.
    fn search(&self, book: &mut Book) -> bool {
        let mut found = Vec::new();
        // Few nodes are on the bootstrap topic and all of them are servers, while most of those
        // on the crowded topics cannot be reached: ask for, and dial, the servers first.
        for topic in [TOPIC_BOOTSTRAP, TOPIC_RELAYS, TOPIC_PEERS] {
            let mut addresses = self.dht.find(topic, LOOKUP);
            // A different part of a crowded topic each time.
            addresses.sort_by_cached_key(|_| random());
            found.extend(addresses);
        }
        if !self.pause(Duration::ZERO) {
            return false;
        }
        let mut seen = HashSet::new();
        found.retain(|address| seen.insert(*address));
        let dialled = book.choose(&found, self.options.public_only);
        let met = self.dial(&dialled);
        book.note(&dialled, met.iter().map(|peer| peer.address));
        self.register(&met);
        (self.report)(Event::Searched {
            dht_nodes: self.dht.routing_nodes().unwrap_or(0),
            found: found.len(),
            dialled: dialled.len(),
            connected: met.len(),
        });
        !found.is_empty()
    }

    /// Shake hands with every address. Returns those that proved a key in time. The node gives
    /// up by itself on the others.
    fn dial(&self, addresses: &[SocketAddr]) -> Vec<Met> {
        let mut waiting = addresses.to_vec();
        let mut met = Vec::new();
        let deadline = Instant::now() + HANDSHAKE;
        loop {
            waiting.retain(|address| match self.node.probe(*address, false) {
                ProbeState::Pending => true,
                ProbeState::Established(key) => {
                    met.push(Met {
                        address: *address,
                        key,
                    });
                    false
                }
                ProbeState::None => false,
            });
            if waiting.is_empty() || Instant::now() >= deadline || !self.pause(HANDSHAKE_CHECK) {
                return met;
            }
        }
    }

    /// Learn role and version of the peers that publish a record and are not known by one yet.
    /// Without a record a peer stays the client the handshake made it.
    fn register(&self, met: &[Met]) {
        let unknown: Vec<&Met> = met
            .iter()
            .filter(|peer| {
                self.node
                    .lookup(peer.key)
                    .is_none_or(|known| known.version.is_empty())
            })
            .collect();
        for group in unknown.chunks(RECORD_READS) {
            std::thread::scope(|scope| {
                for peer in group {
                    scope.spawn(|| {
                        if let Some(record) = self.dht.fetch_identity(&peer.key) {
                            let _ = self.node.register(entry_of(&self.node, peer, &record));
                        }
                    });
                }
            });
        }
    }
}

/// Traffic during the lookup may have refreshed the peer or changed its address.
fn entry_of(node: &Handle, peer: &Met, record: &IdentityRecord) -> PeerRecord {
    // As FrostWire does, by the capabilities. Records before version 3 have only the name.
    let capabilities = match u64::try_from(record.capabilities) {
        Ok(flags @ 1..) => flags,
        _ => caps::from_role(&record.role),
    };
    let role = match (
        caps::has(capabilities, caps::RELAY),
        capabilities & (caps::SEARCH | caps::INDEX | caps::TORRENT) != 0,
    ) {
        (true, true) => Role::Both,
        (true, false) => Role::Forwarder,
        (false, _) => Role::Client,
    };
    let (host, port) = match node.lookup(peer.key) {
        Some(known) => (known.host, known.rudp_port),
        None => (peer.address.ip().to_string(), peer.address.port()),
    };
    PeerRecord::new(
        peer.key,
        host,
        port,
        role,
        u64::try_from(now_ms()).unwrap_or(0),
        Some(record.icebridge_version.clone()),
    )
}

/// The topics a node announces itself under at `epoch_ms`.
fn topics_of(options: &Options, epoch_ms: i64) -> Vec<String> {
    let mut topics = vec![heartbeat_topic(epoch_ms)];
    if options.role != Role::Client {
        topics.push(TOPIC_RELAYS.into());
    }
    if options.role != Role::Forwarder {
        topics.push(TOPIC_PEERS.into());
    }
    if options.bootstrap {
        topics.push(TOPIC_BOOTSTRAP.into());
    }
    topics
}

/// Wall-clock milliseconds.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A random number. A failing system generator only costs the shuffle.
fn random() -> u64 {
    let mut bytes = [0; 8];
    let _ = getrandom::fill(&mut bytes);
    u64::from_le_bytes(bytes)
}
