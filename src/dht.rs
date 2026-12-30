//! Rendezvous on the BitTorrent DHT, over [`frostwire_dht`] (feature `dht`).
//!
//! A node announces itself under the topics of [`crate::rendezvous`] (`announce_peer` with its
//! rUDP port), finds others with `get_peers`, and publishes its [`IdentityRecord`] as a BEP 44
//! mutable item under its own Ed25519 key and the identity salt. [`Rendezvous`] is a blocking
//! facade: it owns a small tokio runtime so the rest of this crate stays free of async code.
//!
//! ```no_run
//! use icebridge::dht::Rendezvous;
//! use icebridge::rendezvous::TOPIC_PEERS;
//!
//! let dht = Rendezvous::bind("0.0.0.0:6881".parse()?)?;
//! dht.bootstrap(&["router.bittorrent.com:6881", "dht.libtorrent.org:25401"])?;
//! dht.announce(TOPIC_PEERS, 6889)?;
//! let peers = dht.find(TOPIC_PEERS, std::time::Duration::from_secs(10));
//! println!("{} peers", peers.len());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::bencode::Bv;
use crate::identity::Identity;
use crate::identity_record::IdentityRecord;
use crate::rendezvous::{
    heartbeat_topic, topic_hash, IDENTITY_SALT, TOPIC_BOOTSTRAP, TOPIC_PEERS, TOPIC_RELAYS,
};
use frostwire_dht::announce_flags::AnnounceFlags;
use frostwire_dht::bencode::Entry;
use frostwire_dht::driver::{DhtHandle, OpError};
use frostwire_dht::ed25519::create_keypair;
use frostwire_dht::item::Item;
/// Settings accepted by [`Rendezvous::bind_with`], from the same DHT version as the driver.
pub use frostwire_dht::settings::DhtSettings;
use frostwire_dht::types::SequenceNumber;
use frostwire_dht::Sha1Hash;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// A node on the DHT with the operations IceBridge needs.
///
/// ```
/// use icebridge::dht::Rendezvous;
/// let node = Rendezvous::bind("127.0.0.1:0".parse()?)?;
/// assert!(node.find("frostwire-peers-v1", std::time::Duration::from_millis(50)).is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Rendezvous {
    /// The runtime the DHT task lives on.
    rt: tokio::runtime::Runtime,
    /// The DHT.
    handle: DhtHandle,
}

/// Convert a bencoded value to the DHT crate's entry type.
fn entry_of(v: &Bv) -> Entry {
    match v {
        Bv::Int(i) => Entry::Int(*i),
        Bv::Bytes(b) => Entry::Str(b.clone()),
        Bv::List(items) => Entry::List(items.iter().map(entry_of).collect()),
        Bv::Dict(members) => Entry::Dict(
            members
                .iter()
                .map(|(k, v)| (k.clone().into_bytes(), entry_of(v)))
                .collect(),
        ),
    }
}

impl Rendezvous {
    /// Bind a DHT node to `addr` with default settings.
    ///
    /// # Errors
    ///
    /// The socket could not be bound or the runtime could not start.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// assert_ne!(dht.local_addr().port(), 0);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn bind(addr: SocketAddr) -> std::io::Result<Self> {
        Self::bind_with(addr, DhtSettings::default())
    }

    /// Bind with explicit DHT settings (a test network on loopback turns the routing-table IP
    /// restrictions off).
    ///
    /// # Errors
    ///
    /// The socket could not be bound or the runtime could not start.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// use icebridge::dht::DhtSettings;
    /// let settings = DhtSettings { restrict_routing_ips: false, ..DhtSettings::default() };
    /// let dht = Rendezvous::bind_with("127.0.0.1:0".parse()?, settings)?;
    /// assert!(dht.local_addr().ip().is_loopback());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn bind_with(addr: SocketAddr, settings: DhtSettings) -> std::io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .enable_io()
            .build()?;
        let handle = rt.block_on(DhtHandle::bind(&[addr], settings))?;
        Ok(Self { rt, handle })
    }

    /// Number of known routing endpoints in the driver's current state.
    /// This counts DHT nodes, independent of IceBridge peers. Returns `None`
    /// when the driver cannot provide a snapshot.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// assert_eq!(dht.routing_nodes(), Some(0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn routing_nodes(&self) -> Option<usize> {
        self.rt
            .block_on(self.handle.save_state())
            .map(|s| s.nodes.len() + s.nodes6.len())
    }

    /// The address the DHT socket is bound to.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// assert!(dht.local_addr().is_ipv4());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.handle.local_addrs()[0]
    }

    /// Join the DHT through well-known routers (host names are resolved).
    ///
    /// # Errors
    ///
    /// A router name could not be resolved.
    ///
    /// ```no_run
    /// let dht = icebridge::dht::Rendezvous::bind("0.0.0.0:6881".parse()?)?;
    /// dht.bootstrap(&["router.bittorrent.com:6881"])?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn bootstrap(&self, routers: &[&str]) -> std::io::Result<()> {
        self.rt.block_on(self.handle.bootstrap(routers))
    }

    /// Join the DHT through known node addresses.
    ///
    /// # Errors
    ///
    /// The DHT shut down.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let a = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// let b = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// b.bootstrap_endpoints(vec![a.local_addr()])?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn bootstrap_endpoints(&self, endpoints: Vec<SocketAddr>) -> Result<(), OpError> {
        self.rt.block_on(self.handle.bootstrap_endpoints(endpoints))
    }

    /// Announce `port` under a topic name; returns the peers found on the way.
    ///
    /// # Errors
    ///
    /// The DHT shut down or its queue is full.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// // Nobody to announce to yet: the call completes with no peers.
    /// assert!(dht.announce("frostwire-peers-v1", 6889)?.is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn announce(&self, topic: &str, port: u16) -> Result<Vec<SocketAddr>, OpError> {
        let target = Sha1Hash::from(topic_hash(topic));
        self.rt
            .block_on(self.handle.announce(target, port, AnnounceFlags::default()))
    }

    /// Announce under the peers topic.
    ///
    /// # Errors
    ///
    /// As [`Rendezvous::announce`].
    ///
    /// ```
    /// let dht = icebridge::dht::Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// dht.announce_peer(6889)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn announce_peer(&self, port: u16) -> Result<Vec<SocketAddr>, OpError> {
        self.announce(TOPIC_PEERS, port)
    }

    /// Announce under the relays topic (for nodes that forward for others).
    ///
    /// # Errors
    ///
    /// As [`Rendezvous::announce`].
    ///
    /// ```
    /// let dht = icebridge::dht::Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// dht.announce_relay(6889)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn announce_relay(&self, port: u16) -> Result<Vec<SocketAddr>, OpError> {
        self.announce(TOPIC_RELAYS, port)
    }

    /// Announce under the bootstrap topic.
    ///
    /// # Errors
    ///
    /// As [`Rendezvous::announce`].
    ///
    /// ```
    /// let dht = icebridge::dht::Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// dht.announce_bootstrap(6889)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn announce_bootstrap(&self, port: u16) -> Result<Vec<SocketAddr>, OpError> {
        self.announce(TOPIC_BOOTSTRAP, port)
    }

    /// Announce under the hourly heartbeat topic for wall-clock `epoch_ms`.
    ///
    /// # Errors
    ///
    /// As [`Rendezvous::announce`].
    ///
    /// ```
    /// let dht = icebridge::dht::Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// dht.announce_heartbeat(1_764_806_400_000, 6889)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn announce_heartbeat(&self, epoch_ms: i64, port: u16) -> Result<Vec<SocketAddr>, OpError> {
        self.announce(&heartbeat_topic(epoch_ms), port)
    }

    /// Find the nodes that announced a topic: the endpoints, until the lookup finishes or
    /// `timeout` passes.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// assert!(dht.find("frostwire-peers-v1", std::time::Duration::from_millis(100)).is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn find(&self, topic: &str, timeout: Duration) -> Vec<SocketAddr> {
        let target = Sha1Hash::from(topic_hash(topic));
        self.rt.block_on(self.handle.lookup_peers(target, timeout))
    }

    /// Publish an identity record as a BEP 44 mutable item under the identity's key and
    /// [`IDENTITY_SALT`], with a sequence number one above the newest the network holds.
    /// Returns how many nodes stored it.
    ///
    /// # Errors
    ///
    /// The DHT shut down or its queue is full.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// let id = Identity::from_seed(&[7; 32]);
    /// let record = IdentityRecord::create_signed(&id, [9; 32], 0, 6889, "BOTH", 0, "1", 1_764_806_400);
    /// assert_eq!(dht.publish_identity(&id, &record)?, 0); // no other node yet
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn publish_identity(
        &self,
        identity: &Identity,
        record: &IdentityRecord,
    ) -> Result<usize, OpError> {
        let value = crate::bencode::decode(&record.to_bencode())
            .map(|v| entry_of(&v))
            .unwrap_or_default();
        let (pk, sk) = create_keypair(&identity.seed());
        let salt = IDENTITY_SALT.as_bytes().to_vec();
        let signing_salt = salt.clone();
        let callback = Arc::new(move |item: &mut Item| {
            let next = if item.is_empty() {
                1
            } else {
                item.seq().0.saturating_add(1)
            };
            if let Ok(signed) =
                Item::signed(value.clone(), &signing_salt, SequenceNumber(next), &pk, &sk)
            {
                *item = signed;
            }
        });
        self.rt
            .block_on(self.handle.put_mutable(pk, &salt, callback))
    }

    /// Fetch and verify the identity record of `public` from the DHT. `None` when nobody has one
    /// or it does not verify.
    ///
    /// ```
    /// use icebridge::dht::Rendezvous;
    /// let dht = Rendezvous::bind("127.0.0.1:0".parse()?)?;
    /// assert!(dht.fetch_identity(&[1; 32]).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn fetch_identity(&self, public: &[u8; 32]) -> Option<IdentityRecord> {
        let item = self
            .rt
            .block_on(self.handle.get_mutable(
                frostwire_dht::types::PublicKey(*public),
                IDENTITY_SALT.as_bytes(),
            ))
            .ok()??;
        let record = IdentityRecord::from_bencode(&item.value().encode())?;
        (record.ed25519_pub == *public).then_some(record)
    }

    /// Stop the DHT and end the operations in flight, from any thread.
    pub(crate) fn stop(&self) {
        self.handle.shutdown();
    }

    /// Stop the DHT.
    ///
    /// ```
    /// icebridge::dht::Rendezvous::bind("127.0.0.1:0".parse().unwrap()).unwrap().shutdown();
    /// ```
    pub fn shutdown(self) {
        self.stop();
    }
}
