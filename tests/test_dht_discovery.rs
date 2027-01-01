//! Nodes that know nothing of each other meet through a private DHT on loopback. Not built
//! without the feature `dht`.
#![cfg(feature = "dht")]

use icebridge::dht::{DhtSettings, Rendezvous};
use icebridge::discovery::{is_public, Discovery, Event, Options};
use icebridge::identity::Identity;
use icebridge::node::{Config, ProbeState};
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::{spawn, App, Handle};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Quiet;
impl App for Quiet {
    fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool {
        true
    }
}

fn settings() -> DhtSettings {
    DhtSettings {
        restrict_routing_ips: false,
        restrict_search_ips: false,
        ignore_dark_internet: false,
        // Every node here has the same address, which would share one packet allowance.
        block_ratelimit: 10_000,
        ..DhtSettings::default()
    }
}

fn dht_node() -> Rendezvous {
    Rendezvous::bind_with("127.0.0.1:0".parse().unwrap(), settings()).unwrap()
}

/// A few nodes that only carry the DHT, and the address to join through.
fn network() -> (Vec<Rendezvous>, String) {
    let first = dht_node();
    let router = first.local_addr();
    let mut nodes = vec![first];
    for _ in 0..4 {
        let node = dht_node();
        node.bootstrap_endpoints(vec![router]).unwrap();
        nodes.push(node);
    }
    (nodes, router.to_string())
}

fn join(seed: u8, role: Role, router: &str) -> (Arc<Handle>, Discovery, Receiver<Event>) {
    let (node, identity) = start_node(seed);
    discover(node, identity, role, router)
}

fn start_node(seed: u8) -> (Arc<Handle>, Identity) {
    let config = Config {
        identity_difficulty: 0,
        ..Config::default()
    };
    let identity = || Identity::from_seed(&[seed; 32]);
    let node = spawn(identity(), config, "127.0.0.1:0".parse().unwrap(), Quiet).unwrap();
    (Arc::new(node), identity())
}

fn discover(
    node: Arc<Handle>,
    identity: Identity,
    role: Role,
    router: &str,
) -> (Arc<Handle>, Discovery, Receiver<Event>) {
    let options = Options {
        role,
        bootstrap: role == Role::Forwarder,
        public_only: false,
        interval: Duration::from_millis(300),
        routers: vec![router.to_owned()],
    };
    let (tx, rx) = channel();
    let discovery = Discovery::start(Arc::clone(&node), dht_node(), identity, options, move |e| {
        let _ = tx.send(e);
    })
    .unwrap();
    (node, discovery, rx)
}

/// The first event that `wanted` accepts, or a failure that lists the others.
fn wait_for(events: &Receiver<Event>, wanted: impl Fn(&Event) -> bool) -> Event {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut others = Vec::new();
    while let Ok(event) = events.recv_timeout(deadline - Instant::now().min(deadline)) {
        if wanted(&event) {
            return event;
        }
        if others.last() != Some(&event) {
            others.push(event);
        }
    }
    panic!("only {others:?}");
}

#[test]
fn test_only_public_addresses_are_dialled() {
    for good in ["8.8.8.8:1", "100.128.0.1:9", "223.1.1.1:6889"] {
        assert!(is_public(&good.parse().unwrap()), "{good}");
    }
    for bad in [
        "8.8.8.8:0",
        "10.0.0.1:1",
        "192.168.1.1:1",
        "127.0.0.1:1",
        "0.1.2.3:1",
        "169.254.1.1:1",
        "100.64.0.1:1",
        "198.18.0.1:1",
        "203.0.113.1:1",
        "224.0.0.1:1",
        "255.255.255.255:1",
        "[2001:4860:4860::8888]:1",
    ] {
        assert!(!is_public(&bad.parse().unwrap()), "{bad}");
    }
}

/// A server restarted without a network must join once the network is there.
#[test]
fn test_a_node_joins_and_announces_once_its_router_is_there() {
    let place = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = place.local_addr().unwrap();
    let (_node, _discovery, events) = join(5, Role::Both, &address.to_string());
    let failed = wait_for(&events, |e| matches!(e, Event::Failed(_)));
    assert_eq!(
        failed.to_string(),
        "cannot join the DHT: no router answered"
    );
    drop(place);
    let _router = Rendezvous::bind_with(address, settings()).unwrap();
    // A router names the nodes it knows, never itself.
    let other = dht_node();
    other.bootstrap_endpoints(vec![address]).unwrap();
    wait_for(&events, |e| matches!(e, Event::Announced { topics: 3, .. }));
}

#[test]
fn test_two_nodes_that_know_nothing_of_each_other_meet_through_the_dht() {
    let (_network, router) = network();
    let (relay, _relay_discovery, relay_events) = join(1, Role::Forwarder, &router);
    let announced = wait_for(&relay_events, |e| matches!(e, Event::Announced { .. }));
    assert!(
        matches!(announced, Event::Announced { topics: 3, records } if records > 0),
        "{announced:?}"
    );

    let (client, _client_discovery, _events) = join(2, Role::Client, &router);
    let deadline = Instant::now() + Duration::from_secs(30);
    let met = loop {
        if let Some(peer) = client.lookup(*relay.public()) {
            break peer;
        }
        assert!(Instant::now() < deadline, "the client never met the relay");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(met.role, Role::Forwarder, "the role comes from the record");
    assert_eq!(met.rudp_port, relay.local_addr().port());
    assert_eq!(met.version, env!("CARGO_PKG_VERSION"));
}

/// Traffic after the handshake must not make the relay's identity record look stale.
#[test]
fn test_a_peer_that_talks_during_the_lookup_keeps_its_role() {
    let (_network, router) = network();
    let (relay, _relay_discovery, relay_events) = join(1, Role::Forwarder, &router);
    wait_for(&relay_events, |e| {
        matches!(e, Event::Announced { records: 1.., .. })
    });

    // Keep the dial phase open while the relay sends its message.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let other = dht_node();
    other.bootstrap(&[&router]).unwrap();
    other
        .announce_peer(silent.local_addr().unwrap().port())
        .unwrap();

    // Sessions do not teach the registry loopback addresses.
    let (client, identity) = start_node(2);
    for (node, peer) in [(&client, &relay), (&relay, &client)] {
        let addr = peer.local_addr();
        assert!(node.register(PeerRecord::new(
            *peer.public(),
            addr.ip().to_string(),
            addr.port(),
            Role::Client,
            0,
            None,
        )));
    }
    let (client, _discovery, events) = discover(client, identity, Role::Client, &router);
    // Wait for the client's own dial round even if the relay dialled first.
    silent
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    while silent.recv_from(&mut [0; 2048]).unwrap().1 != client.local_addr() {}
    let deadline = Instant::now() + Duration::from_secs(30);
    while client.probe(relay.local_addr(), false) != ProbeState::Established(*relay.public()) {
        assert!(Instant::now() < deadline, "the client never met the relay");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(500));
    let before = client.lookup(*relay.public()).unwrap().last_seen_ms;
    assert!(relay.deliver(*client.public(), b"hello".to_vec()));

    // Delivery only queues the message. Observe its effect before discovery registers the record.
    let mut touched = loop {
        let peer = client.lookup(*relay.public()).unwrap();
        assert!(
            peer.version.is_empty(),
            "discovery already registered the relay"
        );
        if peer.last_seen_ms > before {
            break peer;
        }
        assert!(
            Instant::now() < deadline,
            "the message never refreshed the relay"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let port = silent.local_addr().unwrap().port();
    touched.host = "localhost".into();
    touched.rudp_port = port;
    assert!(client.register(touched));

    wait_for(&events, |e| {
        matches!(e, Event::Searched { connected: 1.., .. })
    });
    let peer = client.lookup(*relay.public()).unwrap();
    assert_eq!(peer.role, Role::Forwarder);
    assert_eq!(peer.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(peer.host, "localhost");
    assert_eq!(peer.rudp_port, port);
}

#[test]
fn test_discovery_says_when_it_cannot_join_and_stops_at_once() {
    // A bound socket that never answers.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let router = silent.local_addr().unwrap().to_string();
    let (_node, discovery, _events) = join(3, Role::Both, &router);
    std::thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    drop(discovery);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );

    let (_node, _discovery, events) = join(4, Role::Both, "not an address");
    let event = events.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(
        matches!(&event, Event::Failed(why) if why.starts_with("cannot join the DHT")),
        "{event:?}"
    );
}
