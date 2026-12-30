//! Rendezvous on a private DHT of a few nodes on loopback: announce, find, and publish and
//! fetch an identity record. Not built without the feature `dht`.
#![cfg(feature = "dht")]

use icebridge::dht::DhtSettings;
use icebridge::dht::Rendezvous;
use icebridge::identity::Identity;
use icebridge::identity_record::IdentityRecord;
use icebridge::rendezvous::TOPIC_PEERS;
use std::time::Duration;

fn network(n: usize) -> Vec<Rendezvous> {
    let settings = DhtSettings {
        restrict_routing_ips: false,
        restrict_search_ips: false,
        ignore_dark_internet: false,
        ..DhtSettings::default()
    };
    let first = Rendezvous::bind_with("127.0.0.1:0".parse().unwrap(), settings.clone()).unwrap();
    let seed = first.local_addr();
    let mut nodes = vec![first];
    for _ in 1..n {
        let node = Rendezvous::bind_with("127.0.0.1:0".parse().unwrap(), settings.clone()).unwrap();
        node.bootstrap_endpoints(vec![seed]).unwrap();
        nodes.push(node);
    }
    // Let the routing tables fill.
    std::thread::sleep(Duration::from_millis(800));
    nodes
}

#[test]
fn test_nodes_announce_and_find_each_other_on_a_private_dht() {
    let nodes = network(6);
    assert!(nodes[1].routing_nodes().unwrap() > 0);
    nodes[1].announce_peer(7001).unwrap();
    nodes[2].announce_relay(7002).unwrap();
    nodes[3].announce_bootstrap(7003).unwrap();
    nodes[3]
        .announce_heartbeat(1_764_806_400_000, 7004)
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let peers = nodes[5].find(TOPIC_PEERS, Duration::from_secs(5));
    assert!(peers.iter().any(|p| p.port() == 7001), "{peers:?}");
    let relays = nodes[5].find("frostwire-relays-v1", Duration::from_secs(5));
    assert!(relays.iter().any(|p| p.port() == 7002), "{relays:?}");
    let boots = nodes[4].find("frostwire-bootstrap-v1", Duration::from_secs(5));
    assert!(boots.iter().any(|p| p.port() == 7003), "{boots:?}");
    let beats = nodes[4].find("frostwire-heartbeat-v1-490224", Duration::from_secs(5));
    assert!(beats.iter().any(|p| p.port() == 7004), "{beats:?}");
    for n in nodes {
        n.shutdown();
    }
}

#[test]
fn test_an_identity_record_is_published_and_fetched_and_republished_with_a_higher_sequence() {
    let nodes = network(6);
    let id = Identity::from_seed(&[7; 32]);
    let record =
        IdentityRecord::create_signed(&id, [9; 32], 6888, 6889, "BOTH", 34, "1.0", 1_764_806_400);
    let stored = nodes[1].publish_identity(&id, &record).unwrap();
    assert!(stored > 0, "stored on {stored} nodes");
    let fetched = nodes[5].fetch_identity(id.public()).expect("record");
    assert_eq!(fetched, record);
    // A newer record replaces it.
    let newer = record.with_updated_last_seen(&id, 1_764_807_000).unwrap();
    nodes[1].publish_identity(&id, &newer).unwrap();
    assert_eq!(nodes[4].fetch_identity(id.public()), Some(newer));
    // Nobody published this one.
    assert!(nodes[2].fetch_identity(&[1; 32]).is_none());
    for n in nodes {
        n.shutdown();
    }
}
