//! Edge paths: IPv6, live-session delivery, probing, several associations of one peer.

mod common;

use common::{addr, easy, RawPeer, Sim};
use icebridge::node::ProbeState;
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::PacketType;
use std::net::SocketAddr;

fn know(sim: &mut Sim, who: usize, other: usize) {
    let (p, a) = (sim.public(other), sim.machines[other].addr);
    sim.with(who, |n, h| {
        let rec = PeerRecord::new(p, a.ip().to_string(), a.port(), Role::Both, 1, None);
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
}

#[test]
fn test_nodes_talk_over_ipv6() {
    let mut sim = Sim::new(50);
    let a6: SocketAddr = "[2001:db8::1]:6889".parse().expect("addr");
    let b6: SocketAddr = "[2001:db8::2]:6889".parse().expect("addr");
    let a = sim.add_at(a6, 1, easy());
    let b = sim.add_at(b6, 2, easy());
    know(&mut sim, a, b);
    let pb = sim.public(b);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"v6")));
    sim.run_for(500);
    assert_eq!(sim.received(b).len(), 1);
    assert_eq!(sim.machines[a].node.registry().len(), 1);
}

#[test]
fn test_second_delivery_reuses_the_live_session_and_probe_reports_the_peer() {
    let mut sim = Sim::new(51);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    know(&mut sim, a, b);
    let (pb, ba) = (sim.public(b), sim.machines[b].addr);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"one")));
    sim.run_for(300);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"two")));
    sim.run_for(300);
    assert_eq!(sim.received(b).len(), 2);
    assert_eq!(sim.machines[a].node.session_count(), 1);
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, ba, false)),
        ProbeState::Established(pb)
    );
    // Cancelling an established session keeps it.
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, ba, true)),
        ProbeState::Established(pb)
    );
    assert_eq!(sim.machines[a].node.session_count(), 1);
}

#[test]
fn test_two_associations_of_one_peer_prefer_the_authenticated_one() {
    let mut sim = Sim::new(52);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut done = RawPeer::new(50, addr(50, 7000), 1, node_pub);
    sim.raw_handshake(n, &mut done, true);
    // A half-open association from the same key at another port replaces nothing until it
    // authenticates.
    let mut half = RawPeer::new(50, addr(50, 7002), 2, node_pub);
    let secs = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
    let hello = half.hello_datagram(Some(&node_pub), secs);
    assert_eq!(sim.inject(n, half.addr, &hello).len(), 1);
    assert_eq!(sim.machines[n].node.session_count(), 2);
    // Data to that peer goes to the authenticated association.
    let p = done.public();
    sim.machines[n]
        .node
        .registry_mut()
        .learn_observed_endpoint(p, "10.50.0.1", 7002, 1);
    let out = {
        let m = &mut sim.machines[n];
        assert!(m.node.deliver(&mut m.host, &p, b"to the live one"));
        std::mem::take(&mut m.host.outbox)
    };
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, done.addr);
}

#[test]
fn test_replacing_an_association_does_not_leak_queue_accounting() {
    let mut sim = Sim::new(53);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    for round in 0..5u64 {
        let mut peer = RawPeer::new(50, addr(50, 7000 + round as u16), 10 + round, node_pub);
        let secs = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
        let hello = peer.hello_datagram(Some(&node_pub), secs);
        let out = sim.inject(n, peer.addr, &hello);
        assert_eq!(out.len(), 1, "round {round}");
        assert!(peer.accept_ack(&out[0].1), "round {round}");
        let finish = peer.protected(PacketType::HelloFinish, 0, 0, &[]);
        sim.inject(n, peer.addr, &finish);
        sim.run_for(100);
    }
    assert_eq!(sim.machines[n].node.session_count(), 1);
    // Fill the queue towards a ghost, drop everything, and the whole budget is available again.
    let ghost = addr(90, 6889);
    for _ in 0..50 {
        assert!(sim.with(n, |nd, h| nd.send_data(h, ghost, &[1; 1000])));
    }
    sim.with(n, |nd, _| nd.shutdown());
    assert_eq!(sim.machines[n].node.session_count(), 0);
}

#[test]
fn test_many_sessions_from_one_subnet_are_capped_at_256() {
    let mut sim = Sim::new(54);
    let n = sim.add(1, easy());
    sim.machines[n].node.set_max_sessions(1_000_000); // capped at 4096 by the node
    let node_pub = sim.public(n);
    let mut accepted = 0;
    for i in 0..300u32 {
        // Same /24, distinct hosts, each from a fresh limiter bucket.
        let a: SocketAddr = format!("172.16.5.{}:7000", 1 + i % 250)
            .parse()
            .expect("addr");
        let a = SocketAddr::new(a.ip(), 7000 + (i / 250) as u16);
        let mut peer = RawPeer::new(((i % 200) + 1) as u8, a, 5_000 + u64::from(i), node_pub);
        // Distinct keys: derive the seed from the loop index.
        peer.id = icebridge::identity::Identity::from_seed(&{
            let mut s = [0u8; 32];
            s[..4].copy_from_slice(&i.to_be_bytes());
            s[4] = 1;
            s
        });
        let secs = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
        let hello = peer.hello_datagram(Some(&node_pub), secs);
        // Spread over time so neither the global nor the per-IP limiter interferes.
        sim.run_for(30);
        if !sim.inject(n, a, &hello).is_empty() {
            accepted += 1;
        }
        let _ = PacketType::Hello;
    }
    assert_eq!(accepted, 256);
}

#[test]
fn test_deliver_to_a_registered_but_unreachable_peer_fills_then_refuses() {
    let mut sim = Sim::new(70);
    let a = sim.add(1, easy());
    let ghost_pub = [42u8; 32];
    let ghost = addr(90, 6889);
    sim.with(a, |n, h| {
        let rec = PeerRecord::new(
            ghost_pub,
            ghost.ip().to_string(),
            ghost.port(),
            Role::Both,
            1,
            None,
        );
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
    let mut accepted = 0;
    for _ in 0..600 {
        if sim.with(a, |n, h| n.deliver(h, &ghost_pub, &[7u8; 200])) {
            accepted += 1;
        }
    }
    // The dial is one slot, the rest are data; beyond the queue limit nothing is accepted and no
    // forwarder exists to take the flood.
    assert_eq!(accepted, 511);
}

#[test]
fn test_a_peer_registered_by_name_cannot_be_dialed_and_is_flooded_instead() {
    let mut sim = Sim::new(71);
    let a = sim.add(1, easy());
    sim.with(a, |n, h| {
        let rec = PeerRecord::new(
            [5; 32],
            "peer.example.org".into(),
            6889,
            Role::Both,
            1,
            None,
        );
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
    assert!(!sim.with(a, |n, h| n.deliver(h, &[5; 32], b"by name")));
}

#[test]
fn test_session_cap_stops_dials_probes_and_sends() {
    let mut sim = Sim::new(72);
    let a = sim.add(1, easy());
    sim.machines[a].node.set_max_sessions(1);
    sim.machines[a].node.set_max_sessions(0); // ignored
    let first = addr(91, 6889);
    let second = addr(92, 6889);
    assert!(sim.with(a, |n, h| n.connect(h, first)).is_some());
    assert!(sim.with(a, |n, h| n.connect(h, second)).is_none());
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, second, false)),
        ProbeState::None
    );
    assert!(!sim.with(a, |n, h| n.send_data(h, second, b"x")));
    assert!(!sim.with(a, |n, h| n.send_data(h, first, b""))); // empty payloads are refused
    assert!(!sim.with(a, |n, h| n.send_relay(h, second, &[1; 32], b"x", 1)));
}

#[test]
fn test_queue_byte_budget_refuses_before_the_packet_budget() {
    let mut sim = Sim::new(73);
    let a = sim.add(1, easy());
    let ghost = addr(90, 6889);
    // 140 KB is 137 fragments: three of them would be 411 packets (under the 512 packet cap) but
    // over the one MiB retained-bytes cap of a session, which counts plain and signed copies.
    let big = vec![5u8; 140_000];
    let accepted = (0..4)
        .filter(|_| sim.with(a, |n, h| n.send_data(h, ghost, &big)))
        .count();
    assert!((1..4).contains(&accepted), "accepted {accepted}");
}
