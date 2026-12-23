//! Relay forwarding, replacement of associations, queue limits and API edge cases.

mod common;

use common::{addr, easy, plain, RawPeer, Sim};
use icebridge::node::{Config, ProbeState};
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::PacketType;

fn know(sim: &mut Sim, who: usize, other: usize, role: Role) {
    let (p, a) = (sim.public(other), sim.machines[other].addr);
    sim.with(who, |n, h| {
        let rec = PeerRecord::new(p, a.ip().to_string(), a.port(), role, 1, None);
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
}

#[test]
fn test_relay_through_a_forwarder_reaches_a_peer_the_sender_cannot_dial() {
    let mut sim = Sim::new(21);
    let a = sim.add(1, easy());
    let f = sim.add(2, easy());
    let b = sim.add(3, easy());
    know(&mut sim, a, f, Role::Forwarder);
    know(&mut sim, f, b, Role::Client);
    let (pf, pb) = (sim.public(f), sim.public(b));
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"through the mesh")));
    sim.run_for(2_000);
    // B hears it from the forwarder's session, with the payload intact.
    assert_eq!(sim.received(b), &[(pf, b"through the mesh".to_vec())]);
}

#[test]
fn test_relay_stops_when_no_forwarder_knows_the_target() {
    let mut sim = Sim::new(22);
    let a = sim.add(1, easy());
    let f = sim.add(2, easy());
    know(&mut sim, a, f, Role::Forwarder);
    let ghost = [77u8; 32];
    // Accepted by the next hop (the forwarder owns it) but it goes nowhere: the TTL runs out.
    assert!(sim.with(a, |n, h| n.deliver(h, &ghost, b"lost")));
    sim.run_for(3_000);
    assert!(sim.machines.iter().all(|m| m.host.received.is_empty()));
}

#[test]
fn test_deliver_to_self_and_to_unknown_peers() {
    let mut sim = Sim::new(23);
    let a = sim.add(1, easy());
    let me = sim.public(a);
    assert!(sim.with(a, |n, h| n.deliver(h, &me, b"loopback")));
    assert_eq!(sim.received(a), &[(me, b"loopback".to_vec())]);
    // Nobody to forward through.
    assert!(!sim.with(a, |n, h| n.deliver(h, &[5; 32], b"x")));
    // Empty and oversize payloads are refused.
    assert!(!sim.with(a, |n, h| n.deliver(h, &me, b"")));
    assert!(!sim.with(a, |n, h| n.deliver(h, &me, &vec![0u8; 262_145])));
}

#[test]
fn test_payload_over_relay_cap_is_not_flooded() {
    let mut sim = Sim::new(24);
    let a = sim.add(1, easy());
    let f = sim.add(2, easy());
    know(&mut sim, a, f, Role::Forwarder);
    let big = vec![1u8; 2_000]; // fragmentable but over the 959-byte relay cap
    assert!(!sim.with(a, |n, h| n.deliver(h, &[5; 32], &big)));
}

#[test]
fn test_send_relay_validates_its_arguments() {
    let mut sim = Sim::new(25);
    let a = sim.add(1, easy());
    let f = sim.add(2, easy());
    let fa = sim.machines[f].addr;
    assert!(sim.with(a, |n, h| n.send_relay(h, fa, &[5; 32], b"ok", 3)));
    assert!(!sim.with(a, |n, h| n.send_relay(h, fa, &[5; 32], b"", 3)));
    assert!(!sim.with(a, |n, h| n.send_relay(h, fa, &[5; 32], b"ok", -1)));
    assert!(!sim.with(a, |n, h| n.send_relay(h, fa, &[5; 32], b"ok", 7)));
    assert!(!sim.with(a, |n, h| n.send_relay(h, fa, &[5; 32], &[0u8; 960], 3)));
}

#[test]
fn test_probe_reports_nothing_for_invalid_or_own_addresses() {
    let mut sim = Sim::new(26);
    let a = sim.add(1, easy());
    let own = sim.machines[a].addr;
    let unspecified = "0.0.0.0:6889".parse().expect("addr");
    let multicast = "224.0.0.1:6889".parse().expect("addr");
    let zero_port = "10.9.9.9:0".parse().expect("addr");
    for bad in [own, unspecified, multicast, zero_port] {
        assert_eq!(sim.with(a, |n, h| n.probe(h, bad, false)), ProbeState::None);
    }
    let nobody = addr(90, 6889);
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, nobody, true)),
        ProbeState::None
    );
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, nobody, false)),
        ProbeState::Pending
    );
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, nobody, true)),
        ProbeState::None
    );
    assert_eq!(sim.machines[a].node.session_count(), 0);
}

#[test]
fn test_connect_with_a_known_identity_refuses_a_different_one() {
    let mut sim = Sim::new(27);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let ba = sim.machines[b].addr;
    assert!(sim.with(a, |n, h| n.connect(h, ba)).is_some());
    // Registering a different key at the same address, then dialing it, must not reuse the
    // session that has no (or another) pinned identity.
    sim.with(a, |n, h| {
        n.registry_mut().learn_observed_endpoint(
            [99; 32],
            &ba.ip().to_string(),
            ba.port(),
            h.wall_ms,
        );
    });
    let pinned_elsewhere = sim.with(a, |n, h| n.send_data(h, ba, b"x"));
    assert!(!pinned_elsewhere);
}

#[test]
fn test_hole_punch_packets_are_ignored() {
    let mut sim = Sim::new(28);
    let a = sim.add(1, easy());
    let from = addr(60, 5);
    assert!(sim
        .inject(a, from, &plain(PacketType::HolePunch, 1, b"x"))
        .is_empty());
    assert!(sim
        .inject(a, from, &plain(PacketType::HolePunchResponse, 1, b"x"))
        .is_empty());
}

#[test]
fn test_pending_queue_is_bounded_and_reports_refusal() {
    let mut sim = Sim::new(29);
    let a = sim.add(1, easy());
    let ghost = addr(90, 6889);
    let mut accepted = 0;
    // Nothing is ever acknowledged, so the per-session queue fills up.
    for _ in 0..600 {
        if sim.with(a, |n, h| n.send_data(h, ghost, &[1u8; 100])) {
            accepted += 1;
        }
    }
    // One slot is the HELLO.
    assert_eq!(accepted, 511);
}

#[test]
fn test_new_hello_from_a_known_peer_replaces_the_old_association_and_keeps_its_queue() {
    let mut sim = Sim::new(30);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut first = RawPeer::new(50, addr(50, 7000), 111, node_pub);
    sim.raw_handshake(n, &mut first, true);
    assert_eq!(sim.machines[n].node.session_count(), 1);
    // Queue data to the peer, which it never acknowledges.
    let p = first.public();
    sim.machines[n]
        .node
        .registry_mut()
        .learn_observed_endpoint(p, "10.50.0.1", 7000, 1);
    assert!(sim.with(n, |nd, h| nd.deliver(h, &p, b"unacked")));
    // The peer restarts with a new connection id from a new port and says HELLO again.
    let mut second = RawPeer::new(50, addr(50, 7001), 222, node_pub);
    let secs = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
    let hello = second.hello_datagram(Some(&node_pub), secs);
    let out = sim.inject(n, second.addr, &hello);
    assert_eq!(out.len(), 1);
    assert!(second.accept_ack(&out[0].1));
    assert_eq!(
        sim.machines[n].node.session_count(),
        2,
        "the old association stays until the new one authenticates"
    );
    // Finish the handshake: the carried-over data is sent on the new association.
    let finish = second.protected(PacketType::HelloFinish, 0, 0, &[]);
    let out = sim.inject(n, second.addr, &finish);
    let kinds: Vec<_> = out
        .iter()
        .filter_map(|(_, d)| second.open(d).map(|o| o.0))
        .collect();
    assert_eq!(
        sim.machines[n].node.session_count(),
        1,
        "old association replaced"
    );
    assert!(kinds.contains(&PacketType::HelloReady));
    assert!(
        kinds.contains(&PacketType::Data),
        "queued data moved: {kinds:?}"
    );
}

#[test]
fn test_simultaneous_dial_ends_with_one_association() {
    let mut sim = Sim::new(31);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let (aa, ba) = (sim.machines[a].addr, sim.machines[b].addr);
    sim.with(a, |n, h| n.connect(h, ba));
    sim.with(b, |n, h| n.connect(h, aa));
    sim.run_for(3_000);
    let (pa, pb) = (sim.public(a), sim.public(b));
    assert!(sim.machines[a].node.is_established(&pb));
    assert!(sim.machines[b].node.is_established(&pa));
    // Data flows afterwards whichever association survived.
    know(&mut sim, a, b, Role::Both);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"after the tie")));
    sim.run_for(2_000);
    assert_eq!(sim.received(b).len(), 1);
}

#[test]
fn test_shutdown_drops_everything_and_refuses_new_work() {
    let mut sim = Sim::new(32);
    let a = sim.add(1, easy());
    let ghost = addr(90, 6889);
    sim.with(a, |n, h| n.connect(h, ghost));
    sim.with(a, |n, _| n.shutdown());
    assert_eq!(sim.machines[a].node.session_count(), 0);
    assert!(sim.with(a, |n, h| n.connect(h, ghost)).is_none());
    assert!(!sim.with(a, |n, h| n.deliver(h, &[5; 32], b"x")));
    sim.with(a, |n, h| n.on_timeout(h));
    assert_eq!(
        sim.inject(a, ghost, &plain(PacketType::Hello, 1, &[0; 168]))
            .len(),
        0
    );
}

#[test]
fn test_config_defaults_match_the_java_node() {
    let c = Config::default();
    assert_eq!(
        (c.identity_difficulty, c.max_sessions, c.mesh_hop_ttl),
        (20, 1024, 3)
    );
}

#[test]
fn test_flood_through_several_forwarders_reaches_the_target_at_least_once() {
    let mut sim = Sim::new(60);
    let a = sim.add(1, easy());
    let fs: Vec<usize> = (2..=5u8).map(|i| sim.add(i, easy())).collect();
    let b = sim.add(9, easy());
    for &f in &fs {
        know(&mut sim, a, f, Role::Forwarder);
        know(&mut sim, f, b, Role::Client);
    }
    let pb = sim.public(b);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"flooded")));
    sim.run_for(3_000);
    // Each forwarder that took the frame relays it: delivery is at-least-once, not exactly-once.
    assert!(!sim.received(b).is_empty());
    assert!(sim.received(b).iter().all(|(_, p)| p == b"flooded"));
    // A second flood finds live sessions on the forwarders towards B.
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"again")));
    sim.run_for(3_000);
    assert!(sim.received(b).iter().any(|(_, p)| p == b"again"));
}

#[test]
fn test_forwarder_reuses_its_live_session_to_the_target() {
    let mut sim = Sim::new(61);
    let a = sim.add(1, easy());
    let f = sim.add(2, easy());
    let b = sim.add(3, easy());
    know(&mut sim, a, f, Role::Forwarder);
    know(&mut sim, f, b, Role::Client);
    let pb = sim.public(b);
    for i in 0..3u8 {
        assert!(sim.with(a, |n, h| n.deliver(h, &pb, &[i; 20])));
        sim.run_for(1_000);
    }
    assert_eq!(sim.received(b).len(), 3);
    assert_eq!(sim.machines[f].node.session_count(), 2);
}
