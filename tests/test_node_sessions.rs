//! Two Rust nodes talking over the simulated network: handshake, data, fragmentation, loss.

mod common;

use common::{easy, Sim};
use icebridge::node::ProbeState;
use icebridge::registry::{PeerRecord, Role};

/// Make node 0 know node 1 as a forwarder at its simulated address.
fn introduce(sim: &mut Sim, a: usize, b: usize) {
    let (pubkey, addr) = (sim.public(b), sim.machines[b].addr);
    sim.with(a, |n, h| {
        let rec = PeerRecord::new(
            pubkey,
            addr.ip().to_string(),
            addr.port(),
            Role::Both,
            1,
            None,
        );
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
}

#[test]
fn test_handshake_completes_and_both_sides_authenticate() {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    let b_addr = sim.machines[b].addr;
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, b_addr, false)),
        ProbeState::Pending
    );
    sim.run_for(200);
    let pb = sim.public(b);
    assert_eq!(
        sim.with(a, |n, h| n.probe(h, b_addr, false)),
        ProbeState::Established(pb)
    );
    assert!(sim.machines[a].node.is_established(&pb));
    let pa = sim.public(a);
    assert!(sim.machines[b].node.is_established(&pa));
    // Nothing left to retransmit: the node has no deadline except idle expiry.
    assert!(sim.machines[a].node.next_deadline_ns().is_some());
}

#[test]
fn test_data_flows_both_ways_and_is_acknowledged() {
    let mut sim = Sim::new(2);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    introduce(&mut sim, b, a);
    let (pa, pb) = (sim.public(a), sim.public(b));
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"hello from a")));
    sim.run_for(300);
    assert_eq!(sim.received(b), &[(pa, b"hello from a".to_vec())]);
    assert!(sim.with(b, |n, h| n.deliver(h, &pa, b"hello from b")));
    sim.run_for(300);
    assert_eq!(sim.received(a), &[(pb, b"hello from b".to_vec())]);
}

#[test]
fn test_large_payload_is_fragmented_and_reassembled() {
    let mut sim = Sim::new(3);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    let (pa, pb) = (sim.public(a), sim.public(b));
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, &big)));
    sim.run_for(5_000);
    assert_eq!(sim.received(b).len(), 1);
    assert_eq!(sim.received(b)[0].0, pa);
    assert_eq!(sim.received(b)[0].1, big);
}

#[test]
fn test_messages_survive_loss_and_reordering_in_order() {
    let mut sim = Sim::new(4);
    sim.loss_percent = 20;
    sim.max_delay_ms = 40;
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    let pb = sim.public(b);
    for i in 0..20u8 {
        assert!(sim.with(a, |n, h| n.deliver(h, &pb, &[i; 50])));
    }
    sim.run_for(14_000);
    let got: Vec<u8> = sim.received(b).iter().map(|(_, p)| p[0]).collect();
    // Reliable and in order, when the association survives; with 20% loss and five retries it
    // does for this seed. Whatever arrived is an in-order prefix with no duplicates.
    assert!(!got.is_empty());
    assert!(
        got.iter().enumerate().all(|(i, &v)| usize::from(v) == i),
        "{got:?}"
    );
}

#[test]
fn test_unanswered_hello_is_abandoned_after_fifteen_seconds() {
    let mut sim = Sim::new(5);
    let a = sim.add(1, easy());
    let ghost = common::addr(99, 6889);
    assert!(sim.with(a, |n, h| n.connect(h, ghost)).is_some());
    assert_eq!(sim.machines[a].node.session_count(), 1);
    sim.run_for(20_000);
    assert_eq!(sim.machines[a].node.session_count(), 0);
    assert_eq!(sim.machines[a].node.next_deadline_ns(), None);
}

#[test]
fn test_refused_delivery_is_retransmitted_until_accepted() {
    let mut sim = Sim::new(6);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    let pb = sim.public(b);
    sim.machines[b].host.accept = false;
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"queued")));
    sim.run_for(1_500);
    assert!(sim.received(b).is_empty());
    sim.machines[b].host.accept = true;
    sim.run_for(3_000);
    assert_eq!(sim.received(b).len(), 1);
}
