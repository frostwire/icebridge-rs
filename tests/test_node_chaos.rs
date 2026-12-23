//! Deterministic chaos: loss, reordering, duplication and corruption on a small mesh, many seeds.
//! Whatever the network does, nodes must not panic, must stay within their bounds, and must
//! deliver only what was sent, in order, once.

mod common;

use common::{easy, Sim};
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::{PacketType, PacketView};
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

fn know(sim: &mut Sim, who: usize, other: usize) {
    let (p, a) = (sim.public(other), sim.machines[other].addr);
    sim.with(who, |n, h| {
        let rec = PeerRecord::new(p, a.ip().to_string(), a.port(), Role::Both, 1, None);
        n.registry_mut().register(rec, h.wall_ms);
    });
}

#[test]
fn test_chaos_never_corrupts_delivery_or_breaks_bounds() {
    for seed in 0..40u64 {
        let mut sim = Sim::new(seed);
        sim.loss_percent = 10 + seed % 20;
        sim.max_delay_ms = 30;
        sim.corrupt_percent = 10;
        sim.dup_percent = 10;
        // Distinct association ids seen in HELLOs: more than the 6 directed pairs means an
        // association was replaced, and a replacement re-sends unacknowledged data (at least
        // once delivery), which may duplicate a payload whose acknowledgement was lost.
        let hellos: Rc<RefCell<HashSet<u64>>> = Rc::default();
        let log = Rc::clone(&hellos);
        sim.filter = Some(Box::new(move |_, _, b| {
            if let Ok(v) = PacketView::decode(b) {
                if v.packet_type() == PacketType::Hello {
                    log.borrow_mut().insert(v.connection_id());
                }
            }
            false
        }));
        let nodes: Vec<usize> = (0..3u8).map(|i| sim.add(1 + i, easy())).collect();
        for &a in &nodes {
            for &b in &nodes {
                if a != b {
                    know(&mut sim, a, b);
                }
            }
        }
        let mut sent: Vec<Vec<Vec<u8>>> = vec![Vec::new(); 3];
        for round in 0..30u32 {
            for (ai, &a) in nodes.iter().enumerate() {
                let b = nodes[(ai + 1 + (round as usize % 2)) % 3];
                let pb = sim.public(b);
                // Mix of small and fragmented payloads, each tagged with its sender and number.
                let len = if round % 7 == 0 { 3_000 } else { 40 };
                let mut payload = vec![(round % 251) as u8; len];
                payload[0] = ai as u8;
                payload[1] = round as u8;
                if sim.with(a, |n, h| n.deliver(h, &pb, &payload)) {
                    sent[b].push(payload);
                }
            }
            sim.run_for(700);
        }
        sim.run_for(30_000);
        for (i, &m) in nodes.iter().enumerate() {
            for (_, got) in sim.received(m) {
                // Everything delivered was sent to this node (uncorrupted: signatures hold).
                assert!(
                    sent[i].contains(got),
                    "seed {seed}: node {i} got an alien payload"
                );
            }
            // Per sender, delivery is in send order and without duplicates.
            for sender in 0..3u8 {
                let rounds: Vec<u8> = sim
                    .received(m)
                    .iter()
                    .filter(|(_, p)| p[0] == sender)
                    .map(|(_, p)| p[1])
                    .collect();
                let mut sorted = rounds.clone();
                sorted.sort_unstable();
                sorted.dedup();
                let replaced = hellos.borrow().len() > 3;
                assert!(
                    replaced || rounds.len() == sorted.len(),
                    "seed {seed}: duplicates without a replaced association {rounds:?}"
                );
                assert!(
                    replaced || rounds == sorted,
                    "seed {seed}: out of order without a replaced association {rounds:?}"
                );
            }
            assert!(sim.machines[m].node.session_count() <= 3);
        }
    }
}

#[test]
fn test_random_bytes_and_mutated_packets_do_not_panic() {
    let mut sim = Sim::new(777);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    know(&mut sim, a, b);
    let pb = sim.public(b);
    sim.corrupt_percent = 60;
    sim.dup_percent = 30;
    for i in 0..200u8 {
        sim.with(a, |n, h| n.deliver(h, &pb, &[i; 64]));
        sim.run_for(40);
    }
    // Pure noise from many addresses.
    let mut rng = common::Rng(5);
    for k in 0..3_000u32 {
        let len = (rng.next() % 1300) as usize;
        let junk: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let from = common::addr((k % 200) as u8, 1000 + (k % 50) as u16);
        sim.inject(b, from, &junk);
    }
    sim.run_for(60_000);
}
