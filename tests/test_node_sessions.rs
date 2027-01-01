//! Two Rust nodes talking over the simulated network: handshake, data, fragmentation, loss.

mod common;

use common::{addr, easy, RawPeer, Rng, Sim};
use icebridge::node::{Config, ProbeState};
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::{PacketType, PacketView};
use std::net::SocketAddr;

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

/// Two nodes (seeds 1 and 2) that dialled each other once, by address.
fn connected(seed: u64, config: Config) -> (Sim, usize, usize) {
    let mut sim = Sim::new(seed);
    let a = sim.add(1, easy());
    let b = sim.add(2, config);
    introduce(&mut sim, a, b);
    let b_addr = sim.machines[b].addr;
    sim.with(a, |n, h| n.probe(h, b_addr, false));
    sim.run_for(200);
    (sim, a, b)
}

/// The HELLOs machine `a` signs when it discovers `count` other addresses: what whoever listens
/// there can replay, each with the address to replay it from.
fn discovery_hellos(sim: &mut Sim, a: usize, count: u8) -> Vec<(std::net::SocketAddr, Vec<u8>)> {
    (0..count)
        .map(|i| {
            let m = addr(60 + i, 6889);
            let mut captured = Vec::new();
            let machine = &mut sim.machines[a];
            machine.host.now_ns = sim.now_ns;
            machine.node.probe(&mut machine.host, m, false);
            for (to, bytes) in std::mem::take(&mut machine.host.outbox) {
                if to == m {
                    captured = bytes;
                }
            }
            (m, captured)
        })
        .collect()
}

/// Replace the last machine by a new process with the same key, at `address`.
fn restart(sim: &mut Sim, index: usize, seed_byte: u8, address: std::net::SocketAddr) -> usize {
    assert_eq!(index, sim.machines.len() - 1);
    sim.machines.pop();
    let new = sim.add_at(address, seed_byte, easy());
    // A new process draws new connection ids and nonces.
    sim.machines[new].host.rng = Rng(0xFEED_0000 + u64::from(seed_byte));
    new
}

fn payloads(sim: &Sim, i: usize) -> Vec<Vec<u8>> {
    sim.received(i).iter().map(|r| r.1.clone()).collect()
}

/// A HELLO carries no destination address, so whoever was sent one can replay it to a third node.
/// However often that happens the live association and its traffic survive, and the replays hold a
/// bounded number of sessions.
#[test]
fn test_replayed_hellos_never_replace_a_live_association() {
    let (mut sim, a, b) = connected(20, easy());
    let (pa, pb) = (sim.public(a), sim.public(b));
    let replays = discovery_hellos(&mut sim, a, 8);
    for round in 0..50u8 {
        for (from, hello) in &replays {
            sim.inject(b, *from, hello);
        }
        assert!(sim.machines[b].node.is_established(&pa), "round {round}");
        assert!(sim.machines[b].node.session_count() <= 5, "round {round}");
        assert!(sim.with(b, |n, h| n.deliver(h, &pa, &[round])));
        assert!(sim.with(a, |n, h| n.deliver(h, &pb, &[round])));
        sim.run_for(2_000);
    }
    let all: Vec<Vec<u8>> = (0..50u8).map(|r| vec![r]).collect();
    assert_eq!(payloads(&sim, a), all);
    assert_eq!(payloads(&sim, b), all);
}

/// A restarted peer reconnects although replayed HELLOs fill every place kept for unfinished
/// handshakes, and what was queued for it (a whole fragmented message among it) arrives once, in
/// order.
#[test]
fn test_restarted_peer_gets_the_queue_once_in_order_despite_replayed_hellos() {
    let (mut sim, a, b) = connected(21, easy());
    let (pb, a_addr, b_addr) = (sim.public(b), sim.machines[a].addr, sim.machines[b].addr);
    let replays = discovery_hellos(&mut sim, b, 6);
    for (from, hello) in &replays {
        sim.inject(a, *from, hello);
    }
    // B is dead: nothing below is acknowledged.
    let big = vec![7u8; 10_000];
    let sent = [b"first".to_vec(), big, b"last".to_vec()];
    sim.filter = Some(Box::new(move |_, to, _| to == b_addr));
    for m in &sent {
        assert!(sim.with(a, |n, h| n.deliver(h, &pb, m)));
    }
    sim.run_for(100);
    sim.filter = None;
    let b = restart(&mut sim, b, 2, b_addr);
    sim.with(b, |n, h| n.probe(h, a_addr, false));
    sim.run_for(30_000);
    assert_eq!(payloads(&sim, b), sent);
    assert_eq!(sim.machines[a].node.pending_packets(), 0);
}

/// When the head of a fragmented message was acknowledged by the old process, its tail cannot be
/// reassembled by the new one: it is dropped instead of blocking what was queued behind it.
#[test]
fn test_half_sent_message_does_not_block_a_restarted_peer() {
    let (mut sim, a, b) = connected(22, easy());
    let (pb, a_addr, b_addr) = (sim.public(b), sim.machines[a].addr, sim.machines[b].addr);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, &vec![7u8; 100 * 1024])));
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"behind it")));
    sim.run_for(5);
    let left = sim.machines[a].node.pending_packets();
    assert!(
        left > 1 && left < 101,
        "want a half-sent message, pending={left}"
    );
    let b = restart(&mut sim, b, 2, b_addr);
    sim.with(b, |n, h| n.probe(h, a_addr, false));
    sim.run_for(30_000);
    assert_eq!(payloads(&sim, b), [b"behind it".to_vec()]);
}

/// A peer that restarts on another address reconnects, also when it is dialled there at the same
/// moment, whichever key is lower, and with the table already full. It takes over the queue unless
/// our own dial won the tie.
#[test]
fn test_restart_on_a_new_address_reconnects_and_moves_the_queue() {
    for (both_dial, max_sessions) in [(false, 1024), (true, 1024), (false, 1)] {
        for restarts_b in [true, false] {
            let cfg = Config {
                max_sessions,
                ..easy()
            };
            let mut sim = Sim::new(23);
            let (first, second) = if restarts_b { (1, 2) } else { (2, 1) };
            let a = sim.add(first, cfg);
            let b = sim.add(second, easy());
            let b_addr = sim.machines[b].addr;
            sim.with(a, |n, h| n.probe(h, b_addr, false));
            sim.run_for(200);
            let (pa, pb, a_addr) = (sim.public(a), sim.public(b), sim.machines[a].addr);
            introduce(&mut sim, a, b);
            sim.filter = Some(Box::new(move |_, to, _| to == b_addr));
            assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"queued")));
            sim.run_for(100);
            let moved = addr(77, 7000);
            let b = restart(&mut sim, b, second, moved);
            sim.with(b, |n, h| n.probe(h, a_addr, false));
            if both_dial {
                sim.with(a, |n, h| n.probe(h, moved, false));
            }
            sim.run_for(30_000);
            let case = format!("both_dial={both_dial} max={max_sessions} b={restarts_b}");
            assert!(sim.machines[a].node.is_established(&pb), "{case}");
            assert!(sim.machines[b].node.is_established(&pa), "{case}");
            // When both dial and our key is the lower one, our dial wins and the peer's HELLO is
            // ignored: nothing proves the old association is dead, so its queue is not moved.
            let expected = if both_dial && pa < pb {
                Vec::new()
            } else {
                vec![b"queued".to_vec()]
            };
            assert_eq!(payloads(&sim, b), expected, "{case}");
            assert!(sim.with(b, |n, h| n.deliver(h, &pa, b"back")), "{case}");
            sim.run_for(1_000);
            assert_eq!(payloads(&sim, a), [b"back".to_vec()], "{case}");
        }
    }
}

/// Register `pubkey` at `address` on machine `i`, newer than any earlier record.
fn record(sim: &mut Sim, i: usize, pubkey: [u8; 32], address: SocketAddr, bump: u64) {
    sim.with(i, |n, h| {
        let rec = PeerRecord::new(
            pubkey,
            address.ip().to_string(),
            address.port(),
            Role::Both,
            h.wall_ms + bump,
            None,
        );
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
}

/// Fill the authenticated association of A to B with `first`, and a second dial of A to another
/// address of B with `second`, all unacknowledged; then B restarts at a third address and dials
/// A. Returns the network after A moved what it could, and B's new index.
fn two_queues_into_a_restarted_peer(first: &[Vec<u8>], second: &[Vec<u8>]) -> (Sim, usize, usize) {
    let (mut sim, a, b) = connected(24, easy());
    let (pb, a_addr) = (sim.public(b), sim.machines[a].addr);
    sim.filter = Some(Box::new(|_, _, _| true));
    for p in first {
        assert!(sim.with(a, |n, h| n.deliver(h, &pb, p)));
    }
    let other = addr(50, 6889);
    record(&mut sim, a, pb, other, 2);
    for p in second {
        assert!(sim.with(a, |n, h| n.send_data(h, other, p)));
    }
    sim.filter = None;
    let b = restart(&mut sim, b, 2, addr(51, 6889));
    sim.with(b, |n, h| n.probe(h, a_addr, false));
    sim.run_for(20_000);
    (sim, a, b)
}

/// The new association works after the move: nothing is left and a fresh message arrives.
fn assert_usable(sim: &mut Sim, a: usize, b: usize) {
    let pb = sim.public(b);
    assert!(sim.machines[a].node.is_established(&pb));
    assert_eq!(sim.machines[a].node.pending_packets(), 0);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"after the move")));
    sim.run_for(20_000);
    assert_eq!(payloads(sim, b).last(), Some(&b"after the move".to_vec()));
}

/// Queues that together pass the 512-packet cap move as far as they fit, without a gap in the
/// sequence numbers.
#[test]
fn test_moving_more_packets_than_a_session_holds_leaves_no_sequence_gap() {
    let messages =
        |r: std::ops::Range<u16>| -> Vec<Vec<u8>> { r.map(|i| i.to_be_bytes().to_vec()).collect() };
    let (mut sim, a, b) = two_queues_into_a_restarted_peer(&messages(0..300), &messages(300..520));
    assert_eq!(payloads(&sim, b), messages(0..512));
    assert_usable(&mut sim, a, b);
}

/// The same at the byte cap: nothing after the first message that does not fit is queued, however
/// small.
#[test]
fn test_moving_more_bytes_than_a_session_holds_stops_at_the_first_that_does_not_fit() {
    let big = vec![0xAB; 1000];
    let mut second = vec![big.clone(); 100];
    second.push(b"small".to_vec());
    let (mut sim, a, b) = two_queues_into_a_restarted_peer(&vec![big.clone(); 400], &second);
    let got = payloads(&sim, b);
    assert!(got.len() > 400 && got.len() < 500, "{}", got.len());
    assert!(got.iter().all(|p| *p == big));
    assert_usable(&mut sim, a, b);
}

/// A fragmented message that does not fit is left out whole, so the peer's reassembler is not
/// left waiting for the rest of it.
#[test]
fn test_moving_a_queue_never_cuts_a_fragmented_message() {
    let small: Vec<Vec<u8>> = (0..400u16).map(|i| i.to_be_bytes().to_vec()).collect();
    let (mut sim, a, b) = two_queues_into_a_restarted_peer(&small, &[vec![7; 200 * 1024]]);
    assert_eq!(payloads(&sim, b), small);
    assert_usable(&mut sim, a, b);
}

/// An unfinished inbound handshake at a peer's address (a lost or replayed HELLO) does not take
/// the data sent to that peer: the node dials.
#[test]
fn test_data_is_not_queued_on_an_unfinished_inbound_handshake() {
    let mut sim = Sim::new(25);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    let (pa, pb, b_addr) = (sim.public(a), sim.public(b), sim.machines[b].addr);
    let wall = sim.machines[a].host.wall_ms / 1000;
    let mut ghost = RawPeer::new(2, b_addr, 4242, pa);
    let hello = ghost.hello_datagram(Some(&pa), wall);
    sim.inject(a, b_addr, &hello);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"must arrive")));
    sim.run_for(20_000);
    assert_eq!(payloads(&sim, b), [b"must arrive".to_vec()]);
}

/// Two nodes that know each other's address, the first with the lower key.
fn lower_and_higher(seed: u64) -> (Sim, usize, usize) {
    let mut sim = Sim::new(seed);
    let first = sim.add(1, easy());
    let second = sim.add(2, easy());
    let (lo, hi) = if sim.public(first) < sim.public(second) {
        (first, second)
    } else {
        (second, first)
    };
    introduce(&mut sim, lo, hi);
    introduce(&mut sim, hi, lo);
    (sim, lo, hi)
}

/// Make the network drop the datagrams from `from` of type `ty`, the first `times` of them.
fn lose(sim: &mut Sim, from: SocketAddr, ty: PacketType, times: u32) {
    let mut left = times;
    sim.filter = Some(Box::new(move |sender, _, bytes| {
        let hit = left > 0
            && sender == from
            && PacketView::decode(bytes).is_ok_and(|v| v.packet_type() == ty);
        left -= u32::from(hit);
        hit
    }));
}

/// The lower key's HELLO is lost once, so both dials are under way when its retransmission arrives:
/// a simultaneous open in which both ends answer.
fn lossy_simultaneous_open(seed: u64) -> (Sim, usize, usize) {
    let (mut sim, lo, hi) = lower_and_higher(seed);
    let (lo_addr, hi_addr) = (sim.machines[lo].addr, sim.machines[hi].addr);
    lose(&mut sim, lo_addr, PacketType::Hello, 1);
    sim.with(lo, |n, h| n.probe(h, hi_addr, false));
    sim.run_for(500);
    sim.with(hi, |n, h| n.probe(h, lo_addr, false));
    (sim, lo, hi)
}

fn assert_one_association_each(sim: &Sim, lo: usize, hi: usize) {
    let counts = (
        sim.machines[lo].node.session_count(),
        sim.machines[hi].node.session_count(),
    );
    assert_eq!(counts, (1, 1));
    assert!(sim.machines[lo].node.is_established(&sim.public(hi)));
    assert!(sim.machines[hi].node.is_established(&sim.public(lo)));
}

/// Both ends of a lossy simultaneous open keep the same association, also under steady traffic in
/// both directions, and a sender's messages stay in order when the first of them is lost.
#[test]
fn test_lossy_simultaneous_open_converges_on_one_association() {
    let (mut sim, lo, hi) = lossy_simultaneous_open(30);
    // The higher key's handshake, never finished at the lower key, expires.
    sim.run_for(16_000);
    assert_one_association_each(&sim, lo, hi);
    let (plo, phi, lo_addr) = (sim.public(lo), sim.public(hi), sim.machines[lo].addr);
    lose(&mut sim, lo_addr, PacketType::Data, 1);
    assert!(sim.with(lo, |n, h| n.deliver(h, &phi, b"first")));
    sim.run_for(50);
    assert!(sim.with(hi, |n, h| n.deliver(h, &plo, b"ping")));
    sim.run_for(50);
    assert!(sim.with(lo, |n, h| n.deliver(h, &phi, b"second")));
    sim.run_for(2_000);
    assert_eq!(payloads(&sim, hi), [b"first".to_vec(), b"second".to_vec()]);
    for _ in 0..10 {
        sim.run_for(30_000);
        assert!(sim.with(lo, |n, h| n.deliver(h, &phi, b"x")));
        assert!(sim.with(hi, |n, h| n.deliver(h, &plo, b"y")));
    }
    sim.run_for(1_000);
    assert_one_association_each(&sim, lo, hi);
}

/// A lost HELLO_FINISH or HELLO_READY, of either side, is retransmitted and the pair still ends
/// with one association; data queued on both sides meanwhile arrives once and in order.
#[test]
fn test_simultaneous_open_converges_when_finish_or_ready_is_lost() {
    for ty in [PacketType::HelloFinish, PacketType::HelloReady] {
        for lower_loses in [true, false] {
            for times in 1..=3 {
                let (mut sim, lo, hi) = lower_and_higher(31);
                let (lo_addr, hi_addr) = (sim.machines[lo].addr, sim.machines[hi].addr);
                let (plo, phi) = (sim.public(lo), sim.public(hi));
                lose(
                    &mut sim,
                    if lower_loses { lo_addr } else { hi_addr },
                    ty,
                    times,
                );
                sim.with(lo, |n, h| n.probe(h, hi_addr, false));
                sim.with(hi, |n, h| n.probe(h, lo_addr, false));
                for i in 0..3u8 {
                    assert!(sim.with(lo, |n, h| n.deliver(h, &phi, &[i])));
                    assert!(sim.with(hi, |n, h| n.deliver(h, &plo, &[i])));
                    sim.run_for(2);
                }
                sim.run_for(30_000);
                let case = format!("{ty:?} lower_loses={lower_loses} times={times}");
                assert_eq!(payloads(&sim, lo), [[0], [1], [2]], "{case}");
                assert_eq!(payloads(&sim, hi), [[0], [1], [2]], "{case}");
                assert_one_association_each(&sim, lo, hi);
            }
        }
    }
}

/// Every way of losing the first eight datagrams of a simultaneous open, with data queued on both
/// sides as it goes: never two associations, never a duplicate or a message out of order, and the
/// pair can talk afterwards.
#[test]
fn test_simultaneous_open_converges_under_every_early_loss_pattern() {
    for pattern in 0..1u32 << 8 {
        for late in [0, 500] {
            let (mut sim, lo, hi) = lower_and_higher(32);
            let (lo_addr, hi_addr) = (sim.machines[lo].addr, sim.machines[hi].addr);
            let (plo, phi) = (sim.public(lo), sim.public(hi));
            let mut sent = 0u32;
            sim.filter = Some(Box::new(move |_, _, _| {
                sent += 1;
                sent <= 8 && pattern & (1 << (sent - 1)) != 0
            }));
            sim.with(lo, |n, h| n.probe(h, hi_addr, false));
            sim.run_for(late);
            sim.with(hi, |n, h| n.probe(h, lo_addr, false));
            for i in 0..6u8 {
                sim.with(lo, |n, h| n.deliver(h, &phi, &[i]));
                sim.with(hi, |n, h| n.deliver(h, &plo, &[i]));
                sim.run_for(300);
            }
            sim.run_for(60_000);
            let case = format!("pattern={pattern:#010b} late={late}");
            for (from, to, key) in [(lo, hi, phi), (hi, lo, plo)] {
                let got: Vec<u8> = payloads(&sim, to).iter().map(|p| p[0]).collect();
                let queued: Vec<u8> = got.into_iter().filter(|&b| b != 99).collect();
                assert!(queued.windows(2).all(|w| w[0] < w[1]), "{case}: {queued:?}");
                assert!(sim.machines[from].node.session_count() <= 1, "{case}");
                // If the other end gave up on the association under the loss, the first send
                // finds that out and the second dials again.
                for _ in 0..2 {
                    assert!(sim.with(from, |n, h| n.deliver(h, &key, &[99])), "{case}");
                    sim.run_for(20_000);
                }
                assert_eq!(payloads(&sim, to).last(), Some(&vec![99]), "{case}");
            }
            assert_one_association_each(&sim, lo, hi);
        }
    }
}

/// The corner that does not converge on the first try: every HELLO_FINISH of the lower key is
/// lost. The higher key's handshake is refused while that dial is answered, both dials expire,
/// and the next send dials again.
#[test]
fn test_simultaneous_open_with_one_dead_direction_recovers_by_redialling() {
    let (mut sim, lo, hi) = lower_and_higher(33);
    let (lo_addr, hi_addr) = (sim.machines[lo].addr, sim.machines[hi].addr);
    let phi = sim.public(hi);
    lose(&mut sim, lo_addr, PacketType::HelloFinish, u32::MAX);
    sim.with(lo, |n, h| n.probe(h, hi_addr, false));
    sim.with(hi, |n, h| n.probe(h, lo_addr, false));
    sim.run_for(40_000);
    assert_eq!(sim.machines[lo].node.session_count(), 0);
    sim.filter = None;
    assert!(sim.with(lo, |n, h| n.deliver(h, &phi, b"again")));
    sim.run_for(1_000);
    assert_eq!(payloads(&sim, hi), [b"again".to_vec()]);
    assert_one_association_each(&sim, lo, hi);
}

/// The higher key's answered dial gives way to the lower key's handshake, and its address with it:
/// what is then sent to that address goes over the authenticated association.
#[test]
fn test_authenticated_association_takes_the_address_from_an_answered_dial() {
    let (mut sim, lo, hi) = lower_and_higher(34);
    let (lo_addr, hi_addr) = (sim.machines[lo].addr, sim.machines[hi].addr);
    let plo = sim.public(lo);
    lose(&mut sim, hi_addr, PacketType::HelloFinish, u32::MAX);
    sim.with(hi, |n, h| n.probe(h, lo_addr, false));
    sim.with(lo, |n, h| n.probe(h, hi_addr, false));
    sim.run_for(200);
    assert_eq!(
        sim.with(hi, |n, h| n.probe(h, lo_addr, false)),
        ProbeState::Established(plo)
    );
    assert!(sim.with(hi, |n, h| n.send_data(h, lo_addr, b"by address")));
    sim.run_for(1_000);
    assert_eq!(payloads(&sim, lo), [b"by address".to_vec()]);
    assert_one_association_each(&sim, lo, hi);
}

/// A late HELLO_FINISH of an abandoned handshake must not replace the newer live association.
///
/// `lo` starts C1 and its FINISH is held in flight; `lo` gives up, `hi` dials `lo` and that
/// association carries data when the old FINISH arrives.
#[test]
fn test_a_late_finish_of_an_abandoned_handshake_keeps_the_newer_session() {
    let mut sim = Sim::new(301);
    let n1 = sim.add(1, easy());
    let n2 = sim.add(2, easy());
    let (lo, hi) = if sim.public(n1) < sim.public(n2) {
        (n1, n2)
    } else {
        (n2, n1)
    };
    introduce(&mut sim, lo, hi);
    introduce(&mut sim, hi, lo);
    let (lo_addr, hi_addr) = (sim.machines[lo].addr, sim.machines[hi].addr);
    let (plo, phi) = (sim.public(lo), sim.public(hi));

    // Capture lo's HELLO_FINISH(C1) and hold it in flight (simulating network delay / replay).
    let delayed_finish = std::rc::Rc::new(std::cell::RefCell::new(None::<Vec<u8>>));
    let capture = std::rc::Rc::clone(&delayed_finish);
    sim.filter = Some(Box::new(move |from, to, bytes| {
        if from == lo_addr
            && to == hi_addr
            && PacketView::decode(bytes).is_ok_and(|v| v.packet_type() == PacketType::HelloFinish)
        {
            capture.borrow_mut().get_or_insert_with(|| bytes.to_vec());
            return true;
        }
        false
    }));

    sim.with(lo, |n, h| n.probe(h, hi_addr, false));
    sim.run_for(50);
    let late_finish = delayed_finish
        .borrow()
        .clone()
        .expect("lo should have sent HELLO_FINISH(C1)");
    sim.filter = None;

    // lo cancels its probe (or crashes and restarts), dropping C1.
    sim.with(lo, |n, h| n.probe(h, hi_addr, true));
    assert_eq!(sim.machines[lo].node.session_count(), 0);
    // hi still holds unfinished inbound C1 (not in by_addr).
    assert_eq!(sim.machines[hi].node.session_count(), 1);
    assert!(!sim.machines[hi].node.is_established(&plo));

    // Now hi dials lo (C2); C2 completes and authenticates on both ends, and data flows!
    sim.with(hi, |n, h| n.probe(h, lo_addr, false));
    sim.run_for(200);
    assert!(sim.machines[hi].node.is_established(&plo));
    assert!(sim.machines[lo].node.is_established(&phi));
    assert!(sim.with(hi, |n, h| n.deliver(h, &plo, b"before_late_finish")));
    sim.run_for(50);
    assert_eq!(sim.received(lo), &[(phi, b"before_late_finish".to_vec())]);

    // Now the delayed HELLO_FINISH(C1) from the old handshake arrives at hi!
    sim.inject(hi, lo_addr, &late_finish);
    sim.run_for(50);

    // Send a message from hi to lo on what should still be the live session C2.
    assert!(sim.with(hi, |n, h| n.deliver(h, &plo, b"after_late_finish")));
    sim.run_for(20_000);

    let got_after = sim
        .received(lo)
        .iter()
        .any(|(_, p)| p == b"after_late_finish");
    assert!(
        got_after && sim.machines[hi].node.is_established(&plo),
        "late HELLO_FINISH from older handshake C1 killed newer live session C2: got_after={got_after} hi_established={} lo_established={}",
        sim.machines[hi].node.is_established(&plo),
        sim.machines[lo].node.is_established(&phi),
    );
}

/// The same with a FrostWire peer of the lower key, without a restart: it drops its stalled
/// handshake when we dial it, and its delayed HELLO_FINISH arrives after ours completed.
#[test]
fn test_a_late_finish_from_a_java_peer_keeps_the_newer_session() {
    let mut sim = Sim::new(302);
    // Pick seeds so java_pub < rust_pub.
    let rust_idx = sim.add(2, easy());
    let rust_pub = sim.public(rust_idx);
    let java_seed = (1u8..=50)
        .find(|&s| *icebridge::identity::Identity::from_seed(&[s; 32]).public() < rust_pub)
        .expect("lower key");
    let java_addr = addr(77, 6889);
    let wall_sec = sim.machines[rust_idx].host.wall_ms / 1000;

    // Step 1: Java (lo) sends HELLO(C1) -> Rust (hi) replies HELLO_ACK(C1).
    let mut java_c1 = RawPeer::new(java_seed, java_addr, 1111, rust_pub);
    let hello1 = java_c1.hello_datagram(Some(&rust_pub), wall_sec);
    let out = sim.inject(rust_idx, java_addr, &hello1);
    assert_eq!(out.len(), 1);
    assert!(java_c1.accept_ack(&out[0].1));
    // Java sends HELLO_FINISH(C1), which is delayed in the network.
    let delayed_finish1 = java_c1.protected(PacketType::HelloFinish, 0, 0, &[]);

    // Step 2: 500 ms later, Rust (hi) dials Java (C2); Java (having stalled on C1) drops C1 and
    // completes C2 as responder!
    sim.run_for(500);
    let mut rust_hello2 = Vec::new();
    let now = sim.now_ns;
    let m = &mut sim.machines[rust_idx];
    m.host.now_ns = now;
    let c2_cid = m.node.connect(&mut m.host, java_addr).expect("dial");
    for (_, bytes) in std::mem::take(&mut m.host.outbox) {
        rust_hello2 = bytes;
    }
    let v = PacketView::decode(&rust_hello2).unwrap();
    assert_eq!(v.packet_type(), PacketType::Hello);
    let java_id = icebridge::identity::Identity::from_seed(&[java_seed; 32]);
    let ack2 = icebridge::auth::build_ack(&java_id, c2_cid, v.payload(), &[9; 32]).unwrap();
    let tr2 = icebridge::auth::transcript(v.payload(), &ack2);
    let out = sim.inject(
        rust_idx,
        java_addr,
        &common::plain(PacketType::HelloAck, c2_cid, &ack2),
    );
    assert!(out
        .iter()
        .any(|(_, b)| PacketView::decode(b)
            .is_ok_and(|p| p.packet_type() == PacketType::HelloFinish)));
    // Java completes C2 and sends HELLO_READY(C2).
    let meta = icebridge::auth::PacketMeta {
        ty: PacketType::HelloReady,
        cid: c2_cid,
        sequence: 0,
        ack_through: 0,
    };
    let mut sealed = [0u8; 64];
    let n = icebridge::auth::protect(&java_id, &rust_pub, &tr2, &meta, &[], &mut sealed).unwrap();
    let mut ready2 = [0u8; 22 + 64];
    let wn = icebridge::wire::packet::encode(
        &mut ready2,
        PacketType::HelloReady,
        c2_cid,
        0,
        0,
        &sealed[..n],
    )
    .unwrap();
    sim.inject(rust_idx, java_addr, &ready2[..wn]);
    assert!(sim.machines[rust_idx].node.is_established(java_id.public()));

    // Step 3: Java's delayed HELLO_FINISH(C1) arrives at Rust 100 ms later.
    sim.run_for(100);
    sim.inject(rust_idx, java_addr, &delayed_finish1);

    // Rust should STILL send on C2 (c2_cid), NOT on dead C1 (1111)!
    let now = sim.now_ns;
    let m = &mut sim.machines[rust_idx];
    m.host.now_ns = now;
    assert!(m.node.send_data(&mut m.host, java_addr, b"hello_java"));
    let sent_cid = m
        .host
        .outbox
        .iter()
        .filter_map(|(_, b)| PacketView::decode(b).ok())
        .find(|p| p.packet_type() == PacketType::Data)
        .map(|p| p.connection_id());

    assert_eq!(
        sent_cid,
        Some(c2_cid),
        "delayed HELLO_FINISH(C1) from Java peer made Rust kill live C2 ({c2_cid}) and switch to dropped C1 ({sent_cid:?})"
    );
}

/// Dial `to` and return the HELLO without sending it.
fn dial(sim: &mut Sim, from: usize, to: usize) -> Vec<u8> {
    let addr = sim.machines[to].addr;
    let m = &mut sim.machines[from];
    m.node.connect(&mut m.host, addr).unwrap();
    m.host.outbox.pop().unwrap().1
}

/// `lo` restarts `gap_ms` after `hi` dialed it; the READY from before the restart arrives late.
fn check_ready_across_restart(gap_ms: u64) {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let (hi, lo) = if sim.public(a) > sim.public(b) {
        (a, b)
    } else {
        (b, a)
    };
    let (h, l) = (sim.machines[hi].addr, sim.machines[lo].addr);
    let hello = dial(&mut sim, hi, lo);
    let ack = sim.inject(lo, h, &hello).remove(0).1;
    let finish = sim.inject(hi, l, &ack).remove(0).1;
    let ready = sim.inject(lo, h, &finish).remove(0).1;
    assert_eq!(
        PacketView::decode(&ready).unwrap().packet_type(),
        PacketType::HelloReady
    );
    sim.run_for(gap_ms);

    let fresh = sim.add_at(l, (lo + 1) as u8, easy());
    sim.machines[fresh].host.rng = Rng(991);
    sim.machines.swap(lo, fresh);
    sim.machines.pop();
    sim.with(lo, |_, _| ());
    let hello = dial(&mut sim, lo, hi);
    let ack = sim.inject(hi, l, &hello).remove(0).1;
    let finish = sim.inject(lo, h, &ack).remove(0).1;
    sim.inject(hi, l, &ready);
    sim.machines[lo].host.outbox = sim.inject(hi, l, &finish);
    sim.with(lo, |_, _| ());
    sim.run_for(16_000);
    let high = sim.machines[hi].node.is_established(&sim.public(lo));
    let low = sim.machines[lo].node.is_established(&sim.public(hi));
    assert!(
        high && low,
        "restart after {gap_ms} ms, 16 s later: hi established={high}, restarted lo established={low}"
    );
}

/// A READY sent before a restart must not erase the restarted peer's handshake, even when that
/// handshake begins in the millisecond of our dial.
#[test]
fn test_a_ready_from_before_a_restart_keeps_the_restarted_peers_handshake() {
    check_ready_across_restart(20);
    check_ready_across_restart(0);
}

/// A new HELLO received after authentication is not a simultaneous open.
#[test]
fn test_a_higher_key_peer_that_restarts_in_the_ready_millisecond_reconnects() {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let (hi, lo) = if sim.public(a) > sim.public(b) {
        (a, b)
    } else {
        (b, a)
    };
    let (h, l) = (sim.machines[hi].addr, sim.machines[lo].addr);
    let hello = dial(&mut sim, lo, hi);
    let ack = sim.inject(hi, l, &hello).remove(0).1;
    let finish = sim.inject(lo, h, &ack).remove(0).1;
    let ready = sim.inject(hi, l, &finish).remove(0).1;
    sim.run_for(50);
    sim.inject(lo, h, &ready);
    assert!(sim.machines[lo].node.is_established(&sim.public(hi)));

    let fresh = sim.add_at(h, (hi + 1) as u8, easy());
    sim.machines[fresh].host.rng = Rng(991);
    sim.machines.swap(hi, fresh);
    sim.machines.pop();
    sim.with(hi, |_, _| ());
    let hello = dial(&mut sim, hi, lo);
    let ack = sim.inject(lo, h, &hello).remove(0).1;
    let finish = sim.inject(hi, l, &ack).remove(0).1;
    sim.machines[lo].host.outbox = sim.inject(lo, h, &finish);
    sim.with(hi, |_, _| ());
    sim.run_for(16_000);
    assert!(
        sim.machines[hi].node.is_established(&sim.public(lo)),
        "restarted higher peer still disconnected after 16 s"
    );
}

/// A silent peer frees its slot for a new inbound session and direct replies.
#[test]
fn silent_peer_frees_space_for_a_new_session() {
    let mut sim = Sim::new(1);
    let a = sim.add(
        1,
        Config {
            max_peers: 1,
            ..easy()
        },
    );
    let silent = sim.add(2, easy());
    introduce(&mut sim, a, silent);
    sim.run_for(301_000);
    sim.with(a, |n, h| n.on_timeout(h));

    let b = sim.add(3, easy());
    let addr = sim.machines[a].addr;
    assert!(sim.with(b, |n, h| n.connect(h, addr)).is_some());
    sim.run_for(300);
    let pb = sim.public(b);
    let node = &sim.machines[a].node;
    assert!(node.is_established(&pb));
    assert!(
        node.registry().lookup(&pb).is_some(),
        "new peer missing from full registry"
    );
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"reply")));
    sim.run_for(300);
    assert_eq!(sim.received(b), &[(sim.public(a), b"reply".to_vec())]);
}

/// Incoming traffic keeps a session's peer registered beyond five minutes.
#[test]
fn active_session_keeps_its_registry_entry() {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, b, a);
    let pa = sim.public(a);
    for _ in 0..6 {
        assert!(sim.with(b, |n, h| n.deliver(h, &pa, b"ping")));
        sim.run_for(60_000);
        sim.with(a, |n, h| n.on_timeout(h));
    }
    let node = &sim.machines[a].node;
    assert_eq!(sim.received(a).len(), 6);
    assert!(node.is_established(&sim.public(b)));
    assert!(node.registry().lookup(&sim.public(b)).is_some());
}

/// Registration starts a full lifetime without scheduling a wake-up.
#[test]
fn zero_timestamp_peer_expires_on_a_later_timeout_pass() {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let peer = [2; 32];
    sim.with(a, |n, h| {
        let rec = PeerRecord::new(peer, "127.0.0.1".into(), 6889, Role::Client, 0, None);
        assert!(n.registry_mut().register(rec, h.wall_ms));
        assert_eq!(n.next_deadline_ns(), None);
    });
    sim.run_for(299_000);
    sim.with(a, |n, h| {
        n.on_timeout(h);
        assert_eq!(n.registry().lookup(&peer).map(|r| r.last_seen_ms), Some(0));
        assert_eq!(n.next_deadline_ns(), None);
    });
    sim.run_for(2_000);
    sim.with(a, |n, h| {
        n.on_timeout(h);
        assert!(n.registry().lookup(&peer).is_some());
    });
    sim.run_for(28_000);
    sim.with(a, |n, h| {
        n.on_timeout(h);
        assert!(n.registry().is_empty());
    });
}

/// A wall clock that jumps ahead, as after a time sync, does not remove a connected peer.
#[test]
fn a_clock_jump_keeps_a_connected_peer() {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    introduce(&mut sim, a, b);
    let pb = sim.public(b);
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"hi")));
    sim.run_for(31_000);
    sim.with(a, |n, h| {
        assert!(n.is_established(&pb));
        h.wall_ms += 3_600_000;
        n.on_timeout(h);
        assert!(n.registry().lookup(&pb).is_some());
    });
}

/// A client at the node's own address stays registered while it takes messages.
#[test]
fn local_deliveries_keep_a_client_registered() {
    let mut sim = Sim::new(1);
    let local: std::net::SocketAddr = "127.0.0.1:6889".parse().expect("addr");
    let a = sim.add(
        1,
        Config {
            local_addr: Some(local),
            ..easy()
        },
    );
    let client = [2; 32];
    sim.with(a, |n, h| {
        h.accept_local = true;
        let rec = PeerRecord::new(client, "127.0.0.1".into(), 6889, Role::Client, 0, None);
        assert!(n.registry_mut().register(rec, h.wall_ms));
        for _ in 0..4 {
            h.wall_ms += 200_000;
            h.now_ns += 200_000_000_000;
            assert!(n.deliver(h, &client, b"mail"));
            n.on_timeout(h);
        }
        assert_eq!(h.local.len(), 4);
        h.wall_ms += 300_000;
        h.now_ns += 300_000_000_000;
        n.on_timeout(h);
        assert!(n.registry().lookup(&client).is_none());
    });
}

#[test]
fn test_delayed_ack_beats_retransmission_on_a_300_ms_round_trip() {
    let mut sim = Sim::new(1);
    let a = sim.add(1, easy());
    let b = sim.add(
        2,
        Config {
            ack_policy: icebridge::node::AckPolicy::RELAY,
            ..easy()
        },
    );
    introduce(&mut sim, a, b);
    let target = sim.public(b);
    let (from, to) = (sim.machines[a].addr, sim.machines[b].addr);
    sim.with(a, |node, host| node.probe(host, to, false));
    sim.run_for(50);

    // Drive each leg explicitly to give it exactly 150 ms in flight.
    let sender = &mut sim.machines[a];
    let before = sender.node.metrics().packets_out;
    sender.host.now_ns = sim.now_ns;
    assert!(sender.node.deliver(&mut sender.host, &target, b"hello"));
    let (_, data) = sender.host.outbox.pop().expect("data");
    sim.run_for(150);
    assert!(sim.inject(b, from, &data).is_empty());
    sim.now_ns += 100_000_000;
    let relay = &mut sim.machines[b];
    relay.host.now_ns = sim.now_ns;
    relay.node.on_timeout(&mut relay.host);
    let (_, ack) = relay.host.outbox.pop().expect("ack");
    sim.run_for(150);
    sim.inject(a, to, &ack);
    sim.run_for(500);
    assert_eq!(sim.machines[a].node.metrics().packets_out, before + 1);
}
