//! A scripted peer sends the node exactly what a hostile or broken implementation would.

mod common;

use common::{addr, easy, plain, RawPeer, Sim};
use icebridge::node::Config;
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::PacketType;
use icebridge::wire::relay;
use std::net::SocketAddr;

fn setup() -> (Sim, usize, RawPeer) {
    let mut sim = Sim::new(9);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut peer = RawPeer::new(50, addr(50, 7000), 0xABCDEF, node_pub);
    sim.raw_handshake(n, &mut peer, true);
    (sim, n, peer)
}

#[test]
fn test_raw_peer_can_complete_a_handshake_and_deliver_data() {
    let (mut sim, n, peer) = setup();
    let data = peer.protected(PacketType::Data, 1, 0, b"raw hello");
    let out = sim.inject(n, peer.addr, &data);
    assert_eq!(sim.received(n), &[(peer.public(), b"raw hello".to_vec())]);
    let (ty, _seq, ack, _) = peer.open(&out[0].1).expect("ack opens");
    assert_eq!((ty, ack), (PacketType::DataAck, 1));
}

#[test]
fn test_duplicate_data_is_reacknowledged_but_delivered_once() {
    let (mut sim, n, peer) = setup();
    let data = peer.protected(PacketType::Data, 1, 0, b"once");
    sim.inject(n, peer.addr, &data);
    let out = sim.inject(n, peer.addr, &data);
    assert_eq!(sim.received(n).len(), 1);
    assert_eq!(peer.open(&out[0].1).map(|o| o.0), Some(PacketType::DataAck));
}

#[test]
fn test_sequence_gap_is_ignored_until_the_prefix_arrives() {
    let (mut sim, n, peer) = setup();
    let second = peer.protected(PacketType::Data, 2, 0, b"two");
    assert!(sim.inject(n, peer.addr, &second).is_empty());
    assert!(sim.received(n).is_empty());
    sim.inject(
        n,
        peer.addr,
        &peer.protected(PacketType::Data, 1, 0, b"one"),
    );
    sim.inject(n, peer.addr, &second);
    let got: Vec<&[u8]> = sim.received(n).iter().map(|r| r.1.as_slice()).collect();
    assert_eq!(got, [&b"one"[..], &b"two"[..]]);
}

#[test]
fn test_tampered_signature_and_wrong_connection_are_dropped() {
    let (mut sim, n, peer) = setup();
    let bad = bad_data(&peer);
    assert!(sim.inject(n, peer.addr, &bad).is_empty());
    let mut other_cid = RawPeer::new(50, peer.addr, peer.cid + 1, peer.node_pub);
    other_cid.transcript = peer.transcript;
    let stray = other_cid.protected(PacketType::Data, 1, 0, b"x");
    assert!(sim.inject(n, peer.addr, &stray).is_empty());
    assert!(sim.received(n).is_empty());
}

#[test]
fn test_ack_for_something_never_sent_is_dropped() {
    let (mut sim, n, peer) = setup();
    let ack = peer.protected(PacketType::DataAck, 0, 99, &[]);
    assert!(sim.inject(n, peer.addr, &ack).is_empty());
}

#[test]
fn test_spoofed_relay_source_is_refused() {
    let (mut sim, n, peer) = setup();
    let node_pub = sim.public(n);
    let mut frame = [0u8; 200];
    // Claim the frame comes from someone else.
    let len = relay::encode(&mut frame, &[9; 32], &node_pub, 3, b"forged").expect("frame");
    let pkt = peer.protected(PacketType::Relay, 1, 0, &frame[..len]);
    assert!(sim.inject(n, peer.addr, &pkt).is_empty());
    assert!(sim.received(n).is_empty());
    // The honest version is delivered.
    let len = relay::encode(&mut frame, &peer.public(), &node_pub, 3, b"honest").expect("frame");
    sim.inject(
        n,
        peer.addr,
        &peer.protected(PacketType::Relay, 1, 0, &frame[..len]),
    );
    assert_eq!(sim.received(n).len(), 1);
}

/// A frame nobody can take would otherwise be sent six times, hold up everything behind it and
/// then cost the sender its association.
#[test]
fn test_undeliverable_relay_frames_do_not_block_the_sender() {
    let (mut sim, n, peer) = setup();
    let gone = [88; 32];
    let nobody = addr(90, 6889);
    sim.with(n, |node, h| {
        let record = PeerRecord::new(
            gone,
            nobody.ip().to_string(),
            nobody.port(),
            Role::Client,
            1,
            None,
        );
        assert!(node.registry_mut().register(record, h.wall_ms));
    });
    let mut frame = [0u8; 200];
    let mut seq = 0;
    // First a target this node does not know, with no forwarder to ask. Then more for one that
    // never answers than its queue can hold.
    for (target, count) in [([77; 32], 1), (gone, 600)] {
        let len = relay::encode(&mut frame, &peer.public(), &target, 3, b"lost").expect("frame");
        for _ in 0..count {
            seq += 1;
            let packet = peer.protected(PacketType::Relay, seq, 0, &frame[..len]);
            let acked = sim
                .inject(n, peer.addr, &packet)
                .iter()
                .filter_map(|(_, d)| peer.open(d))
                .any(|(ty, _, ack, _)| ty == PacketType::DataAck && ack == seq);
            assert!(acked, "frame {seq} was not acknowledged");
        }
    }
    let packet = peer.protected(PacketType::Data, seq + 1, 0, b"still here");
    sim.inject(n, peer.addr, &packet);
    assert_eq!(sim.received(n), &[(peer.public(), b"still here".to_vec())]);
    // The unknown target, and what did not fit: one slot of the 512 is the HELLO.
    assert_eq!(sim.machines[n].node.metrics().relay_dropped, 1 + 600 - 511);
}

/// A connected peer that is slow makes room later: its frame must come back, not get lost.
#[test]
fn test_relay_frame_for_a_connected_peer_with_a_full_queue_is_refused() {
    let (mut sim, n, sender) = setup();
    let mut slow = RawPeer::new(51, addr(51, 7000), 0x1234, sim.public(n));
    sim.raw_handshake(n, &mut slow, true);
    let mut frame = [0u8; 200];
    let len =
        relay::encode(&mut frame, &sender.public(), &slow.public(), 3, b"next").expect("frame");
    let mut acked = 0;
    for seq in 1..=600 {
        let packet = sender.protected(PacketType::Relay, seq, 0, &frame[..len]);
        acked = sim
            .inject(n, sender.addr, &packet)
            .iter()
            .filter(|(to, _)| *to == sender.addr)
            .filter_map(|(_, d)| sender.open(d))
            .map(|(_, _, ack, _)| ack)
            .max()
            .unwrap_or(acked);
    }
    assert_eq!(acked, 512);
    assert_eq!(sim.machines[n].node.metrics().relay_dropped, 0);
}

#[test]
fn test_relay_ttl_above_the_limit_is_refused() {
    let (mut sim, n, peer) = setup();
    let node_pub = sim.public(n);
    let mut frame = [0u8; 200];
    let len = relay::encode(&mut frame, &peer.public(), &node_pub, 7, b"far").expect("frame");
    assert!(sim
        .inject(
            n,
            peer.addr,
            &peer.protected(PacketType::Relay, 1, 0, &frame[..len])
        )
        .is_empty());
}

#[test]
fn test_out_of_order_fragments_and_group_changes_are_refused() {
    let (mut sim, n, peer) = setup();
    let frag = |group: u32, index: u32, total: u32, chunk: &[u8]| {
        let mut b = Vec::new();
        b.extend_from_slice(&group.to_be_bytes());
        b.extend_from_slice(&index.to_be_bytes());
        b.extend_from_slice(&total.to_be_bytes());
        b.extend_from_slice(chunk);
        b
    };
    // Index 1 first: refused.
    let p = peer.protected(PacketType::DataEnd, 1, 0, &frag(7, 1, 2, b"b"));
    assert!(sim.inject(n, peer.addr, &p).is_empty());
    // Index 0 is accepted, then a different group mid-message is refused.
    let p = peer.protected(PacketType::DataFrag, 1, 0, &frag(7, 0, 2, b"a"));
    assert_eq!(sim.inject(n, peer.addr, &p).len(), 1);
    let p = peer.protected(PacketType::DataFrag, 2, 0, &frag(8, 1, 2, b"x"));
    assert!(sim.inject(n, peer.addr, &p).is_empty());
    // Plain data mid-message is refused too.
    let p = peer.protected(PacketType::Data, 2, 0, b"plain");
    assert!(sim.inject(n, peer.addr, &p).is_empty());
    // The right continuation completes the message.
    let p = peer.protected(PacketType::DataEnd, 2, 0, &frag(7, 1, 2, b"b"));
    assert_eq!(sim.inject(n, peer.addr, &p).len(), 1);
    assert_eq!(sim.received(n), &[(peer.public(), b"ab".to_vec())]);
}

#[test]
fn test_hello_without_the_required_proof_of_work_is_refused() {
    let mut sim = Sim::new(10);
    let strict = Config {
        identity_difficulty: 16,
        ..Config::default()
    };
    let n = sim.add(1, strict);
    let node_pub = sim.public(n);
    let mut peer = RawPeer::new(50, addr(50, 7000), 5, node_pub);
    let hello = peer.hello_datagram(Some(&node_pub), 1_764_806_400);
    assert!(sim.inject(n, peer.addr, &hello).is_empty());
    assert_eq!(sim.machines[n].node.session_count(), 0);
    assert_eq!(sim.machines[n].node.metrics().hello_rejected, 1);
}

#[test]
fn test_hello_for_someone_else_or_with_a_stale_clock_is_refused() {
    let mut sim = Sim::new(11);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut peer = RawPeer::new(50, addr(50, 7000), 5, node_pub);
    let wrong_target = peer.hello_datagram(Some(&[9; 32]), 1_764_806_400);
    assert!(sim.inject(n, peer.addr, &wrong_target).is_empty());
    let mut peer2 = RawPeer::new(51, addr(51, 7000), 6, node_pub);
    let stale = peer2.hello_datagram(Some(&node_pub), 1_764_806_400 - 61);
    assert!(sim.inject(n, peer2.addr, &stale).is_empty());
    let mut peer3 = RawPeer::new(52, addr(52, 7000), 7, node_pub);
    let fine = peer3.hello_datagram(None, 1_764_806_400 + 60);
    assert_eq!(sim.inject(n, peer3.addr, &fine).len(), 1);
}

#[test]
fn test_hello_flood_from_one_address_is_rate_limited() {
    let mut sim = Sim::new(12);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut answered = 0;
    for i in 0..30u8 {
        let mut peer = RawPeer::new(
            60 + i,
            addr(80, 7000 + u16::from(i)),
            1000 + u64::from(i),
            node_pub,
        );
        let hello = peer.hello_datagram(Some(&node_pub), 1_764_806_400);
        answered += sim.inject(n, peer.addr, &hello).len();
    }
    // The per-IP bucket holds 10 tokens and refills 2 per second.
    assert!((10..=11).contains(&answered), "answered {answered}");
    assert!(sim.machines[n].node.metrics().hello_rejected >= 19);
}

#[test]
fn test_garbage_datagrams_never_create_state() {
    let mut sim = Sim::new(13);
    let n = sim.add(1, easy());
    let from = addr(70, 9);
    for junk in [
        &[][..],
        &[0u8; 21][..],
        &[0xFF; 300][..],
        b"Fw\x02\x03short",
    ] {
        assert!(sim.inject(n, from, junk).is_empty());
    }
    // A DATA for a connection nobody opened, and a HELLO_ACK nobody asked for.
    assert!(sim
        .inject(n, from, &plain(PacketType::Data, 5, &[0; 80]))
        .is_empty());
    assert!(sim
        .inject(n, from, &plain(PacketType::HelloAck, 5, &[0; 192]))
        .is_empty());
    assert_eq!(sim.machines[n].node.session_count(), 0);
}

#[test]
fn test_idle_authenticated_session_expires_after_two_minutes() {
    let (mut sim, n, _peer) = setup();
    assert_eq!(sim.machines[n].node.session_count(), 1);
    sim.run_for(119_000);
    assert_eq!(sim.machines[n].node.session_count(), 1);
    sim.run_for(3_000);
    assert_eq!(sim.machines[n].node.session_count(), 0);
}

#[test]
fn test_session_cap_refuses_new_dials_and_new_hellos() {
    let mut sim = Sim::new(14);
    let n = sim.add(1, easy());
    sim.machines[n].node.set_max_sessions(2);
    let node_pub = sim.public(n);
    for i in 0..3u8 {
        let mut peer = RawPeer::new(60 + i, addr(100 + i, 7000), 2000 + u64::from(i), node_pub);
        let hello = peer.hello_datagram(None, 1_764_806_400);
        let out = sim.inject(n, peer.addr, &hello);
        assert_eq!(out.len(), usize::from(i < 2), "peer {i}");
    }
    assert_eq!(sim.machines[n].node.session_count(), 2);
}

#[test]
fn test_path_challenge_moves_a_session_only_after_the_new_address_answers() {
    let (mut sim, n, peer) = setup();
    let moved = addr(51, 7001);
    // A valid packet from a new address does not move the session; it triggers a challenge.
    let data = peer.protected(PacketType::Data, 1, 0, b"from a new place");
    let out = sim.inject(n, moved, &data);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, moved);
    let (ty, _, _, challenge) = peer.open(&out[0].1).expect("opens");
    assert_eq!(ty, PacketType::PathChallenge);
    assert!(
        sim.received(n).is_empty(),
        "not delivered before validation"
    );
    // A wrong response changes nothing.
    let wrong = peer.protected(PacketType::PathResponse, 0, 0, &[0; 32]);
    sim.inject(n, moved, &wrong);
    // The right response rebinds the session.
    let right = peer.protected(PacketType::PathResponse, 0, 0, &challenge);
    sim.inject(n, moved, &right);
    let out = sim.inject(
        n,
        moved,
        &peer.protected(PacketType::Data, 1, 0, b"now valid"),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, moved);
    assert_eq!(sim.received(n).len(), 1);
}

fn delayed(every: u32, max_delay_ms: u64) -> (Sim, usize, RawPeer) {
    use icebridge::node::AckPolicy;
    let mut sim = Sim::new(15);
    let cfg = Config {
        identity_difficulty: 0,
        ack_policy: AckPolicy::Timed {
            every,
            max_delay_ms,
        },
        ..Config::default()
    };
    let n = sim.add(1, cfg);
    let node_pub = sim.public(n);
    let mut peer = RawPeer::new(50, addr(50, 7000), 0xABCDEF, node_pub);
    sim.raw_handshake(n, &mut peer, true);
    (sim, n, peer)
}

#[test]
fn test_delayed_acks_are_cumulative_and_leave_after_every_n_packets() {
    let (mut sim, n, peer) = delayed(8, 100);
    for seq in 1..=7u32 {
        let out = sim.inject(
            n,
            peer.addr,
            &peer.protected(PacketType::Data, seq, 0, b"d"),
        );
        assert!(out.is_empty(), "packet {seq} must not be acknowledged yet");
    }
    let out = sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 8, 0, b"d"));
    assert_eq!(out.len(), 1);
    let (ty, _, ack, _) = peer.open(&out[0].1).expect("ack");
    assert_eq!((ty, ack), (PacketType::DataAck, 8));
    assert_eq!(sim.received(n).len(), 8);
}

fn assert_delayed_ack_through_two(sim: &mut Sim, n: usize, peer: &RawPeer) {
    // The node asks to be woken for the acknowledgement it owes.
    let due = sim.machines[n].node.next_deadline_ns().expect("deadline");
    assert!(due <= sim.now_ns + 20_000_000, "due within the 20 ms delay");
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let log = std::rc::Rc::clone(&seen);
    sim.filter = Some(Box::new(move |_, _, b| {
        log.borrow_mut().push(b.to_vec());
        true
    }));
    sim.run_for(30);
    let acks: Vec<u32> = seen
        .borrow()
        .iter()
        .filter_map(|d| peer.open(d))
        .filter(|o| o.0 == PacketType::DataAck)
        .map(|o| o.2)
        .collect();
    assert_eq!(acks, [2], "one cumulative acknowledgement");
    sim.filter = None;
}

fn delayed_after_gap() -> (Sim, usize, RawPeer) {
    let (mut sim, n, peer) = delayed(100, 20);
    for seq in [2, 1] {
        let data = peer.protected(PacketType::Data, seq, 0, &[seq as u8]);
        assert!(sim.inject(n, peer.addr, &data).is_empty());
    }
    let delivered: Vec<_> = sim.received(n).iter().map(|r| r.1[0]).collect();
    assert_eq!(delivered, [1, 2]);
    (sim, n, peer)
}

/// Closing a gap starts the delay for all packets released together.
#[test]
fn test_delayed_ack_after_gap_expires_on_time() {
    let (mut sim, n, peer) = delayed_after_gap();
    assert_delayed_ack_through_two(&mut sim, n, &peer);
}

/// The driver can acknowledge both packets as soon as the gap closes.
#[test]
fn test_delayed_ack_after_gap_flushes_at_once() {
    let (mut sim, n, peer) = delayed_after_gap();
    let m = &mut sim.machines[n];
    m.node.flush_acks(&mut m.host);
    assert_eq!(m.host.outbox.len(), 1, "one cumulative acknowledgement");
    let (ty, _, ack, _) = peer.open(&m.host.outbox[0].1).expect("ack");
    assert_eq!((ty, ack), (PacketType::DataAck, 2));
}

#[test]
fn test_delayed_acks_leave_when_the_delay_expires_or_the_driver_flushes() {
    let (mut sim, n, peer) = delayed(100, 20);
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 1, 0, b"a"));
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 2, 0, b"b"));
    assert_delayed_ack_through_two(&mut sim, n, &peer);
    // A burst the driver ends with flush_acks is acknowledged at once.
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 3, 0, b"c"));
    let now = sim.now_ns;
    let m = &mut sim.machines[n];
    m.host.now_ns = now;
    m.node.flush_acks(&mut m.host);
    let out = std::mem::take(&mut m.host.outbox);
    assert_eq!(out.len(), 1);
    assert_eq!(peer.open(&out[0].1).map(|o| o.2), Some(3));
    // Nothing owed any more: only the idle timer remains.
    assert!(sim.machines[n].node.next_deadline_ns().expect("idle") > sim.now_ns + 60_000_000_000);
}

#[test]
fn test_a_duplicate_clears_the_owed_acknowledgement() {
    let (mut sim, n, peer) = delayed(100, 20);
    let d = peer.protected(PacketType::Data, 1, 0, b"a");
    sim.inject(n, peer.addr, &d);
    let out = sim.inject(n, peer.addr, &d); // duplicate: acknowledged immediately
    assert_eq!(out.len(), 1);
    sim.machines[n].host.now_ns = sim.now_ns + 100_000_000;
    let (now, m) = (sim.now_ns + 100_000_000, &mut sim.machines[n]);
    m.host.now_ns = now;
    m.node.on_timeout(&mut m.host);
    assert!(m.host.outbox.is_empty(), "nothing left to acknowledge");
}

/// One source flooding unsigned junk, as HELLOs or as answers to handshakes nobody started, stops
/// neither an inbound handshake nor the node's own dial.
#[test]
fn test_junk_handshake_packets_from_one_source_lock_nobody_out() {
    for ty in [PacketType::Hello, PacketType::HelloAck] {
        for node_dials in [false, true] {
            let mut sim = Sim::new(90);
            let a = sim.add(1, easy());
            let b = sim.add(2, easy());
            let junk = plain(ty, 9, &[]);
            let attacker = addr(66, 6889);
            for _ in 0..400 {
                sim.inject(b, attacker, &junk);
            }
            let (from, to) = if node_dials { (b, a) } else { (a, b) };
            let (target, key) = (sim.machines[to].addr, sim.public(to));
            sim.with(from, |n, h| n.probe(h, target, false));
            for _ in 0..300 {
                sim.inject(b, attacker, &junk);
                sim.run_for(10);
            }
            assert!(
                sim.machines[from].node.is_established(&key),
                "{ty:?} node_dials={node_dials}"
            );
            assert!(sim.machines[b].node.metrics().hello_rejected >= 390);
        }
    }
}

/// Junk HELLOs from hundreds of spoofed sources can use up the budget for inbound handshakes, but
/// not the one for answers to the node's own dials.
#[test]
fn test_spoofed_hello_flood_does_not_stop_our_own_dial() {
    let mut sim = Sim::new(91);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let junk = plain(PacketType::Hello, 9, &[]);
    let spoofed = |i: u32| std::net::SocketAddr::from(([172, 16, (i >> 8) as u8, i as u8], 6889));
    for i in 0..400 {
        sim.inject(b, spoofed(i), &junk);
    }
    let (a_addr, a_pub) = (sim.machines[a].addr, sim.public(a));
    sim.with(b, |n, h| n.probe(h, a_addr, false));
    for i in 400..700 {
        sim.inject(b, spoofed(i), &junk);
        sim.run_for(10);
    }
    assert!(sim.machines[b].node.is_established(&a_pub));
}

/// Junk HELLOs from another port of the address we dial do not get its answer refused.
#[test]
fn test_a_neighbour_behind_the_same_address_cannot_block_our_dial() {
    let mut sim = Sim::new(103);
    let a = sim.add_at(addr(1, 6889), 1, easy());
    let shared_ip = [203, 0, 113, 5];
    let honest_b_addr = SocketAddr::from((shared_ip, 6889));
    let noisy_neighbor = SocketAddr::from((shared_ip, 5000));
    let b = sim.add_at(honest_b_addr, 2, easy());
    let pb = sim.public(b);

    let junk = plain(PacketType::Hello, 999, &[]);
    // Neighbor drains hello_per_ip for shared_ip.
    for _ in 0..20 {
        sim.with(a, |n, h| n.on_datagram(h, noisy_neighbor, &junk));
    }
    // Now A dials honest B behind the same IP while neighbor keeps sending at 10 pkt/s.
    sim.with(a, |n, h| n.probe(h, honest_b_addr, false));
    for _ in 0..200 {
        sim.with(a, |n, h| n.on_datagram(h, noisy_neighbor, &junk));
        sim.run_for(100);
    }

    assert!(
        sim.machines[a].node.is_established(&pb),
        "dial to honest peer behind shared IP starved by neighbor's junk HELLOs"
    );
}

/// A spoofed flood that fills the per-address limiter table does not get the answer to our own
/// dial refused.
#[test]
fn test_a_full_per_address_table_does_not_block_our_dial() {
    let mut sim = Sim::new(104);
    let a = sim.add_at(addr(1, 6889), 1, easy());
    let b = sim.add_at(addr(99, 6889), 2, easy());
    let b_addr = sim.machines[b].addr;
    let pb = sim.public(b);
    let junk = plain(PacketType::Hello, 7, &[]);
    let spoofed = |i: u32| SocketAddr::from(([172, 16, (i >> 8) as u8, i as u8], 6889));

    // Seed cleanup timer at t = 1_000 ms (next_cleanup_ms = 61_000 ms).
    sim.with(a, |n, h| n.on_datagram(h, spoofed(0), &junk));
    // Send 4096 distinct IPs over ~79 s at 1 every 20 ms (50/s = hello_in refill).
    // At t = 61_000 ms all buckets have age <= 60_000 ms so 0 are evicted, next_cleanup_ms = 121_000.
    // By t = 83_000 ms all 4096 buckets are filled and stay full until 121_000 ms.
    for i in 1..4100u32 {
        sim.run_for(20);
        sim.with(a, |n, h| n.on_datagram(h, spoofed(i), &junk));
    }

    // Now A dials honest B at a fresh IP.
    sim.with(a, |n, h| n.probe(h, b_addr, false));
    sim.run_for(20_000);

    assert!(
        sim.machines[a].node.is_established(&pb),
        "outbound dial starved because spoofed HELLO flood filled hello_per_ip"
    );
}

/// A dialled endpoint that answers with junk uses up only its own dial's allowance, not the one
/// other dials are answered from.
#[test]
fn test_one_dialled_endpoint_cannot_use_up_the_answer_budget() {
    let mut sim = Sim::new(92);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let bad = addr(66, 6889);
    let hello = {
        let m = &mut sim.machines[a];
        m.host.now_ns = sim.now_ns;
        m.node.connect(&mut m.host, bad).expect("dial");
        std::mem::take(&mut m.host.outbox).remove(0).1
    };
    let cid = icebridge::wire::packet::PacketView::decode(&hello)
        .expect("hello")
        .connection_id();
    for _ in 0..1_000 {
        sim.inject(a, bad, &plain(PacketType::HelloAck, cid, &[1; 192]));
    }
    let (b_addr, b_pub) = (sim.machines[b].addr, sim.public(b));
    sim.with(a, |n, h| n.probe(h, b_addr, false));
    sim.run_for(100);
    assert!(sim.machines[a].node.is_established(&b_pub));
}

/// A HELLO from a new process of the key `seed`, then, when `finish`, the rest of its handshake.
fn hello_from(
    sim: &mut Sim,
    node: usize,
    seed: [u8; 32],
    from: std::net::SocketAddr,
    cid: u64,
    finish: bool,
) {
    let node_pub = sim.public(node);
    let mut peer = RawPeer::new(1, from, cid, node_pub);
    peer.id = icebridge::identity::Identity::from_seed(&seed);
    let wall = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
    let hello = peer.hello_datagram(Some(&node_pub), wall);
    let out = sim.inject(node, from, &hello);
    if finish {
        assert!(peer.accept_ack(&out[0].1), "cid {cid}");
        let done = peer.protected(PacketType::HelloFinish, 0, 0, &[]);
        sim.inject(node, from, &done);
    }
}

fn key(group: u8, i: u32) -> [u8; 32] {
    let mut seed = [group; 32];
    seed[..4].copy_from_slice(&i.to_be_bytes());
    seed
}

/// Keys that already have a session may pass the session cap by 32 and no more, a new key not at
/// all, and a known peer that restarted still gets in although strangers replayed its HELLOs.
#[test]
fn test_replacements_pass_a_full_table_by_at_most_32_sessions() {
    let mut sim = Sim::new(93);
    let n = sim.add(
        1,
        Config {
            max_sessions: 40,
            ..easy()
        },
    );
    let from =
        |i: u32, port: u16| std::net::SocketAddr::from(([10, (i >> 8) as u8, i as u8, 1], port));
    for i in 0..40 {
        sim.run_for(50);
        hello_from(
            &mut sim,
            n,
            key(1, i),
            from(i, 7000),
            100 + u64::from(i),
            true,
        );
    }
    assert_eq!(sim.machines[n].node.session_count(), 40);
    for i in 0..40 {
        for port in [7001, 7002] {
            sim.run_for(50);
            let cid = u64::from(port) * 100 + u64::from(i);
            hello_from(&mut sim, n, key(1, i), from(i, port), cid, false);
            assert!(sim.machines[n].node.session_count() <= 72);
        }
    }
    hello_from(&mut sim, n, key(2, 0), from(900, 7000), 1, false);
    assert_eq!(sim.machines[n].node.session_count(), 72);
    // Key 0 restarts while every overflow place is taken by those replays.
    hello_from(&mut sim, n, key(1, 0), from(901, 7000), 2, true);
    let restarted = icebridge::identity::Identity::from_seed(&key(1, 0));
    assert!(sim.machines[n].node.is_established(restarted.public()));
    assert!(sim.machines[n].node.session_count() <= 72);
}

/// The same for one subnet: 256 sessions, 288 while keys replace theirs from inside it.
#[test]
fn test_replacements_pass_a_full_subnet_by_at_most_32_sessions() {
    let mut sim = Sim::new(94);
    let n = sim.add(1, easy());
    let other = |i: u32| std::net::SocketAddr::from(([10, 2, 0, i as u8 + 1], 6889));
    let inside = |i: u32| {
        std::net::SocketAddr::from(([10, 1, 0, (i % 250) as u8 + 1], 7000 + (i / 250) as u16))
    };
    for i in 0..40 {
        sim.run_for(25);
        hello_from(&mut sim, n, key(2, i), other(i), 2_000 + u64::from(i), true);
    }
    for i in 0..256 {
        sim.run_for(25);
        hello_from(
            &mut sim,
            n,
            key(1, i),
            inside(i),
            1_000 + u64::from(i),
            false,
        );
    }
    assert_eq!(sim.machines[n].node.session_count(), 296);
    for i in 0..40 {
        sim.run_for(25);
        hello_from(
            &mut sim,
            n,
            key(2, i),
            inside(300 + i),
            3_000 + u64::from(i),
            false,
        );
    }
    // 288 from the full subnet and the 40 live ones outside it.
    assert_eq!(sim.machines[n].node.session_count(), 328);
}

fn bad_data(peer: &RawPeer) -> Vec<u8> {
    let mut data = peer.protected(PacketType::Data, 1, 0, b"x");
    *data.last_mut().expect("signature") ^= 1;
    data
}

fn assert_delivered_and_acked(sim: &mut Sim, n: usize, peer: &RawPeer) {
    let data = peer.protected(PacketType::Data, 1, 0, b"ok");
    let out = sim.inject(n, peer.addr, &data);
    assert_eq!(
        sim.received(n).last(),
        Some(&(peer.public(), b"ok".to_vec())),
        "expected DATA delivery after flood"
    );
    let (ty, _, ack, _) = peer.open(&out[0].1).expect("signed ack");
    assert_eq!((ty, ack), (PacketType::DataAck, 1));
}

fn flood_session(spoof: bool) {
    let mut sim = Sim::new(9);
    let n = sim.add(
        1,
        Config {
            batch_verify: spoof,
            ..easy()
        },
    );
    let mut first = RawPeer::new(50, addr(50, 7000), 1, sim.public(n));
    let mut second = RawPeer::new(51, addr(51, 7000), 2, sim.public(n));
    sim.raw_handshake(n, &mut first, true);
    sim.raw_handshake(n, &mut second, true);
    let from = if spoof { second.addr } else { first.addr };
    let flood = vec![(from, bad_data(&first)); 2000];
    let before = sim.machines[n].node.metrics().packets_in;
    assert!(sim.inject_burst(n, &flood).is_empty());
    assert_eq!(sim.machines[n].node.metrics().packets_in - before, 2000);
    assert_delivered_and_acked(&mut sim, n, &second);
    let valid = first.protected(PacketType::Data, 1, 0, b"ok");
    assert!(sim.inject(n, first.addr, &valid).is_empty());
    assert_eq!(sim.received(n).len(), 1);
    sim.now_ns += 1_000_000_000;
    assert_delivered_and_acked(&mut sim, n, &first);
}

/// A flood leaves another address able to exchange data while the first recovers.
#[test]
fn packet_allowance_survives_a_flood() {
    flood_session(false);
}

/// Batch verification charges the session even when the sender names another peer's address.
#[test]
fn packet_allowance_survives_a_spoofed_burst() {
    flood_session(true);
}

/// An unconfirmed HELLO cannot spend an established peer's share at the same IP.
#[test]
fn packet_allowance_survives_an_unfinished_handshake_flood() {
    let (mut sim, n, peer) = setup();
    let mut pending = RawPeer::new(51, addr(50, 7001), 2, sim.public(n));
    let hello = pending.hello_datagram(Some(&sim.public(n)), 1_764_806_400);
    let out = sim.inject(n, pending.addr, &hello);
    assert!(pending.accept_ack(&out[0].1));
    let bad = bad_data(&pending);
    for _ in 0..2000 {
        assert!(sim.inject(n, pending.addr, &bad).is_empty());
    }
    assert_delivered_and_acked(&mut sim, n, &peer);
}

/// A busy peer can keep borrowing unused capacity beyond its own refill rate.
#[test]
fn packet_allowance_supports_a_steady_thousand_per_second() {
    let (mut sim, n, peer) = setup();
    for seq in 1..=4000 {
        sim.now_ns += 1_000_000;
        let data = peer.protected(PacketType::Data, seq, 0, b"x");
        sim.inject(n, peer.addr, &data);
        assert_eq!(sim.received(n).len(), seq as usize);
    }
}

/// A one-packet budget refills after the handshake spends its only token.
#[test]
fn packet_allowance_of_one_refills() {
    let mut sim = Sim::new(9);
    let n = sim.add(
        1,
        Config {
            packet_rate_global: 1.0,
            ..easy()
        },
    );
    let mut peer = RawPeer::new(50, addr(50, 7000), 1, sim.public(n));
    sim.raw_handshake(n, &mut peer, true);
    let data = peer.protected(PacketType::Data, 1, 0, b"ok");
    assert!(sim.inject(n, peer.addr, &data).is_empty());
    sim.now_ns += 1_000_000_000;
    assert_delivered_and_acked(&mut sim, n, &peer);
}

/// Filtering acknowledges the sender while leaving the next hop's queue untouched.
#[test]
fn empty_answer_is_acknowledged_without_forwarding() {
    use icebridge::app::search::SearchRequest;
    use icebridge::identity::Identity;
    let (mut sim, n, sender) = setup();
    let mut target = RawPeer::new(51, addr(51, 7000), 0x1234, sim.public(n));
    sim.raw_handshake(n, &mut target, true);
    sim.machines[n].host.should_relay = |p| !icebridge::app::search::is_empty_answer(p);
    let [empty, full] = common::search_answers();
    let request = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "ubuntu", 5, 3, [7; 32], 100);
    let query = [b"IBP1\0\x01".as_slice(), request.to_json().as_bytes()].concat();
    let mut malformed = empty.clone();
    malformed.pop();
    let mut chat = empty.clone();
    chat[5] = 2;
    for (i, payload) in [empty, full, query, malformed, chat].iter().enumerate() {
        let mut frame = [0; 1024];
        let len =
            relay::encode(&mut frame, &sender.public(), &target.public(), 3, payload).unwrap();
        let seq = i as u32 + 1;
        let packet = sender.protected(PacketType::Relay, seq, 0, &frame[..len]);
        let out = sim.inject(n, sender.addr, &packet);
        assert!(out
            .iter()
            .any(|(to, d)| *to == sender.addr && sender.open(d).unwrap().2 == seq));
        assert_eq!(
            out.iter().any(|(to, _)| *to == target.addr),
            i != 0,
            "payload {i}"
        );
        assert_eq!(sim.machines[n].node.pending_packets(), i, "payload {i}");
    }
    let metrics = sim.machines[n].node.metrics();
    assert_eq!(metrics.relay_filtered, 1);
    assert_eq!(metrics.relay_dropped, 0);
}

#[test]
fn test_delayed_ack_deadlines_start_with_each_sessions_first_packet() {
    let (mut sim, n, a) = delayed(8, 100);
    let mut b = RawPeer::new(51, addr(51, 7001), 99, sim.public(n));
    sim.raw_handshake(n, &mut b, true);
    let start = sim.now_ns;
    for (ms, peer, seq) in [(0, &a, 1), (60, &a, 2), (60, &b, 1)] {
        sim.now_ns = start + ms * 1_000_000;
        let data = peer.protected(PacketType::Data, seq, 0, b"d");
        assert!(sim.inject(n, peer.addr, &data).is_empty());
    }
    let m = &mut sim.machines[n];
    for (ms, peer, through) in [(100, &a, 2), (160, &b, 1)] {
        let due = start + ms * 1_000_000;
        assert_eq!(m.node.next_deadline_ns(), Some(due));
        m.host.now_ns = due;
        m.node.on_timeout(&mut m.host);
        let out = std::mem::take(&mut m.host.outbox);
        assert_eq!(out.len(), 1, "only the session whose ACK is due");
        assert_eq!(out[0].0, peer.addr);
        let (ty, _, ack, _) = peer.open(&out[0].1).expect("ack");
        assert_eq!((ty, ack), (PacketType::DataAck, through));
    }
}

#[test]
fn test_delayed_ack_is_capped_and_cancelled_on_shutdown() {
    let (mut sim, n, peer) = delayed(8, 501);
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 1, 0, b"d"));
    let m = &mut sim.machines[n];
    assert_eq!(m.node.next_deadline_ns(), Some(sim.now_ns + 200_000_000));
    m.node.shutdown();
    assert_eq!(m.node.next_deadline_ns(), None);
}

#[test]
fn test_a_reply_carries_the_delayed_ack() {
    let (mut sim, n, peer) = delayed(8, 100);
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 1, 0, b"d"));
    let m = &mut sim.machines[n];
    assert!(m.node.deliver(&mut m.host, &peer.public(), b"reply"));
    assert_eq!(peer.open(&m.host.outbox[0].1).expect("reply").2, 1);
    m.host.now_ns += 100_000_000;
    m.node.on_timeout(&mut m.host);
    assert_eq!(
        m.host.outbox.len(),
        1,
        "reply already acknowledged the data"
    );
}

#[test]
fn test_delayed_ack_does_not_follow_a_reused_id() {
    let (mut sim, n, old) = delayed(8, 100);
    sim.inject(n, old.addr, &old.protected(PacketType::Data, 1, 0, b"a"));
    sim.run_for(60);
    let mut replacement = RawPeer::new(50, addr(50, 7001), 99, sim.public(n));
    sim.raw_handshake(n, &mut replacement, true);
    let mut new = RawPeer::new(51, addr(51, 7002), old.cid, sim.public(n));
    sim.raw_handshake(n, &mut new, true);
    sim.inject(n, new.addr, &new.protected(PacketType::Data, 1, 0, b"b"));
    let m = &mut sim.machines[n];
    m.host.now_ns += 40_000_000;
    m.node.on_timeout(&mut m.host);
    assert!(
        m.host.outbox.is_empty(),
        "the dropped session owed this ACK"
    );
    assert_eq!(m.node.next_deadline_ns(), Some(sim.now_ns + 100_000_000));
}

#[test]
fn test_idle_expiry_discards_a_delayed_ack_after_a_clock_jump() {
    let (mut sim, n, peer) = delayed(8, 100);
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 1, 0, b"d"));
    let m = &mut sim.machines[n];
    m.host.now_ns += 121_000_000_000;
    m.node.on_timeout(&mut m.host);
    assert_eq!(m.node.next_deadline_ns(), None);
    assert!(m.host.outbox.is_empty(), "expired session sent an ACK");
}

#[test]
fn test_relay_reply_only_covers_the_previous_packet() {
    let (mut sim, n, peer) = delayed(8, 100);
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 1, 0, b"d"));
    sim.run_for(60);
    // Forwarding back to the sender carries ACK 1 before packet 2 is accepted.
    let mut frame = [0; 200];
    let len = relay::encode(&mut frame, &peer.public(), &peer.public(), 3, b"echo").expect("frame");
    let pkt = peer.protected(PacketType::Relay, 2, 0, &frame[..len]);
    let out = sim.inject(n, peer.addr, &pkt);
    assert_eq!(peer.open(&out[0].1).expect("reply").2, 1);
    assert_eq!(
        sim.machines[n].node.next_deadline_ns(),
        Some(sim.now_ns + 100_000_000)
    );
}

/// A packet released from a gap still acknowledges the data it saw.
#[test]
fn test_buffered_packet_keeps_its_own_ack() {
    let (mut sim, n, peer) = delayed(8, 100);
    let m = &mut sim.machines[n];
    assert!(m.node.deliver(&mut m.host, &peer.public(), b"outbound"));
    m.host.outbox.clear();
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 2, 1, b"b"));
    sim.inject(n, peer.addr, &peer.protected(PacketType::Data, 1, 0, b"a"));
    assert_eq!(sim.received(n).len(), 2);
    assert_eq!(
        sim.machines[n].node.pending_packets(),
        0,
        "packet 2 acknowledged the outbound data"
    );
}
