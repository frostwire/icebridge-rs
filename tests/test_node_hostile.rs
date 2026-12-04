//! A scripted peer sends the node exactly what a hostile or broken implementation would.

mod common;

use common::{addr, easy, plain, RawPeer, Sim};
use icebridge::node::Config;
use icebridge::wire::packet::PacketType;
use icebridge::wire::relay;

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
    let mut bad = peer.protected(PacketType::Data, 1, 0, b"x");
    let last = bad.len() - 1;
    bad[last] ^= 1;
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
