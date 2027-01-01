//! Batch signature verification: same results as one-by-one, with the failure fallback.

mod common;

use common::{addr, Rng, Sim};
use icebridge::node::{AckPolicy, Config};
use icebridge::wire::packet::PacketType;

fn batch_cfg() -> Config {
    Config {
        identity_difficulty: 0,
        batch_verify: true,
        ack_policy: AckPolicy::Delayed {
            every: 1000,
            max_delay_ms: 5,
        },
        ..Config::default()
    }
}

fn setup(cfg: Config, seed: u64) -> (Sim, usize, common::RawPeer) {
    let mut sim = Sim::new(seed);
    let n = sim.add(1, cfg);
    let node_pub = sim.public(n);
    let mut peer = common::RawPeer::new(50, addr(50, 7000), 0xABCDEF, node_pub);
    sim.raw_handshake(n, &mut peer, true);
    (sim, n, peer)
}

#[test]
fn test_a_clean_burst_is_delivered_in_order_with_one_acknowledgement() {
    let (mut sim, n, peer) = setup(batch_cfg(), 1);
    let burst: Vec<_> = (1..=20u32)
        .map(|seq| {
            (
                peer.addr,
                peer.protected(PacketType::Data, seq, 0, &[seq as u8; 30]),
            )
        })
        .collect();
    let out = sim.inject_burst(n, &burst);
    assert!(out.is_empty(), "acknowledgements are batched");
    let got: Vec<u8> = sim.received(n).iter().map(|r| r.1[0]).collect();
    assert_eq!(got, (1..=20u8).collect::<Vec<_>>());
    let now = sim.now_ns;
    let m = &mut sim.machines[n];
    m.host.now_ns = now;
    m.node.flush_acks(&mut m.host);
    let acks = std::mem::take(&mut m.host.outbox);
    assert_eq!(acks.len(), 1);
    assert_eq!(peer.open(&acks[0].1).map(|o| o.2), Some(20));
}

#[test]
fn test_one_forged_packet_in_a_burst_is_dropped_and_the_rest_still_delivered() {
    let (mut sim, n, peer) = setup(batch_cfg(), 2);
    let mut burst: Vec<_> = (1..=10u32)
        .map(|seq| {
            (
                peer.addr,
                peer.protected(PacketType::Data, seq, 0, &[seq as u8; 10]),
            )
        })
        .collect();
    // Corrupt packet 6: packets 1 to 5 deliver, 6 is refused, so 7 to 10 arrive ahead of a gap and are buffered.
    let last = burst[5].1.len() - 1;
    burst[5].1[last] ^= 1;
    sim.inject_burst(n, &burst);
    let got: Vec<u8> = sim.received(n).iter().map(|r| r.1[0]).collect();
    assert_eq!(got, [1, 2, 3, 4, 5]);
    // The honest 6 arrives later: it releases the buffered 7 to 10 in order.
    sim.inject_burst(
        n,
        &[(peer.addr, peer.protected(PacketType::Data, 6, 0, &[6; 10]))],
    );
    let all: Vec<u8> = sim.received(n).iter().map(|r| r.1[0]).collect();
    assert_eq!(all, (1..=10u8).collect::<Vec<_>>());
}

#[test]
fn test_bursts_mixing_handshakes_garbage_and_data_behave_like_single_datagrams() {
    let mut sim = Sim::new(3);
    let n = sim.add(1, batch_cfg());
    let node_pub = sim.public(n);
    let mut peer = common::RawPeer::new(50, addr(50, 7000), 99, node_pub);
    let hello = peer.hello_datagram(Some(&node_pub), 1_764_806_400);
    let burst = vec![
        (addr(9, 9), b"garbage".to_vec()),
        (peer.addr, hello),
        (addr(9, 9), vec![0u8; 5]),
    ];
    let out = sim.inject_burst(n, &burst);
    assert_eq!(out.len(), 1, "the HELLO is answered, the rest ignored");
    assert!(peer.accept_ack(&out[0].1));
    // FINISH and data in the same burst: the data waits for authentication in order.
    let burst = vec![
        (
            peer.addr,
            peer.protected(PacketType::HelloFinish, 0, 0, &[]),
        ),
        (
            peer.addr,
            peer.protected(PacketType::Data, 1, 0, b"after finish"),
        ),
    ];
    sim.inject_burst(n, &burst);
    assert_eq!(sim.received(n).len(), 1);
}

#[test]
fn test_a_session_replaced_inside_a_burst_does_not_honour_stale_verdicts() {
    let (mut sim, n, peer) = setup(batch_cfg(), 4);
    let node_pub = sim.public(n);
    let mut again = common::RawPeer::new(50, addr(50, 7001), 0xBEEF, node_pub);
    let secs = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
    let hello = again.hello_datagram(Some(&node_pub), secs);
    let out = sim.inject(n, again.addr, &hello);
    assert!(again.accept_ack(&out[0].1));
    // Old-association data, then the FINISH of the peer's new HELLO (which replaces the
    // association), then old data again: the packets after the replacement belong to a dead
    // session and must not land.
    let burst = vec![
        (peer.addr, peer.protected(PacketType::Data, 1, 0, b"before")),
        (
            again.addr,
            again.protected(PacketType::HelloFinish, 0, 0, &[]),
        ),
        (
            peer.addr,
            peer.protected(PacketType::Data, 2, 0, b"after replacement"),
        ),
        (
            peer.addr,
            peer.protected(PacketType::Data, 3, 0, b"after replacement 2"),
        ),
    ];
    sim.inject_burst(n, &burst);
    let got: Vec<&[u8]> = sim.received(n).iter().map(|r| r.1.as_slice()).collect();
    assert_eq!(got, [&b"before"[..]]);
}

#[test]
fn test_batched_and_single_processing_agree_on_random_hostile_bursts() {
    for seed in 0..40u64 {
        let mut rng = Rng(seed * 31 + 7);
        let (mut single, ns, peer_s) = setup(
            Config {
                batch_verify: false,
                ..batch_cfg()
            },
            seed,
        );
        let (mut batched, nb, peer_b) = setup(batch_cfg(), seed);
        // Build one stream of datagrams (valid, corrupted, duplicated, out of order, foreign).
        let mut stream: Vec<(std::net::SocketAddr, Vec<u8>)> = Vec::new();
        for _ in 0..120 {
            let seq = 1 + (rng.next() % 40) as u32;
            let ty = if rng.chance(15) {
                PacketType::DataAck
            } else {
                PacketType::Data
            };
            let body = vec![(rng.next() % 200) as u8; (rng.next() % 40) as usize + 1];
            let mut d = peer_s.protected(
                ty,
                if ty == PacketType::DataAck { 0 } else { seq },
                0,
                if ty == PacketType::DataAck {
                    &[]
                } else {
                    &body
                },
            );
            if rng.chance(15) {
                let i = (rng.next() as usize) % d.len();
                d[i] ^= 1 << (rng.next() % 8);
            }
            let from = if rng.chance(90) {
                peer_s.addr
            } else {
                addr(77, 1)
            };
            stream.push((from, d));
        }
        assert_eq!(peer_s.cid, peer_b.cid);
        for d in &stream {
            single.inject(ns, d.0, &d.1);
        }
        let mut i = 0;
        while i < stream.len() {
            let len = 1 + (rng.next() % 12) as usize;
            let end = (i + len).min(stream.len());
            batched.inject_burst(nb, &stream[i..end]);
            i = end;
        }
        let a: Vec<_> = single.received(ns).to_vec();
        let b: Vec<_> = batched.received(nb).to_vec();
        assert_eq!(a, b, "seed {seed}: delivered payloads differ");
    }
}

#[test]
fn test_burst_members_that_cannot_be_verified_are_skipped_without_side_effects() {
    let (mut sim, n, peer) = setup(batch_cfg(), 5);
    let short = common::plain(PacketType::Data, peer.cid, &[0u8; 10]); // shorter than a signature
    let punch = common::plain(PacketType::HolePunch, peer.cid, b"x");
    let unknown_cid = common::plain(PacketType::Data, 12345, &[0u8; 100]);
    let burst = vec![
        (peer.addr, short),
        (peer.addr, punch),
        (peer.addr, unknown_cid),
        (
            "0.0.0.0:9".parse().expect("addr"),
            peer.protected(PacketType::Data, 1, 0, b"x"),
        ),
        (
            peer.addr,
            peer.protected(PacketType::Data, 99, 0, b"ack beyond sent is not here"),
        ),
        (peer.addr, peer.protected(PacketType::DataAck, 0, 77, &[])), // ack of something never sent
        (
            peer.addr,
            peer.protected(PacketType::Data, 1, 0, b"the only good one"),
        ),
        (
            peer.addr,
            peer.protected(PacketType::Data, 2, 0, b"and its successor"),
        ),
    ];
    sim.inject_burst(n, &burst);
    let got: Vec<&[u8]> = sim.received(n).iter().map(|r| r.1.as_slice()).collect();
    assert_eq!(got, [&b"the only good one"[..], &b"and its successor"[..]]);
}

/// A fallback and a verified candidate share the chunk's arrival time.
#[test]
fn test_mixed_batch_keeps_ack_deadlines_in_order() {
    let (mut sim, n, a) = setup(
        Config {
            ack_policy: AckPolicy::RELAY,
            ..batch_cfg()
        },
        6,
    );
    let mut b = common::RawPeer::new(51, addr(51, 7001), 99, sim.public(n));
    sim.raw_handshake(n, &mut b, true);
    // Fill the send window. ACK 33 only becomes valid after ACK 32 releases
    // packet 33, so the second datagram takes the single-packet path.
    let m = &mut sim.machines[n];
    for _ in 0..33 {
        assert!(m.node.deliver(&mut m.host, &a.public(), b"x"));
    }
    assert_eq!(m.host.outbox.len(), 32);
    m.host.outbox.clear();
    m.host.transmit_ns = 10_000_000;
    let burst = [
        (a.addr, a.protected(PacketType::DataAck, 0, 32, &[])),
        (a.addr, a.protected(PacketType::Data, 1, 33, b"a")),
        (b.addr, b.protected(PacketType::Data, 1, 0, b"b")),
    ];
    sim.inject_burst(n, &burst);
    assert_eq!(sim.received(n).len(), 2);
    let m = &mut sim.machines[n];
    assert_eq!(
        m.node.next_deadline_ns(),
        Some(sim.now_ns + 100_000_000),
        "fallback delayed the next session's ACK"
    );
}
