//! Packets that arrive ahead of a gap are buffered and delivered in order once the gap closes,
//! while the acknowledgements stay cumulative, which is what a go-back-N sender expects.

mod common;

use common::{addr, Sim};
use icebridge::node::Config;
use icebridge::wire::packet::PacketType;

fn setup() -> (Sim, usize, common::RawPeer) {
    let mut sim = Sim::new(11);
    let n = sim.add(
        1,
        Config {
            identity_difficulty: 0,
            ..Config::default()
        },
    );
    let node_pub = sim.public(n);
    let mut peer = common::RawPeer::new(50, addr(50, 7000), 0xABCDEF, node_pub);
    sim.raw_handshake(n, &mut peer, true);
    (sim, n, peer)
}

fn send(sim: &mut Sim, n: usize, peer: &common::RawPeer, seq: u32, body: &[u8]) -> Option<u32> {
    let datagram = peer.protected(PacketType::Data, seq, 0, body);
    let out = sim.inject(n, peer.addr, &datagram);
    out.iter()
        .filter_map(|(_, d)| peer.open(d))
        .map(|o| o.2)
        .next_back()
}

fn delivered(sim: &Sim, n: usize) -> Vec<u8> {
    sim.received(n).iter().map(|r| r.1[0]).collect()
}

#[test]
fn test_a_reversed_burst_is_delivered_in_order_once_the_first_packet_arrives() {
    let (mut sim, n, peer) = setup();
    for seq in (2..=20u32).rev() {
        assert_eq!(send(&mut sim, n, &peer, seq, &[seq as u8; 8]), None);
    }
    assert!(delivered(&sim, n).is_empty());
    assert_eq!(send(&mut sim, n, &peer, 1, &[1; 8]), Some(20));
    assert_eq!(delivered(&sim, n), (1..=20u8).collect::<Vec<_>>());
}

#[test]
fn test_acknowledgements_stay_cumulative_across_a_gap() {
    let (mut sim, n, peer) = setup();
    assert_eq!(send(&mut sim, n, &peer, 1, &[1]), Some(1));
    // 3 arrives before 2: nothing is acknowledged for it.
    assert_eq!(send(&mut sim, n, &peer, 3, &[3]), None);
    assert_eq!(delivered(&sim, n), [1]);
    // 2 closes the gap and releases 3, acknowledged through 3 in one ack.
    assert_eq!(send(&mut sim, n, &peer, 2, &[2]), Some(3));
    assert_eq!(delivered(&sim, n), [1, 2, 3]);
}

#[test]
fn test_only_the_peers_window_is_buffered() {
    let (mut sim, n, peer) = setup();
    send(&mut sim, n, &peer, 33, &[33]); // 33 ahead of 0: outside the 32 window
    send(&mut sim, n, &peer, 32, &[32]); // 32 ahead: inside
    for seq in 1..=31u32 {
        send(&mut sim, n, &peer, seq, &[seq as u8]);
    }
    // 32 was buffered and follows 31; 33 was not kept.
    assert_eq!(delivered(&sim, n), (1..=32u8).collect::<Vec<_>>());
    assert_eq!(send(&mut sim, n, &peer, 33, &[33]), Some(33));
}

#[test]
fn test_a_buffered_duplicate_is_delivered_once() {
    let (mut sim, n, peer) = setup();
    send(&mut sim, n, &peer, 2, &[2]);
    send(&mut sim, n, &peer, 2, &[2]);
    send(&mut sim, n, &peer, 1, &[1]);
    assert_eq!(delivered(&sim, n), [1, 2]);
}

#[test]
fn test_a_refused_buffered_packet_drops_the_ones_behind_it_and_the_retransmission_recovers() {
    let (mut sim, n, peer) = setup();
    send(&mut sim, n, &peer, 3, &[3]);
    send(&mut sim, n, &peer, 2, &[]); // an empty payload is refused when its turn comes
    assert_eq!(send(&mut sim, n, &peer, 1, &[1]), Some(1));
    assert_eq!(delivered(&sim, n), [1]);
    // The sender retransmits 2 (now valid) and 3.
    send(&mut sim, n, &peer, 2, &[2]);
    send(&mut sim, n, &peer, 3, &[3]);
    assert_eq!(delivered(&sim, n), [1, 2, 3]);
}

#[test]
fn test_control_packets_ahead_of_a_gap_are_not_buffered() {
    let (mut sim, n, peer) = setup();
    let datagram = peer.protected(PacketType::PathChallenge, 5, 0, &[0; 32]);
    sim.inject(n, peer.addr, &datagram);
    assert_eq!(send(&mut sim, n, &peer, 1, &[1]), Some(1));
    assert_eq!(delivered(&sim, n), [1]);
}
