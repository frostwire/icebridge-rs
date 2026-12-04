//! A randomized adversary with valid signatures: it sends every packet type with arbitrary
//! sequence numbers, acknowledgements and payload shapes from changing addresses, interleaved
//! with API calls and the passage of time. Invariants: no panic, the node's books balance, and
//! only well-formed application payloads reach the host.

mod common;

use common::RawPeer;
use common::{addr, easy, Rng, Sim};
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::PacketType;

const TYPES: [PacketType; 14] = [
    PacketType::Hello,
    PacketType::HelloAck,
    PacketType::Data,
    PacketType::DataAck,
    PacketType::HolePunch,
    PacketType::HolePunchResponse,
    PacketType::Relay,
    PacketType::RelayResponse,
    PacketType::DataFrag,
    PacketType::DataEnd,
    PacketType::HelloFinish,
    PacketType::HelloReady,
    PacketType::PathChallenge,
    PacketType::PathResponse,
];

fn body(rng: &mut Rng, ty: PacketType) -> Vec<u8> {
    let len = [0usize, 1, 5, 12, 13, 32, 33, 64, 65, 97, 100, 400][(rng.next() % 12) as usize];
    let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
    // Make fragment headers and relay frames plausible half of the time.
    if matches!(ty, PacketType::DataFrag | PacketType::DataEnd) && len >= 12 && rng.chance(60) {
        b[0..4].copy_from_slice(&((rng.next() % 3) as u32).to_be_bytes());
        b[4..8].copy_from_slice(&((rng.next() % 4) as u32).to_be_bytes());
        b[8..12].copy_from_slice(&((rng.next() % 5) as u32).to_be_bytes());
    }
    if ty == PacketType::Relay && len > 65 && rng.chance(60) {
        b[64] = (rng.next() % 9) as u8;
    }
    b
}

#[test]
fn test_random_valid_signed_traffic_keeps_the_node_consistent() {
    for seed in 0..300u64 {
        let mut rng = Rng(seed * 7919 + 1);
        let mut sim = Sim::new(seed);
        let n = sim.add(1, easy());
        let node_pub = sim.public(n);
        let mut peer = RawPeer::new(50, addr(50, 7000), 1_000 + seed, node_pub);
        sim.raw_handshake(n, &mut peer, true);
        let p = peer.public();
        sim.with(n, |nd, h| {
            let rec = PeerRecord::new(p, "10.50.0.1".into(), 7000, Role::Both, 1, None);
            nd.registry_mut().register(rec, h.wall_ms);
        });
        for step in 0..120u32 {
            match rng.next() % 10 {
                0..=5 if peer.transcript.is_some() => {
                    let ty = TYPES[(rng.next() % 14) as usize];
                    let seq = [0u32, 1, 2, 3, 4, u32::MAX][(rng.next() % 6) as usize];
                    let ack = [0u32, 1, 2, u32::MAX][(rng.next() % 4) as usize];
                    let b = body(&mut rng, ty);
                    let from = if rng.chance(85) {
                        peer.addr
                    } else {
                        addr(51, 7001 + (rng.next() % 3) as u16)
                    };
                    let pkt = peer.protected(ty, seq, ack, &b);
                    sim.inject(n, from, &pkt);
                }
                6 => {
                    let payload = vec![step as u8; (rng.next() % 3_000) as usize + 1];
                    sim.with(n, |nd, h| nd.deliver(h, &p, &payload));
                }
                _ if step % 2 == 0 && peer.transcript.is_none() => sim.run_for(1),
                7 => sim.run_for(rng.next() % 800),
                8 => {
                    let a = addr(60 + (rng.next() % 5) as u8, 6889);
                    sim.with(n, |nd, h| nd.probe(h, a, rng.chance(30)));
                }
                _ => {
                    // The peer restarts: a new association from a new port.
                    peer = RawPeer::new(
                        50,
                        addr(50, 7000 + (rng.next() % 4) as u16),
                        5_000 + u64::from(step),
                        node_pub,
                    );
                    let secs = 1_764_806_400 + (sim.now_ns - 1_000_000_000) / 1_000_000_000;
                    let hello = peer.hello_datagram(Some(&node_pub), secs);
                    let out = sim.inject(n, peer.addr, &hello);
                    if let Some(first) = out.first() {
                        if peer.accept_ack(&first.1) {
                            let fin = peer.protected(PacketType::HelloFinish, 0, 0, &[]);
                            sim.inject(n, peer.addr, &fin);
                        }
                    }
                }
            }
            assert!(sim.machines[n].node.session_count() <= 1024);
        }
        sim.run_for(200_000);
        // Everything expires: no deadline is left once idle sessions are gone.
        assert_eq!(sim.machines[n].node.session_count(), 0, "seed {seed}");
        assert_eq!(sim.machines[n].node.next_deadline_ns(), None, "seed {seed}");
        assert!(sim.received(n).iter().all(|(_, b)| !b.is_empty()));
    }
}
