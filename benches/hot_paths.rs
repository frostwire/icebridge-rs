//! Criterion benchmarks of every packet-path building block: decode, encode, sign, verify,
//! search holder selection, session lookup and the whole `on_datagram` path for authenticated data.
//!
//! Run `cargo bench`. CI prints the medians in the run summary; compare absolute numbers across
//! runs, since shared runners are noisy.

#![allow(missing_docs, clippy::missing_docs_in_private_items)] // benchmark helpers and criterion_group!

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use icebridge::app::digest::{IndexDigest, DEFAULT_BYTES};
use icebridge::app::directory::Directory;
use icebridge::auth::{self, PacketMeta};
use icebridge::host::Host;
use icebridge::identity::{Identity, PeerKey};
use icebridge::node::{AckPolicy, Config, Datagram, Node};
use icebridge::wire::packet::{self, PacketType, PacketView};
use icebridge::wire::relay::{self, RelayView};
use std::collections::HashSet;
use std::hint::black_box;
use std::net::SocketAddr;

/// A host that discards everything and accepts every message.
struct Sink {
    /// Fixed clock.
    now_ns: u64,
}

impl Host for Sink {
    fn now_ns(&self) -> u64 {
        self.now_ns
    }
    fn wall_ms(&self) -> u64 {
        1_764_806_400_000
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        buf.fill(0x5A);
    }
    fn transmit(&mut self, _to: SocketAddr, _datagram: &[u8]) {}
    fn on_message(&mut self, _source: &[u8; 32], _payload: &[u8]) -> bool {
        true
    }
}

fn wire(payload_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; packet::HEADER_SIZE + payload_len];
    packet::encode(
        &mut out,
        PacketType::Data,
        0x0102_0304_0506_0708,
        7,
        3,
        &vec![0xAB; payload_len],
    )
    .expect("encode");
    out
}

fn codecs(c: &mut Criterion) {
    let mut g = c.benchmark_group("codec");
    for len in [0usize, 200, 1024] {
        let w = wire(len);
        g.throughput(Throughput::Bytes(w.len() as u64));
        g.bench_function(format!("packet_decode_{len}"), |b| {
            b.iter(|| PacketView::decode(black_box(&w)).map(|v| v.sequence()))
        });
        let payload = vec![0xAB; len];
        let mut out = vec![0u8; 2048];
        g.bench_function(format!("packet_encode_{len}"), |b| {
            b.iter(|| {
                packet::encode(
                    black_box(&mut out),
                    PacketType::Data,
                    1,
                    2,
                    3,
                    black_box(&payload),
                )
            })
        });
    }
    let holder = Identity::from_seed(&[1; 32]);
    let empty =
        icebridge::app::search::SearchResponse::sign(&holder, vec![7; 32], 100, vec![], 0, true);
    let envelope = [b"IBP1\0\x01".as_slice(), empty.to_json().as_bytes()].concat();
    g.throughput(Throughput::Bytes(envelope.len() as u64));
    g.bench_function("relay_empty_answer", |b| {
        b.iter(|| icebridge::app::search::is_empty_answer(black_box(&envelope)))
    });
    let mut frame = [0u8; 1024];
    let n = relay::encode(&mut frame, &[1; 32], &[2; 32], 3, &[9; 500]).expect("frame");
    g.throughput(Throughput::Bytes(n as u64));
    g.bench_function("relay_decode_500", |b| {
        b.iter(|| RelayView::decode(black_box(&frame[..n])).map(|f| f.hop_ttl()))
    });
    g.finish();
}

fn crypto(c: &mut Criterion) {
    let mut g = c.benchmark_group("crypto");
    let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
    let t = [7u8; 32];
    let meta = PacketMeta {
        ty: PacketType::Data,
        cid: 1,
        sequence: 2,
        ack_through: 3,
    };
    for len in [0usize, 200, 1024] {
        let body = vec![0xCD; len];
        let mut sealed = vec![0u8; len + 64];
        g.bench_function(format!("protect_{len}"), |bch| {
            bch.iter(|| auth::protect(&a, b.public(), &t, &meta, black_box(&body), &mut sealed))
        });
        let n = auth::protect(&a, b.public(), &t, &meta, &body, &mut sealed).expect("protect");
        let key = PeerKey::new(a.public()).expect("key");
        g.bench_function(format!("unprotect_{len}_cached_key"), |bch| {
            bch.iter(|| {
                auth::unprotect(
                    &key,
                    a.public(),
                    b.public(),
                    &t,
                    &meta,
                    black_box(&sealed[..n]),
                )
            })
        });
    }
    g.bench_function("peer_key_parse", |bch| {
        bch.iter(|| PeerKey::new(black_box(a.public())))
    });
    let hello = auth::build_hello(&a, 9, Some(b.public()), &[3; 32], 100);
    g.bench_function("verify_hello", |bch| {
        bch.iter(|| auth::verify_hello_at(9, black_box(&hello), 100))
    });
    g.finish();
}

/// One established session as seen from a scripted peer.
struct Peer {
    id: Identity,
    cid: u64,
    transcript: [u8; 32],
    from: SocketAddr,
}

/// A node with `sessions` established sessions; returns the node, its host and the peers.
fn established(
    sessions: usize,
    ack_policy: AckPolicy,
    batch_verify: bool,
    packet_rate_global: f64,
) -> (Node, Sink, Vec<Peer>) {
    let cfg = Config {
        identity_difficulty: 0,
        max_sessions: 4096,
        packet_rate_global,
        ack_policy,
        batch_verify,
        ..Config::default()
    };
    let me = Identity::from_seed(&[1; 32]);
    let mut node = Node::new(Identity::from_seed(&[1; 32]), cfg);
    let mut host = Sink {
        now_ns: 1_000_000_000,
    };
    let mut peers = Vec::new();
    for i in 0..sessions {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i as u64 + 100).to_be_bytes());
        let id = Identity::from_seed(&seed);
        let from = SocketAddr::from(([10, (i / 250) as u8, (i % 250) as u8, 1], 7000));
        let cid = 0x1000 + i as u64;
        let hello = auth::build_hello(&id, cid, Some(me.public()), &[5; 32], 1_764_806_400);
        let mut dg = vec![0u8; 22 + hello.len()];
        packet::encode(&mut dg, PacketType::Hello, cid, 0, 0, &hello).expect("hello");
        // Let the HELLO rate limiter (50 per second) refill between sessions.
        host.now_ns += 25_000_000;
        node.on_datagram(&mut host, from, &dg);
        // The Sink fills randomness with 0x5A, so the node's ack nonce is known.
        let ack = auth::build_ack(&me, cid, &hello, &[0x5A; 32]).expect("ack");
        let transcript = auth::transcript(&hello, &ack);
        let meta = PacketMeta {
            ty: PacketType::HelloFinish,
            cid,
            sequence: 0,
            ack_through: 0,
        };
        let mut sealed = [0u8; 64];
        auth::protect(&id, me.public(), &transcript, &meta, &[], &mut sealed).expect("finish");
        let mut fin = vec![0u8; 22 + 64];
        packet::encode(&mut fin, PacketType::HelloFinish, cid, 0, 0, &sealed).expect("fin");
        node.on_datagram(&mut host, from, &fin);
        peers.push(Peer {
            id,
            cid,
            transcript,
            from,
        });
    }
    (node, host, peers)
}

/// `count` consecutive authenticated DATA datagrams of `len` payload bytes from `peer`.
fn data_packets(peer: &Peer, node_pub: &[u8; 32], count: usize, len: usize) -> Vec<Vec<u8>> {
    let body = vec![0xEE; len];
    (1..=count)
        .map(|seq| {
            let seq = seq as u32;
            let meta = PacketMeta {
                ty: PacketType::Data,
                cid: peer.cid,
                sequence: seq,
                ack_through: 0,
            };
            let mut sealed = vec![0u8; len + 64];
            let n = auth::protect(
                &peer.id,
                node_pub,
                &peer.transcript,
                &meta,
                &body,
                &mut sealed,
            )
            .expect("protect");
            let mut dg = vec![0u8; 22 + n];
            packet::encode(&mut dg, PacketType::Data, peer.cid, seq, 0, &sealed[..n])
                .expect("encode");
            dg
        })
        .collect()
}

fn node_paths(c: &mut Criterion) {
    let mut g = c.benchmark_group("node");
    for sessions in [1usize, 1000] {
        let (mut node, mut host, peers) = established(sessions, AckPolicy::Immediate, false, 1e12);
        assert_eq!(node.session_count(), sessions);
        let from = peers[sessions - 1].from;
        // A datagram that fails cheaply (unknown connection id): the session-table miss path.
        let miss = wire(100);
        g.bench_function(format!("datagram_unknown_cid_{sessions}_sessions"), |b| {
            b.iter(|| node.on_datagram(&mut host, from, black_box(&miss)))
        });
    }
    // The handshake spends one token and DATA spends the address share. Time stands still.
    let (mut node, mut host, peers) = established(1, AckPolicy::Immediate, false, 2.0);
    let peer = &peers[0];
    let data = data_packets(peer, node.public(), 1, 1);
    node.on_datagram(&mut host, peer.from, &data[0]);
    g.bench_function("datagram_over_ip_limit", |b| {
        b.iter(|| node.on_datagram(&mut host, peer.from, black_box(&data[0])))
    });
    // The steady-state hot path: an authenticated DATA packet is looked up, verified and
    // delivered to the application, then acknowledged: one signed DATA_ACK per packet as the Java
    // node does ("immediate"), or one cumulative DATA_ACK per eight packets and per burst
    // ("delayed", with an explicit flush after each burst).
    let delayed = AckPolicy::Delayed {
        every: 8,
        max_delay_ms: 5,
    };
    let policies = [
        ("immediate", AckPolicy::Immediate, false, false),
        ("delayed", delayed, false, false),
        ("delayed_reordered", delayed, false, true),
        ("delayed_batch", delayed, true, false),
    ];
    for (name, policy, batch, reorder) in policies {
        for sessions in [1usize, 1000] {
            for len in [100usize, 1000] {
                g.throughput(Throughput::Elements(1));
                g.bench_function(format!("data_{name}_ack_{len}b_{sessions}_sessions"), |b| {
                    b.iter_custom(|iters| {
                        let mut spent = std::time::Duration::ZERO;
                        let mut remaining = iters;
                        while remaining > 0 {
                            let chunk = remaining.min(20_000);
                            let (mut node, mut host, peers) =
                                established(sessions, policy, batch, 1e12);
                            let peer = &peers[sessions - 1];
                            let node_pub = *node.public();
                            let mut packets = data_packets(peer, &node_pub, chunk as usize, len);
                            if reorder {
                                for pair in packets.as_chunks_mut::<2>().0 {
                                    pair.swap(0, 1);
                                }
                            }
                            let start = std::time::Instant::now();
                            for burst in packets.chunks(32) {
                                let view: Vec<Datagram<'_>> = burst
                                    .iter()
                                    .map(|p| Datagram {
                                        from: peer.from,
                                        data: p,
                                    })
                                    .collect();
                                node.on_datagrams(&mut host, black_box(&view));
                                node.flush_acks(&mut host);
                            }
                            spent += start.elapsed();
                            remaining -= chunk;
                        }
                        spent
                    })
                });
            }
        }
    }
    g.finish();
}

/// One in ten peers has all the words. The rest advertise unrelated content.
fn matching_holders(c: &mut Criterion) {
    let mut group = c.benchmark_group("matching_holders");
    group.throughput(Throughput::Elements(1000));
    let mut directory = Directory::new(1000, 0);
    let words: Vec<_> = (0..256).map(|i| format!("{i:03}")).collect();
    let hit = IndexDigest::build(&words, DEFAULT_BYTES).to_bytes();
    let miss = IndexDigest::build(&["unrelated"], DEFAULT_BYTES).to_bytes();
    for i in 0..1000_u32 {
        let mut key = [0; 32];
        key[..4].copy_from_slice(&i.to_be_bytes());
        directory.set_index_digest(&key, if i % 10 == 0 { &hit } else { &miss }, 1);
    }
    assert_eq!(directory.digest_count(1), 1000);
    let exclude = HashSet::new();
    for n in [3, 256] {
        let keywords = words[..n].join(" ");
        group.bench_function(format!("{n}_words"), |b| {
            b.iter(|| black_box(directory.matching_holders(black_box(&keywords), 8, &exclude, 1)))
        });
    }
    group.finish();
}

criterion_group!(benches, codecs, crypto, node_paths, matching_holders);
criterion_main!(benches);
