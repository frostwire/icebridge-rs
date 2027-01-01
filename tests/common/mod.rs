//! A deterministic network simulator: virtual time, per-link loss and delay, nodes driven only
//! through their `Host` and `on_timeout`. No threads, no sockets, no real clock.

#![allow(dead_code)]

pub mod http;
pub mod vectors;

use icebridge::host::Host;
use icebridge::identity::Identity;
use icebridge::node::{Config, Node};
use std::collections::BinaryHeap;
use std::net::SocketAddr;

/// SplitMix64: a tiny deterministic generator for loss and reordering decisions.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// What one node sees of the world.
pub struct SimHost {
    /// Simulated time spent sending each datagram.
    pub transmit_ns: u64,
    pub now_ns: u64,
    pub wall_ms: u64,
    pub rng: Rng,
    pub outbox: Vec<(SocketAddr, Vec<u8>)>,
    pub received: Vec<([u8; 32], Vec<u8>)>,
    pub accept: bool,
    pub local: Vec<([u8; 32], [u8; 32], Vec<u8>)>,
    pub accept_local: bool,
    pub should_relay: fn(&[u8]) -> bool,
}

impl Host for SimHost {
    fn should_relay(&self, payload: &[u8]) -> bool {
        (self.should_relay)(payload)
    }
    fn now_ns(&self) -> u64 {
        self.now_ns
    }
    fn wall_ms(&self) -> u64 {
        self.wall_ms
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.rng.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn transmit(&mut self, to: SocketAddr, datagram: &[u8]) {
        self.now_ns += self.transmit_ns;
        self.outbox.push((to, datagram.to_vec()));
    }
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        if self.accept {
            self.received.push((*source, payload.to_vec()));
        }
        self.accept
    }
    fn deliver_local(&mut self, target: &[u8; 32], source: &[u8; 32], payload: &[u8]) -> bool {
        if self.accept_local {
            self.local.push((*target, *source, payload.to_vec()));
        }
        self.accept_local
    }
}

/// A datagram in flight.
struct InFlight {
    at_ns: u64,
    order: u64,
    from: SocketAddr,
    to: SocketAddr,
    bytes: Vec<u8>,
}

impl PartialEq for InFlight {
    fn eq(&self, o: &Self) -> bool {
        (self.at_ns, self.order) == (o.at_ns, o.order)
    }
}
impl Eq for InFlight {}
impl PartialOrd for InFlight {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for InFlight {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        // Reversed: BinaryHeap is a max-heap and we want the earliest first.
        (o.at_ns, o.order).cmp(&(self.at_ns, self.order))
    }
}

/// One simulated machine.
pub struct Machine {
    pub addr: SocketAddr,
    pub node: Node,
    pub host: SimHost,
}

/// A datagram filter: true drops it.
pub type Filter = Box<dyn FnMut(SocketAddr, SocketAddr, &[u8]) -> bool>;

/// The whole network.
pub struct Sim {
    pub machines: Vec<Machine>,
    flight: BinaryHeap<InFlight>,
    counter: u64,
    pub now_ns: u64,
    pub loss_percent: u64,
    pub max_delay_ms: u64,
    pub corrupt_percent: u64,
    pub dup_percent: u64,
    pub net_rng: Rng,
    pub delivered: u64,
    pub dropped: u64,
    /// Return true to drop a datagram (called before the random loss).
    pub filter: Option<Filter>,
}

pub fn addr(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([10, last, 0, 1], port))
}

impl Sim {
    pub fn new(seed: u64) -> Self {
        Self {
            machines: Vec::new(),
            flight: BinaryHeap::new(),
            counter: 0,
            now_ns: 1_000_000_000,
            loss_percent: 0,
            max_delay_ms: 0,
            corrupt_percent: 0,
            dup_percent: 0,
            net_rng: Rng(seed),
            delivered: 0,
            dropped: 0,
            filter: None,
        }
    }

    /// Add a node whose identity comes from `seed_byte`; returns its index.
    pub fn add(&mut self, seed_byte: u8, cfg: Config) -> usize {
        let a = addr(self.machines.len() as u8 + 1, 6889);
        self.add_at(a, seed_byte, cfg)
    }

    pub fn add_at(&mut self, a: SocketAddr, seed_byte: u8, cfg: Config) -> usize {
        let mut cfg = cfg;
        cfg.local_addr = Some(a);
        let node = Node::new(Identity::from_seed(&[seed_byte; 32]), cfg);
        let host = SimHost {
            transmit_ns: 0,
            now_ns: self.now_ns,
            wall_ms: 1_764_806_400_000,
            rng: Rng(0xC0FFEE ^ u64::from(seed_byte)),
            outbox: Vec::new(),
            received: Vec::new(),
            accept: true,
            local: Vec::new(),
            accept_local: false,
            should_relay: |_| true,
        };
        self.machines.push(Machine {
            addr: a,
            node,
            host,
        });
        self.machines.len() - 1
    }

    pub fn public(&self, i: usize) -> [u8; 32] {
        *self.machines[i].node.public()
    }

    /// Run a closure against machine `i`, then ship what it transmitted.
    pub fn with<R>(&mut self, i: usize, f: impl FnOnce(&mut Node, &mut SimHost) -> R) -> R {
        let now = self.now_ns;
        let m = &mut self.machines[i];
        m.host.now_ns = now;
        m.host.wall_ms = 1_764_806_400_000 + (now - 1_000_000_000) / 1_000_000;
        let r = f(&mut m.node, &mut m.host);
        self.collect(i);
        r
    }

    fn collect(&mut self, i: usize) {
        let from = self.machines[i].addr;
        let out = std::mem::take(&mut self.machines[i].host.outbox);
        for (to, bytes) in out {
            if let Some(f) = self.filter.as_mut() {
                if f(from, to, &bytes) {
                    self.dropped += 1;
                    continue;
                }
            }
            if self.loss_percent > 0 && self.net_rng.chance(self.loss_percent) {
                self.dropped += 1;
                continue;
            }
            let mut copies = vec![bytes];
            if self.dup_percent > 0 && self.net_rng.chance(self.dup_percent) {
                copies.push(copies[0].clone());
            }
            for c in &mut copies {
                if self.corrupt_percent > 0
                    && self.net_rng.chance(self.corrupt_percent)
                    && !c.is_empty()
                {
                    match self.net_rng.next() % 3 {
                        0 => {
                            let i = (self.net_rng.next() as usize) % c.len();
                            c[i] ^= 1 << (self.net_rng.next() % 8);
                        }
                        1 => {
                            let keep = (self.net_rng.next() as usize) % c.len();
                            c.truncate(keep);
                        }
                        _ => c.extend_from_slice(&[0xAA; 7]),
                    }
                }
            }
            for bytes in copies {
                let delay = if self.max_delay_ms > 0 {
                    (self.net_rng.next() % (self.max_delay_ms + 1)) * 1_000_000
                } else {
                    0
                };
                self.counter += 1;
                self.flight.push(InFlight {
                    at_ns: self.now_ns + delay + 1_000_000,
                    order: self.counter,
                    from,
                    to,
                    bytes,
                });
            }
        }
    }

    /// Advance virtual time until `until_ns`, delivering datagrams and firing node timers.
    pub fn run_for(&mut self, millis: u64) {
        let end = self.now_ns + millis * 1_000_000;
        loop {
            let next_pkt = self.flight.peek().map(|f| f.at_ns);
            let next_timer = self
                .machines
                .iter()
                .filter_map(|m| m.node.next_deadline_ns())
                .min();
            let next = match (next_pkt, next_timer) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => break,
            };
            if next > end {
                break;
            }
            self.now_ns = self.now_ns.max(next);
            // Deliver every datagram due now.
            while self.flight.peek().is_some_and(|f| f.at_ns <= self.now_ns) {
                let Some(f) = self.flight.pop() else { break };
                if let Some(i) = self.machines.iter().position(|m| m.addr == f.to) {
                    self.delivered += 1;
                    self.with(i, |n, h| n.on_datagram(h, f.from, &f.bytes));
                }
            }
            for i in 0..self.machines.len() {
                if self.machines[i]
                    .node
                    .next_deadline_ns()
                    .is_some_and(|d| d <= self.now_ns)
                {
                    self.with(i, |n, h| n.on_timeout(h));
                }
            }
        }
        self.now_ns = self.now_ns.max(end);
    }

    pub fn received(&self, i: usize) -> &[([u8; 32], Vec<u8>)] {
        &self.machines[i].host.received
    }
}

pub fn easy() -> Config {
    Config {
        identity_difficulty: 0,
        ..Config::default()
    }
}

use icebridge::auth::{self, PacketMeta};
use icebridge::wire::packet::{self, PacketType, PacketView};

/// A scripted peer that speaks the protocol by hand with the public primitives, so tests can send
/// exactly the bytes a hostile or buggy implementation would.
pub struct RawPeer {
    pub id: Identity,
    pub addr: SocketAddr,
    pub cid: u64,
    pub hello: Option<[u8; auth::HELLO_PAYLOAD_LENGTH]>,
    pub transcript: Option<[u8; 32]>,
    pub node_pub: [u8; 32],
}

impl RawPeer {
    pub fn new(seed: u8, addr: SocketAddr, cid: u64, node_pub: [u8; 32]) -> Self {
        Self {
            id: Identity::from_seed(&[seed; 32]),
            addr,
            cid,
            hello: None,
            transcript: None,
            node_pub,
        }
    }

    pub fn public(&self) -> [u8; 32] {
        *self.id.public()
    }

    /// A HELLO datagram addressed to the node; `wall_secs` is the timestamp inside it.
    pub fn hello_datagram(&mut self, expected: Option<&[u8; 32]>, wall_secs: u64) -> Vec<u8> {
        let hello = auth::build_hello(&self.id, self.cid, expected, &[5; 32], wall_secs);
        self.hello = Some(hello);
        plain(PacketType::Hello, self.cid, &hello)
    }

    /// Consume the node's HELLO_ACK datagram; true when it verifies.
    pub fn accept_ack(&mut self, datagram: &[u8]) -> bool {
        let Ok(v) = PacketView::decode(datagram) else {
            return false;
        };
        let (Some(hello), PacketType::HelloAck) = (self.hello, v.packet_type()) else {
            return false;
        };
        if !auth::verify_ack(self.cid, &hello, v.payload()) {
            return false;
        }
        self.transcript = Some(auth::transcript(&hello, v.payload()));
        true
    }

    /// A protected packet from this peer to the node.
    pub fn protected(&self, ty: PacketType, seq: u32, ack: u32, body: &[u8]) -> Vec<u8> {
        let meta = PacketMeta {
            ty,
            cid: self.cid,
            sequence: seq,
            ack_through: ack,
        };
        let mut sealed = vec![0u8; body.len() + 64];
        let n = auth::protect(
            &self.id,
            &self.node_pub,
            self.transcript.as_ref().expect("handshake first"),
            &meta,
            body,
            &mut sealed,
        )
        .expect("protect");
        let mut out = vec![0u8; 22 + n];
        packet::encode(&mut out, ty, self.cid, seq, ack, &sealed[..n]).expect("encode");
        out
    }

    /// Verify and open a protected datagram the node sent to this peer.
    pub fn open(&self, datagram: &[u8]) -> Option<(PacketType, u32, u32, Vec<u8>)> {
        let v = PacketView::decode(datagram).ok()?;
        let key = icebridge::identity::PeerKey::new(&self.node_pub)?;
        let meta = PacketMeta {
            ty: v.packet_type(),
            cid: v.connection_id(),
            sequence: v.sequence(),
            ack_through: v.ack_through(),
        };
        let body = auth::unprotect(
            &key,
            &self.node_pub,
            self.id.public(),
            self.transcript.as_ref()?,
            &meta,
            v.payload(),
        )?;
        Some((
            v.packet_type(),
            v.sequence(),
            v.ack_through(),
            body.to_vec(),
        ))
    }
}

/// An unsigned handshake datagram.
pub fn plain(ty: PacketType, cid: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 22 + payload.len()];
    packet::encode(&mut out, ty, cid, 0, 0, payload).expect("encode");
    out
}

impl Sim {
    /// Hand a datagram to machine `i` as if it came from `from`; returns what the node sent back.
    pub fn inject(
        &mut self,
        i: usize,
        from: SocketAddr,
        bytes: &[u8],
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let now = self.now_ns;
        let m = &mut self.machines[i];
        m.host.now_ns = now;
        m.host.wall_ms = 1_764_806_400_000 + (now - 1_000_000_000) / 1_000_000;
        m.node.on_datagram(&mut m.host, from, bytes);
        std::mem::take(&mut m.host.outbox)
    }

    /// Hand a burst of datagrams to machine `i` through `on_datagrams`; returns what it sent.
    pub fn inject_burst(
        &mut self,
        i: usize,
        burst: &[(SocketAddr, Vec<u8>)],
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let now = self.now_ns;
        let m = &mut self.machines[i];
        m.host.now_ns = now;
        m.host.wall_ms = 1_764_806_400_000 + (now - 1_000_000_000) / 1_000_000;
        let view: Vec<icebridge::node::Datagram<'_>> = burst
            .iter()
            .map(|(from, data)| icebridge::node::Datagram { from: *from, data })
            .collect();
        m.node.on_datagrams(&mut m.host, &view);
        std::mem::take(&mut m.host.outbox)
    }

    /// Complete a handshake from a raw peer to machine `i`: returns the node's datagrams.
    pub fn raw_handshake(&mut self, i: usize, peer: &mut RawPeer, expected: bool) {
        let node_pub = self.public(i);
        let secs = 1_764_806_400 + (self.now_ns - 1_000_000_000) / 1_000_000_000;
        let hello = peer.hello_datagram(expected.then_some(&node_pub), secs);
        let out = self.inject(i, peer.addr, &hello);
        assert_eq!(out.len(), 1, "one HELLO_ACK expected");
        assert!(peer.accept_ack(&out[0].1), "ack verifies");
        let finish = peer.protected(PacketType::HelloFinish, 0, 0, &[]);
        let out = self.inject(i, peer.addr, &finish);
        assert_eq!(out.len(), 1, "one HELLO_READY expected");
        assert_eq!(
            peer.open(&out[0].1).map(|o| o.0),
            Some(PacketType::HelloReady)
        );
    }
}

/// Signed SEARCH envelopes in send order so the second proves progress past the first.
pub fn search_answers() -> [Vec<u8>; 2] {
    use icebridge::app::search::{Row, SearchResponse};
    let holder = Identity::from_seed(&[4; 32]);
    let row = Row {
        info_hash: [3; 20],
        name: "Ubuntu".into(),
        size_bytes: 1,
        file_count: 1,
        publisher: *holder.public(),
        publisher_node_id: None,
        matched_file: None,
        seeder_endpoints: vec![],
        public_catalog: false,
    };
    [vec![], vec![row]].map(|rows| {
        let answer = SearchResponse::sign(&holder, vec![7; 32], 100, rows, 0, true);
        [b"IBP1\0\x01".as_slice(), answer.to_json().as_bytes()].concat()
    })
}
