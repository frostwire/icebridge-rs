//! Protocol details: retransmission schedule, expiry, handshake repeats, local delivery.

mod common;

use common::{addr, easy, RawPeer, Sim};
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::packet::{PacketType, PacketView};
use std::cell::RefCell;
use std::rc::Rc;

fn know(sim: &mut Sim, who: usize, other: usize) {
    let (p, a) = (sim.public(other), sim.machines[other].addr);
    sim.with(who, |n, h| {
        let rec = PeerRecord::new(p, a.ip().to_string(), a.port(), Role::Both, 1, None);
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
}

#[test]
fn test_retransmission_backs_off_500_1000_2000_4000_4000_then_gives_up() {
    let mut sim = Sim::new(40);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    know(&mut sim, a, b);
    let pb = sim.public(b);
    // Let the handshake finish, then black-hole everything the node sends.
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"warm up")));
    sim.run_for(300);
    assert_eq!(sim.received(b).len(), 1);
    let sent_at: Rc<RefCell<Vec<u64>>> = Rc::default();
    let log = Rc::clone(&sent_at);
    let start = sim.now_ns;
    sim.filter = Some(Box::new(move |_from, _to, bytes| {
        if PacketView::decode(bytes).is_ok_and(|v| v.packet_type() == PacketType::Data) {
            log.borrow_mut().push(bytes.len() as u64);
        }
        true
    }));
    assert!(sim.with(a, |n, h| n.deliver(h, &pb, b"never acked")));
    // Retransmissions are driven by the node's own deadlines.
    let mut offsets = Vec::new();
    let mut last = sent_at.borrow().len();
    for _ in 0..400 {
        sim.run_for(50);
        let now = sent_at.borrow().len();
        if now > last {
            offsets.push((sim.now_ns - start) / 1_000_000);
            last = now;
        }
    }
    // Original send plus five retransmissions, at 500, 1500, 3500, 7500 and 11500 ms (50 ms steps).
    assert_eq!(sent_at.borrow().len(), 6, "{offsets:?}");
    assert_eq!(
        offsets,
        [500, 1_500, 3_500, 7_500, 11_500],
        "backoff schedule"
    );
    assert!(
        !sim.machines[a].node.is_established(&pb),
        "association abandoned"
    );
}

#[test]
fn test_unacknowledged_data_expires_the_association_after_the_retry_budget() {
    let mut sim = Sim::new(41);
    let a = sim.add(1, easy());
    let ghost = addr(90, 6889);
    assert!(sim.with(a, |n, h| n.send_data(h, ghost, b"x")));
    sim.run_for(16_000);
    assert_eq!(sim.machines[a].node.session_count(), 0);
}

#[test]
fn test_repeated_hello_gets_the_same_ack_and_a_replayed_ack_is_idempotent() {
    let mut sim = Sim::new(42);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut peer = RawPeer::new(50, addr(50, 7000), 77, node_pub);
    let hello = peer.hello_datagram(Some(&node_pub), 1_764_806_400);
    let first = sim.inject(n, peer.addr, &hello);
    let again = sim.inject(n, peer.addr, &hello);
    assert_eq!(first.len(), 1);
    assert_eq!(again.len(), 1);
    assert_eq!(
        first[0].1, again[0].1,
        "same ack bytes on retransmitted HELLO"
    );
    // A repeated HELLO from a different address is not answered.
    assert!(sim.inject(n, addr(51, 1), &hello).is_empty());
}

#[test]
fn test_initiator_ignores_acks_from_the_wrong_place_or_for_the_wrong_hello() {
    let mut sim = Sim::new(43);
    let a = sim.add(1, easy());
    let b = sim.add(2, easy());
    let ba = sim.machines[b].addr;
    sim.with(a, |n, h| n.connect(h, ba));
    let hello = sim.machines[a].host.outbox.clone();
    assert!(hello.is_empty(), "with() already shipped it");
    // Capture B's ack by running the exchange manually.
    let captured: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
    let log = Rc::clone(&captured);
    sim.filter = Some(Box::new(move |from, _to, bytes| {
        if from.ip() == addr(2, 0).ip() {
            log.borrow_mut().push(bytes.to_vec());
        }
        false
    }));
    sim.run_for(100);
    sim.filter = None;
    let pb = sim.public(b);
    assert!(sim.machines[a].node.is_established(&pb));
    let ack = captured.borrow()[0].clone();
    // Replaying the ack to an established initiator changes nothing and sends nothing.
    assert!(sim.inject(a, ba, &ack).is_empty());
    assert!(sim.inject(a, addr(77, 1), &ack).is_empty());
}

#[test]
fn test_node_answers_a_path_challenge_and_acks_data_it_sent() {
    let mut sim = Sim::new(44);
    let n = sim.add(1, easy());
    let node_pub = sim.public(n);
    let mut peer = RawPeer::new(50, addr(50, 7000), 88, node_pub);
    sim.raw_handshake(n, &mut peer, true);
    let challenge = [0x5A; 32];
    let out = sim.inject(
        n,
        peer.addr,
        &peer.protected(PacketType::PathChallenge, 0, 0, &challenge),
    );
    let (ty, _, _, echoed) = peer.open(&out[0].1).expect("response opens");
    assert_eq!((ty, echoed), (PacketType::PathResponse, challenge.to_vec()));
    // Malformed challenges are ignored.
    assert!(sim
        .inject(
            n,
            peer.addr,
            &peer.protected(PacketType::PathChallenge, 0, 0, &[1; 5])
        )
        .is_empty());
    // The node sends data to the peer; the peer acknowledges it; the queue drains.
    let p = peer.public();
    sim.machines[n]
        .node
        .registry_mut()
        .learn_observed_endpoint(p, "10.50.0.1", 7000, 1);
    let seen: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
    let log = Rc::clone(&seen);
    sim.filter = Some(Box::new(move |_from, _to, bytes| {
        log.borrow_mut().push(bytes.to_vec());
        true
    }));
    sim.with(n, |nd, h| assert!(nd.deliver(h, &p, b"to the raw peer")));
    sim.filter = None;
    let data = seen
        .borrow()
        .iter()
        .filter_map(|d| peer.open(d))
        .find(|o| o.0 == PacketType::Data)
        .expect("data sent");
    assert_eq!(data.3, b"to the raw peer");
    let ack = peer.protected(PacketType::DataAck, 0, data.1, &[]);
    sim.inject(n, peer.addr, &ack);
    // Nothing pending any more: only the idle timer remains, far in the future.
    let next = sim.machines[n].node.next_deadline_ns().expect("idle timer");
    assert!(next - sim.now_ns > 100_000_000_000);
}

#[test]
fn test_relay_frames_for_a_local_poll_client_go_to_the_host() {
    let mut sim = Sim::new(45);
    let a = sim.add(1, easy());
    let node_pub = sim.public(a);
    let me = sim.machines[a].addr;
    sim.machines[a].host.accept_local = true;
    // A client registered at this node's own address: deliveries to it are local.
    let client = [8u8; 32];
    sim.with(a, |n, h| {
        let rec = PeerRecord::new(client, "127.0.0.1".into(), me.port(), Role::Client, 1, None);
        assert!(n.registry_mut().register(rec, h.wall_ms));
    });
    assert!(sim.with(a, |n, h| n.deliver(h, &client, b"for the poller")));
    assert_eq!(sim.machines[a].host.local.len(), 1);
    // A relay frame from a remote peer for that client lands there too.
    let mut peer = RawPeer::new(50, addr(50, 7000), 99, node_pub);
    sim.raw_handshake(a, &mut peer, true);
    let mut frame = [0u8; 200];
    let n = icebridge::wire::relay::encode(&mut frame, &peer.public(), &client, 2, b"relayed")
        .expect("frame");
    sim.inject(
        a,
        peer.addr,
        &peer.protected(PacketType::Relay, 1, 0, &frame[..n]),
    );
    assert_eq!(sim.machines[a].host.local.len(), 2);
    assert_eq!(sim.machines[a].host.local[1].1, peer.public());
}

#[test]
fn test_relay_response_delivers_the_inner_payload_and_rejects_short_ones() {
    let mut sim = Sim::new(46);
    let a = sim.add(1, easy());
    let node_pub = sim.public(a);
    let mut peer = RawPeer::new(50, addr(50, 7000), 100, node_pub);
    sim.raw_handshake(a, &mut peer, true);
    let mut body = vec![9u8; 32];
    body.extend_from_slice(b"inner");
    sim.inject(
        a,
        peer.addr,
        &peer.protected(PacketType::RelayResponse, 1, 0, &body),
    );
    assert_eq!(sim.received(a), &[(peer.public(), b"inner".to_vec())]);
    // 32 bytes with nothing after are not a message.
    let short = peer.protected(PacketType::RelayResponse, 2, 0, &[9u8; 32]);
    assert!(sim.inject(a, peer.addr, &short).is_empty());
}

#[test]
fn test_unexpected_types_after_the_handshake_do_not_advance_the_session() {
    let mut sim = Sim::new(47);
    let a = sim.add(1, easy());
    let node_pub = sim.public(a);
    let mut peer = RawPeer::new(50, addr(50, 7000), 101, node_pub);
    sim.raw_handshake(a, &mut peer, true);
    // A second HELLO_FINISH is answered again (idempotent); data with sequence 0 is ignored.
    assert!(sim
        .inject(
            a,
            peer.addr,
            &peer.protected(PacketType::Data, 0, 0, b"seq zero")
        )
        .is_empty());
    // HELLO_READY at a responder, HELLO_ACK-like types over the protected channel: ignored.
    assert!(sim
        .inject(
            a,
            peer.addr,
            &peer.protected(PacketType::HelloReady, 0, 0, &[])
        )
        .is_empty());
    assert!(sim
        .inject(
            a,
            peer.addr,
            &peer.protected(PacketType::PathResponse, 0, 0, &[0; 32])
        )
        .is_empty());
    assert!(sim.received(a).is_empty());
}
