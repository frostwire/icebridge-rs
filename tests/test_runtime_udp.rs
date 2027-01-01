//! Two nodes over real loopback UDP sockets, driven by the runtime threads.

mod common;

use icebridge::identity::Identity;
use icebridge::node::{Config, ProbeState};
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::{spawn, App};
use std::sync::mpsc::{channel, Sender};
use std::time::Duration;

struct Collect(Sender<([u8; 32], Vec<u8>)>);

impl App for Collect {
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        self.0.send((*source, payload.to_vec())).is_ok()
    }
}

fn easy() -> Config {
    Config {
        identity_difficulty: 0,
        ..Config::default()
    }
}

#[test]
fn test_two_runtime_nodes_exchange_messages_over_loopback() {
    let (tx_a, rx_a) = channel();
    let (tx_b, rx_b) = channel();
    let a = spawn(
        Identity::from_seed(&[1; 32]),
        easy(),
        "127.0.0.1:0".parse().expect("addr"),
        Collect(tx_a),
    )
    .expect("spawn a");
    let b = spawn(
        Identity::from_seed(&[2; 32]),
        easy(),
        "127.0.0.1:0".parse().expect("addr"),
        Collect(tx_b),
    )
    .expect("spawn b");
    // Register each in the other's registry under its real address (loopback is local to the
    // node, so use the bound address, which the node does not treat as its own endpoint).
    let rec_b = PeerRecord::new(
        *b.public(),
        "127.0.0.1".into(),
        b.local_addr().port(),
        Role::Both,
        0,
        None,
    );
    assert!(a.register(rec_b));
    let rec_a = PeerRecord::new(
        *a.public(),
        "127.0.0.1".into(),
        a.local_addr().port(),
        Role::Both,
        0,
        None,
    );
    assert!(b.register(rec_a));
    // Loopback addresses are "local endpoints" only when the port equals the node's own, so a
    // delivery from A to B is a real network send.
    assert!(a.deliver(*b.public(), b"over real udp".to_vec()));
    let (from, payload) = rx_b
        .recv_timeout(Duration::from_secs(5))
        .expect("delivered");
    assert_eq!(
        (from, payload.as_slice()),
        (*a.public(), &b"over real udp"[..])
    );
    assert!(b.deliver(*a.public(), vec![9u8; 5_000]));
    let (from, payload) = rx_a
        .recv_timeout(Duration::from_secs(5))
        .expect("delivered back");
    assert_eq!(from, *b.public());
    assert_eq!(payload.len(), 5_000);
    // Probing an established peer reports it.
    assert_eq!(
        a.probe(b.local_addr(), false),
        ProbeState::Established(*b.public())
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn test_dropping_the_handle_stops_the_thread() {
    let (tx, _rx) = channel();
    let h = spawn(
        Identity::from_seed(&[3; 32]),
        easy(),
        "127.0.0.1:0".parse().expect("addr"),
        Collect(tx),
    )
    .expect("spawn");
    let addr = h.local_addr();
    drop(h);
    // The port is free again once the thread is gone.
    assert!(std::net::UdpSocket::bind(addr).is_ok());
}

#[test]
fn test_wake_works_for_wildcard_and_ipv6_loopback_binds() {
    for bind in ["0.0.0.0:0", "[::1]:0"] {
        let (tx, _rx) = channel();
        let Ok(h) = spawn(
            Identity::from_seed(&[4; 32]),
            easy(),
            bind.parse().expect("addr"),
            Collect(tx),
        ) else {
            eprintln!("skipped {bind}: cannot bind");
            continue;
        };
        // Commands are answered promptly: the wake datagram reaches the thread.
        assert!(!h.deliver([9; 32], b"nobody".to_vec()));
        assert!(h.register(PeerRecord::new(
            [8; 32],
            "10.0.0.8".into(),
            6889,
            Role::Both,
            0,
            None
        )));
    }
}

#[test]
fn test_apps_refuse_local_delivery_unless_they_opt_in() {
    let (tx, _rx) = channel();
    let mut app = Collect(tx);
    assert!(!app.deliver_local(&[0; 32], &[1; 32], b"x"));
}

#[test]
fn test_a_peer_registered_at_the_nodes_own_address_is_a_local_poll_client() {
    struct Poller(Sender<([u8; 32], Vec<u8>)>);
    impl App for Poller {
        fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool {
            false
        }
        fn deliver_local(&mut self, target: &[u8; 32], _source: &[u8; 32], payload: &[u8]) -> bool {
            self.0.send((*target, payload.to_vec())).is_ok()
        }
    }
    let (tx, rx) = channel();
    let h = spawn(
        Identity::from_seed(&[5; 32]),
        easy(),
        "127.0.0.1:0".parse().expect("addr"),
        Poller(tx),
    )
    .expect("spawn");
    let client = [6u8; 32];
    let rec = PeerRecord::new(
        client,
        "127.0.0.1".into(),
        h.local_addr().port(),
        Role::Client,
        0,
        None,
    );
    assert!(h.register(rec));
    assert!(h.deliver(client, b"for the poller".to_vec()));
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)).expect("local"),
        (client, b"for the poller".to_vec())
    );
}

/// The relay can confirm two separate receive bursts with a single ACK.
#[test]
fn test_one_ack_across_udp_bursts() {
    use icebridge::node::AckPolicy;
    use icebridge::wire::packet::PacketType;
    use std::net::UdpSocket;
    use std::time::SystemTime;

    // The driver drains a burst before calling the app. Send the second datagram
    // here so it starts a new burst without waiting for another thread to run.
    struct NextBurst(std::sync::mpsc::Receiver<(UdpSocket, Vec<u8>)>);
    impl App for NextBurst {
        fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool {
            if let Ok((socket, packet)) = self.0.try_recv() {
                socket.send(&packet).expect("second");
            }
            true
        }
    }

    let (tx, rx) = channel();
    let cfg = Config {
        ack_policy: AckPolicy::RELAY,
        batch_verify: true,
        ..easy()
    };
    let relay = spawn(
        Identity::from_seed(&[1; 32]),
        cfg,
        "127.0.0.1:0".parse().expect("addr"),
        NextBurst(rx),
    )
    .expect("spawn");
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.connect(relay.local_addr()).expect("connect");
    let timeout = Duration::from_secs(5);
    socket.set_read_timeout(Some(timeout)).expect("timeout");
    let mut peer = common::RawPeer::new(2, socket.local_addr().expect("addr"), 42, *relay.public());
    let secs = SystemTime::UNIX_EPOCH.elapsed().expect("clock").as_secs();
    let receive = || {
        let mut buf = [0; 2048];
        let len = socket.recv(&mut buf).expect("response");
        buf[..len].to_vec()
    };
    let exchange = |packet: &[u8]| {
        socket.send(packet).expect("send");
        receive()
    };
    let hello = peer.hello_datagram(Some(relay.public()), secs);
    assert!(peer.accept_ack(&exchange(&hello)));
    let ready = exchange(&peer.protected(PacketType::HelloFinish, 0, 0, &[]));
    assert_eq!(peer.open(&ready).expect("ready").0, PacketType::HelloReady);
    // A suspended driver can legitimately time out between bursts. In that
    // case drain both ACKs and try a fresh pair on the same connection.
    for seq in [1, 3, 5] {
        let first = peer.protected(PacketType::Data, seq, 0, b"a");
        let second = peer.protected(PacketType::Data, seq + 1, 0, b"b");
        tx.send((socket.try_clone().expect("socket"), second))
            .expect("queue");
        let before = relay.stats().0.packets_out;
        let (ty, _, through, _) = peer.open(&exchange(&first)).expect("ack");
        assert_eq!(ty, PacketType::DataAck);
        if through == seq + 1 {
            assert_eq!(relay.stats().0.packets_out, before + 1);
            relay.shutdown();
            return;
        }
        assert_eq!(through, seq);
        let (ty, _, through, _) = peer.open(&receive()).expect("second ack");
        assert_eq!((ty, through), (PacketType::DataAck, seq + 1));
    }
    panic!("every burst received a separate ACK");
}
