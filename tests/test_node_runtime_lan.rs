//! The UDP driver on a LAN address: its self-addressed wake-up datagram must still arrive.

use icebridge::identity::Identity;
use icebridge::node::Config;
use icebridge::runtime::{spawn, App};

struct Silent;
impl App for Silent {
    fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool {
        true
    }
}

/// A node bound to a LAN address (not wildcard, not loopback) must still answer its handle.
#[test]
fn a_node_bound_to_a_lan_address_answers_commands() {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
    if probe.connect("192.0.2.1:9").is_err() {
        return; // no route: nothing to test on this machine
    }
    let ip = probe.local_addr().expect("addr").ip();
    let bind = std::net::SocketAddr::new(ip, 0);
    let handle = spawn(
        Identity::from_seed(&[1; 32]),
        Config::default(),
        bind,
        Silent,
    )
    .expect("spawn");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(handle.status());
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
        "status() did not return on an idle node bound to a LAN address"
    );
}
