//! A node fed arbitrary datagrams from arbitrary addresses never panics and stays bounded.
#![no_main]
use icebridge::identity::Identity;
use icebridge::node::{Config, Node};
use icebridge::testing::RecordingHost;
use libfuzzer_sys::fuzz_target;
use std::net::SocketAddr;

fuzz_target!(|data: &[u8]| {
    let mut node = Node::new(
        Identity::from_seed(&[1; 32]),
        Config { identity_difficulty: 0, ..Config::default() },
    );
    let mut host = RecordingHost::default();
    // Records: source selector, length, bytes. Time advances between records.
    let mut rest = data;
    while rest.len() >= 2 {
        let (sel, len) = (rest[0], usize::from(rest[1]));
        let len = len.min(rest.len() - 2);
        let datagram = &rest[2..2 + len];
        rest = &rest[2 + len..];
        let from = SocketAddr::from(([10, 0, sel >> 4, sel & 0x0f], 7000 + u16::from(sel)));
        host.now_ns += 250_000_000;
        host.wall_ms = 1_764_806_400_000;
        node.on_datagram(&mut host, from, datagram);
        if sel & 1 == 0 {
            node.on_timeout(&mut host);
        }
        host.sent.clear();
        assert!(node.session_count() <= 1024);
    }
});
