//! The relay inside an app's own process.
//!
//! It has a test program of its own: a program that another test starts can inherit a socket for a
//! moment and keep its port busy.
mod common;
use common::http::request;
use icebridge::{
    control::tokens::Tokens,
    embedded::{Options, Relay},
    identity::Identity,
    registry::Role,
};
use serde_json::Value;

/// The app can reuse both ports immediately, including after a failed start or drop.
#[test]
fn in_process_lifecycle() {
    let start = |udp, control_port| {
        let tokens = Tokens::in_memory();
        tokens.add_runtime_token("fixture").unwrap();
        Relay::start(Options {
            identity: Identity::from_seed(&[1; 32]),
            role: Role::Both,
            bind: ([127, 0, 0, 1], udp).into(),
            control_port,
            tokens,
            shared: true,
        })
    };
    let first = start(0, 0).unwrap();
    let (udp, http) = (first.udp_port(), first.control_port());
    assert!(udp > 0 && http > 0);
    let second = start(0, 0).unwrap();
    let error = start(udp, 0).err().expect("busy UDP port");
    assert!(error.to_string().contains("UDP"), "{error}");
    drop(first);
    assert!(start(udp, second.control_port()).is_err());
    for _ in 0..20 {
        let mut relay = start(udp, http).unwrap();
        assert_eq!((relay.udp_port(), relay.control_port()), (udp, http));
        for auth in [false, true] {
            assert_eq!(request(http, "/health", Value::Null, auth, 200), "ok");
        }
        request(http, "/metrics", Value::Null, false, 401);
        assert_eq!(
            request(http, "/metrics", Value::Null, true, 200)["rudpPort"],
            udp
        );
        relay.stop();
        relay.stop();
    }
    assert_eq!(
        request(second.control_port(), "/health", Value::Null, false, 200),
        "ok"
    );
    drop(start(udp, http).unwrap());
}
