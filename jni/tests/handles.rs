//! Handle ownership at the Java boundary.
#[path = "../src/handles.rs"]
mod handles;

use icebridge::{
    control::tokens::Tokens,
    embedded::{Options, Relay},
    identity::Identity,
    registry::Role,
};

/// Racing callers cannot both claim the same relay, or invalidate its successor.
#[test]
fn stop_claims_a_relay_once() {
    let start = || {
        handles::insert(
            Relay::start(Options {
                identity: Identity::from_seed(&[1; 32]),
                role: Role::Client,
                bind: ([127, 0, 0, 1], 0).into(),
                control_port: 0,
                tokens: Tokens::in_memory(),
                shared: false,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let id = start();
    let udp = handles::ask(id, Relay::udp_port);
    let http = handles::ask(id, Relay::control_port);
    let ready = std::sync::Barrier::new(2);
    let ports = std::sync::OnceLock::new();
    let stop = || {
        ready.wait();
        let claimed = handles::stop(id);
        // The first caller back must be able to bind both ports immediately.
        ports.get_or_init(|| {
            (
                std::net::UdpSocket::bind(("127.0.0.1", udp))
                    .expect("stop returned before UDP was free"),
                std::net::TcpListener::bind(("127.0.0.1", http))
                    .expect("stop returned before HTTP was free"),
            )
        });
        claimed
    };
    std::thread::scope(|scope| {
        let other = scope.spawn(stop);
        assert_ne!(stop(), other.join().unwrap());
    });
    let next = start();
    assert!(!handles::stop(id));
    assert_eq!(handles::ask(id, Relay::control_port), 0);
    assert_ne!(handles::ask(next, Relay::udp_port), 0);
    assert!(handles::stop(next));
}
