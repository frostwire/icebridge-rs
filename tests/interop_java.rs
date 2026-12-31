//! Interop with FrostWire's Java IceBridge, over real UDP on loopback.
//!
//! Each scenario starts the production Java transport (`tools/interop/java/JavaPeer.java`) in a
//! child JVM and a Rust node in this process, then exchanges messages in both directions, through
//! a lossy shim, and through a relay.
//!
//! Needs `ICEBRIDGE_JAVA_CP`: the FrostWire runtime classpath plus the compiled harness
//! (`tools/interop/run.sh` prepares it). Without it the scenarios are skipped, unless
//! `ICEBRIDGE_REQUIRE_JAVA=1`, which CI sets, makes that a failure.

use icebridge::identity::Identity;
use icebridge::node::{Config, ProbeState};
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::{spawn, App, Handle};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(20);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn seed(name: &str) -> [u8; 32] {
    let path = format!("{}/tests/fixtures/{name}.seed", env!("CARGO_MANIFEST_DIR"));
    unhex(std::fs::read_to_string(path).expect("seed fixture").trim())
        .try_into()
        .expect("32 bytes")
}

/// The classpath, or `None` when interop is not set up (and not required).
fn java_cp() -> Option<String> {
    match std::env::var("ICEBRIDGE_JAVA_CP") {
        Ok(cp) if !cp.is_empty() => Some(cp),
        _ => {
            assert!(
                std::env::var("ICEBRIDGE_REQUIRE_JAVA").as_deref() != Ok("1"),
                "ICEBRIDGE_REQUIRE_JAVA=1 but ICEBRIDGE_JAVA_CP is not set"
            );
            eprintln!("skipped: ICEBRIDGE_JAVA_CP is not set (run tools/interop/run.sh)");
            None
        }
    }
}

/// A Java node in a child process.
struct Java {
    child: Child,
    stdin: ChildStdin,
    events: Receiver<String>,
    public: [u8; 32],
    port: u16,
}

impl Java {
    fn start(cp: &str, seed_hex: &str) -> Self {
        let mut child = Command::new("java")
            .args([
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                cp,
                "icebridge.interop.JavaPeer",
            ])
            .arg(seed_hex)
            .args(["127.0.0.1", "0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if std::env::var("ICEBRIDGE_JAVA_STDERR").is_ok() {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()
            .expect("start java");
        let stdout = child.stdout.take().expect("stdout");
        let stdin = child.stdin.take().expect("stdin");
        let (tx, events) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let ready = events.recv_timeout(Duration::from_secs(60)).expect("READY");
        let parts: Vec<&str> = ready.split_whitespace().collect();
        assert_eq!(parts[0], "READY", "{ready}");
        Self {
            child,
            stdin,
            events,
            public: unhex(parts[1]).try_into().expect("pub"),
            port: parts[2].parse().expect("port"),
        }
    }

    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    fn command(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("write to java");
        self.stdin.flush().expect("flush");
    }

    /// Next event that starts with `prefix`; other events are kept in order for later.
    fn expect(&mut self, prefix: &str) -> String {
        loop {
            let line = self
                .events
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("timeout waiting for {prefix}"));
            if line.starts_with(prefix) {
                return line;
            }
        }
    }

    fn register(&mut self, peer: &[u8; 32], addr: SocketAddr, role: &str) {
        self.command(&format!(
            "register {} {} {} {role}",
            hex(peer),
            addr.ip(),
            addr.port()
        ));
        assert_eq!(self.expect("OK"), "OK");
    }

    fn send(&mut self, target: &[u8; 32], payload: &[u8]) -> bool {
        self.command(&format!("send {} {}", hex(target), hex(payload)));
        self.expect("SEND") == "SEND true"
    }

    fn recv(&mut self) -> ([u8; 32], Vec<u8>) {
        let line = self.expect("RECV");
        let p: Vec<&str> = line.split_whitespace().collect();
        (unhex(p[1]).try_into().expect("pub"), unhex(p[2]))
    }
}

impl Drop for Java {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "quit");
        let _ = self.child.wait();
    }
}

/// A Rust node whose deliveries land in a channel.
struct Rust {
    handle: Handle,
    inbox: Receiver<([u8; 32], Vec<u8>)>,
}

struct Sink(Sender<([u8; 32], Vec<u8>)>);

impl App for Sink {
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        self.0.send((*source, payload.to_vec())).is_ok()
    }
}

impl Rust {
    fn start(seed: [u8; 32]) -> Self {
        let (tx, inbox) = channel();
        let handle = spawn(
            Identity::from_seed(&seed),
            Config::default(), // proof of work 20 bits, like Java
            "127.0.0.1:0".parse().expect("addr"),
            Sink(tx),
        )
        .expect("spawn rust node");
        Self { handle, inbox }
    }

    fn know(&self, public: &[u8; 32], addr: SocketAddr, role: Role) {
        let rec = PeerRecord::new(*public, addr.ip().to_string(), addr.port(), role, 0, None);
        assert!(self.handle.register(rec));
    }

    fn recv(&self) -> ([u8; 32], Vec<u8>) {
        self.inbox.recv_timeout(WAIT).expect("rust delivery")
    }
}

#[test]
fn test_rust_discovers_a_java_node_and_both_exchange_messages() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let rust = Rust::start(seed("rust-peer"));
    // Identity discovery: Rust only knows ip:port, Java proves its key.
    assert_eq!(rust.handle.probe(java.addr(), false), ProbeState::Pending);
    let deadline = std::time::Instant::now() + WAIT;
    let found = loop {
        match rust.handle.probe(java.addr(), false) {
            ProbeState::Established(k) => break k,
            _ if std::time::Instant::now() > deadline => panic!("handshake did not complete"),
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    assert_eq!(found, java.public);
    // Rust to Java.
    rust.know(&java.public, java.addr(), Role::Both);
    assert!(rust.handle.deliver(java.public, b"hello java".to_vec()));
    assert_eq!(java.recv(), (*rust.handle.public(), b"hello java".to_vec()));
    // Java to Rust (Java learned Rust's address from the session; register it anyway so the
    // route does not depend on that).
    java.register(rust.handle.public(), rust.handle.local_addr(), "BOTH");
    assert!(java.send(rust.handle.public(), b"hello rust"));
    assert_eq!(rust.recv(), (java.public, b"hello rust".to_vec()));
}

/// Establish a session from Rust and verify the Java peer can reply on it.
fn exchange(java: &mut Java, rust: &Rust, request: &[u8], reply: &[u8]) {
    rust.know(&java.public, java.addr(), Role::Both);
    java.register(rust.handle.public(), rust.handle.local_addr(), "BOTH");
    assert!(rust.handle.deliver(java.public, request.to_vec()));
    assert_eq!(java.recv(), (*rust.handle.public(), request.to_vec()));
    assert!(java.send(rust.handle.public(), reply));
    assert_eq!(rust.recv(), (java.public, reply.to_vec()));
}

/// Java keeps delivering on the established path while a second path awaits FINISH.
#[test]
fn test_java_keeps_the_live_session_during_an_unfinished_reconnect() {
    use icebridge::node::Node;
    use icebridge::testing::RecordingHost;
    use icebridge::wire::packet::{PacketType, PacketView};
    use std::time::SystemTime;

    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let key = seed("rust-peer");
    let rust = Rust::start(key);
    exchange(&mut java, &rust, b"connected", b"ready");

    // Drive the reconnect one step at a time. Wait for Java to process the
    // new connection before asking it to send on the established one.
    let socket = UdpSocket::bind("127.0.0.1:0").expect("second path");
    socket.connect(java.addr()).expect("connect to Java");
    socket.set_read_timeout(Some(WAIT)).expect("timeout");
    let mut next = Node::new(Identity::from_seed(&key), Config::default());
    let mut host = RecordingHost::default();
    host.wall_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("wall clock")
        .as_millis() as u64;
    let cid = next.connect(&mut host, java.addr()).expect("reconnect");
    socket.send(&host.sent[0].1).expect("send HELLO");
    let mut buf = [0; 2048];
    let n = socket.recv(&mut buf).expect("receive HELLO_ACK");
    let ack = PacketView::decode(&buf[..n]).expect("handshake packet");
    assert_eq!(ack.packet_type(), PacketType::HelloAck);
    assert_eq!(ack.connection_id(), cid);

    assert!(java.send(rust.handle.public(), b"still connected"));
    assert_eq!(rust.recv(), (java.public, b"still connected".to_vec()));
}

/// A fresh connection from a different port replaces the old one for the same key.
#[test]
fn test_java_reaches_a_rust_node_that_restarted_with_the_same_key() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let key = seed("rust-peer");
    let first = Rust::start(key);
    exchange(&mut java, &first, b"before restart", b"first reply");

    // Bind while the first port is occupied so the OS cannot reuse it.
    let restarted = Rust::start(key);
    first.handle.shutdown();
    exchange(&mut java, &restarted, b"after restart", b"second reply");
}

#[test]
fn test_large_messages_cross_in_both_directions() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let rust = Rust::start(seed("rust-peer"));
    rust.know(&java.public, java.addr(), Role::Both);
    java.register(rust.handle.public(), rust.handle.local_addr(), "BOTH");
    let big: Vec<u8> = (0..120_000u32).map(|i| (i % 253) as u8).collect();
    assert!(rust.handle.deliver(java.public, big.clone()));
    assert_eq!(java.recv(), (*rust.handle.public(), big.clone()));
    let big2: Vec<u8> = (0..90_000u32).map(|i| (i % 241) as u8).collect();
    assert!(java.send(rust.handle.public(), &big2));
    assert_eq!(rust.recv(), (java.public, big2));
}

/// How the shim reorders datagrams.
#[derive(Clone, Copy)]
enum Mode {
    /// This share of datagrams swaps places with its successor (deterministic, mild).
    Swap(u64),
    /// This share of datagrams is delayed by up to this many microseconds (as threads wake up).
    Delay(u64, u64),
}

/// A UDP shim between two endpoints that drops a share of datagrams and delays the rest.
struct Shim {
    /// The address the Rust node should use for Java.
    toward_java: SocketAddr,
    /// The address Java should use for the Rust node.
    toward_rust: SocketAddr,
    stop: Arc<AtomicBool>,
    forwarded: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

impl Shim {
    fn start(rust: SocketAddr, java: SocketAddr, loss_percent: u64) -> Self {
        Self::start_with(rust, java, loss_percent, 10, 0)
    }

    /// `reorder_percent` of the datagrams are held back by up to `max_delay_us` microseconds; with
    /// `max_delay_us == 0` they instead swap places with the next datagram (see [`Mode`]).
    fn start_with(
        rust: SocketAddr,
        java: SocketAddr,
        loss_percent: u64,
        reorder_percent: u64,
        max_delay_us: u64,
    ) -> Self {
        let mode = if max_delay_us == 0 {
            Mode::Swap(reorder_percent)
        } else {
            Mode::Delay(reorder_percent, max_delay_us)
        };
        // `facing_java` is the address Java talks to (it believes that is the Rust node);
        // `facing_rust` is the address the Rust node talks to (it believes that is Java).
        let facing_java = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let facing_rust = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let (a, b) = (
            facing_rust.local_addr().expect("addr"),
            facing_java.local_addr().expect("addr"),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let forwarded = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        // A datagram read on one socket leaves through the other, to the real peer.
        for (rx_sock, tx_sock, dest, salt) in [
            (
                facing_rust.try_clone().expect("clone"),
                facing_java.try_clone().expect("clone"),
                java,
                1u64,
            ),
            (
                facing_java.try_clone().expect("clone"),
                facing_rust.try_clone().expect("clone"),
                rust,
                2u64,
            ),
        ] {
            let (stop, forwarded, dropped) = (
                Arc::clone(&stop),
                Arc::clone(&forwarded),
                Arc::clone(&dropped),
            );
            std::thread::spawn(move || {
                let mut rng = 0x1234_5678_9ABC_DEF0u64 ^ salt;
                let mut next = || {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    rng
                };
                let _ = rx_sock.set_read_timeout(Some(Duration::from_millis(3)));
                let mut buf = vec![0u8; 65_535];
                // In swap mode: a datagram held until the next one has passed it, or 3 ms.
                let mut held: Option<(Vec<u8>, std::time::Instant)> = None;
                while !stop.load(Ordering::Relaxed) {
                    let Ok((n, _)) = rx_sock.recv_from(&mut buf) else {
                        // Nothing arrived: release a datagram held for too long.
                        if held
                            .as_ref()
                            .is_some_and(|(_, at)| at.elapsed() >= Duration::from_millis(3))
                        {
                            if let Some((p, _)) = held.take() {
                                let _ = tx_sock.send_to(&p, dest);
                            }
                        }
                        continue;
                    };
                    if next() % 100 < loss_percent {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    forwarded.fetch_add(1, Ordering::Relaxed);
                    let packet = buf[..n].to_vec();
                    match mode {
                        Mode::Swap(percent) => {
                            // Java's receiver cannot use a reordered packet (it drops everything
                            // ahead of a gap), so nothing is reordered on the way to Java: the
                            // datagrams are only lost there. Toward the Rust node they are swapped.
                            let percent = if dest == java { 0 } else { percent };
                            // Datagrams leave in order on this thread, so what reorders them is
                            // the plan, not the scheduler: a held datagram goes out after the
                            // next one. Heavy reordering of a burst starves any go-back-N
                            // receiver (Java and Rust both deliver in order and drop gaps).
                            if let Some((earlier, _)) = held.take() {
                                let _ = tx_sock.send_to(&packet, dest);
                                let _ = tx_sock.send_to(&earlier, dest);
                            } else if next() % 100 < percent {
                                held = Some((packet, std::time::Instant::now()));
                            } else {
                                let _ = tx_sock.send_to(&packet, dest);
                            }
                        }
                        Mode::Delay(percent, max_us) => {
                            let delay = if next() % 100 < percent {
                                Duration::from_micros(next() % max_us)
                            } else {
                                Duration::ZERO
                            };
                            let tx = tx_sock.try_clone().expect("clone");
                            std::thread::spawn(move || {
                                std::thread::sleep(delay);
                                let _ = tx.send_to(&packet, dest);
                            });
                        }
                    }
                }
            });
        }
        Self {
            toward_java: a,
            toward_rust: b,
            stop,
            forwarded,
            dropped,
        }
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[test]
fn test_messages_survive_loss_and_reordering_between_rust_and_java() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let rust = Rust::start(seed("rust-peer"));
    let shim = Shim::start(rust.handle.local_addr(), java.addr(), 12);
    rust.know(&java.public, shim.toward_java, Role::Both);
    java.register(rust.handle.public(), shim.toward_rust, "BOTH");
    // One message at a time: Java's go-back-N receiver drops everything behind a lost packet, so a
    // burst through a lossy link needs several retransmission rounds (500 ms, then 1 s, 2 s, 4 s)
    // and, in a burst of thirty packets, can outlast the five retries before the association is
    // given up. See docs/PERFORMANCE.md.
    for i in 0..10u8 {
        let m = vec![i; 3_000]; // three fragments each
        assert!(rust.handle.deliver(java.public, m.clone()));
        assert_eq!(java.recv(), (*rust.handle.public(), m));
    }
    assert!(java.send(rust.handle.public(), &vec![7u8; 5_000]));
    assert_eq!(rust.recv().1.len(), 5_000);
    assert!(
        shim.dropped.load(Ordering::Relaxed) > 0,
        "the shim dropped nothing of {}",
        shim.forwarded.load(Ordering::Relaxed)
    );
    eprintln!(
        "shim forwarded {} and dropped {}",
        shim.forwarded.load(Ordering::Relaxed),
        shim.dropped.load(Ordering::Relaxed)
    );
}

#[test]
fn test_a_java_relay_forwards_between_two_rust_leaves() {
    let Some(cp) = java_cp() else { return };
    let mut relay = Java::start(&cp, &hex(&seed("java-peer")));
    let a = Rust::start(seed("rust-peer"));
    let mut other = [0u8; 32];
    other[..4].copy_from_slice(b"leaf");
    // A second Rust identity needs the proof of work too: use the Java fixture's twin, mined for it.
    let b_seed = seed("rust-peer-b");
    let b = Rust::start(b_seed);
    let _ = other;
    // Both leaves know the relay as a forwarder; the relay knows both leaves.
    a.know(&relay.public, relay.addr(), Role::Forwarder);
    b.know(&relay.public, relay.addr(), Role::Forwarder);
    relay.register(a.handle.public(), a.handle.local_addr(), "CLIENT");
    relay.register(b.handle.public(), b.handle.local_addr(), "CLIENT");
    assert!(a
        .handle
        .deliver(*b.handle.public(), b"via the java relay".to_vec()));
    let (from, payload) = b.recv();
    // B hears it from the relay's session, with the payload intact.
    assert_eq!(
        (from, payload.as_slice()),
        (relay.public, &b"via the java relay"[..])
    );
}

#[test]
fn test_a_rust_relay_forwards_between_two_java_leaves() {
    let Some(cp) = java_cp() else { return };
    let mut x = Java::start(&cp, &hex(&seed("java-peer")));
    let mut y = Java::start(&cp, &hex(&seed("java-peer-b")));
    let relay = Rust::start(seed("rust-peer"));
    x.register(
        relay.handle.public(),
        relay.handle.local_addr(),
        "FORWARDER",
    );
    y.register(
        relay.handle.public(),
        relay.handle.local_addr(),
        "FORWARDER",
    );
    relay.know(&x.public, x.addr(), Role::Client);
    relay.know(&y.public, y.addr(), Role::Client);
    assert!(x.send(&y.public, b"via the rust relay"));
    let (from, payload) = y.recv();
    assert_eq!(
        (from, payload.as_slice()),
        (*relay.handle.public(), &b"via the rust relay"[..])
    );
}

/// Sends a burst of small messages from `from` to `to` through a reordering shim and reports how
/// many arrive in time and how long it took. Used to compare Java and Rust receivers.
fn burst_through_shim(
    sender: &mut Java,
    receiver: &mut Java,
    burst: usize,
    reorder_percent: u64,
    max_delay_us: u64,
) -> (usize, Duration) {
    // The shim sits between the two Java nodes; each believes the other is at a shim socket.
    let shim = Shim::start_with(
        sender.addr(),
        receiver.addr(),
        0,
        reorder_percent,
        max_delay_us,
    );
    sender.register(&receiver.public, shim.toward_java, "BOTH");
    receiver.register(&sender.public, shim.toward_rust, "BOTH");
    let started = std::time::Instant::now();
    for i in 0..burst {
        sender.command(&format!(
            "send {} {}",
            hex(&receiver.public),
            hex(&[i as u8; 200])
        ));
    }
    let mut got = 0;
    let deadline = started + Duration::from_secs(25);
    while got < burst {
        match receiver
            .events
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        {
            Ok(l) if l.starts_with("RECV") => got += 1,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    (got, started.elapsed())
}

#[test]
#[ignore = "measurement: run with --ignored --nocapture"]
fn measure_java_to_java_burst_under_reordering() {
    let Some(cp) = java_cp() else { return };
    for (pct, max_us) in [
        (0u64, 0u64),
        (10, 3_000),
        (30, 10_000),
        (50, 20_000),
        (50, 100_000),
    ] {
        let mut a = Java::start(&cp, &hex(&seed("java-peer")));
        let mut b = Java::start(&cp, &hex(&seed("java-peer-b")));
        let (got, took) = burst_through_shim(&mut a, &mut b, 30, pct, max_us.max(1));
        eprintln!(
            "java->java burst 30, {pct}% of packets delayed up to {max_us} us: delivered {got}/30 in {took:?}"
        );
    }
}

#[test]
#[ignore = "measurement: run with --ignored --nocapture"]
fn measure_java_to_rust_and_rust_to_java_bursts_under_reordering() {
    let Some(cp) = java_cp() else { return };
    for (pct, max_us) in [(10u64, 3_000u64), (30, 10_000), (50, 20_000), (50, 100_000)] {
        // Java sends, the Rust node receives.
        let mut j = Java::start(&cp, &hex(&seed("java-peer")));
        let r = Rust::start(seed("rust-peer"));
        let shim = Shim::start_with(r.handle.local_addr(), j.addr(), 0, pct, max_us);
        r.know(&j.public, shim.toward_java, Role::Both);
        j.register(r.handle.public(), shim.toward_rust, "BOTH");
        let started = std::time::Instant::now();
        for i in 0..30usize {
            j.command(&format!(
                "send {} {}",
                hex(r.handle.public()),
                hex(&[i as u8; 200])
            ));
        }
        let mut got = 0;
        while got < 30 && r.inbox.recv_timeout(Duration::from_secs(25)).is_ok() {
            got += 1;
        }
        eprintln!(
            "java->rust burst 30, {pct}% delayed up to {max_us} us: delivered {got}/30 in {:?}",
            started.elapsed()
        );
        drop(shim);
        drop(r);
        drop(j);
        // The Rust node sends, Java receives.
        let mut j = Java::start(&cp, &hex(&seed("java-peer")));
        let r = Rust::start(seed("rust-peer"));
        let shim = Shim::start_with(r.handle.local_addr(), j.addr(), 0, pct, max_us);
        r.know(&j.public, shim.toward_java, Role::Both);
        j.register(r.handle.public(), shim.toward_rust, "BOTH");
        let started = std::time::Instant::now();
        for i in 0..30usize {
            assert!(r.handle.deliver(j.public, vec![i as u8; 200]));
        }
        let mut got = 0;
        let deadline = started + Duration::from_secs(25);
        while got < 30 {
            match j
                .events
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            {
                Ok(l) if l.starts_with("RECV") => got += 1,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        eprintln!(
            "rust->java burst 30, {pct}% delayed up to {max_us} us: delivered {got}/30 in {:?}",
            started.elapsed()
        );
    }
}

// ---- application protocols: search, catalog browse and torrent metadata ----

use icebridge::app::digest::tokenize;
use icebridge::app::driver::{Client, ServiceApp};
use icebridge::app::service::{Event, LocalIndex, LocalTorrent, Service, ServiceConfig};
use std::collections::HashMap;

/// An in-memory index; a query matches the torrents whose name contains all its tokens.
struct TestIndex {
    torrents: Vec<LocalTorrent>,
    files: HashMap<[u8; 20], Vec<u8>>,
}

impl LocalIndex for TestIndex {
    fn search(&self, keywords: &str, limit: usize) -> Vec<LocalTorrent> {
        let query = tokenize(keywords);
        self.torrents
            .iter()
            .filter(|t| {
                let name = tokenize(&t.name);
                !query.is_empty() && query.iter().all(|q| name.contains(q))
            })
            .take(limit)
            .cloned()
            .collect()
    }

    fn list_all(&self) -> Vec<LocalTorrent> {
        self.torrents.clone()
    }

    fn torrent_bytes(&self, info_hash: &[u8; 20]) -> Option<Vec<u8>> {
        self.files.get(info_hash).cloned()
    }
}

/// A minimal valid `.torrent` of about `pad` extra bytes, and its info hash (the SHA-1 of the
/// bencoded info dictionary), so FrostWire's fetcher accepts it as the torrent it asked for.
fn make_torrent(name: &str, pad: usize) -> ([u8; 20], Vec<u8>) {
    use sha1::{Digest, Sha1};
    let mut info = Vec::new();
    info.extend_from_slice(
        format!(
            "d6:lengthi1e4:name{}:{name}12:piece lengthi16384e6:pieces20:",
            name.len()
        )
        .as_bytes(),
    );
    info.extend_from_slice(&[7u8; 20]);
    info.push(b'e');
    let mut file = Vec::new();
    file.extend_from_slice(format!("d7:comment{pad}:").as_bytes());
    file.extend(std::iter::repeat_n(b'x', pad));
    file.extend_from_slice(b"4:info");
    file.extend_from_slice(&info);
    file.push(b'e');
    (Sha1::digest(&info).into(), file)
}

fn torrent(i: u8, name: &str, publisher: [u8; 32]) -> LocalTorrent {
    LocalTorrent {
        info_hash: [i; 20],
        name: name.to_string(),
        size_bytes: 1_000_000 * i64::from(i),
        file_count: i32::from(i),
        publisher,
        publisher_node_id: None,
        matched_file: None,
    }
}

/// A Rust node running the application service.
struct RustApp {
    handle: Handle,
    client: Client<TestIndex>,
}

impl RustApp {
    fn start(seed: [u8; 32], index: TestIndex, public_catalog: bool) -> Self {
        let service = Service::new(
            Identity::from_seed(&seed),
            index,
            ServiceConfig {
                public_catalog,
                ..ServiceConfig::default()
            },
            0x5eed,
        );
        let (app, client) = ServiceApp::new(service);
        let handle = spawn(
            Identity::from_seed(&seed),
            Config::default(),
            "127.0.0.1:0".parse().expect("addr"),
            app,
        )
        .expect("spawn");
        Self { handle, client }
    }

    fn know(&self, public: &[u8; 32], addr: SocketAddr) {
        let rec = PeerRecord::new(
            *public,
            addr.ip().to_string(),
            addr.port(),
            Role::Both,
            0,
            None,
        );
        assert!(self.handle.register(rec));
    }

    fn events(&self, want: usize) -> Vec<Event> {
        let deadline = std::time::Instant::now() + WAIT;
        let mut got = Vec::new();
        while got.len() < want && std::time::Instant::now() < deadline {
            got.extend(self.client.wait_events(Duration::from_millis(200)));
        }
        got
    }
}

fn names_of(line: &str) -> Vec<String> {
    let names = line.split("names=").nth(1).unwrap_or("").trim();
    names
        .split(',')
        .filter(|n| !n.is_empty())
        .map(|n| String::from_utf8(unhex(n)).expect("utf8"))
        .collect()
}

#[test]
fn test_a_java_client_searches_a_rust_node_and_verifies_every_chunk() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let publisher = [9u8; 32];
    let mut torrents = vec![
        torrent(1, "Ubuntu 26.04 Desktop <amd64> & friends", publisher),
        torrent(2, "Ubuntu Server 26.04", publisher),
        torrent(3, "Fedora Workstation 44", publisher),
    ];
    for i in 0..12u8 {
        torrents.push(torrent(
            10 + i,
            &format!("Ubuntu mirror image {i}"),
            publisher,
        ));
    }
    let rust = RustApp::start(
        seed("rust-peer"),
        TestIndex {
            torrents,
            files: HashMap::new(),
        },
        false,
    );
    java.register(rust.handle.public(), rust.handle.local_addr(), "BOTH");
    // The node routes answers through its registry, as Java does, and loopback peers are not
    // learned from sessions: tell it where the client is.
    rust.know(&java.public, java.addr());
    java.command(&format!(
        "search {} {}",
        hex(rust.handle.public()),
        hex(b"ubuntu")
    ));
    let line = java.expect("SEARCHED");
    assert!(
        line.contains("rows=14 ") && line.contains(" verified=true "),
        "{line}"
    );
    let names = names_of(&line);
    assert_eq!(names.len(), 14);
    assert!(names.contains(&"Ubuntu 26.04 Desktop <amd64> & friends".to_string()));
    assert!(!names.iter().any(|n| n.contains("Fedora")));
    // A query with no match: one empty, verified, final chunk.
    java.command(&format!(
        "search {} {}",
        hex(rust.handle.public()),
        hex(b"nonexistentterm")
    ));
    let line = java.expect("SEARCHED");
    assert!(line.contains("rows=0 chunks=1 verified=true"), "{line}");
}

#[test]
fn test_a_java_client_browses_a_rust_catalog_and_fetches_its_torrent() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let publisher = [9u8; 32];
    let torrents: Vec<LocalTorrent> = (1..=12u8)
        .map(|i| {
            torrent(
                i,
                &format!("Catalog entry number {i} \u{e9}\u{2603}"),
                publisher,
            )
        })
        .collect();
    let (file_hash, file) = make_torrent("served by rust", 3_000);
    let mut files = HashMap::new();
    files.insert(file_hash, file.clone());
    let rust = RustApp::start(seed("rust-peer"), TestIndex { torrents, files }, true);
    java.register(rust.handle.public(), rust.handle.local_addr(), "BOTH");
    rust.know(&java.public, java.addr());
    java.command(&format!("browse {}", hex(rust.handle.public())));
    let line = java.expect("BROWSED");
    assert!(line.starts_with("BROWSED 12 "), "{line}");
    let first = String::from_utf8(unhex(
        line.split_whitespace()
            .nth(2)
            .expect("names")
            .split(',')
            .next()
            .expect("one"),
    ))
    .expect("utf8");
    assert_eq!(first, "Catalog entry number 1 \u{e9}\u{2603}");
    java.command(&format!(
        "fetch {} {}",
        hex(rust.handle.public()),
        hex(&file_hash)
    ));
    let line = java.expect("FETCHED");
    let digest: String = sha2_hex(&file);
    assert_eq!(line, format!("FETCHED {} {digest}", file.len()));
    // A torrent the node does not have is refused with a signed error: no bytes.
    java.command(&format!(
        "fetch {} {}",
        hex(rust.handle.public()),
        hex(&[6u8; 20])
    ));
    assert_eq!(java.expect("FETCHED"), "FETCHED NONE -");
}

fn sha2_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn test_a_rust_client_searches_browses_and_fetches_from_a_java_node() {
    let Some(cp) = java_cp() else { return };
    let mut java = Java::start(&cp, &hex(&seed("java-peer")));
    let rust = RustApp::start(
        seed("rust-peer"),
        TestIndex {
            torrents: vec![],
            files: HashMap::new(),
        },
        false,
    );
    rust.know(&java.public, java.addr());
    java.register(rust.handle.public(), rust.handle.local_addr(), "BOTH");
    let (file_hash, file) = make_torrent("served by java", 2_000);
    for (i, name) in [
        "Ubuntu 26.04 Desktop",
        "Ubuntu Server",
        "Fedora Workstation",
    ]
    .iter()
    .enumerate()
    {
        let torrent_hex = if i == 0 { hex(&file) } else { "-".to_string() };
        let ih = if i == 0 { file_hash } else { [i as u8 + 1; 20] };
        java.command(&format!(
            "share {} {} {} {} {} {}",
            hex(&ih),
            hex(name.as_bytes()),
            1_000_000 * (i + 1),
            i + 1,
            hex(&java.public),
            torrent_hex
        ));
        assert_eq!(java.expect("SHARED"), "SHARED");
    }
    // Search.
    let nonce = rust
        .client
        .search("ubuntu", 25, 1, &[java.public], 20_000)
        .expect("search");
    rust.handle.poll();
    let events = rust.events(1);
    match events.as_slice() {
        [Event::SearchResults {
            nonce: n,
            responder,
            rows,
        }] => {
            assert_eq!((n, responder), (&nonce, &java.public));
            let mut names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
            names.sort_unstable();
            assert_eq!(names, ["Ubuntu 26.04 Desktop", "Ubuntu Server"]);
            assert!(rows
                .iter()
                .all(|r| r.publisher == java.public && r.public_catalog));
        }
        other => panic!("unexpected events {other:?}"),
    }
    // Catalog.
    rust.client.browse(&java.public, 20_000);
    rust.handle.poll();
    match rust.events(1).as_slice() {
        [Event::Catalog { peer, entries }] => {
            assert_eq!(peer, &java.public);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].name, "Ubuntu 26.04 Desktop");
        }
        other => panic!("unexpected events {other:?}"),
    }
    // Torrent metadata.
    rust.client.fetch_metadata(&java.public, &file_hash, 20_000);
    rust.handle.poll();
    match rust.events(1).as_slice() {
        [Event::Torrent {
            holder,
            info_hash,
            bytes,
        }] => {
            assert_eq!((holder, info_hash), (&java.public, &file_hash));
            assert_eq!(bytes, &file);
        }
        other => panic!("unexpected events {other:?}"),
    }
    rust.client.fetch_metadata(&java.public, &[2u8; 20], 20_000);
    rust.handle.poll();
    match rust.events(1).as_slice() {
        [Event::TorrentRefused { code, .. }] => assert_eq!(code, "NOT_FOUND"),
        other => panic!("unexpected events {other:?}"),
    }
}

// ---- the control API against FrostWire's own client ----

use icebridge::control::http::ControlServer;
use icebridge::control::queue::InboundQueue;
use icebridge::control::runtime_backend::{QueueApp, RuntimeBackend};
use icebridge::control::tokens::Tokens;
use icebridge::control::Api;

/// FrostWire's `IceBridgeClient` in a child process.
struct ControlJava {
    child: Child,
    stdin: ChildStdin,
    events: Receiver<String>,
}

impl ControlJava {
    fn start(cp: &str, port: u16, token: &str, seed_hex: &str) -> Self {
        let mut child = Command::new("java")
            .args([
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                cp,
                "icebridge.interop.ControlClient",
            ])
            .args([&port.to_string(), token, seed_hex])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if std::env::var("ICEBRIDGE_JAVA_STDERR").is_ok() {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()
            .expect("start java");
        let stdout = child.stdout.take().expect("stdout");
        let stdin = child.stdin.take().expect("stdin");
        let (tx, events) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            events,
        }
    }

    fn ask(&mut self, command: &str) -> String {
        writeln!(self.stdin, "{command}").expect("write");
        self.stdin.flush().expect("flush");
        self.events
            .recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|_| panic!("timeout on {command}"))
    }
}

impl Drop for ControlJava {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "quit");
        let _ = self.child.wait();
    }
}

#[test]
fn test_frostwires_control_client_drives_a_rust_node() {
    let Some(cp) = java_cp() else { return };
    // Node A has the control API; node B is a plain node with a queue of its own.
    let queue_a = Arc::new(InboundQueue::new());
    let a = Arc::new(
        spawn(
            Identity::from_seed(&seed("rust-peer")),
            Config::default(),
            "127.0.0.1:0".parse().unwrap(),
            QueueApp::new(Arc::clone(&queue_a)),
        )
        .unwrap(),
    );
    let queue_b = Arc::new(InboundQueue::new());
    let b = spawn(
        Identity::from_seed(&seed("rust-peer-b")),
        Config::default(),
        "127.0.0.1:0".parse().unwrap(),
        QueueApp::new(Arc::clone(&queue_b)),
    )
    .unwrap();
    let tokens = Arc::new(Tokens::in_memory());
    tokens.add_runtime_token("interop-token").unwrap();
    let api = Api::new(
        RuntimeBackend::new(Arc::clone(&a)),
        tokens,
        Arc::clone(&queue_a),
        20,
    );
    let control = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let java_seed = seed("java-peer");
    let java_pub = *Identity::from_seed(&java_seed).public();
    let mut java = ControlJava::start(
        &cp,
        control.local_addr().port(),
        "interop-token",
        &hex(&java_seed),
    );

    assert_eq!(java.ask("health"), "HEALTH true");
    assert_eq!(java.ask("rudp"), format!("RUDP {}", a.local_addr().port()));
    // The client registers its identity at the node's own address: a local endpoint.
    assert_eq!(
        java.ask(&format!("register 127.0.0.1 {}", a.local_addr().port())),
        "REGISTER true"
    );
    assert_eq!(
        java.ask(&format!(
            "route {} 127.0.0.1 {}",
            hex(b.public()),
            b.local_addr().port()
        )),
        "ROUTE true"
    );
    let lookup = java.ask("lookup 10");
    assert!(lookup.starts_with("LOOKUP 2 "), "{lookup}");
    assert!(
        lookup.contains(&hex(&java_pub)) && lookup.contains(&hex(b.public())),
        "{lookup}"
    );

    // Java sends through node A to node B (with an IBP1 protocol id).
    assert!(b.register(PeerRecord::new(
        *a.public(),
        "127.0.0.1".into(),
        a.local_addr().port(),
        Role::Both,
        0,
        None,
    )));
    assert_eq!(
        java.ask(&format!(
            "send {} 3 {}",
            hex(b.public()),
            hex(b"from java via rust")
        )),
        "SEND true"
    );
    let deadline = std::time::Instant::now() + WAIT;
    let got = loop {
        let polled = queue_b.poll(None, 10);
        if let Some(m) = polled.into_iter().next() {
            break m;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "node B received nothing"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        (got.source, got.protocol_id, got.payload.as_slice()),
        (*a.public(), 3, &b"from java via rust"[..])
    );

    // Node B sends to the Java client's identity; node A relays it to the registered local
    // endpoint, and the client collects it with /poll.
    assert!(b.deliver(java_pub, b"IBP1\x00\x01for the java client".to_vec()));
    let deadline = std::time::Instant::now() + WAIT;
    let polled = loop {
        let line = java.ask("poll 10");
        if !line.starts_with("POLLED 0") {
            break line;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the client polled nothing"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(polled.starts_with("POLLED 1 "), "{polled}");
    assert!(
        polled.ends_with(&format!(":1:{}", hex(b"for the java client"))),
        "{polled}"
    );

    // FrostWire's search waits for messages instead of asking again and again.
    let requests = || {
        let mut s = std::net::TcpStream::connect(control.local_addr()).unwrap();
        write!(
            s,
            "GET /metrics HTTP/1.0\r\nX-IceBridge-Token: interop-token\r\n\r\n"
        )
        .unwrap();
        let mut reply = String::new();
        std::io::Read::read_to_string(&mut s, &mut reply).unwrap();
        let body = reply.split_once("\r\n\r\n").expect("a body").1;
        icebridge::json::parse(body.as_bytes())
            .unwrap()
            .get("data")
            .and_then(|d| d.get("controlRequests")?.as_i64())
            .expect("controlRequests")
    };
    assert_eq!(java.ask("listen"), "LISTENING");
    std::thread::sleep(Duration::from_secs(1));
    let before = requests();
    std::thread::sleep(Duration::from_secs(3));
    let idle = requests() - before - 1;
    assert!(idle <= 1, "{idle} requests in three idle seconds");
    assert!(b.deliver(java_pub, b"IBP1\x00\x01while it waits".to_vec()));
    let heard = java.events.recv_timeout(WAIT).expect("nothing heard");
    assert!(
        heard.ends_with(&format!(":{}", hex(b"while it waits"))),
        "{heard}"
    );
}
