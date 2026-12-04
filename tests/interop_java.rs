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
            .stderr(Stdio::null())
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
                let _ = rx_sock.set_read_timeout(Some(Duration::from_millis(200)));
                let mut buf = vec![0u8; 65_535];
                while !stop.load(Ordering::Relaxed) {
                    let Ok((n, _)) = rx_sock.recv_from(&mut buf) else {
                        continue;
                    };
                    if next() % 100 < loss_percent {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    forwarded.fetch_add(1, Ordering::Relaxed);
                    let packet = buf[..n].to_vec();
                    let delay = if next() % 100 < 10 {
                        Duration::from_micros(next() % 3_000)
                    } else {
                        Duration::ZERO
                    };
                    let tx = tx_sock.try_clone().expect("clone");
                    // One packet in ten is held back up to 3 ms, which reorders close neighbours.
                    // Heavy reordering of a large burst starves any go-back-N receiver (Java and
                    // Rust both deliver in order and drop gaps), so the shim stays mild.
                    std::thread::spawn(move || {
                        std::thread::sleep(delay);
                        let _ = tx.send_to(&packet, dest);
                    });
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
    let mut expected = Vec::new();
    for i in 0..10u8 {
        let m = vec![i; 3_000]; // three fragments each
        assert!(rust.handle.deliver(java.public, m.clone()));
        expected.push(m);
    }
    for want in expected {
        assert_eq!(java.recv(), (*rust.handle.public(), want));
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
