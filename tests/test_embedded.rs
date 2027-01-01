//! Desktop and standalone relay processes, saved identities and consumer queues.
mod common;
use common::{
    http::request,
    vectors::{list, load, s, unhex},
};
use icebridge::{b64::encode_url, identity_file::IdentityFile};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_icebridge-relay");

struct Fixture(PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("icebridge-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn saved(&self) -> Vec<u8> {
        let v = load("identity_record.json");
        let file = list(&v, "files")
            .iter()
            .find(|c| s(c, "name").starts_with("saved by Java"))
            .unwrap();
        let bytes = unhex(s(file, "file"));
        fs::write(self.0.join("identity.dat"), &bytes).unwrap();
        bytes
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(role: &str) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args([
        "embedded",
        "--rudp-port",
        "0",
        "--relay-port",
        "0",
        "--control-http-port",
        "0",
        "--host",
        "127.0.0.1",
        "--role",
        role,
        "--identity-file",
        "identity.dat",
        "--auth-tokens-file",
        "tokens",
        "--no-dht",
        "--parent-pid",
        &std::process::id().to_string(),
    ])
    .stdin(Stdio::null());
    cmd
}
fn port(line: &str) -> u16 {
    line.trim()
        .strip_prefix("ICEBRIDGE_CONTROL_PORT=")
        .expect("announcement")
        .parse()
        .unwrap()
}
fn launch(dir: &Fixture, role: &str) -> (Running, u16) {
    let mut proc = Running(
        command(role)
            .current_dir(&dir.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(proc.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (proc, port(&line))
}

#[test]
fn java_identity_consumer_and_tokens() {
    let dir = Fixture::new("consumer");
    let bytes = dir.saved();
    let key = encode_url(IdentityFile::decode(&bytes).unwrap().identity().public());
    let (_child, p) = launch(&dir, "client");
    assert_eq!(request(p, "/health", Value::Null, false, 200), "ok");
    request(p, "/metrics", Value::Null, true, 401);
    assert!(!dir.0.join("tokens").exists());
    fs::write(dir.0.join("tokens"), "# fixture\nfixture\n").unwrap();
    let metrics = request(p, "/metrics", Value::Null, true, 200);
    assert!(metrics["rudpPort"].as_u64().unwrap() > 0);
    assert_eq!(metrics["rudpBytesIn"], 0);
    assert_eq!(metrics["rudpBytesOut"], 0);
    let msg = json!({"targetPub":key,"payload":"aGk","protocolId":1});
    request(p, "/send", msg.clone(), true, 400);
    request(p, "/consumer", json!({"pub":key,"enabled":true}), true, 200);
    assert_eq!(request(p, "/send", msg, true, 200), "queued");
    assert_eq!(request(p, "/poll", Value::Null, true, 200), json!([]));
    let batch = request(p, &format!("/poll?pub={key}"), Value::Null, true, 200);
    assert_eq!(batch[0]["sourcePub"], key);
    assert_eq!(batch[0]["protocolId"], 1);
    assert_eq!(batch[0]["payload"], "aGk");
    assert!(batch[0]["receivedMs"].is_number());
    assert!(fs::read(dir.0.join("identity.dat")).unwrap() == bytes);
}

#[test]
fn bad_identity_is_preserved() {
    let dir = Fixture::new("damaged");
    fs::write(dir.0.join("identity.dat"), b"damaged").unwrap();
    let out = command("BOTH").current_dir(&dir.0).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("identity"));
    assert!(out.stdout.is_empty());
    assert!(fs::read(dir.0.join("identity.dat")).unwrap() == b"damaged");
}

#[test]
#[ignore = "mines a full 20-bit identity, run in release mode"]
fn first_launch_mines_a_java_identity() {
    let dir = Fixture::new("mint");
    let (_child, _) = launch(&dir, "FORWARDER");
    let path = dir.0.join("identity.dat");
    let id = IdentityFile::decode(&fs::read(&path).unwrap()).unwrap();
    assert!(icebridge::app::directory::meets_difficulty(
        id.identity().public(),
        20
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn launcher_helper() {
    if std::env::var_os("ICEBRIDGE_TEST_LAUNCHER").is_some() {
        let mut child = command("BOTH").spawn().unwrap();
        let _ = child.wait();
    }
}

#[test]
fn killed_launcher_closes_child_stdout_and_listener() {
    let dir = Fixture::new("launcher");
    dir.saved();
    let mut parent = Running(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "launcher_helper", "--nocapture"])
            .env("ICEBRIDGE_TEST_LAUNCHER", "1")
            .current_dir(&dir.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = parent.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("ICEBRIDGE_CONTROL_PORT=") {
                tx.send(port(&line[line.find("ICEBRIDGE_CONTROL_PORT=").unwrap()..]))
                    .unwrap();
            }
        }
    });
    let p = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("child listening");
    request(p, "/health", Value::Null, false, 200);
    parent.0.kill().unwrap();
    parent.0.wait().unwrap();
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    );
    assert!(TcpStream::connect(("127.0.0.1", p)).is_err());
}

#[test]
fn role_limits() {
    use icebridge::{node::Config, registry::Role};
    for (role, fanout) in [(Role::Client, 6), (Role::Both, 32), (Role::Forwarder, 32)] {
        let cfg = Config::embedded(role);
        assert_eq!(cfg.mesh_fanout, fanout);
        assert_eq!(cfg.max_sessions, 1024);
        assert_eq!(cfg.max_peers, 10000);
        assert_eq!(cfg.max_qps_per_key, 30.0);
    }
}

#[test]
fn local_route_has_no_remote_sender() {
    let dir = Fixture::new("local");
    dir.saved();
    fs::write(dir.0.join("tokens"), "fixture").unwrap();
    let (_child, p) = launch(&dir, "BOTH");
    let port = request(p, "/metrics", Value::Null, true, 200)["rudpPort"].clone();
    let key = encode_url(&[9; 32]);
    request(p, "/consumer", json!({"pub":key,"enabled":true}), true, 200);
    request(
        p,
        "/route",
        json!({"pub":key,"host":"127.0.0.1","rudpPort":port}),
        true,
        200,
    );
    request(
        p,
        "/send",
        json!({"targetPub":key,"payload":"aGk","protocolId":null}),
        true,
        200,
    );
    let batch = request(p, &format!("/poll?pub={key}"), Value::Null, true, 200);
    assert_eq!(batch[0]["sourcePub"], "");
    assert_eq!(batch[0]["protocolId"], 1);
}

#[test]
#[ignore = "mines a full 20-bit identity, run in release mode"]
fn java_empty_placeholder() {
    let dir = Fixture::new("placeholder");
    fs::write(dir.0.join("identity.dat"), []).unwrap();
    let (_child, _) = launch(&dir, "CLIENT");
    assert!(IdentityFile::decode(&fs::read(dir.0.join("identity.dat")).unwrap()).is_some());
}

#[test]
fn startup_errors_never_announce() {
    let dir = Fixture::new("startup");
    dir.saved();
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port().to_string();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp.local_addr().unwrap().port().to_string();
    for pair in [
        ["--rudp-port", &udp_port],
        ["--role", "bad"],
        ["--rudp-port", "65536"],
        ["--relay-port", "-1"],
        ["--parent-pid", "0"],
        ["--control-http-port", &port],
        ["--auth-token", "example-value"],
        ["--control-public", "yes"],
    ] {
        let mut child = Running(
            command("CLIENT")
                .current_dir(&dir.0)
                .args(pair)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "relay parked on {pair:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(!status.success());
        assert_eq!(child.0.stdout.take().unwrap().read(&mut [0]).unwrap(), 0);
        let mut error = String::new();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut error)
            .unwrap();
        assert!(!error.is_empty());
        if pair[0] == "--control-http-port" {
            assert!(error.starts_with("icebridge-relay "));
        }
        if pair == ["--rudp-port", &udp_port] {
            assert!(error.starts_with("cannot start: "), "{error}");
        }
        assert!(!error.contains("example-value"));
    }
}

#[path = "common/search.rs"]
mod search;

fn standalone(dir: &Fixture) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(&dir.0).args([
        "run",
        "--bind",
        "127.0.0.1:0",
        "--difficulty",
        "0",
        "--no-dht",
    ]);
    cmd
}

/// Standalone startup requires exactly one existing, valid identity and never mines.
#[test]
fn run_preserves_bad_files() {
    let dir = Fixture::new("invalid-run");
    let path = dir.0.join("identity.dat");
    for bytes in [None, Some(&b""[..]), Some(&b"broken"[..])] {
        if let Some(data) = bytes {
            fs::write(&path, data).unwrap();
        }
        let out = standalone(&dir)
            .arg("--identity-file")
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(&path).ok().as_deref(), bytes);
    }
    // A 64-byte string can still have a character crossing a hex pair boundary.
    fs::write(dir.0.join("seed"), format!("aé{}", "0".repeat(61))).unwrap();
    let out = standalone(&dir).args(["--seed", "seed"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    fs::write(dir.0.join("seed"), "01".repeat(32)).unwrap();
    dir.saved();
    let out = standalone(&dir)
        .args(["--seed", "seed", "--identity-file", "identity.dat"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

/// The saved key reaches the identity used to sign discovery records.
#[test]
fn saved_exchange_key_survives_loading() {
    let dir = Fixture::new("saved-exchange");
    let file = IdentityFile::decode(&dir.saved()).unwrap();
    assert_eq!(file.identity().x25519_public(), file.x25519_public());
}

/// One forwarded search reaches all twelve registered holders without prior application traffic.
#[test]
fn run_forwards_only_when_enabled() {
    run_search(true, false, 12);
    run_search(false, false, 1);
}

/// The Java identity authenticates real traffic and keeps its file unchanged.
#[test]
fn run_with_java_identity() {
    run_search(true, true, 1);
}

fn run_search(forward: bool, java: bool, count: u8) {
    use icebridge::{
        app::service::Event,
        registry::{PeerRecord, Role},
    };
    use search::{node, torrent, Index};
    use std::collections::{HashMap, HashSet};
    let dir = Fixture::new(if java { "java-run" } else { "search-run" });
    let saved = java.then(|| dir.saved());
    let key = match &saved {
        Some(bytes) => *IdentityFile::decode(bytes).unwrap().identity().public(),
        None => *icebridge::identity::Identity::from_seed(&[3; 32]).public(),
    };
    fs::write(dir.0.join("tokens"), "fixture\n").unwrap();
    let mut cmd = standalone(&dir);
    if java {
        cmd.args(["--identity-file", "identity.dat"]);
    } else {
        fs::write(dir.0.join("seed"), "03".repeat(32)).unwrap();
        cmd.args(["--seed", "seed"]);
    }
    if forward {
        cmd.arg("--forward-searches");
    }
    let mut child = Running(
        cmd.args(["--control", "127.0.0.1:0", "--tokens", "tokens"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let ready = lines.next().expect("missing READY").unwrap();
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let port = ready
        .strip_prefix(&format!("READY {hex} "))
        .unwrap()
        .parse()
        .unwrap();
    let http = lines
        .next()
        .unwrap()
        .unwrap()
        .strip_prefix("CONTROL 127.0.0.1:")
        .unwrap()
        .parse()
        .unwrap();
    let holders: Vec<_> = (4..4 + count)
        .map(|seed| {
            let mut row = torrent(seed, "Ubuntu");
            row.publisher = *icebridge::identity::Identity::from_seed(&[seed; 32]).public();
            node(
                seed,
                Index {
                    torrents: vec![row],
                    ..Index::default()
                },
            )
            .0
        })
        .collect();
    let (asker, client) = node(1, Index::default());
    for peer in holders.iter().chain([&asker]) {
        assert!(peer.register(PeerRecord::new(
            key,
            "127.0.0.1".into(),
            port,
            Role::Forwarder,
            0,
            None
        )));
        request(
            http,
            "/route",
            json!({"pub":encode_url(peer.public()),"host":"127.0.0.1","rudpPort":peer.local_addr().port(),"role":"CLIENT"}),
            true,
            200,
        );
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(if forward { 30 } else { 10 });
    // Retry while the relay imports its registry. Each nonce gets a fresh peer sample.
    let mut responders = HashMap::new();
    let mut best = 0;
    let mut retry = true;
    while best < holders.len() && std::time::Instant::now() < deadline {
        if retry {
            client.search("ubuntu", 25, 3, &[key], 30000).unwrap();
            asker.poll();
        }
        let events = client.wait_events(Duration::from_secs(1));
        retry = events.is_empty();
        for event in events {
            let Event::SearchResults {
                nonce,
                responder,
                rows,
            } = event
            else {
                panic!("unexpected event {event:?}");
            };
            assert!(forward);
            let i = holders
                .iter()
                .position(|h| h.public() == &responder)
                .unwrap();
            assert_eq!(rows[0].info_hash, [4 + i as u8; 20]);
            let seen = responders.entry(nonce).or_insert_with(HashSet::new);
            seen.insert(responder);
            best = best.max(seen.len());
        }
    }
    if forward {
        assert_eq!(best, holders.len(), "distinct holders answering one search");
        assert_eq!(
            request(http, "/poll", Value::Null, true, 200),
            json!([]),
            "forwarded searches must not fill the shared queue"
        );
        assert!(asker.deliver(key, b"IBP1\0\x02chat".to_vec()));
        let shared = request(http, "/poll?waitMs=20000", Value::Null, true, 200);
        assert_eq!(shared[0]["payload"], encode_url(b"chat"));
    } else {
        let shared = request(http, "/poll", Value::Null, true, 200);
        assert_eq!(shared[0]["protocolId"], 1, "the relay received the search");
    }
    // A local consumer sees the same ordered RELAY stream as a remote target.
    let recipient = [9; 32];
    let id = encode_url(&recipient);
    request(
        http,
        "/consumer",
        json!({"pub":id,"enabled":true}),
        true,
        200,
    );
    request(
        http,
        "/route",
        json!({"pub":id,"host":"127.0.0.1","rudpPort":port}),
        true,
        200,
    );
    let [empty, full] = common::search_answers();
    for payload in [&empty, &full] {
        assert!(asker.deliver(recipient, payload.clone()));
    }
    let batch = request(
        http,
        &format!("/poll?pub={id}&waitMs=20000"),
        Value::Null,
        true,
        200,
    );
    let expected = if forward { &full } else { &empty };
    assert_eq!(
        batch[0]["payload"],
        encode_url(&expected[icebridge::wire::mesh::HEADER_LENGTH..]),
        "first relayed answer"
    );
    let target = encode_url(&key);
    request(
        http,
        "/consumer",
        json!({"pub":target,"enabled":true}),
        true,
        200,
    );
    assert!(asker.deliver(key, b"IBP1\0\x01hello".to_vec()));
    let messages = request(
        http,
        &format!("/poll?pub={target}&waitMs=20000"),
        Value::Null,
        true,
        200,
    );
    assert_eq!(messages[0]["payload"], encode_url(b"hello"));
    drop(child.0.stdin.take());
    assert!(child.0.wait().unwrap().success());
    if let Some(bytes) = saved {
        assert!(fs::read(dir.0.join("identity.dat")).unwrap() == bytes);
    }
}
