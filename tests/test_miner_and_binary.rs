//! The proof-of-work miner and the `icebridge-relay` binary.

use icebridge::identity::{leading_zero_bits, node_id_of, Identity};
use icebridge::miner::mine;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_icebridge-relay");

fn bits_of(seed: &[u8; 32]) -> u32 {
    leading_zero_bits(&node_id_of(Identity::from_seed(seed).public()))
}

#[test]
fn test_miner_finds_seeds_with_the_requested_work_single_and_multi_threaded() {
    let one = mine(10, 1, &[3; 32]).expect("seed");
    assert!(bits_of(&one) >= 10);
    // Deterministic for one thread and a fixed start.
    assert_eq!(mine(10, 1, &[3; 32]), Some(one));
    let many = mine(10, 4, &[9; 32]).expect("seed");
    assert!(bits_of(&many) >= 10);
    assert!(mine(65, 1, &[0; 32]).is_none());
    // Zero bits and zero threads still produce a seed (threads are clamped to one).
    assert!(mine(0, 0, &[1; 32]).is_some());
}

#[test]
fn test_binary_mines_an_identity_and_runs_a_node_until_stdin_closes() {
    let dir = std::env::temp_dir().join(format!("icebridge-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let seed = dir.join("id.seed");
    let out = Command::new(BIN)
        .args(["mine", "--bits", "8", "--out"])
        .arg(&seed)
        .output()
        .expect("run mine");
    assert!(out.status.success());
    let public_hex = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(public_hex.len(), 64);

    let mut child = Command::new(BIN)
        .args([
            "run",
            "--relay-profile",
            "--difficulty",
            "8",
            "--bind",
            "127.0.0.1:0",
            "--seed",
        ])
        .arg(&seed)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run node");
    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    stdout.read_line(&mut line).expect("READY line");
    let parts: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(parts[0], "READY");
    assert_eq!(parts[1], public_hex);
    assert!(parts[2].parse::<u16>().expect("port") > 0);
    // A Rust node with its own mined identity sends the binary a message, which it logs.
    use icebridge::node::Config;
    use icebridge::registry::{PeerRecord, Role};
    use icebridge::runtime::{spawn, App};
    struct Quiet;
    impl App for Quiet {
        fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool {
            true
        }
    }
    let sender_seed = mine(8, 2, &[77; 32]).expect("seed");
    let sender = spawn(
        Identity::from_seed(&sender_seed),
        Config {
            identity_difficulty: 8,
            ..Config::default()
        },
        "127.0.0.1:0".parse().expect("addr"),
        Quiet,
    )
    .expect("spawn sender");
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&public_hex[2 * i..2 * i + 2], 16).expect("hex");
    }
    let port: u16 = parts[2].parse().expect("port");
    assert!(sender.register(PeerRecord::new(
        key,
        "127.0.0.1".into(),
        port,
        Role::Both,
        0,
        None
    )));
    assert!(sender.deliver(key, b"hello binary".to_vec()));
    // The binary logs the message on stderr, which this test discards; wait for the session.
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    for _ in 0..200 {
        if matches!(
            sender.probe(addr, false),
            icebridge::node::ProbeState::Established(_)
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    sender.shutdown();
    drop(child.stdin.take()); // closing stdin stops the node
    assert!(child.wait().expect("exit").success());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_binary_rejects_bad_usage_with_status_two() {
    for args in [
        vec![],
        vec!["bogus"],
        vec!["mine"],
        vec!["run"],
        vec!["run", "--seed", "/nonexistent"],
    ] {
        let status = Command::new(BIN)
            .args(&args)
            .stderr(Stdio::null())
            .status()
            .expect("run");
        assert_eq!(status.code(), Some(2), "{args:?}");
    }
    // A seed file that is not 64 hex characters is also a usage error.
    let dir = std::env::temp_dir().join(format!("icebridge-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let bad = dir.join("bad.seed");
    std::fs::write(&bad, "not hex").expect("write");
    let status = Command::new(BIN)
        .args(["run", "--seed"])
        .arg(&bad)
        .stderr(Stdio::null())
        .status()
        .expect("run");
    assert_eq!(status.code(), Some(2));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_binary_reports_failures_with_status_one() {
    // Impossible work factor.
    let status = Command::new(BIN)
        .args(["mine", "--bits", "65", "--out", "/tmp/never-written.seed"])
        .stderr(Stdio::null())
        .status()
        .expect("run");
    assert_eq!(status.code(), Some(1));
    // Unwritable output path.
    let status = Command::new(BIN)
        .args(["mine", "--bits", "1", "--out", "/nonexistent-dir/x.seed"])
        .stderr(Stdio::null())
        .status()
        .expect("run");
    assert_eq!(status.code(), Some(1));
    // A port that is already taken cannot be bound.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let dir = std::env::temp_dir().join(format!("icebridge-taken-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let seed = dir.join("s.seed");
    std::fs::write(&seed, "00".repeat(32)).expect("seed");
    let status = Command::new(BIN)
        .args([
            "run",
            "--bind",
            &taken.local_addr().expect("addr").to_string(),
            "--seed",
        ])
        .arg(&seed)
        .stderr(Stdio::null())
        .status()
        .expect("run");
    assert_eq!(status.code(), Some(1));
    std::fs::remove_dir_all(&dir).ok();
}

const LOAD: &str = env!("CARGO_BIN_EXE_icebridge-load");

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}.seed", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn test_load_generator_drives_a_relay_and_reports_completion() {
    let mut relay = Command::new(BIN)
        .args([
            "run",
            "--log-messages",
            "--bind",
            "127.0.0.1:0",
            "--seed",
            &fixture("rust-peer"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start relay");
    let mut line = String::new();
    BufReader::new(relay.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("READY");
    let parts: Vec<&str> = line.split_whitespace().collect();
    let target = format!("127.0.0.1:{}", parts[2]);
    // Paced, then unpaced.
    for extra in [vec!["--rate", "5000"], vec![]] {
        let out = Command::new(LOAD)
            .args([
                "--seed",
                &fixture("rust-peer-b"),
                "--target",
                &target,
                "--target-pub",
                parts[1],
            ])
            .args(["--messages", "60", "--size", "40", "--difficulty", "20"])
            .args(&extra)
            .output()
            .expect("run load");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(
            text.contains("messages=60") && text.contains("complete=true"),
            "{text}"
        );
    }
    drop(relay.stdin.take());
    assert!(relay.wait().expect("exit").success());
}

#[test]
fn test_load_generator_rejects_bad_usage() {
    let status = Command::new(LOAD)
        .stderr(Stdio::null())
        .status()
        .expect("run");
    assert_eq!(status.code(), Some(2));
    let status = Command::new(LOAD)
        .args([
            "--seed",
            &fixture("rust-peer-b"),
            "--target",
            "127.0.0.1:9",
            "--target-pub",
            "zz",
        ])
        .stderr(Stdio::null())
        .status()
        .expect("run");
    assert_eq!(status.code(), Some(2));
}

#[test]
fn test_binary_serves_the_control_api_with_a_generated_token() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("icebridge-control-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let tokens = dir.join("tokens.txt");
    let mut child = Command::new(BIN)
        .args([
            "run",
            "--bind",
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:0",
            "--tokens",
        ])
        .arg(&tokens)
        .args(["--seed", &fixture("rust-peer")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout"));
    let mut read = |prefix: &str| {
        let mut line = String::new();
        lines.read_line(&mut line).expect("line");
        assert!(line.starts_with(prefix), "{line}");
        line.trim()[prefix.len()..].trim().to_string()
    };
    let ready = read("READY");
    let port: u16 = ready
        .split(' ')
        .nth(1)
        .expect("port")
        .parse()
        .expect("number");
    let token = read("TOKEN");
    assert_eq!(token.len(), 64);
    let control: std::net::SocketAddr = read("CONTROL").parse().expect("addr");
    let ask = |path: &str, token: &str| {
        let mut s = std::net::TcpStream::connect(control).expect("connect");
        write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nX-IceBridge-Token: {token}\r\nConnection: close\r\n\r\n").expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read");
        out
    };
    assert!(ask("/health", "").contains(r#""data":"ok""#));
    assert!(ask("/metrics", "wrong").starts_with("HTTP/1.1 401"));
    let metrics = ask("/metrics", &token);
    assert!(
        metrics.contains(&format!(r#""rudpPort":{port}"#)),
        "{metrics}"
    );
    assert!(std::fs::read_to_string(&tokens)
        .expect("file")
        .contains(&token));
    drop(child.stdin.take());
    assert!(child.wait().expect("exit").success());
    // A second run reuses the token in the file and prints no new one.
    let mut again = Command::new(BIN)
        .args([
            "run",
            "--bind",
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:0",
            "--tokens",
        ])
        .arg(&tokens)
        .args(["--seed", &fixture("rust-peer")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start again");
    let mut out = BufReader::new(again.stdout.take().expect("stdout"));
    let mut first = String::new();
    out.read_line(&mut first).expect("READY");
    let mut second = String::new();
    out.read_line(&mut second).expect("second line");
    assert!(second.starts_with("CONTROL"), "no TOKEN line: {second}");
    drop(again.stdin.take());
    assert!(again.wait().expect("exit").success());
    // Bad control arguments.
    let other_tokens = dir.join("other-tokens.txt");
    let other_tokens = other_tokens.to_string_lossy().into_owned();
    for extra in [
        vec!["--control", "not an address"],
        vec!["--control", "0.0.0.0:0", "--tokens", other_tokens.as_str()],
    ] {
        let status = Command::new(BIN)
            .args([
                "run",
                "--bind",
                "127.0.0.1:0",
                "--seed",
                &fixture("rust-peer"),
            ])
            .args(&extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run");
        assert!(!status.success(), "{extra:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
