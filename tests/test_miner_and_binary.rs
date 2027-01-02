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
    let key = icebridge::hex::decode(&public_hex).expect("hex");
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

/// The reminder goes to stderr, with the usage and when a node starts: programs read stdout.
#[test]
fn test_binary_asks_for_support_on_stderr_only() {
    const SUPPORT: &str = "Support development: https://www.frostwire.com/give\n";
    let usage = Command::new(BIN).output().expect("no arguments");
    assert_eq!(usage.status.code(), Some(2));
    assert!(usage.stdout.is_empty());
    assert!(String::from_utf8_lossy(&usage.stderr).ends_with(SUPPORT));

    let dir = std::env::temp_dir().join(format!("icebridge-give-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let seed = dir.join("id.seed");
    let mined = Command::new(BIN)
        .args(["mine", "--bits", "4", "--out"])
        .arg(&seed)
        .output()
        .expect("mine");
    assert!(mined.status.success() && mined.stderr.is_empty());
    let run = Command::new(BIN)
        .args([
            "run",
            "--difficulty",
            "4",
            "--bind",
            "127.0.0.1:0",
            "--seed",
        ])
        .arg(&seed)
        .stdin(Stdio::null())
        .output()
        .expect("run");
    std::fs::remove_dir_all(&dir).expect("cleanup");
    assert!(run.status.success());
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(out.starts_with("READY ") && !out.contains("frostwire.com"));
    let err = String::from_utf8_lossy(&run.stderr);
    assert_eq!(err.matches(SUPPORT).count(), 1, "{err}");
}

#[test]
fn test_binary_rejects_bad_usage_with_status_two() {
    for args in [
        vec![],
        vec!["bogus"],
        vec!["mine"],
        vec!["run"],
        vec!["run", "--seed"],
    ] {
        let out = Command::new(BIN).args(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("usage:"),
            "{args:?}"
        );
    }
}

/// The standalone reader accepts mined seeds and ignores case and surrounding whitespace.
#[test]
fn seed_file_round_trip() {
    use icebridge::identity_file::{mine_seed_file, read_seed_file};
    let path = std::env::temp_dir().join(format!("round-trip-{}.seed", std::process::id()));
    let mined = mine_seed_file(&path, 0).expect("mine");
    assert_eq!(
        read_seed_file(&path).expect("read").public(),
        mined.public()
    );
    std::fs::remove_file(&path).expect("cleanup");
    let mut padded = format!(" \t{}\r\n", "aB".repeat(32));
    padded.push_str(&" ".repeat(4096 - padded.len()));
    write_seed_fixture(&path, &padded).expect("write");
    assert_eq!(
        read_seed_file(&path).expect("read").public(),
        Identity::from_seed(&[0xab; 32]).public()
    );
    std::fs::remove_file(&path).expect("cleanup");
    for data in [
        b"private text".to_vec(),
        vec![0xff; 64],
        format!("{padded} ").into_bytes(),
    ] {
        write_seed_fixture(&path, &data).expect("write");
        let error = read_seed_file(&path).err().expect("invalid seed");
        std::fs::remove_file(&path).expect("cleanup");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("private text"));
    }
}

fn run_seed(path: &std::path::Path) -> std::process::Output {
    Command::new(BIN)
        .args([
            "run",
            "--difficulty",
            "0",
            "--bind",
            "127.0.0.1:0",
            "--no-dht",
            "--seed",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .expect("run")
}

/// Operators need the path and the OS reason to fix a missing seed.
#[test]
fn missing_seed_reports_path_and_reason() {
    let path = std::env::temp_dir().join(format!("missing-{}.seed", std::process::id()));
    let reason = std::fs::File::open(&path).unwrap_err().to_string();
    let out = run_seed(&path);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(path.to_string_lossy().as_ref()) && err.contains(&reason),
        "{err}"
    );
}

fn write_seed_fixture(path: &std::path::Path, input: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::File::create_new(path)?.write_all(input.as_ref())
}

/// A plus sign is not a hex digit. Never echo a malformed private key.
#[test]
fn invalid_seed_reports_format_without_starting() {
    let path = std::env::temp_dir().join(format!("invalid-{}.seed", std::process::id()));
    for input in ["+f".repeat(32), "not hex".into()] {
        write_seed_fixture(&path, &input).expect("write");
        let out = run_seed(&path);
        std::fs::remove_file(&path).expect("cleanup");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("READY"));
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains(&input));
        assert!(err.contains(path.to_string_lossy().as_ref()) && err.contains("64 hex digits"));
    }
}

/// The first pair ends inside a two-byte character.
#[test]
fn load_rejects_non_ascii_seed_without_panicking() {
    let path = std::env::temp_dir().join(format!("load-{}.seed", std::process::id()));
    let input = format!("0é{}", "0".repeat(61));
    write_seed_fixture(&path, &input).expect("write");
    let out = Command::new(LOAD)
        .arg("--seed")
        .arg(&path)
        .args(["--target", "127.0.0.1:9", "--target-pub", &"00".repeat(32)])
        .output()
        .expect("load");
    std::fs::remove_file(&path).expect("cleanup");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(!err.contains("panicked") && !err.contains(&input));
    assert!(err.contains("64 hex digits"));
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
    for key in ["zz", &format!("0é{}", "0".repeat(61))] {
        let status = Command::new(LOAD)
            .args([
                "--seed",
                &fixture("rust-peer-b"),
                "--target",
                "127.0.0.1:9",
                "--target-pub",
                key,
            ])
            .stderr(Stdio::null())
            .status()
            .expect("run");
        assert_eq!(status.code(), Some(2));
    }
}

#[test]
fn test_binary_serves_the_control_api_with_a_generated_token() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("icebridge-control-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let tokens = dir.join("tokens.txt");
    let mut relay = Command::new(BIN);
    relay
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
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = relay.stdin(Stdio::piped()).spawn().expect("start");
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
    let ask = |control: std::net::SocketAddr, path: &str, token: &str| {
        let mut s = std::net::TcpStream::connect(control).expect("connect");
        write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nX-IceBridge-Token: {token}\r\nConnection: close\r\n\r\n").expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read");
        out
    };
    assert!(ask(control, "/health", "").contains(r#""data":"ok""#));
    assert!(ask(control, "/metrics", "wrong").starts_with("HTTP/1.1 401"));
    let metrics = ask(control, "/metrics", &token);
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
    // A service has null stdin and must keep serving until killed.
    struct Service(std::process::Child);
    impl Drop for Service {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut again = Service(
        relay
            .arg("--ignore-stdin")
            .stdin(Stdio::null())
            .spawn()
            .expect("start again"),
    );
    let mut out = BufReader::new(again.0.stdout.take().expect("stdout")).lines();
    let ready = out.next().expect("READY").expect("line");
    assert!(ready.starts_with("READY "));
    let second = out.next().expect("CONTROL").expect("line");
    let addr = second
        .strip_prefix("CONTROL ")
        .expect("no TOKEN line")
        .parse()
        .expect("addr");
    assert!(ask(addr, "/health", "").starts_with("HTTP/1.1 200 "));
    assert_eq!(again.0.try_wait().expect("status"), None);
    drop(again);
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

/// `icebridge-relay mine` creates the seed file with mode `0o600` (on Unix), leaves no temporary
/// file behind, refuses to overwrite an existing file or dangling symlink, and checks the output
/// path before mining.
#[test]
fn test_mine_creates_owner_only_seed_and_refuses_to_overwrite_before_mining() {
    let dir = std::env::temp_dir().join(format!("icebridge-mine-safe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let seed = dir.join("identity.seed");

    let out = Command::new(BIN)
        .args(["mine", "--bits", "4", "--out"])
        .arg(&seed)
        .stderr(Stdio::piped())
        .output()
        .expect("run mine");
    assert!(out.status.success(), "{out:?}");
    let original = std::fs::read_to_string(&seed).expect("seed");
    assert_eq!(original.trim().len(), 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&seed).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "seed file must be owner-only, got {mode:#o}");
    }

    // No stray temporary files left in the directory.
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(entries.len(), 1, "unexpected leftover files: {entries:?}");

    // Refuses to overwrite an existing seed BEFORE mining (30 bits would take minutes if mined).
    let t0 = std::time::Instant::now();
    let again = Command::new(BIN)
        .args(["mine", "--bits", "30", "--out"])
        .arg(&seed)
        .stderr(Stdio::piped())
        .output()
        .expect("run mine again");
    assert_eq!(again.status.code(), Some(1));
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "existing-file check should happen before mining"
    );
    assert_eq!(
        std::fs::read_to_string(&seed).expect("seed preserved"),
        original,
        "existing seed file must remain untouched"
    );

    // Nonexistent parent directory is also rejected before mining.
    let t1 = std::time::Instant::now();
    let missing_dir = Command::new(BIN)
        .args(["mine", "--bits", "30", "--out", "/nonexistent-dir/x.seed"])
        .stderr(Stdio::piped())
        .output()
        .expect("run mine missing dir");
    assert_eq!(missing_dir.status.code(), Some(1));
    assert!(
        t1.elapsed() < std::time::Duration::from_secs(2),
        "parent-directory check should happen before mining"
    );

    // A dangling symlink at `--out` is treated as existing and never followed or overwritten.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let link = dir.join("dangling.seed");
        let target = dir.join("would-be-created.seed");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let res = Command::new(BIN)
            .args(["mine", "--bits", "4", "--out"])
            .arg(&link)
            .stderr(Stdio::piped())
            .output()
            .expect("run mine on symlink");
        assert_eq!(res.status.code(), Some(1));
        assert!(
            !target.exists(),
            "dangling symlink target must not be created"
        );

        // A read-only directory leaves no target or temp file behind on write failure.
        let ro_dir = dir.join("readonly");
        std::fs::create_dir_all(&ro_dir).expect("ro dir");
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let ro_seed = ro_dir.join("id.seed");
        let ro_res = Command::new(BIN)
            .args(["mine", "--bits", "1", "--out"])
            .arg(&ro_seed)
            .stderr(Stdio::piped())
            .output()
            .expect("run mine in ro dir");
        assert_eq!(ro_res.status.code(), Some(1));
        assert_eq!(
            std::fs::read_dir(&ro_dir).expect("read_dir").count(),
            0,
            "failed write must leave no partial or temporary file behind"
        );
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    std::fs::remove_dir_all(&dir).ok();
}

/// Invalid `--bits`, `--bind` and `--difficulty` values (or flags missing a value) fail with usage
/// status 2 instead of silently falling back to defaults.
#[test]
fn test_binary_rejects_invalid_bits_bind_and_difficulty_values() {
    let seed = fixture("rust-peer");
    let out = std::env::temp_dir().join(format!(
        "icebridge-invalid-flag-{}.seed",
        std::process::id()
    ));
    let out_s = out.to_string_lossy().into_owned();
    for args in [
        vec!["mine", "--bits", "abc", "--out", out_s.as_str()],
        vec!["mine", "--bits", "-1", "--out", out_s.as_str()],
        vec!["mine", "--out", out_s.as_str(), "--bits"],
        vec!["run", "--seed", seed.as_str(), "--bind", "localhost:6889"],
        vec!["run", "--seed", seed.as_str(), "--bind", "not-an-addr"],
        vec!["run", "--seed", seed.as_str(), "--bind"],
        vec!["run", "--seed", seed.as_str(), "--difficulty", "abc"],
        vec!["run", "--seed", seed.as_str(), "--difficulty", "-5"],
        vec!["run", "--seed", seed.as_str(), "--difficulty"],
        vec!["run", "--seed", seed.as_str(), "--control"],
    ] {
        let status = Command::new(BIN)
            .args(&args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run");
        assert_eq!(status.code(), Some(2), "{args:?}");
    }
    assert!(!out.exists(), "invalid --bits must not create output file");
}

/// The DHT is on unless told otherwise, and the relay says why when it cannot use it.
#[test]
fn test_the_relay_uses_the_dht_unless_told_otherwise() {
    let dir = std::env::temp_dir().join(format!("icebridge-dht-flags-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let seed = dir.join("id.seed");
    std::fs::write(&seed, "07".repeat(32)).expect("write");
    for (flags, status, says) in [
        (vec![], 0, Some("dht: off, since")),
        (vec!["--no-dht"], 0, None),
        (vec!["--no-dht", "--bootstrap"], 2, None),
    ] {
        let output = Command::new(BIN)
            .args(["run", "--bind", "127.0.0.1:0", "--seed"])
            .arg(&seed)
            .args(&flags)
            .stdin(Stdio::null())
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{flags:?}: {stderr}");
        assert_eq!(
            stderr.contains("dht: "),
            says.is_some(),
            "{flags:?}: {stderr}"
        );
        assert!(stderr.contains(says.unwrap_or("")), "{flags:?}: {stderr}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Every relay flag in the operator guide appears in the binary's usage text.
#[test]
fn test_relay_guide_flags_appear_in_usage() {
    let guide = include_str!("../README.md")
        .split_once("\n## Run a relay")
        .expect("relay guide")
        .1
        .split("\n## ")
        .next()
        .expect("section");
    let mut usage = String::new();
    for command in ["mine", "run"] {
        let output = Command::new(BIN).arg(command).output().expect("usage");
        usage.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    let flags = |c: char| !c.is_ascii_alphanumeric() && c != '-';
    for flag in guide.split(flags).filter(|word| word.starts_with("--")) {
        assert!(
            usage.split(flags).any(|word| word == flag),
            "missing {flag}"
        );
    }
}

fn assert_names_option(stderr: &str, expected: &str) {
    assert!(
        stderr.split_whitespace().any(|word| word == expected),
        "{stderr}"
    );
}

/// Invalid options must stop startup without echoing potential secrets.
#[test]
fn run_rejects_malformed_options() {
    for extra in [
        vec!["--nodht"],
        vec!["--no-dht=true"],
        vec!["--no-dht=example-value"],
        vec!["--forward-search"],
        vec!["--relay-profil"],
        vec!["example-value"],
        vec!["--tokens"],
        vec!["--tokens", "--no-dht"],
        vec!["--bind", "127.0.0.1:0"],
        vec!["--no-dht", "--no-dht"],
    ] {
        let output = Command::new(BIN)
            .args([
                "run",
                "--seed",
                &fixture("rust-peer"),
                "--bind",
                "127.0.0.1:0",
            ])
            .args(&extra)
            .stdin(Stdio::null())
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{extra:?}: {output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("READY"));
        if extra[0].starts_with("--") {
            assert_names_option(&stderr, extra[0].split('=').next().unwrap());
        }
        assert!(!stderr.contains("example-value"));
    }
}

/// A misspelled difficulty must not start mining with the default.
#[test]
fn mine_rejects_malformed_options() {
    let path = std::env::temp_dir().join(format!("icebridge-typo-{}.seed", std::process::id()));
    let output = Command::new(BIN)
        .args(["mine", "--bit", "4", "--out"])
        .arg(&path)
        .output()
        .expect("mine");
    assert!(!path.exists());
    assert_eq!(output.status.code(), Some(2));
    assert_names_option(&String::from_utf8_lossy(&output.stderr), "--bit");
}

/// An unreadable seed must not mask missing or malformed target options.
#[test]
fn load_validates_target_before_reading_seed() {
    for (args, expected) in [
        (vec![], "--target"),
        (vec!["--target", "bad"], "--target"),
        (vec!["--target", "127.0.0.1:9"], "--target-pub"),
        (
            vec!["--target", "127.0.0.1:9", "--target-pub", "bad"],
            "--target-pub",
        ),
    ] {
        let output = Command::new(LOAD)
            .args(["--seed", ""])
            .args(args)
            .output()
            .expect("load");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2));
        assert_names_option(&stderr, expected);
    }
}

/// Invalid numbers and unknown options are diagnosed before looking for a seed.
#[test]
fn load_rejects_malformed_options() {
    for name in [
        "--messages",
        "--size",
        "--difficulty",
        "--rate",
        "--mesages",
    ] {
        let output = Command::new(LOAD)
            .args([name, "abc"])
            .output()
            .expect("load");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2));
        assert_names_option(&stderr, name);
        assert!(!stderr.contains("abc"));
    }
}
