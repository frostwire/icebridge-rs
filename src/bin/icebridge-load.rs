//! `icebridge-load`: a load generator for any IceBridge node (Rust or Java).
//!
//! ```text
//! icebridge-load --seed FILE --target 127.0.0.1:6889 --target-pub HEX \
//!     --messages 100000 --size 100 [--rate 1500] [--difficulty 20]
//! ```
//!
//! It performs the handshake, then sends `--messages` application messages of `--size` bytes as
//! fast as the node's acknowledgements allow (the reliable window keeps 32 packets in flight), or
//! at `--rate` messages per second,
//! waits until every one is acknowledged, and prints one line:
//! `LOAD messages=N bytes=B seconds=S msgs_per_sec=R`.

use icebridge::identity::Identity;
use icebridge::node::Config;
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::{spawn, App};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Discards whatever arrives.
struct Quiet;

impl App for Quiet {
    fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool {
        true
    }
}

/// The value after `--name`.
fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Decode hex of an exact length.
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Run the load; `Ok(true)` when every message was acknowledged.
fn run(args: &[String]) -> Result<bool, String> {
    let seed = flag(args, "--seed")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| unhex::<32>(&t))
        .ok_or("--seed FILE (64 hex characters) is required")?;
    let target = flag(args, "--target")
        .and_then(|v| v.parse::<SocketAddr>().ok())
        .ok_or("--target ADDR is required")?;
    let target_pub = flag(args, "--target-pub")
        .and_then(|v| unhex::<32>(&v))
        .ok_or("--target-pub HEX (64 hex characters) is required")?;
    let number = |name: &str, default: f64| {
        flag(args, name)
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(default)
    };
    // Counts arrive as decimal flags; they are small, non-negative integers in practice.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (messages, size, difficulty) = (
        number("--messages", 10_000.0) as u64,
        number("--size", 100.0) as usize,
        number("--difficulty", 20.0) as u32,
    );
    let rate = number("--rate", 0.0);
    let cfg = Config {
        identity_difficulty: difficulty,
        ..Config::default()
    };
    let bind: SocketAddr = ([127, 0, 0, 1], 0).into();
    let h = spawn(Identity::from_seed(&seed), cfg, bind, Quiet).map_err(|e| e.to_string())?;
    let rec = PeerRecord::new(
        target_pub,
        target.ip().to_string(),
        target.port(),
        Role::Both,
        0,
        None,
    );
    if !h.register(rec) {
        return Err("the target was refused by the registry".into());
    }
    let payload = vec![0x5A_u8; size];
    // Warm up: complete the handshake before the clock starts.
    while !h.deliver(target_pub, payload.clone()) {
        std::thread::sleep(Duration::from_millis(5));
    }
    while h.stats().1 > 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    let start = Instant::now();
    let mut sent = 0u64;
    while sent < messages {
        if rate > 0.0 {
            // Pace: message `sent` is due at sent / rate seconds.
            #[allow(clippy::cast_precision_loss)]
            let due = Duration::from_secs_f64(sent as f64 / rate);
            std::thread::sleep(due.saturating_sub(start.elapsed()));
        }
        if h.deliver(target_pub, payload.clone()) {
            sent += 1;
        } else {
            // The queue is full: wait for acknowledgements.
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(300);
    while h.stats().1 > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    let secs = start.elapsed().as_secs_f64();
    let done = h.stats().1 == 0;
    #[allow(clippy::cast_precision_loss)]
    let per_sec = messages as f64 / secs;
    println!(
        "LOAD messages={messages} bytes={} seconds={secs:.3} msgs_per_sec={per_sec:.0} complete={done}",
        messages * size as u64
    );
    h.shutdown();
    Ok(done)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("icebridge-load: {why}");
            ExitCode::from(2)
        }
    }
}
