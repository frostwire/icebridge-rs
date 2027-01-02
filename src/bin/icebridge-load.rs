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

mod cli;

use icebridge::node::Config;
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::{spawn, App};
use icebridge::{hex, identity_file::read_seed_file};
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

/// Apply a default only when the option is absent.
fn number<T: std::str::FromStr>(
    options: &cli::Options<'_>,
    name: &str,
    default: T,
) -> Result<T, String> {
    options.get(name).map_or(Ok(default), |v| {
        v.parse().map_err(|_| format!("invalid number for {name}"))
    })
}

/// Run the load; `Ok(true)` when every message was acknowledged.
fn run(args: &[String]) -> Result<bool, String> {
    let options = cli::read(
        args,
        &[
            "--seed",
            "--target",
            "--target-pub",
            "--messages",
            "--size",
            "--difficulty",
            "--rate",
        ],
        &[],
    )?;
    let messages = number(&options, "--messages", 10_000u64)?;
    let size = number(&options, "--size", 100usize)?;
    let difficulty = number(&options, "--difficulty", 20u32)?;
    let rate = number(&options, "--rate", 0.0f64)?;
    if !rate.is_finite() || rate < 0.0 {
        return Err("--rate needs a finite non-negative number".into());
    }
    let path = options
        .get("--seed")
        .copied()
        .ok_or("--seed FILE (64 hex characters) is required")?;
    let target = options
        .get("--target")
        .and_then(|v| v.parse::<SocketAddr>().ok())
        .ok_or("--target ADDR is required")?;
    let target_pub = options
        .get("--target-pub")
        .and_then(|v| hex::decode::<32>(v.trim()))
        .ok_or("--target-pub HEX (64 hex characters) is required")?;
    let identity =
        read_seed_file(path.as_ref()).map_err(|e| format!("cannot read seed {path}: {e}"))?;
    let cfg = Config {
        identity_difficulty: difficulty,
        ..Config::default()
    };
    let bind: SocketAddr = ([127, 0, 0, 1], 0).into();
    let h = spawn(identity, cfg, bind, Quiet).map_err(|e| e.to_string())?;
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
