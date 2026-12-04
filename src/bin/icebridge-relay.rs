//! `icebridge-relay`: run an IceBridge node, or mine a proof-of-work identity.
//!
//! ```text
//! icebridge-relay mine --bits 20 --out identity.seed
//! icebridge-relay run --seed identity.seed --bind 0.0.0.0:6889 [--relay-profile]
//! ```
//!
//! The identity file holds the 32-byte Ed25519 seed as 64 hex characters. `run` prints
//! `READY <public key hex> <port>` on stdout once the socket is bound, then logs one line per
//! delivered message to stderr and runs until stdin closes.

use icebridge::identity::Identity;
use icebridge::miner::mine;
use icebridge::node::{AckPolicy, Config};
use icebridge::runtime::{spawn, App};
use std::io::Read;
use std::net::SocketAddr;
use std::process::ExitCode;

/// Hex-encode bytes.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decode a 64-character hex seed.
fn unhex_seed(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Logs deliveries to stderr.
struct Logger;

impl App for Logger {
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        eprintln!("message from {} ({} bytes)", hex(source), payload.len());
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("mine") => {
            let bits: u32 = flag(&args, "--bits")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            let Some(out) = flag(&args, "--out") else {
                eprintln!("usage: icebridge-relay mine --bits N --out FILE");
                return ExitCode::from(2);
            };
            let mut start = [0u8; 32];
            if getrandom::fill(&mut start).is_err() {
                eprintln!("no OS randomness");
                return ExitCode::FAILURE;
            }
            let threads = std::thread::available_parallelism().map_or(1, usize::from);
            match mine(bits, threads, &start) {
                Some(seed) => match std::fs::write(&out, format!("{}\n", hex(&seed))) {
                    Ok(()) => {
                        println!("{}", hex(Identity::from_seed(&seed).public()));
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("cannot write {out}: {e}");
                        ExitCode::FAILURE
                    }
                },
                None => ExitCode::FAILURE,
            }
        }
        Some("run") => {
            let Some(seed) = flag(&args, "--seed")
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|t| unhex_seed(&t))
            else {
                eprintln!("usage: icebridge-relay run --seed FILE [--bind ADDR] [--difficulty N]");
                return ExitCode::from(2);
            };
            let bind: SocketAddr = flag(&args, "--bind")
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 6889)));
            let mut cfg = Config {
                identity_difficulty: flag(&args, "--difficulty")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(20),
                ..Config::default()
            };
            if args.iter().any(|a| a == "--relay-profile") {
                // A relay that carries traffic: batched cumulative acknowledgements, a global
                // packet budget far above the Java node's 2000 per second, more sessions.
                cfg.ack_policy = AckPolicy::Delayed {
                    every: 8,
                    max_delay_ms: 5,
                };
                cfg.batch_verify = true;
                cfg.packet_rate_global = 500_000.0;
                cfg.max_sessions = 4096;
            }
            let id = Identity::from_seed(&seed);
            match spawn(id, cfg, bind, Logger) {
                Ok(h) => {
                    println!("READY {} {}", hex(h.public()), h.local_addr().port());
                    // Run until stdin closes (a supervisor or a test harness owns the process).
                    let mut sink = Vec::new();
                    let _ = std::io::stdin().read_to_end(&mut sink);
                    h.shutdown();
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("cannot start: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: icebridge-relay mine|run ...");
            ExitCode::from(2)
        }
    }
}
