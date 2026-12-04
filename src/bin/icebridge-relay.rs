//! `icebridge-relay`: run an IceBridge node, or mine a proof-of-work identity.
//!
//! ```text
//! icebridge-relay mine --bits 20 --out identity.seed
//! icebridge-relay run --seed identity.seed --bind 0.0.0.0:6889 [--relay-profile] [--log-messages]
//!                     [--control 127.0.0.1:6891 --tokens tokens.txt [--control-public]]
//! ```
//!
//! The identity file holds the 32-byte Ed25519 seed as 64 hex characters. `run` prints
//! `READY <public key hex> <port>` on stdout once the socket is bound, then logs one line per
//! delivered message to stderr and runs until stdin closes.
//!
//! With `--control ADDR` the node also serves the control API of `icebridge::control` (the one
//! FrostWire's Java daemon serves) and keeps received messages for `GET /poll`. The bearer tokens
//! are read from `--tokens FILE` (default `icebridge-tokens.txt`); when the file holds none, one
//! is generated, appended and printed as `TOKEN <hex>`. The API binds loopback only unless
//! `--control-public` says otherwise. `CONTROL <addr>` is printed once it listens.

use icebridge::control::http::ControlServer;
use icebridge::control::queue::InboundQueue;
use icebridge::control::runtime_backend::{QueueApp, RuntimeBackend};
use icebridge::control::tokens::Tokens;
use icebridge::control::Api;
use icebridge::identity::Identity;
use icebridge::miner::mine;
use icebridge::node::{AckPolicy, Config};
use icebridge::runtime::{spawn, App};
use std::io::Read;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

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

/// Accepts every message and drops it: a node with nothing to do with them.
struct AcceptAll;

impl App for AcceptAll {
    fn on_message(&mut self, _source: &[u8; 32], _payload: &[u8]) -> bool {
        true
    }
}

/// Logs each message to stderr when asked, then hands it to the real application.
struct Logger {
    /// Log one line per message.
    verbose: bool,
    /// The application behind it.
    inner: Box<dyn App>,
}

impl App for Logger {
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        if self.verbose {
            eprintln!("message from {} ({} bytes)", hex(source), payload.len());
        }
        self.inner.on_message(source, payload)
    }

    fn deliver_local(&mut self, target: &[u8; 32], source: &[u8; 32], payload: &[u8]) -> bool {
        self.inner.deliver_local(target, source, payload)
    }
}

/// The value after `--name`.
fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Why the program stops.
enum Failure {
    /// Bad command line: exit status 2.
    Usage(&'static str),
    /// The work failed: exit status 1.
    Runtime(String),
}

/// `mine --bits N --out FILE`: mine an identity and write its seed.
fn mine_command(args: &[String]) -> Result<(), Failure> {
    let bits: u32 = flag(args, "--bits")
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let out = flag(args, "--out").ok_or(Failure::Usage(
        "usage: icebridge-relay mine --bits N --out FILE",
    ))?;
    let mut start = [0u8; 32];
    getrandom::fill(&mut start).map_err(|e| Failure::Runtime(format!("no OS randomness: {e}")))?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let seed = mine(bits, threads, &start)
        .ok_or_else(|| Failure::Runtime(format!("cannot mine {bits} bits")))?;
    std::fs::write(&out, format!("{}\n", hex(&seed)))
        .map_err(|e| Failure::Runtime(format!("cannot write {out}: {e}")))?;
    println!("{}", hex(Identity::from_seed(&seed).public()));
    Ok(())
}

/// `run --seed FILE ...`: run a node until stdin closes.
fn run_command(args: &[String]) -> Result<(), Failure> {
    let seed = flag(args, "--seed")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| unhex_seed(&t))
        .ok_or(Failure::Usage("usage: icebridge-relay run --seed FILE [--bind ADDR] [--difficulty N] [--relay-profile] [--log-messages] [--control ADDR --tokens FILE]"))?;
    let bind = flag(args, "--bind")
        .and_then(|v| v.parse::<SocketAddr>().ok())
        .unwrap_or_else(|| ([0, 0, 0, 0], 6889).into());
    let mut cfg = Config {
        identity_difficulty: flag(args, "--difficulty")
            .and_then(|v| v.parse().ok())
            .unwrap_or(20),
        ..Config::default()
    };
    if args.iter().any(|a| a == "--relay-profile") {
        // A relay that carries traffic: batched cumulative acknowledgements and signature
        // verification, a global packet budget far above the Java node's 2000 per second.
        cfg.ack_policy = AckPolicy::Delayed {
            every: 8,
            max_delay_ms: 5,
        };
        cfg.batch_verify = true;
        cfg.packet_rate_global = 500_000.0;
        cfg.max_sessions = 4096;
    }
    let verbose = args.iter().any(|a| a == "--log-messages");
    let control_addr = flag(args, "--control")
        .map(|v| v.parse::<SocketAddr>())
        .transpose()
        .map_err(|_| Failure::Usage("--control needs an address like 127.0.0.1:6891"))?;
    let queue = Arc::new(InboundQueue::new());
    let inner: Box<dyn App> = if control_addr.is_some() {
        Box::new(QueueApp::new(Arc::clone(&queue)))
    } else {
        Box::new(AcceptAll)
    };
    let difficulty = cfg.identity_difficulty;
    let h = Arc::new(
        spawn(
            Identity::from_seed(&seed),
            cfg,
            bind,
            Logger { verbose, inner },
        )
        .map_err(|e| Failure::Runtime(format!("cannot start: {e}")))?,
    );
    println!("READY {} {}", hex(h.public()), h.local_addr().port());
    // The control API lives as long as this guard.
    let _control = match control_addr {
        None => None,
        Some(addr) => {
            let tokens = Arc::new(Tokens::from_file(
                flag(args, "--tokens")
                    .unwrap_or_else(|| "icebridge-tokens.txt".into())
                    .into(),
            ));
            if tokens.is_empty() {
                let token = tokens
                    .generate_and_add()
                    .map_err(|e| Failure::Runtime(format!("cannot create a token: {e}")))?;
                println!("TOKEN {token}");
            }
            let api = Api::new(
                RuntimeBackend::new(Arc::clone(&h)),
                tokens,
                queue,
                difficulty,
            );
            let public = args.iter().any(|a| a == "--control-public");
            let server = ControlServer::start(addr, api, public)
                .map_err(|e| Failure::Runtime(format!("cannot start the control API: {e}")))?;
            println!("CONTROL {}", server.local_addr());
            Some(server)
        }
    };
    // Run until stdin closes (a supervisor or a test harness owns the process).
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    let (m, _) = h.stats();
    eprintln!(
        "packets in {} out {} bytes in {} out {}",
        m.packets_in, m.packets_out, m.bytes_in, m.bytes_out
    );
    drop(_control);
    if let Ok(handle) = Arc::try_unwrap(h) {
        handle.shutdown();
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("mine") => mine_command(&args),
        Some("run") => run_command(&args),
        _ => Err(Failure::Usage("usage: icebridge-relay mine|run ...")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(text)) => {
            eprintln!("{text}");
            ExitCode::from(2)
        }
        Err(Failure::Runtime(why)) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
