//! `icebridge-relay`: run an IceBridge node, or mine a proof-of-work identity.
//!
//! ```text
//! icebridge-relay mine --bits 20 --out identity.seed
//! icebridge-relay run --seed identity.seed --bind 0.0.0.0:6889 [--relay-profile] [--log-messages] [--ignore-stdin]
//!                     [--control 127.0.0.1:6891 --tokens tokens.txt [--control-public]]
//! ```
//!
//! The identity file holds the 32-byte Ed25519 seed as 64 hex characters. `run` prints
//! `READY <public key hex> <port>` on stdout once the socket is bound, then runs until stdin closes.
//! With `--ignore-stdin` it runs until terminated. Use `--log-messages` to log deliveries to stderr.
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
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

/// How to support development. On stderr only, since programs read stdout.
const SUPPORT: &str = "Support development: https://www.frostwire.com/give";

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

/// The value after `--name`, distinguishing an absent flag (`Ok(None)`) from a flag given without
/// a following value (`Err`).
fn flag_value(args: &[String], name: &str, usage: &'static str) -> Result<Option<String>, Failure> {
    match args.iter().position(|a| a == name) {
        None => Ok(None),
        Some(i) => args
            .get(i + 1)
            .cloned()
            .map(Some)
            .ok_or(Failure::Usage(usage)),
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

/// Create a brand-new file with owner-only permissions (`0o600` on Unix); fails if it exists.
fn open_new_secret(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Check that `path` does not already exist (including as a symlink) and that its parent
/// directory exists, before spending CPU mining.
fn preflight_seed_path(path: &Path) -> Result<(), Failure> {
    let raw = path.to_string_lossy();
    if path.file_name().is_none() || raw.ends_with('/') || raw.ends_with('\\') {
        return Err(Failure::Runtime(format!(
            "cannot write {}: invalid output path",
            path.display()
        )));
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(Failure::Runtime(format!(
            "refusing to overwrite existing file: {}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(Failure::Runtime(format!(
            "cannot write {}: parent directory does not exist",
            path.display()
        )));
    }
    Ok(())
}

/// Write `seed` to a new file at `path` with mode `0o600` (on Unix) without overwriting an
/// existing file and without leaving a partial file behind on failure.
fn write_seed_exclusively(path: &Path, seed: &[u8; 32]) -> std::io::Result<()> {
    let content = format!("{}\n", hex(seed));
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| std::io::Error::other(e.to_string()))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        hex(&nonce)
    ));

    let mut file = open_new_secret(&tmp)?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);

    // `hard_link` atomically publishes the complete 0o600 file and fails with AlreadyExists if
    // `path` (including a symlink) appeared while we were mining.
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        // No hard links here (FAT answers EPERM on Linux, ENOTSUP on macOS): write in place, still
        // only if the file is new, rather than lose the mined key.
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            let mut file = open_new_secret(path)?;
            if let Err(we) = file
                .write_all(content.as_bytes())
                .and_then(|()| file.sync_all())
            {
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(we);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// `mine --bits N --out FILE`: mine an identity and write its seed.
fn mine_command(args: &[String]) -> Result<(), Failure> {
    let bits: u32 = match flag_value(args, "--bits", "--bits needs a non-negative integer")? {
        None => 20,
        Some(v) => v
            .parse()
            .map_err(|_| Failure::Usage("--bits needs a non-negative integer"))?,
    };
    let out = flag_value(
        args,
        "--out",
        "usage: icebridge-relay mine --bits N --out FILE",
    )?
    .ok_or(Failure::Usage(
        "usage: icebridge-relay mine --bits N --out FILE",
    ))?;
    let out_path = Path::new(&out);
    preflight_seed_path(out_path)?;
    let mut start = [0u8; 32];
    getrandom::fill(&mut start).map_err(|e| Failure::Runtime(format!("no OS randomness: {e}")))?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let seed = mine(bits, threads, &start)
        .ok_or_else(|| Failure::Runtime(format!("cannot mine {bits} bits")))?;
    write_seed_exclusively(out_path, &seed)
        .map_err(|e| Failure::Runtime(format!("cannot write {out}: {e}")))?;
    println!("{}", hex(Identity::from_seed(&seed).public()));
    Ok(())
}

/// `run --seed FILE ...`: run a node interactively or as a service.
fn run_command(args: &[String]) -> Result<(), Failure> {
    let seed = flag(args, "--seed")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| unhex_seed(&t))
        .ok_or(Failure::Usage("usage: icebridge-relay run --seed FILE [--bind ADDR] [--difficulty N] [--relay-profile] [--log-messages] [--ignore-stdin] [--control ADDR [--tokens FILE] [--control-public]]"))?;
    let bind: SocketAddr =
        match flag_value(args, "--bind", "--bind needs an address like 0.0.0.0:6889")? {
            None => ([0, 0, 0, 0], 6889).into(),
            Some(v) => v
                .parse()
                .map_err(|_| Failure::Usage("--bind needs an address like 0.0.0.0:6889"))?,
        };
    let difficulty: u32 = match flag_value(
        args,
        "--difficulty",
        "--difficulty needs a non-negative integer",
    )? {
        None => 20,
        Some(v) => v
            .parse()
            .map_err(|_| Failure::Usage("--difficulty needs a non-negative integer"))?,
    };
    let mut cfg = Config {
        identity_difficulty: difficulty,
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
    let control_addr = flag_value(
        args,
        "--control",
        "--control needs an address like 127.0.0.1:6891",
    )?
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
    eprintln!("icebridge-relay {}. {SUPPORT}", env!("CARGO_PKG_VERSION"));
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
    if args.iter().any(|a| a == "--ignore-stdin") {
        // park can wake spuriously. Only process termination stops a service.
        loop {
            std::thread::park();
        }
    }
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
            eprintln!("{text}\n\n{SUPPORT}");
            ExitCode::from(2)
        }
        Err(Failure::Runtime(why)) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
