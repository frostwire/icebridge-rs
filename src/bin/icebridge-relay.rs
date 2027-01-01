//! `icebridge-relay`: run an IceBridge node, or mine a proof-of-work identity.
//!
//! ```text
//! icebridge-relay mine --bits 20 --out identity.seed
//! icebridge-relay run (--seed FILE | --identity-file FILE) [--forward-searches] --bind 0.0.0.0:6889 [--relay-profile] [--log-messages] [--ignore-stdin]
//!                     [--no-dht | --bootstrap] [--control 127.0.0.1:6891 --tokens tokens.txt [--control-public]]
//! ```
//!
//! The seed file holds the 32-byte Ed25519 seed as 64 hex characters. `run` prints
//! `READY <public key hex> <port>` on stdout once the socket is bound, then runs until stdin closes.
//! With `--ignore-stdin` it runs until terminated. Use `--log-messages` to log deliveries to stderr.
//!
//! `--identity-file` reads an existing FrostWire identity.dat. `--forward-searches` serves an
//! empty index and forwards signed searches to known peers.
//!
//! The node announces itself as a relay on the BitTorrent DHT, publishes its signed identity
//! record, looks for other nodes and dials them. What it finds goes to stderr. `--no-dht` turns
//! that off. `--bootstrap` announces it as a first contact for new nodes too: only for a server
//! that anyone can reach.
//!
//! With `--control ADDR` the node also serves the control API of `icebridge::control` (the one
//! FrostWire's Java daemon serves) and keeps received messages for `GET /poll`. The bearer tokens
//! are read from `--tokens FILE` (default `icebridge-tokens.txt`); when the file holds none, one
//! is generated, appended and printed as `TOKEN <hex>`. The API binds loopback only unless
//! `--control-public` says otherwise. `CONTROL <addr>` is printed once it listens.

#[path = "relay/discover.rs"]
mod discover;
#[path = "relay/embedded.rs"]
mod embedded;
#[path = "relay/files.rs"]
mod files;
#[path = "relay/parent.rs"]
mod parent;
#[path = "relay/search.rs"]
mod search;

use icebridge::app::driver::ServiceApp;
use icebridge::control::http::ControlServer;
use icebridge::control::queue::InboundQueue;
use icebridge::control::runtime_backend::{QueueApp, RuntimeBackend};
use icebridge::control::tokens::Tokens;
use icebridge::control::Api;
use icebridge::identity::Identity;

use icebridge::node::{AckPolicy, Config};
use icebridge::runtime::{spawn, App};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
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
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Applications sharing the relay socket.
struct RelayApp {
    /// Log the sender and size of each direct delivery.
    verbose: bool,
    /// Dedicated consumers and the shared poll queue.
    control: Option<QueueApp>,
    /// The optional standalone search service.
    search: Option<ServiceApp<search::Empty>>,
}

impl App for RelayApp {
    fn should_relay(&self, payload: &[u8]) -> bool {
        self.search.is_none() || !icebridge::app::search::is_empty_answer(payload)
    }

    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        if self.verbose {
            eprintln!("message from {} ({} bytes)", hex(source), payload.len());
        }
        if let Some(search) = &mut self.search {
            if search::handles(payload) {
                if let Some(accepted) = self
                    .control
                    .as_ref()
                    .and_then(|app| app.offer_to_consumer(source, payload))
                {
                    return accepted;
                }
                return search.on_message(source, payload);
            }
        }
        self.control
            .as_mut()
            .is_none_or(|app| app.on_message(source, payload))
    }

    fn deliver_local(&mut self, target: &[u8; 32], source: &[u8; 32], payload: &[u8]) -> bool {
        self.control
            .as_mut()
            .is_some_and(|app| app.deliver_local(target, source, payload))
    }

    fn take_outbound(&mut self) -> Vec<([u8; 32], Vec<u8>)> {
        self.search
            .as_mut()
            .map(App::take_outbound)
            .unwrap_or_default()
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

/// Run a node interactively or as a service.
fn run_command(args: &[String]) -> Result<(), Failure> {
    const USAGE: &str = "usage: icebridge-relay run (--seed FILE | --identity-file FILE) [--forward-searches] [--bind ADDR] [--difficulty N] [--relay-profile] [--log-messages] [--ignore-stdin] [--no-dht | --bootstrap] [--control ADDR [--tokens FILE] [--control-public]]";
    let identity = match (
        flag_value(args, "--seed", USAGE)?,
        flag_value(args, "--identity-file", USAGE)?,
    ) {
        (Some(path), None) => std::fs::read_to_string(path)
            .ok()
            .and_then(|t| unhex_seed(&t))
            .map(|seed| Identity::from_seed(&seed))
            .ok_or(Failure::Usage(USAGE))?,
        (None, Some(path)) => files::read_identity(path.as_ref())
            .map_err(|e| Failure::Runtime(format!("cannot load identity: {e}")))?
            .ok_or_else(|| Failure::Runtime("empty identity file".into()))?,
        _ => return Err(Failure::Usage(USAGE)),
    };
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
    serve(Settings {
        identity,
        forward_searches: args.iter().any(|a| a == "--forward-searches"),
        cfg,
        bind,
        control_addr,
        verbose,
        tokens: flag(args, "--tokens")
            .unwrap_or_else(|| "icebridge-tokens.txt".into())
            .into(),
        public: args.iter().any(|a| a == "--control-public"),
        ignore_stdin: args.iter().any(|a| a == "--ignore-stdin"),
        embedded: false,
        shared: true,
        discovery: discover::requested(args)?,
    })
}

/// Validated launch settings shared by both commands.
struct Settings {
    /// Signing identity.
    identity: Identity,
    /// Serve searches with an empty index.
    forward_searches: bool,
    /// Protocol limits.
    cfg: Config,
    /// UDP endpoint.
    bind: SocketAddr,
    /// Optional HTTP listener.
    control_addr: Option<SocketAddr>,
    /// Control credentials.
    tokens: PathBuf,
    /// Allow non-loopback control.
    public: bool,
    /// Log deliveries.
    verbose: bool,
    /// Keep serving after stdin closes.
    ignore_stdin: bool,
    /// Desktop announcement and credential policy.
    embedded: bool,
    /// An application owns unaddressed polls.
    shared: bool,
    /// Meet other nodes on the DHT.
    discovery: Option<discover::Request>,
}

/// Bind the node and control API, announce readiness, then own the service guards.
fn serve(settings: Settings) -> Result<(), Failure> {
    let Settings {
        identity,
        cfg,
        bind,
        control_addr,
        tokens,
        public,
        verbose,
        ignore_stdin,
        embedded,
        shared,
        forward_searches,
        discovery,
    } = settings;
    let queue = Arc::new(InboundQueue::new());
    queue.set_shared_enabled(shared);
    let control =
        control_addr.map(|_| QueueApp::new(Arc::clone(&queue)).with_identity(*identity.public()));
    let difficulty = cfg.identity_difficulty;
    let (search, client) = forward_searches
        .then(|| search::service(identity.clone(), difficulty))
        .transpose()?
        .unzip();
    let app = RelayApp {
        verbose,
        control,
        search,
    };
    let h = Arc::new(
        spawn(identity.clone(), cfg, bind, app)
            .map_err(|e| Failure::Runtime(format!("cannot start: {e}")))?,
    );
    let sync = client
        .map(|client| search::Sync::start(Arc::clone(&h), client))
        .transpose()?;
    if !embedded {
        println!("READY {} {}", hex(h.public()), h.local_addr().port());
    }
    eprintln!("icebridge-relay {}. {SUPPORT}", env!("CARGO_PKG_VERSION"));
    let discovery = discovery
        .map(|request| request.start(Arc::clone(&h), identity))
        .transpose()?;
    let control = match control_addr {
        None => None,
        Some(addr) => {
            let tokens = Arc::new(Tokens::from_file(tokens));
            if tokens.is_empty() {
                if embedded {
                    let mut bytes = [0; 32];
                    getrandom::fill(&mut bytes).map_err(|e| Failure::Runtime(e.to_string()))?;
                    tokens
                        .add_runtime_token(&hex(&bytes))
                        .map_err(|e| Failure::Runtime(e.into()))?;
                } else {
                    let token = tokens
                        .generate_and_add()
                        .map_err(|e| Failure::Runtime(format!("cannot create a token: {e}")))?;
                    println!("TOKEN {token}");
                }
            }
            let api = Api::new(
                RuntimeBackend::new(Arc::clone(&h)),
                tokens,
                queue,
                difficulty,
            );

            let server = ControlServer::start(addr, api, public)
                .map_err(|e| Failure::Runtime(format!("cannot start the control API: {e}")))?;
            if embedded {
                let mut stdout = std::io::stdout().lock();
                writeln!(
                    stdout,
                    "ICEBRIDGE_CONTROL_PORT={}",
                    server.local_addr().port()
                )
                .and_then(|()| stdout.flush())
                .map_err(|e| Failure::Runtime(format!("cannot announce control port: {e}")))?;
            } else {
                println!("CONTROL {}", server.local_addr());
            }
            Some(server)
        }
    };
    // Stop the application workers before shutting down the node.
    let services = (control, discovery, sync);
    if ignore_stdin {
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
    drop(services);
    if let Ok(handle) = Arc::try_unwrap(h) {
        handle.shutdown();
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("mine") => files::mine_command(&args),
        Some("embedded") => embedded::start(&args[1..]),
        Some("run") => run_command(&args),
        _ => Err(Failure::Usage(
            "usage: icebridge-relay mine|run|embedded ...",
        )),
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
