//! The node's control surface: a small HTTP/JSON API on loopback that applications use to talk to
//! a running node, compatible with the one FrostWire's Java IceBridge daemon serves
//! (`ControlServer`, `ControlHandler`), so the Java client works against either.
//!
//! Every endpoint but `GET /health` needs a bearer token in the `X-IceBridge-Token` header
//! ([`tokens`]). Public keys and payloads travel as URL-safe base64 without padding. A reply is
//! `{"ok":true,"data":...}` or `{"ok":false,"error":"..."}`: status 200 for success, 400 for a
//! refused request, 401 without a valid token, 413 for a body over 64 KiB.
//!
//! | Endpoint | Does |
//! |---|---|
//! | `GET /health` | `"ok"`, no token needed |
//! | `POST /register` | a signed registration of a peer or client (proof of work, clock within a minute) |
//! | `POST /route` | add a peer's address to the registry (`ifAbsent` keeps a known one) |
//! | `POST /probe` | start or poll an identity handshake with `host:port` (`none`, `pending`, `established`) |
//! | `GET /lookup?count=&forwarders=` | up to 100 registry peers, in random order |
//! | `POST /send` | queue an application payload (`targetPub`, `payload`, `protocolId`) for a peer |
//! | `GET /poll?count=&pub=&waitMs=` | take shared or consumer messages, waiting up to 25 seconds over HTTP |
//! | `POST /consumer` | register or remove a client that polls with its own `pub` |
//! | `GET /metrics` | counters (the Java field names; those this node does not measure are 0) |
//! | `GET /events` | recent events, newest first |
//! | `GET /catalog`, `GET /torrent` | validated, then refused: no fetcher is attached, as in the Java daemon |
//!
//! The API is built on a [`Backend`] (what the node can do) so it can be tested without sockets;
//! [`runtime_backend::RuntimeBackend`] drives a running [`crate::runtime::Handle`], and [`http`]
//! serves an [`Api`] over TCP.
//!
//! ```
//! use icebridge::control::{Api, Backend, BackendStatus};
//! use icebridge::control::tokens::Tokens;
//! use icebridge::control::queue::InboundQueue;
//! use icebridge::node::ProbeState;
//! use icebridge::registry::PeerRecord;
//! use std::net::SocketAddr;
//! use std::sync::Arc;
//!
//! struct Nothing;
//! impl Backend for Nothing {
//!     fn register(&self, _: PeerRecord) -> bool { true }
//!     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
//!     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
//!     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
//!     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
//!     fn status(&self) -> BackendStatus { BackendStatus::default() }
//! }
//! let tokens = Arc::new(Tokens::in_memory());
//! tokens.add_runtime_token("t")?;
//! let api = Api::new(Nothing, tokens, Arc::new(InboundQueue::new()), 0);
//! let (status, body) = api.handle("GET", "/health", None, b"");
//! assert_eq!((status, body.as_str()), (200, r#"{"ok":true,"data":"ok"}"#));
//! # Ok::<(), &'static str>(())
//! ```

mod events;
pub mod http;
pub mod queue;
pub mod runtime_backend;
pub mod tokens;

use crate::b64::{decode_url, encode_url};
use crate::json::{parse, Value};
use crate::node::ProbeState;
use crate::registry::{PeerRecord, Role};
use crate::wire::mesh;
use queue::InboundQueue;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokens::Tokens;

/// Largest request body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Peers returned by `/lookup` when no count is given.
pub const DEFAULT_LOOKUP_COUNT: i64 = 10;
/// Messages returned by `/poll` when no count is given.
pub const DEFAULT_POLL_COUNT: i64 = 64;

/// What the node can do for the API.
///
/// ```
/// use icebridge::control::{Api, Backend, BackendStatus};
/// use icebridge::control::{queue::InboundQueue, tokens::Tokens};
/// use icebridge::{node::ProbeState, registry::PeerRecord};
/// use std::{net::SocketAddr, sync::Arc};
/// struct B;
/// impl Backend for B {
///     fn register(&self, _: PeerRecord) -> bool { true }
///     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
///     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
///     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
///     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
///     fn status(&self) -> BackendStatus { BackendStatus::default() }
/// }
/// let backend = B;
/// assert!(backend.register(PeerRecord::new([1; 32], "h".into(), 1, icebridge::registry::Role::Both, 0, None)));
/// assert_eq!(backend.status().registry_size, 0);
/// ```
pub trait Backend: Send + Sync + 'static {
    /// Add or refresh a peer in the registry. False when rate limited or the table is full.
    fn register(&self, record: PeerRecord) -> bool;

    /// A peer in the registry.
    fn lookup(&self, public: [u8; 32]) -> Option<PeerRecord>;

    /// Up to `count` registry peers in random order (only forwarders when asked).
    fn peers(&self, count: usize, forwarders_only: bool) -> Vec<PeerRecord>;

    /// Start (or, with `cancel`, drop) an identity handshake with `address`; the state so far.
    fn probe(&self, address: SocketAddr, cancel: bool) -> ProbeState;

    /// Queue `wire` (an IBP1 envelope) for the peer. False when it cannot be routed or queued.
    fn send(&self, target: [u8; 32], wire: Vec<u8>) -> bool;

    /// Counters and sizes.
    fn status(&self) -> BackendStatus;
}

/// What `/metrics` reports from the node.
///
/// ```
/// use icebridge::control::BackendStatus;
/// let s = BackendStatus { rudp_port: 6889, ..BackendStatus::default() };
/// assert_eq!(s.rudp_port, 6889);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendStatus {
    /// The UDP port of the node.
    pub rudp_port: u16,
    /// Datagrams received and sent.
    pub packets_in: u64,
    /// Datagrams sent.
    pub packets_out: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// HELLOs refused.
    pub hello_rejected: u64,
    /// Peers in the registry.
    pub registry_size: usize,
}

/// The API.
///
/// ```
/// use icebridge::control::{Api, Backend, BackendStatus};
/// use icebridge::control::{queue::InboundQueue, tokens::Tokens};
/// use icebridge::{node::ProbeState, registry::PeerRecord};
/// use std::{net::SocketAddr, sync::Arc};
/// struct B;
/// impl Backend for B {
///     fn register(&self, _: PeerRecord) -> bool { true }
///     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
///     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
///     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
///     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
///     fn status(&self) -> BackendStatus { BackendStatus::default() }
/// }
/// let api: Api<B> = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 0);
/// assert_eq!(api.handle("GET", "/health", None, b"").0, 200);
/// ```
pub struct Api<B: Backend> {
    /// The node.
    backend: B,
    /// Bearer tokens.
    tokens: Arc<Tokens>,
    /// Messages for local clients.
    queue: Arc<InboundQueue>,
    /// Leading zero bits of `SHA-1(key)` a registering identity needs.
    difficulty: u32,
    /// Recent operations, shared by all HTTP connections.
    events: events::Log,
    /// Requests handled.
    requests: AtomicU64,
    /// Requests that failed with a server error.
    errors: AtomicU64,
    /// Registrations accepted.
    registrations: AtomicU64,
    /// Lookups served.
    lookups: AtomicU64,
}

/// The JSON of `{"ok":false,"error":...}`.
fn error_json(message: &str) -> String {
    Value::Obj(vec![
        ("ok".into(), Value::Bool(false)),
        ("error".into(), Value::Str(message.into())),
    ])
    .to_json()
}

/// The JSON of `{"ok":true,"data":...}`.
fn success_json(data: Value) -> String {
    Value::Obj(vec![
        ("ok".into(), Value::Bool(true)),
        ("data".into(), data),
    ])
    .to_json()
}

/// Netty rejects incomplete and non-hexadecimal URI escapes.
fn malformed(text: &str) -> bool {
    text.match_indices('%').any(|(i, _)| {
        !text
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

/// Mirror the URL decoder diagnostics returned by ControlHandler.
fn base64_error(text: &str) -> Outcome {
    let reason = if text.len() == 1 {
        "Input byte[] should at least have 2 bytes for base64 bytes".into()
    } else if let Some(b) = text
        .bytes()
        .find(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'-' | b'_' | b'='))
    {
        format!("Illegal base64 character {b:x}")
    } else if text.contains('=') {
        "Input byte array has wrong 4-byte ending unit".into()
    } else {
        "Last unit does not have enough valid bits".into()
    };
    Outcome::Refused(format!("invalid base64: {reason}"))
}

/// A request parameter (the first value), percent-decoded.
fn param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(k) == name).then(|| percent_decode(v))
    })
}

/// How many times a parameter appears.
fn param_count(query: &str, name: &str) -> usize {
    query
        .split('&')
        .filter(|pair| percent_decode(pair.split_once('=').map_or(*pair, |(k, _)| k)) == name)
        .count()
}

/// Decode `%XX` escapes and `+` as a space; malformed escapes stay as they are.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) =>
            {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The role named by a JSON string; `None` when absent or not one of the three names.
fn role_of(v: Option<&Value>) -> Option<Role> {
    match v?.as_str()? {
        "FORWARDER" => Some(Role::Forwarder),
        "CLIENT" => Some(Role::Client),
        "BOTH" => Some(Role::Both),
        _ => None,
    }
}

/// The wire name of a role.
fn role_name(role: Role) -> &'static str {
    match role {
        Role::Forwarder => "FORWARDER",
        Role::Client => "CLIENT",
        Role::Both => "BOTH",
    }
}

/// A number member the way Gson reads an `int` or `long` field: a number, or a string holding
/// one. `None` when absent (the field keeps its default) and `Err` when it is something else.
fn number_field(body: &Value, key: &str) -> Result<Option<i64>, ()> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::Str(s)) => s.trim().parse::<i64>().map(Some).map_err(|_| ()),
        Some(v) => v.as_i64_lossy().map(Some).ok_or(()),
    }
}

/// A string member; `Err` when present and not a string.
fn string_field<'a>(body: &'a Value, key: &str) -> Result<Option<&'a str>, ()> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// The outcome of a handler: the JSON and whether it succeeded, or a server error.
enum Outcome {
    /// `{"ok":true,...}`.
    Ok(Value),
    /// `{"ok":false,"error":...}` with status 400.
    Refused(String),
    /// A bug or an unexpected state: status 500.
    Internal,
}

impl<B: Backend> Api<B> {
    /// An API over `backend`. `difficulty` is the proof of work a `/register`ing identity needs.
    ///
    /// ```
    /// use icebridge::control::{Api, Backend, BackendStatus};
    /// use icebridge::control::{queue::InboundQueue, tokens::Tokens};
    /// use icebridge::{node::ProbeState, registry::PeerRecord};
    /// use std::{net::SocketAddr, sync::Arc};
    /// struct B;
    /// impl Backend for B {
    ///     fn register(&self, _: PeerRecord) -> bool { true }
    ///     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
    ///     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
    ///     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
    ///     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
    ///     fn status(&self) -> BackendStatus { BackendStatus::default() }
    /// }
    /// let api = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 20);
    /// assert_eq!(api.handle("GET", "/metrics", None, b"").0, 401); // no token configured
    /// ```
    pub fn new(backend: B, tokens: Arc<Tokens>, queue: Arc<InboundQueue>, difficulty: u32) -> Self {
        Self {
            backend,
            tokens,
            queue,
            difficulty,
            events: events::Log::default(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            registrations: AtomicU64::new(0),
            lookups: AtomicU64::new(0),
        }
    }

    /// Handle one request: `method`, the request target (path and query), the token header and the
    /// body. Returns the HTTP status and the JSON text. Direct calls to `/poll` always
    /// return immediately, even with `waitMs`.
    ///
    /// ```
    /// use icebridge::control::{Api, Backend, BackendStatus};
    /// use icebridge::control::{queue::InboundQueue, tokens::Tokens};
    /// use icebridge::{node::ProbeState, registry::PeerRecord};
    /// use std::{net::SocketAddr, sync::Arc};
    /// struct B;
    /// impl Backend for B {
    ///     fn register(&self, _: PeerRecord) -> bool { true }
    ///     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
    ///     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
    ///     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
    ///     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
    ///     fn status(&self) -> BackendStatus { BackendStatus::default() }
    /// }
    /// let tokens = Arc::new(Tokens::in_memory());
    /// tokens.add_runtime_token("t").unwrap();
    /// let api = Api::new(B, tokens, Arc::new(InboundQueue::new()), 0);
    /// let (status, body) = api.handle("GET", "/lookup?count=5", Some("t"), b"");
    /// assert_eq!((status, body.as_str()), (200, r#"{"ok":true,"data":[]}"#));
    /// assert_eq!(api.handle("GET", "/lookup", Some("nope"), b"").0, 401);
    /// assert_eq!(api.handle("GET", "/nothing", Some("t"), b"").0, 400);
    /// ```
    pub fn handle(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> (u16, String) {
        self.handle_request(method, target, token, body, None)
    }

    /// Match the handler order even when HTTP refuses a body without reading it.
    fn authorize(
        &self,
        target: &str,
        token: Option<&str>,
        size: usize,
    ) -> Result<String, (u16, String)> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let path = target.split_once('?').map_or(target, |(p, _)| p);
        if malformed(path) {
            return Err((400, error_json("malformed request path")));
        }
        let path = percent_decode(path);
        if path != "/health" && !token.is_some_and(|t| self.tokens.is_valid(t)) {
            return Err((401, error_json("unauthorized")));
        }
        if size > MAX_BODY_BYTES {
            return Err((413, error_json("request body too large")));
        }
        Ok(path)
    }

    /// Only HTTP supplies a liveness check and can wait for messages.
    fn handle_request(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        body: &[u8],
        live: Option<&dyn Fn() -> bool>,
    ) -> (u16, String) {
        let path = match self.authorize(target, token, body.len()) {
            Ok(p) => p,
            Err(reply) => return reply,
        };
        let query = target.split_once('?').map_or("", |(_, q)| q);
        if method == "GET"
            && matches!(
                path.as_str(),
                "/events" | "/lookup" | "/poll" | "/catalog" | "/torrent"
            )
            && malformed(query)
        {
            return (400, error_json("invalid request"));
        }
        let outcome = match (method, path.as_str()) {
            ("GET", "/health") => Outcome::Ok(Value::Str("ok".into())),
            ("POST", "/register") => self.register(body),
            ("POST", "/consumer") => self.consumer(body),
            ("POST", "/route") => self.route(body),
            ("POST", "/probe") => self.probe(body),
            ("GET", "/lookup") => self.lookup(query),
            ("POST", "/send") => self.send(body),
            ("GET", "/poll") => self.poll(query, live),
            ("GET", "/metrics") => self.metrics(),
            ("GET", "/events") => Outcome::Ok(self.events.query(query)),
            ("GET", "/catalog") => {
                Self::fetch_unavailable(query, "pub", "catalog fetch not available")
            }
            ("GET", "/torrent") => Self::torrent(query),
            _ => Outcome::Refused(format!("unknown endpoint: {method} {path}")),
        };
        match outcome {
            Outcome::Ok(data) => (200, success_json(data)),
            Outcome::Refused(message) => {
                self.events.failure(false);
                (400, error_json(&message))
            }
            Outcome::Internal => {
                self.events.failure(true);
                self.errors.fetch_add(1, Ordering::Relaxed);
                (500, error_json("internal error"))
            }
        }
    }

    /// The JSON body of a request: `Ok(None)` for an empty one, `Err` for malformed JSON or a body
    /// that is not an object.
    fn body_object(body: &[u8]) -> Result<Option<Value>, ()> {
        let text = String::from_utf8_lossy(body);
        let text = text.trim_matches(|c: char| c <= ' ');
        if text.is_empty() {
            return Ok(None);
        }
        match parse(text.as_bytes()) {
            Some(Value::Null) => Ok(None),
            Some(v @ Value::Obj(_)) => Ok(Some(v)),
            _ => Err(()),
        }
    }

    /// `POST /register`.
    fn register(&self, body: &[u8]) -> Outcome {
        let invalid = || Outcome::Refused("invalid request".into());
        let Ok(parsed) = Self::body_object(body) else {
            return invalid();
        };
        let Some(req) = parsed else {
            return Outcome::Refused("missing request body".into());
        };
        let (Ok(pub_s), Ok(host), Ok(sig_s), Ok(version), Ok(port), Ok(ts)) = (
            string_field(&req, "pub"),
            string_field(&req, "host"),
            string_field(&req, "signature"),
            string_field(&req, "icebridgeVersion"),
            number_field(&req, "rudpPort"),
            number_field(&req, "timestamp"),
        ) else {
            return invalid();
        };
        let (Some(pub_s), Some(sig_s)) = (pub_s, sig_s) else {
            return Outcome::Refused("pub and signature are required".into());
        };
        let Some(raw_pub) = decode_url(pub_s) else {
            return base64_error(pub_s);
        };
        let Some(raw_sig) = decode_url(sig_s) else {
            return base64_error(sig_s);
        };
        let Ok(public) = <[u8; 32]>::try_from(raw_pub.as_slice()) else {
            return Outcome::Refused("pub must be 32 bytes".into());
        };
        let Ok(signature) = <[u8; 64]>::try_from(raw_sig.as_slice()) else {
            return Outcome::Refused("signature must be 64 bytes".into());
        };
        let role = role_of(req.get("role"));
        // The Java handler dereferences the host while building the signed text.
        let Some(host) = host else {
            return Outcome::Internal;
        };
        let port = port.unwrap_or(0);
        let timestamp = ts.unwrap_or(0);
        let mut canonical = format!(
            "{}:{pub_s}|{}:{host}|{port}|{}|{timestamp}",
            super::app::utf16_len(pub_s),
            super::app::utf16_len(host),
            role.map_or("null", role_name)
        );
        if let Some(v) = version
            .map(|v| v.trim_matches(|c: char| c <= ' '))
            .filter(|v| !v.is_empty())
        {
            canonical.push_str(&format!("|{}:{v}", super::app::utf16_len(v)));
        }
        let verified = crate::identity::PeerKey::new(&public)
            .is_some_and(|k| k.verify(canonical.as_bytes(), &signature));
        if !verified {
            return Outcome::Refused("invalid signature".into());
        }
        if !super::app::directory::meets_difficulty(&public, self.difficulty) {
            return Outcome::Refused(format!(
                "identity below the {}-bit proof of work",
                self.difficulty
            ));
        }
        let now = now_sec();
        if timestamp < now - 60 || timestamp > now + 60 {
            return Outcome::Refused("timestamp skew too large".into());
        }
        let Ok(rudp_port) = u16::try_from(port) else {
            return Outcome::Refused("rate limited or at capacity".into());
        };
        let record = PeerRecord::new(
            public,
            host.to_string(),
            rudp_port,
            role.unwrap_or(Role::Client),
            u64::try_from(now_ms()).unwrap_or(0),
            version.map(str::to_string),
        );
        if self.backend.register(record) {
            self.registrations.fetch_add(1, Ordering::Relaxed);
            self.events.info("REGISTRY", &public, "Peer registered");
            Outcome::Ok(Value::Str("registered".into()))
        } else {
            Outcome::Refused("rate limited or at capacity".into())
        }
    }

    /// `POST /consumer`.
    fn consumer(&self, body: &[u8]) -> Outcome {
        let Ok(parsed) = Self::body_object(body) else {
            return Outcome::Refused("invalid request".into());
        };
        let enabled = parsed
            .as_ref()
            .and_then(|r| r.get("enabled"))
            .and_then(Value::as_bool);
        let public = parsed
            .as_ref()
            .and_then(|r| r.get("pub"))
            .and_then(Value::as_str);
        let (Some(public), Some(enabled)) = (public, enabled) else {
            return Outcome::Refused("pub and enabled required".into());
        };
        let Some(raw) = decode_url(public) else {
            return Outcome::Refused("invalid pub".into());
        };
        let Ok(key) = <[u8; 32]>::try_from(raw.as_slice()) else {
            return Outcome::Refused("invalid identity, capacity, or pending work".into());
        };
        let accepted = if enabled {
            self.queue.register_consumer(&key)
        } else {
            self.queue.unregister_consumer(&key)
        };
        if accepted {
            self.events.info(
                "PEER",
                &key,
                if enabled {
                    "Consumer enabled"
                } else {
                    "Consumer disabled"
                },
            );
            Outcome::Ok(Value::Str("consumer updated".into()))
        } else {
            Outcome::Refused("invalid identity, capacity, or pending work".into())
        }
    }

    /// `POST /route`.
    fn route(&self, body: &[u8]) -> Outcome {
        let Ok(parsed) = Self::body_object(body) else {
            return Outcome::Refused("invalid request".into());
        };
        let Some(req) = parsed else {
            return Outcome::Refused("pub and host are required".into());
        };
        let (Ok(public), Ok(host), Ok(port)) = (
            string_field(&req, "pub"),
            string_field(&req, "host"),
            number_field(&req, "rudpPort"),
        ) else {
            return Outcome::Refused("invalid request".into());
        };
        let (Some(public), Some(host)) = (public, host) else {
            return Outcome::Refused("pub and host are required".into());
        };
        let Some(raw) = decode_url(public) else {
            return base64_error(public);
        };
        let Ok(key) = <[u8; 32]>::try_from(raw.as_slice()) else {
            return Outcome::Refused("pub must be 32 bytes".into());
        };
        let port = port.unwrap_or(0);
        let Some(rudp_port) = u16::try_from(port).ok().filter(|p| *p > 0) else {
            return Outcome::Refused("rudpPort must be in [1, 65535]".into());
        };
        let if_absent = req
            .get("ifAbsent")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if if_absent && self.backend.lookup(key).is_some() {
            return Outcome::Ok(Value::Str("known".into()));
        }
        let record = PeerRecord::new(
            key,
            host.to_string(),
            rudp_port,
            role_of(req.get("role")).unwrap_or(Role::Both),
            u64::try_from(now_ms()).unwrap_or(0),
            None,
        );
        if self.backend.register(record) {
            self.registrations.fetch_add(1, Ordering::Relaxed);
            self.events.info("REGISTRY", &key, "Route added");
            Outcome::Ok(Value::Str("routed".into()))
        } else {
            Outcome::Refused("rate limited or at capacity".into())
        }
    }

    /// `POST /probe`.
    fn probe(&self, body: &[u8]) -> Outcome {
        let Ok(parsed) = Self::body_object(body) else {
            return Outcome::Refused("invalid request".into());
        };
        let host = parsed
            .as_ref()
            .and_then(|r| r.get("host"))
            .and_then(Value::as_str);
        let Some(host) = host.filter(|h| !h.is_empty()) else {
            return Outcome::Refused("host is required".into());
        };
        let port = match parsed.as_ref().map(|r| number_field(r, "port")) {
            Some(Err(())) => return Outcome::Refused("invalid request".into()),
            Some(Ok(Some(port))) => port,
            _ => 0,
        };
        let Some(port) = u16::try_from(port).ok().filter(|p| *p > 0) else {
            return Outcome::Refused("port must be in [1, 65535]".into());
        };
        let cancel = parsed
            .as_ref()
            .and_then(|r| r.get("cancel"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let Some(address) = (host, port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
        else {
            return Outcome::Ok(Value::Obj(vec![(
                "state".into(),
                Value::Str("none".into()),
            )]));
        };
        let (state, public) = match self.backend.probe(address, cancel) {
            ProbeState::None => ("none", None),
            ProbeState::Pending => ("pending", None),
            ProbeState::Established(k) => ("established", Some(k)),
        };
        let mut data = vec![("state".to_string(), Value::Str(state.into()))];
        if let Some(k) = public {
            data.push(("pub".into(), Value::Str(encode_url(&k))));
        }
        Outcome::Ok(Value::Obj(data))
    }

    /// `GET /lookup`.
    fn lookup(&self, query: &str) -> Outcome {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let count = param(query, "count")
            .and_then(|c| c.parse::<i32>().ok().map(i64::from))
            .unwrap_or(DEFAULT_LOOKUP_COUNT);
        let forwarders =
            param(query, "forwarders").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let peers = self.backend.peers(count.clamp(1, 100) as usize, forwarders);
        Outcome::Ok(Value::Arr(
            peers
                .iter()
                .map(|p| {
                    let mut m = vec![
                        ("pub".to_string(), Value::Str(encode_url(&p.public))),
                        ("host".into(), Value::Str(p.host.clone())),
                        ("rudpPort".into(), Value::Int(i64::from(p.rudp_port))),
                        ("role".into(), Value::Str(role_name(p.role).into())),
                        (
                            "lastSeenMs".into(),
                            Value::Int(i64::try_from(p.last_seen_ms).unwrap_or(i64::MAX)),
                        ),
                    ];
                    m.push(("icebridgeVersion".into(), Value::Str(p.version.clone())));
                    Value::Obj(m)
                })
                .collect(),
        ))
    }

    /// `POST /send`.
    fn send(&self, body: &[u8]) -> Outcome {
        let Ok(parsed) = Self::body_object(body) else {
            return Outcome::Refused("invalid request".into());
        };
        let target = parsed
            .as_ref()
            .and_then(|r| r.get("targetPub"))
            .and_then(Value::as_str);
        let payload = parsed
            .as_ref()
            .and_then(|r| r.get("payload"))
            .and_then(Value::as_str);
        let (Some(target), Some(payload)) = (target, payload) else {
            return Outcome::Refused("targetPub and payload are required".into());
        };
        let Some(target) = decode_url(target) else {
            return base64_error(target);
        };
        let Some(payload) = decode_url(payload) else {
            return base64_error(payload);
        };
        let Ok(target) = <[u8; 32]>::try_from(target.as_slice()) else {
            return Outcome::Refused("targetPub must be 32 bytes".into());
        };
        if payload.is_empty() {
            return Outcome::Refused("payload must not be empty".into());
        }
        let protocol = match parsed.as_ref().and_then(|r| r.get("protocolId")) {
            None => i64::from(mesh::SEARCH),
            Some(v) => match v.as_i64_lossy() {
                Some(0) => i64::from(mesh::SEARCH),
                Some(id) => id,
                None => return Outcome::Refused("invalid request".into()),
            },
        };
        let Ok(protocol) = u16::try_from(protocol) else {
            return Outcome::Refused("invalid envelope: protocolId out of u16 range".into());
        };
        let mut wire = vec![0u8; mesh::HEADER_LENGTH + payload.len()];
        let Ok(n) = mesh::encode(&mut wire, protocol, &payload) else {
            return Outcome::Refused("invalid envelope".into());
        };
        wire.truncate(n);
        if self.backend.send(target, wire) {
            self.events.info("RELAY", &target, "Message queued");
            Outcome::Ok(Value::Str("queued".into()))
        } else {
            Outcome::Refused("target queue full or no route".into())
        }
    }

    /// `GET /poll`.
    fn poll(&self, query: &str, live: Option<&dyn Fn() -> bool>) -> Outcome {
        let count = param(query, "count")
            .and_then(|c| c.parse::<i32>().ok().map(i64::from))
            .unwrap_or(DEFAULT_POLL_COUNT);
        let max = count.clamp(1, 256) as usize;
        let target = if param_count(query, "pub") == 0 {
            None
        } else {
            let one = param_count(query, "pub") == 1;
            let key = param(query, "pub")
                .filter(|p| one && !p.is_empty())
                .and_then(|p| decode_url(&p))
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
            match key {
                Some(k) => Some(k),
                None => return Outcome::Refused("invalid pub".into()),
            }
        };
        let wait_ms = param(query, "waitMs")
            .and_then(|v| v.parse::<i64>().ok().and_then(|n| u64::try_from(n).ok()))
            .unwrap_or(0)
            .min(25_000);
        let messages = match live {
            Some(live) => {
                self.queue
                    .poll_wait(target, max, std::time::Duration::from_millis(wait_ms), live)
            }
            None => self.queue.poll(target.as_ref(), max),
        };
        Outcome::Ok(Value::Arr(
            messages
                .iter()
                .map(|m| {
                    Value::Obj(vec![
                        // A locally routed send has no rUDP sender. The core uses a zero key.
                        (
                            "sourcePub".into(),
                            Value::Str(if m.source == [0; 32] {
                                String::new()
                            } else {
                                encode_url(&m.source)
                            }),
                        ),
                        ("payload".into(), Value::Str(encode_url(&m.payload))),
                        ("receivedMs".into(), Value::Int(m.received_ms)),
                        ("protocolId".into(), Value::Int(i64::from(m.protocol_id))),
                    ])
                })
                .collect(),
        ))
    }

    /// `GET /metrics`.
    fn metrics(&self) -> Outcome {
        let s = self.backend.status();
        let int = |n: u64| Value::Int(i64::try_from(n).unwrap_or(i64::MAX));
        Outcome::Ok(Value::Obj(vec![
            ("rudpPort".into(), Value::Int(i64::from(s.rudp_port))),
            ("rudpPacketsIn".into(), int(s.packets_in)),
            ("rudpPacketsOut".into(), int(s.packets_out)),
            ("rudpBytesIn".into(), int(s.bytes_in)),
            ("rudpBytesOut".into(), int(s.bytes_out)),
            (
                "controlRequests".into(),
                int(self.requests.load(Ordering::Relaxed)),
            ),
            (
                "controlErrors".into(),
                int(self.errors.load(Ordering::Relaxed)),
            ),
            ("helloRejected".into(), int(s.hello_rejected)),
            ("relayRateLimited".into(), Value::Int(0)),
            ("searchRateLimited".into(), Value::Int(0)),
            ("powRejected".into(), Value::Int(0)),
            ("spamMarkedDropped".into(), Value::Int(0)),
            (
                "registrySize".into(),
                Value::Int(i64::try_from(s.registry_size).unwrap_or(i64::MAX)),
            ),
            (
                "registrations".into(),
                int(self.registrations.load(Ordering::Relaxed)),
            ),
            ("lookups".into(), int(self.lookups.load(Ordering::Relaxed))),
            ("evicted".into(), Value::Int(0)),
            ("transportPollRuns".into(), Value::Int(0)),
            ("transportPollErrors".into(), Value::Int(0)),
            ("transportPollDrainBatches".into(), Value::Int(0)),
            ("transportMessagesDrained".into(), Value::Int(0)),
            ("requestWorkQueueDepth".into(), Value::Int(0)),
            ("requestWorkRejected".into(), Value::Int(0)),
            ("verifyFailures".into(), Value::Int(0)),
        ]))
    }

    /// `GET /catalog` and the check shared with `/torrent`: the key parameter must be a 32-byte
    /// URL-safe base64 string, then the fetch is refused (no fetcher is attached).
    fn fetch_unavailable(query: &str, key: &str, unavailable: &str) -> Outcome {
        let valid = param(query, key)
            .filter(|p| !p.is_empty())
            .and_then(|p| decode_url(&p))
            .is_some_and(|b| b.len() == 32);
        if !valid {
            return Outcome::Refused("invalid pub".into());
        }
        Outcome::Refused(unavailable.into())
    }

    /// `GET /torrent`.
    fn torrent(query: &str) -> Outcome {
        let ih = param(query, "ih").unwrap_or_default();
        if ih.len() != 40 || !ih.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Outcome::Refused("invalid ih".into());
        }
        Self::fetch_unavailable(query, "pub", "torrent fetch not available")
    }
}

/// Unix seconds now.
fn now_sec() -> i64 {
    now_ms() / 1000
}

/// Unix milliseconds now.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
