//! A minimal HTTP/1.1 server for the control [`Api`]: one thread accepts, one thread
//! per connection serves (at most 64 at once), requests carry `Content-Length` bodies up to 64 KiB
//! and connections are kept alive unless the client asks otherwise. It binds loopback by default
//! and refuses to bind a public address unless told to.
//!
//! ```
//! use icebridge::control::http::ControlServer;
//! use icebridge::control::{Api, Backend, BackendStatus};
//! use icebridge::control::{queue::InboundQueue, tokens::Tokens};
//! use icebridge::{node::ProbeState, registry::PeerRecord};
//! use std::io::{Read, Write};
//! use std::{net::SocketAddr, sync::Arc};
//! struct B;
//! impl Backend for B {
//!     fn register(&self, _: PeerRecord) -> bool { true }
//!     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
//!     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
//!     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
//!     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
//!     fn status(&self) -> BackendStatus { BackendStatus::default() }
//! }
//! let api = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 0);
//! let server = ControlServer::start("127.0.0.1:0".parse()?, api, false)?;
//! let mut s = std::net::TcpStream::connect(server.local_addr())?;
//! s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")?;
//! let mut reply = String::new();
//! s.read_to_string(&mut reply)?;
//! assert!(reply.starts_with("HTTP/1.1 200 OK") && reply.ends_with(r#"{"ok":true,"data":"ok"}"#));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::{Api, Backend, MAX_BODY_BYTES};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Most connections served at once.
pub const MAX_CONNECTIONS: usize = 64;
/// Largest request line plus headers.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Most empty lines tolerated before a request line (RFC 9112 §2.2).
const MAX_LEADING_BLANK_LINES: usize = 1;
/// Wait for a new or unauthenticated connection to send a request.
const DEFAULT_FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// Whole-request deadline (headers and body) once the first byte arrives.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Keep-alive idle wait between requests on an authenticated connection.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Whole-response write deadline.
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Floor applied to non-zero timeouts so sub-millisecond durations never truncate to zero on Unix.
const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);

/// Timeouts enforced on each control connection.
///
/// A fresh or unauthenticated connection gets a short [`Timeouts::first_request`] wait (2 s by
/// default) so silent sockets cannot hold the [`MAX_CONNECTIONS`] slots for long. Once a
/// connection has served an authenticated request, keep-alive waits up to [`Timeouts::idle`]
/// (60 s by default, covering FrostWire's 25 s `/poll`, 1 s `/metrics` and 30 s registry sync).
/// Every request must finish headers and body within [`Timeouts::request`] (5 s) of its first
/// byte, and every reply must finish writing within [`Timeouts::write`] (5 s).
///
/// ```
/// use icebridge::control::http::Timeouts;
/// use std::time::Duration;
/// let t = Timeouts::default();
/// assert!(t.first_request < t.idle);
/// assert_eq!(t.request, Duration::from_secs(5));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Wait for the first byte of a request on a new or unauthenticated connection.
    pub first_request: Duration,
    /// Whole-request deadline (headers and body) from the first byte of a request.
    pub request: Duration,
    /// Keep-alive idle wait between requests on an authenticated connection.
    pub idle: Duration,
    /// Whole-response deadline for writing a reply.
    pub write: Duration,
}

impl Default for Timeouts {
    /// Production defaults: 2 s first-request, 5 s whole-request, 60 s authenticated idle, 5 s
    /// write.
    ///
    /// ```
    /// use icebridge::control::http::Timeouts;
    /// use std::time::Duration;
    /// assert_eq!(Timeouts::default().idle, Duration::from_secs(60));
    /// ```
    fn default() -> Self {
        Self {
            first_request: DEFAULT_FIRST_REQUEST_TIMEOUT,
            request: DEFAULT_REQUEST_TIMEOUT,
            idle: DEFAULT_IDLE_TIMEOUT,
            write: DEFAULT_WRITE_TIMEOUT,
        }
    }
}

impl Timeouts {
    /// Clamp every timeout to at least [`MIN_SOCKET_TIMEOUT`] so socket options never see zero.
    fn normalized(self) -> Self {
        Self {
            first_request: self.first_request.max(MIN_SOCKET_TIMEOUT),
            request: self.request.max(MIN_SOCKET_TIMEOUT),
            idle: self.idle.max(MIN_SOCKET_TIMEOUT),
            write: self.write.max(MIN_SOCKET_TIMEOUT),
        }
    }
}

/// A running control server. Dropping it stops new requests and wakes waiting polls.
///
/// ```
/// use icebridge::control::http::ControlServer;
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
/// let api = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 0);
/// let server: ControlServer = ControlServer::start("127.0.0.1:0".parse()?, api, false)?;
/// assert!(server.local_addr().ip().is_loopback());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ControlServer {
    /// The bound address.
    addr: SocketAddr,
    /// Set to stop.
    stop: Arc<AtomicBool>,
    /// Wake waiting polls even if the accept thread cannot be reached.
    queue: Arc<super::InboundQueue>,
    /// The accept thread.
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
    /// Bind `addr` and serve `api`. A non-loopback address needs `allow_public`: the API can send
    /// messages as this node and read what it receives.
    ///
    /// # Errors
    ///
    /// The address could not be bound, or it is public and `allow_public` is false.
    ///
    /// ```
    /// use icebridge::control::http::ControlServer;
    /// # use icebridge::control::{Api, Backend, BackendStatus};
    /// # use icebridge::control::{queue::InboundQueue, tokens::Tokens};
    /// # use icebridge::{node::ProbeState, registry::PeerRecord};
    /// # use std::{net::SocketAddr, sync::Arc};
    /// # struct B;
    /// # impl Backend for B {
    /// #     fn register(&self, _: PeerRecord) -> bool { true }
    /// #     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
    /// #     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
    /// #     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
    /// #     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
    /// #     fn status(&self) -> BackendStatus { BackendStatus::default() }
    /// # }
    /// let api = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 0);
    /// assert!(ControlServer::start("0.0.0.0:0".parse()?, api, false).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn start<B: Backend>(
        addr: SocketAddr,
        api: Api<B>,
        allow_public: bool,
    ) -> io::Result<Self> {
        Self::start_with_timeouts(addr, api, allow_public, Timeouts::default())
    }

    /// As [`ControlServer::start`] with explicit connection [`Timeouts`].
    ///
    /// # Errors
    ///
    /// The address could not be bound, or it is public and `allow_public` is false.
    ///
    /// ```
    /// use icebridge::control::http::{ControlServer, Timeouts};
    /// # use icebridge::control::{Api, Backend, BackendStatus};
    /// # use icebridge::control::{queue::InboundQueue, tokens::Tokens};
    /// # use icebridge::{node::ProbeState, registry::PeerRecord};
    /// # use std::{net::SocketAddr, sync::Arc};
    /// # struct B;
    /// # impl Backend for B {
    /// #     fn register(&self, _: PeerRecord) -> bool { true }
    /// #     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
    /// #     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
    /// #     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
    /// #     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
    /// #     fn status(&self) -> BackendStatus { BackendStatus::default() }
    /// # }
    /// let api = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 0);
    /// let server = ControlServer::start_with_timeouts("127.0.0.1:0".parse()?, api, false, Timeouts::default())?;
    /// assert!(server.local_addr().ip().is_loopback());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn start_with_timeouts<B: Backend>(
        addr: SocketAddr,
        api: Api<B>,
        allow_public: bool,
        timeouts: Timeouts,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() && !allow_public {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the control API only binds loopback unless a public address is explicitly allowed",
            ));
        }
        let timeouts = timeouts.normalized();
        let listener = TcpListener::bind(addr)?;
        let bound = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let queue = Arc::clone(&api.queue);
        let api = Arc::new(api);
        let active = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("icebridge-control".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_flag.load(Ordering::Relaxed) {
                                break;
                            }
                            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                                active.fetch_sub(1, Ordering::SeqCst);
                                continue; // dropped: the client sees a closed connection
                            }
                            let (api, stop) = (Arc::clone(&api), Arc::clone(&stop_flag));
                            let done = Arc::clone(&active);
                            let spawned = std::thread::Builder::new()
                                .name("icebridge-control-conn".into())
                                .spawn(move || {
                                    let _ = serve(&stream, &*api, &stop, timeouts);
                                    done.fetch_sub(1, Ordering::SeqCst);
                                });
                            if spawned.is_err() {
                                active.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(20)),
                    }
                }
            })?;
        Ok(Self {
            addr: bound,
            stop,
            queue,
            thread: Some(thread),
        })
    }

    /// The address the server is bound to.
    ///
    /// ```
    /// # use icebridge::control::{Api, Backend, BackendStatus, http::ControlServer};
    /// # use icebridge::control::{queue::InboundQueue, tokens::Tokens};
    /// # use icebridge::{node::ProbeState, registry::PeerRecord};
    /// # use std::{net::SocketAddr, sync::Arc};
    /// # struct B;
    /// # impl Backend for B {
    /// #     fn register(&self, _: PeerRecord) -> bool { true }
    /// #     fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> { None }
    /// #     fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> { vec![] }
    /// #     fn probe(&self, _: SocketAddr, _: bool) -> ProbeState { ProbeState::None }
    /// #     fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool { true }
    /// #     fn status(&self) -> BackendStatus { BackendStatus::default() }
    /// # }
    /// let api = Api::new(B, Arc::new(Tokens::in_memory()), Arc::new(InboundQueue::new()), 0);
    /// let server = ControlServer::start("127.0.0.1:0".parse()?, api, false)?;
    /// assert_ne!(server.local_addr().port(), 0);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.queue.wake_on_shutdown();
        // Wake blocking accept. If the connection fails, joining could wait forever.
        let target = crate::runtime::wake_addr(self.addr);
        if TcpStream::connect_timeout(&target, Duration::from_millis(100)).is_err() {
            return;
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The reason phrase of a status code.
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    }
}

/// Remaining budget until `deadline`, or a `TimedOut` error once expired.
fn remaining_until(deadline: Instant) -> io::Result<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
    }
    Ok(rem.max(MIN_SOCKET_TIMEOUT))
}

/// Write one JSON response within `write_timeout` total wall time.
fn respond(
    stream: &TcpStream,
    status: u16,
    body: &str,
    keep_alive: bool,
    write_timeout: Duration,
) -> io::Result<()> {
    let reply = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{body}",
        reason(status),
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    let bytes = reply.as_bytes();
    let deadline = Instant::now() + write_timeout;
    let mut written = 0usize;
    let mut out = stream;
    while written < bytes.len() {
        stream.set_write_timeout(Some(remaining_until(deadline)?))?;
        match out.write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write response",
                ))
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    stream.set_write_timeout(Some(remaining_until(deadline)?))?;
    out.flush()
}

/// Outcome of reading one line of the HTTP head.
enum HeadLine {
    /// Clean EOF before any bytes of this line.
    Eof,
    /// One complete line (including trailing `\n`), valid UTF-8.
    Line(String),
    /// Total head bytes exceeded [`MAX_HEAD_BYTES`].
    TooLarge,
    /// Non-UTF-8 bytes in the request head.
    InvalidUtf8,
}

/// Read one `\n`-terminated line of the request head, arming `deadline` on the very first byte of
/// the request and shrinking the socket read timeout on every syscall so a trickling client cannot
/// extend it.
fn read_head_line(
    reader: &mut BufReader<&TcpStream>,
    stream: &TcpStream,
    head_bytes: &mut usize,
    wait_first: Duration,
    deadline: &mut Option<Instant>,
    request_timeout: Duration,
) -> io::Result<HeadLine> {
    let mut raw = Vec::new();
    loop {
        if reader.buffer().is_empty() {
            let timeout = match *deadline {
                Some(d) => remaining_until(d)?,
                None => wait_first,
            };
            stream.set_read_timeout(Some(timeout))?;
        }
        let buf = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return if raw.is_empty() {
                Ok(HeadLine::Eof)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed mid-header",
                ))
            };
        }
        if deadline.is_none() {
            *deadline = Some(Instant::now() + request_timeout);
        }
        let nl = buf.iter().position(|&b| b == b'\n');
        let avail = nl.map_or(buf.len(), |i| i + 1);
        let budget = MAX_HEAD_BYTES.saturating_sub(*head_bytes);
        if avail > budget {
            let take = budget.min(buf.len());
            reader.consume(take);
            return Ok(HeadLine::TooLarge);
        }
        raw.extend_from_slice(&buf[..avail]);
        *head_bytes += avail;
        reader.consume(avail);
        if nl.is_some() {
            return match String::from_utf8(raw) {
                Ok(s) => Ok(HeadLine::Line(s)),
                Err(_) => Ok(HeadLine::InvalidUtf8),
            };
        }
    }
}

/// Read `length` body bytes before `deadline`, updating the socket read timeout before each read.
fn read_body_deadline(
    reader: &mut BufReader<&TcpStream>,
    stream: &TcpStream,
    length: usize,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut body = vec![0u8; length];
    let mut got = 0usize;
    while got < length {
        if reader.buffer().is_empty() {
            stream.set_read_timeout(Some(remaining_until(deadline)?))?;
        }
        match reader.read(&mut body[got..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed mid-body",
                ))
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(body)
}

/// Whether a successful response for `target` proves the client passed bearer-token auth (any
/// non-`/health` path without percent-escapes that could alias `/health`).
fn proves_auth(target: &str, status: u16) -> bool {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    status != 401 && path != "/health" && !path.contains('%')
}

/// A nonblocking peek detects EOF without consuming a pipelined request.
fn connected(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let live = match stream.peek(&mut [0]) {
        Ok(n) => n != 0,
        Err(e) => e.kind() == io::ErrorKind::WouldBlock,
    };
    stream.set_nonblocking(false).is_ok() && live
}

/// Serve requests on one connection until it closes, times out or the server stops.
fn serve<B: Backend>(
    stream: &TcpStream,
    api: &Api<B>,
    stop: &AtomicBool,
    timeouts: Timeouts,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut authenticated = false;
    while !stop.load(Ordering::Relaxed) {
        let wait_first = if authenticated {
            timeouts.idle
        } else {
            timeouts.first_request
        };
        let mut deadline: Option<Instant> = None;
        let mut head = Vec::new();
        let mut head_bytes = 0usize;
        let mut leading_blanks = 0usize;
        loop {
            match read_head_line(
                &mut reader,
                stream,
                &mut head_bytes,
                wait_first,
                &mut deadline,
                timeouts.request,
            )? {
                HeadLine::Eof => return Ok(()),
                HeadLine::TooLarge => {
                    return respond(
                        stream,
                        400,
                        &super::error_json("request head too large"),
                        false,
                        timeouts.write,
                    );
                }
                HeadLine::InvalidUtf8 => {
                    return respond(
                        stream,
                        400,
                        &super::error_json("malformed request"),
                        false,
                        timeouts.write,
                    );
                }
                HeadLine::Line(line) => {
                    if line == "\r\n" || line == "\n" {
                        if head.is_empty() {
                            leading_blanks += 1;
                            if leading_blanks > MAX_LEADING_BLANK_LINES {
                                return respond(
                                    stream,
                                    400,
                                    &super::error_json("too many leading blank lines"),
                                    false,
                                    timeouts.write,
                                );
                            }
                            continue;
                        }
                        break;
                    }
                    head.push(line);
                }
            }
        }
        let deadline = deadline.unwrap_or_else(|| Instant::now() + timeouts.request);
        let request_line = head[0].trim_end();
        let mut parts = request_line.split(' ');
        let (Some(method), Some(target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return respond(
                stream,
                400,
                &super::error_json("malformed request"),
                false,
                timeouts.write,
            );
        };
        let mut token = None;
        let mut length = 0usize;
        let mut close = version == "HTTP/1.0";
        for h in &head[1..] {
            let Some((name, value)) = h.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "x-icebridge-token" => token = Some(value.to_string()),
                "content-length" => match value.parse() {
                    Ok(n) => length = n,
                    Err(_) => {
                        return respond(
                            stream,
                            400,
                            &super::error_json("invalid Content-Length"),
                            false,
                            timeouts.write,
                        )
                    }
                },
                "connection" => {
                    let v = value.to_ascii_lowercase();
                    close = v.contains("close") || (close && !v.contains("keep-alive"));
                }
                "transfer-encoding" => {
                    return respond(
                        stream,
                        400,
                        &super::error_json("chunked requests are not supported"),
                        false,
                        timeouts.write,
                    )
                }
                _ => {}
            }
        }
        if length > MAX_BODY_BYTES {
            return respond(
                stream,
                413,
                &super::error_json("request body too large"),
                false,
                timeouts.write,
            );
        }
        let body = if length == 0 {
            Vec::new()
        } else {
            read_body_deadline(&mut reader, stream, length, deadline)?
        };
        let (status, json) = api.handle_request(
            method,
            target,
            token.as_deref(),
            &body,
            Some(&|| !stop.load(Ordering::Relaxed) && connected(stream)),
        );
        if proves_auth(target, status) {
            authenticated = true;
        }
        respond(stream, status, &json, !close, timeouts.write)?;
        if close {
            return Ok(());
        }
    }
    Ok(())
}
