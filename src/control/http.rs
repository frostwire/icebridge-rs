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

mod reply;

use super::{Api, Backend, MAX_BODY_BYTES};
use mio::{Events, Interest, Poll, Token, Waker};
use reply::{reject, remaining_until, respond, MIN_SOCKET_TIMEOUT};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Time from the first byte to read the request, including any early rejection and drain.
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
    /// Interrupt the listener wait without opening a socket during shutdown.
    wake: Waker,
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
    /// The address is disallowed, or the listener, shutdown wakeup or thread could not start.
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
    /// The address is disallowed, or the listener, shutdown wakeup or thread could not start.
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
        listener.set_nonblocking(true)?;
        let mut listener = mio::net::TcpListener::from_std(listener);
        let mut poll = Poll::new()?;
        poll.registry()
            .register(&mut listener, Token(0), Interest::READABLE)?;
        let wake = Waker::new(poll.registry(), Token(1))?;
        let stop = Arc::new(AtomicBool::new(false));
        let queue = Arc::clone(&api.queue);
        let api = Arc::new(api);
        // Workers own their streams. Weak references let shutdown interrupt reads
        // without keeping completed HTTP/1.0 connections open.
        let mut workers: Vec<(std::sync::Weak<TcpStream>, JoinHandle<()>)> = Vec::new();
        let stop_flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("icebridge-control".into())
            .spawn(move || {
                let mut events = Events::with_capacity(2);
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_flag.load(Ordering::Relaxed) {
                                break;
                            }
                            let stream = TcpStream::from(stream);
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            if workers.len() == MAX_CONNECTIONS {
                                for i in (0..workers.len()).rev() {
                                    if workers[i].1.is_finished() {
                                        let _ = workers.swap_remove(i).1.join();
                                    }
                                }
                                if workers.len() == MAX_CONNECTIONS {
                                    continue;
                                }
                            }
                            let (api, stop) = (Arc::clone(&api), Arc::clone(&stop_flag));
                            let stream = Arc::new(stream);
                            let socket = Arc::downgrade(&stream);
                            if let Ok(worker) = std::thread::Builder::new()
                                .name("icebridge-control-conn".into())
                                .spawn(move || {
                                    let _ = serve(&stream, &*api, &stop, timeouts);
                                })
                            {
                                workers.push((socket, worker));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            // Drain accepts before sleeping. Either readiness or shutdown wakes us.
                            if let Err(e) = poll.poll(&mut events, None) {
                                if e.kind() != io::ErrorKind::Interrupted {
                                    break;
                                }
                            }
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(20)),
                    }
                }
                drop(listener);
                for (socket, worker) in workers {
                    if let Some(stream) = socket.upgrade() {
                        // Leave writes open for the final long-poll response.
                        let _ = stream.shutdown(std::net::Shutdown::Read);
                    }
                    let _ = worker.join();
                }
            })?;
        Ok(Self {
            addr: bound,
            wake,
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
        // A signal can interrupt the kernel wake before the event is delivered.
        while self
            .wake
            .wake()
            .is_err_and(|e| e.kind() == io::ErrorKind::Interrupted)
        {}
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A connection as its worker reads it, within the read timeout set on the stream.
#[derive(Clone, Copy)]
struct Incoming<'a> {
    /// The connection.
    stream: &'a TcpStream,
    /// The server stops.
    #[cfg_attr(not(windows), allow(dead_code))]
    stop: &'a AtomicBool,
}

impl Read for Incoming<'_> {
    #[cfg(not(windows))]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }

    /// On Windows, shutting the socket down does not wake a read that waits already
    /// (rust-lang/rust#31657), so it looks up now and then whether the server stops.
    #[cfg(windows)]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        const LOOK_UP: Duration = Duration::from_millis(250);
        let end = self.stream.read_timeout()?.map(|t| Instant::now() + t);
        loop {
            let left = end.map_or(LOOK_UP, |end| end.saturating_duration_since(Instant::now()));
            let wait = left.clamp(MIN_SOCKET_TIMEOUT, LOOK_UP);
            self.stream.set_read_timeout(Some(wait))?;
            match self.stream.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) && left > wait
                        && !self.stop.load(Ordering::Relaxed) => {}
                result => return result,
            }
        }
    }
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
    reader: &mut BufReader<Incoming<'_>>,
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
    reader: &mut BufReader<Incoming<'_>>,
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
    let incoming = Incoming { stream, stop };
    let mut reader = BufReader::new(incoming);
    let bad_request = |message: &str, deadline| {
        reject(
            stream,
            incoming,
            400,
            &super::error_json(message),
            timeouts.write,
            deadline,
        )
    };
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
                    return bad_request("request head too large", deadline);
                }
                HeadLine::InvalidUtf8 => {
                    return bad_request("malformed request", deadline);
                }
                HeadLine::Line(line) => {
                    if line == "\r\n" || line == "\n" {
                        if head.is_empty() {
                            leading_blanks += 1;
                            if leading_blanks > MAX_LEADING_BLANK_LINES {
                                return bad_request("too many leading blank lines", deadline);
                            }
                            continue;
                        }
                        break;
                    }
                    head.push(line);
                }
            }
        }
        let request_line = head[0].trim_end();
        let mut parts = request_line.split(' ');
        let (Some(method), Some(target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return bad_request("malformed request", deadline);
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
                "x-icebridge-token" if token.is_none() => token = Some(value.to_string()),
                "content-length" => match value.parse() {
                    Ok(n) => length = n,
                    Err(_) => return bad_request("invalid Content-Length", deadline),
                },
                "connection" => {
                    let v = value.to_ascii_lowercase();
                    close = v.contains("close") || (close && !v.contains("keep-alive"));
                }
                "transfer-encoding" => {
                    return bad_request("chunked requests are not supported", deadline)
                }
                _ => {}
            }
        }
        if length > MAX_BODY_BYTES {
            if let Err((status, json)) = api.authorize(target, token.as_deref(), length) {
                return reject(stream, incoming, status, &json, timeouts.write, deadline);
            }
        }
        let deadline = deadline.unwrap_or_else(|| Instant::now() + timeouts.request);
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
        respond(
            stream,
            status,
            &json,
            !close,
            Instant::now() + timeouts.write,
        )?;
        if close {
            return Ok(());
        }
    }
    Ok(())
}
