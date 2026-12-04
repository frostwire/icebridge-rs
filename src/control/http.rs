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
use std::time::Duration;

/// Most connections served at once.
pub const MAX_CONNECTIONS: usize = 64;
/// Largest request line plus headers.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// How long a connection may sit idle between requests.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// A running control server. Dropping it stops accepting and waits for the accept thread.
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
        if !addr.ip().is_loopback() && !allow_public {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the control API only binds loopback unless a public address is explicitly allowed",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let api = Arc::new(api);
        let active = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("icebridge-control".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            // Some platforms hand the accepted socket the listener's non-blocking mode.
                            if stream.set_nonblocking(false).is_err() {
                                continue;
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
                                    let _ = serve(&stream, &*api, &stop);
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

/// Write one JSON response.
fn respond(stream: &mut &TcpStream, status: u16, body: &str, keep_alive: bool) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{body}",
        reason(status),
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    )?;
    stream.flush()
}

/// Serve requests on one connection until it closes, goes idle or the server stops.
fn serve<B: Backend>(stream: &TcpStream, api: &Api<B>, stop: &AtomicBool) -> io::Result<()> {
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    let mut reader = BufReader::new(stream);
    let mut out = stream;
    while !stop.load(Ordering::Relaxed) {
        // Request line and headers.
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            let n = (&mut reader)
                .take(MAX_HEAD_BYTES as u64)
                .read_line(&mut line)?;
            if n == 0 {
                return Ok(()); // closed
            }
            if line == "\r\n" || line == "\n" {
                if head.is_empty() {
                    continue; // tolerate blank lines before a request
                }
                break;
            }
            head.push(line);
            if head.iter().map(String::len).sum::<usize>() > MAX_HEAD_BYTES {
                return respond(
                    &mut out,
                    400,
                    &super::error_json("request head too large"),
                    false,
                );
            }
        }
        let request_line = head[0].trim_end();
        let mut parts = request_line.split(' ');
        let (Some(method), Some(target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return respond(
                &mut out,
                400,
                &super::error_json("malformed request"),
                false,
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
                            &mut out,
                            400,
                            &super::error_json("invalid Content-Length"),
                            false,
                        )
                    }
                },
                "connection" => {
                    let v = value.to_ascii_lowercase();
                    close = v.contains("close") || (close && !v.contains("keep-alive"));
                }
                "transfer-encoding" => {
                    return respond(
                        &mut out,
                        400,
                        &super::error_json("chunked requests are not supported"),
                        false,
                    )
                }
                _ => {}
            }
        }
        if length > MAX_BODY_BYTES {
            return respond(
                &mut out,
                413,
                &super::error_json("request body too large"),
                false,
            );
        }
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body)?;
        let (status, json) = api.handle(method, target, token.as_deref(), &body);
        respond(&mut out, status, &json, !close)?;
        if close {
            return Ok(());
        }
    }
    Ok(())
}
