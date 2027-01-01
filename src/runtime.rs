//! A UDP driver for the sans-IO [`Node`]: one thread, one socket, no polling.
//!
//! The thread blocks in `recv_from` with a read timeout equal to the node's next deadline, so a node
//! with nothing to retransmit sleeps until a datagram or a command arrives. Commands from other
//! threads travel over a channel and wake the thread with a one-byte datagram to its own socket.
//!
//! ```no_run
//! use icebridge::identity::Identity;
//! use icebridge::node::Config;
//! use icebridge::runtime::{spawn, App};
//!
//! struct Print;
//! impl App for Print {
//!     fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
//!         println!("{} bytes from {:02x}…", payload.len(), source[0]);
//!         true
//!     }
//! }
//! let handle = spawn(
//!     Identity::from_seed(&[7; 32]),
//!     Config::default(),
//!     "0.0.0.0:6889".parse()?,
//!     Print,
//! )?;
//! println!("listening on {}", handle.local_addr());
//! handle.shutdown();
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::host::Host;
use crate::identity::Identity;
use crate::node::{Config, Datagram, Metrics, Node, ProbeState};
use crate::registry::PeerRecord;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Reach a wildcard listener through loopback of the same address family.
pub(crate) fn wake_addr(mut addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    addr
}

/// The application behind the node: receives payloads from authenticated peers.
///
/// ```
/// use icebridge::runtime::App;
/// struct Drop_;
/// impl App for Drop_ {
///     fn on_message(&mut self, _source: &[u8; 32], _payload: &[u8]) -> bool {
///         false // refuse: the sender will retransmit
///     }
/// }
/// let mut app = Drop_;
/// assert!(!app.on_message(&[0; 32], b"x"));
/// assert!(!app.deliver_local(&[0; 32], &[1; 32], b"x")); // the default refuses
/// ```
pub trait App: Send + 'static {
    /// A payload arrived from `source`. Return true to accept (and so acknowledge) it.
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool;

    /// Whether to forward a RELAY payload for another peer. Returning false
    /// acknowledges it without routing it. The default forwards everything.
    ///
    /// ```
    /// use icebridge::runtime::App;
    /// struct Pass;
    /// impl App for Pass {
    ///     fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true }
    /// }
    /// assert!(Pass.should_relay(b"hello"));
    /// ```
    fn should_relay(&self, _payload: &[u8]) -> bool {
        true
    }

    /// A payload for a client that polls this node. The default refuses.
    fn deliver_local(&mut self, _target: &[u8; 32], _source: &[u8; 32], _payload: &[u8]) -> bool {
        false
    }

    /// Messages the application wants sent, taken after every burst of datagrams, every command
    /// and every timer. The default has none. The driver sends each with [`Node::deliver`].
    ///
    /// ```
    /// use icebridge::runtime::App;
    /// struct Replies(Vec<([u8; 32], Vec<u8>)>);
    /// impl App for Replies {
    ///     fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
    ///         self.0.push((*source, payload.to_vec())); // echo
    ///         true
    ///     }
    ///     fn take_outbound(&mut self) -> Vec<([u8; 32], Vec<u8>)> { std::mem::take(&mut self.0) }
    /// }
    /// let mut app = Replies(vec![]);
    /// app.on_message(&[1; 32], b"hi");
    /// assert_eq!(app.take_outbound(), vec![([1; 32], b"hi".to_vec())]);
    /// ```
    fn take_outbound(&mut self) -> Vec<([u8; 32], Vec<u8>)> {
        Vec::new()
    }
}

/// Most datagrams handled as one burst (and signature batch).
const MAX_BURST: usize = crate::identity::MAX_BATCH;

/// A command for the driver thread.
enum Command {
    /// Send a payload to a peer.
    Deliver([u8; 32], Vec<u8>, Sender<bool>),
    /// Probe an address.
    Probe(SocketAddr, bool, Sender<ProbeState>),
    /// Add a peer to the registry.
    Register(PeerRecord, Sender<bool>),
    /// Read counters.
    Stats(Sender<(Metrics, usize)>),
    /// Collect and send what the application has queued.
    Poll(Sender<()>),
    /// Look a peer up in the registry.
    Lookup([u8; 32], Sender<Option<PeerRecord>>),
    /// A random sample of registry peers.
    Peers(usize, bool, Sender<Vec<PeerRecord>>),
    /// Counters and table sizes.
    Status(Sender<Status>),
    /// Stop.
    Shutdown,
}

/// Counters and table sizes of a running node.
///
/// ```
/// use icebridge::runtime::Status;
/// assert_eq!(Status::default().sessions, 0);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Datagram and handshake counters.
    pub metrics: Metrics,
    /// Packets awaiting acknowledgement.
    pub pending_packets: usize,
    /// Sessions (handshakes included).
    pub sessions: usize,
    /// Peers in the registry.
    pub registry_size: usize,
}

/// A handle to a running node. Dropping it shuts the node down.
///
/// ```
/// use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
/// struct N;
/// impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
/// let handle = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
/// assert_ne!(handle.local_addr().port(), 0);
/// drop(handle); // stops the thread
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Handle {
    /// Commands to the thread.
    tx: Sender<Command>,
    /// The bound address, used to wake the thread.
    addr: SocketAddr,
    /// The node's key.
    public: [u8; 32],
    /// The thread.
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    /// The address the socket is bound to.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// assert_eq!(h.local_addr().ip().to_string(), "127.0.0.1");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The node's public key.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// assert_eq!(h.public(), Identity::from_seed(&[1; 32]).public());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// Wake the thread: a one-byte datagram the node discards.
    fn wake(&self) {
        let target = wake_addr(self.addr);
        // Sent from the target's own address: Windows does not deliver from loopback to a LAN address.
        let mut local = target;
        local.set_port(0);
        if let Ok(s) = UdpSocket::bind(local) {
            let _ = s.send_to(&[0], target);
        }
    }

    /// Run a command and wait for its answer; `None` when the thread is gone.
    fn call<T>(&self, make: impl FnOnce(Sender<T>) -> Command) -> Option<T> {
        let (tx, rx) = channel();
        self.tx.send(make(tx)).ok()?;
        self.wake();
        rx.recv().ok()
    }

    /// Send `payload` to the peer `target`; see [`Node::deliver`].
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// assert!(!h.deliver([9; 32], b"nobody knows this peer".to_vec()));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn deliver(&self, target: [u8; 32], payload: Vec<u8>) -> bool {
        self.call(|r| Command::Deliver(target, payload, r))
            .unwrap_or(false)
    }

    /// Probe an `ip:port` for its identity; see [`Node::probe`].
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::{Config, ProbeState}, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// let state = h.probe("127.0.0.1:9".parse().expect("addr"), false);
    /// assert_eq!(state, ProbeState::Pending);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn probe(&self, address: SocketAddr, cancel: bool) -> ProbeState {
        self.call(|r| Command::Probe(address, cancel, r))
            .unwrap_or(ProbeState::None)
    }

    /// Add a peer to the registry. The node forgets it after about five minutes without a session,
    /// a local delivery or another registration, so register a peer you need for longer again.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}, registry::{PeerRecord, Role}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// let rec = PeerRecord::new([2; 32], "10.0.0.2".into(), 6889, Role::Both, 0, None);
    /// assert!(h.register(rec));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn register(&self, record: PeerRecord) -> bool {
        self.call(|r| Command::Register(record, r)).unwrap_or(false)
    }

    /// A registry record, if the peer is known.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// assert!(h.lookup([9; 32]).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn lookup(&self, public: [u8; 32]) -> Option<PeerRecord> {
        self.call(|r| Command::Lookup(public, r)).flatten()
    }

    /// Up to `count` registry peers in random order (only forwarders when `forwarders_only`).
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// assert!(h.peers(10, false).is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn peers(&self, count: usize, forwarders_only: bool) -> Vec<PeerRecord> {
        self.call(|r| Command::Peers(count, forwarders_only, r))
            .unwrap_or_default()
    }

    /// Counters and table sizes.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// let status = h.status();
    /// assert_eq!((status.sessions, status.registry_size), (0, 0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn status(&self) -> Status {
        self.call(Command::Status).unwrap_or_default()
    }

    /// Make the driver collect and send what the application has queued, and wait until it did.
    /// Needed after the application is changed from outside the driver thread (for example a new
    /// search queued on a shared service).
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// h.poll(); // nothing queued: returns at once
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn poll(&self) {
        let _ = self.call(Command::Poll);
    }

    /// The node's counters and the number of packets still awaiting acknowledgement.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// let (metrics, pending) = h.stats();
    /// assert_eq!((metrics.packets_in, pending), (0, 0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn stats(&self) -> (Metrics, usize) {
        self.call(Command::Stats).unwrap_or_default()
    }

    /// Stop the thread and wait for it.
    ///
    /// ```
    /// # use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
    /// # struct N; impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
    /// h.shutdown();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown(mut self) {
        self.stop();
    }

    /// Ask the thread to stop and join it.
    fn stop(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = self.tx.send(Command::Shutdown);
            self.wake();
            let _ = t.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The host the driver gives the node: real clocks, OS randomness, the UDP socket.
struct UdpHost<'a, A: App> {
    /// The socket.
    socket: &'a UdpSocket,
    /// Monotonic origin.
    start: Instant,
    /// The application.
    app: &'a mut A,
}

impl<A: App> Host for UdpHost<'_, A> {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn wall_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        // A failing OS RNG leaves zeros; the handshake then fails closed (connection ids of zero
        // are never used and nonces repeat), so keep going rather than panic.
        if getrandom::fill(buf).is_err() {
            buf.fill(0);
        }
    }

    fn transmit(&mut self, to: SocketAddr, datagram: &[u8]) {
        // UDP is lossy by contract: a failed send is a lost datagram, and rUDP retransmits.
        let _ = self.socket.send_to(datagram, to);
    }

    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        self.app.on_message(source, payload)
    }

    fn should_relay(&self, payload: &[u8]) -> bool {
        self.app.should_relay(payload)
    }

    fn deliver_local(&mut self, target: &[u8; 32], source: &[u8; 32], payload: &[u8]) -> bool {
        self.app.deliver_local(target, source, payload)
    }
}

/// Bind `bind`, start the driver thread and return its handle.
///
/// # Errors
///
/// Any error from binding the socket or spawning the thread.
///
/// ```
/// use icebridge::{identity::Identity, node::Config, runtime::{spawn, App}};
/// struct N;
/// impl App for N { fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true } }
/// // Port 0 asks the OS for a free port; the node learns the bound address.
/// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, N)?;
/// assert_ne!(h.local_addr().port(), 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn spawn<A: App>(
    identity: Identity,
    mut config: Config,
    bind: SocketAddr,
    app: A,
) -> io::Result<Handle> {
    let socket = UdpSocket::bind(bind)?;
    let addr = socket.local_addr()?;
    config.local_addr = Some(addr);
    let public = *identity.public();
    let (tx, rx) = channel();
    let thread = std::thread::Builder::new()
        .name("icebridge-node".into())
        .spawn(move || run(Node::new(identity, config), &socket, &rx, app))?;
    Ok(Handle {
        tx,
        addr,
        public,
        thread: Some(thread),
    })
}

/// The driver loop.
fn run<A: App>(mut node: Node, socket: &UdpSocket, rx: &Receiver<Command>, mut app: A) {
    let start = Instant::now();
    // One reusable receive buffer per datagram of a burst; a valid rUDP packet is under 1200 bytes.
    let mut arena = vec![[0u8; 2048]; MAX_BURST];
    // Syscalls cost more than a signature check at low load, so skip the ones that cannot pay off:
    // the read timeout is only reset when it changes by a millisecond or more, and a burst is only
    // drained when the previous datagram arrived within 300 microseconds.
    let mut timeout_set: Option<Option<Duration>> = None;
    let mut last_rx: Option<Instant> = None;
    loop {
        // Sleep until the node's next deadline, or indefinitely without one.
        let now = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let timeout = node
            .next_deadline_ns()
            .map(|d| Duration::from_nanos(d.saturating_sub(now)).max(Duration::from_micros(100)));
        let unchanged = match (timeout_set, timeout) {
            (Some(None), None) => true,
            (Some(Some(a)), Some(b)) => a.abs_diff(b) < Duration::from_millis(1),
            _ => false,
        };
        if !unchanged {
            let _ = socket.set_read_timeout(timeout);
            timeout_set = Some(timeout);
        }
        let mut host = UdpHost {
            socket,
            start,
            app: &mut app,
        };
        if let Ok((n, from)) = socket.recv_from(&mut arena[0]) {
            let mut got = [(from, n); MAX_BURST];
            let mut count = 1;
            let busy = last_rx.is_some_and(|t| t.elapsed() < Duration::from_micros(300));
            last_rx = Some(Instant::now());
            // Drain the burst without sleeping: one switch to non-blocking mode per burst, not per
            // datagram. The node then verifies the burst together and acknowledges it once.
            if busy && socket.set_nonblocking(true).is_ok() {
                while count < MAX_BURST {
                    let Ok((n, from)) = socket.recv_from(&mut arena[count]) else {
                        break;
                    };
                    got[count] = (from, n);
                    count += 1;
                }
                let _ = socket.set_nonblocking(false);
            }
            let mut burst = [Datagram { from, data: &[] }; MAX_BURST];
            for i in 0..count {
                burst[i] = Datagram {
                    from: got[i].0,
                    data: &arena[i][..got[i].1],
                };
            }
            node.on_datagrams(&mut host, &burst[..count]);
            node.flush_acks(&mut host);
            drain_app(&mut node, &mut host);
        }
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                Command::Shutdown => {
                    node.shutdown();
                    return;
                }
                Command::Deliver(t, p, reply) => {
                    let _ = reply.send(node.deliver(&mut host, &t, &p));
                }
                Command::Probe(a, c, reply) => {
                    let _ = reply.send(node.probe(&mut host, a, c));
                }
                Command::Stats(reply) => {
                    let _ = reply.send((node.metrics(), node.pending_packets()));
                }
                Command::Poll(reply) => {
                    drain_app(&mut node, &mut host);
                    let _ = reply.send(());
                }
                Command::Lookup(public, reply) => {
                    let _ = reply.send(node.registry().lookup(&public).cloned());
                }
                Command::Peers(count, forwarders_only, reply) => {
                    let mut rng = |n: usize| {
                        let mut b = [0u8; 8];
                        host.fill_random(&mut b);
                        (u64::from_le_bytes(b) % n.max(1) as u64) as usize
                    };
                    let peers = node
                        .registry()
                        .lookup_peers(count, forwarders_only, &mut rng)
                        .into_iter()
                        .cloned()
                        .collect();
                    let _ = reply.send(peers);
                }
                Command::Status(reply) => {
                    let _ = reply.send(Status {
                        metrics: node.metrics(),
                        pending_packets: node.pending_packets(),
                        sessions: node.session_count(),
                        registry_size: node.registry().len(),
                    });
                }
                Command::Register(r, reply) => {
                    let now = host.wall_ms();
                    let _ = reply.send(node.registry_mut().register(r, now));
                }
            }
        }
        node.on_timeout(&mut host);
        drain_app(&mut node, &mut host);
    }
}

/// Send what the application queued.
fn drain_app<A: App>(node: &mut Node, host: &mut UdpHost<'_, A>) {
    for (target, payload) in host.app.take_outbound() {
        // A refusal (unknown peer, window full) drops the message, as a lost datagram would.
        let _ = node.deliver(host, &target, &payload);
    }
}
