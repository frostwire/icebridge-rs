//! LAN discovery: the beacon FrostWire peers multicast so that nodes on one network find each
//! other without the DHT (`LanPeerBeacon`).
//!
//! Every ten seconds a node sends the ASCII text `FWIB1 <rudp port>` to the multicast group
//! `239.255.70.88` on UDP port 6890. Receivers keep the sender's address and the announced port
//! for two minutes, up to 128 of them, but only when the sender is a private IPv4 address
//! (10/8, 172.16/12, 192.168/16): a beacon from anywhere else is ignored.
//!
//! This module is the sans-IO core: [`encode`], [`decode`] and [`LanPeers`]. The `LanBeacon`
//! runner (feature-free, uses `socket2` for address reuse) lives in [`runner`].
//!
//! ```
//! use icebridge::lan::{decode, encode, LanPeers};
//!
//! assert_eq!(encode(6889), b"FWIB1 6889");
//! assert_eq!(decode(b"FWIB1 6889"), Some(6889));
//! let mut peers = LanPeers::new();
//! peers.on_datagram("192.168.1.5".parse().unwrap(), b"FWIB1 6889", 1_000);
//! assert_eq!(peers.endpoints(1_000), vec![("192.168.1.5".to_string(), 6889)]);
//! ```

use std::collections::VecDeque;
use std::net::IpAddr;

/// The multicast group.
pub const GROUP: &str = "239.255.70.88";
/// The UDP port beacons are sent to and listened on.
pub const UDP_PORT: u16 = 6890;
/// Milliseconds between announcements.
pub const ANNOUNCE_INTERVAL_MS: u64 = 10_000;
/// Milliseconds a heard peer is remembered.
pub const ENTRY_TTL_MS: u64 = 120_000;
/// Most peers remembered.
pub const MAX_ENTRIES: usize = 128;
/// The text every beacon starts with.
const MAGIC: &str = "FWIB1";
/// Longest beacon datagram accepted.
const MAX_DATAGRAM: usize = 64;

/// The beacon announcing `rudp_port`.
///
/// ```
/// assert_eq!(icebridge::lan::encode(6889), b"FWIB1 6889".to_vec());
/// ```
#[must_use]
pub fn encode(rudp_port: u16) -> Vec<u8> {
    format!("{MAGIC} {rudp_port}").into_bytes()
}

/// The port a beacon announces. `None` unless the datagram is `FWIB1`, one space, then one to five
/// ASCII digits naming a port from 1 to 65535 (leading zeros allowed).
///
/// ```
/// use icebridge::lan::decode;
/// assert_eq!(decode(b"FWIB1 00080"), Some(80));
/// assert_eq!(decode(b"FWIB1 0"), None);
/// assert_eq!(decode(b"FWIB1 65536"), None);
/// assert_eq!(decode(b"FWIB1  80"), None);
/// assert_eq!(decode(b"HELLO 80"), None);
/// ```
#[must_use]
pub fn decode(data: &[u8]) -> Option<u16> {
    if data.is_empty() || data.len() > MAX_DATAGRAM {
        return None;
    }
    let text = data.strip_prefix(MAGIC.as_bytes())?.strip_prefix(b" ")?;
    if text.is_empty() || text.len() > 5 || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let port: u32 = std::str::from_utf8(text).ok()?.parse().ok()?;
    u16::try_from(port).ok().filter(|p| *p > 0)
}

/// Whether `address` is a private (site-local) IPv4 address: the only kind a beacon is accepted
/// from.
///
/// ```
/// use icebridge::lan::is_private_lan_address;
/// assert!(is_private_lan_address("10.1.2.3".parse().unwrap()));
/// assert!(is_private_lan_address("172.31.0.1".parse().unwrap()));
/// assert!(is_private_lan_address("192.168.0.9".parse().unwrap()));
/// assert!(!is_private_lan_address("172.32.0.1".parse().unwrap()));
/// assert!(!is_private_lan_address("169.254.1.1".parse().unwrap()));
/// assert!(!is_private_lan_address("8.8.8.8".parse().unwrap()));
/// assert!(!is_private_lan_address("fd00::1".parse().unwrap()));
/// assert!(is_private_lan_address("::ffff:10.0.0.1".parse().unwrap()));
/// ```
#[must_use]
pub fn is_private_lan_address(address: IpAddr) -> bool {
    // Java turns an IPv4-mapped IPv6 address into an IPv4 one before it looks at it.
    let v4 = match address {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(a) => a.to_ipv4_mapped(),
    };
    v4.is_some_and(|a| {
        let o = a.octets();
        o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
    })
}

/// The peers heard on the LAN.
///
/// ```
/// use icebridge::lan::LanPeers;
/// let mut peers = LanPeers::new();
/// peers.on_datagram("10.0.0.7".parse().unwrap(), b"FWIB1 6889", 0);
/// assert_eq!(peers.endpoints(0).len(), 1);
/// ```
#[derive(Debug, Default)]
pub struct LanPeers {
    /// `(host, port, last heard ms)`, oldest first.
    seen: VecDeque<(String, u16, u64)>,
}

impl LanPeers {
    /// No peers.
    ///
    /// ```
    /// assert!(icebridge::lan::LanPeers::new().endpoints(0).is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Handle a datagram from `from` at `now_ms`: remember the sender and its announced port when
    /// the beacon is valid and the sender is on a private network. A repeat moves the peer to the
    /// newest position; beyond [`MAX_ENTRIES`] the oldest is forgotten.
    ///
    /// ```
    /// use icebridge::lan::LanPeers;
    /// let mut p = LanPeers::new();
    /// p.on_datagram("8.8.8.8".parse().unwrap(), b"FWIB1 6889", 0); // not a LAN address
    /// p.on_datagram("10.0.0.1".parse().unwrap(), b"junk", 0);
    /// assert!(p.endpoints(0).is_empty());
    /// ```
    pub fn on_datagram(&mut self, from: IpAddr, data: &[u8], now_ms: u64) {
        if is_private_lan_address(from) {
            self.on_datagram_unchecked(from, data, now_ms);
        }
    }

    /// The peers heard within [`ENTRY_TTL_MS`] of `now_ms`, oldest first; older ones are dropped.
    ///
    /// ```
    /// use icebridge::lan::{LanPeers, ENTRY_TTL_MS};
    /// let mut p = LanPeers::new();
    /// p.on_datagram("10.0.0.1".parse().unwrap(), b"FWIB1 1", 0);
    /// assert_eq!(p.endpoints(ENTRY_TTL_MS).len(), 1);
    /// assert!(p.endpoints(ENTRY_TTL_MS + 1).is_empty());
    /// ```
    pub fn endpoints(&mut self, now_ms: u64) -> Vec<(String, u16)> {
        self.seen
            .retain(|(_, _, t)| now_ms.saturating_sub(*t) <= ENTRY_TTL_MS);
        self.seen.iter().map(|(h, p, _)| (h.clone(), *p)).collect()
    }
}

pub mod runner {
    //! The beacon on a real network: one thread announcing, one listening.
    //!
    //! ```
    //! use icebridge::lan::runner::LanBeacon;
    //! // Unicast to a local socket instead of the multicast group, so it works anywhere.
    //! let listener = LanBeacon::start(6889, 0, vec![], false, |_| true).unwrap();
    //! assert_ne!(listener.local_port(), 0);
    //! ```

    use super::{encode, LanPeers, ANNOUNCE_INTERVAL_MS, GROUP};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    /// A running LAN beacon. Dropping it stops both threads.
    ///
    /// ```
    /// use icebridge::lan::runner::LanBeacon;
    /// let beacon = LanBeacon::start(6889, 0, vec![], false, |_| true)?;
    /// assert!(beacon.endpoints().is_empty());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub struct LanBeacon {
        /// Heard peers.
        peers: Arc<Mutex<LanPeers>>,
        /// Set to stop the threads.
        stop: Arc<AtomicBool>,
        /// The bound port.
        port: u16,
        /// The threads.
        threads: Vec<JoinHandle<()>>,
        /// Origin of the millisecond clock.
        start: Instant,
    }

    impl LanBeacon {
        /// Bind UDP `udp_port` (0 for any; address reuse is on so several nodes can share the
        /// port), and, when `multicast`, join the group on the default interface and announce
        /// there every ten seconds. `targets` get the announcement as unicast too. Senders are
        /// accepted when `accept` says so (production uses [`super::is_private_lan_address`]).
        ///
        /// # Errors
        ///
        /// The socket could not be created or bound.
        ///
        /// ```
        /// use icebridge::lan::runner::LanBeacon;
        /// let b = LanBeacon::start(6889, 0, vec![], false, |_| true)?;
        /// assert!(b.endpoints().is_empty());
        /// # Ok::<(), std::io::Error>(())
        /// ```
        pub fn start(
            rudp_port: u16,
            udp_port: u16,
            targets: Vec<SocketAddr>,
            multicast: bool,
            accept: impl Fn(IpAddr) -> bool + Send + 'static,
        ) -> io::Result<Self> {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_reuse_address(true)?;
            #[cfg(unix)]
            socket.set_reuse_port(true)?;
            socket.bind(&SocketAddr::from(([0, 0, 0, 0], udp_port)).into())?;
            let socket: UdpSocket = socket.into();
            socket.set_read_timeout(Some(Duration::from_millis(250)))?;
            let group: Ipv4Addr = GROUP.parse().map_err(io::Error::other)?;
            if multicast {
                // Not every host has a multicast route; the beacon then simply hears nothing.
                let _ = socket.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED);
            }
            let port = socket.local_addr()?.port();
            let peers = Arc::new(Mutex::new(LanPeers::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let start = Instant::now();
            let mut threads = Vec::new();
            let (rx_socket, tx_socket) = (socket.try_clone()?, socket);
            {
                let (peers, stop) = (Arc::clone(&peers), Arc::clone(&stop));
                threads.push(std::thread::spawn(move || {
                    let mut buf = [0u8; 128];
                    while !stop.load(Ordering::Relaxed) {
                        let Ok((n, from)) = rx_socket.recv_from(&mut buf) else {
                            continue;
                        };
                        if accept(from.ip()) {
                            let now =
                                u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            peers
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .on_datagram_unchecked(from.ip(), &buf[..n], now);
                        }
                    }
                }));
            }
            {
                let stop = Arc::clone(&stop);
                let payload = encode(rudp_port);
                threads.push(std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        if multicast {
                            let _ = tx_socket.send_to(
                                &payload,
                                SocketAddr::from((group, port_for(udp_port, port))),
                            );
                        }
                        for t in &targets {
                            let _ = tx_socket.send_to(&payload, t);
                        }
                        let until = Instant::now() + Duration::from_millis(ANNOUNCE_INTERVAL_MS);
                        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }));
            }
            Ok(Self {
                peers,
                stop,
                port,
                threads,
                start,
            })
        }

        /// The UDP port the beacon is bound to.
        ///
        /// ```
        /// use icebridge::lan::runner::LanBeacon;
        /// let b = LanBeacon::start(6889, 0, vec![], false, |_| true)?;
        /// assert_ne!(b.local_port(), 0);
        /// # Ok::<(), std::io::Error>(())
        /// ```
        #[must_use]
        pub fn local_port(&self) -> u16 {
            self.port
        }

        /// The peers heard recently, as `(host, rUDP port)`.
        ///
        /// ```
        /// use icebridge::lan::runner::LanBeacon;
        /// let b = LanBeacon::start(6889, 0, vec![], false, |_| true)?;
        /// assert!(b.endpoints().is_empty());
        /// # Ok::<(), std::io::Error>(())
        /// ```
        #[must_use]
        pub fn endpoints(&self) -> Vec<(String, u16)> {
            let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .endpoints(now)
        }
    }

    /// The port multicast announcements go to: the configured one, or the bound one when the
    /// configuration asked for any.
    fn port_for(configured: u16, bound: u16) -> u16 {
        if configured == 0 {
            bound
        } else {
            configured
        }
    }

    impl Drop for LanBeacon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            for t in self.threads.drain(..) {
                let _ = t.join();
            }
        }
    }
}

impl LanPeers {
    /// As [`LanPeers::on_datagram`] without the private-network check, for a caller that has
    /// already applied its own acceptance rule.
    ///
    /// ```
    /// use icebridge::lan::LanPeers;
    /// let mut p = LanPeers::new();
    /// p.on_datagram_unchecked("8.8.8.8".parse().unwrap(), b"FWIB1 7", 0);
    /// assert_eq!(p.endpoints(0), vec![("8.8.8.8".to_string(), 7)]);
    /// ```
    pub fn on_datagram_unchecked(&mut self, from: IpAddr, data: &[u8], now_ms: u64) {
        let Some(port) = decode(data) else { return };
        let host = from.to_string();
        self.seen.retain(|(h, p, _)| !(*h == host && *p == port));
        self.seen.push_back((host, port, now_ms));
        while self.seen.len() > MAX_ENTRIES {
            self.seen.pop_front();
        }
    }
}
