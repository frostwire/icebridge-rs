//! The boundary between the sans-IO core and the world: time, randomness, the network and the
//! application.
//!
//! The core never reads a clock, an RNG or a socket. It calls a [`Host`] for each. A driver
//! (a UDP loop, a JNI bridge, a simulation in a test) implements the trait.
//!
//! ```
//! use icebridge::host::Host;
//! use std::net::SocketAddr;
//!
//! struct Quiet;
//! impl Host for Quiet {
//!     fn now_ns(&self) -> u64 { 0 }
//!     fn wall_ms(&self) -> u64 { 0 }
//!     fn fill_random(&mut self, buf: &mut [u8]) { buf.fill(4) }
//!     fn transmit(&mut self, _to: SocketAddr, _datagram: &[u8]) {}
//!     fn on_message(&mut self, _source: &[u8; 32], _payload: &[u8]) -> bool { true }
//! }
//! let mut h = Quiet;
//! assert_eq!(h.random_u64(), 0x0404_0404_0404_0404);
//! ```

use std::net::SocketAddr;

/// Everything the core needs from its environment.
///
/// ```
/// use icebridge::host::Host;
/// use icebridge::testing::RecordingHost;
/// let mut h = RecordingHost::default();
/// h.transmit("10.0.0.1:1".parse().expect("addr"), b"x");
/// assert_eq!(h.sent.len(), 1);
/// assert!(h.on_message(&[0; 32], b"hi"));
/// ```
pub trait Host {
    /// Monotonic time in nanoseconds (never goes backwards).
    fn now_ns(&self) -> u64;

    /// Wall-clock time in Unix milliseconds (HELLO timestamps and registry ages).
    fn wall_ms(&self) -> u64;

    /// Fill `buf` with cryptographically secure random bytes.
    fn fill_random(&mut self, buf: &mut [u8]);

    /// Send one datagram. The slice is only valid for the call.
    fn transmit(&mut self, to: SocketAddr, datagram: &[u8]);

    /// An application payload arrived from the authenticated peer `source`. Return true to accept
    /// it (it is then acknowledged); false to refuse it (the peer will retransmit). Must be
    /// bounded and non-blocking.
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool;

    /// Whether to forward a RELAY payload for another peer. Returning false
    /// acknowledges it without routing it. The default forwards everything.
    ///
    /// ```
    /// use icebridge::{host::Host, testing::RecordingHost};
    /// assert!(RecordingHost::default().should_relay(b"hello"));
    /// ```
    fn should_relay(&self, _payload: &[u8]) -> bool {
        true
    }

    /// A payload for a client that polls this node over the control surface instead of holding a
    /// session. Return true when queued. The default refuses.
    fn deliver_local(&mut self, _target: &[u8; 32], _source: &[u8; 32], _payload: &[u8]) -> bool {
        false
    }

    /// A random `u64`, from [`Host::fill_random`].
    ///
    /// ```
    /// # use icebridge::host::Host;
    /// # use std::net::SocketAddr;
    /// # struct H;
    /// # impl Host for H {
    /// #     fn now_ns(&self) -> u64 { 0 }
    /// #     fn wall_ms(&self) -> u64 { 0 }
    /// #     fn fill_random(&mut self, b: &mut [u8]) { b.fill(1) }
    /// #     fn transmit(&mut self, _: SocketAddr, _: &[u8]) {}
    /// #     fn on_message(&mut self, _: &[u8; 32], _: &[u8]) -> bool { true }
    /// # }
    /// assert_eq!(H.random_u64(), 0x0101_0101_0101_0101);
    /// ```
    fn random_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_random(&mut b);
        u64::from_be_bytes(b)
    }
}
