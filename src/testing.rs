//! A minimal [`Host`] for documentation examples: fixed clocks, counting "random" bytes, and
//! recording of what the node sent and delivered. Not for production use (the random bytes are
//! predictable).

use crate::host::Host;
use std::net::SocketAddr;

/// A host that records everything and reads no clock.
///
/// ```
/// use icebridge::host::Host;
/// use icebridge::testing::RecordingHost;
/// let mut h = RecordingHost::default();
/// h.transmit("10.0.0.1:1".parse().expect("addr"), b"x");
/// assert_eq!(h.sent.len(), 1);
/// ```
#[derive(Default)]
pub struct RecordingHost {
    /// Monotonic time returned to the node, nanoseconds.
    pub now_ns: u64,
    /// Wall-clock time returned to the node, milliseconds.
    pub wall_ms: u64,
    /// Datagrams the node transmitted.
    pub sent: Vec<(SocketAddr, Vec<u8>)>,
    /// Payloads the node delivered to the application.
    pub received: Vec<([u8; 32], Vec<u8>)>,
    /// A counter feeding the predictable "random" bytes.
    counter: u64,
}

impl Host for RecordingHost {
    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    fn wall_ms(&self) -> u64 {
        self.wall_ms
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.counter = self
                .counter
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *b = (self.counter >> 56) as u8;
        }
    }

    fn transmit(&mut self, to: SocketAddr, datagram: &[u8]) {
        self.sent.push((to, datagram.to_vec()));
    }

    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        self.received.push((*source, payload.to_vec()));
        true
    }
}
