//! NODE_META: `[version:1][capabilities:8 big-endian]`, nine bytes.
//!
//! ```
//! use icebridge::wire::node_meta::{decode, encode};
//!
//! assert_eq!(decode(&encode(0x2a)), Some(0x2a));
//! assert_eq!(decode(&[1, 2, 3]), None);
//! ```

/// Payload version.
pub const VERSION: u8 = 1;
/// Payload length.
pub const LENGTH: usize = 9;

/// Encode a capability mask.
///
/// ```
/// use icebridge::wire::node_meta::encode;
/// assert_eq!(encode(1), [1, 0, 0, 0, 0, 0, 0, 0, 1]);
/// ```
#[must_use]
pub fn encode(capabilities: u64) -> [u8; LENGTH] {
    let mut out = [0u8; LENGTH];
    out[0] = VERSION;
    out[1..].copy_from_slice(&capabilities.to_be_bytes());
    out
}

/// Decode a payload. `None` when it is not a version-1 announcement, or when the mask has the
/// top bit set (Java returns -1 for that, which it cannot tell from "invalid").
///
/// ```
/// use icebridge::wire::node_meta::decode;
/// assert_eq!(decode(&[1, 0, 0, 0, 0, 0, 0, 0, 7]), Some(7));
/// assert_eq!(decode(&[2, 0, 0, 0, 0, 0, 0, 0, 7]), None);
/// ```
#[must_use]
pub fn decode(payload: &[u8]) -> Option<u64> {
    if payload.len() != LENGTH || payload[0] != VERSION {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&payload[1..]);
    let caps = u64::from_be_bytes(b);
    // Java's decode returns a signed long, with -1 as the error value; a mask of all ones is
    // therefore indistinguishable from an error there, so we mirror that: negative means invalid.
    if caps >> 63 == 1 {
        None
    } else {
        Some(caps)
    }
}
