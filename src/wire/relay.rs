//! The RELAY frame carried in the payload of an rUDP `RELAY` packet.
//!
//! ```text
//! sourcePub(32) | targetPub(32) | hopTtl(1) | appPayload(1..=959)
//! ```
//!
//! ```
//! use icebridge::wire::relay::{encode, RelayView};
//!
//! let (src, dst) = ([1u8; 32], [2u8; 32]);
//! let mut buf = [0u8; 128];
//! let n = encode(&mut buf, &src, &dst, 3, b"hello")?;
//! let f = RelayView::decode(&buf[..n])?;
//! assert_eq!((f.hop_ttl(), f.app_payload()), (3, &b"hello"[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::packet::MAX_FRAGMENT_PAYLOAD;
use std::fmt;

/// Bytes before the application payload.
pub const HEADER_LENGTH: usize = 32 + 32 + 1;
/// Default hop budget (`IceBridgeTopology.DEFAULT_MESH_HOP_TTL`).
pub const DEFAULT_HOP_TTL: u8 = 3;
/// Largest application payload so the frame fits one unfragmented rUDP packet.
pub const MAX_APP_PAYLOAD: usize = MAX_FRAGMENT_PAYLOAD - HEADER_LENGTH;

/// Why a relay frame is rejected.
///
/// ```
/// use icebridge::wire::relay::{RelayError, RelayView};
/// assert_eq!(RelayView::decode(&[0; 65]), Err(RelayError::TooShort));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayError {
    /// No application payload (header only or shorter).
    TooShort,
    /// The application payload is over [`MAX_APP_PAYLOAD`].
    TooLarge,
    /// The output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "relay frame too short",
            Self::TooLarge => "relay app payload too large",
            Self::BufferTooSmall => "output buffer too small for the relay frame",
        })
    }
}

impl std::error::Error for RelayError {}

/// A validated relay frame borrowing its bytes.
///
/// ```
/// use icebridge::wire::relay::{encode, RelayView};
/// let mut b = [0u8; 80];
/// let n = encode(&mut b, &[1; 32], &[2; 32], 3, b"x")?;
/// let v = RelayView::decode(&b[..n])?;
/// assert_eq!(v.app_payload(), b"x");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayView<'a> {
    /// The whole frame.
    wire: &'a [u8],
}

impl<'a> RelayView<'a> {
    /// Parse a frame; the payload must be 1 to 959 bytes.
    ///
    /// # Errors
    ///
    /// [`RelayError::TooShort`] or [`RelayError::TooLarge`].
    ///
    /// ```
    /// use icebridge::wire::relay::{RelayError, RelayView};
    /// let big = [0u8; 65 + 960];
    /// assert_eq!(RelayView::decode(&big), Err(RelayError::TooLarge));
    /// ```
    pub fn decode(wire: &'a [u8]) -> Result<Self, RelayError> {
        if wire.len() <= HEADER_LENGTH {
            return Err(RelayError::TooShort);
        }
        if wire.len() - HEADER_LENGTH > MAX_APP_PAYLOAD {
            return Err(RelayError::TooLarge);
        }
        Ok(Self { wire })
    }

    /// The Ed25519 key of the originator.
    ///
    /// ```
    /// use icebridge::wire::relay::{encode, RelayView};
    /// let mut b = [0u8; 80];
    /// let n = encode(&mut b, &[1; 32], &[2; 32], 3, b"x")?;
    /// assert_eq!(RelayView::decode(&b[..n])?.source_pub(), &[1; 32]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn source_pub(&self) -> &'a [u8; 32] {
        self.wire[0..32].try_into().unwrap_or(&[0; 32])
    }

    /// The Ed25519 key of the destination.
    ///
    /// ```
    /// use icebridge::wire::relay::{encode, RelayView};
    /// let mut b = [0u8; 80];
    /// let n = encode(&mut b, &[1; 32], &[2; 32], 3, b"x")?;
    /// assert_eq!(RelayView::decode(&b[..n])?.target_pub(), &[2; 32]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn target_pub(&self) -> &'a [u8; 32] {
        self.wire[32..64].try_into().unwrap_or(&[0; 32])
    }

    /// Remaining hops.
    ///
    /// ```
    /// use icebridge::wire::relay::{encode, RelayView};
    /// let mut b = [0u8; 80];
    /// let n = encode(&mut b, &[1; 32], &[2; 32], 999, b"x")?; // clamped
    /// assert_eq!(RelayView::decode(&b[..n])?.hop_ttl(), 255);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn hop_ttl(&self) -> u8 {
        self.wire[64]
    }

    /// The opaque application bytes (an IBP1 envelope).
    ///
    /// ```
    /// use icebridge::wire::relay::{encode, RelayView};
    /// let mut b = [0u8; 80];
    /// let n = encode(&mut b, &[1; 32], &[2; 32], 1, b"hey")?;
    /// assert_eq!(RelayView::decode(&b[..n])?.app_payload(), b"hey");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn app_payload(&self) -> &'a [u8] {
        &self.wire[HEADER_LENGTH..]
    }
}

/// Write a frame into `out`. `hop_ttl` is clamped to `0..=255` like the Java encoder.
///
/// # Errors
///
/// [`RelayError::TooShort`] for an empty payload, [`RelayError::TooLarge`] over 959 bytes,
/// [`RelayError::BufferTooSmall`] when `out` is short.
///
/// ```
/// use icebridge::wire::relay::{encode, RelayError};
/// let mut b = [0u8; 80];
/// assert_eq!(encode(&mut b, &[1; 32], &[2; 32], 1, b""), Err(RelayError::TooShort));
/// ```
pub fn encode(
    out: &mut [u8],
    source_pub: &[u8; 32],
    target_pub: &[u8; 32],
    hop_ttl: i32,
    app_payload: &[u8],
) -> Result<usize, RelayError> {
    if app_payload.is_empty() {
        return Err(RelayError::TooShort);
    }
    if app_payload.len() > MAX_APP_PAYLOAD {
        return Err(RelayError::TooLarge);
    }
    let total = HEADER_LENGTH + app_payload.len();
    let out = out.get_mut(..total).ok_or(RelayError::BufferTooSmall)?;
    out[0..32].copy_from_slice(source_pub);
    out[32..64].copy_from_slice(target_pub);
    // Clamped to 0..=255 just above, so the cast is lossless.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        out[64] = hop_ttl.clamp(0, 255) as u8;
    }
    out[HEADER_LENGTH..].copy_from_slice(app_payload);
    Ok(total)
}
