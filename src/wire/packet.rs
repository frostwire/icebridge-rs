//! The rUDP v2 packet: a 22-byte header followed by up to 1152 payload bytes.
//!
//! ```text
//! magic(2)=0x4677 | version(1)=2 | type(1) | connectionId(8) | sequence(4) | ackThrough(4)
//! | payloadLen(2) | payload(payloadLen)
//! ```
//!
//! All integers are big-endian. A datagram is accepted only when its length is exactly
//! `22 + payloadLen`.
//!
//! ```
//! use icebridge::wire::packet::{encode, PacketType, PacketView};
//!
//! let mut buf = [0u8; 64];
//! let n = encode(&mut buf, PacketType::Data, 7, 1, 0, b"hi")?;
//! let view = PacketView::decode(&buf[..n])?;
//! assert_eq!(view.packet_type(), PacketType::Data);
//! assert_eq!(view.connection_id(), 7);
//! assert_eq!(view.payload(), b"hi");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::PROTOCOL_VERSION;
use std::fmt;

/// Size of the fixed header in bytes.
pub const HEADER_SIZE: usize = crate::kernels::HEADER_SIZE;
/// Largest payload of a data fragment (`RudpPacket.MAX_FRAGMENT_PAYLOAD`).
pub const MAX_FRAGMENT_PAYLOAD: usize = crate::kernels::MAX_FRAGMENT_PAYLOAD;
/// Largest payload the wire accepts, leaving room for handshake signatures and tags.
pub const MAX_WIRE_PAYLOAD: usize = crate::kernels::MAX_WIRE_PAYLOAD;
/// The two magic bytes, ASCII "Fw".
pub const MAGIC: [u8; 2] = [0x46, 0x77];

/// The 14 packet types and their wire codes.
///
/// ```
/// use icebridge::wire::packet::PacketType;
/// assert_eq!(PacketType::Data.code(), 3);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Handshake initiation.
    Hello = 0x01,
    /// Handshake reply.
    HelloAck = 0x02,
    /// Reliable application data, one packet.
    Data = 0x03,
    /// Cumulative acknowledgement.
    DataAck = 0x04,
    /// NAT hole punch probe.
    HolePunch = 0x05,
    /// Reply to a hole punch probe.
    HolePunchResponse = 0x06,
    /// Mesh relay frame.
    Relay = 0x07,
    /// Reply to a relay frame.
    RelayResponse = 0x08,
    /// A non-final fragment of a larger message.
    DataFrag = 0x09,
    /// The final fragment of a larger message.
    DataEnd = 0x0A,
    /// Third handshake message.
    HelloFinish = 0x0B,
    /// Fourth handshake message.
    HelloReady = 0x0C,
    /// Path validation challenge.
    PathChallenge = 0x0D,
    /// Path validation response.
    PathResponse = 0x0E,
}

impl PacketType {
    /// The type for a wire code, or `None` when the code is unassigned.
    ///
    /// ```
    /// use icebridge::wire::packet::PacketType;
    /// assert_eq!(PacketType::from_code(14), Some(PacketType::PathResponse));
    /// assert_eq!(PacketType::from_code(0), None);
    /// ```
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0x01 => Self::Hello,
            0x02 => Self::HelloAck,
            0x03 => Self::Data,
            0x04 => Self::DataAck,
            0x05 => Self::HolePunch,
            0x06 => Self::HolePunchResponse,
            0x07 => Self::Relay,
            0x08 => Self::RelayResponse,
            0x09 => Self::DataFrag,
            0x0A => Self::DataEnd,
            0x0B => Self::HelloFinish,
            0x0C => Self::HelloReady,
            0x0D => Self::PathChallenge,
            0x0E => Self::PathResponse,
            _ => return None,
        })
    }

    /// The wire code.
    ///
    /// ```
    /// use icebridge::wire::packet::PacketType;
    /// assert_eq!(PacketType::Hello.code(), 1);
    /// ```
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Why a datagram is not an rUDP v2 packet. The Java node drops all of these silently.
///
/// ```
/// use icebridge::wire::packet::{DecodeError, PacketView};
/// assert_eq!(PacketView::decode(&[0; 4]), Err(DecodeError::Truncated));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than the 22-byte header.
    Truncated,
    /// The first two bytes are not `0x4677`.
    BadMagic,
    /// The version byte is not 2.
    BadVersion(u8),
    /// The type code is unassigned.
    UnknownType(u8),
    /// The declared payload length is over the limit or differs from the bytes present.
    BadLength,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("shorter than the rUDP header"),
            Self::BadMagic => f.write_str("bad rUDP magic"),
            Self::BadVersion(v) => write!(f, "unsupported rUDP version {v}"),
            Self::UnknownType(t) => write!(f, "unknown rUDP packet type {t}"),
            Self::BadLength => f.write_str("payload length does not match the datagram"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a packet cannot be encoded.
///
/// ```
/// use icebridge::wire::packet::{encode, EncodeError, PacketType};
/// let r = encode(&mut [0; 4], PacketType::Data, 1, 0, 0, b"");
/// assert_eq!(r, Err(EncodeError::BufferTooSmall));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The payload is over [`MAX_WIRE_PAYLOAD`].
    PayloadTooLarge,
    /// The output buffer is smaller than `HEADER_SIZE + payload.len()`.
    BufferTooSmall,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => f.write_str("rUDP payload exceeds the wire limit"),
            Self::BufferTooSmall => f.write_str("output buffer too small for the packet"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// A validated packet that borrows the datagram it was parsed from.
///
/// ```
/// use icebridge::wire::packet::{encode, PacketType, PacketView};
/// let mut b = [0u8; 32];
/// let n = encode(&mut b, PacketType::DataAck, 9, 3, 2, b"")?;
/// let v = PacketView::decode(&b[..n])?;
/// assert_eq!((v.sequence(), v.ack_through()), (3, 2));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketView<'a> {
    /// Packet type.
    ty: PacketType,
    /// Connection identifier.
    connection_id: u64,
    /// Sequence number.
    sequence: u32,
    /// Cumulative acknowledgement.
    ack_through: u32,
    /// Payload bytes.
    payload: &'a [u8],
}

impl<'a> PacketView<'a> {
    /// Parse a datagram. Allocation-free; never panics.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`] naming the first rule the datagram breaks.
    ///
    /// ```
    /// use icebridge::wire::packet::{DecodeError, PacketView};
    /// let mut dgram = [0u8; 22];
    /// dgram[..2].copy_from_slice(&[0x46, 0x77]);
    /// dgram[2] = 1; // version 1 is not accepted
    /// assert_eq!(PacketView::decode(&dgram), Err(DecodeError::BadVersion(1)));
    /// ```
    pub fn decode(datagram: &'a [u8]) -> Result<Self, DecodeError> {
        if datagram.len() < HEADER_SIZE {
            return Err(DecodeError::Truncated);
        }
        if datagram[0..2] != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        if datagram[2] != PROTOCOL_VERSION {
            return Err(DecodeError::BadVersion(datagram[2]));
        }
        let ty = PacketType::from_code(datagram[3]).ok_or(DecodeError::UnknownType(datagram[3]))?;
        let len = usize::from(u16::from_be_bytes([datagram[20], datagram[21]]));
        // proven in verify/Proof.lean (`declared_length_ok_spec`)
        if !crate::kernels::declared_length_ok(datagram.len(), len) {
            return Err(DecodeError::BadLength);
        }
        Ok(Self {
            ty,
            connection_id: u64::from_be_bytes(array(&datagram[4..12])),
            sequence: u32::from_be_bytes(array(&datagram[12..16])),
            ack_through: u32::from_be_bytes(array(&datagram[16..20])),
            payload: &datagram[HEADER_SIZE..],
        })
    }

    /// The packet type.
    ///
    /// ```
    /// use icebridge::wire::packet::{encode, PacketType, PacketView};
    /// let mut b = [0u8; 22];
    /// encode(&mut b, PacketType::HolePunch, 1, 0, 0, b"")?;
    /// assert_eq!(PacketView::decode(&b)?.packet_type(), PacketType::HolePunch);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn packet_type(&self) -> PacketType {
        self.ty
    }

    /// The 64-bit connection identifier (Java's signed `long`, reinterpreted).
    ///
    /// ```
    /// use icebridge::wire::packet::{encode, PacketType, PacketView};
    /// let mut b = [0u8; 22];
    /// encode(&mut b, PacketType::Data, u64::MAX, 0, 0, b"")?;
    /// assert_eq!(PacketView::decode(&b)?.connection_id(), u64::MAX);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn connection_id(&self) -> u64 {
        self.connection_id
    }

    /// The sequence number (Java's `int`, reinterpreted).
    ///
    /// ```
    /// use icebridge::wire::packet::{encode, PacketType, PacketView};
    /// let mut b = [0u8; 22];
    /// encode(&mut b, PacketType::Data, 1, 77, 0, b"")?;
    /// assert_eq!(PacketView::decode(&b)?.sequence(), 77);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The cumulative acknowledgement.
    ///
    /// ```
    /// use icebridge::wire::packet::{encode, PacketType, PacketView};
    /// let mut b = [0u8; 22];
    /// encode(&mut b, PacketType::DataAck, 1, 0, 5, b"")?;
    /// assert_eq!(PacketView::decode(&b)?.ack_through(), 5);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn ack_through(&self) -> u32 {
        self.ack_through
    }

    /// The payload bytes, borrowed from the datagram.
    ///
    /// ```
    /// use icebridge::wire::packet::{encode, PacketType, PacketView};
    /// let mut b = [0u8; 30];
    /// let n = encode(&mut b, PacketType::Data, 1, 0, 0, b"abc")?;
    /// assert_eq!(PacketView::decode(&b[..n])?.payload(), b"abc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Copy a slice whose length the caller has already checked into an array.
fn array<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    a
}

/// Write a packet into `out` and return the number of bytes written.
///
/// # Errors
///
/// [`EncodeError::PayloadTooLarge`] over 1152 payload bytes, [`EncodeError::BufferTooSmall`] when
/// `out` cannot hold the packet.
///
/// ```
/// use icebridge::wire::packet::{encode, EncodeError, PacketType};
/// let big = [0u8; 1153];
/// assert_eq!(encode(&mut [0; 2000], PacketType::Data, 1, 0, 0, &big), Err(EncodeError::PayloadTooLarge));
/// ```
pub fn encode(
    out: &mut [u8],
    ty: PacketType,
    connection_id: u64,
    sequence: u32,
    ack_through: u32,
    payload: &[u8],
) -> Result<usize, EncodeError> {
    if payload.len() > MAX_WIRE_PAYLOAD {
        return Err(EncodeError::PayloadTooLarge);
    }
    let total = HEADER_SIZE + payload.len();
    let out = out.get_mut(..total).ok_or(EncodeError::BufferTooSmall)?;
    out[0..2].copy_from_slice(&MAGIC);
    out[2] = PROTOCOL_VERSION;
    out[3] = ty.code();
    out[4..12].copy_from_slice(&connection_id.to_be_bytes());
    out[12..16].copy_from_slice(&sequence.to_be_bytes());
    out[16..20].copy_from_slice(&ack_through.to_be_bytes());
    // The length fits u16: it is at most MAX_WIRE_PAYLOAD.
    #[allow(clippy::cast_possible_truncation)]
    out[20..22].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[HEADER_SIZE..].copy_from_slice(payload);
    Ok(total)
}
