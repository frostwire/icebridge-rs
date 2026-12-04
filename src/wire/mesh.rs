//! The IBP1 envelope that frames every mesh application payload.
//!
//! ```text
//! "IBP1"(4) | protocolId u16 BE | payload(1..)
//! ```
//!
//! ```
//! use icebridge::wire::mesh::{encode, MeshView, SEARCH};
//!
//! let mut buf = [0u8; 16];
//! let n = encode(&mut buf, 0, b"{}")?; // 0 (unspecified) is stored as SEARCH
//! let m = MeshView::decode(&buf[..n])?;
//! assert_eq!((m.protocol_id(), m.payload()), (SEARCH, &b"{}"[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

/// The magic prefix.
pub const MAGIC: [u8; 4] = *b"IBP1";
/// Magic plus protocol id.
pub const HEADER_LENGTH: usize = 6;

/// Unspecified; demultiplexed as [`SEARCH`].
pub const UNSPECIFIED: u16 = 0;
/// Distributed search.
pub const SEARCH: u16 = 1;
/// Peer chat (reserved).
pub const CHAT: u16 = 2;
/// Torrent and index metadata exchange.
pub const METADATA: u16 = 3;
/// Pub/sub channels (reserved).
pub const PUBSUB: u16 = 4;
/// Distributed AI tasks (reserved).
pub const AI: u16 = 5;
/// Node telemetry (reserved).
pub const TELEMETRY: u16 = 6;
/// File synchronization (reserved).
pub const FILESYNC: u16 = 7;
/// Bounded keyword fingerprint announcement.
pub const INDEX_DIGEST: u16 = 8;
/// Node capability announcement.
pub const NODE_META: u16 = 9;
/// OR of a node's leaf digests.
pub const CLUSTER_DIGEST: u16 = 10;
/// Signed catalog request and manifest.
pub const CATALOG: u16 = 11;

/// Map [`UNSPECIFIED`] to [`SEARCH`]; every other id is unchanged.
///
/// ```
/// use icebridge::wire::mesh::{effective, SEARCH};
/// assert_eq!(effective(0), SEARCH);
/// assert_eq!(effective(9), 9);
/// ```
#[must_use]
pub const fn effective(protocol_id: u16) -> u16 {
    if protocol_id == UNSPECIFIED {
        SEARCH
    } else {
        protocol_id
    }
}

/// Whether the id is one this version knows (`SEARCH..=CATALOG` after mapping).
///
/// ```
/// use icebridge::wire::mesh::is_known;
/// assert!(is_known(11));
/// assert!(!is_known(12));
/// ```
#[must_use]
pub const fn is_known(protocol_id: u16) -> bool {
    let id = effective(protocol_id);
    id >= SEARCH && id <= CATALOG
}

/// The log name of a protocol id, or `None` for an id outside the table.
///
/// ```
/// use icebridge::wire::mesh::name;
/// assert_eq!(name(9), Some("NODE_META"));
/// assert_eq!(name(300), None);
/// ```
#[must_use]
pub const fn name(protocol_id: u16) -> Option<&'static str> {
    Some(match effective(protocol_id) {
        SEARCH => "SEARCH",
        CHAT => "CHAT",
        METADATA => "METADATA",
        PUBSUB => "PUBSUB",
        AI => "AI",
        TELEMETRY => "TELEMETRY",
        FILESYNC => "FILESYNC",
        INDEX_DIGEST => "INDEX_DIGEST",
        NODE_META => "NODE_META",
        CLUSTER_DIGEST => "CLUSTER_DIGEST",
        CATALOG => "CATALOG",
        _ => return None,
    })
}

/// Why an envelope is rejected.
///
/// ```
/// use icebridge::wire::mesh::{MeshError, MeshView};
/// assert_eq!(MeshView::decode(b"IBP1"), Err(MeshError::TooShort));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshError {
    /// Shorter than the header.
    TooShort,
    /// Does not start with `IBP1`.
    BadMagic,
    /// The payload is empty.
    EmptyPayload,
    /// The output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "wire too short for mesh envelope",
            Self::BadMagic => "missing IBP1 mesh envelope magic",
            Self::EmptyPayload => "empty framed payload",
            Self::BufferTooSmall => "output buffer too small for the envelope",
        })
    }
}

impl std::error::Error for MeshError {}

/// A validated envelope borrowing its bytes.
///
/// ```
/// use icebridge::wire::mesh::MeshView;
/// let v = MeshView::decode(b"IBP1\0\x09abc")?;
/// assert_eq!(v.protocol_id(), 9);
/// # Ok::<(), icebridge::wire::mesh::MeshError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshView<'a> {
    /// Protocol id as found on the wire.
    protocol_id: u16,
    /// Payload after the header.
    payload: &'a [u8],
}

impl<'a> MeshView<'a> {
    /// Parse an envelope. The protocol id is returned as sent, without mapping.
    ///
    /// # Errors
    ///
    /// [`MeshError::TooShort`], [`MeshError::BadMagic`] or [`MeshError::EmptyPayload`].
    ///
    /// ```
    /// use icebridge::wire::mesh::{MeshError, MeshView};
    /// assert_eq!(MeshView::decode(b"XXXX\0\x01a"), Err(MeshError::BadMagic));
    /// assert_eq!(MeshView::decode(b"IBP1\0\x01"), Err(MeshError::EmptyPayload));
    /// ```
    pub fn decode(wire: &'a [u8]) -> Result<Self, MeshError> {
        if wire.len() < HEADER_LENGTH {
            return Err(MeshError::TooShort);
        }
        if wire[0..4] != MAGIC {
            return Err(MeshError::BadMagic);
        }
        if wire.len() == HEADER_LENGTH {
            return Err(MeshError::EmptyPayload);
        }
        Ok(Self {
            protocol_id: u16::from_be_bytes([wire[4], wire[5]]),
            payload: &wire[HEADER_LENGTH..],
        })
    }

    /// The protocol id from the wire.
    ///
    /// ```
    /// use icebridge::wire::mesh::MeshView;
    /// assert_eq!(MeshView::decode(b"IBP1\x01\x2cz")?.protocol_id(), 300);
    /// # Ok::<(), icebridge::wire::mesh::MeshError>(())
    /// ```
    #[must_use]
    pub const fn protocol_id(&self) -> u16 {
        self.protocol_id
    }

    /// The application bytes.
    ///
    /// ```
    /// use icebridge::wire::mesh::MeshView;
    /// assert_eq!(MeshView::decode(b"IBP1\0\x01zz")?.payload(), b"zz");
    /// # Ok::<(), icebridge::wire::mesh::MeshError>(())
    /// ```
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Write an envelope into `out`; [`UNSPECIFIED`] is stored as [`SEARCH`].
///
/// # Errors
///
/// [`MeshError::EmptyPayload`] or [`MeshError::BufferTooSmall`].
///
/// ```
/// use icebridge::wire::mesh::{encode, MeshError};
/// let mut b = [0u8; 8];
/// assert_eq!(encode(&mut b, 1, b""), Err(MeshError::EmptyPayload));
/// assert_eq!(encode(&mut b, 0, b"z"), Ok(7));
/// assert_eq!(&b[..7], b"IBP1\0\x01z");
/// ```
pub fn encode(out: &mut [u8], protocol_id: u16, payload: &[u8]) -> Result<usize, MeshError> {
    if payload.is_empty() {
        return Err(MeshError::EmptyPayload);
    }
    let total = HEADER_LENGTH + payload.len();
    let out = out.get_mut(..total).ok_or(MeshError::BufferTooSmall)?;
    out[0..4].copy_from_slice(&MAGIC);
    out[4..6].copy_from_slice(&effective(protocol_id).to_be_bytes());
    out[HEADER_LENGTH..].copy_from_slice(payload);
    Ok(total)
}
