//! rUDP v2 authentication: the HELLO / HELLO_ACK handshake bodies and per-packet protection.
//!
//! Ed25519 signatures give integrity and peer authentication, not encryption or forward secrecy.
//! Everything here is a pure function of its inputs: nonces and the clock are parameters.
//!
//! * **HELLO** (168 bytes): `initiatorPub(32) | intendedResponder(32) | nonce(32) | timestamp i64 |
//!   signature(64)`. The intended responder is all zero for identity discovery.
//! * **HELLO_ACK** (192 bytes): `responderPub(32) | initiatorPub(32) | SHA-256(hello)(32) |
//!   nonce(32) | signature(64)`.
//! * The **transcript** is `SHA-256(hello || ack)`.
//! * Every later packet carries `body | signature(64)`, signing the domain, version, type,
//!   sender, recipient, transcript, connection id, sequence, ack, body length and body.
//!
//! ```
//! use icebridge::auth::{build_ack, build_hello, transcript, verify_ack, verify_hello_at};
//! use icebridge::identity::Identity;
//!
//! let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
//! let hello = build_hello(&a, 42, Some(b.public()), &[9; 32], 1_000);
//! assert!(verify_hello_at(42, &hello, 1_000));
//! let ack = build_ack(&b, 42, &hello, &[8; 32]).expect("a full HELLO");
//! assert!(verify_ack(42, &hello, &ack));
//! let _t = transcript(&hello, &ack);
//! ```

use crate::identity::{Identity, PeerKey};
use crate::wire::packet::{PacketType, MAX_WIRE_PAYLOAD};
use crate::wire::PROTOCOL_VERSION;
use sha2::{Digest, Sha256};

/// Domain separation prefix of every signed message.
pub const DOMAIN: &[u8; 27] = b"FrostWire-IceBridge-rUDP-v2";
/// Ed25519 signature length.
pub const SIGNATURE_LENGTH: usize = crate::kernels::SIGNATURE_LENGTH;
/// Length of a signed HELLO payload.
pub const HELLO_PAYLOAD_LENGTH: usize = 168;
/// Length of a signed HELLO_ACK payload.
pub const ACK_PAYLOAD_LENGTH: usize = 192;
/// How far a HELLO timestamp may differ from the local clock, in seconds.
pub const MAX_HELLO_SKEW_SEC: i64 = 60;

/// A signed HELLO payload.
///
/// ```
/// use icebridge::auth::{Hello, HELLO_PAYLOAD_LENGTH};
/// let h: Hello = [0; HELLO_PAYLOAD_LENGTH];
/// assert_eq!(h.len(), 168);
/// ```
pub type Hello = [u8; HELLO_PAYLOAD_LENGTH];
/// A signed HELLO_ACK payload.
///
/// ```
/// use icebridge::auth::{Ack, ACK_PAYLOAD_LENGTH};
/// let a: Ack = [0; ACK_PAYLOAD_LENGTH];
/// assert_eq!(a.len(), 192);
/// ```
pub type Ack = [u8; ACK_PAYLOAD_LENGTH];

/// Room for the largest handshake message: domain, version, role, cid and a 128-byte body.
const HS_MSG_MAX: usize = DOMAIN.len() + 2 + 8 + 128;

/// Room for the largest signed packet message.
const PACKET_MSG_MAX: usize = DOMAIN.len() + 2 + 32 + 32 + 32 + 8 + 4 + 4 + 4 + MAX_WIRE_PAYLOAD;

/// The bytes a handshake message signs: `domain | version | role | cid | body`.
fn handshake_bytes(role: PacketType, cid: u64, body: &[u8], out: &mut [u8; HS_MSG_MAX]) -> usize {
    let mut n = 0;
    let mut put = |s: &[u8]| {
        out[n..n + s.len()].copy_from_slice(s);
        n += s.len();
    };
    put(DOMAIN);
    put(&[PROTOCOL_VERSION, role.code()]);
    put(&cid.to_be_bytes());
    put(body);
    n
}

/// Build a signed HELLO. `expected` is the responder the caller means to reach, or `None` for
/// identity discovery (all zero on the wire). `timestamp_secs` is Unix seconds.
///
/// ```
/// use icebridge::auth::build_hello;
/// use icebridge::identity::Identity;
/// let hello = build_hello(&Identity::from_seed(&[1; 32]), 7, None, &[0; 32], 5);
/// assert_eq!(hello.len(), 168);
/// ```
#[must_use]
pub fn build_hello(
    identity: &Identity,
    cid: u64,
    expected: Option<&[u8; 32]>,
    nonce: &[u8; 32],
    timestamp_secs: u64,
) -> Hello {
    let mut out = [0u8; HELLO_PAYLOAD_LENGTH];
    out[0..32].copy_from_slice(identity.public());
    if let Some(e) = expected {
        out[32..64].copy_from_slice(e);
    }
    out[64..96].copy_from_slice(nonce);
    out[96..104].copy_from_slice(&timestamp_secs.to_be_bytes());
    sign_handshake(identity, PacketType::Hello, cid, &mut out);
    out
}

/// Sign `payload[..len-64]` in place as a handshake message of the given role.
fn sign_handshake(identity: &Identity, role: PacketType, cid: u64, payload: &mut [u8]) {
    let body_len = payload.len() - SIGNATURE_LENGTH;
    let mut msg = [0u8; HS_MSG_MAX];
    let n = handshake_bytes(role, cid, &payload[..body_len], &mut msg);
    let sig = identity.sign(&msg[..n]);
    payload[body_len..].copy_from_slice(&sig);
}

/// Verify the signature of a handshake payload against the key it carries in bytes 0..32.
fn verify_body(role: PacketType, cid: u64, payload: &[u8]) -> bool {
    let Some(body_len) = payload.len().checked_sub(SIGNATURE_LENGTH) else {
        return false;
    };
    if !(32..=128).contains(&body_len) {
        return false;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&payload[..32]);
    let Some(key) = PeerKey::new(&pk) else {
        return false;
    };
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&payload[body_len..]);
    let mut msg = [0u8; HS_MSG_MAX];
    let n = handshake_bytes(role, cid, &payload[..body_len], &mut msg);
    key.verify(&msg[..n], &sig)
}

/// Verify a HELLO: exact length, timestamp within 60 s of `now_secs`, valid signature by the key
/// it names.
///
/// ```
/// use icebridge::auth::{build_hello, verify_hello_at};
/// use icebridge::identity::Identity;
/// let h = build_hello(&Identity::from_seed(&[1; 32]), 7, None, &[0; 32], 1000);
/// assert!(verify_hello_at(7, &h, 1060));
/// assert!(!verify_hello_at(7, &h, 1061)); // too old
/// assert!(!verify_hello_at(8, &h, 1000)); // other connection
/// ```
#[must_use]
pub fn verify_hello_at(cid: u64, payload: &[u8], now_secs: i64) -> bool {
    if payload.len() != HELLO_PAYLOAD_LENGTH {
        return false;
    }
    let mut ts = [0u8; 8];
    ts.copy_from_slice(&payload[96..104]);
    let ts = i64::from_be_bytes(ts);
    ts >= now_secs.saturating_sub(MAX_HELLO_SKEW_SEC)
        && ts <= now_secs.saturating_add(MAX_HELLO_SKEW_SEC)
        && verify_body(PacketType::Hello, cid, payload)
}

/// Verify only the HELLO signature and length, ignoring the clock.
///
/// ```
/// use icebridge::auth::{build_hello, verify_hello_signature};
/// use icebridge::identity::Identity;
/// let h = build_hello(&Identity::from_seed(&[1; 32]), 7, None, &[0; 32], 1000);
/// assert!(verify_hello_signature(7, &h));
/// assert!(!verify_hello_signature(7, &h[..167]));
/// ```
#[must_use]
pub fn verify_hello_signature(cid: u64, payload: &[u8]) -> bool {
    payload.len() == HELLO_PAYLOAD_LENGTH && verify_body(PacketType::Hello, cid, payload)
}

/// Whether a HELLO is meant for `public`: its intended-responder field is zero or equals it. A
/// payload that is not exactly 168 bytes is intended for nobody.
///
/// ```
/// use icebridge::auth::{build_hello, intended_for};
/// use icebridge::identity::Identity;
/// let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
/// let h = build_hello(&a, 7, Some(b.public()), &[0; 32], 0);
/// assert!(intended_for(&h, b.public()));
/// assert!(!intended_for(&h, a.public()));
/// ```
#[must_use]
pub fn intended_for(hello: &[u8], public: &[u8; 32]) -> bool {
    hello.len() == HELLO_PAYLOAD_LENGTH && {
        let expected = &hello[32..64];
        expected.iter().all(|&b| b == 0) || expected == public
    }
}

/// SHA-256 of a byte string.
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Build the responder's HELLO_ACK for a received `hello`; `None` when it is not a full HELLO.
/// The caller must have verified the HELLO first.
///
/// ```
/// use icebridge::auth::{build_ack, build_hello};
/// use icebridge::identity::Identity;
/// let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
/// let hello = build_hello(&a, 1, None, &[0; 32], 0);
/// assert!(build_ack(&b, 1, &hello, &[3; 32]).is_some());
/// assert!(build_ack(&b, 1, &hello[..10], &[3; 32]).is_none());
/// ```
#[must_use]
pub fn build_ack(identity: &Identity, cid: u64, hello: &[u8], nonce: &[u8; 32]) -> Option<Ack> {
    if hello.len() != HELLO_PAYLOAD_LENGTH {
        return None;
    }
    let mut out = [0u8; ACK_PAYLOAD_LENGTH];
    out[0..32].copy_from_slice(identity.public());
    out[32..64].copy_from_slice(&hello[0..32]);
    out[64..96].copy_from_slice(&sha256(&[hello]));
    out[96..128].copy_from_slice(nonce);
    sign_handshake(identity, PacketType::HelloAck, cid, &mut out);
    Some(out)
}

/// The initiator's check of a HELLO_ACK: it names us, digests our HELLO, comes from a responder
/// the HELLO was intended for, and is signed by that responder.
///
/// ```
/// use icebridge::auth::{build_ack, build_hello, verify_ack};
/// use icebridge::identity::Identity;
/// let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
/// let hello = build_hello(&a, 1, Some(b.public()), &[0; 32], 0);
/// let ack = build_ack(&b, 1, &hello, &[3; 32]).expect("full hello");
/// assert!(verify_ack(1, &hello, &ack));
/// assert!(!verify_ack(2, &hello, &ack));
/// ```
#[must_use]
pub fn verify_ack(cid: u64, hello: &[u8], ack: &[u8]) -> bool {
    if hello.len() != HELLO_PAYLOAD_LENGTH || ack.len() != ACK_PAYLOAD_LENGTH {
        return false;
    }
    let mut responder = [0u8; 32];
    responder.copy_from_slice(&ack[0..32]);
    hello[0..32] == ack[32..64]
        && sha256(&[hello])[..] == ack[64..96]
        && intended_for(hello, &responder)
        && verify_body(PacketType::HelloAck, cid, ack)
}

/// The session transcript, `SHA-256(hello || ack)`.
///
/// ```
/// use icebridge::auth::transcript;
/// assert_eq!(transcript(&[1], &[2]), transcript(&[1], &[2]));
/// assert_ne!(transcript(&[1], &[2]), transcript(&[2], &[1]));
/// ```
#[must_use]
pub fn transcript(hello: &[u8], ack: &[u8]) -> [u8; 32] {
    sha256(&[hello, ack])
}

/// The header fields a protected packet signs besides sender, recipient and transcript.
///
/// ```
/// use icebridge::auth::PacketMeta;
/// use icebridge::wire::packet::PacketType;
/// let m = PacketMeta { ty: PacketType::Data, cid: 1, sequence: 2, ack_through: 3 };
/// assert_eq!(m.sequence, 2);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PacketMeta {
    /// Packet type.
    pub ty: PacketType,
    /// Connection id.
    pub cid: u64,
    /// Sequence number.
    pub sequence: u32,
    /// Cumulative acknowledgement.
    pub ack_through: u32,
}

/// Assemble the message a protected packet signs. Returns the length used in `buf`.
fn packet_bytes(
    sender: &[u8; 32],
    recipient: &[u8; 32],
    transcript: &[u8; 32],
    meta: &PacketMeta,
    body: &[u8],
    buf: &mut [u8; PACKET_MSG_MAX],
) -> usize {
    let mut n = 0;
    let mut put = |s: &[u8]| {
        buf[n..n + s.len()].copy_from_slice(s);
        n += s.len();
    };
    put(DOMAIN);
    put(&[PROTOCOL_VERSION, meta.ty.code()]);
    put(sender);
    put(recipient);
    put(transcript);
    put(&meta.cid.to_be_bytes());
    put(&meta.sequence.to_be_bytes());
    put(&meta.ack_through.to_be_bytes());
    // The body is at most MAX_WIRE_PAYLOAD bytes (checked by callers), so this fits u32.
    #[allow(clippy::cast_possible_truncation)]
    put(&(body.len() as u32).to_be_bytes());
    put(body);
    n
}

/// Append the message a protected packet signs to `out` (the same bytes [`unprotect`] verifies),
/// so a caller can verify many signatures together with [`crate::identity::verify_batch`].
///
/// ```
/// use icebridge::auth::{signed_packet_message, PacketMeta};
/// use icebridge::wire::packet::PacketType;
/// let meta = PacketMeta { ty: PacketType::Data, cid: 1, sequence: 2, ack_through: 3 };
/// let mut out = Vec::new();
/// signed_packet_message(&mut out, &[1; 32], &[2; 32], &[3; 32], &meta, b"body");
/// assert_eq!(out.len(), 27 + 2 + 96 + 8 + 4 + 4 + 4 + 4);
/// ```
pub fn signed_packet_message(
    out: &mut Vec<u8>,
    sender: &[u8; 32],
    recipient: &[u8; 32],
    transcript: &[u8; 32],
    meta: &PacketMeta,
    body: &[u8],
) {
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&[PROTOCOL_VERSION, meta.ty.code()]);
    out.extend_from_slice(sender);
    out.extend_from_slice(recipient);
    out.extend_from_slice(transcript);
    out.extend_from_slice(&meta.cid.to_be_bytes());
    out.extend_from_slice(&meta.sequence.to_be_bytes());
    out.extend_from_slice(&meta.ack_through.to_be_bytes());
    // Bodies are at most MAX_WIRE_PAYLOAD bytes, so the length fits u32.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
}

/// Why a packet cannot be protected.
///
/// ```
/// use icebridge::auth::{protect, ProtectError, PacketMeta};
/// use icebridge::identity::Identity;
/// use icebridge::wire::packet::PacketType;
/// let id = Identity::from_seed(&[1; 32]);
/// let meta = PacketMeta { ty: PacketType::Data, cid: 1, sequence: 0, ack_through: 0 };
/// let r = protect(&id, &[2; 32], &[3; 32], &meta, &[0; 1100], &mut [0; 2000]);
/// assert_eq!(r, Err(ProtectError::TooLarge));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectError {
    /// Body plus signature would exceed the wire payload limit.
    TooLarge,
    /// The output buffer is smaller than body plus signature.
    BufferTooSmall,
}

impl std::fmt::Display for ProtectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "protected payload exceeds the wire limit",
            Self::BufferTooSmall => "output buffer too small for the protected payload",
        })
    }
}

impl std::error::Error for ProtectError {}

/// Sign a packet for `peer` and write `body | signature` into `out`, returning its length.
///
/// # Errors
///
/// [`ProtectError::TooLarge`] when body plus signature exceeds 1152 bytes,
/// [`ProtectError::BufferTooSmall`] when `out` is shorter than that.
///
/// ```
/// use icebridge::auth::{protect, unprotect, PacketMeta};
/// use icebridge::identity::{Identity, PeerKey};
/// use icebridge::wire::packet::PacketType;
/// let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
/// let t = [5u8; 32];
/// let meta = PacketMeta { ty: PacketType::Data, cid: 1, sequence: 2, ack_through: 3 };
/// let mut out = [0u8; 100];
/// let n = protect(&a, b.public(), &t, &meta, b"hello", &mut out)?;
/// let key = PeerKey::new(a.public()).expect("key");
/// assert_eq!(unprotect(&key, a.public(), b.public(), &t, &meta, &out[..n]), Some(&b"hello"[..]));
/// # Ok::<(), icebridge::auth::ProtectError>(())
/// ```
pub fn protect(
    identity: &Identity,
    peer: &[u8; 32],
    transcript: &[u8; 32],
    meta: &PacketMeta,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, ProtectError> {
    let total = body.len() + SIGNATURE_LENGTH;
    if total > MAX_WIRE_PAYLOAD {
        return Err(ProtectError::TooLarge);
    }
    let out = out.get_mut(..total).ok_or(ProtectError::BufferTooSmall)?;
    let mut buf = [0u8; PACKET_MSG_MAX];
    let n = packet_bytes(identity.public(), peer, transcript, meta, body, &mut buf);
    let sig = identity.sign(&buf[..n]);
    out[..body.len()].copy_from_slice(body);
    out[body.len()..].copy_from_slice(&sig);
    Ok(total)
}

/// Verify a protected payload from `peer` (whose parsed key is `peer_key`) addressed to `local`,
/// returning the body on success. Allocation-free.
///
/// ```
/// use icebridge::auth::{unprotect, PacketMeta};
/// use icebridge::identity::{Identity, PeerKey};
/// use icebridge::wire::packet::PacketType;
/// let a = Identity::from_seed(&[1; 32]);
/// let key = PeerKey::new(a.public()).expect("key");
/// let meta = PacketMeta { ty: PacketType::Data, cid: 1, sequence: 2, ack_through: 3 };
/// // Anything shorter than a signature is rejected.
/// assert_eq!(unprotect(&key, a.public(), &[0; 32], &[0; 32], &meta, &[0; 63]), None);
/// ```
#[must_use]
pub fn unprotect<'a>(
    peer_key: &PeerKey,
    peer: &[u8; 32],
    local: &[u8; 32],
    transcript: &[u8; 32],
    meta: &PacketMeta,
    payload: &'a [u8],
) -> Option<&'a [u8]> {
    let body_len = payload.len().checked_sub(SIGNATURE_LENGTH)?;
    if body_len > MAX_WIRE_PAYLOAD {
        return None;
    }
    let (body, sig) = payload.split_at(body_len);
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig);
    let mut buf = [0u8; PACKET_MSG_MAX];
    let n = packet_bytes(peer, local, transcript, meta, body, &mut buf);
    peer_key.verify(&buf[..n], &sig_arr).then_some(body)
}
