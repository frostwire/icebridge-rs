//! Scalar kernels of the rUDP checks on untrusted datagrams, each with a machine-checked proof.
//!
//! Every function here takes and returns plain integers, booleans or a fieldless enum, uses no
//! references, slices, structs or library calls, and the file depends on nothing (not even on
//! the rest of this crate). That keeps it inside the subset of Rust that
//! [Anneal](https://github.com/google/anneal) verifies: `verify/` compiles this file on its own
//! as a crate, captures its MIR and checks the Lean proofs in `verify/Proof.lean` against the
//! specifications in `verify/Spec.lean`. The rest of the crate calls these functions and uses
//! these constants, so the proven code is the code that runs. See `docs/verification.md` for
//! what is proven, how to run it and its limits.
//!
//! The proofs are about the release build (`-Coverflow-checks=no`, where arithmetic wraps); each
//! specification states the result in terms of unbounded integers, so where it pins an
//! arithmetic value, that value did not wrap.

/// Size of the fixed rUDP header in bytes.
pub const HEADER_SIZE: usize = 22;
/// Largest payload of a data fragment (`RudpPacket.MAX_FRAGMENT_PAYLOAD`).
pub const MAX_FRAGMENT_PAYLOAD: usize = 1024;
/// Largest payload the wire accepts, leaving room for handshake signatures and tags.
pub const MAX_WIRE_PAYLOAD: usize = MAX_FRAGMENT_PAYLOAD + 128;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LENGTH: usize = 64;
/// Most fragments in one group.
pub const MAX_FRAGMENTS_PER_GROUP: u32 = 256;
/// Largest assembled message.
pub const MAX_ASSEMBLED_SIZE: usize = 256 * 1024;
/// Most inbound packets a session buffers ahead of a gap (the peer's send window).
pub const MAX_BUFFERED_INBOUND: u32 = 32;

/// Whether the payload length `declared` in an rUDP header is acceptable for a datagram of
/// `datagram_len` bytes: at most [`MAX_WIRE_PAYLOAD`] and exactly the bytes after the header.
///
/// ```
/// use icebridge::kernels::declared_length_ok;
/// assert!(declared_length_ok(22 + 5, 5));
/// assert!(!declared_length_ok(22 + 5, 4)); // trailing bytes
/// assert!(!declared_length_ok(10, 0)); // shorter than the header
/// ```
#[must_use]
pub fn declared_length_ok(datagram_len: usize, declared: usize) -> bool {
    datagram_len >= HEADER_SIZE
        && declared <= MAX_WIRE_PAYLOAD
        && datagram_len - HEADER_SIZE == declared
}

/// Whether a fragment header can belong to a group: `index` of `total` fragments, with `last`
/// set on exactly the final one, carrying `chunk_len` bytes (at least one, at most
/// [`MAX_FRAGMENT_PAYLOAD`]). Accepted headers index a group of at most
/// [`MAX_FRAGMENTS_PER_GROUP`] slots in bounds.
///
/// ```
/// use icebridge::kernels::fragment_header_ok;
/// assert!(fragment_header_ok(1, 2, true, 10));
/// assert!(!fragment_header_ok(2, 2, true, 10)); // index past the end
/// assert!(!fragment_header_ok(0, 2, true, 10)); // `last` on a middle fragment
/// assert!(!fragment_header_ok(0, 0, true, 10)); // empty group
/// ```
#[must_use]
pub fn fragment_header_ok(index: u32, total: u32, last: bool, chunk_len: usize) -> bool {
    !(total == 0
        || total > MAX_FRAGMENTS_PER_GROUP
        || index >= total
        || last != (index == total - 1)
        || chunk_len == 0
        || chunk_len > MAX_FRAGMENT_PAYLOAD)
}

/// Whether `chunk_len` more bytes fit in a group already holding `bytes` without exceeding
/// [`MAX_ASSEMBLED_SIZE`].
///
/// ```
/// use icebridge::kernels::{assembled_fits, MAX_ASSEMBLED_SIZE};
/// assert!(assembled_fits(MAX_ASSEMBLED_SIZE - 10, 10));
/// assert!(!assembled_fits(MAX_ASSEMBLED_SIZE - 10, 11));
/// assert!(!assembled_fits(0, usize::MAX));
/// ```
#[must_use]
pub fn assembled_fits(bytes: usize, chunk_len: usize) -> bool {
    chunk_len <= MAX_ASSEMBLED_SIZE && bytes <= MAX_ASSEMBLED_SIZE - chunk_len
}

/// Whether `count` more local sequence numbers, starting at `next`, fit before the 32-bit space
/// is exhausted (sequence 0 is reserved, so `next == 0` means exhausted).
///
/// ```
/// use icebridge::kernels::has_sequence_capacity;
/// assert!(has_sequence_capacity(1, 3));
/// assert!(has_sequence_capacity(u32::MAX, 1));
/// assert!(!has_sequence_capacity(u32::MAX, 2));
/// assert!(!has_sequence_capacity(0, 1)); // exhausted
/// ```
#[must_use]
pub fn has_sequence_capacity(next: u32, count: usize) -> bool {
    count > 0 && next != 0 && (count as u64) <= 0x1_0000_0000 - next as u64
}

/// Whether an inbound `sequence` is the next in order after `received_through`, the highest
/// contiguous sequence received. A session never accepts a sequence past `u32::MAX`.
///
/// ```
/// use icebridge::kernels::is_next_in_order;
/// assert!(is_next_in_order(4, 5));
/// assert!(!is_next_in_order(4, 4)); // duplicate
/// assert!(!is_next_in_order(u32::MAX, 0)); // no wrap-around
/// ```
#[must_use]
pub fn is_next_in_order(received_through: u32, sequence: u32) -> bool {
    received_through != u32::MAX && sequence == received_through + 1
}

/// Whether an inbound `sequence` may wait in the reorder buffer: it is between 2 and
/// [`MAX_BUFFERED_INBOUND`] past `received_through`, without wrapping past `u32::MAX`.
///
/// Sequences never wrap ([`is_next_in_order`] stops at `u32::MAX`, as the Java node does), so
/// a sequence at or behind `received_through` could never be delivered; buffering it would
/// hold a slot until the session ends.
///
/// ```
/// use icebridge::kernels::is_bufferable;
/// assert!(is_bufferable(10, 12));
/// assert!(!is_bufferable(10, 11)); // next in order, not ahead of a gap
/// assert!(!is_bufferable(10, 43)); // past the window
/// assert!(is_bufferable(u32::MAX - 2, u32::MAX));
/// assert!(!is_bufferable(u32::MAX - 1, 1)); // across the wrap: never deliverable
/// ```
#[must_use]
pub fn is_bufferable(received_through: u32, sequence: u32) -> bool {
    sequence > received_through
        && sequence - received_through >= 2
        && sequence - received_through <= MAX_BUFFERED_INBOUND
}

/// [`ack_verdict`]: the acknowledgement claims a sequence never sent; drop the packet.
pub const ACK_INVALID: u8 = 0;
/// [`ack_verdict`]: nothing new is acknowledged.
pub const ACK_STALE: u8 = 1;
/// [`ack_verdict`]: new packets are acknowledged; advance to the acknowledged sequence.
pub const ACK_ADVANCE: u8 = 2;

/// Classify a cumulative acknowledgement through `ack_through` when `highest_sent` is the highest
/// sequence sent and `acked_through` the highest already acknowledged: [`ACK_INVALID`],
/// [`ACK_STALE`] or [`ACK_ADVANCE`] (a code rather than an enum: building an enum value is
/// outside the verified scalar subset).
///
/// ```
/// use icebridge::kernels::{ack_verdict, ACK_ADVANCE, ACK_INVALID, ACK_STALE};
/// assert_eq!(ack_verdict(6, 5, 1), ACK_INVALID);
/// assert_eq!(ack_verdict(1, 5, 1), ACK_STALE);
/// assert_eq!(ack_verdict(5, 5, 1), ACK_ADVANCE);
/// ```
#[must_use]
pub fn ack_verdict(ack_through: u32, highest_sent: u32, acked_through: u32) -> u8 {
    if ack_through > highest_sent {
        ACK_INVALID
    } else if ack_through <= acked_through {
        ACK_STALE
    } else {
        ACK_ADVANCE
    }
}

/// Bytes a pending packet is accounted for: its plaintext and its signed datagram, each the
/// payload plus header and signature. Saturates at `u64::MAX`.
///
/// ```
/// use icebridge::kernels::retained_cost;
/// assert_eq!(retained_cost(10), 2 * (22 + 10 + 64));
/// assert_eq!(retained_cost(usize::MAX), u64::MAX);
/// ```
#[must_use]
pub fn retained_cost(payload_len: usize) -> u64 {
    let overhead = (HEADER_SIZE + SIGNATURE_LENGTH) as u64;
    let len = payload_len as u64;
    if len > u64::MAX / 2 - overhead {
        u64::MAX
    } else {
        2 * (overhead + len)
    }
}
