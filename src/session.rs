//! State of one rUDP association: sequence numbers, the retransmission queue and the handshake
//! transcript (`RudpSession` and `PendingPacket` in FrostWire).
//!
//! Sequence numbers are unsigned 32-bit values compared as such; sequence 0 is reserved for
//! handshake and control packets, so data starts at 1 and a session whose counter wraps to 0 is
//! exhausted and must be re-established.

use crate::auth::{Ack, Hello};
use crate::identity::PeerKey;
use crate::kernels;
use crate::wire::packet::PacketType;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;

/// Most packets a session may hold awaiting acknowledgement.
pub(crate) const MAX_PENDING_PACKETS: usize = 512;
/// Most bytes a session may retain (each pending packet counts twice: plain and signed copy).
pub(crate) const MAX_RETAINED_BYTES: u64 = 1024 * 1024;

/// An inbound packet that arrived ahead of a gap, verified and waiting for its turn.
pub(crate) struct Buffered {
    /// Packet type.
    pub(crate) ty: PacketType,
    /// Sequence number.
    pub(crate) sequence: u32,
    /// Cumulative acknowledgement carried by this packet.
    pub(crate) ack_through: u32,
    /// Payload (signature already removed).
    pub(crate) body: Vec<u8>,
}

/// An outbound packet awaiting acknowledgement.
pub(crate) struct Pending {
    /// Packet type.
    pub(crate) ty: PacketType,
    /// Sequence number (0 for handshake packets).
    pub(crate) sequence: u32,
    /// Cumulative ack field as of queueing.
    pub(crate) ack_through: u32,
    /// The plaintext payload.
    pub(crate) payload: Vec<u8>,
    /// The signed datagram, built on first send and resent verbatim.
    pub(crate) wire: Vec<u8>,
    /// Whether the packet has been sent.
    pub(crate) sent: bool,
    /// When it was queued, milliseconds.
    pub(crate) first_sent_ms: u64,
    /// When it was last transmitted, milliseconds.
    pub(crate) last_sent_ms: u64,
    /// Retransmissions so far.
    pub(crate) retries: u32,
}

impl Pending {
    /// Bytes a pending packet is accounted for: plaintext and signed copy.
    #[must_use]
    pub(crate) fn retained_cost(payload_len: usize) -> u64 {
        // proven in verify/Proof.lean (`retained_cost_spec`)
        crate::kernels::retained_cost(payload_len)
    }
}

/// Group id and index of a queued fragment.
fn fragment_header(p: &Pending) -> Option<([u8; 4], u32)> {
    if !matches!(p.ty, PacketType::DataFrag | PacketType::DataEnd) {
        return None;
    }
    let group = p.payload.get(0..4)?.try_into().ok()?;
    let index = p.payload.get(4..8)?.try_into().ok()?;
    Some((group, u32::from_be_bytes(index)))
}

/// Whether `p` is a later fragment of the message that `first` starts.
fn continues(first: &Pending, p: &Pending) -> bool {
    matches!(
        (fragment_header(first), fragment_header(p)),
        (Some((a, _)), Some((b, index))) if a == b && index > 0
    )
}

/// Running totals across all sessions, so admission control is O(1).
#[derive(Default, Clone, Copy, Debug)]
pub(crate) struct Totals {
    /// Packets pending in all sessions.
    pub(crate) packets: usize,
    /// Retained bytes in all sessions.
    pub(crate) bytes: u64,
}

/// One association with a peer.
pub(crate) struct Session {
    /// Connection id (the same value names the session at both ends).
    pub(crate) cid: u64,
    /// Where the peer is.
    pub(crate) remote_addr: SocketAddr,
    /// The peer's key, once known.
    remote_pub: Option<[u8; 32]>,
    /// The parsed key.
    remote_key: Option<PeerKey>,
    /// Whether we sent the first HELLO.
    pub(crate) initiator: bool,
    /// Whether the handshake is complete.
    pub(crate) authenticated: bool,
    /// The HELLO that opened the association.
    pub(crate) hello: Option<Box<Hello>>,
    /// The HELLO_ACK that answered it.
    pub(crate) ack: Option<Box<Ack>>,
    /// `SHA-256(hello || ack)`.
    pub(crate) transcript: Option<[u8; 32]>,
    /// Group id of the fragmented message being assembled.
    pub(crate) fragment_group: Option<u32>,
    /// When that group started, milliseconds.
    pub(crate) fragment_started_ms: u64,
    /// Index of the next fragment expected.
    pub(crate) next_fragment_index: u32,
    /// A new address the peer is writing from, awaiting a path response.
    pub(crate) candidate: Option<SocketAddr>,
    /// The challenge sent to it.
    pub(crate) path_challenge: Option<[u8; 32]>,
    /// When the challenge was sent, nanoseconds.
    pub(crate) path_challenge_ns: u64,
    /// Highest sequence sent so far.
    highest_sent: u32,
    /// Next sequence to assign; 0 means the space is exhausted.
    next_local_seq: u32,
    /// Highest of our sequences the peer acknowledged.
    acked_through_local: u32,
    /// Highest contiguous peer sequence received.
    received_through_remote: u32,
    /// Unacknowledged packets, ascending by sequence (0 first).
    pending: VecDeque<Pending>,
    /// Bytes retained by `pending`.
    retained_bytes: u64,
    /// Accepted packets not yet acknowledged to the peer.
    pub(crate) ack_unsent: u32,
    /// Verified packets that arrived ahead of a gap, by sequence.
    buffered: BTreeMap<u32, Buffered>,
    /// Last time this session did something, milliseconds.
    last_activity_ms: u64,
    /// When the session was created, milliseconds.
    pub(crate) created_ms: u64,
    /// When it was created, in the node's order of handshake events (milliseconds can tie).
    pub(crate) created_order: u64,
    /// When it authenticated, in the same order; 0 before that.
    pub(crate) authenticated_order: u64,
    /// HELLO_ACKs heard for this dial, so one dialled endpoint cannot use up their budget.
    pub(crate) acks_heard: u8,
    /// Last time the registry was refreshed from this session (wall-clock ms).
    pub(crate) last_registry_touch_ms: u64,
    /// The deadline this session is scheduled under, milliseconds.
    pub(crate) deadline_ms: Option<u64>,
}

impl Session {
    /// A new session.
    #[must_use]
    pub(crate) fn new(
        cid: u64,
        remote_addr: SocketAddr,
        remote_pub: Option<[u8; 32]>,
        initiator: bool,
        now_ms: u64,
    ) -> Self {
        let mut s = Self {
            cid,
            remote_addr,
            remote_pub: None,
            remote_key: None,
            initiator,
            authenticated: false,
            hello: None,
            ack: None,
            transcript: None,
            fragment_group: None,
            fragment_started_ms: 0,
            next_fragment_index: 0,
            candidate: None,
            path_challenge: None,
            path_challenge_ns: 0,
            highest_sent: 0,
            next_local_seq: 1,
            acked_through_local: 0,
            received_through_remote: 0,
            pending: VecDeque::new(),
            retained_bytes: 0,
            ack_unsent: 0,
            buffered: BTreeMap::new(),
            last_activity_ms: now_ms,
            created_ms: now_ms,
            created_order: 0,
            authenticated_order: 0,
            acks_heard: 0,
            last_registry_touch_ms: 0,
            deadline_ms: None,
        };
        if let Some(p) = remote_pub {
            s.set_remote_pub(&p);
        }
        s
    }

    /// The peer's key, if known.
    #[must_use]
    pub(crate) fn remote_pub(&self) -> Option<&[u8; 32]> {
        self.remote_pub.as_ref()
    }

    /// The peer's parsed key, if known and valid.
    #[must_use]
    pub(crate) fn remote_key(&self) -> Option<&PeerKey> {
        self.remote_key.as_ref()
    }

    /// Record the peer's key; the first value wins.
    pub(crate) fn set_remote_pub(&mut self, public: &[u8; 32]) {
        if self.remote_pub.is_none() {
            self.remote_pub = Some(*public);
            self.remote_key = PeerKey::new(public);
        }
    }

    /// Mark the handshake complete. Returns false (and changes nothing) when the key or the
    /// transcript is missing.
    pub(crate) fn authenticate(&mut self, now_ms: u64) -> bool {
        if self.remote_pub.is_none() || self.transcript.is_none() {
            return false;
        }
        self.authenticated = true;
        self.last_activity_ms = now_ms;
        true
    }

    /// Note activity at `now_ms`.
    pub(crate) fn mark_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = now_ms;
    }

    /// Last activity, milliseconds.
    #[must_use]
    pub(crate) fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms
    }

    /// Take the next local sequence number; `None` when the space is exhausted.
    pub(crate) fn next_local_sequence(&mut self) -> Option<u32> {
        if self.next_local_seq == 0 {
            return None;
        }
        let s = self.next_local_seq;
        self.next_local_seq = s.wrapping_add(1);
        Some(s)
    }

    /// Whether `count` more sequence numbers fit before the space is exhausted.
    #[must_use]
    pub(crate) fn has_sequence_capacity(&self, count: usize) -> bool {
        // proven in verify/Proof.lean (`has_sequence_capacity_spec`)
        crate::kernels::has_sequence_capacity(self.next_local_seq, count)
    }

    /// Highest of our sequences the peer acknowledged.
    #[must_use]
    pub(crate) fn acked_through_local(&self) -> u32 {
        self.acked_through_local
    }

    /// Highest contiguous peer sequence received.
    #[must_use]
    pub(crate) fn received_through_remote(&self) -> u32 {
        self.received_through_remote
    }

    /// Whether an acknowledgement does not claim more than we sent.
    #[must_use]
    pub(crate) fn valid_ack(&self, ack_through: u32) -> bool {
        ack_through <= self.highest_sent
    }

    /// Record that `sequence` has been transmitted.
    pub(crate) fn mark_sent(&mut self, sequence: u32) {
        if sequence > self.highest_sent {
            self.highest_sent = sequence;
        }
    }

    /// Apply a cumulative ack: drops acknowledged packets (sequence 0 included). Returns false
    /// when the ack is for something never sent.
    pub(crate) fn ack_local(&mut self, ack_through: u32, totals: &mut Totals) -> bool {
        // proven in verify/Proof.lean (`ack_verdict_spec`)
        match kernels::ack_verdict(ack_through, self.highest_sent, self.acked_through_local) {
            kernels::ACK_INVALID => return false,
            kernels::ACK_STALE => return true,
            _ => {}
        }
        self.acked_through_local = ack_through;
        while self
            .pending
            .front()
            .is_some_and(|p| p.sequence <= ack_through)
        {
            if let Some(p) = self.pending.pop_front() {
                self.release(&p, totals);
            }
        }
        true
    }

    /// Accept the next in-order inbound sequence. False for a duplicate, old packet or gap.
    pub(crate) fn receive_remote(&mut self, sequence: u32, now_ms: u64) -> bool {
        // proven in verify/Proof.lean (`is_next_in_order_spec`)
        if !crate::kernels::is_next_in_order(self.received_through_remote, sequence) {
            return false;
        }
        self.received_through_remote = sequence;
        self.last_activity_ms = now_ms;
        true
    }

    /// Keep a verified packet that arrived ahead of a gap, until the missing packets arrive.
    /// False when it is outside the peer's window, already held, or the buffer is full.
    pub(crate) fn buffer_ahead(
        &mut self,
        ty: PacketType,
        sequence: u32,
        ack_through: u32,
        body: &[u8],
    ) -> bool {
        // proven in verify/Proof.lean (`is_bufferable_spec`)
        if !crate::kernels::is_bufferable(self.received_through_remote, sequence)
            || self.buffered.contains_key(&sequence)
        {
            return false;
        }
        self.buffered.insert(
            sequence,
            Buffered {
                ty,
                ack_through,
                sequence,
                body: body.to_vec(),
            },
        );
        true
    }

    /// The buffered packet that is next in order, if the gap has been filled.
    pub(crate) fn take_next_buffered(&mut self) -> Option<Buffered> {
        self.buffered
            .remove(&self.received_through_remote.wrapping_add(1))
    }

    /// Forget buffered packets (a rejected packet invalidates the ones behind it).
    pub(crate) fn clear_buffered(&mut self) {
        self.buffered.clear();
    }

    /// Queue a packet. False when the per-session limits would be exceeded.
    pub(crate) fn add_pending(&mut self, p: Pending, totals: &mut Totals) -> bool {
        let cost = Pending::retained_cost(p.payload.len());
        if self.pending.len() >= MAX_PENDING_PACKETS
            || self.retained_bytes > MAX_RETAINED_BYTES - cost
        {
            return false;
        }
        self.retained_bytes += cost;
        totals.bytes += cost;
        totals.packets += 1;
        if p.sequence == 0 {
            self.pending.push_front(p);
        } else {
            self.pending.push_back(p);
        }
        true
    }

    /// Empty the data queue of an association that is being replaced, as whole messages (a
    /// fragmented one with all its pending fragments), oldest first. Handshake packets stay.
    ///
    /// The unacknowledged tail of a fragmented message whose head the peer already acknowledged
    /// is discarded: a new association expects fragment 0 first, so the tail could never be
    /// delivered and would block everything queued behind it.
    pub(crate) fn take_data(&mut self, totals: &mut Totals) -> Vec<Vec<Pending>> {
        let (data, control): (Vec<Pending>, Vec<Pending>) =
            self.pending.drain(..).partition(|p| p.sequence != 0);
        self.pending.extend(control);
        for p in &data {
            self.release(p, totals);
        }
        let mut messages: Vec<Vec<Pending>> = Vec::new();
        for p in data {
            match messages.last_mut() {
                Some(m) if continues(&m[0], &p) => m.push(p),
                _ => messages.push(vec![p]),
            }
        }
        // Acknowledgements are cumulative, so only the message at the head can be half sent.
        let half_sent = |m: &Vec<Pending>| fragment_header(&m[0]).is_some_and(|(_, i)| i > 0);
        if messages.first().is_some_and(half_sent) {
            messages.remove(0);
        }
        messages
    }

    /// Drop the pending packet with this sequence, if any.
    pub(crate) fn remove_pending(&mut self, sequence: u32, totals: &mut Totals) -> Option<Pending> {
        let i = self.pending.iter().position(|p| p.sequence == sequence)?;
        let p = self.pending.remove(i)?;
        self.release(&p, totals);
        Some(p)
    }

    /// The pending packet with this sequence.
    #[must_use]
    pub(crate) fn pending_with(&self, sequence: u32) -> Option<&Pending> {
        self.pending.iter().find(|p| p.sequence == sequence)
    }

    /// Pending packets in sequence order.
    pub(crate) fn pending(&self) -> impl Iterator<Item = &Pending> {
        self.pending.iter()
    }

    /// Pending packets, mutable, in sequence order.
    pub(crate) fn pending_mut(&mut self) -> impl Iterator<Item = &mut Pending> {
        self.pending.iter_mut()
    }

    /// Number of pending packets.
    #[must_use]
    pub(crate) fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Bytes retained by pending packets.
    #[must_use]
    pub(crate) fn retained_bytes(&self) -> u64 {
        self.retained_bytes
    }

    /// Account for a packet leaving the queue.
    fn release(&mut self, p: &Pending, totals: &mut Totals) {
        let cost = Pending::retained_cost(p.payload.len());
        self.retained_bytes = self.retained_bytes.saturating_sub(cost);
        totals.bytes = totals.bytes.saturating_sub(cost);
        totals.packets = totals.packets.saturating_sub(1);
    }

    /// Forget everything: the session is being dropped.
    pub(crate) fn clear(&mut self, totals: &mut Totals) {
        while let Some(p) = self.pending.pop_front() {
            self.release(&p, totals);
        }
        self.authenticated = false;
        self.transcript = None;
        self.hello = None;
        self.ack = None;
        self.fragment_group = None;
        self.candidate = None;
        self.path_challenge = None;
    }
}
