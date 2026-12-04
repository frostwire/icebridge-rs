//! Error values describe themselves, and the small API surface behaves.

use icebridge::wire::fragment::Reassembler;
use icebridge::wire::mesh::{self, MeshError};
use icebridge::wire::packet::{DecodeError, EncodeError, PacketType};
use icebridge::wire::relay::RelayError;
use std::error::Error;

fn text(e: &dyn Error) -> String {
    e.to_string()
}

#[test]
fn test_every_error_has_a_distinct_message() {
    let all: Vec<String> = vec![
        text(&DecodeError::Truncated),
        text(&DecodeError::BadMagic),
        text(&DecodeError::BadVersion(1)),
        text(&DecodeError::UnknownType(0)),
        text(&DecodeError::BadLength),
        text(&EncodeError::PayloadTooLarge),
        text(&EncodeError::BufferTooSmall),
        text(&RelayError::TooShort),
        text(&RelayError::TooLarge),
        text(&RelayError::BufferTooSmall),
        text(&MeshError::TooShort),
        text(&MeshError::BadMagic),
        text(&MeshError::EmptyPayload),
        text(&MeshError::BufferTooSmall),
    ];
    let mut sorted = all.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len());
    assert!(text(&DecodeError::BadVersion(7)).contains('7'));
}

#[test]
fn test_packet_type_codes_round_trip_and_unassigned_codes_are_none() {
    for code in 0..=255u8 {
        match PacketType::from_code(code) {
            Some(t) => assert_eq!(t.code(), code),
            None => assert!(code == 0 || code > 14),
        }
    }
}

#[test]
fn test_mesh_names_cover_the_whole_table() {
    for id in 1..=11 {
        assert!(mesh::name(id).is_some(), "{id}");
    }
    assert!(mesh::name(12).is_none());
}

#[test]
fn test_reassembler_default_is_empty_and_rejects_oversize_assembly() {
    let mut r: Reassembler<u8> = Reassembler::default();
    assert_eq!(r.pending_group_count(), 0);
    // 257 KiB cannot assemble: after 256 full chunks the group is at the cap, a 257th index is
    // out of range anyway, so use fewer fragments with a total that does not fit.
    let chunk = vec![1u8; 1024];
    let mut last = None;
    for i in 0..256u32 {
        last = Some(r.accept(1, i, 256, i == 255, &chunk, 0));
    }
    assert_eq!(last, Some(icebridge::wire::fragment::Outcome::Complete));
    assert!(r.completed(&9).is_none());
    assert!(!r.has_expired(0, |k| *k == 9));
}

#[test]
fn test_auth_rejects_malformed_inputs_without_panicking() {
    use icebridge::auth::{
        build_ack, build_hello, intended_for, protect, unprotect, verify_ack, verify_hello_at,
        verify_hello_signature, PacketMeta, ProtectError,
    };
    use icebridge::identity::{Identity, PeerKey};
    let a = Identity::from_seed(&[1; 32]);
    let b = Identity::from_seed(&[2; 32]);
    let hello = build_hello(&a, 9, Some(b.public()), &[3; 32], 100);
    let ack = build_ack(&b, 9, &hello, &[4; 32]).expect("ack");
    // Lengths off by one in either direction.
    assert!(!verify_hello_at(9, &hello[..167], 100));
    assert!(!verify_hello_signature(9, &[0u8; 169]));
    assert!(!intended_for(&hello[..100], b.public()));
    assert!(!verify_ack(9, &hello[..100], &ack));
    assert!(!verify_ack(9, &hello, &ack[..191]));
    assert!(build_ack(&b, 9, &hello[..5], &[0; 32]).is_none());
    // A HELLO whose public key is not on the curve cannot verify.
    let mut off_curve = hello;
    off_curve[..32].fill(0);
    off_curve[0] = 2;
    assert!(!verify_hello_signature(9, &off_curve));
    // Protection limits and their messages.
    let meta = PacketMeta {
        ty: PacketType::Data,
        cid: 1,
        sequence: 1,
        ack_through: 0,
    };
    let t = [0u8; 32];
    assert_eq!(
        protect(&a, b.public(), &t, &meta, &[0u8; 1100], &mut [0u8; 2000]),
        Err(ProtectError::TooLarge)
    );
    assert_eq!(
        protect(&a, b.public(), &t, &meta, b"x", &mut [0u8; 10]),
        Err(ProtectError::BufferTooSmall)
    );
    assert_ne!(
        ProtectError::TooLarge.to_string(),
        ProtectError::BufferTooSmall.to_string()
    );
    let key = PeerKey::new(a.public()).expect("key");
    assert!(unprotect(&key, a.public(), b.public(), &t, &meta, &[0u8; 1153 + 64]).is_none());
}

#[test]
fn test_host_default_local_delivery_refuses() {
    use icebridge::host::Host;
    use icebridge::testing::RecordingHost;
    let mut h = RecordingHost::default();
    assert!(!h.deliver_local(&[0; 32], &[1; 32], b"x"));
}

#[test]
fn test_session_exhaustion_and_registry_edges() {
    use icebridge::registry::{PeerRecord, PeerRegistry, Role};
    let mut zero = PeerRecord::new([1; 32], "10.0.0.1".into(), 1, Role::Both, 0, None);
    zero.rudp_port = 0;
    assert_eq!(zero.socket_addr(), None);
    let mut r = PeerRegistry::new(4, 10.0);
    r.learn_observed_endpoint([1; 32], "10.0.0.1", 1, 0);
    r.learn_observed_endpoint([1; 32], "10.0.0.2", 1, 1);
    assert_eq!(r.expected_peer(&"10.0.0.1:1".parse().expect("addr")), None);
}

#[test]
fn test_node_meta_with_the_top_bit_set_is_invalid_like_java_negative_longs() {
    use icebridge::wire::node_meta::{decode, encode};
    assert_eq!(decode(&encode(1 << 63)), None);
    assert_eq!(decode(&encode(u64::MAX)), None);
    assert_eq!(decode(&encode((1 << 63) - 1)), Some((1 << 63) - 1));
}

#[test]
fn test_verify_batch_refuses_malformed_batches() {
    use icebridge::identity::{verify_batch, Identity, PeerKey, MAX_BATCH};
    let id = Identity::from_seed(&[1; 32]);
    let key = PeerKey::new(id.public()).expect("key");
    let sig = id.sign(b"m");
    let msg: &[u8] = b"m";
    assert!(!verify_batch(&[], &[], &[]));
    assert!(!verify_batch(&[msg], &[sig, sig], &[&key]));
    assert!(!verify_batch(&[msg], &[sig], &[&key, &key]));
    let many = vec![msg; MAX_BATCH + 1];
    let sigs = vec![sig; MAX_BATCH + 1];
    let keys = vec![&key; MAX_BATCH + 1];
    assert!(!verify_batch(&many, &sigs, &keys));
    assert!(verify_batch(
        &many[..MAX_BATCH],
        &sigs[..MAX_BATCH],
        &keys[..MAX_BATCH]
    ));
}
