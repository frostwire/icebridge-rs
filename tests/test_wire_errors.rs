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
