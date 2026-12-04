//! Hostile handshake and protected-packet bytes never panic and are never accepted by accident.
#![no_main]
use icebridge::auth::{
    intended_for, unprotect, verify_ack, verify_hello_at, verify_hello_signature, PacketMeta,
};
use icebridge::identity::PeerKey;
use icebridge::wire::packet::PacketType;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (head, rest) = data.split_at(data.len().min(8));
    let mut cid = [0u8; 8];
    cid[..head.len()].copy_from_slice(head);
    let cid = u64::from_be_bytes(cid);
    let _ = verify_hello_signature(cid, rest);
    let _ = verify_hello_at(cid, rest, 1_700_000_000);
    let _ = intended_for(rest, &[7; 32]);
    let half = rest.len() / 2;
    let _ = verify_ack(cid, &rest[..half], &rest[half..]);
    let key = PeerKey::new(&[
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ]);
    if let Some(key) = key {
        let meta = PacketMeta { ty: PacketType::Data, cid, sequence: 1, ack_through: 1 };
        // A random payload must not verify: 2^-128 odds, so treat an accept as a bug.
        assert!(unprotect(&key, &[1; 32], &[2; 32], &[3; 32], &meta, rest).is_none());
    }
});
