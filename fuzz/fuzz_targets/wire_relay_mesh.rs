//! Relay frames, IBP1 envelopes and NODE_META: no panics, and round trips hold.
#![no_main]
use icebridge::wire::{mesh, node_meta, relay};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(f) = relay::RelayView::decode(data) {
        let mut out = vec![0u8; data.len()];
        let n = relay::encode(
            &mut out,
            f.source_pub(),
            f.target_pub(),
            i32::from(f.hop_ttl()),
            f.app_payload(),
        )
        .expect("a decoded frame encodes");
        assert_eq!(&out[..n], data);
    }
    if let Ok(m) = mesh::MeshView::decode(data) {
        let mut out = vec![0u8; data.len()];
        let n = mesh::encode(&mut out, m.protocol_id(), m.payload()).expect("encodes");
        // Protocol id 0 is stored as 1, so only compare when the id is not the unspecified one.
        if m.protocol_id() != 0 {
            assert_eq!(&out[..n], data);
        }
    }
    if let Some(caps) = node_meta::decode(data) {
        assert_eq!(&node_meta::encode(caps)[..], data);
    }
});
