//! Any bytes: decode never panics, and what decodes re-encodes to the same bytes.
#![no_main]
use icebridge::wire::packet::{encode, PacketView};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = PacketView::decode(data) {
        let mut out = vec![0u8; data.len()];
        let n = encode(
            &mut out,
            v.packet_type(),
            v.connection_id(),
            v.sequence(),
            v.ack_through(),
            v.payload(),
        )
        .expect("a decoded packet encodes");
        assert_eq!(&out[..n], data);
    }
});
