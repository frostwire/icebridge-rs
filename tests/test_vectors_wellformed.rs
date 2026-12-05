//! The vectors in `spec/vectors` are well formed and self-consistent.
//!
//! They come from the Java implementation (see `tools/interop/regenerate_vectors.sh`). Until the
//! Rust codecs exist, this test proves the files parse, describe protocol version 2, and that the
//! rUDP header layout they record is what an independent reading of the bytes gives. The codec
//! modules will replace the manual byte reading with the real decoder.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("spec/vectors")
        .join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

#[test]
fn test_every_vector_file_declares_its_area_and_protocol_version() {
    for (file, area) in [
        ("rudp_packet.json", "rudp_packet"),
        ("relay_frame.json", "relay_frame"),
        ("mesh_envelope.json", "mesh_envelope"),
        ("node_meta.json", "node_meta"),
        ("fragment_reassembly.json", "fragment_reassembly"),
    ] {
        let v = load(file);
        assert_eq!(v["area"], area, "{file}");
        assert_eq!(v["protocol_version"], 2, "{file}");
    }
}

#[test]
fn test_rudp_header_fields_match_the_recorded_wire_bytes() {
    let v = load("rudp_packet.json");
    let types = v["types"].as_object().expect("types table");
    let valid = v["valid"].as_array().expect("valid vectors");
    assert!(valid.len() >= 14, "every packet type has a vector");
    for case in valid {
        let name = case["name"].as_str().expect("name");
        let wire = unhex(case["wire"].as_str().expect("wire"));
        let payload = unhex(case["payload"].as_str().expect("payload"));
        assert_eq!(wire.len(), 22 + payload.len(), "{name}: length");
        assert_eq!(&wire[0..2], &[0x46, 0x77], "{name}: magic");
        assert_eq!(wire[2], 2, "{name}: version");
        let code = types[case["type"].as_str().expect("type")]
            .as_u64()
            .expect("code");
        assert_eq!(u64::from(wire[3]), code, "{name}: type code");
        let cid = u64::from_be_bytes(wire[4..12].try_into().expect("8 bytes"));
        assert_eq!(
            cid.to_string(),
            case["connection_id"].as_str().expect("cid"),
            "{name}"
        );
        let seq = u32::from_be_bytes(wire[12..16].try_into().expect("4 bytes"));
        assert_eq!(
            u64::from(seq),
            case["sequence"].as_u64().expect("seq"),
            "{name}"
        );
        let ack = u32::from_be_bytes(wire[16..20].try_into().expect("4 bytes"));
        assert_eq!(
            u64::from(ack),
            case["ack_through"].as_u64().expect("ack"),
            "{name}"
        );
        let len = u16::from_be_bytes(wire[20..22].try_into().expect("2 bytes"));
        assert_eq!(usize::from(len), payload.len(), "{name}: payload length");
        assert_eq!(&wire[22..], &payload[..], "{name}: payload");
    }
}

#[test]
fn test_relay_frame_layout_is_source_target_ttl_payload() {
    let v = load("relay_frame.json");
    for case in v["valid"].as_array().expect("valid vectors") {
        let name = case["name"].as_str().expect("name");
        let wire = unhex(case["wire"].as_str().expect("wire"));
        assert_eq!(
            &wire[0..32],
            &unhex(case["source_pub"].as_str().expect("src"))[..],
            "{name}"
        );
        assert_eq!(
            &wire[32..64],
            &unhex(case["target_pub"].as_str().expect("dst"))[..],
            "{name}"
        );
        assert_eq!(
            u64::from(wire[64]),
            case["hop_ttl_on_wire"].as_u64().expect("ttl"),
            "{name}"
        );
        assert_eq!(
            &wire[65..],
            &unhex(case["app_payload"].as_str().expect("app"))[..],
            "{name}"
        );
    }
}

#[test]
fn test_mesh_envelope_starts_with_ibp1_and_a_big_endian_protocol_id() {
    let v = load("mesh_envelope.json");
    for case in v["valid"].as_array().expect("valid vectors") {
        let name = case["name"].as_str().expect("name");
        let wire = unhex(case["wire"].as_str().expect("wire"));
        assert_eq!(&wire[0..4], b"IBP1", "{name}");
        let id = u16::from_be_bytes([wire[4], wire[5]]);
        assert_eq!(
            u64::from(id),
            case["protocol_id_on_wire"].as_u64().expect("id"),
            "{name}"
        );
        assert_eq!(
            &wire[6..],
            &unhex(case["payload"].as_str().expect("payload"))[..],
            "{name}"
        );
    }
}

#[test]
fn test_node_meta_is_a_version_byte_and_a_big_endian_u64() {
    let v = load("node_meta.json");
    for case in v["valid"].as_array().expect("valid vectors") {
        let wire = unhex(case["wire"].as_str().expect("wire"));
        assert_eq!(wire.len(), 9);
        assert_eq!(wire[0], 1);
        let caps = u64::from_be_bytes(wire[1..9].try_into().expect("8 bytes"));
        assert_eq!(
            caps.to_string(),
            case["capabilities"].as_str().expect("caps")
        );
    }
}
