//! The Rust codecs reproduce every vector the Java implementation generated.

use icebridge::wire::fragment::{Outcome, Reassembler};
use icebridge::wire::packet::{self, DecodeError, EncodeError, PacketType, PacketView};
use icebridge::wire::{mesh, node_meta, relay};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("spec/vectors")
        .join(name);
    serde_json::from_str(&fs::read_to_string(&path).expect("vector file")).expect("json")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("field {k}"))
}

fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap_or_else(|| panic!("list {k}"))
}

fn ptype(name: &str) -> PacketType {
    let code = load("rudp_packet.json")["types"][name]
        .as_u64()
        .expect("code");
    PacketType::from_code(u8::try_from(code).expect("u8")).expect("assigned")
}

#[test]
fn test_rudp_valid_vectors_decode_and_reencode_byte_for_byte() {
    let v = load("rudp_packet.json");
    for c in list(&v, "valid") {
        let name = s(c, "name");
        let wire = unhex(s(c, "wire"));
        let view = PacketView::decode(&wire).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(view.packet_type(), ptype(s(c, "type")), "{name}");
        assert_eq!(
            view.connection_id().to_string(),
            s(c, "connection_id"),
            "{name}"
        );
        assert_eq!(
            u64::from(view.sequence()),
            c["sequence"].as_u64().expect("seq"),
            "{name}"
        );
        assert_eq!(
            u64::from(view.ack_through()),
            c["ack_through"].as_u64().expect("ack"),
            "{name}"
        );
        assert_eq!(view.payload(), &unhex(s(c, "payload"))[..], "{name}");
        let mut out = vec![0u8; wire.len()];
        let n = packet::encode(
            &mut out,
            view.packet_type(),
            view.connection_id(),
            view.sequence(),
            view.ack_through(),
            view.payload(),
        )
        .expect("encode");
        assert_eq!(&out[..n], &wire[..], "{name}: re-encode");
    }
}

#[test]
fn test_rudp_invalid_datagrams_are_all_rejected() {
    let v = load("rudp_packet.json");
    for c in list(&v, "invalid_decode") {
        let wire = unhex(s(c, "wire"));
        assert!(PacketView::decode(&wire).is_err(), "{}", s(c, "name"));
    }
    assert_eq!(PacketView::decode(&[]), Err(DecodeError::Truncated));
}

#[test]
fn test_rudp_oversize_payload_cannot_be_encoded() {
    let v = load("rudp_packet.json");
    for c in list(&v, "encode_errors") {
        let len = usize::try_from(c["payload_length"].as_u64().expect("len")).expect("usize");
        let mut out = vec![0u8; len + 64];
        let r = packet::encode(&mut out, ptype(s(c, "type")), 1, 1, 1, &vec![0u8; len]);
        assert_eq!(r, Err(EncodeError::PayloadTooLarge));
    }
    assert_eq!(
        packet::encode(&mut [0u8; 10], PacketType::Data, 1, 1, 1, b""),
        Err(EncodeError::BufferTooSmall)
    );
}

#[test]
fn test_relay_frame_vectors() {
    let v = load("relay_frame.json");
    for c in list(&v, "valid") {
        let name = s(c, "name");
        let wire = unhex(s(c, "wire"));
        let f = relay::RelayView::decode(&wire).expect(name);
        assert_eq!(f.source_pub()[..], unhex(s(c, "source_pub"))[..], "{name}");
        assert_eq!(f.target_pub()[..], unhex(s(c, "target_pub"))[..], "{name}");
        assert_eq!(
            u64::from(f.hop_ttl()),
            c["hop_ttl_on_wire"].as_u64().expect("ttl"),
            "{name}"
        );
        assert_eq!(f.app_payload(), &unhex(s(c, "app_payload"))[..], "{name}");
        let mut out = vec![0u8; wire.len()];
        let ttl = i32::try_from(c["hop_ttl_input"].as_i64().expect("ttl in")).expect("i32");
        let n = relay::encode(
            &mut out,
            f.source_pub(),
            f.target_pub(),
            ttl,
            f.app_payload(),
        )
        .expect(name);
        assert_eq!(&out[..n], &wire[..], "{name}: encode");
    }
    for c in list(&v, "invalid_decode") {
        assert!(
            relay::RelayView::decode(&unhex(s(c, "wire"))).is_err(),
            "{}",
            s(c, "name")
        );
    }
    // Wrong key lengths (source_31_bytes, target_33_bytes) cannot be expressed: the encoder takes
    // &[u8; 32]. The remaining invalid encodes are payload size errors.
    for c in list(&v, "invalid_encode") {
        let (sp, tp) = (unhex(s(c, "source_pub")), unhex(s(c, "target_pub")));
        let (Ok(sp), Ok(tp)) = (<[u8; 32]>::try_from(sp), <[u8; 32]>::try_from(tp)) else {
            continue;
        };
        let len = usize::try_from(c["app_payload_length"].as_u64().expect("len")).expect("usize");
        let mut out = vec![0u8; 2048];
        assert!(
            relay::encode(&mut out, &sp, &tp, 1, &vec![7u8; len]).is_err(),
            "{}",
            s(c, "name")
        );
    }
    assert_eq!(v["max_app_payload"], relay::MAX_APP_PAYLOAD);
    assert_eq!(v["default_hop_ttl"], relay::DEFAULT_HOP_TTL);
}

#[test]
fn test_mesh_envelope_vectors() {
    let v = load("mesh_envelope.json");
    for c in list(&v, "valid") {
        let name = s(c, "name");
        let wire = unhex(s(c, "wire"));
        let m = mesh::MeshView::decode(&wire).expect(name);
        assert_eq!(
            u64::from(m.protocol_id()),
            c["protocol_id_on_wire"].as_u64().expect("id"),
            "{name}"
        );
        assert_eq!(m.payload(), &unhex(s(c, "payload"))[..], "{name}");
        let input = u16::try_from(c["protocol_id_input"].as_u64().expect("in")).expect("u16");
        let mut out = vec![0u8; wire.len()];
        let n = mesh::encode(&mut out, input, m.payload()).expect(name);
        assert_eq!(&out[..n], &wire[..], "{name}: encode");
    }
    for c in list(&v, "invalid_unwrap") {
        assert!(
            mesh::MeshView::decode(&unhex(s(c, "wire"))).is_err(),
            "{}",
            s(c, "name")
        );
    }
    // id_65536 and id_negative are unrepresentable in u16; only the empty payload remains.
    assert!(mesh::encode(&mut [0u8; 16], 1, b"").is_err());
    for c in list(&v, "protocol_id_table") {
        let id = u16::try_from(c["id"].as_u64().expect("id")).expect("u16");
        assert_eq!(
            u64::from(mesh::effective(id)),
            c["effective"].as_u64().expect("eff")
        );
        assert_eq!(mesh::is_known(id), c["known"].as_bool().expect("known"));
        let name =
            mesh::name(id).map_or_else(|| format!("PROTO_{}", mesh::effective(id)), String::from);
        assert_eq!(name, s(c, "name"));
    }
}

#[test]
fn test_node_meta_vectors() {
    let v = load("node_meta.json");
    for c in list(&v, "valid") {
        let wire = unhex(s(c, "wire"));
        let caps: u64 = s(c, "capabilities").parse().expect("caps");
        assert_eq!(node_meta::decode(&wire), Some(caps));
        assert_eq!(node_meta::encode(caps)[..], wire[..]);
    }
    for c in list(&v, "invalid_decode") {
        assert_eq!(
            node_meta::decode(&unhex(s(c, "wire"))),
            None,
            "{}",
            s(c, "name")
        );
    }
}

fn run_steps(steps: &[Value]) {
    let mut r: Reassembler<String> = Reassembler::new();
    for st in steps {
        // The wire carries a u32; Java reads it as a signed int, so -1 is 0xFFFFFFFF.
        let index = i32::try_from(st["index"].as_i64().expect("index")).expect("i32") as u32;
        let total = u32::try_from(st["total"].as_i64().expect("total")).expect("u32");
        let key = s(st, "key").to_string();
        let out = r.accept(
            key.clone(),
            index,
            total,
            st["last"].as_bool().expect("last"),
            &unhex(s(st, "chunk")),
            0,
        );
        let want = match s(st, "expect_state") {
            "REJECTED" => Outcome::Rejected,
            "RETAINED" => Outcome::Retained,
            _ => Outcome::Complete,
        };
        assert_eq!(out, want, "{st}");
        if let Some(p) = st["expect_payload"].as_str() {
            assert_eq!(r.completed(&key), Some(&unhex(p)[..]), "{st}");
        }
        if st["release"].as_bool() == Some(true) {
            r.release(&key);
        }
    }
}

#[test]
fn test_fragment_scenarios() {
    let v = load("fragment_reassembly.json");
    for sc in list(&v, "scenarios") {
        run_steps(list(sc, "steps"));
    }
}

#[test]
fn test_fragment_large_assembly_and_group_cap() {
    let v = load("fragment_reassembly.json");
    let mut r: Reassembler<u32> = Reassembler::new();
    for i in 0..256u32 {
        let chunk: Vec<u8> = (0..1024u32).map(|j| ((j + i) % 256) as u8).collect();
        let out = r.accept(1, i, 256, i == 255, &chunk, 0);
        assert_eq!(
            out,
            if i == 255 {
                Outcome::Complete
            } else {
                Outcome::Retained
            }
        );
    }
    let all = r.completed(&1).expect("complete");
    assert_eq!(all.len(), 262_144);
    assert_eq!(
        all.len() as u64,
        v["large_assembly"][0]["assembled_length"]
            .as_u64()
            .expect("len")
    );
    // 64 groups hold fragment 0 of 2; the 65th is rejected.
    let mut r: Reassembler<u32> = Reassembler::new();
    for g in 0..64 {
        assert_eq!(r.accept(g, 0, 2, false, b"x", 0), Outcome::Retained);
    }
    assert_eq!(r.accept(64, 0, 2, false, b"x", 0), Outcome::Rejected);
    assert_eq!(r.pending_group_count(), 64);
    assert!(!r.has_expired(29_999_000_000, |_| true));
    assert!(r.has_expired(30_001_000_000, |_| true));
    r.remove_where(|_| true);
    assert_eq!(r.pending_group_count(), 0);
}
