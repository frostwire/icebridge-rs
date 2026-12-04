//! Identity, handshake and per-packet protection reproduce FrostWire's Java output.

use icebridge::auth::{
    build_ack, build_hello, intended_for, protect, transcript, unprotect, verify_ack,
    verify_hello_at, verify_hello_signature, PacketMeta,
};
use icebridge::identity::{leading_zero_bits, node_id_of, Identity, PeerKey};
use icebridge::wire::packet::PacketType;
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

fn b32(v: &Value, k: &str) -> [u8; 32] {
    unhex(s(v, k)).try_into().expect("32 bytes")
}

fn cid(v: &Value) -> u64 {
    s(v, "connection_id").parse().expect("cid")
}

fn ptype(name: &str) -> PacketType {
    let code = load("rudp_packet.json")["types"][name]
        .as_u64()
        .expect("code");
    PacketType::from_code(u8::try_from(code).expect("u8")).expect("type")
}

#[test]
fn test_identity_vectors() {
    for k in load("identity.json")["keys"].as_array().expect("keys") {
        let id = Identity::from_seed(&b32(k, "seed"));
        assert_eq!(id.public()[..], unhex(s(k, "ed25519_pub"))[..]);
        assert_eq!(id.node_id()[..], unhex(s(k, "node_id"))[..]);
        assert_eq!(
            u64::from(leading_zero_bits(&id.node_id())),
            k["leading_zero_bits"].as_u64().expect("bits")
        );
        assert_eq!(node_id_of(id.public()), id.node_id());
    }
}

#[test]
fn test_hello_is_byte_identical_to_java() {
    let v = load("handshake.json");
    let a = Identity::from_seed(&b32(&v["seeds"], "a"));
    let b = Identity::from_seed(&b32(&v["seeds"], "b"));
    let c = Identity::from_seed(&b32(&v["seeds"], "c"));
    for h in v["hello"].as_array().expect("hello") {
        let expected = b32(h, "expected_pub");
        let zero = expected == [0u8; 32];
        let built = build_hello(
            &a,
            cid(h),
            (!zero).then_some(&expected),
            &b32(h, "nonce"),
            h["timestamp"].as_u64().expect("ts"),
        );
        assert_eq!(built[..], unhex(s(h, "payload"))[..], "{}", s(h, "name"));
        let ts = i64::try_from(h["timestamp"].as_u64().expect("ts")).expect("i64");
        assert!(verify_hello_at(cid(h), &built, ts));
        assert!(verify_hello_at(cid(h), &built, ts + 60));
        assert!(!verify_hello_at(cid(h), &built, ts + 61));
        assert!(!verify_hello_at(cid(h), &built, ts - 61));
        for (who, key) in [("a", &a), ("b", &b), ("c", &c)] {
            assert_eq!(
                intended_for(&built, key.public()),
                h[format!("intended_for_{who}")].as_bool().expect("bool"),
                "{} for {who}",
                s(h, "name")
            );
        }
    }
    for t in v["hello_tampered"].as_array().expect("tampered") {
        let payload = unhex(s(t, "payload"));
        let want = t["verify_body_and_length"].as_bool().expect("bool");
        assert_eq!(
            verify_hello_signature(cid(t), &payload),
            want,
            "{}",
            s(t, "name")
        );
    }
}

#[test]
fn test_ack_and_transcript_match_java() {
    let v = load("handshake.json");
    for a in v["ack"].as_array().expect("ack") {
        let (hello, ack) = (unhex(s(a, "hello")), unhex(s(a, "ack")));
        assert_eq!(
            verify_ack(cid(a), &hello, &ack),
            a["verify_ack"].as_bool().expect("bool"),
            "{}",
            s(a, "name")
        );
    }
    // Rebuild the directed ack byte for byte: responder B, nonce fill(0x70).
    let b = Identity::from_seed(&b32(&v["seeds"], "b"));
    let hello = unhex(s(&v["hello"][1], "payload"));
    let nonce: Vec<u8> = (0..32u32).map(|i| (0x70 + i * 3) as u8).collect();
    let ack = build_ack(
        &b,
        cid(&v["hello"][1]),
        &hello,
        &nonce.try_into().expect("32"),
    )
    .expect("ack");
    assert_eq!(ack[..], unhex(s(&v["ack"][0], "ack"))[..]);
    let t = &v["transcript"];
    assert_eq!(
        transcript(&unhex(s(t, "hello")), &unhex(s(t, "ack")))[..],
        unhex(s(t, "digest"))[..]
    );
}

#[test]
fn test_protection_matches_java_in_both_directions() {
    let v = load("protection.json");
    let a = Identity::from_seed(&b32(&v, "sender_seed"));
    let b = Identity::from_seed(&b32(&v, "recipient_seed"));
    let ka = PeerKey::new(a.public()).expect("key");
    let t = b32(&v, "transcript");
    for p in v["protect"].as_array().expect("protect") {
        let meta = PacketMeta {
            ty: ptype(s(p, "type")),
            cid: cid(p),
            sequence: u32::try_from(p["sequence"].as_u64().expect("seq")).expect("u32"),
            ack_through: u32::try_from(p["ack_through"].as_u64().expect("ack")).expect("u32"),
        };
        let body = unhex(s(p, "body"));
        let mut out = vec![0u8; body.len() + 64];
        let n = protect(&a, b.public(), &t, &meta, &body, &mut out).expect("protect");
        assert_eq!(
            out[..n],
            unhex(s(p, "protected_payload"))[..],
            "{}",
            s(p, "name")
        );
        assert_eq!(
            unprotect(&ka, a.public(), b.public(), &t, &meta, &out[..n]),
            Some(&body[..])
        );
    }
    for r in v["unprotect_rejected"].as_array().expect("rejected") {
        let meta = PacketMeta {
            ty: ptype(s(r, "type")),
            cid: cid(r),
            sequence: u32::try_from(r["sequence"].as_u64().expect("seq")).expect("u32"),
            ack_through: u32::try_from(r["ack_through"].as_u64().expect("ack")).expect("u32"),
        };
        let accepted = unprotect(
            &ka,
            a.public(),
            &b32(r, "local"),
            &b32(r, "transcript"),
            &meta,
            &unhex(s(r, "payload")),
        )
        .is_some();
        assert_eq!(
            accepted,
            r["accepted"].as_bool().expect("bool"),
            "{}",
            s(r, "name")
        );
    }
}
