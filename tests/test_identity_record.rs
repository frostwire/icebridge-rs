//! Identity records and canonical bencode reproduce the Java vectors.

mod common;

use common::vectors::{list, load, s, seed, unhex};
use icebridge::bencode::{decode, encode, Bv, MAX_DEPTH, MAX_ITEMS, MAX_STRING_LENGTH};
use icebridge::identity::Identity;
use icebridge::identity_record::IdentityRecord;

fn fixed() -> (Identity, [u8; 32]) {
    let v = load("identity_record.json");
    let x: [u8; 32] = unhex(s(&v, "x25519_pub")).try_into().unwrap();
    (Identity::from_seed(&seed(&v, "seed")), x)
}

#[test]
fn test_records_of_every_version_are_byte_identical_to_java() {
    let v = load("identity_record.json");
    let (id, x) = fixed();
    let t = 1_764_806_400;
    let mut ours = Vec::new();
    for version in 1..=4 {
        for role in ["BOTH", "FORWARDER", "CLIENT", "weird role"] {
            let caps = icebridge::app::directory::caps::from_role(role) as i64
                + if version == 3 { 128 } else { 0 };
            ours.push(IdentityRecord::sign_as_version(
                &id,
                x,
                6888,
                6889,
                role,
                caps,
                "FrostWire 7.1.6",
                version,
                t,
                t + 600,
            ));
        }
    }
    let theirs = list(&v, "records");
    assert_eq!(ours.len(), theirs.len());
    for (r, j) in ours.iter().zip(theirs) {
        let name = s(j, "name");
        assert_eq!(r.to_bencode(), unhex(s(j, "bencode")), "{name}");
        assert_eq!(r.canonical_bytes(), unhex(s(j, "canonical")), "{name}");
        // Decoding applies the defaults of the version: older records lose the newer fields.
        let back = IdentityRecord::from_bencode(&r.to_bencode()).expect(name);
        assert_eq!(back.role, s(j, "role"), "{name}");
        assert_eq!(back.capabilities, j["caps"].as_i64().unwrap(), "{name}");
        assert_eq!(
            back.rudp_port as i64,
            j["rudp_port"].as_i64().unwrap(),
            "{name}"
        );
        assert_eq!(back.icebridge_version, s(j, "ib_ver"), "{name}");
    }
}

#[test]
fn test_decoding_agrees_with_java_on_every_case() {
    let v = load("identity_record.json");
    let cases: Vec<&serde_json::Value> = list(&v, "decode")
        .iter()
        .chain(list(&v, "records"))
        .collect();
    assert!(cases.len() > 50);
    for c in cases {
        let name = s(c, "name");
        let got = IdentityRecord::from_bencode(&unhex(s(c, "bencode")));
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(r) = got {
            assert_eq!(hexs(&r.node_id), s(c, "node_id"), "{name}");
            assert_eq!(hexs(&r.ed25519_pub), s(c, "ed25519_pub"), "{name}");
            assert_eq!(hexs(&r.x25519_pub), s(c, "x25519_pub"), "{name}");
            assert_eq!(
                i64::from(r.utp_port),
                c["utp_port"].as_i64().unwrap(),
                "{name}"
            );
            assert_eq!(
                i64::from(r.rudp_port),
                c["rudp_port"].as_i64().unwrap(),
                "{name}"
            );
            assert_eq!(r.role, s(c, "role"), "{name}");
            assert_eq!(r.capabilities, c["caps"].as_i64().unwrap(), "{name}");
            assert_eq!(
                i64::from(r.wire_version),
                c["wire_version"].as_i64().unwrap(),
                "{name}"
            );
            assert_eq!(r.first_seen, c["first_seen"].as_i64().unwrap(), "{name}");
            assert_eq!(r.last_seen, c["last_seen"].as_i64().unwrap(), "{name}");
            assert_eq!(hexs(&r.to_bencode()), s(c, "reencoded"), "{name}");
            assert_eq!(hexs(&r.canonical_bytes()), s(c, "canonical"), "{name}");
        }
    }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn test_republishing_updates_last_seen_at_the_newest_version() {
    let v = load("identity_record.json");
    let (id, _) = fixed();
    let t = 1_764_806_400;
    let (_, x) = fixed();
    let old = IdentityRecord::sign_as_version(&id, x, 6888, 6889, "CLIENT", 34, "1.0", 2, t, t + 1);
    assert_eq!(hexs(&old.to_bencode()), s(&v["updated"], "from"));
    assert_eq!(old.wire_version, 2);
    let at = v["updated"]["at"].as_i64().unwrap();
    let new = old.with_updated_last_seen(&id, at).unwrap();
    assert_eq!(hexs(&new.to_bencode()), s(&v["updated"], "to"));
    assert!(old
        .with_updated_last_seen(&id, old.first_seen - 1)
        .is_none());
}

#[test]
fn test_bencode_round_trips_and_refuses_what_is_not_canonical() {
    let v = Bv::Dict(vec![
        (
            "z".into(),
            Bv::List(vec![
                Bv::Int(-5),
                Bv::Bytes(b"abc".to_vec()),
                Bv::List(vec![]),
            ]),
        ),
        ("a".into(), Bv::Dict(vec![])),
        ("m".into(), Bv::Bytes(vec![0, 255])),
    ]);
    let bytes = encode(&v);
    assert_eq!(bytes, b"d1:ade1:m2:\x00\xff1:zli-5e3:abcleee");
    let back = decode(&bytes).unwrap();
    assert_eq!(back.get("z").and_then(Bv::as_list).map(<[_]>::len), Some(3));
    assert_eq!(back.get("m").and_then(Bv::as_bytes), Some(&[0u8, 255][..]));
    assert_eq!(back.get("m").and_then(Bv::as_str), None);
    assert_eq!(
        back.get("m").and_then(Bv::as_string).as_deref(),
        Some("\u{0}\u{fffd}")
    );
    assert!(back.get("nope").is_none());
    assert_eq!(Bv::Int(1).as_list(), None);
    for bad in [
        &b""[..],
        b"i",
        b"ie",
        b"i-e",
        b"i-0e",
        b"i00e",
        b"i1x2e",
        b"i9223372036854775808e",
        b"i-9223372036854775808e",
        b"-1:x",
        b"01:x",
        b"3:ab",
        b"l",
        b"li1e",
        b"d",
        b"d1:a",
        b"d1:ai1e",
        b"d1:bi1e1:ai1ee",
        b"d1:ai1e1:ai2ee",
        b"d2:\xff\xffi1ee",
        b"x",
        b"i1e ",
        b"d1:a",
    ] {
        assert!(decode(bad).is_none(), "{:?}", String::from_utf8_lossy(bad));
    }
    assert_eq!(decode(b"i9223372036854775807e"), Some(Bv::Int(i64::MAX)));
    assert_eq!(decode(b"i-9223372036854775807e"), Some(Bv::Int(-i64::MAX)));
}

#[test]
fn test_bencode_limits() {
    let nested = |n: usize| format!("{}{}", "l".repeat(n), "e".repeat(n));
    assert!(decode(nested(MAX_DEPTH).as_bytes()).is_some());
    assert!(decode(nested(MAX_DEPTH + 1).as_bytes()).is_none());
    let long = format!(
        "{}:{}",
        MAX_STRING_LENGTH + 1,
        "x".repeat(MAX_STRING_LENGTH + 1)
    );
    assert!(decode(long.as_bytes()).is_none());
    let ok = format!("{MAX_STRING_LENGTH}:{}", "x".repeat(MAX_STRING_LENGTH));
    assert!(decode(ok.as_bytes()).is_some());
    let many = format!("l{}e", "i1e".repeat(MAX_ITEMS));
    assert!(decode(many.as_bytes()).is_none());
    let dict_many = format!(
        "d{}e",
        (0..MAX_ITEMS)
            .map(|i| format!("5:{i:05}i1e"))
            .collect::<String>()
    );
    assert!(decode(dict_many.as_bytes()).is_none());
    assert!(std::panic::catch_unwind(|| encode(&Bv::Dict(vec![
        ("a".into(), Bv::Int(1)),
        ("a".into(), Bv::Int(2))
    ])))
    .is_err());
}
