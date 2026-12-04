//! Catalog browsing reproduces the Java vectors: the request, the pages (signed, paginated), and
//! the browser's decision on every page it is shown.

mod common;

use common::vectors::{list, load, s, seed, unhex};
use icebridge::app::catalog::{
    build_manifest_json, build_page_json, build_pages, catalog_name, decode_and_verify_page,
    manifest_canonical_bytes, merge, paginate, parse_manifest, BrowseRequest, Entry,
};
use icebridge::identity::Identity;
use sha2::{Digest, Sha256};

fn entry(i: usize, name: &str) -> Entry {
    let hash: [u8; 20] = std::array::from_fn(|k| (i as u8).wrapping_add((k * 3) as u8));
    Entry {
        info_hash_hex: hash.iter().map(|b| format!("{b:02x}")).collect(),
        name: name.to_string(),
        size_bytes: 1_000_000 * i as i64 + 7,
        file_count: (i % 50) as i32,
    }
}

fn nonce() -> Vec<u8> {
    (0..32u8).map(|i| 9u8.wrapping_add(i * 3)).collect()
}

fn sha(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn test_the_browse_request_is_byte_identical_to_java() {
    let v = load("app_catalog.json");
    let a = Identity::from_seed(&seed(&v, "requester_seed"));
    let b = Identity::from_seed(&seed(&v, "owner_seed"));
    let r = BrowseRequest::sign(&a, b.public(), nonce(), 1_764_806_400);
    assert_eq!(r.to_json(), s(&v["request"], "json"));
    assert_eq!(r.canonical_bytes(), unhex(s(&v["request"], "canonical")));
    assert!(r.verify() && r.acceptable_by(b.public(), 1_764_806_400));
    assert!(!r.acceptable_by(a.public(), 1_764_806_400), "wrong target");
    assert!(!r.acceptable_by(b.public(), 1_764_806_400 + 301), "stale");
    let mut short = r.clone();
    short.nonce.pop();
    assert!(!short.acceptable_by(b.public(), 1_764_806_400));
}

#[test]
fn test_browse_request_decoding_agrees_with_java() {
    let v = load("app_catalog.json");
    for c in list(&v, "request_decode") {
        let name = s(c, "name");
        let got = BrowseRequest::from_json(s(c, "json").as_bytes());
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(r) = got {
            assert_eq!(r.to_json(), s(c, "reencoded"), "{name}");
            assert_eq!(r.canonical_bytes(), unhex(s(c, "canonical")), "{name}");
        }
    }
}

#[test]
fn test_name_cutting_agrees_with_java() {
    let v = load("app_catalog.json");
    for c in list(&v, "names") {
        assert_eq!(catalog_name(s(c, "name")), s(c, "catalog_name"));
    }
}

fn entries_of(rows: &serde_json::Value) -> Vec<Entry> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|r| Entry {
            info_hash_hex: s(r, "ih").into(),
            name: s(r, "n").into(),
            size_bytes: r["s"].as_i64().unwrap(),
            file_count: r["fc"].as_i64().unwrap() as i32,
        })
        .collect()
}

#[test]
fn test_small_and_empty_catalogs_are_one_signed_page_identical_to_java() {
    let v = load("app_catalog.json");
    let b = Identity::from_seed(&seed(&v, "owner_seed"));
    for key in ["small", "empty"] {
        let case = &v[key];
        let rows = entries_of(&case["rows"]);
        let pages = build_pages(&b, 1_764_806_400, &rows, &nonce());
        assert_eq!(pages.len() as u64, case["pages"].as_u64().unwrap(), "{key}");
        assert_eq!(pages[0], s(case, "json"), "{key}");
        let pub_b64 = icebridge::b64::encode(b.public());
        assert_eq!(
            icebridge::app::catalog::page_canonical_bytes(
                &pub_b64,
                1_764_806_400,
                &rows,
                &nonce(),
                0,
                1
            ),
            unhex(s(case, "canonical")),
            "{key}"
        );
    }
}

#[test]
fn test_a_large_catalog_is_paginated_exactly_as_java_does() {
    let v = load("app_catalog.json");
    let b = Identity::from_seed(&seed(&v, "owner_seed"));
    let large: Vec<Entry> = (0..100)
        .map(|i| {
            let name = format!("Name {i} {}", "w".repeat(150 + i % 40));
            entry(i, &catalog_name(&name))
        })
        .collect();
    let pages = build_pages(&b, 1_764_806_400, &large, &nonce());
    let expected = list(&v["large"], "pages");
    assert_eq!(pages.len(), expected.len());
    for (i, (ours, theirs)) in pages.iter().zip(expected).enumerate() {
        assert_eq!(
            ours.len() as u64,
            theirs["bytes"].as_u64().unwrap(),
            "page {i} size"
        );
        assert_eq!(sha(ours), s(theirs, "sha256"), "page {i}");
    }
    let split = paginate(&icebridge::b64::encode(b.public()), 1_764_806_400, &large);
    assert_eq!(
        split.iter().map(Vec::len).collect::<Vec<_>>(),
        expected
            .iter()
            .map(|p| p["rows"].as_u64().unwrap() as usize)
            .collect::<Vec<_>>()
    );
    let by_page = split
        .into_iter()
        .enumerate()
        .map(|(i, p)| (i as i32, p))
        .collect();
    assert_eq!(merge(&by_page), large);
}

#[test]
fn test_oversized_rows_and_page_caps_agree_with_java() {
    let v = load("app_catalog.json");
    let huge = vec![
        entry(1, "ok"),
        entry(2, &"z".repeat(70_000)),
        entry(3, "after"),
    ];
    let split = paginate("AAAA", 1_764_806_400, &huge);
    let want: Vec<usize> = list(&v["oversized"], "pages")
        .iter()
        .map(|n| n.as_u64().unwrap() as usize)
        .collect();
    assert_eq!(split.iter().map(Vec::len).collect::<Vec<_>>(), want);
    let pub_b64 = icebridge::b64::encode(Identity::from_seed(&seed(&v, "owner_seed")).public());
    let many: Vec<Entry> = (0..20_000).map(|i| entry(i, &"q".repeat(170))).collect();
    let capped = paginate(&pub_b64, 1_764_806_400, &many);
    assert_eq!(capped.len() as u64, v["capped"]["pages"].as_u64().unwrap());
    assert_eq!(
        capped[0].len() as u64,
        v["capped"]["rows_in_first"].as_u64().unwrap()
    );
}

#[test]
fn test_the_unpaged_manifest_is_byte_identical_to_java() {
    let v = load("app_catalog.json");
    let b = Identity::from_seed(&seed(&v, "owner_seed"));
    let rows = entries_of(&v["small"]["rows"]);
    let pub_b64 = icebridge::b64::encode(b.public());
    let canonical = manifest_canonical_bytes(1, &pub_b64, 1_764_806_400, &rows);
    assert_eq!(canonical, unhex(s(&v["v1"], "canonical")));
    let json = build_manifest_json(1, &pub_b64, 1_764_806_400, &rows, &b.sign(&canonical));
    assert_eq!(json, s(&v["v1"], "json"));
    assert_eq!(parse_manifest(json.as_bytes()), Some(rows));
}

#[test]
fn test_the_browser_accepts_and_refuses_pages_exactly_as_java_does() {
    let v = load("app_catalog.json");
    let mut checked = 0;
    for c in list(&v, "verify") {
        let name = s(c, "name");
        let payload = match c["payload"].as_str() {
            Some(p) => p.to_string(),
            None => continue, // oversized payloads are checked through the large catalog below
        };
        let nonces: Vec<Vec<u8>> = list(c, "nonces")
            .iter()
            .map(|n| unhex(n.as_str().unwrap()))
            .collect();
        let peer: [u8; 32] = unhex(s(c, "peer")).try_into().unwrap();
        let got = decode_and_verify_page(payload.as_bytes(), &nonces, &peer);
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(p) = got {
            assert_eq!(i64::from(p.page), c["page"].as_i64().unwrap(), "{name}");
            assert_eq!(i64::from(p.pages), c["pages"].as_i64().unwrap(), "{name}");
            assert_eq!(p.entries, entries_of(&c["rows"]), "{name}");
        }
        checked += 1;
    }
    assert!(checked > 30);
}

#[test]
fn test_oversized_payloads_and_odd_manifests_are_refused() {
    let b = Identity::from_seed(&[2; 32]);
    let nonces = [nonce()];
    assert!(decode_and_verify_page(&vec![b' '; 300_000], &nonces, b.public()).is_none());
    assert!(decode_and_verify_page(b"", &nonces, b.public()).is_none());
    assert_eq!(parse_manifest(b""), Some(vec![]));
    assert!(parse_manifest(b"[]").is_none());
    assert!(parse_manifest(br#"{"rows":[{"ih":"a","n":"b","s":1}]}"#).is_none());
    let rows = parse_manifest(br#"{"rows":[{"ih":"a","n":"b","s":"5","fc":2.9}]}"#).unwrap();
    assert_eq!((rows[0].size_bytes, rows[0].file_count), (5, 2));
    assert!(parse_manifest(br#"{"rows":[{"ih":"a","n":"b","s":"x","fc":2}]}"#).is_none());
    // A page whose nonce is not 32 bytes cannot be a version 2 page.
    let json = build_page_json(
        &icebridge::b64::encode(b.public()),
        1,
        &[],
        &[1; 16],
        0,
        1,
        &[0; 64],
    );
    assert!(decode_and_verify_page(json.as_bytes(), &[vec![1; 16]], b.public()).is_none());
    assert!(std::panic::catch_unwind(|| build_pages(
        &Identity::from_seed(&[2; 32]),
        1,
        &[],
        &[1; 5]
    ))
    .is_err());
}
