//! Torrent metadata transfer reproduces the Java vectors.

mod common;

use common::vectors::{list, load, s, seed, unhex};
use icebridge::app::metadata::{
    assemble, build_chunks, sign_chunks, MetadataChunk, MetadataRequest, ERR_NOT_FOUND,
    ERR_TOO_LARGE, MAX_CHUNKS, MAX_HAVE_BYTES,
};
use icebridge::identity::Identity;
use sha2::{Digest, Sha256};

fn nonce() -> Vec<u8> {
    (0..32u8).map(|i| 9u8.wrapping_add(i * 3)).collect()
}

fn ih() -> [u8; 20] {
    std::array::from_fn(|k| 4u8.wrapping_add((k * 3) as u8))
}

fn torrent(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

#[test]
fn test_requests_are_byte_identical_to_java() {
    let v = load("app_metadata.json");
    let a = Identity::from_seed(&seed(&v, "requester_seed"));
    let haves = [None, Some(vec![5, 0, 0x80]), Some(vec![0u8; 74])];
    for (have, case) in haves.into_iter().zip(list(&v, "requests")) {
        let r = MetadataRequest::sign(&a, ih(), nonce(), 1_764_806_400, have);
        assert_eq!(r.to_json(), s(case, "json"));
        assert_eq!(r.canonical_bytes(), unhex(s(case, "canonical")));
        let has: Vec<usize> = (0..30).filter(|&i| r.has_chunk(i)).collect();
        let want: Vec<usize> = list(case, "has_chunks")
            .iter()
            .map(|n| n.as_u64().unwrap() as usize)
            .collect();
        assert_eq!(has, want);
        assert!(r.acceptable(1_764_806_400));
        assert_eq!(MetadataRequest::from_json(r.to_json().as_bytes()), Some(r));
    }
}

#[test]
fn test_request_decoding_agrees_with_java() {
    let v = load("app_metadata.json");
    for c in list(&v, "request_decode") {
        let name = s(c, "name");
        let got = MetadataRequest::from_json(s(c, "json").as_bytes());
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(r) = got {
            assert_eq!(r.to_json(), s(c, "reencoded"), "{name}");
            assert_eq!(r.canonical_bytes(), unhex(s(c, "canonical")), "{name}");
        }
    }
    assert_eq!(MAX_HAVE_BYTES, 74);
    assert_eq!(MAX_CHUNKS as u64, v["max_chunks"].as_u64().unwrap());
}

#[test]
fn test_chunks_are_byte_identical_to_java() {
    let v = load("app_metadata.json");
    let h = Identity::from_seed(&seed(&v, "holder_seed"));
    let mut ours = Vec::new();
    for size in [1usize, 448, 449, 1000, 2000] {
        ours.extend(sign_chunks(
            &h,
            build_chunks(&nonce(), &ih(), 1_764_806_400, &torrent(size)).unwrap(),
        ));
    }
    ours.push(MetadataChunk::error(
        &h,
        nonce(),
        ih(),
        1_764_806_400,
        ERR_NOT_FOUND,
    ));
    let short: Vec<u8> = (0..5u8).map(|i| 1u8.wrapping_add(i * 3)).collect();
    ours.push(MetadataChunk::error(
        &h,
        short,
        ih(),
        1_764_806_409,
        ERR_TOO_LARGE,
    ));
    let theirs = list(&v, "chunks");
    assert_eq!(ours.len(), theirs.len());
    for (i, (c, j)) in ours.iter().zip(theirs).enumerate() {
        assert_eq!(c.to_json(), s(j, "json"), "chunk {i}");
        assert_eq!(c.canonical_bytes(), unhex(s(j, "canonical")), "chunk {i}");
        assert!(c.verify(h.public()), "chunk {i}");
        assert_eq!(
            MetadataChunk::from_json(s(j, "json").as_bytes()).as_ref(),
            Some(c)
        );
    }
    let restamped = ours[0]
        .with_nonce_timestamp(vec![70; 32], 1_764_806_900)
        .unwrap();
    let want = s(&v["restamp"], "json");
    assert_eq!(restamped.to_json().len(), want.len());
    assert!(
        restamped.verify(h.public()),
        "a restamped data chunk keeps its signature"
    );
    assert!(ours
        .last()
        .unwrap()
        .with_nonce_timestamp(vec![1], 1)
        .is_none());
}

#[test]
fn test_chunk_decoding_agrees_with_java() {
    let v = load("app_metadata.json");
    let cases = list(&v, "chunk_decode");
    assert!(cases.len() > 40);
    for c in cases {
        let name = s(c, "name");
        let got = MetadataChunk::from_json(s(c, "json").as_bytes());
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(r) = got {
            assert_eq!(r.to_json(), s(c, "reencoded"), "{name}");
            assert_eq!(r.canonical_bytes(), unhex(s(c, "canonical")), "{name}");
        }
    }
}

#[test]
fn test_assembly_agrees_with_java() {
    let v = load("app_metadata.json");
    let h = Identity::from_seed(&seed(&v, "holder_seed"));
    let full = torrent(2000);
    let good = sign_chunks(
        &h,
        build_chunks(&nonce(), &ih(), 1_764_806_400, &full).unwrap(),
    );
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    for c in list(&v, "assemble") {
        let name = s(c, "name");
        // Rebuild the same chunk lists Java assembled.
        let chunks: Vec<MetadataChunk> = match name {
            "complete" => good.clone(),
            "missing middle" => vec![
                good[0].clone(),
                good[2].clone(),
                good[3].clone(),
                good[4].clone(),
            ],
            "missing last" => good[..good.len() - 1].to_vec(),
            "reordered" => {
                let mut g = good.clone();
                g.swap(0, 1);
                g
            }
            "single chunk" => vec![good[0].clone()],
            "empty" => vec![],
            "mixed nonce" => {
                let mut g = good.clone();
                g[1] = g[1].with_nonce_timestamp(vec![70; 32], 1).unwrap();
                g
            }
            "mixed digest" => {
                let mut g = good.clone();
                g[0] = build_chunks(&nonce(), &ih(), 1_764_806_400, &torrent(1999))
                    .unwrap()
                    .remove(0);
                g
            }
            "error appended" => {
                let mut g = good.clone();
                g.push(MetadataChunk::error(
                    &h,
                    nonce(),
                    ih(),
                    1_764_806_400,
                    "NOT_FOUND",
                ));
                g
            }
            "maximum size" => {
                build_chunks(&nonce(), &ih(), 1_764_806_400, &torrent(256 * 1024)).unwrap()
            }
            other => panic!("case {other}"),
        };
        assert_eq!(
            chunks.len() as u64,
            c["chunk_count"].as_u64().unwrap(),
            "{name}"
        );
        let out = assemble(&chunks);
        assert_eq!(out.is_some(), c["ok"].as_bool().unwrap(), "{name}");
        if let Some(bytes) = out {
            assert_eq!(bytes.len() as u64, c["bytes"].as_u64().unwrap(), "{name}");
            assert_eq!(hex(&Sha256::digest(&bytes)), s(c, "sha256"), "{name}");
        }
    }
    assert!(v["build_over_budget"].as_bool().unwrap());
    assert!(build_chunks(&nonce(), &ih(), 1, &vec![0u8; 256 * 1024 + 1]).is_none());
}

#[test]
fn test_a_tampered_chunk_does_not_verify_and_old_versions_are_refused() {
    let h = Identity::from_seed(&[3; 32]);
    let mut chunks = sign_chunks(&h, build_chunks(&nonce(), &ih(), 5, &torrent(600)).unwrap());
    assert!(chunks[0].verify(h.public()));
    chunks[0].payload_digest[0] ^= 1;
    assert!(!chunks[0].verify(h.public()));
    chunks[1].version = 2;
    assert!(!chunks[1].verify(h.public()));
    assert!(!chunks[1].is_valid());
    let req = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), ih(), vec![1; 32], 5, None);
    let mut bad = req.clone();
    bad.nonce = vec![1; 8];
    assert!(!bad.acceptable(5), "the nonce must be 32 bytes");
    assert!(!req.acceptable(5 + 301));
    let mut forged = req;
    forged.timestamp += 1;
    assert!(!forged.acceptable(5));
    let mut bad_error = MetadataChunk::error(&h, vec![1], ih(), 5, "NOT_FOUND");
    bad_error.error = Some("OTHER".into());
    assert!(!bad_error.is_valid());
}
