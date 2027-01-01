//! Search requests and responses reproduce the Java vectors, decode as Java decodes, and obey the
//! hop, chunk and replay rules.

mod common;

use common::vectors::{list, load, s, seed, unhex};
use icebridge::app::search::{is_empty_answer, Collector, Row, SearchRequest, SearchResponse};
use icebridge::identity::Identity;

/// The relay uses the Java forwarder's search limit.
#[test]
fn forwarder_fanout_matches_java() {
    assert_eq!(
        load("app_search.json")["forwarder_search_peer_fanout"],
        icebridge::node::FORWARDER_FANOUT
    );
}

fn req_seed() -> [u8; 32] {
    seed(&load("app_search.json"), "requester_seed")
}

#[test]
fn test_requests_encode_and_sign_exactly_as_java_does() {
    let v = load("app_search.json");
    let a = Identity::from_seed(&seed(&v, "requester_seed"));
    let b = Identity::from_seed(&seed(&v, "responder_seed"));
    let nonce: [u8; 32] = std::array::from_fn(|i| 9u8.wrapping_add((i * 3) as u8));
    let r0 = SearchRequest::sign(&a, "ubuntu iso", 25, 3, nonce, 1_764_806_400);
    let r1 = r0.with_next_hop(b.public(), 2).expect("hop");
    let third: [u8; 32] = std::array::from_fn(|i| 0x33u8.wrapping_add((i * 3) as u8));
    let r2 = r1.with_next_hop(&third, 1).expect("hop");
    let nonce5: [u8; 32] = std::array::from_fn(|i| 5u8.wrapping_add((i * 3) as u8));
    let nonce6: [u8; 32] = std::array::from_fn(|i| 6u8.wrapping_add((i * 3) as u8));
    let r3 = SearchRequest::sign(
        &a,
        "a&b <c> = 'd' \"e\" ünï ☃ 😀",
        100,
        8,
        nonce5,
        1_764_806_400,
    );
    let r4 = SearchRequest::sign(&a, "", 1, 0, nonce6, 1_764_806_400);
    let ours = [r0, r1, r2, r3, r4];
    let theirs = list(&v, "requests");
    assert_eq!(ours.len(), theirs.len());
    for (i, (r, j)) in ours.iter().zip(theirs).enumerate() {
        assert_eq!(r.to_json(), s(j, "json"), "request {i} json");
        assert_eq!(
            r.canonical_bytes(),
            unhex(s(j, "canonical")),
            "request {i} canonical"
        );
        assert!(r.verify(), "request {i} verifies");
        assert_eq!(
            SearchRequest::from_json(s(j, "json").as_bytes()).as_ref(),
            Some(r)
        );
    }
}

#[test]
fn test_request_decoding_agrees_with_java_on_every_case() {
    let v = load("app_search.json");
    let cases = list(&v, "request_decode");
    assert!(cases.len() > 40);
    for c in cases {
        let name = s(c, "name");
        let got = SearchRequest::from_json(s(c, "json").as_bytes());
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(r) = got {
            assert_eq!(r.to_json(), s(c, "reencoded"), "{name}: re-encoding");
            assert_eq!(
                r.canonical_bytes(),
                unhex(s(c, "canonical")),
                "{name}: canonical"
            );
        }
    }
}

#[test]
fn test_responses_encode_and_sign_exactly_as_java_does() {
    let v = load("app_search.json");
    let b = Identity::from_seed(&seed(&v, "responder_seed"));
    let nonce: Vec<u8> = (0..32u8).map(|i| 9u8.wrapping_add(i * 3)).collect();
    let row = |n: u8, full: bool| Row {
        info_hash: std::array::from_fn(|i| n.wrapping_add((i * 3) as u8)),
        name: if full {
            "Ubuntu 26.04 <desktop> & \"live\" 'iso' = ünïcode ☃ 😀".into()
        } else {
            format!("plain name {n}")
        },
        size_bytes: if full {
            6_000_000_000 + i64::from(n)
        } else {
            1000 * i64::from(n)
        },
        file_count: if full { 3 } else { i32::from(n) },
        publisher: std::array::from_fn(|i| (0x40 + n).wrapping_add((i * 3) as u8)),
        publisher_node_id: full
            .then(|| std::array::from_fn(|i| (0x70 + n).wrapping_add((i * 3) as u8))),
        matched_file: full.then(|| "dir/file name.iso".to_string()),
        seeder_endpoints: if full {
            vec![
                "10.0.0.1:6881".into(),
                "[2001:db8::1]:51413".into(),
                "example.org:6881".into(),
            ]
        } else {
            vec![]
        },
        public_catalog: full,
    };
    let sign = |version: i32, nonce: &[u8], chunk: i32, fin: bool, rows: Vec<Row>| {
        let mut r = SearchResponse {
            version,
            nonce: nonce.to_vec(),
            timestamp: 1_764_806_401,
            rows,
            signature: [0; 64],
            chunk_index: chunk,
            final_chunk: fin,
        };
        r.signature = b.sign(&r.canonical_bytes());
        r
    };
    let short: Vec<u8> = (0..7u8).map(|i| 1u8.wrapping_add(i * 3)).collect();
    let ours = [
        sign(4, &nonce, 0, true, vec![]),
        sign(4, &nonce, 0, true, vec![row(1, true), row(2, false)]),
        sign(4, &nonce, 1, false, vec![row(3, true)]),
        sign(3, &nonce, 0, true, vec![row(1, true)]),
        sign(2, &nonce, 2, true, vec![row(4, false)]),
        sign(4, &short, 127, true, vec![row(5, true)]),
    ];
    let theirs = list(&v, "responses");
    assert_eq!(ours.len(), theirs.len());
    for (i, (r, j)) in ours.iter().zip(theirs).enumerate() {
        assert_eq!(r.to_json(), s(j, "json"), "response {i} json");
        assert_eq!(
            r.canonical_bytes(),
            unhex(s(j, "canonical")),
            "response {i} canonical"
        );
        assert!(r.verify(b.public()), "response {i} verifies");
        // The public-catalog flag only exists on the wire from version 4.
        let mut expected = r.clone();
        if expected.version < 4 {
            for row in &mut expected.rows {
                row.public_catalog = false;
            }
        }
        assert_eq!(
            SearchResponse::from_json(s(j, "json").as_bytes()),
            Some(expected)
        );
    }
}

#[test]
fn test_response_decoding_agrees_with_java_on_every_case() {
    let v = load("app_search.json");
    let cases = list(&v, "response_decode");
    assert!(cases.len() > 50);
    for c in cases {
        let name = s(c, "name");
        let got = SearchResponse::from_json(s(c, "json").as_bytes());
        assert_eq!(got.is_some(), c["valid"].as_bool().unwrap(), "{name}");
        if let Some(r) = got {
            assert_eq!(r.to_json(), s(c, "reencoded"), "{name}: re-encoding");
            assert_eq!(
                r.canonical_bytes(),
                unhex(s(c, "canonical")),
                "{name}: canonical"
            );
        }
    }
}

#[test]
fn test_the_response_verifier_agrees_with_java() {
    let v = load("app_search.json");
    for c in list(&v, "verify") {
        let name = s(c, "name");
        let response = SearchResponse::from_json(s(c, "response").as_bytes()).expect("decodes");
        let nonce = unhex(s(c, "request_nonce"));
        let responder: [u8; 32] = unhex(s(c, "responder")).try_into().unwrap();
        let now = c["now"].as_i64().unwrap();
        assert_eq!(
            response.verify(&responder),
            c["signature_valid"].as_bool().unwrap(),
            "{name}"
        );
        let request = SearchRequest::sign(
            &Identity::from_seed(&req_seed()),
            "x",
            1,
            1,
            nonce.try_into().unwrap(),
            now,
        );
        assert_eq!(
            response.verify_for(&request, &responder, now),
            c["expected"].as_bool().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn invalid_forwarding_budgets_are_rejected_before_hop_arithmetic() {
    let a = Identity::from_seed(&[1; 32]);
    let mut request = SearchRequest::sign(&a, "x", 5, 3, [0; 32], 9);
    request.path.push([2; 32]);
    request.ttl = i32::MAX;
    assert!(request.with_next_hop(&[3; 32], i32::MAX - 1).is_none());
    assert!(request.with_next_hop(&[3; 32], 1).is_none());
}

#[test]
fn test_hops_decrease_the_budget_and_refuse_loops() {
    let a = Identity::from_seed(&[1; 32]);
    let r = SearchRequest::sign(&a, "x", 5, 3, [0; 32], 9);
    assert!(r.with_next_hop(&[1; 32], 3).is_none(), "ttl must decrease");
    assert!(r.with_next_hop(&[1; 32], 4).is_none());
    let h1 = r.with_next_hop(&[1; 32], 2).unwrap();
    assert!(h1.verify(), "the signature survives a hop");
    let h2 = h1.with_next_hop(&[2; 32], 1).unwrap();
    let h3 = h2.with_next_hop(&[3; 32], 0).unwrap();
    assert_eq!(h3.path.len(), 3);
    assert!(h3.with_next_hop(&[4; 32], 0).is_none(), "budget exhausted");
    // A budget of 2 cannot take a third hop even with ttl room.
    let tight = SearchRequest::sign(&a, "x", 5, 2, [0; 32], 9);
    let t1 = tight.with_next_hop(&[1; 32], 1).unwrap();
    assert!(t1.with_next_hop(&[2; 32], 0).is_some());
    // The path never exceeds eight entries.
    let mut long = SearchRequest::sign(&a, "x", 5, 8, [0; 32], 9);
    for i in 0..8u8 {
        long = long.with_next_hop(&[i + 1; 32], 7 - i as i32).unwrap();
    }
    assert!(long.with_next_hop(&[99; 32], 0).is_none());
    assert!(long.is_loop(&[3; 32]));
}

#[test]
fn test_an_invalid_request_cannot_be_signed_and_a_tampered_one_does_not_verify() {
    let a = Identity::from_seed(&[1; 32]);
    let r = SearchRequest::sign(&a, "x", 5, 2, [0; 32], 9);
    for tamper in [
        |r: &mut SearchRequest| r.keywords.push('x'),
        |r: &mut SearchRequest| r.limit += 1,
        |r: &mut SearchRequest| r.nonce[0] ^= 1,
        |r: &mut SearchRequest| r.requester[0] ^= 1,
        |r: &mut SearchRequest| r.timestamp += 1,
        |r: &mut SearchRequest| r.max_ttl += 1,
        |r: &mut SearchRequest| r.signature[0] ^= 1,
    ] {
        let mut t = r.clone();
        tamper(&mut t);
        assert!(!t.verify());
    }
    let mut bad_key = r.clone();
    bad_key.requester = [2; 32].map(|_| 0); // an all-zero key is a small-order point
    assert!(!bad_key.verify());
    let panicked = std::panic::catch_unwind(|| SearchRequest::sign(&a, "x", 0, 2, [0; 32], 9));
    assert!(panicked.is_err());
}

fn row(n: u8) -> Row {
    Row {
        info_hash: [n; 20],
        name: format!("r{n}"),
        size_bytes: 1,
        file_count: 1,
        publisher: [1; 32],
        publisher_node_id: None,
        matched_file: None,
        seeder_endpoints: vec![],
        public_catalog: false,
    }
}

#[test]
fn test_a_response_stream_is_chunked_signed_and_collected() {
    let me = Identity::from_seed(&[2; 32]);
    let chunks = SearchResponse::stream(&me, &[7; 32], 100, (0..12).map(row).collect());
    assert_eq!(
        chunks.iter().map(|c| c.rows.len()).collect::<Vec<_>>(),
        [5, 5, 2]
    );
    assert!(chunks.iter().all(|c| c.verify(me.public())));
    assert_eq!(
        chunks
            .iter()
            .map(|c| (c.chunk_index, c.final_chunk))
            .collect::<Vec<_>>(),
        [(0, false), (1, false), (2, true)]
    );
    let single = SearchResponse::stream(&me, &[7; 32], 100, (0..5).map(row).collect());
    assert_eq!(single.len(), 1);
    assert!(single[0].final_chunk);

    // Out-of-order arrival still completes; a repeated identical chunk is harmless.
    let mut c = Collector::new(25, 100_000).unwrap();
    assert!(c.add(&chunks[2], 100));
    assert!(!c.is_complete());
    assert!(c.add(&chunks[0], 100));
    assert!(c.add(&chunks[0], 100));
    assert!(c.add(&chunks[1], 100));
    assert!(c.is_complete());
    assert_eq!(c.responses().len(), 3);
    assert_eq!(c.responses()[0].chunk_index, 0);
}

/// Empty chunks at either end still count toward stream completion.
#[test]
fn relay_preserves_empty_chunks_in_a_result_stream() {
    let me = Identity::from_seed(&[2; 32]);
    for empty in [1, 0] {
        let mut collector = Collector::new(25, 100_000).unwrap();
        for index in 0..=1 {
            let rows = if index == empty { vec![] } else { vec![row(1)] };
            let chunk = SearchResponse::sign(&me, vec![7; 32], 100, rows, index, index == 1);
            let payload = [b"IBP1\0\x01".as_slice(), chunk.to_json().as_bytes()].concat();
            if !is_empty_answer(&payload) {
                assert!(collector.add(&chunk, payload.len()));
            }
        }
        assert!(collector.is_complete(), "relay dropped chunk {empty}");
    }
}

/// Unknown arrays before rows do not hide a complete empty answer.
#[test]
fn relay_filters_empty_answers_with_extra_arrays() {
    let me = Identity::from_seed(&[2; 32]);
    let answer = SearchResponse::sign(&me, vec![7; 32], 100, vec![], 0, true);
    let json = answer.to_json().replacen('{', r#"{"extra":[1],"#, 1);
    assert_eq!(SearchResponse::from_json(json.as_bytes()), Some(answer));
    let payload = [b"IBP1\0\x01".as_slice(), json.as_bytes()].concat();
    assert!(is_empty_answer(&payload));
}

#[test]
fn test_the_collector_fails_the_stream_on_any_violation() {
    let me = Identity::from_seed(&[2; 32]);
    let chunks = SearchResponse::stream(&me, &[7; 32], 100, (0..12).map(row).collect());
    let other = SearchResponse::stream(&me, &[8; 32], 100, (0..12).map(row).collect());
    let make = || Collector::new(25, 1000).unwrap();
    let fails = |f: &dyn Fn(&mut Collector) -> bool| {
        let mut c = make();
        assert!(!f(&mut c));
        assert!(c.is_failed() && c.responses().is_empty() && !c.is_complete());
        assert!(!c.add(&chunks[0], 10), "a failed stream stays failed");
    };
    fails(&|c| c.add(&chunks[0], 2000)); // over the byte budget
    fails(&|c| c.add(&chunks[0], 0)); // empty encoding
    fails(&|c| c.add(&chunks[0], 10) && c.add(&other[1], 10)); // other nonce
    fails(&|c| {
        let mut conflicting = chunks[0].clone();
        conflicting.rows.pop();
        c.add(&chunks[0], 10) && c.add(&conflicting, 10)
    });
    fails(&|c| {
        let mut late = chunks[2].clone();
        late.chunk_index = 1;
        // final at 1, then a chunk beyond it
        c.add(&late, 10) && c.add(&chunks[2], 10)
    });
    fails(&|c| {
        // a second final chunk at a different index
        let mut early = chunks[2].clone();
        early.chunk_index = 1;
        c.add(&chunks[2], 10) && c.add(&early, 10)
    });
    fails(&|c| {
        // a final chunk below a chunk already held
        let mut low = chunks[2].clone();
        low.chunk_index = 0;
        c.add(&chunks[1], 10) && c.add(&low, 10)
    });
    let mut rows = Collector::new(6, 10_000).unwrap();
    assert!(rows.add(&chunks[0], 10));
    assert!(
        !rows.add(&chunks[1], 10),
        "ten rows exceed a six row budget"
    );
    let mut bad_index = chunks[0].clone();
    bad_index.chunk_index = 200;
    assert!(!make().add(&bad_index, 10));
    assert!(Collector::new(0, 10).is_none() && Collector::new(101, 10).is_none());
    assert!(Collector::new(10, 0).is_none() && Collector::new(10, 300_000).is_none());
}

#[test]
fn test_invalid_responses_are_refused() {
    let me = Identity::from_seed(&[2; 32]);
    let ok = SearchResponse::sign(&me, vec![1; 32], 0, vec![row(1)], 0, true);
    assert!(ok.is_valid());
    let mut r = ok.clone();
    r.chunk_index = 128;
    assert!(!r.is_valid());
    let mut r = ok.clone();
    r.nonce = vec![0; 65];
    assert!(!r.is_valid());
    let mut r = ok.clone();
    r.rows = (0..101).map(|_| row(1)).collect();
    assert!(!r.is_valid());
    let mut r = ok;
    r.rows[0].name = "x".repeat(2049);
    assert!(!r.is_valid());
    let mut long_file = row(2);
    long_file.matched_file = Some("y".repeat(8193));
    assert!(!long_file.is_valid());
    assert!(
        std::panic::catch_unwind(|| SearchResponse::sign(&me, vec![], 0, vec![], 0, true)).is_err()
    );
}

#[test]
fn test_forwarded_searches_keep_as_many_hops_as_java_gives_them() {
    let v = load("app_search.json");
    let cases = list(&v, "remaining_ttl");
    assert!(cases.len() > 100);
    let n = |c: &serde_json::Value, key: &str| i32::try_from(c[key].as_i64().unwrap()).unwrap();
    for c in cases {
        let (hops, requested) = (n(c, "hops"), n(c, "requested"));
        assert_eq!(
            icebridge::app::service::clamp_remaining_ttl(hops, requested),
            n(c, "remaining"),
            "{requested} hops asked for after {hops}"
        );
    }
}
