//! Keyword digests reproduce the Java vectors: the folding table over every code point,
//! tokenization, the Bloom bits, aggregation and routing.

mod common;

use common::vectors::{list, load, s, unhex};
use icebridge::app::digest::{required_hits, tokenize, IndexDigest, CLUSTER_BYTES};
use sha2::{Digest, Sha256};

fn digest_of(tokens: &[String]) -> String {
    Sha256::digest(tokens.join("\n").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn test_folding_agrees_with_java_for_every_code_point() {
    let v = load("app_digest.json");
    let mut map = std::collections::HashMap::new();
    for e in list(&v, "fold_map") {
        map.insert(
            e[0].as_u64().unwrap() as u32,
            s_char(e[1].as_str().unwrap()),
        );
    }
    let ignore: Vec<(u32, u32)> = list(&v, "fold_ignore")
        .iter()
        .map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32))
        .collect();
    assert!(map.len() > 400 && ignore.len() > 300);
    let is_ignored = |cp: u32| ignore.iter().any(|&(lo, hi)| cp >= lo && cp <= hi);
    for cp in 0x80..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        let got = tokenize(&format!("abc{c}def"));
        let want: Vec<String> = if let Some(x) = map.get(&cp) {
            vec![format!("abc{x}def")]
        } else if is_ignored(cp) {
            vec!["abcdef".into()]
        } else {
            vec!["abc".into(), "def".into()]
        };
        assert_eq!(got, want, "U+{cp:04X}");
    }
}

fn s_char(text: &str) -> char {
    text.chars().next().unwrap()
}

fn text_of(case: &serde_json::Value) -> String {
    if let Some(t) = case["text"].as_str() {
        return t.to_string();
    }
    match case["recipe"].as_str().unwrap() {
        "abc*5461+!tail" => format!("{}!tail", "abc".repeat(5461)),
        "x*20000" => "x".repeat(20_000),
        "word *5000" => "word ".repeat(5000),
        "t{i}x for i<3000" => (0..3000)
            .map(|i| format!("t{i}x"))
            .collect::<Vec<_>>()
            .join(" "),
        other => panic!("recipe {other}"),
    }
}

#[test]
fn test_tokenization_agrees_with_java() {
    let v = load("app_digest.json");
    for c in list(&v, "tokenize") {
        let tokens = tokenize(&text_of(c));
        let name = c["text"].as_str().unwrap_or_else(|| s(c, "recipe"));
        assert_eq!(tokens.len() as u64, c["count"].as_u64().unwrap(), "{name}");
        assert_eq!(digest_of(&tokens), s(c, "tokens_sha256"), "{name}");
        if let Some(expected) = c["tokens"].as_array() {
            let expected: Vec<&str> = expected.iter().map(|t| t.as_str().unwrap()).collect();
            assert_eq!(tokens, expected, "{name}");
        }
    }
}

fn corpus() -> Vec<&'static str> {
    vec![
        "Ubuntu 26.04 Desktop amd64",
        "Beyonc\u{e9} Lemonade 2016 flac",
        "Big Buck Bunny 1080p",
        "caf\u{e9} society documentary",
        "Linux kernel source 6.18",
    ]
}

#[test]
fn test_digests_and_routing_agree_with_java() {
    let v = load("app_digest.json");
    let texts = corpus();
    for d in list(&v, "digests") {
        let size = d["size"].as_u64().unwrap() as usize;
        let ours = IndexDigest::build(&texts, size);
        assert_eq!(hex(&ours.to_bytes()), s(d, "digest"), "size {size}");
        assert_eq!(ours.population() as u64, d["population"].as_u64().unwrap());
        assert_eq!(
            ours.byte_length() as u64,
            d["byte_length"].as_u64().unwrap()
        );
        for q in list(d, "queries") {
            let tokens: Vec<&str> = list(q, "tokens")
                .iter()
                .map(|t| t.as_str().unwrap())
                .collect();
            let tag = format!("size {size} {tokens:?}");
            assert_eq!(
                ours.routes(&tokens),
                q["routes"].as_bool().unwrap(),
                "{tag}"
            );
            assert_eq!(
                ours.might_contain_all(&tokens),
                q["might_contain_all"].as_bool().unwrap(),
                "{tag}"
            );
            assert_eq!(
                ours.match_count(&tokens) as u64,
                q["match_count"].as_u64().unwrap(),
                "{tag}"
            );
            let contains: Vec<bool> = tokens.iter().map(|t| ours.might_contain(t)).collect();
            let want: Vec<bool> = list(q, "contains")
                .iter()
                .map(|b| b.as_bool().unwrap())
                .collect();
            assert_eq!(contains, want, "{tag}");
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn test_token_digests_aggregation_and_required_hits_agree_with_java() {
    let v = load("app_digest.json");
    let d = IndexDigest::from_tokens(&["ubuntu", "Desktop Env", "x", "caf\u{e9}"]);
    assert_eq!(hex(&d.to_bytes()), s(&v["from_tokens"], "digest"));
    assert_eq!(
        d.population() as u64,
        v["from_tokens"]["population"].as_u64().unwrap()
    );
    let agg = &v["aggregate"];
    let parts: Vec<IndexDigest> = list(agg, "parts")
        .iter()
        .map(|p| IndexDigest::from_bytes(&unhex(p.as_str().unwrap())).expect("part"))
        .collect();
    let merged = IndexDigest::aggregate(&parts);
    assert_eq!(hex(&merged.to_bytes()), s(agg, "digest"));
    assert_eq!(
        merged.population() as u64,
        agg["population"].as_u64().unwrap()
    );
    assert_eq!(IndexDigest::aggregate(&[]).byte_length(), CLUSTER_BYTES);
    let req: Vec<usize> = (0..=20).map(required_hits).collect();
    let want: Vec<usize> = list(&v, "required_hits")
        .iter()
        .map(|n| n.as_u64().unwrap() as usize)
        .collect();
    assert_eq!(req, want);
}

#[test]
fn test_frame_validation_agrees_with_java() {
    let v = load("app_digest.json");
    for f in list(&v, "from_bytes") {
        let len = f["length"].as_u64().unwrap() as usize;
        let mut b = vec![0u8; len];
        if len > 0 {
            b[0] = f["version"].as_u64().unwrap() as u8;
        }
        let mut i = 1;
        while i < len {
            b[i] = (i * 31) as u8;
            i += 7;
        }
        let got = IndexDigest::from_bytes(&b);
        assert_eq!(got.is_some(), f["valid"].as_bool().unwrap(), "length {len}");
        if let Some(d) = got {
            assert_eq!(d.population() as i64, f["population"].as_i64().unwrap());
            assert_eq!(d.to_bytes(), b);
        }
    }
}

#[test]
fn test_aggregation_skips_filters_that_do_not_fit() {
    // A part larger than the cluster, and one that does not divide it, are ignored like in Java.
    let mut odd = vec![1u8];
    odd.extend(vec![0xFFu8; 64 * 3]);
    assert!(
        IndexDigest::from_bytes(&odd).is_none(),
        "192 is not a power of two"
    );
    let built = IndexDigest::build(&["alpha"], 100); // a non-power-of-two size is allowed to build
    let merged = IndexDigest::aggregate(&[built]);
    assert_eq!(merged.population(), 0, "100 bytes do not divide 16384");
    let mut raw = vec![1u8];
    raw.extend(vec![0xFFu8; 64]);
    let all_ones = IndexDigest::from_bytes(&raw).unwrap();
    let merged = IndexDigest::aggregate(&[all_ones]);
    assert_eq!(
        merged.population(),
        CLUSTER_BYTES * 8,
        "64 bytes expand to the whole filter"
    );
}
