//! The JSON reader and writer, and the base64 codec, on well-formed and hostile input.

use icebridge::b64;
use icebridge::json::{parse, Value, MAX_DEPTH, MAX_ITEMS};
use std::fmt::Write as _;
use std::time::Instant;

#[test]
fn test_values_parse_and_serialize_round_trip() {
    let text = r#"{"a":[1,2.5,-3,"x\ny",true,false,null],"b":{"c":"d"},"e":[]}"#;
    let v = parse(text.as_bytes()).unwrap();
    assert_eq!(v.to_json(), text);
    assert_eq!(
        v.get("b").and_then(|b| b.get("c")).and_then(Value::as_str),
        Some("d")
    );
    assert_eq!(
        v.get("a").and_then(Value::as_arr).map(<[Value]>::len),
        Some(7)
    );
    assert!(v.get("zz").is_none());
    assert_eq!(parse(b" \t\r\n [ ] ").unwrap(), Value::Arr(vec![]));
    assert_eq!(parse(b"{}").unwrap(), Value::Obj(vec![]));
}

#[test]
fn test_numbers_are_f64_like_gson_and_conversions_follow_java() {
    assert_eq!(parse(b"1764806400").unwrap().as_i64(), Some(1_764_806_400));
    assert_eq!(parse(b"1.7648064E9").unwrap().as_i64(), Some(1_764_806_400));
    assert_eq!(parse(b"2.5").unwrap().as_i64(), None);
    assert_eq!(parse(b"1e30").unwrap().as_i64(), None);
    assert_eq!(
        parse(b"9007199254740993").unwrap().as_f64(),
        Some(9_007_199_254_740_992.0)
    );
    assert_eq!(parse(b"-2.9").unwrap().as_i64_lossy(), Some(-2));
    assert_eq!(parse(b"1e30").unwrap().as_i64_lossy(), Some(i64::MAX));
    assert_eq!(parse(b"-1e30").unwrap().as_i32_lossy(), Some(i32::MIN));
    assert_eq!(Value::Int(7).as_i64(), Some(7));
    assert_eq!(Value::Int(7).as_f64(), Some(7.0));
    assert_eq!(Value::Str("1".into()).as_i64_lossy(), None);
    assert!(parse(b"1e999").is_none(), "infinity is not a JSON number");
    assert!(parse(b"-").is_none());
    assert!(parse(b"1.2.3").is_none());
    assert_eq!(Value::Num(2.5).to_json(), "2.5");
}

#[test]
fn test_strings_decode_escapes_and_surrogate_pairs() {
    let v = parse(br#""a\"b\\c\/d\b\f\n\r\t\u00e9\ud83d\ude00z""#).unwrap();
    assert_eq!(v.as_str(), Some("a\"b\\c/d\u{8}\u{c}\n\r\té😀z"));
    assert!(parse(br#""\ud83d""#).is_none(), "lone high surrogate");
    assert!(parse(br#""\ud83dx""#).is_none());
    assert!(
        parse(br#""\ud83dA""#).is_none(),
        "high surrogate then a non-low one"
    );
    assert!(parse(br#""\ude00""#).is_none(), "lone low surrogate");
    assert!(
        parse(br#""\u+041""#).is_none(),
        "sign inside the hex digits"
    );
    assert!(parse(br#""\u00""#).is_none());
    assert!(parse(br#""\u00zz""#).is_none());
    assert!(parse(br#""\q""#).is_none());
    assert!(parse(b"\"raw\x01control\"").is_none());
    assert!(parse(b"\"open").is_none());
    assert!(parse(b"\"bad \xff utf8\"").is_none());
}

#[test]
fn test_writer_escapes_like_gson() {
    let v = Value::Str("<>&='\"\\\n\r\t\u{8}\u{c}\u{1}\u{2028}\u{2029}é😀".into());
    assert_eq!(
        v.to_json(),
        "\"\\u003c\\u003e\\u0026\\u003d\\u0027\\\"\\\\\\n\\r\\t\\b\\f\\u0001\\u2028\\u2029é😀\""
    );
    let back = parse(v.to_json().as_bytes()).unwrap();
    assert_eq!(back, v);
    assert_eq!(Value::Bool(true).to_json(), "true");
    assert_eq!(Value::Bool(false).to_json(), "false");
    assert_eq!(Value::Null.to_json(), "null");
    assert_eq!(Value::Bool(true).as_bool(), Some(true));
    assert_eq!(Value::Null.as_bool(), None);
}

#[test]
fn test_malformed_documents_are_refused() {
    for bad in [
        &b""[..],
        b"   ",
        b"[1,]",
        b"[1 2]",
        b"[",
        b"{\"a\"}",
        b"{\"a\":}",
        b"{\"a\":1,}",
        b"{1:2}",
        b"{\"a\":1 \"b\":2}",
        b"{\"a\":1,\"a\":2}",
        b"tru",
        b"nul",
        b"falsy",
        b"[1] []",
        b"@",
        b"\xff",
    ] {
        assert!(parse(bad).is_none(), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn test_nesting_is_bounded() {
    let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(parse(ok.as_bytes()).is_some());
    let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 2), "]".repeat(MAX_DEPTH + 2));
    assert!(parse(deep.as_bytes()).is_none());
    let bomb = "[".repeat(100_000);
    assert!(parse(bomb.as_bytes()).is_none());
}

fn json_object_with_keys(count: usize) -> String {
    let mut s = String::with_capacity(count * 11 + 2);
    s.push('{');
    for k in 0..count {
        if k > 0 {
            s.push(',');
        }
        let _ = write!(s, "\"k{k:05}\":0");
    }
    s.push('}');
    s
}

/// Documents exceeding `MAX_ITEMS` (flat arrays, flat objects, or nested combinations) are refused
/// while exact-boundary documents and the largest legal IceBridge payloads still parse.
#[test]
fn test_item_count_is_bounded() {
    // Array: root (1) + (MAX_ITEMS - 1) elements = MAX_ITEMS (accepted); one more is refused.
    let mut ok_arr = String::with_capacity(MAX_ITEMS * 2 + 2);
    ok_arr.push('[');
    for i in 0..(MAX_ITEMS - 1) {
        if i > 0 {
            ok_arr.push(',');
        }
        ok_arr.push('0');
    }
    ok_arr.push(']');
    assert_eq!(
        parse(ok_arr.as_bytes()).and_then(|v| v.as_arr().map(<[_]>::len)),
        Some(MAX_ITEMS - 1)
    );
    let mut over_arr = ok_arr;
    over_arr.pop();
    over_arr.push_str(",0]");
    assert!(parse(over_arr.as_bytes()).is_none());

    // Object: root (1) + (MAX_ITEMS - 1) members = MAX_ITEMS (accepted); one more is refused.
    let ok_obj = json_object_with_keys(MAX_ITEMS - 1);
    assert!(parse(ok_obj.as_bytes()).is_some());
    let over_obj = json_object_with_keys(MAX_ITEMS);
    assert!(parse(over_obj.as_bytes()).is_none());

    // Nested structures share the total MAX_ITEMS budget: 1 root + 64 sub-arrays * (1 + 256) = 16,449.
    let mut nested = String::from("[");
    for g in 0..64 {
        if g > 0 {
            nested.push(',');
        }
        nested.push('[');
        for i in 0..256 {
            if i > 0 {
                nested.push(',');
            }
            nested.push('0');
        }
        nested.push(']');
    }
    nested.push(']');
    assert!(parse(nested.as_bytes()).is_none());
}

/// Duplicate keys are rejected below, at, and above the linear-to-BTreeSet promotion boundary (16).
#[test]
fn test_duplicate_keys_rejected_across_set_promotion_threshold() {
    for (unique_before_dup, dup_target) in [
        (1, 0),   // tiny object (linear)
        (15, 0),  // last linear slot
        (16, 0),  // exact promotion boundary duplicating first key
        (16, 15), // exact promotion boundary duplicating last linear key
        (24, 0),  // inside BTreeSet duplicating a pre-promotion key
        (24, 16), // inside BTreeSet duplicating the promotion-boundary key
        (24, 23), // inside BTreeSet duplicating a post-promotion key
    ] {
        let mut s = json_object_with_keys(unique_before_dup);
        s.pop(); // remove '}'
        let _ = write!(s, ",\"k{dup_target:05}\":1}}");
        assert!(
            parse(s.as_bytes()).is_none(),
            "accepted duplicate key k{dup_target:05} after {unique_before_dup} unique keys"
        );
    }
    // Same sizes without a duplicate key must succeed and preserve member order.
    for count in [16usize, 17, 32] {
        let s = json_object_with_keys(count);
        let parsed = parse(s.as_bytes()).expect("valid object");
        let Value::Obj(members) = parsed else {
            panic!("expected object");
        };
        assert_eq!(members.len(), count);
        assert_eq!(members[0].0, "k00000");
        assert_eq!(members[count - 1].0, format!("k{:05}", count - 1));
    }
}

/// Duplicate-key checking scales sub-quadratically: parsing one 8,000-key object takes far less
/// than 16x the time of parsing sixteen 500-key objects (same total keys; O(N^2) would be ~16x,
/// O(N log N) is ~1.4x).
#[test]
fn test_large_object_parsing_is_not_quadratic() {
    let small = json_object_with_keys(500);
    let large = json_object_with_keys(8_000);
    // Warm up allocator / caches.
    assert!(parse(small.as_bytes()).is_some());
    assert!(parse(large.as_bytes()).is_some());

    let t_small_start = Instant::now();
    for _ in 0..16 {
        assert!(parse(small.as_bytes()).is_some());
    }
    let dt_small = t_small_start.elapsed();

    let t_large_start = Instant::now();
    assert!(parse(large.as_bytes()).is_some());
    let dt_large = t_large_start.elapsed();

    let ratio = dt_large.as_secs_f64() / dt_small.as_secs_f64().max(1e-9);
    assert!(
        ratio < 6.0,
        "large object parsing scaled super-linearly: 16x500 keys took {dt_small:?}, \
         1x8000 keys took {dt_large:?} ({ratio:.2}x)"
    );
}

#[test]
fn test_base64_matches_java_without_padding() {
    for (raw, text) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (&[0xfb, 0xff, 0xfe], "+//+"),
    ] {
        assert_eq!(b64::encode(raw), text);
        assert_eq!(b64::decode(text).as_deref(), Some(raw));
    }
    assert_eq!(b64::decode("Zg==").as_deref(), Some(&b"f"[..]));
    assert_eq!(b64::decode("Zm8=").as_deref(), Some(&b"fo"[..]));
    for bad in [
        "Z", "Zm9vY", "Zg=", "Zg===", "Z===", "Zm=9", "Zm 9", "Zm9v!", "-_", "Zg=x",
    ] {
        assert!(b64::decode(bad).is_none(), "{bad}");
    }
    let every: Vec<u8> = (0..=255).collect();
    assert_eq!(b64::decode(&b64::encode(&every)), Some(every));
}
