//! Loading the Java-generated conformance vectors.
#![allow(dead_code)]

use serde_json::Value;
use std::path::PathBuf;

/// Parse `spec/vectors/<name>`.
pub fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("spec/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&path).expect("vector file")).expect("json")
}

/// Decode lowercase hex.
pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A string member.
pub fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("field {k}"))
}

/// A list member.
pub fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap_or_else(|| panic!("list {k}"))
}

/// A 32-byte seed from hex.
pub fn seed(v: &Value, k: &str) -> [u8; 32] {
    unhex(s(v, k)).try_into().expect("32 bytes")
}
