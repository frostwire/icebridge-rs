//! The application protocols that ride inside IBP1 payloads: what FrostWire's distributed search
//! sends between peers once the transport has authenticated them.
//!
//! Each protocol is a codec (JSON bodies the way Gson writes them, Ed25519 signatures over
//! canonical byte strings) and the rules that decide whether a message is acceptable. The codecs
//! reproduce `spec/vectors/app_*.json`, generated from the Java classes.
//!
//! * [`search`]: signed keyword search requests and chunked signed responses (protocol `SEARCH`).
//! * [`catalog`]: a peer's shared-torrent catalog, paged and signed (protocol `CATALOG`).
//! * [`metadata`]: fetching `.torrent` bytes in signed chunks (protocol `METADATA`).
//! * [`digest`]: keyword fingerprints that route searches to likely holders (`INDEX_DIGEST`,
//!   `CLUSTER_DIGEST`).

use crate::json::Value;

pub mod catalog;
pub mod digest;
pub mod directory;
pub mod driver;
mod fold;
pub mod metadata;
pub mod search;
pub mod service;

/// Most clock skew, in seconds, a signed request or response may carry.
pub const MAX_TIMESTAMP_SKEW_SEC: i64 = 5 * 60;

/// Whether `timestamp` is within [`MAX_TIMESTAMP_SKEW_SEC`] of `now_sec`.
///
/// ```
/// use icebridge::app::within_skew;
/// assert!(within_skew(1_000, 1_000 + 300));
/// assert!(!within_skew(1_000, 1_000 + 301));
/// assert!(!within_skew(i64::MIN, 0));
/// ```
#[must_use]
pub fn within_skew(now_sec: i64, timestamp: i64) -> bool {
    now_sec.abs_diff(timestamp) <= MAX_TIMESTAMP_SKEW_SEC.unsigned_abs()
}

/// A base64 member of exactly `N` bytes (a missing or malformed member is `None`).
pub(crate) fn b64_array<const N: usize>(v: &Value, key: &str) -> Option<[u8; N]> {
    crate::b64::decode(v.get(key)?.as_str()?)?.try_into().ok()
}

/// An integer member that fits an `i32`, as Java's `Number.intValue()` check requires.
pub(crate) fn i32_field(v: &Value, key: &str) -> Option<i32> {
    i32::try_from(v.get(key)?.as_i64()?).ok()
}

/// Encode bytes as base64 for a JSON member.
pub(crate) fn b64_value(data: &[u8]) -> Value {
    Value::Str(crate::b64::encode(data))
}

/// Lowercase hex.
pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode lowercase or uppercase hex of exactly `N` bytes.
pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Length of `s` in UTF-16 code units, which is what Java's `String.length()` counts.
pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// A boolean written as the number 0 or 1, which Java's decoders accept; any other number is not
/// a flag.
pub(crate) fn flag_from_number(n: f64) -> Option<bool> {
    if n == 0.0 {
        Some(false)
    } else if n == 1.0 {
        Some(true)
    } else {
        None
    }
}
