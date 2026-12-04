//! Base64 without padding on output, tolerant of padding on input: what Java's
//! `Base64.getEncoder().withoutPadding()` writes and `Base64.getDecoder()` reads.
//!
//! ```
//! use icebridge::b64;
//! assert_eq!(b64::encode(b"fo"), "Zm8");
//! assert_eq!(b64::decode("Zm8").as_deref(), Some(&b"fo"[..]));
//! assert_eq!(b64::decode("Zm8=").as_deref(), Some(&b"fo"[..]));
//! ```

/// The standard alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode without padding.
///
/// ```
/// assert_eq!(icebridge::b64::encode(&[0xfb, 0xff]), "+/8");
/// assert_eq!(icebridge::b64::encode(&[]), "");
/// ```
#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// Decode, with or without trailing `=` padding. `None` for a character outside the alphabet, for
/// padding anywhere but the end, and for a length no encoder produces.
///
/// ```
/// assert!(icebridge::b64::decode("Zm9v").is_some());
/// assert!(icebridge::b64::decode("Z").is_none());
/// assert!(icebridge::b64::decode("Zm=9").is_none());
/// ```
#[must_use]
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    if text.len() - body.len() > 2 || body.len() % 4 == 1 {
        return None;
    }
    if text.len() != body.len() && text.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in body.bytes() {
        let v = ALPHABET.iter().position(|&a| a == c)? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Java rejects non-zero trailing bits only in strict mode; the basic decoder accepts them.
    Some(out)
}
