//! Lowercase hexadecimal output and strict, fixed-length input.

/// Encode each byte as two lowercase hex digits.
///
/// ```
/// assert_eq!(icebridge::hex::encode(&[0, 0xaf]), "00af");
/// ```
#[must_use]
pub fn encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode exactly `N` bytes from pairs of hex digits in either case.
/// Returns `None` for the wrong length or any other character, including signs and spaces.
///
/// ```
/// use icebridge::hex::decode;
/// assert_eq!(decode::<2>("00aF"), Some([0, 0xaf]));
/// assert_eq!(decode::<1>("+f"), None);
/// assert_eq!(decode::<1>("f"), None);
/// ```
#[must_use]
pub fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
