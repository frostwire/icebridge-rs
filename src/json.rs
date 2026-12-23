//! A small JSON reader and writer for the application payloads that FrostWire serializes with
//! Gson (`SearchPayloadCodec`).
//!
//! Only what those payloads need: values are parsed into a [`Value`] tree with depth and item
//! limits ([`MAX_DEPTH`], [`MAX_ITEMS`]), duplicate object keys are refused (Gson refuses them
//! too), every number is read as an `f64`
//! (what Gson does for untyped maps, so an integer above 2^53 loses precision exactly as it does in
//! Java), and strings must be valid Unicode (a lone `\ud800` escape is refused, where
//! Java would keep it). The writer escapes the way Gson does by default (`<`, `>`, `&`, `=` and `'`
//! become `<` and friends) so encoded payloads match Java's bytes.
//!
//! ```
//! use icebridge::json::{parse, Value};
//!
//! let v = parse(br#"{"k":"a b","lim":25}"#).unwrap();
//! assert_eq!(v.get("k").and_then(Value::as_str), Some("a b"));
//! assert_eq!(v.get("lim").and_then(Value::as_i64), Some(25));
//! assert_eq!(v.to_json(), r#"{"k":"a b","lim":25}"#);
//! ```

use std::collections::BTreeSet;

/// Deepest nesting of arrays and objects the reader accepts.
pub const MAX_DEPTH: usize = 16;
/// Most JSON values (root, array elements and object member values) accepted in one document.
///
/// The largest legal IceBridge JSON message is a 100-row search answer with 8 seeder endpoints per
/// row (1,808 values); 16,384 leaves roughly 9x headroom while bounding memory on hostile 256 KiB
/// payloads.
pub const MAX_ITEMS: usize = 16_384;
/// Object member count at which duplicate-key checks switch from linear scan to a `BTreeSet`.
const LINEAR_KEY_LIMIT: usize = 16;

/// A parsed JSON value.
///
/// ```
/// use icebridge::json::{parse, Value};
/// assert_eq!(parse(b"[null]").unwrap(), Value::Arr(vec![Value::Null]));
/// ```
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer, for values the caller builds (the reader never produces one).
    Int(i64),
    /// A number read from text.
    Num(f64),
    /// A string.
    Str(String),
    /// An array.
    Arr(Vec<Value>),
    /// An object, in document order.
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// The member `key` of an object. A member that is `null` counts as absent, as it does when
    /// Java reads a `Map<String, Object>` built by Gson.
    ///
    /// ```
    /// use icebridge::json::parse;
    /// assert!(parse(b"{\"a\":1}").unwrap().get("a").is_some());
    /// assert!(parse(b"{\"a\":null}").unwrap().get("a").is_none());
    /// assert!(parse(b"[1]").unwrap().get("a").is_none());
    /// ```
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(members) => members
                .iter()
                .find(|(k, v)| k == key && *v != Value::Null)
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, if this is one.
    ///
    /// ```
    /// use icebridge::json::Value;
    /// assert_eq!(Value::Str("x".into()).as_str(), Some("x"));
    /// assert_eq!(Value::Null.as_str(), None);
    /// ```
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The number as an integer, if it is a number with no fractional part that fits.
    ///
    /// ```
    /// use icebridge::json::{parse, Value};
    /// assert_eq!(parse(b"3.0").unwrap().as_i64(), Some(3));
    /// assert_eq!(parse(b"3.5").unwrap().as_i64(), None);
    /// assert_eq!(Value::Null.as_i64(), None);
    /// ```
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            // 2^63 is exactly representable, so the strict upper bound keeps the cast exact.
            Value::Num(n) if n.fract() == 0.0 && n.abs() < 9_223_372_036_854_775_808.0 => {
                Some(*n as i64)
            }
            _ => None,
        }
    }

    /// The number as an `f64`.
    ///
    /// ```
    /// use icebridge::json::{parse, Value};
    /// assert_eq!(parse(b"2.5").unwrap().as_f64(), Some(2.5));
    /// assert_eq!(Value::Str("2".into()).as_f64(), None);
    /// ```
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(i) => Some(*i as f64),
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }

    /// The number the way Java's `Number.longValue()` reads a `Double`: truncated toward zero and
    /// saturating at the ends of the range.
    ///
    /// ```
    /// use icebridge::json::parse;
    /// assert_eq!(parse(b"1.9").unwrap().as_i64_lossy(), Some(1));
    /// assert_eq!(parse(b"1e30").unwrap().as_i64_lossy(), Some(i64::MAX));
    /// ```
    #[must_use]
    pub fn as_i64_lossy(&self) -> Option<i64> {
        self.as_f64().map(|n| n as i64)
    }

    /// The number the way Java's `Number.intValue()` reads a `Double` (truncated, saturating).
    ///
    /// ```
    /// use icebridge::json::parse;
    /// assert_eq!(parse(b"4294967296").unwrap().as_i32_lossy(), Some(i32::MAX));
    /// assert_eq!(parse(b"-3.7").unwrap().as_i32_lossy(), Some(-3));
    /// ```
    #[must_use]
    pub fn as_i32_lossy(&self) -> Option<i32> {
        self.as_f64().map(|n| n as i32)
    }

    /// The array, if this is one.
    ///
    /// ```
    /// use icebridge::json::Value;
    /// assert_eq!(Value::Arr(vec![]).as_arr(), Some(&[][..]));
    /// assert_eq!(Value::Null.as_arr(), None);
    /// ```
    #[must_use]
    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    /// The boolean, if this is one.
    ///
    /// ```
    /// use icebridge::json::Value;
    /// assert_eq!(Value::Bool(true).as_bool(), Some(true));
    /// assert_eq!(Value::Null.as_bool(), None);
    /// ```
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Serialize compactly, the way Gson does.
    ///
    /// ```
    /// use icebridge::json::Value;
    /// let v = Value::Obj(vec![("a".into(), Value::Arr(vec![Value::Int(1), Value::Null]))]);
    /// assert_eq!(v.to_json(), r#"{"a":[1,null]}"#);
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, true);
        out
    }

    /// Serialize compactly without Gson's HTML-safe escaping (`<`, `>`, `&`, `=` and `'` stay
    /// as they are), which is how the catalog pages are written (`disableHtmlEscaping`).
    ///
    /// ```
    /// use icebridge::json::Value;
    /// let v = Value::Str("a<b".into());
    /// assert_eq!(v.to_json(), r#""a\u003cb""#);
    /// assert_eq!(v.to_json_unescaped(), r#""a<b""#);
    /// ```
    #[must_use]
    pub fn to_json_unescaped(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, false);
        out
    }

    /// Append the compact serialization to `out`.
    fn write(&self, out: &mut String, html: bool) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Int(i) => out.push_str(&i.to_string()),
            Value::Num(n) => out.push_str(&format!("{n}")),
            Value::Str(s) => write_string(out, s, html),
            Value::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out, html);
                }
                out.push(']');
            }
            Value::Obj(members) => {
                out.push('{');
                for (i, (k, v)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(out, k, html);
                    out.push(':');
                    v.write(out, html);
                }
                out.push('}');
            }
        }
    }
}

/// Append `s` as a JSON string with Gson's default (HTML-safe) escaping.
fn write_string(out: &mut String, s: &str, html: bool) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\u{2028}' | '\u{2029}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            '<' | '>' | '&' | '=' | '\'' if html => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parse a complete JSON document. `None` for anything malformed, nested deeper than
/// [`MAX_DEPTH`], containing more than [`MAX_ITEMS`] values, with a duplicate key, or followed by
/// anything but whitespace.
///
/// ```
/// use icebridge::json::parse;
/// assert!(parse(b"[1, 2, {\"a\": null}]").is_some());
/// assert!(parse(b"{\"a\":1,\"a\":2}").is_none()); // duplicate key
/// assert!(parse(b"[1] x").is_none());
/// ```
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        items: 0,
    };
    let v = p.value(0)?;
    p.skip_ws();
    (p.i == p.s.len()).then_some(v)
}

/// Recursive-descent state.
struct Parser<'a> {
    /// The input.
    s: &'a [u8],
    /// Next byte.
    i: usize,
    /// Values parsed so far.
    items: usize,
}

impl Parser<'_> {
    /// Skip JSON whitespace.
    fn skip_ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    /// Consume `b` if it is next.
    fn eat(&mut self, b: u8) -> bool {
        self.skip_ws();
        if self.s.get(self.i) == Some(&b) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    /// Consume the literal `word`.
    fn word(&mut self, word: &[u8]) -> bool {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            true
        } else {
            false
        }
    }

    /// One value at nesting `depth`.
    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return None;
        }
        self.skip_ws();
        match *self.s.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut members: Vec<(String, Value)> = Vec::new();
                let mut seen: Option<BTreeSet<String>> = None;
                if self.eat(b'}') {
                    return Some(Value::Obj(members));
                }
                loop {
                    self.skip_ws();
                    let key = self.string()?;
                    if !self.eat(b':') {
                        return None;
                    }
                    let duplicate = match &mut seen {
                        Some(set) => !set.insert(key.clone()),
                        None if members.len() >= LINEAR_KEY_LIMIT => {
                            let mut set: BTreeSet<String> =
                                members.iter().map(|(k, _)| k.clone()).collect();
                            let dup = !set.insert(key.clone());
                            seen = Some(set);
                            dup
                        }
                        None => members.iter().any(|(k, _)| *k == key),
                    };
                    if duplicate {
                        return None;
                    }
                    members.push((key, self.value(depth + 1)?));
                    if self.eat(b'}') {
                        return Some(Value::Obj(members));
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                if self.eat(b']') {
                    return Some(Value::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        return Some(Value::Arr(items));
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            b'"' => self.string().map(Value::Str),
            b't' => self.word(b"true").then_some(Value::Bool(true)),
            b'f' => self.word(b"false").then_some(Value::Bool(false)),
            b'n' => self.word(b"null").then_some(Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    /// A number literal.
    fn number(&mut self) -> Option<Value> {
        let start = self.i;
        while matches!(
            self.s.get(self.i),
            Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
        ) {
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        let n: f64 = text.parse().ok()?;
        n.is_finite().then_some(Value::Num(n))
    }

    /// A string literal starting at the opening quote.
    fn string(&mut self) -> Option<String> {
        if self.s.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let rest = &self.s[self.i..];
            let stop = rest
                .iter()
                .position(|&b| b == b'"' || b == b'\\' || b < 0x20)?;
            // The input is valid UTF-8 and the stop bytes are ASCII, so this slice is too.
            out.push_str(std::str::from_utf8(&rest[..stop]).ok()?);
            self.i += stop;
            match self.s[self.i] {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let esc = *self.s.get(self.i)?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode()?),
                        _ => return None,
                    }
                }
                _ => return None, // a raw control character
            }
        }
    }

    /// The four hex digits after `\u`, joining a surrogate pair.
    fn unicode(&mut self) -> Option<char> {
        let high = self.hex4()?;
        if (0xD800..0xDC00).contains(&high) {
            if !self.word(b"\\u") {
                return None;
            }
            let low = self.hex4()?;
            if !(0xDC00..0xE000).contains(&low) {
                return None;
            }
            return char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00));
        }
        char::from_u32(high)
    }

    /// Four hex digits.
    fn hex4(&mut self) -> Option<u32> {
        let digits = self.s.get(self.i..self.i + 4)?;
        let text = std::str::from_utf8(digits).ok()?;
        let v = u32::from_str_radix(text, 16).ok()?;
        // from_str_radix accepts a leading '+', which JSON does not.
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.i += 4;
        Some(v)
    }
}
