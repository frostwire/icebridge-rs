//! Strict canonical bencode, as FrostWire's `Bencode` reads and writes it: integers without
//! leading zeros or a negative zero, dictionaries with unique keys in unsigned byte order,
//! UTF-8 keys, and limits on nesting, string length and number of values. Anything else is
//! refused, so a value has exactly one encoding.
//!
//! ```
//! use icebridge::bencode::{decode, encode, Bv};
//!
//! let v = decode(b"d1:ai1e1:b3:xyze").unwrap();
//! assert_eq!(v.get("a").and_then(Bv::as_int), Some(1));
//! assert_eq!(v.get("b").and_then(Bv::as_str), Some("xyz"));
//! assert_eq!(encode(&v), b"d1:ai1e1:b3:xyze");
//! assert!(decode(b"d1:bi1e1:ai2ee").is_none()); // keys out of order
//! ```

/// Deepest nesting of lists and dictionaries.
pub const MAX_DEPTH: usize = 32;
/// Longest string, in bytes.
pub const MAX_STRING_LENGTH: usize = 1 << 20;
/// Most values (list items, dictionary keys and values) in one document.
pub const MAX_ITEMS: usize = 1 << 16;

/// A bencoded value.
///
/// ```
/// use icebridge::bencode::Bv;
/// let v = Bv::List(vec![Bv::Int(1), Bv::Bytes(b"x".to_vec())]);
/// assert_eq!(icebridge::bencode::encode(&v), b"li1e1:xe");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bv {
    /// An integer.
    Int(i64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<Bv>),
    /// A dictionary; keys are unique and sorted when decoded, and sorted on encoding.
    Dict(Vec<(String, Bv)>),
}

impl Bv {
    /// The member `key` of a dictionary.
    ///
    /// ```
    /// use icebridge::bencode::decode;
    /// assert!(decode(b"d1:ai1ee").unwrap().get("a").is_some());
    /// assert!(decode(b"i1e").unwrap().get("a").is_none());
    /// ```
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Bv> {
        match self {
            Bv::Dict(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The integer.
    ///
    /// ```
    /// use icebridge::bencode::Bv;
    /// assert_eq!(Bv::Int(3).as_int(), Some(3));
    /// assert_eq!(Bv::Bytes(vec![]).as_int(), None);
    /// ```
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Bv::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The byte string.
    ///
    /// ```
    /// use icebridge::bencode::Bv;
    /// assert_eq!(Bv::Bytes(vec![1]).as_bytes(), Some(&[1u8][..]));
    /// assert_eq!(Bv::Int(1).as_bytes(), None);
    /// ```
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Bv::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The byte string as UTF-8 text; `None` when it is not valid UTF-8.
    ///
    /// ```
    /// use icebridge::bencode::Bv;
    /// assert_eq!(Bv::Bytes(b"hi".to_vec()).as_str(), Some("hi"));
    /// assert_eq!(Bv::Bytes(vec![0xff]).as_str(), None);
    /// ```
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    /// The byte string as text with invalid sequences replaced, as Java's
    /// `new String(bytes, UTF_8)` reads it.
    ///
    /// ```
    /// use icebridge::bencode::Bv;
    /// assert_eq!(Bv::Bytes(vec![b'a', 0xff]).as_string().as_deref(), Some("a\u{fffd}"));
    /// assert_eq!(Bv::Int(1).as_string(), None);
    /// ```
    #[must_use]
    pub fn as_string(&self) -> Option<String> {
        self.as_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    /// The list.
    ///
    /// ```
    /// use icebridge::bencode::decode;
    /// assert_eq!(decode(b"le").unwrap().as_list().map(<[_]>::len), Some(0));
    /// ```
    #[must_use]
    pub fn as_list(&self) -> Option<&[Bv]> {
        match self {
            Bv::List(l) => Some(l),
            _ => None,
        }
    }
}

/// Encode a value canonically: dictionary keys sorted by unsigned bytes.
///
/// # Panics
///
/// Panics on a dictionary with a duplicate key (a bug in the caller; decoded values never have
/// one).
///
/// ```
/// use icebridge::bencode::{encode, Bv};
/// let v = Bv::Dict(vec![("b".into(), Bv::Int(2)), ("a".into(), Bv::Bytes(b"x".to_vec()))]);
/// assert_eq!(encode(&v), b"d1:a1:x1:bi2ee");
/// ```
#[must_use]
pub fn encode(value: &Bv) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, value);
    out
}

/// Append the encoding of `value`.
fn write(out: &mut Vec<u8>, value: &Bv) {
    match value {
        Bv::Int(i) => {
            out.push(b'i');
            out.extend_from_slice(i.to_string().as_bytes());
            out.push(b'e');
        }
        Bv::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        Bv::List(items) => {
            out.push(b'l');
            for item in items {
                write(out, item);
            }
            out.push(b'e');
        }
        Bv::Dict(members) => {
            let mut sorted: Vec<&(String, Bv)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            assert!(
                sorted.windows(2).all(|w| w[0].0 != w[1].0),
                "duplicate dictionary key"
            );
            out.push(b'd');
            for (k, v) in sorted {
                out.extend_from_slice(k.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(k.as_bytes());
                write(out, v);
            }
            out.push(b'e');
        }
    }
}

/// Decode one value that fills `data`. `None` for anything non-canonical or over the limits.
///
/// ```
/// use icebridge::bencode::decode;
/// assert!(decode(b"i042e").is_none()); // leading zero
/// assert!(decode(b"i-0e").is_none());
/// assert!(decode(b"i1eextra").is_none());
/// assert!(decode(b"5:abc").is_none()); // runs past the end
/// ```
#[must_use]
pub fn decode(data: &[u8]) -> Option<Bv> {
    let mut d = Decoder {
        data,
        pos: 0,
        items: 0,
    };
    let v = d.value(0)?;
    (d.pos == data.len()).then_some(v)
}

/// Decoder state.
struct Decoder<'a> {
    /// The input.
    data: &'a [u8],
    /// Next byte.
    pos: usize,
    /// Values read so far.
    items: usize,
}

impl Decoder<'_> {
    /// The next byte without consuming it.
    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// One value at `depth`.
    fn value(&mut self, depth: usize) -> Option<Bv> {
        self.items += 1;
        if self.items > MAX_ITEMS {
            return None;
        }
        match self.peek()? {
            b'i' => {
                self.pos += 1;
                self.integer(b'e').map(Bv::Int)
            }
            c @ (b'l' | b'd') => {
                if depth >= MAX_DEPTH {
                    return None;
                }
                self.pos += 1;
                if c == b'l' {
                    self.list(depth + 1)
                } else {
                    self.dictionary(depth + 1)
                }
            }
            b'0'..=b'9' => self.string().map(Bv::Bytes),
            _ => None,
        }
    }

    /// List items up to the closing `e`.
    fn list(&mut self, depth: usize) -> Option<Bv> {
        let mut items = Vec::new();
        while self.peek()? != b'e' {
            items.push(self.value(depth)?);
        }
        self.pos += 1;
        Some(Bv::List(items))
    }

    /// Dictionary members up to the closing `e`, keys strictly increasing.
    fn dictionary(&mut self, depth: usize) -> Option<Bv> {
        let mut members: Vec<(String, Bv)> = Vec::new();
        let mut previous: Option<Vec<u8>> = None;
        while self.peek()? != b'e' {
            self.items += 1;
            if self.items > MAX_ITEMS {
                return None;
            }
            let key = self.string()?;
            if previous.as_ref().is_some_and(|p| *p >= key) {
                return None;
            }
            let text = String::from_utf8(key.clone()).ok()?;
            previous = Some(key);
            members.push((text, self.value(depth)?));
        }
        self.pos += 1;
        Some(Bv::Dict(members))
    }

    /// A length-prefixed string.
    fn string(&mut self) -> Option<Vec<u8>> {
        let length = usize::try_from(self.integer(b':')?).ok()?;
        if length > MAX_STRING_LENGTH || length > self.data.len() - self.pos {
            return None;
        }
        let bytes = self.data[self.pos..self.pos + length].to_vec();
        self.pos += length;
        Some(bytes)
    }

    /// Digits up to `terminator`, canonical: no leading zero, no negative zero; a string length
    /// cannot be negative.
    fn integer(&mut self, terminator: u8) -> Option<i64> {
        let negative = self.peek()? == b'-';
        if negative {
            if terminator == b':' {
                return None;
            }
            self.pos += 1;
        }
        let digits_at = self.pos;
        while self.peek()? != terminator {
            if !self.peek()?.is_ascii_digit() {
                return None;
            }
            self.pos += 1;
        }
        let digits = &self.data[digits_at..self.pos];
        if digits.is_empty() || (digits[0] == b'0' && (digits.len() > 1 || negative)) {
            return None;
        }
        self.pos += 1;
        let text = std::str::from_utf8(digits).ok()?;
        let magnitude: i128 = text.parse().ok()?;
        let n = if negative { -magnitude } else { magnitude };
        // Java refuses Long.MIN_VALUE too.
        (n > i128::from(i64::MIN) && n <= i128::from(i64::MAX)).then_some(n as i64)
    }
}
