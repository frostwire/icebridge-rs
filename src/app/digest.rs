//! Keyword fingerprints: a small Bloom filter a peer announces so searches are routed to the
//! peers likely to hold a match (`IndexDigest`; protocols `INDEX_DIGEST` and `CLUSTER_DIGEST`).
//!
//! ```
//! use icebridge::app::digest::{tokenize, IndexDigest};
//!
//! let digest = IndexDigest::build(&["Ubuntu 26.04 Desktop", "Big Buck Bunny"], 4096);
//! assert!(digest.routes(&tokenize("ubuntu desktop")));
//! assert!(!digest.routes(&tokenize("quantum chromodynamics")));
//! assert_eq!(IndexDigest::from_bytes(&digest.to_bytes()), Some(digest));
//! ```

use super::fold;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Bytes of the filter a leaf announces.
pub const DEFAULT_BYTES: usize = 4096;
/// Bytes of the filter that aggregates a cluster.
pub const CLUSTER_BYTES: usize = 16384;
/// Smallest filter.
pub const MIN_BYTES: usize = 64;
/// Largest filter.
pub const MAX_BYTES: usize = CLUSTER_BYTES;
/// Frame version byte.
pub const VERSION: u8 = 1;
/// Bit positions set per token.
pub const HASHES: u8 = 4;
/// Most distinct tokens one digest indexes (and one text yields).
pub const MAX_TOKENS: usize = 2048;
/// Shortest token kept.
pub const MIN_TOKEN_LENGTH: usize = 3;
/// Longest text, in UTF-16 units, that is tokenized.
pub const MAX_TEXT_CHARS: usize = 16 * 1024;

/// Words too common to route on.
const STOPWORDS: [&str; 43] = [
    "the", "and", "for", "with", "from", "that", "this", "you", "not", "mp3", "mp4", "m4a", "m4v",
    "flac", "ogg", "wav", "aac", "wma", "mkv", "avi", "wmv", "webm", "mov", "mpg", "mpeg", "jpg",
    "jpeg", "png", "gif", "pdf", "zip", "rar", "720", "1080", "2160", "480", "1440", "x264",
    "x265", "h264", "h265", "uhd", "hdr",
];

/// What one character does to a token being built.
enum Fold {
    /// Part of the token, as this lowercase ASCII letter or digit.
    Keep(u8),
    /// A combining mark: neither part of the token nor the end of it.
    Skip,
    /// Ends the token.
    Break,
}

/// Fold one character the way FrostWire's normalization pipeline does.
fn fold_char(c: char) -> Fold {
    match c {
        'a'..='z' | '0'..='9' => Fold::Keep(c as u8),
        'A'..='Z' => Fold::Keep(c.to_ascii_lowercase() as u8),
        c if c.is_ascii() => Fold::Break,
        c => {
            let cp = c as u32;
            if let Ok(i) = fold::MAP.binary_search_by_key(&cp, |&(k, _)| k) {
                Fold::Keep(fold::MAP[i].1)
            } else if fold::IGNORE
                .binary_search_by(|&(lo, hi)| {
                    if cp < lo {
                        std::cmp::Ordering::Greater
                    } else if cp > hi {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .is_ok()
            {
                Fold::Skip
            } else {
                Fold::Break
            }
        }
    }
}

/// Split text into the distinct tokens a digest indexes, in order of first appearance: runs of
/// ASCII letters and digits after folding accents and case, at least [`MIN_TOKEN_LENGTH`] long,
/// not a stop word, at most [`MAX_TOKENS`] of them, from the first [`MAX_TEXT_CHARS`] UTF-16 units.
///
/// ```
/// use icebridge::app::digest::tokenize;
/// assert_eq!(tokenize("Beyoncé — Lemonade (2016) [FLAC]"), ["beyonce", "lemonade", "2016"]);
/// assert_eq!(tokenize("the and ab"), Vec::<String>::new());
/// assert!(tokenize("").is_empty());
/// ```
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut current = String::new();
    let mut flush = |current: &mut String, tokens: &mut Vec<String>| {
        if current.len() >= MIN_TOKEN_LENGTH
            && tokens.len() < MAX_TOKENS
            && !STOPWORDS.contains(&current.as_str())
            && seen.insert(current.clone())
        {
            tokens.push(current.clone());
        }
        current.clear();
    };
    let mut units = 0;
    for c in text.chars() {
        units += c.len_utf16();
        if units > MAX_TEXT_CHARS || tokens.len() >= MAX_TOKENS {
            break;
        }
        match fold_char(c) {
            Fold::Keep(b) => current.push(char::from(b)),
            Fold::Skip => {}
            Fold::Break => flush(&mut current, &mut tokens),
        }
    }
    flush(&mut current, &mut tokens);
    tokens
}

/// How many of `token_count` query tokens must hit for a digest to route the query: all of one
/// or two, otherwise two thirds rounded up.
///
/// ```
/// use icebridge::app::digest::required_hits;
/// assert_eq!([0, 1, 2, 3, 4, 6].map(required_hits), [1, 1, 2, 2, 3, 4]);
/// ```
#[must_use]
pub const fn required_hits(token_count: usize) -> usize {
    if token_count <= 2 {
        if token_count > 1 {
            token_count
        } else {
            1
        }
    } else {
        (token_count * 2).div_ceil(3)
    }
}

/// A Bloom filter over keyword tokens.
///
/// ```
/// use icebridge::app::digest::IndexDigest;
/// let d = IndexDigest::build(&["ubuntu"], 64);
/// assert!(d.might_contain("ubuntu"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexDigest {
    /// The filter bits, bit `i` in byte `i >> 3`, bit `i & 7`.
    bits: Vec<u8>,
}

/// The 64-bit hash of `token` for hash function `salt`: the first eight bytes of
/// `SHA-256(salt || token)`.
fn hash(token: &str, salt: u8) -> u64 {
    let mut h = Sha256::new();
    h.update([salt]);
    h.update(token.as_bytes());
    let d = h.finalize();
    u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

/// Full hashes of each query token. Only the shift depends on the peer's filter size.
pub(crate) struct QueryHashes(Vec<[u64; HASHES as usize]>);

impl QueryHashes {
    /// Hash exact tokens once for all holder and cluster digests.
    pub(crate) fn new<S: AsRef<str>>(tokens: &[S]) -> Self {
        Self(
            tokens
                .iter()
                .map(|token| std::array::from_fn(|salt| hash(token.as_ref(), salt as u8)))
                .collect(),
        )
    }

    /// An empty query selects no holders but permits every relay.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Return the hit count only if the digest routes the query. For tokens from
    /// [`tokenize`], each token normalizes to itself, so this also gives the ranking.
    pub(crate) fn routing_score(&self, digest: &IndexDigest) -> Option<usize> {
        let hits = self
            .0
            .iter()
            .filter(|word| digest.contains_hashes(word.iter().copied()))
            .count();
        (hits >= required_hits(self.0.len())).then_some(hits)
    }
}

/// The right shift that maps a 64-bit hash into `len` bytes of filter.
fn shift_for(len: usize) -> u32 {
    64 - (len as u64 * 8).trailing_zeros()
}

/// Whether bit `bit` is set.
fn bit_set(bits: &[u8], bit: u64) -> bool {
    bits[(bit >> 3) as usize] & (1 << (bit & 7)) != 0
}

/// Set bit `bit`.
fn set_bit(bits: &mut [u8], bit: u64) {
    bits[(bit >> 3) as usize] |= 1 << (bit & 7);
}

/// Add a token to a filter.
fn index(bits: &mut [u8], token: &str) {
    let shift = shift_for(bits.len());
    for i in 0..HASHES {
        set_bit(bits, hash(token, i) >> shift);
    }
}

impl IndexDigest {
    /// Build a digest of `bytes` (clamped to `64..=16384`) from the tokens of `texts`.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let d = IndexDigest::build(&["alpha beta"], 10);
    /// assert_eq!(d.byte_length(), 64); // clamped up
    /// assert_eq!(IndexDigest::build::<&str>(&[], 4096).population(), 0);
    /// ```
    #[must_use]
    pub fn build<S: AsRef<str>>(texts: &[S], bytes: usize) -> Self {
        let mut bits = vec![0u8; bytes.clamp(MIN_BYTES, MAX_BYTES)];
        let mut indexed: HashSet<String> = HashSet::new();
        'outer: for text in texts {
            for token in tokenize(text.as_ref()) {
                if indexed.len() >= MAX_TOKENS {
                    break 'outer;
                }
                if indexed.insert(token.clone()) {
                    index(&mut bits, &token);
                }
            }
        }
        Self { bits }
    }

    /// Build a [`DEFAULT_BYTES`] digest from tokens (each is tokenized again, as Java does).
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let d = IndexDigest::from_tokens(&["ubuntu", "Desktop Env", "x"]);
    /// assert!(d.might_contain("desktop") && d.might_contain("env") && !d.might_contain("x"));
    /// ```
    #[must_use]
    pub fn from_tokens<S: AsRef<str>>(tokens: &[S]) -> Self {
        let mut bits = vec![0u8; DEFAULT_BYTES];
        let mut indexed: HashSet<String> = HashSet::new();
        'outer: for token in tokens {
            for part in tokenize(token.as_ref()) {
                if indexed.len() >= MAX_TOKENS {
                    break 'outer;
                }
                if indexed.insert(part.clone()) {
                    index(&mut bits, &part);
                }
            }
        }
        Self { bits }
    }

    /// Parse an announced frame: the version byte then 64 to 16384 bytes, a power of two. `None`
    /// for anything else.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let mut frame = vec![1u8];
    /// frame.extend([0u8; 64]);
    /// assert!(IndexDigest::from_bytes(&frame).is_some());
    /// frame[0] = 2;
    /// assert!(IndexDigest::from_bytes(&frame).is_none());
    /// ```
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < 1 + MIN_BYTES || raw[0] != VERSION {
            return None;
        }
        let bit_bytes = raw.len() - 1;
        if bit_bytes > MAX_BYTES || !bit_bytes.is_power_of_two() {
            return None;
        }
        Some(Self {
            bits: raw[1..].to_vec(),
        })
    }

    /// OR digests together into one [`CLUSTER_BYTES`] filter, expanding smaller ones (each bit
    /// of a smaller filter becomes a run of bits).
    ///
    /// ```
    /// use icebridge::app::digest::{IndexDigest, CLUSTER_BYTES};
    /// let a = IndexDigest::build(&["alpha"], 64);
    /// let b = IndexDigest::build(&["bravo"], 4096);
    /// let both = IndexDigest::aggregate(&[a, b]);
    /// assert_eq!(both.byte_length(), CLUSTER_BYTES);
    /// assert!(both.might_contain("alpha") && both.might_contain("bravo"));
    /// ```
    #[must_use]
    pub fn aggregate(parts: &[Self]) -> Self {
        let mut cluster = vec![0u8; CLUSTER_BYTES];
        for part in parts {
            or_expanded(&part.bits, &mut cluster);
        }
        Self { bits: cluster }
    }

    /// Whether the digest routes a query: at least [`required_hits`] of its tokens hit.
    ///
    /// ```
    /// use icebridge::app::digest::{tokenize, IndexDigest};
    /// let d = IndexDigest::build(&["ubuntu desktop"], 4096);
    /// assert!(d.routes(&tokenize("ubuntu desktop")));
    /// assert!(!d.routes::<&str>(&[]));
    /// ```
    #[must_use]
    pub fn routes<S: AsRef<str>>(&self, query_tokens: &[S]) -> bool {
        QueryHashes::new(query_tokens).routing_score(self).is_some()
    }

    /// The announced frame: the version byte then the bits.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let d = IndexDigest::build::<&str>(&[], 64);
    /// assert_eq!(d.to_bytes().len(), 65);
    /// assert_eq!(d.to_bytes()[0], 1);
    /// ```
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bits.len());
        out.push(VERSION);
        out.extend_from_slice(&self.bits);
        out
    }

    /// Bytes of filter (not counting the version byte).
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// assert_eq!(IndexDigest::build::<&str>(&[], 4096).byte_length(), 4096);
    /// ```
    #[must_use]
    pub fn byte_length(&self) -> usize {
        self.bits.len()
    }

    /// Whether any token of `token` (which is itself tokenized) might be present.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let d = IndexDigest::build(&["ubuntu"], 4096);
    /// assert!(d.might_contain("Ubuntu") && !d.might_contain("zzzzzzz") && !d.might_contain("ab"));
    /// ```
    #[must_use]
    pub fn might_contain(&self, token: &str) -> bool {
        tokenize(token).iter().any(|p| self.might_contain_exact(p))
    }

    /// How many of the tokens might be present.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let d = IndexDigest::build(&["ubuntu"], 4096);
    /// assert_eq!(d.match_count(&["ubuntu", "zzzzzzz"]), 1);
    /// ```
    #[must_use]
    pub fn match_count<S: AsRef<str>>(&self, query_tokens: &[S]) -> usize {
        query_tokens
            .iter()
            .filter(|t| self.might_contain(t.as_ref()))
            .count()
    }

    /// Whether every token might be present (false for an empty query).
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// let d = IndexDigest::build(&["ubuntu desktop"], 4096);
    /// assert!(d.might_contain_all(&["ubuntu", "desktop"]));
    /// assert!(!d.might_contain_all::<&str>(&[]));
    /// ```
    #[must_use]
    pub fn might_contain_all<S: AsRef<str>>(&self, query_tokens: &[S]) -> bool {
        !query_tokens.is_empty() && query_tokens.iter().all(|t| self.might_contain(t.as_ref()))
    }

    /// Number of bits set.
    ///
    /// ```
    /// use icebridge::app::digest::IndexDigest;
    /// assert_eq!(IndexDigest::build::<&str>(&[], 64).population(), 0);
    /// assert!(IndexDigest::build(&["ubuntu"], 64).population() <= 4);
    /// ```
    #[must_use]
    pub fn population(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Whether the exact token's four bits are all set.
    fn might_contain_exact(&self, token: &str) -> bool {
        self.contains_hashes((0..HASHES).map(|i| hash(token, i)))
    }

    /// Check the positions of one word in this filter.
    fn contains_hashes(&self, mut hashes: impl Iterator<Item = u64>) -> bool {
        let shift = shift_for(self.bits.len());
        hashes.all(|h| bit_set(&self.bits, h >> shift))
    }
}

/// OR `small` into `large`, expanding each set bit into the run of bits it covers when the sizes
/// differ; a `large` that is smaller, or not a multiple of `small`, is left alone.
fn or_expanded(small: &[u8], large: &mut [u8]) {
    let small_bits = small.len() * 8;
    let large_bits = large.len() * 8;
    if small_bits == large_bits {
        for (l, s) in large.iter_mut().zip(small) {
            *l |= s;
        }
        return;
    }
    if large_bits < small_bits || !large_bits.is_multiple_of(small_bits) {
        return;
    }
    let factor = large_bits / small_bits;
    for i in 0..small_bits {
        if !bit_set(small, i as u64) {
            continue;
        }
        for j in 0..factor {
            set_bit(large, (i * factor + j) as u64);
        }
    }
}
