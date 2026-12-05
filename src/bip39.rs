//! BIP 39 seed phrases for identities.
//!
//! FrostWire turns an identity's 32-byte Ed25519 seed into a 24-word phrase by encoding it as BIP 39
//! entropy (the usual 11-bit groups plus the checksum), and restores the identity by decoding the
//! phrase back: there is no PBKDF2 stretching, the words are the seed. Phrases are normalized
//! before decoding: compatibility forms of spaces and ASCII letters are folded (a subset of the
//! NFKC Java applies), text is lower-cased, and commas, semicolons and ASCII whitespace separate
//! words.
//!
//! ```
//! use icebridge::bip39::{phrase_from_seed, seed_from_phrase};
//!
//! let phrase = phrase_from_seed(&[0; 32]);
//! assert!(phrase.starts_with("abandon abandon"));
//! assert_eq!(seed_from_phrase(&phrase.to_uppercase()), Ok([0; 32]));
//! ```

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::OnceLock;

/// Words in the English list.
pub const WORDLIST_SIZE: usize = 2048;
/// Words in the phrase of an identity seed.
pub const SEED_PHRASE_WORDS: usize = 24;

/// Why a phrase could not be decoded.
///
/// ```
/// use icebridge::bip39::{seed_from_phrase, Bip39Error};
/// assert_eq!(seed_from_phrase(""), Err(Bip39Error::Empty));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bip39Error {
    /// The phrase is empty.
    Empty,
    /// The word count is not 12, 15, 18, 21 or 24 (or not 24 for an identity seed).
    WordCount(usize),
    /// A word is not in the list; the position is 1-based.
    UnknownWord(usize),
    /// The checksum does not match.
    Checksum,
}

impl std::fmt::Display for Bip39Error {
    /// The message FrostWire shows.
    ///
    /// ```
    /// use icebridge::bip39::Bip39Error;
    /// assert_eq!(Bip39Error::WordCount(3).to_string(), "seed phrase must contain 12, 15, 18, 21 or 24 words; found 3");
    /// ```
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "seed phrase is empty"),
            Self::WordCount(n) => write!(
                f,
                "seed phrase must contain 12, 15, 18, 21 or 24 words; found {n}"
            ),
            Self::UnknownWord(i) => write!(f, "invalid seed word at position {i}"),
            Self::Checksum => write!(
                f,
                "seed phrase checksum is invalid; check the words and their order"
            ),
        }
    }
}

impl std::error::Error for Bip39Error {}

/// The word list.
fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        include_str!("bip39_english.txt")
            .lines()
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .collect()
    })
}

/// Word to index.
fn index() -> &'static HashMap<&'static str, usize> {
    static INDEX: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();
    INDEX.get_or_init(|| words().iter().enumerate().map(|(i, w)| (*w, i)).collect())
}

/// `count` bits of `data` starting at bit `offset`, most significant first.
fn extract_bits(data: &[u8], offset: usize, count: usize) -> usize {
    (0..count).fold(0, |acc, i| {
        let bit = offset + i;
        acc << 1 | usize::from(data[bit / 8] >> (7 - bit % 8) & 1)
    })
}

/// Encode entropy of 16, 20, 24, 28 or 32 bytes as a phrase of 12 to 24 words. `None` for any
/// other length.
///
/// ```
/// use icebridge::bip39::entropy_to_mnemonic;
/// assert_eq!(entropy_to_mnemonic(&[0; 16]).as_deref(), Some("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"));
/// assert!(entropy_to_mnemonic(&[0; 15]).is_none());
/// ```
#[must_use]
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Option<String> {
    let bits = entropy.len() * 8;
    if !(128..=256).contains(&bits) || !bits.is_multiple_of(32) {
        return None;
    }
    let count = (bits + bits / 32) / 11;
    let mut combined = entropy.to_vec();
    combined.push(Sha256::digest(entropy)[0]);
    let list = words();
    Some(
        (0..count)
            .map(|i| list[extract_bits(&combined, i * 11, 11)])
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The phrase of an identity seed: 24 words.
///
/// ```
/// use icebridge::bip39::phrase_from_seed;
/// assert_eq!(phrase_from_seed(&[0xff; 32]).split(' ').count(), 24);
/// ```
#[must_use]
pub fn phrase_from_seed(seed: &[u8; 32]) -> String {
    entropy_to_mnemonic(seed).unwrap_or_default()
}

/// The text a phrase is decoded from: compatibility spaces and fullwidth ASCII folded, trimmed,
/// lower-cased, and every run of commas, semicolons and ASCII whitespace made one space (a run
/// left at an edge by a comma stays, as in Java, and makes the phrase fail to decode).
///
/// ```
/// use icebridge::bip39::normalize;
/// assert_eq!(normalize("  Abandon,; ABOUT\tzoo\n"), "abandon about zoo");
/// assert_eq!(normalize(",abandon,"), " abandon ");
/// assert_eq!(normalize("a\u{3000}b"), "a b");
/// ```
#[must_use]
pub fn normalize(phrase: &str) -> String {
    let folded: String = phrase
        .chars()
        .map(|c| match c {
            '\u{a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => ' ',
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            c => c,
        })
        .collect();
    let lower = folded.trim_matches(|c: char| c <= ' ').to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut in_run = false;
    for c in lower.chars() {
        if matches!(c, ',' | ';' | ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r') {
            if !in_run {
                out.push(' ');
            }
            in_run = true;
        } else {
            in_run = false;
            out.push(c);
        }
    }
    out
}

/// Decode a phrase of 12, 15, 18, 21 or 24 words into its entropy.
///
/// # Errors
///
/// The phrase is empty, has another word count, has a word outside the list, or fails the
/// checksum.
///
/// ```
/// use icebridge::bip39::{mnemonic_to_entropy, Bip39Error};
/// let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// assert_eq!(mnemonic_to_entropy(phrase), Ok(vec![0; 16]));
/// assert_eq!(mnemonic_to_entropy("abandon"), Err(Bip39Error::WordCount(1)));
/// ```
pub fn mnemonic_to_entropy(phrase: &str) -> Result<Vec<u8>, Bip39Error> {
    let text = normalize(phrase);
    if text.is_empty() {
        return Err(Bip39Error::Empty);
    }
    let parts: Vec<&str> = text.split(' ').collect();
    if ![12, 15, 18, 21, 24].contains(&parts.len()) {
        return Err(Bip39Error::WordCount(parts.len()));
    }
    let total = parts.len() * 11;
    let (ent_bits, cs_bits) = (total * 32 / 33, total / 33);
    let mut combined = vec![0u8; total.div_ceil(8)];
    for (i, word) in parts.iter().enumerate() {
        let value = *index().get(word).ok_or(Bip39Error::UnknownWord(i + 1))?;
        for j in 0..11 {
            if value >> (10 - j) & 1 == 1 {
                let bit = i * 11 + j;
                combined[bit / 8] |= 1 << (7 - bit % 8);
            }
        }
    }
    let entropy = combined[..ent_bits / 8].to_vec();
    let hash = Sha256::digest(&entropy);
    if extract_bits(&combined, ent_bits, cs_bits) != extract_bits(&hash, 0, cs_bits) {
        return Err(Bip39Error::Checksum);
    }
    Ok(entropy)
}

/// Decode an identity seed phrase: exactly 24 words.
///
/// # Errors
///
/// As [`mnemonic_to_entropy`], and [`Bip39Error::WordCount`] for any count but 24.
///
/// ```
/// use icebridge::bip39::{phrase_from_seed, seed_from_phrase, Bip39Error};
/// let seed = [9u8; 32];
/// assert_eq!(seed_from_phrase(&phrase_from_seed(&seed)), Ok(seed));
/// let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// assert_eq!(seed_from_phrase(twelve), Err(Bip39Error::WordCount(12)));
/// ```
pub fn seed_from_phrase(phrase: &str) -> Result<[u8; 32], Bip39Error> {
    // Java normalizes the phrase, counts its words on a second normalization (which trims an edge
    // a comma left) and decodes it with a third; the decoder here normalizes once, so one pass
    // before it is enough to match.
    let once = normalize(phrase);
    if once.is_empty() {
        return Err(Bip39Error::Empty);
    }
    let count = normalize(&once).split(' ').count();
    if count != SEED_PHRASE_WORDS {
        return Err(Bip39Error::WordCount(count));
    }
    let entropy = mnemonic_to_entropy(&once)?;
    Ok(entropy.try_into().unwrap_or([0; 32]))
}
