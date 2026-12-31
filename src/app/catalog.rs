//! A peer's shared-torrent catalog: the signed request that asks for it and the signed, paged
//! manifest that answers (`RemoteCatalogBrowseRequest`, `CatalogManifestPages`, and the checks
//! in `CatalogBrowser`).
//!
//! ```
//! use icebridge::app::catalog::BrowseRequest;
//! use icebridge::identity::Identity;
//!
//! let me = Identity::from_seed(&[1; 32]);
//! let them = Identity::from_seed(&[2; 32]);
//! let request = BrowseRequest::sign(&me, them.public(), vec![5; 32], 1_764_806_400);
//! assert!(request.verify());
//! assert_eq!(BrowseRequest::from_json(request.to_json().as_bytes()), Some(request));
//! ```

use super::{b64_array, b64_value};
use crate::identity::{Identity, PeerKey};
use crate::json::{parse, Value};
use crate::wire::{mesh, relay};
use sha2::{Digest, Sha256};

/// Browse request version.
pub const REQUEST_VERSION: i32 = 1;
/// Manifest page format version.
pub const PAGE_VERSION: i32 = 2;
/// Most pages of one catalog.
pub const MAX_PAGES: i32 = 64;
/// Longest torrent name in a catalog row, in UTF-16 units (longer names are cut with an ellipsis).
pub const MAX_NAME_CHARS: usize = 180;
/// JSON budget for catalog pages and search chunks, reserving the IBP1 header and 16 spare bytes.
pub const PAGE_BUDGET_BYTES: usize = relay::MAX_APP_PAYLOAD - mesh::HEADER_LENGTH - 16;
/// Largest manifest page a browser accepts.
pub const MAX_MANIFEST_BYTES: usize = super::search::MAX_STREAM_BYTES;
/// Most rows a browser accepts in one page.
pub const MAX_MANIFEST_ENTRIES: usize = 100;

/// A signed request for a peer's catalog.
///
/// ```
/// use icebridge::app::catalog::BrowseRequest;
/// use icebridge::identity::Identity;
/// let r = BrowseRequest::sign(&Identity::from_seed(&[1; 32]), &[2; 32], vec![0; 32], 5);
/// assert_eq!((r.version, r.target), (1, [2; 32]));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowseRequest {
    /// Format version.
    pub version: i32,
    /// The requester's Ed25519 key.
    pub requester: [u8; 32],
    /// The peer whose catalog is wanted.
    pub target: [u8; 32],
    /// Binds the pages to this request; 32 bytes for a request a responder will answer.
    pub nonce: Vec<u8>,
    /// Unix seconds when signed.
    pub timestamp: i64,
    /// Ed25519 signature over [`BrowseRequest::canonical_bytes`].
    pub signature: [u8; 64],
}

impl BrowseRequest {
    /// Create and sign a request for `target`'s catalog.
    ///
    /// ```
    /// use icebridge::app::catalog::BrowseRequest;
    /// use icebridge::identity::Identity;
    /// let r = BrowseRequest::sign(&Identity::from_seed(&[1; 32]), &[2; 32], vec![0; 32], 5);
    /// assert!(r.verify());
    /// ```
    #[must_use]
    pub fn sign(identity: &Identity, target: &[u8; 32], nonce: Vec<u8>, timestamp: i64) -> Self {
        let mut r = Self {
            version: REQUEST_VERSION,
            requester: *identity.public(),
            target: *target,
            nonce,
            timestamp,
            signature: [0; 64],
        };
        r.signature = identity.sign(&r.canonical_bytes());
        r
    }

    /// The signed bytes: version, then requester, target and nonce length-prefixed, then the
    /// timestamp.
    ///
    /// ```
    /// use icebridge::app::catalog::BrowseRequest;
    /// use icebridge::identity::Identity;
    /// let r = BrowseRequest::sign(&Identity::from_seed(&[1; 32]), &[2; 32], vec![0; 32], 5);
    /// assert_eq!(r.canonical_bytes().len(), 4 + 4 + 32 + 4 + 32 + 4 + 32 + 8);
    /// ```
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(120 + self.nonce.len());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&32u32.to_be_bytes());
        out.extend_from_slice(&self.requester);
        out.extend_from_slice(&32u32.to_be_bytes());
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&(self.nonce.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out
    }

    /// Whether the requester's signature is valid.
    ///
    /// ```
    /// use icebridge::app::catalog::BrowseRequest;
    /// use icebridge::identity::Identity;
    /// let mut r = BrowseRequest::sign(&Identity::from_seed(&[1; 32]), &[2; 32], vec![0; 32], 5);
    /// r.timestamp += 1;
    /// assert!(!r.verify());
    /// ```
    #[must_use]
    pub fn verify(&self) -> bool {
        PeerKey::new(&self.requester)
            .is_some_and(|k| k.verify(&self.canonical_bytes(), &self.signature))
    }

    /// Whether a responder owning `own` should answer it at `now_sec`: it names `own`, carries a
    /// 32-byte nonce and a timestamp within the allowed skew, and verifies.
    ///
    /// ```
    /// use icebridge::app::catalog::BrowseRequest;
    /// use icebridge::identity::Identity;
    /// let them = Identity::from_seed(&[2; 32]);
    /// let r = BrowseRequest::sign(&Identity::from_seed(&[1; 32]), them.public(), vec![0; 32], 100);
    /// assert!(r.acceptable_by(them.public(), 100));
    /// assert!(!r.acceptable_by(&[9; 32], 100));
    /// assert!(!r.acceptable_by(them.public(), 100_000));
    /// ```
    #[must_use]
    pub fn acceptable_by(&self, own: &[u8; 32], now_sec: i64) -> bool {
        self.target == *own
            && self.nonce.len() == 32
            && super::within_skew(now_sec, self.timestamp)
            && self.verify()
    }

    /// Serialize as the JSON payload (`SearchPayloadCodec.encodeCatalogBrowseRequest`).
    ///
    /// ```
    /// use icebridge::app::catalog::BrowseRequest;
    /// use icebridge::identity::Identity;
    /// let r = BrowseRequest::sign(&Identity::from_seed(&[1; 32]), &[2; 32], vec![0; 32], 5);
    /// assert!(r.to_json().starts_with(r#"{"v":1,"pub":""#));
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        Value::Obj(vec![
            ("v".into(), Value::Int(i64::from(self.version))),
            ("pub".into(), b64_value(&self.requester)),
            ("target".into(), b64_value(&self.target)),
            ("nonce".into(), b64_value(&self.nonce)),
            ("ts".into(), Value::Int(self.timestamp)),
            ("sig".into(), b64_value(&self.signature)),
        ])
        .to_json()
    }

    /// Decode a payload (`SearchPayloadCodec.decodeCatalogBrowseRequest`). As in Java the version
    /// member must be present but its value is ignored (the request is always version 1), and the
    /// nonce must not be empty.
    ///
    /// ```
    /// use icebridge::app::catalog::BrowseRequest;
    /// assert!(BrowseRequest::from_json(b"{}").is_none());
    /// ```
    #[must_use]
    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let v = parse(bytes)?;
        v.get("v")?;
        let nonce = crate::b64::decode(v.get("nonce")?.as_str()?)?;
        (!nonce.is_empty()).then_some(())?;
        Some(Self {
            version: REQUEST_VERSION,
            requester: b64_array(&v, "pub")?,
            target: b64_array(&v, "target")?,
            nonce,
            timestamp: v.get("ts")?.as_i64_lossy()?,
            signature: b64_array(&v, "sig")?,
        })
    }
}

/// One row of a catalog.
///
/// ```
/// use icebridge::app::catalog::Entry;
/// let e = Entry { info_hash_hex: "ab".repeat(20), name: "x".into(), size_bytes: 1, file_count: 1 };
/// assert_eq!(e.info_hash_hex.len(), 40);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The info hash as the publisher wrote it (lowercase hex when FrostWire wrote it).
    pub info_hash_hex: String,
    /// The torrent name (at most [`MAX_NAME_CHARS`] when produced by [`catalog_name`]).
    pub name: String,
    /// Size in bytes.
    pub size_bytes: i64,
    /// Number of files.
    pub file_count: i32,
}

/// Cut a name to [`MAX_NAME_CHARS`] UTF-16 units, ending in an ellipsis when it was longer.
///
/// ```
/// use icebridge::app::catalog::catalog_name;
/// assert_eq!(catalog_name("short"), "short");
/// let cut = catalog_name(&"x".repeat(200));
/// assert_eq!(cut.chars().count(), 180);
/// assert!(cut.ends_with('\u{2026}'));
/// ```
#[must_use]
pub fn catalog_name(name: &str) -> String {
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() <= MAX_NAME_CHARS {
        return name.to_string();
    }
    let mut cut = String::from_utf16_lossy(&units[..MAX_NAME_CHARS - 1]);
    cut.push('\u{2026}');
    cut
}

/// The bytes that cover a manifest of `version`: the key text, timestamp and SHA-256 of the rows.
///
/// ```
/// use icebridge::app::catalog::manifest_canonical_bytes;
/// assert_eq!(manifest_canonical_bytes(1, "AAAA", 7, &[]).len(), 4 + 4 + 4 + 8 + 32);
/// ```
#[must_use]
pub fn manifest_canonical_bytes(
    version: i32,
    pub_b64: &str,
    timestamp: i64,
    rows: &[Entry],
) -> Vec<u8> {
    let mut hashed = Vec::new();
    for r in rows {
        hashed.extend_from_slice(&(r.info_hash_hex.len() as u32).to_be_bytes());
        hashed.extend_from_slice(r.info_hash_hex.as_bytes());
        hashed.extend_from_slice(&(r.name.len() as u32).to_be_bytes());
        hashed.extend_from_slice(r.name.as_bytes());
        hashed.extend_from_slice(&r.size_bytes.to_be_bytes());
        hashed.extend_from_slice(&r.file_count.to_be_bytes());
    }
    let mut out = Vec::with_capacity(48 + pub_b64.len());
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(pub_b64.len() as u32).to_be_bytes());
    out.extend_from_slice(pub_b64.as_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&Sha256::digest(&hashed));
    out
}

/// The bytes a page signature covers: the manifest bytes of version 2, the request nonce and the
/// position of the page.
///
/// # Panics
///
/// Panics when `nonce` is not 32 bytes.
///
/// ```
/// use icebridge::app::catalog::page_canonical_bytes;
/// assert_eq!(page_canonical_bytes("AAAA", 7, &[], &[0; 32], 0, 1).len(), 52 + 32 + 8);
/// ```
#[must_use]
pub fn page_canonical_bytes(
    pub_b64: &str,
    timestamp: i64,
    rows: &[Entry],
    nonce: &[u8],
    page: i32,
    pages: i32,
) -> Vec<u8> {
    assert_eq!(nonce.len(), 32, "nonce must be 32 bytes");
    let mut out = manifest_canonical_bytes(PAGE_VERSION, pub_b64, timestamp, rows);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&page.to_be_bytes());
    out.extend_from_slice(&pages.to_be_bytes());
    out
}

/// The row objects of a manifest.
fn rows_value(rows: &[Entry]) -> Value {
    Value::Arr(
        rows.iter()
            .map(|r| {
                Value::Obj(vec![
                    ("ih".into(), Value::Str(r.info_hash_hex.clone())),
                    ("n".into(), Value::Str(r.name.clone())),
                    ("s".into(), Value::Int(r.size_bytes)),
                    ("fc".into(), Value::Int(i64::from(r.file_count))),
                ])
            })
            .collect(),
    )
}

/// The JSON of one signed page (`CatalogManifestPages.buildJson`): the nonce is written with
/// padding and without HTML escaping, the signature without padding, as Java does.
///
/// ```
/// use icebridge::app::catalog::build_page_json;
/// let json = build_page_json("AAAA", 7, &[], &[0; 32], 0, 1, &[0; 64]);
/// assert!(json.starts_with(r#"{"v":2,"pub":"AAAA","nonce":"AAAA"#));
/// ```
#[must_use]
pub fn build_page_json(
    pub_b64: &str,
    timestamp: i64,
    rows: &[Entry],
    nonce: &[u8],
    page: i32,
    pages: i32,
    signature: &[u8; 64],
) -> String {
    let padded = {
        let mut n = crate::b64::encode(nonce);
        while !n.len().is_multiple_of(4) {
            n.push('=');
        }
        n
    };
    Value::Obj(vec![
        ("v".into(), Value::Int(i64::from(PAGE_VERSION))),
        ("pub".into(), Value::Str(pub_b64.into())),
        ("nonce".into(), Value::Str(padded)),
        ("page".into(), Value::Int(i64::from(page))),
        ("pages".into(), Value::Int(i64::from(pages))),
        ("rows".into(), rows_value(rows)),
        ("ts".into(), Value::Int(timestamp)),
        ("sig".into(), b64_value(signature)),
    ])
    .to_json_unescaped()
}

/// The JSON of an unpaged (version 1) manifest (`RemoteIndexFetcher.buildManifestJson`), which is
/// what older peers publish. Gson's default (HTML-safe) escaping applies.
///
/// ```
/// use icebridge::app::catalog::build_manifest_json;
/// let json = build_manifest_json(1, "AAAA", 7, &[], &[0; 64]);
/// assert!(json.starts_with(r#"{"v":1,"pub":"AAAA","rows":[],"ts":7,"sig":""#));
/// ```
#[must_use]
pub fn build_manifest_json(
    version: i32,
    pub_b64: &str,
    timestamp: i64,
    rows: &[Entry],
    signature: &[u8; 64],
) -> String {
    Value::Obj(vec![
        ("v".into(), Value::Int(i64::from(version))),
        ("pub".into(), Value::Str(pub_b64.into())),
        ("rows".into(), rows_value(rows)),
        ("ts".into(), Value::Int(timestamp)),
        ("sig".into(), b64_value(signature)),
    ])
    .to_json()
}

/// Split `entries` into pages that each fit [`PAGE_BUDGET_BYTES`] once encoded, at most
/// [`MAX_PAGES`], dropping a row that cannot fit alone (`CatalogManifestPages.paginate`).
///
/// ```
/// use icebridge::app::catalog::{paginate, Entry};
/// let e = |i: usize| Entry { info_hash_hex: format!("{i:040x}"), name: "n".repeat(100),
///     size_bytes: 1, file_count: 1 };
/// let pages = paginate("AAAA", 7, &(0..100).map(e).collect::<Vec<_>>());
/// assert!(pages.len() > 1);
/// assert_eq!(pages.iter().map(Vec::len).sum::<usize>(), 100);
/// assert_eq!(paginate("AAAA", 7, &[]).len(), 1); // an empty catalog is one empty page
/// ```
#[must_use]
pub fn paginate(pub_b64: &str, timestamp: i64, entries: &[Entry]) -> Vec<Vec<Entry>> {
    let nonce = [0u8; 32];
    let sig = [0u8; 64];
    let size_of = |rows: &[Entry]| {
        build_page_json(
            pub_b64,
            timestamp,
            rows,
            &nonce,
            MAX_PAGES - 1,
            MAX_PAGES,
            &sig,
        )
        .len()
    };
    let mut pages: Vec<Vec<Entry>> = Vec::new();
    let mut current: Vec<Entry> = Vec::new();
    for entry in entries {
        current.push(entry.clone());
        if size_of(&current) <= PAGE_BUDGET_BYTES {
            continue;
        }
        current.pop();
        if !current.is_empty() {
            pages.push(std::mem::take(&mut current));
            if pages.len() >= MAX_PAGES as usize {
                return pages;
            }
        }
        if size_of(std::slice::from_ref(entry)) <= PAGE_BUDGET_BYTES {
            current.push(entry.clone());
        }
    }
    if !current.is_empty() || pages.is_empty() {
        pages.push(current);
    }
    pages.truncate(MAX_PAGES as usize);
    pages
}

/// Sign every page of a catalog for a request that carried `request_nonce` and encode them.
///
/// # Panics
///
/// Panics when `request_nonce` is not 32 bytes.
///
/// ```
/// use icebridge::app::catalog::{build_pages, Entry};
/// use icebridge::identity::Identity;
/// let me = Identity::from_seed(&[2; 32]);
/// let rows = vec![Entry { info_hash_hex: "ab".repeat(20), name: "x".into(), size_bytes: 1, file_count: 1 }];
/// let pages = build_pages(&me, 7, &rows, &[0; 32]);
/// assert_eq!(pages.len(), 1);
/// ```
#[must_use]
pub fn build_pages(
    identity: &Identity,
    timestamp: i64,
    entries: &[Entry],
    request_nonce: &[u8],
) -> Vec<String> {
    let pub_b64 = crate::b64::encode(identity.public());
    let split = paginate(&pub_b64, timestamp, entries);
    let total = split.len() as i32;
    split
        .iter()
        .enumerate()
        .map(|(i, rows)| {
            let canonical =
                page_canonical_bytes(&pub_b64, timestamp, rows, request_nonce, i as i32, total);
            build_page_json(
                &pub_b64,
                timestamp,
                rows,
                request_nonce,
                i as i32,
                total,
                &identity.sign(&canonical),
            )
        })
        .collect()
}

/// Concatenate pages in page order (`CatalogManifestPages.merge`).
///
/// ```
/// use icebridge::app::catalog::{merge, Entry};
/// use std::collections::BTreeMap;
/// let e = |n: &str| Entry { info_hash_hex: n.into(), name: n.into(), size_bytes: 0, file_count: 0 };
/// let mut by_page = BTreeMap::new();
/// by_page.insert(1, vec![e("b")]);
/// by_page.insert(0, vec![e("a")]);
/// assert_eq!(merge(&by_page).iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
/// ```
#[must_use]
pub fn merge(by_page: &std::collections::BTreeMap<i32, Vec<Entry>>) -> Vec<Entry> {
    by_page.values().flatten().cloned().collect()
}

/// A verified page of a catalog.
///
/// ```
/// use icebridge::app::catalog::Page;
/// let p = Page { page: 0, pages: 1, entries: vec![] };
/// assert_eq!(p.pages, 1);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// Zero-based page number.
    pub page: i32,
    /// Pages in the catalog (1 for an unpaged manifest).
    pub pages: i32,
    /// The rows of this page.
    pub entries: Vec<Entry>,
}

/// A JSON primitive as Java's `JsonElement.getAsLong` reads it: a number (truncated), or a string
/// holding an integer.
fn primitive_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Str(s) => s.trim().parse().ok(),
        other => other.as_i64_lossy(),
    }
}

/// Decode the rows of a manifest (`RemoteIndexFetcher.parseManifest`). `None` when `rows` is
/// missing or malformed. Rows must be objects with `ih` and `n` strings and numeric `s` and `fc`;
/// Java also accepts a one-element array where it expects a primitive, which is not accepted here.
///
/// ```
/// use icebridge::app::catalog::parse_manifest;
/// assert_eq!(parse_manifest(br#"{"rows":[]}"#), Some(vec![]));
/// assert!(parse_manifest(br#"{"rows":[1]}"#).is_none());
/// assert_eq!(parse_manifest(b""), Some(vec![]));
/// ```
#[must_use]
pub fn parse_manifest(json: &[u8]) -> Option<Vec<Entry>> {
    if json.is_empty() {
        return Some(Vec::new());
    }
    let root = parse(json)?;
    root.get("rows")?
        .as_arr()?
        .iter()
        .map(|row| {
            Some(Entry {
                info_hash_hex: row.get("ih")?.as_str()?.to_string(),
                name: row.get("n")?.as_str()?.to_string(),
                size_bytes: primitive_i64(row.get("s")?)?,
                file_count: primitive_i64(row.get("fc")?)? as i32,
            })
        })
        .collect()
}

/// Decode, bound and verify an inbound manifest page from `peer`, accepting only a page bound to
/// one of `expected_nonces` (`CatalogBrowser.decodeAndVerifyManifest`). Version 2 pages must carry
/// the nonce and their position; other versions are checked as unpaged manifests.
///
/// ```
/// use icebridge::app::catalog::{build_pages, decode_and_verify_page, Entry};
/// use icebridge::identity::Identity;
/// let me = Identity::from_seed(&[2; 32]);
/// let nonce = [7u8; 32];
/// let rows = vec![Entry { info_hash_hex: "ab".repeat(20), name: "x".into(), size_bytes: 1, file_count: 1 }];
/// let page = &build_pages(&me, 7, &rows, &nonce)[0];
/// let got = decode_and_verify_page(page.as_bytes(), &[nonce.to_vec()], me.public()).unwrap();
/// assert_eq!((got.page, got.pages, got.entries), (0, 1, rows));
/// assert!(decode_and_verify_page(page.as_bytes(), &[vec![8; 32]], me.public()).is_none());
/// ```
#[must_use]
pub fn decode_and_verify_page(
    payload: &[u8],
    expected_nonces: &[Vec<u8>],
    peer: &[u8; 32],
) -> Option<Page> {
    if payload.is_empty() || payload.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let root = parse(payload)?;
    let mut manifest_nonce: Option<Vec<u8>> = None;
    if let Some(n) = root.get("nonce") {
        if !matches!(n, Value::Arr(_) | Value::Obj(_) | Value::Null) {
            let text = n.as_str()?;
            let decoded = crate::b64::decode(text)?;
            if !expected_nonces.contains(&decoded) {
                return None;
            }
            manifest_nonce = Some(decoded);
        }
    }
    let version = i32::try_from(primitive_i64(root.get("v")?)?).ok()?;
    let pub_b64 = root.get("pub")?.as_str()?;
    let timestamp = primitive_i64(root.get("ts")?)?;
    let signature: [u8; 64] = crate::b64::decode(root.get("sig")?.as_str()?)?
        .try_into()
        .ok()?;
    let entries = parse_manifest(payload)?;
    if entries.len() > MAX_MANIFEST_ENTRIES {
        return None;
    }
    let manifest_pub = crate::b64::decode(pub_b64)?;
    if manifest_pub != peer {
        return None;
    }
    let (mut page, mut pages) = (0, 1);
    let canonical = if version == PAGE_VERSION {
        let nonce = manifest_nonce?;
        page = i32::try_from(primitive_i64(root.get("page")?)?).ok()?;
        pages = i32::try_from(primitive_i64(root.get("pages")?)?).ok()?;
        if !(1..=MAX_PAGES).contains(&pages) || page < 0 || page >= pages {
            return None;
        }
        if nonce.len() != 32 {
            return None;
        }
        page_canonical_bytes(pub_b64, timestamp, &entries, &nonce, page, pages)
    } else {
        manifest_canonical_bytes(version, pub_b64, timestamp, &entries)
    };
    PeerKey::new(peer)?
        .verify(&canonical, &signature)
        .then_some(Page {
            page,
            pages,
            entries,
        })
}
