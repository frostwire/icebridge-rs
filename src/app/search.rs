//! Signed keyword search: the request a peer floods through the mesh and the chunked, signed
//! responses that come back (`RemoteSearchRequest`, `RemoteSearchResponse`, `SearchPayloadCodec`).
//!
//! ```
//! use icebridge::app::search::SearchRequest;
//! use icebridge::identity::Identity;
//!
//! let me = Identity::from_seed(&[1; 32]);
//! let request = SearchRequest::sign(&me, "ubuntu iso", 25, 2, [7; 32], 1_764_806_400);
//! assert!(request.verify());
//! let wire = request.to_json();
//! assert_eq!(SearchRequest::from_json(wire.as_bytes()), Some(request));
//! ```

use super::{b64_array, b64_value, flag_from_number, hex, i32_field, unhex, utf16_len};
use crate::identity::{Identity, PeerKey};
use crate::json::{parse, Value};
use crate::wire::mesh;
use sha2::{Digest, Sha256};

/// Request format version.
pub const REQUEST_VERSION: i32 = 3;
/// Most hops a request may carry in its path (and so the largest hop budget).
pub const MAX_PATH_LENGTH: usize = 8;
/// Most rows a request may ask for, and a response may carry in all chunks.
pub const MAX_LIMIT: i32 = 100;
/// Maximum rows per outgoing search chunk.
pub const DEFAULT_STREAM_CHUNK_SIZE: usize = 5;
/// Most chunks of one response stream.
pub const MAX_STREAM_CHUNKS: i32 = 128;
/// Most encoded bytes of one response stream.
pub const MAX_STREAM_BYTES: usize = 256 * 1024;
/// Newest response format version.
pub const RESPONSE_VERSION: i32 = 4;
/// Most seeder endpoints one row carries.
pub const MAX_SEEDER_ENDPOINTS: usize = 8;

/// A signed search request.
///
/// ```
/// use icebridge::app::search::SearchRequest;
/// use icebridge::identity::Identity;
/// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 5, 2, [0; 32], 9);
/// assert_eq!((r.keywords.as_str(), r.limit), ("x", 5));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRequest {
    /// Format version (always [`REQUEST_VERSION`] on the wire).
    pub version: i32,
    /// The query, at most 1024 UTF-8 bytes.
    pub keywords: String,
    /// Rows wanted, 1 to [`MAX_LIMIT`].
    pub limit: i32,
    /// Replay protection and response correlation.
    pub nonce: [u8; 32],
    /// Hops this copy may still travel.
    pub ttl: i32,
    /// The hop budget the requester signed.
    pub max_ttl: i32,
    /// The requester's Ed25519 key.
    pub requester: [u8; 32],
    /// Keys of the nodes that forwarded it, oldest first (not signed).
    pub path: Vec<[u8; 32]>,
    /// Unix seconds when the requester signed it.
    pub timestamp: i64,
    /// Ed25519 signature over [`SearchRequest::canonical_bytes`].
    pub signature: [u8; 64],
}

impl SearchRequest {
    /// Create and sign a request with a hop budget of `ttl`.
    ///
    /// # Panics
    ///
    /// Panics when `limit` or `ttl` is outside the ranges [`SearchRequest::is_valid`] allows or the
    /// keywords exceed 1024 bytes; build requests from validated user input.
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 10, 3, [0; 32], 5);
    /// assert_eq!((r.ttl, r.max_ttl, r.path.len()), (3, 3, 0));
    /// ```
    #[must_use]
    pub fn sign(
        identity: &Identity,
        keywords: &str,
        limit: i32,
        ttl: i32,
        nonce: [u8; 32],
        timestamp: i64,
    ) -> Self {
        let mut request = Self {
            version: REQUEST_VERSION,
            keywords: keywords.to_string(),
            limit,
            nonce,
            ttl,
            max_ttl: ttl,
            requester: *identity.public(),
            path: Vec::new(),
            timestamp,
            signature: [0; 64],
        };
        assert!(request.is_valid(), "invalid search request");
        request.signature = identity.sign(&request.canonical_bytes());
        request
    }

    /// The bytes the requester signed: version, keywords, limit, nonce, requester key, timestamp
    /// and the signed hop budget, each variable field length-prefixed (big endian).
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "ab", 5, 2, [0; 32], 9);
    /// assert_eq!(r.canonical_bytes().len(), 4 + 4 + 2 + 4 + 4 + 32 + 4 + 32 + 8 + 4);
    /// ```
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.keywords.len());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&(self.keywords.len() as u32).to_be_bytes());
        out.extend_from_slice(self.keywords.as_bytes());
        out.extend_from_slice(&self.limit.to_be_bytes());
        out.extend_from_slice(&(self.nonce.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.requester.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.requester);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.max_ttl.to_be_bytes());
        out
    }

    /// Whether the requester's signature is valid.
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let mut r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 5, 2, [0; 32], 9);
    /// assert!(r.verify());
    /// r.keywords.push('!');
    /// assert!(!r.verify());
    /// ```
    #[must_use]
    pub fn verify(&self) -> bool {
        PeerKey::new(&self.requester)
            .is_some_and(|k| k.verify(&self.canonical_bytes(), &self.signature))
    }

    /// Whether the fields satisfy the builder's checks in FrostWire: limit in range, a path of
    /// distinct entries, keywords within 1024 bytes and a consistent hop budget.
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let mut r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 5, 2, [0; 32], 9);
    /// assert!(r.is_valid());
    /// r.limit = 0;
    /// assert!(!r.is_valid());
    /// ```
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.path.len() > MAX_PATH_LENGTH {
            return false;
        }
        let path = self.path.len() as i32;
        let distinct = self
            .path
            .iter()
            .enumerate()
            .all(|(i, p)| !self.path[..i].contains(p));
        self.version == REQUEST_VERSION
            && (1..=MAX_LIMIT).contains(&self.limit)
            && self.ttl >= 0
            && self.ttl <= MAX_PATH_LENGTH as i32
            && (0..=MAX_PATH_LENGTH as i32).contains(&self.max_ttl)
            && path <= self.max_ttl
            && self.ttl <= self.max_ttl - path
            && distinct
            && self.keywords.len() <= 1024
    }

    /// Whether `key` already forwarded this request.
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 5, 3, [0; 32], 9);
    /// let hop = r.with_next_hop(&[9; 32], 2).unwrap();
    /// assert!(hop.is_loop(&[9; 32]) && !hop.is_loop(&[8; 32]));
    /// ```
    #[must_use]
    pub fn is_loop(&self, key: &[u8; 32]) -> bool {
        self.path.contains(key)
    }

    /// The copy a node forwards: `next_hop` appended to the path and the remaining budget reduced
    /// to `new_ttl`. `None` for an invalid request, a full path, a loop, or if `new_ttl` does not
    /// strictly decrease within the signed budget. The signature stays valid: neither the path
    /// nor the remaining budget is signed, only the maximum.
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 5, 3, [0; 32], 9);
    /// let hop = r.with_next_hop(&[9; 32], 2).unwrap();
    /// assert!(hop.verify() && hop.path == vec![[9u8; 32]]);
    /// assert!(hop.with_next_hop(&[9; 32], 1).is_none()); // loop
    /// assert!(hop.with_next_hop(&[8; 32], 2).is_none()); // ttl did not decrease
    /// ```
    #[must_use]
    pub fn with_next_hop(&self, next_hop: &[u8; 32], new_ttl: i32) -> Option<Self> {
        if !self.is_valid()
            || self.path.len() >= MAX_PATH_LENGTH
            || new_ttl < 0
            || new_ttl >= self.ttl
            || self.is_loop(next_hop)
        {
            return None;
        }
        let mut next = self.clone();
        next.path.push(*next_hop);
        next.ttl = new_ttl;
        Some(next)
    }

    /// The request as a JSON value (`toBencodeableMap`).
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "x", 5, 2, [0; 32], 9);
    /// assert_eq!(r.to_value().to_json(), r.to_json());
    /// ```
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::Obj(vec![
            ("v".into(), Value::Int(i64::from(self.version))),
            ("k".into(), Value::Str(self.keywords.clone())),
            ("lim".into(), Value::Int(i64::from(self.limit))),
            ("nonce".into(), b64_value(&self.nonce)),
            ("ttl".into(), Value::Int(i64::from(self.ttl))),
            ("maxTtl".into(), Value::Int(i64::from(self.max_ttl))),
            ("pub".into(), b64_value(&self.requester)),
            (
                "path".into(),
                Value::Arr(self.path.iter().map(|p| b64_value(p)).collect()),
            ),
            ("ts".into(), Value::Int(self.timestamp)),
            ("sig".into(), b64_value(&self.signature)),
        ])
    }

    /// Serialize as the JSON payload (`SearchPayloadCodec.encodeRequest`).
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// use icebridge::identity::Identity;
    /// let r = SearchRequest::sign(&Identity::from_seed(&[1; 32]), "a&b", 5, 2, [0; 32], 9);
    /// assert!(r.to_json().starts_with(r#"{"v":3,"k":"a\u0026b","lim":5,"#));
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        self.to_value().to_json()
    }

    /// Decode and validate a payload (`SearchPayloadCodec.decodeRequest`). `None` for anything
    /// Java would refuse: a wrong version, a missing or mistyped member, a bad length, or a
    /// request that fails [`SearchRequest::is_valid`]. The signature is not checked here.
    ///
    /// ```
    /// use icebridge::app::search::SearchRequest;
    /// assert!(SearchRequest::from_json(b"{}").is_none());
    /// assert!(SearchRequest::from_json(b"").is_none());
    /// ```
    #[must_use]
    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let v = parse(bytes)?;
        let path = v.get("path")?.as_arr()?;
        if path.len() > MAX_PATH_LENGTH {
            return None;
        }
        let path = path
            .iter()
            .map(|p| crate::b64::decode(p.as_str()?)?.try_into().ok())
            .collect::<Option<Vec<[u8; 32]>>>()?;
        let request = Self {
            version: i32_field(&v, "v")?,
            keywords: v.get("k")?.as_str()?.to_string(),
            limit: i32_field(&v, "lim")?,
            nonce: b64_array(&v, "nonce")?,
            ttl: i32_field(&v, "ttl")?,
            max_ttl: i32_field(&v, "maxTtl")?,
            requester: b64_array(&v, "pub")?,
            path,
            timestamp: v.get("ts")?.as_i64()?,
            signature: b64_array(&v, "sig")?,
        };
        request.is_valid().then_some(request)
    }
}

/// One result row.
///
/// ```
/// use icebridge::app::search::Row;
/// let row = Row { info_hash: [0; 20], name: "n".into(), size_bytes: 1, file_count: 1,
///     publisher: [1; 32], publisher_node_id: None, matched_file: None,
///     seeder_endpoints: vec![], public_catalog: false };
/// assert!(row.is_valid());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The torrent's info hash.
    pub info_hash: [u8; 20],
    /// Display name, at most 2048 UTF-16 units.
    pub name: String,
    /// Total size in bytes.
    pub size_bytes: i64,
    /// Number of files.
    pub file_count: i32,
    /// The Ed25519 key of the publisher.
    pub publisher: [u8; 32],
    /// The publisher's DHT node id, if known.
    pub publisher_node_id: Option<[u8; 20]>,
    /// The file that matched the query, at most 8192 UTF-16 units.
    pub matched_file: Option<String>,
    /// BitTorrent endpoints (`host:port`) of seeders, at most [`MAX_SEEDER_ENDPOINTS`].
    pub seeder_endpoints: Vec<String>,
    /// Whether the publisher serves its whole catalog to anyone.
    pub public_catalog: bool,
}

impl Row {
    /// Whether the text fields are within the bounds the Java constructor enforces.
    ///
    /// ```
    /// use icebridge::app::search::Row;
    /// let row = Row { info_hash: [0; 20], name: "n".into(), size_bytes: 1, file_count: 1,
    ///     publisher: [1; 32], publisher_node_id: None, matched_file: None,
    ///     seeder_endpoints: vec![], public_catalog: false };
    /// assert!(row.is_valid());
    /// ```
    #[must_use]
    pub fn is_valid(&self) -> bool {
        utf16_len(&self.name) <= 2048
            && self
                .matched_file
                .as_ref()
                .is_none_or(|m| utf16_len(m) <= 8192)
    }

    /// The row as the sorted bencode dictionary the signature covers.
    fn bencode(&self, version: i32, out: &mut Vec<u8>) {
        let mut parts: Vec<(&str, String)> = Vec::new();
        if !self.seeder_endpoints.is_empty() {
            parts.push(("bt", self.seeder_endpoints.join(",")));
        }
        parts.push(("fc", self.file_count.to_string()));
        parts.push(("ih", hex(&self.info_hash)));
        if let Some(m) = &self.matched_file {
            parts.push(("mf", m.clone()));
        }
        parts.push(("n", self.name.clone()));
        if let Some(n) = &self.publisher_node_id {
            parts.push(("nid", hex(n)));
        }
        if version >= 4 && self.public_catalog {
            parts.push(("pc", "1".into()));
        }
        parts.push(("pub", crate::b64::encode(&self.publisher)));
        parts.push(("s", self.size_bytes.to_string()));
        out.push(b'd');
        for (k, v) in parts {
            for s in [k, v.as_str()] {
                out.extend_from_slice(s.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(s.as_bytes());
            }
        }
        out.push(b'e');
    }
}

/// One chunk of a signed search response.
///
/// ```
/// use icebridge::app::search::SearchResponse;
/// use icebridge::identity::Identity;
/// let r = SearchResponse::sign(&Identity::from_seed(&[2; 32]), vec![1; 4], 0, vec![], 0, true);
/// assert!(r.final_chunk && r.rows.is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResponse {
    /// Format version (2, 3 or 4; the public-catalog flag is signed from 4).
    pub version: i32,
    /// The nonce of the request this answers.
    pub nonce: Vec<u8>,
    /// Unix seconds when the responder signed it.
    pub timestamp: i64,
    /// The rows of this chunk.
    pub rows: Vec<Row>,
    /// Ed25519 signature over [`SearchResponse::canonical_bytes`].
    pub signature: [u8; 64],
    /// Position of this chunk in the stream.
    pub chunk_index: i32,
    /// Whether this is the last chunk.
    pub final_chunk: bool,
}

/// Whether a relay-sized mesh envelope carries a complete, single-chunk SEARCH answer with no rows.
/// This checks the response format, without authenticating the holder's signature.
///
/// ```
/// use icebridge::app::search::is_empty_answer;
/// assert!(!is_empty_answer(b"IBP1\0\x01{}"));
/// ```
#[must_use]
pub fn is_empty_answer(payload: &[u8]) -> bool {
    let Ok(view) = mesh::MeshView::decode(payload) else {
        return false;
    };
    let body = view.payload();
    // The unpadded signature alone takes 86 bytes. Skip rows before building JSON.
    if mesh::effective(view.protocol_id()) != mesh::SEARCH
        || body.len() < 86
        || payload.len() > crate::wire::relay::MAX_APP_PAYLOAD
    {
        return false;
    }
    // Unknown fields can precede rows. Only the decoder can identify the empty array.
    if !body
        .split(|&b| b == b'[')
        .skip(1)
        .any(|tail| tail.trim_ascii_start().starts_with(b"]"))
    {
        return false;
    }
    let Some(value) = parse(body) else {
        return false;
    };
    // Requests take precedence even if they carry an extra "rows" member.
    value.get("path").is_none()
        && SearchResponse::from_value(&value)
            .is_some_and(|r| r.chunk_index == 0 && r.final_chunk && r.rows.is_empty())
}

impl SearchResponse {
    /// Sign a chunk.
    ///
    /// # Panics
    ///
    /// Panics when the chunk exceeds the stream bounds ([`SearchResponse::is_valid`]).
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// use icebridge::identity::Identity;
    /// let me = Identity::from_seed(&[2; 32]);
    /// let r = SearchResponse::sign(&me, vec![7; 32], 100, vec![], 0, true);
    /// assert!(r.verify(me.public()));
    /// ```
    #[must_use]
    pub fn sign(
        identity: &Identity,
        nonce: Vec<u8>,
        timestamp: i64,
        rows: Vec<Row>,
        chunk_index: i32,
        final_chunk: bool,
    ) -> Self {
        let mut r = Self {
            version: RESPONSE_VERSION,
            nonce,
            timestamp,
            rows,
            signature: [0; 64],
            chunk_index,
            final_chunk,
        };
        assert!(r.is_valid(), "invalid search response");
        r.signature = identity.sign(&r.canonical_bytes());
        r
    }

    /// Sign chunks of up to [`DEFAULT_STREAM_CHUNK_SIZE`] rows within the relay budget.
    /// A row too large to relay travels alone for direct delivery. An empty answer
    /// produces one final chunk.
    ///
    /// ```
    /// use icebridge::app::search::{Row, SearchResponse};
    /// use icebridge::identity::Identity;
    /// let me = Identity::from_seed(&[2; 32]);
    /// let row = |i: u8| Row { info_hash: [i; 20], name: "n".into(), size_bytes: 1, file_count: 1,
    ///     publisher: [1; 32], publisher_node_id: None, matched_file: None,
    ///     seeder_endpoints: vec![], public_catalog: false };
    /// let chunks = SearchResponse::stream(&me, &[7; 32], 100, (0..12).map(row).collect());
    /// assert_eq!(chunks.len(), 3);
    /// assert!(chunks[2].final_chunk && !chunks[1].final_chunk);
    /// ```
    #[must_use]
    pub fn stream(identity: &Identity, nonce: &[u8], timestamp: i64, rows: Vec<Row>) -> Vec<Self> {
        // Reserve the widest index and flag. An unpadded base64 signature has fixed width.
        let mut candidate = Self {
            version: RESPONSE_VERSION,
            nonce: nonce.to_vec(),
            timestamp,
            rows: Vec::new(),
            signature: [0; 64],
            chunk_index: MAX_STREAM_CHUNKS - 1,
            final_chunk: false,
        };
        let sign =
            |rows, index, last| Self::sign(identity, nonce.to_vec(), timestamp, rows, index, last);
        let mut chunks = Vec::new();
        for row in rows {
            candidate.rows.push(row);
            let count = candidate.rows.len();
            if count > DEFAULT_STREAM_CHUNK_SIZE
                || (count > 1 && candidate.to_json().len() > super::catalog::PAGE_BUDGET_BYTES)
            {
                let next = candidate.rows.split_off(count - 1);
                let full = std::mem::replace(&mut candidate.rows, next);
                chunks.push(sign(full, chunks.len() as i32, false));
            }
        }
        chunks.push(sign(candidate.rows, chunks.len() as i32, true));
        chunks
    }

    /// Whether the chunk is within the stream bounds the Java builder enforces.
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// use icebridge::identity::Identity;
    /// let mut r = SearchResponse::sign(&Identity::from_seed(&[2; 32]), vec![1], 0, vec![], 0, true);
    /// assert!(r.is_valid());
    /// r.nonce.clear();
    /// assert!(!r.is_valid());
    /// ```
    #[must_use]
    pub fn is_valid(&self) -> bool {
        (0..MAX_STREAM_CHUNKS).contains(&self.chunk_index)
            && self.rows.len() <= MAX_LIMIT as usize
            && !self.nonce.is_empty()
            && self.nonce.len() <= 64
            && self.rows.iter().all(Row::is_valid)
    }

    /// The bytes the responder signed: version, nonce, timestamp, the SHA-256 of the rows'
    /// bencoded dictionaries, chunk index and the final flag.
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// use icebridge::identity::Identity;
    /// let r = SearchResponse::sign(&Identity::from_seed(&[2; 32]), vec![1; 32], 0, vec![], 0, true);
    /// assert_eq!(r.canonical_bytes().len(), 4 + 4 + 32 + 8 + 32 + 4 + 1);
    /// ```
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut rows = Vec::new();
        for row in &self.rows {
            row.bencode(self.version, &mut rows);
        }
        let digest = Sha256::digest(&rows);
        let mut out = Vec::with_capacity(53 + self.nonce.len());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&(self.nonce.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&digest);
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.push(u8::from(self.final_chunk));
        out
    }

    /// Whether `responder` signed this chunk.
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// use icebridge::identity::Identity;
    /// let me = Identity::from_seed(&[2; 32]);
    /// let r = SearchResponse::sign(&me, vec![1; 32], 0, vec![], 0, true);
    /// assert!(r.verify(me.public()));
    /// assert!(!r.verify(&[3; 32]));
    /// ```
    #[must_use]
    pub fn verify(&self, responder: &[u8; 32]) -> bool {
        PeerKey::new(responder).is_some_and(|k| k.verify(&self.canonical_bytes(), &self.signature))
    }

    /// The full check `SearchResponseVerifier.verify` makes: the nonce echoes the request's, the
    /// timestamp is within the allowed skew of `now_sec`, and the signature is the responder's.
    ///
    /// ```
    /// use icebridge::app::search::{SearchRequest, SearchResponse};
    /// use icebridge::identity::Identity;
    /// let (a, b) = (Identity::from_seed(&[1; 32]), Identity::from_seed(&[2; 32]));
    /// let q = SearchRequest::sign(&a, "x", 5, 2, [4; 32], 1_000);
    /// let r = SearchResponse::sign(&b, q.nonce.to_vec(), 1_000, vec![], 0, true);
    /// assert!(r.verify_for(&q, b.public(), 1_010));
    /// assert!(!r.verify_for(&q, b.public(), 9_999));
    /// ```
    #[must_use]
    pub fn verify_for(&self, request: &SearchRequest, responder: &[u8; 32], now_sec: i64) -> bool {
        self.nonce == request.nonce
            && super::within_skew(now_sec, self.timestamp)
            && self.verify(responder)
    }

    /// The chunk as a JSON value (`toBencodeableMap`).
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// use icebridge::identity::Identity;
    /// let r = SearchResponse::sign(&Identity::from_seed(&[2; 32]), vec![1; 4], 0, vec![], 0, true);
    /// assert_eq!(r.to_value().to_json(), r.to_json());
    /// ```
    #[must_use]
    pub fn to_value(&self) -> Value {
        let rows = self
            .rows
            .iter()
            .map(|r| {
                let mut m = vec![
                    ("ih".to_string(), Value::Str(hex(&r.info_hash))),
                    ("n".into(), Value::Str(r.name.clone())),
                    ("s".into(), Value::Int(r.size_bytes)),
                    ("fc".into(), Value::Int(i64::from(r.file_count))),
                    ("pub".into(), b64_value(&r.publisher)),
                ];
                if let Some(n) = &r.publisher_node_id {
                    m.push(("nid".into(), Value::Str(hex(n))));
                }
                if let Some(f) = &r.matched_file {
                    m.push(("mf".into(), Value::Str(f.clone())));
                }
                if !r.seeder_endpoints.is_empty() {
                    m.push((
                        "bt".into(),
                        Value::Arr(
                            r.seeder_endpoints
                                .iter()
                                .map(|e| Value::Str(e.clone()))
                                .collect(),
                        ),
                    ));
                }
                if self.version >= 4 && r.public_catalog {
                    m.push(("pc".into(), Value::Bool(true)));
                }
                Value::Obj(m)
            })
            .collect();
        Value::Obj(vec![
            ("v".into(), Value::Int(i64::from(self.version))),
            ("nonce".into(), b64_value(&self.nonce)),
            ("ts".into(), Value::Int(self.timestamp)),
            ("rows".into(), Value::Arr(rows)),
            ("chunk".into(), Value::Int(i64::from(self.chunk_index))),
            ("final".into(), Value::Bool(self.final_chunk)),
            ("sig".into(), b64_value(&self.signature)),
        ])
    }

    /// Serialize as the JSON payload (`SearchPayloadCodec.encodeResponse`).
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// use icebridge::identity::Identity;
    /// let r = SearchResponse::sign(&Identity::from_seed(&[2; 32]), vec![1; 4], 0, vec![], 0, true);
    /// assert!(r.to_json().contains(r#""rows":[],"chunk":0,"final":true"#));
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        self.to_value().to_json()
    }

    /// Decode a payload (`SearchPayloadCodec.decodeResponse`). `None` for anything Java refuses:
    /// bad base64 or lengths, a chunk index outside `0..128`, more than 100 rows, malformed rows,
    /// or a mistyped member. Unknown members are ignored and a missing `chunk` or `final` means a
    /// single final chunk. The signature is not checked here.
    ///
    /// ```
    /// use icebridge::app::search::SearchResponse;
    /// assert!(SearchResponse::from_json(b"[]").is_none());
    /// ```
    #[must_use]
    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        Self::from_value(&parse(bytes)?)
    }

    /// Decode a parsed response using the same checks for delivery and forwarding.
    fn from_value(v: &Value) -> Option<Self> {
        let version = v.get("v")?.as_i32_lossy()?;
        let nonce_text = v.get("nonce")?.as_str()?;
        let sig_text = v.get("sig")?.as_str()?;
        if nonce_text.len() > 88 || sig_text.len() > 88 {
            return None;
        }
        let nonce = crate::b64::decode(nonce_text)?;
        let signature: [u8; 64] = crate::b64::decode(sig_text)?.try_into().ok()?;
        let timestamp = v.get("ts")?.as_i64_lossy()?;
        let chunk_index = match v.get("chunk") {
            None | Some(Value::Null) => 0,
            Some(c) => {
                let i = c.as_i64()?;
                if !(0..i64::from(MAX_STREAM_CHUNKS)).contains(&i) {
                    return None;
                }
                i as i32
            }
        };
        let final_chunk = match v.get("final") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(other) => flag_from_number(other.as_f64()?)?,
        };
        let raw_rows = v.get("rows")?.as_arr()?;
        if raw_rows.len() > MAX_LIMIT as usize {
            return None;
        }
        let rows = raw_rows
            .iter()
            .map(row_from_value)
            .collect::<Option<Vec<_>>>()?;
        let response = Self {
            version,
            nonce,
            timestamp,
            rows,
            signature,
            chunk_index,
            final_chunk,
        };
        response.is_valid().then_some(response)
    }
}

/// Decode one row of a response.
fn row_from_value(v: &Value) -> Option<Row> {
    let pub_text = v.get("pub")?.as_str()?;
    if pub_text.len() > 44 {
        return None;
    }
    let publisher_node_id = match v.get("nid") {
        None | Some(Value::Null) => None,
        Some(n) => Some(unhex::<20>(n.as_str()?)?),
    };
    let matched_file = match v.get("mf") {
        None | Some(Value::Null) => None,
        Some(m) => Some(m.as_str()?.to_string()),
    };
    let mut seeder_endpoints = Vec::new();
    if let Some(Value::Arr(items)) = v.get("bt") {
        for ep in items {
            if let Value::Str(ep) = ep {
                if !ep.is_empty()
                    && utf16_len(ep) <= 256
                    && seeder_endpoints.len() < MAX_SEEDER_ENDPOINTS
                {
                    seeder_endpoints.push(ep.clone());
                }
            }
        }
    }
    let public_catalog = match v.get("pc") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Str(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        Some(other) => other.as_i64_lossy().is_some_and(|n| n != 0),
        None => false,
    };
    Some(Row {
        info_hash: unhex::<20>(v.get("ih")?.as_str()?)?,
        name: v.get("n")?.as_str()?.to_string(),
        size_bytes: v.get("s")?.as_i64_lossy()?,
        file_count: v.get("fc")?.as_i32_lossy()?,
        publisher: crate::b64::decode(pub_text)?.try_into().ok()?,
        publisher_node_id,
        matched_file,
        seeder_endpoints,
        public_catalog,
    })
}

/// Reassembles a response stream, enforcing the bounds the Java `Collector` enforces: one nonce,
/// distinct chunk indexes up to the final one, and a budget of rows and encoded bytes. Any
/// violation fails the whole stream.
///
/// ```
/// use icebridge::app::search::{Collector, SearchResponse};
/// use icebridge::identity::Identity;
/// let me = Identity::from_seed(&[2; 32]);
/// let r = SearchResponse::sign(&me, vec![7; 32], 0, vec![], 0, true);
/// let mut c = Collector::new(25, 10_000).unwrap();
/// assert!(c.add(&r, 100));
/// assert!(c.is_complete());
/// ```
#[derive(Debug)]
pub struct Collector {
    /// Row budget.
    max_rows: usize,
    /// Byte budget.
    max_bytes: usize,
    /// Chunks by index.
    chunks: std::collections::BTreeMap<i32, SearchResponse>,
    /// Index of the final chunk once seen.
    final_index: Option<i32>,
    /// Rows accepted.
    rows: usize,
    /// Bytes accepted.
    bytes: usize,
    /// Nonce of the stream.
    nonce: Option<Vec<u8>>,
    /// Set by a violation.
    failed: bool,
}

impl Collector {
    /// A collector with budgets; `None` when they are outside `1..=100` rows or
    /// `1..=`[`MAX_STREAM_BYTES`] bytes.
    ///
    /// ```
    /// use icebridge::app::search::Collector;
    /// assert!(Collector::new(0, 10).is_none());
    /// assert!(Collector::new(10, 10).is_some());
    /// ```
    #[must_use]
    pub fn new(max_rows: usize, max_bytes: usize) -> Option<Self> {
        ((1..=MAX_LIMIT as usize).contains(&max_rows)
            && (1..=MAX_STREAM_BYTES).contains(&max_bytes))
        .then(|| Self {
            max_rows,
            max_bytes,
            chunks: std::collections::BTreeMap::new(),
            final_index: None,
            rows: 0,
            bytes: 0,
            nonce: None,
            failed: false,
        })
    }

    /// Add a chunk that was `encoded_bytes` long on the wire. A repeat of an identical chunk is
    /// accepted and ignored. False (and the stream failed) on any violation.
    ///
    /// ```
    /// use icebridge::app::search::{Collector, SearchResponse};
    /// use icebridge::identity::Identity;
    /// let me = Identity::from_seed(&[2; 32]);
    /// let a = SearchResponse::sign(&me, vec![7; 32], 0, vec![], 0, false);
    /// let b = SearchResponse::sign(&me, vec![8; 32], 0, vec![], 1, true); // other nonce
    /// let mut c = Collector::new(25, 10_000).unwrap();
    /// assert!(c.add(&a, 50));
    /// assert!(!c.add(&b, 50) && c.is_failed());
    /// ```
    pub fn add(&mut self, response: &SearchResponse, encoded_bytes: usize) -> bool {
        if self.failed {
            return false;
        }
        let index = response.chunk_index;
        if let Some(prior) = self.chunks.get(&index) {
            if prior.canonical_bytes() == response.canonical_bytes() {
                return true;
            }
        } else if (0..MAX_STREAM_CHUNKS).contains(&index)
            && encoded_bytes > 0
            && encoded_bytes <= self.max_bytes - self.bytes
            && response.rows.len() <= self.max_rows - self.rows
            && self.nonce.as_ref().is_none_or(|n| *n == response.nonce)
            && self
                .final_index
                .is_none_or(|f| index <= f && !(response.final_chunk && index != f))
            && !(response.final_chunk && self.chunks.keys().any(|&i| i > index))
        {
            self.nonce = Some(response.nonce.clone());
            self.chunks.insert(index, response.clone());
            self.bytes += encoded_bytes;
            self.rows += response.rows.len();
            if response.final_chunk {
                self.final_index = Some(index);
            }
            return true;
        }
        self.failed = true;
        self.chunks.clear();
        false
    }

    /// Whether every chunk up to the final one arrived.
    ///
    /// ```
    /// use icebridge::app::search::Collector;
    /// assert!(!Collector::new(1, 1).unwrap().is_complete());
    /// ```
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.failed
            && self
                .final_index
                .is_some_and(|f| self.chunks.len() == f as usize + 1)
    }

    /// Whether a violation failed the stream.
    ///
    /// ```
    /// use icebridge::app::search::Collector;
    /// assert!(!Collector::new(1, 1).unwrap().is_failed());
    /// ```
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Encoded bytes of the chunks stored; a repeated chunk adds nothing.
    pub(crate) fn byte_count(&self) -> usize {
        self.bytes
    }

    /// The chunks in order once the stream is complete, otherwise nothing.
    ///
    /// ```
    /// use icebridge::app::search::Collector;
    /// assert!(Collector::new(1, 1).unwrap().responses().is_empty());
    /// ```
    #[must_use]
    pub fn responses(&self) -> Vec<&SearchResponse> {
        if self.is_complete() {
            self.chunks.values().collect()
        } else {
            Vec::new()
        }
    }
}
