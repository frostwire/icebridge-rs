//! Fetching a torrent's `.torrent` bytes from a peer that shares it, in signed chunks
//! (`TorrentMetadataRequest`, `TorrentMetadataResponse`).
//!
//! The holder signs each data chunk once; the signature covers the chunk's position and the digest
//! of the whole file but not the nonce or timestamp, so a holder can cache signed chunks and stamp
//! them per request. Error answers are different: they bind the nonce and timestamp.
//!
//! ```
//! use icebridge::app::metadata::{assemble, build_chunks, sign_chunks};
//! use icebridge::identity::Identity;
//!
//! let holder = Identity::from_seed(&[3; 32]);
//! let torrent = vec![9u8; 1000];
//! let chunks = sign_chunks(&holder, build_chunks(&[1; 32], &[2; 20], 100, &torrent).unwrap());
//! assert_eq!(chunks.len(), 3);
//! assert_eq!(assemble(&chunks).as_deref(), Some(&torrent[..]));
//! ```

use super::{b64_array, b64_value, flag_from_number, hex, unhex};
use crate::identity::{Identity, PeerKey};
use crate::json::{parse, Value};
use sha2::{Digest, Sha256};

/// Request format version.
pub const REQUEST_VERSION: i32 = 1;
/// Response format version.
pub const RESPONSE_VERSION: i32 = 3;
/// Bytes of torrent data in a full chunk.
pub const CHUNK_DATA_BYTES: usize = 448;
/// Largest torrent a holder serves.
pub const MAX_TORRENT_BYTES: usize = 256 * 1024;
/// Most chunks of one torrent.
pub const MAX_CHUNKS: usize = MAX_TORRENT_BYTES.div_ceil(CHUNK_DATA_BYTES);
/// Bytes of the "chunks I already have" bitmap a request may carry.
pub const MAX_HAVE_BYTES: usize = MAX_CHUNKS.div_ceil(8);
/// Error code: the holder does not share this torrent.
pub const ERR_NOT_FOUND: &str = "NOT_FOUND";
/// Error code: the torrent is over [`MAX_TORRENT_BYTES`].
pub const ERR_TOO_LARGE: &str = "TOO_LARGE";
/// Domain separation prefix of a chunk signature.
const DOMAIN: &[u8] = b"FW-METADATA-3";

/// A signed request for a torrent's metadata.
///
/// ```
/// use icebridge::app::metadata::MetadataRequest;
/// use icebridge::identity::Identity;
/// let r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 9, None);
/// assert_eq!(r.info_hash, [2; 20]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataRequest {
    /// Format version (not checked on decode, as in Java).
    pub version: i32,
    /// The torrent wanted.
    pub info_hash: [u8; 20],
    /// Correlates the answer; never empty.
    pub nonce: Vec<u8>,
    /// The requester's Ed25519 key.
    pub requester: [u8; 32],
    /// Unix seconds when signed.
    pub timestamp: i64,
    /// Ed25519 signature over [`MetadataRequest::canonical_bytes`].
    pub signature: [u8; 64],
    /// Bitmap of chunks the requester already has (bit `i & 7` of byte `i >> 3`), if any.
    pub have: Option<Vec<u8>>,
}

impl MetadataRequest {
    /// Create and sign a request.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// use icebridge::identity::Identity;
    /// let r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 9, None);
    /// assert!(r.verify());
    /// ```
    #[must_use]
    pub fn sign(
        identity: &Identity,
        info_hash: [u8; 20],
        nonce: Vec<u8>,
        timestamp: i64,
        have: Option<Vec<u8>>,
    ) -> Self {
        let mut r = Self {
            version: REQUEST_VERSION,
            info_hash,
            nonce,
            requester: *identity.public(),
            timestamp,
            signature: [0; 64],
            have,
        };
        r.signature = identity.sign(&r.canonical_bytes());
        r
    }

    /// The signed bytes (the `have` bitmap is not signed).
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// use icebridge::identity::Identity;
    /// let r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 9, None);
    /// assert_eq!(r.canonical_bytes().len(), 4 + 4 + 20 + 4 + 32 + 4 + 32 + 8);
    /// ```
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(108 + self.nonce.len());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&20u32.to_be_bytes());
        out.extend_from_slice(&self.info_hash);
        out.extend_from_slice(&(self.nonce.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&32u32.to_be_bytes());
        out.extend_from_slice(&self.requester);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out
    }

    /// Whether the requester's signature is valid.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// use icebridge::identity::Identity;
    /// let mut r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 9, None);
    /// r.info_hash[0] ^= 1;
    /// assert!(!r.verify());
    /// ```
    #[must_use]
    pub fn verify(&self) -> bool {
        PeerKey::new(&self.requester)
            .is_some_and(|k| k.verify(&self.canonical_bytes(), &self.signature))
    }

    /// The checks the responder makes before it does any work: a 32-byte nonce, a timestamp within
    /// the allowed skew of `now_sec`, then the signature.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// use icebridge::identity::Identity;
    /// let r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 100, None);
    /// assert!(r.acceptable(100));
    /// assert!(!r.acceptable(10_000));
    /// ```
    #[must_use]
    pub fn acceptable(&self, now_sec: i64) -> bool {
        self.nonce.len() == 32 && super::within_skew(now_sec, self.timestamp) && self.verify()
    }

    /// Whether the requester already has chunk `index`.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// use icebridge::identity::Identity;
    /// let r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 9, Some(vec![0b101]));
    /// assert!(r.has_chunk(0) && !r.has_chunk(1) && r.has_chunk(2) && !r.has_chunk(99));
    /// ```
    #[must_use]
    pub fn has_chunk(&self, index: usize) -> bool {
        self.have.as_ref().is_some_and(|h| {
            h.get(index >> 3)
                .is_some_and(|b| b & (1 << (index & 7)) != 0)
        })
    }

    /// Serialize as the JSON payload.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// use icebridge::identity::Identity;
    /// let r = MetadataRequest::sign(&Identity::from_seed(&[1; 32]), [2; 20], vec![3; 32], 9, None);
    /// assert!(r.to_json().starts_with(r#"{"v":1,"ih":"0202"#));
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut m = vec![
            ("v".to_string(), Value::Int(i64::from(self.version))),
            ("ih".into(), Value::Str(hex(&self.info_hash))),
            ("nonce".into(), b64_value(&self.nonce)),
            ("pub".into(), b64_value(&self.requester)),
            ("ts".into(), Value::Int(self.timestamp)),
            ("sig".into(), b64_value(&self.signature)),
        ];
        if let Some(h) = &self.have {
            m.push(("have".into(), b64_value(h)));
        }
        Value::Obj(m).to_json()
    }

    /// Decode a payload. `None` for a missing member, a bad length, an empty nonce or a `have`
    /// bitmap longer than [`MAX_HAVE_BYTES`].
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataRequest;
    /// assert!(MetadataRequest::from_json(b"[]").is_none());
    /// ```
    #[must_use]
    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let v = parse(bytes)?;
        let nonce = crate::b64::decode(v.get("nonce")?.as_str()?)?;
        let have = match v.get("have") {
            None | Some(Value::Null) => None,
            Some(h) => Some(crate::b64::decode(h.as_str()?)?),
        };
        (!nonce.is_empty() && have.as_ref().is_none_or(|h| h.len() <= MAX_HAVE_BYTES))
            .then_some(())?;
        Some(Self {
            version: v.get("v")?.as_i32_lossy()?,
            info_hash: unhex::<20>(v.get("ih")?.as_str()?)?,
            nonce,
            requester: b64_array(&v, "pub")?,
            timestamp: v.get("ts")?.as_i64_lossy()?,
            signature: b64_array(&v, "sig")?,
            have,
        })
    }
}

/// One chunk of a metadata answer: data, or an error code.
///
/// ```
/// use icebridge::app::metadata::build_chunks;
/// let c = build_chunks(&[1; 32], &[2; 20], 5, &[7; 10]).unwrap();
/// assert!(c[0].final_chunk && c[0].data.is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataChunk {
    /// Format version (always [`RESPONSE_VERSION`]).
    pub version: i32,
    /// The request nonce this answers (not signed on data chunks).
    pub nonce: Vec<u8>,
    /// The torrent.
    pub info_hash: [u8; 20],
    /// SHA-256 of the whole `.torrent` (of the error code, for errors).
    pub payload_digest: [u8; 32],
    /// Position in the stream.
    pub chunk_index: i32,
    /// Whether this is the last chunk.
    pub final_chunk: bool,
    /// Unix seconds (not signed on data chunks).
    pub timestamp: i64,
    /// The bytes of this chunk, for a data chunk.
    pub data: Option<Vec<u8>>,
    /// The error code, for an error chunk.
    pub error: Option<String>,
    /// Ed25519 signature over [`MetadataChunk::canonical_bytes`].
    pub signature: [u8; 64],
}

impl MetadataChunk {
    /// Whether this is an error answer.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataChunk;
    /// use icebridge::identity::Identity;
    /// let e = MetadataChunk::error(&Identity::from_seed(&[3; 32]), vec![1; 32], [2; 20], 5, "NOT_FOUND");
    /// assert!(e.is_error());
    /// ```
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.error.is_some()
    }

    /// A signed error answer for `nonce` (the error code is hashed into the digest field).
    ///
    /// ```
    /// use icebridge::app::metadata::{MetadataChunk, ERR_NOT_FOUND};
    /// use icebridge::identity::Identity;
    /// let holder = Identity::from_seed(&[3; 32]);
    /// let e = MetadataChunk::error(&holder, vec![1; 32], [2; 20], 5, ERR_NOT_FOUND);
    /// assert!(e.verify(holder.public()));
    /// ```
    #[must_use]
    pub fn error(
        identity: &Identity,
        nonce: Vec<u8>,
        info_hash: [u8; 20],
        timestamp: i64,
        code: &str,
    ) -> Self {
        let mut c = Self {
            version: RESPONSE_VERSION,
            nonce,
            info_hash,
            payload_digest: Sha256::digest(code.as_bytes()).into(),
            chunk_index: 0,
            final_chunk: true,
            timestamp,
            data: None,
            error: Some(code.to_string()),
            signature: [0; 64],
        };
        c.signature = identity.sign(&c.canonical_bytes());
        c
    }

    /// The signed bytes: a domain string, version, info hash, digest, position and flags; error
    /// chunks also cover the nonce and timestamp.
    ///
    /// ```
    /// use icebridge::app::metadata::{build_chunks, sign_chunks};
    /// use icebridge::identity::Identity;
    /// let holder = Identity::from_seed(&[3; 32]);
    /// let c = &sign_chunks(&holder, build_chunks(&[1; 32], &[2; 20], 100, &[1; 10]).unwrap())[0];
    /// assert_eq!(c.canonical_bytes().len(), 13 + 4 + 4 + 20 + 32 + 4 + 2);
    /// ```
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(120);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&20u32.to_be_bytes());
        out.extend_from_slice(&self.info_hash);
        out.extend_from_slice(&self.payload_digest);
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.push(u8::from(self.final_chunk));
        out.push(u8::from(self.is_error()));
        if self.is_error() {
            out.extend_from_slice(&(self.nonce.len() as u32).to_be_bytes());
            out.extend_from_slice(&self.nonce);
            out.extend_from_slice(&self.timestamp.to_be_bytes());
        }
        out
    }

    /// Whether `holder` signed this chunk (and it is a version this code understands).
    ///
    /// ```
    /// use icebridge::app::metadata::{build_chunks, sign_chunks};
    /// use icebridge::identity::Identity;
    /// let holder = Identity::from_seed(&[3; 32]);
    /// let c = &sign_chunks(&holder, build_chunks(&[1; 32], &[2; 20], 100, &[1; 10]).unwrap())[0];
    /// assert!(c.verify(holder.public()) && !c.verify(&[0; 32]));
    /// ```
    #[must_use]
    pub fn verify(&self, holder: &[u8; 32]) -> bool {
        self.version == RESPONSE_VERSION
            && PeerKey::new(holder)
                .is_some_and(|k| k.verify(&self.canonical_bytes(), &self.signature))
    }

    /// A cached signed data chunk re-stamped for a new request. `None` for an error chunk, whose
    /// signature binds its nonce and so cannot be reused.
    ///
    /// ```
    /// use icebridge::app::metadata::{build_chunks, sign_chunks};
    /// use icebridge::identity::Identity;
    /// let holder = Identity::from_seed(&[3; 32]);
    /// let c = &sign_chunks(&holder, build_chunks(&[1; 32], &[2; 20], 100, &[1; 10]).unwrap())[0];
    /// let again = c.with_nonce_timestamp(vec![9; 32], 500).unwrap();
    /// assert!(again.verify(holder.public()) && again.timestamp == 500);
    /// ```
    #[must_use]
    pub fn with_nonce_timestamp(&self, nonce: Vec<u8>, timestamp: i64) -> Option<Self> {
        (!self.is_error()).then(|| Self {
            nonce,
            timestamp,
            ..self.clone()
        })
    }

    /// Whether the fields satisfy the Java builder: the version, index and lengths, exactly one of
    /// data and error, and an error that is a known code in a single final chunk whose digest is
    /// the hash of the code.
    ///
    /// ```
    /// use icebridge::app::metadata::{build_chunks, sign_chunks};
    /// use icebridge::identity::Identity;
    /// let holder = Identity::from_seed(&[3; 32]);
    /// let mut c = sign_chunks(&holder, build_chunks(&[1; 32], &[2; 20], 100, &[1; 10]).unwrap()).remove(0);
    /// assert!(c.is_valid());
    /// c.error = Some("x".into());
    /// assert!(!c.is_valid());
    /// ```
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.version == RESPONSE_VERSION
            && (0..MAX_CHUNKS as i32).contains(&self.chunk_index)
            && !self.nonce.is_empty()
            && self.nonce.len() <= 64
            && self.data.is_some() != self.error.is_some()
            && self
                .data
                .as_ref()
                .is_none_or(|d| !d.is_empty() && d.len() <= CHUNK_DATA_BYTES)
            && self.error.as_ref().is_none_or(|e| {
                self.chunk_index == 0
                    && self.final_chunk
                    && (e == ERR_NOT_FOUND || e == ERR_TOO_LARGE)
                    && self.payload_digest.as_slice() == Sha256::digest(e.as_bytes()).as_slice()
            })
    }

    /// Serialize as the JSON payload.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataChunk;
    /// use icebridge::identity::Identity;
    /// let e = MetadataChunk::error(&Identity::from_seed(&[3; 32]), vec![1; 4], [2; 20], 5, "NOT_FOUND");
    /// assert!(e.to_json().contains(r#""err":"NOT_FOUND""#));
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut m = vec![
            ("v".to_string(), Value::Int(i64::from(self.version))),
            ("nonce".into(), b64_value(&self.nonce)),
            ("ih".into(), Value::Str(hex(&self.info_hash))),
            ("pd".into(), b64_value(&self.payload_digest)),
            ("ci".into(), Value::Int(i64::from(self.chunk_index))),
            ("fin".into(), Value::Bool(self.final_chunk)),
            ("ts".into(), Value::Int(self.timestamp)),
        ];
        if let Some(e) = &self.error {
            m.push(("err".into(), Value::Str(e.clone())));
        } else if let Some(d) = &self.data {
            m.push(("data".into(), b64_value(d)));
        }
        m.push(("sig".into(), b64_value(&self.signature)));
        Value::Obj(m).to_json()
    }

    /// Decode a payload (`SearchPayloadCodec.decodeTorrentMetadataResponse`). `None` for a version
    /// other than 3 (no downgrade to the unbound negative-answer domain), a chunk index outside
    /// `0..586`, over-long strings, a digest that is not 32 bytes, empty or oversize data, or both
    /// or neither of data and error.
    ///
    /// ```
    /// use icebridge::app::metadata::MetadataChunk;
    /// assert!(MetadataChunk::from_json(b"{}").is_none());
    /// ```
    #[must_use]
    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let v = parse(bytes)?;
        if v.get("v")?.as_f64()? != f64::from(RESPONSE_VERSION) {
            return None;
        }
        let ci = v.get("ci")?;
        let index = ci.as_f64()?;
        if index.fract() != 0.0 || !(0.0..MAX_CHUNKS as f64).contains(&index) {
            return None;
        }
        let nonce_text = v.get("nonce")?.as_str()?;
        let ih = v.get("ih")?.as_str()?;
        let pd = v.get("pd")?.as_str()?;
        let sig = v.get("sig")?.as_str()?;
        let data_text = match v.get("data") {
            None | Some(Value::Null) => None,
            Some(d) => Some(d.as_str()?),
        };
        let error = match v.get("err") {
            None | Some(Value::Null) => None,
            Some(e) => Some(e.as_str()?.to_string()),
        };
        if nonce_text.len() > 88 || ih.len() != 40 || pd.len() > 44 || sig.len() > 88 {
            return None;
        }
        let payload_digest: [u8; 32] = crate::b64::decode(pd)?.try_into().ok()?;
        let data = match data_text {
            None => None,
            Some(t) => {
                if t.len() > CHUNK_DATA_BYTES.div_ceil(3) * 4 {
                    return None;
                }
                let d = crate::b64::decode(t)?;
                if d.is_empty() || d.len() > CHUNK_DATA_BYTES {
                    return None;
                }
                Some(d)
            }
        };
        if data.is_none() == error.is_none() {
            return None;
        }
        let final_chunk = match v.get("fin")? {
            Value::Bool(b) => *b,
            other => flag_from_number(other.as_f64()?)?,
        };
        let chunk = Self {
            version: RESPONSE_VERSION,
            nonce: crate::b64::decode(nonce_text)?,
            info_hash: unhex::<20>(ih)?,
            payload_digest,
            chunk_index: index as i32,
            final_chunk,
            timestamp: v.get("ts")?.as_i64_lossy()?,
            data,
            error,
            signature: crate::b64::decode(sig)?.try_into().ok()?,
        };
        chunk.is_valid().then_some(chunk)
    }
}

/// Split a `.torrent` into unsigned chunks (zero signatures) with the digest of the whole file.
/// `None` when it is empty or over [`MAX_TORRENT_BYTES`].
///
/// ```
/// use icebridge::app::metadata::build_chunks;
/// assert_eq!(build_chunks(&[0; 32], &[0; 20], 1, &[7; 449]).unwrap().len(), 2);
/// assert!(build_chunks(&[0; 32], &[0; 20], 1, &[]).is_none());
/// ```
#[must_use]
pub fn build_chunks(
    nonce: &[u8],
    info_hash: &[u8; 20],
    timestamp: i64,
    torrent: &[u8],
) -> Option<Vec<MetadataChunk>> {
    if torrent.is_empty() || torrent.len() > MAX_TORRENT_BYTES {
        return None;
    }
    let digest: [u8; 32] = Sha256::digest(torrent).into();
    let count = torrent.len().div_ceil(CHUNK_DATA_BYTES);
    Some(
        torrent
            .chunks(CHUNK_DATA_BYTES)
            .enumerate()
            .map(|(i, data)| MetadataChunk {
                version: RESPONSE_VERSION,
                nonce: nonce.to_vec(),
                info_hash: *info_hash,
                payload_digest: digest,
                chunk_index: i as i32,
                final_chunk: i == count - 1,
                timestamp,
                data: Some(data.to_vec()),
                error: None,
                signature: [0; 64],
            })
            .collect(),
    )
}

/// Sign unsigned chunks.
///
/// ```
/// use icebridge::app::metadata::{build_chunks, sign_chunks};
/// use icebridge::identity::Identity;
/// let h = Identity::from_seed(&[3; 32]);
/// let chunks = sign_chunks(&h, build_chunks(&[0; 32], &[0; 20], 1, &[7; 10]).unwrap());
/// assert!(chunks[0].verify(h.public()));
/// ```
#[must_use]
pub fn sign_chunks(identity: &Identity, mut chunks: Vec<MetadataChunk>) -> Vec<MetadataChunk> {
    for c in &mut chunks {
        c.signature = identity.sign(&c.canonical_bytes());
    }
    chunks
}

/// Reassemble a torrent from its chunks in order, checking that they agree on version, nonce,
/// info hash and digest, that only the last is final, and that the bytes hash to the digest.
/// `None` on any inconsistency (`TorrentMetadataResponse.assemble`). Signatures are not checked
/// here; verify each chunk first.
///
/// ```
/// use icebridge::app::metadata::{assemble, build_chunks, sign_chunks};
/// use icebridge::identity::Identity;
/// let h = Identity::from_seed(&[3; 32]);
/// let mut chunks = sign_chunks(&h, build_chunks(&[0; 32], &[0; 20], 1, &[7; 900]).unwrap());
/// assert_eq!(assemble(&chunks).map(|t| t.len()), Some(900));
/// chunks.remove(1);
/// assert!(assemble(&chunks).is_none());
/// ```
#[must_use]
pub fn assemble(chunks: &[MetadataChunk]) -> Option<Vec<u8>> {
    if chunks.is_empty() || chunks.len() > MAX_CHUNKS {
        return None;
    }
    let last = chunks.last()?;
    if !last.final_chunk || last.is_error() || chunks.len() != last.chunk_index as usize + 1 {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        if c.is_error()
            || c.chunk_index != i as i32
            || c.version != RESPONSE_VERSION
            || c.final_chunk != (i == chunks.len() - 1)
            || c.nonce != last.nonce
            || c.info_hash != last.info_hash
            || c.payload_digest != last.payload_digest
        {
            return None;
        }
        let d = c.data.as_ref()?;
        if d.len() > MAX_TORRENT_BYTES - out.len() {
            return None;
        }
        out.extend_from_slice(d);
    }
    (Sha256::digest(&out).as_slice() == last.payload_digest).then_some(out)
}
