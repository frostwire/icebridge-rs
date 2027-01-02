//! The `identity.dat` file FrostWire keeps an identity in: four length-prefixed DER blobs (the
//! Ed25519 private key as PKCS#8, its public key as X.509, then the same two for X25519), each
//! length a big-endian 32-bit integer. A node can adopt a FrostWire identity by reading its file,
//! and FrostWire reads what [`IdentityFile::encode`] writes.
//!
//! FrostWire writes the X25519 private key as the JDK does (48 bytes) or, where BouncyCastle
//! provides the key (Android and some desktops), as a PKCS#8 version 1 structure that also
//! carries the public key (83 bytes). Both are read; the 48-byte form is written.
//!
//! ```
//! use icebridge::identity_file::IdentityFile;
//!
//! let file = IdentityFile::new([1; 32], [2; 32]);
//! let bytes = file.encode();
//! assert_eq!(bytes.len(), 200);
//! assert_eq!(IdentityFile::decode(&bytes), Some(file));
//! ```

mod storage;
pub use storage::{load_identity, mine_seed_file, read_identity, read_seed, read_seed_file};

use crate::identity::Identity;
use curve25519_dalek::montgomery::MontgomeryPoint;

/// DER prefix of an Ed25519 private key in PKCS#8 (before the 32-byte seed).
const ED_PKCS8: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// DER prefix of an Ed25519 public key in X.509 (before the 32-byte key).
const ED_X509: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// DER prefix of an X25519 private key in PKCS#8.
const X_PKCS8: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];
/// DER prefix of an X25519 private key in the PKCS#8 version 1 form BouncyCastle writes, which
/// follows the 32-byte scalar with the optional public key (context tag 1, a bit string).
const X_PKCS8_V1: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];
/// What follows the scalar in the PKCS#8 version 1 form, before the 32-byte public key.
const X_PKCS8_V1_TAIL: [u8; 3] = [0x81, 0x21, 0x00];
/// DER prefix of an X25519 public key in X.509.
const X_X509: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

/// The keys of an identity file.
///
/// ```
/// use icebridge::identity_file::IdentityFile;
/// let f = IdentityFile::new([1; 32], [2; 32]);
/// assert_eq!(f.x25519_secret, [2; 32]);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityFile {
    /// The Ed25519 seed.
    pub ed25519_seed: [u8; 32],
    /// The X25519 private scalar.
    pub x25519_secret: [u8; 32],
}

impl std::fmt::Debug for IdentityFile {
    /// Never prints the secrets.
    ///
    /// ```
    /// use icebridge::identity_file::IdentityFile;
    /// assert_eq!(format!("{:?}", IdentityFile::new([1; 32], [2; 32])), "IdentityFile { .. }");
    /// ```
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityFile { .. }")
    }
}

impl IdentityFile {
    /// Keys from an Ed25519 seed and an X25519 scalar.
    ///
    /// ```
    /// use icebridge::identity_file::IdentityFile;
    /// let f = IdentityFile::new([1; 32], [2; 32]);
    /// assert_eq!(f.ed25519_seed, [1; 32]);
    /// ```
    #[must_use]
    pub const fn new(ed25519_seed: [u8; 32], x25519_secret: [u8; 32]) -> Self {
        Self {
            ed25519_seed,
            x25519_secret,
        }
    }

    /// The signing identity with its saved X25519 public key for discovery.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_file::IdentityFile;
    /// let f = IdentityFile::new([1; 32], [2; 32]);
    /// assert_eq!(f.identity().public(), Identity::from_seed(&[1; 32]).public());
    /// ```
    #[must_use]
    pub fn identity(&self) -> Identity {
        let mut identity = Identity::from_seed(&self.ed25519_seed);
        identity.exchange_public = Some(self.x25519_public());
        identity
    }

    /// The X25519 public key for the stored scalar (the base point times the clamped scalar).
    ///
    /// ```
    /// use icebridge::identity_file::IdentityFile;
    /// // RFC 7748 section 6.1: Alice's private key and public key.
    /// let alice = [
    ///     0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    ///     0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
    /// ];
    /// let public = IdentityFile::new([0; 32], alice).x25519_public();
    /// assert_eq!(public[0], 0x85);
    /// assert_eq!(public[31], 0x6a);
    /// ```
    #[must_use]
    pub fn x25519_public(&self) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(self.x25519_secret).to_bytes()
    }

    /// The file's bytes, as Java writes them.
    ///
    /// ```
    /// use icebridge::identity_file::IdentityFile;
    /// let bytes = IdentityFile::new([1; 32], [2; 32]).encode();
    /// assert_eq!(&bytes[..4], &[0, 0, 0, 48]);
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let identity = self.identity();
        let mut out = Vec::with_capacity(200);
        for (prefix, key) in [
            (&ED_PKCS8[..], &self.ed25519_seed),
            (&ED_X509[..], identity.public()),
            (&X_PKCS8[..], &self.x25519_secret),
            (&X_X509[..], &identity.x25519_public()),
        ] {
            out.extend_from_slice(&((prefix.len() + 32) as u32).to_be_bytes());
            out.extend_from_slice(prefix);
            out.extend_from_slice(key);
        }
        out
    }

    /// Read a file. `None` unless it holds the four blobs in the standard layouts, the public
    /// keys match the private ones, and nothing follows (Java ignores trailing bytes; a file it
    /// wrote has none).
    ///
    /// ```
    /// use icebridge::identity_file::IdentityFile;
    /// let mut bytes = IdentityFile::new([1; 32], [2; 32]).encode();
    /// assert!(IdentityFile::decode(&bytes).is_some());
    /// bytes[60] ^= 1; // the Ed25519 public key no longer matches the seed
    /// assert!(IdentityFile::decode(&bytes).is_none());
    /// ```
    #[must_use]
    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut at = 0usize;
        let mut blobs: Vec<&[u8]> = Vec::with_capacity(4);
        for _ in 0..4 {
            let len = u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
            at += 4;
            blobs.push(data.get(at..at.checked_add(len)?)?);
            at += len;
        }
        if at != data.len() {
            return None;
        }
        let key_after = |blob: &[u8], prefix: &[u8]| -> Option<[u8; 32]> {
            (blob.len() == prefix.len() + 32 && blob.starts_with(prefix))
                .then(|| blob[prefix.len()..].try_into().ok())?
        };
        let x_blob = blobs[2];
        let v1_len = X_PKCS8_V1.len() + 32 + X_PKCS8_V1_TAIL.len() + 32;
        let (x_secret, embedded_public) = if x_blob.len() == v1_len {
            // The BouncyCastle form: the scalar, then the public key it must match.
            let tail_at = X_PKCS8_V1.len() + 32;
            let ok =
                x_blob.starts_with(&X_PKCS8_V1) && x_blob[tail_at..].starts_with(&X_PKCS8_V1_TAIL);
            let public: [u8; 32] = x_blob[tail_at + X_PKCS8_V1_TAIL.len()..].try_into().ok()?;
            (
                ok.then(|| x_blob[X_PKCS8_V1.len()..tail_at].try_into().ok())??,
                Some(public),
            )
        } else {
            (key_after(x_blob, &X_PKCS8)?, None)
        };
        let file = Self::new(key_after(blobs[0], &ED_PKCS8)?, x_secret);
        let identity = file.identity();
        (key_after(blobs[1], &ED_X509)? == *identity.public()
            && key_after(blobs[3], &X_X509)? == identity.x25519_public()
            && embedded_public.is_none_or(|p| p == identity.x25519_public()))
        .then_some(file)
    }
}
