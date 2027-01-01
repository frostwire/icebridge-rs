//! A node's identity: an Ed25519 key pair derived from a 32-byte seed.
//!
//! The public key is the node's address on the mesh; `SHA-1(pub)` is its 20-byte DHT node id, and
//! the number of leading zero bits of that hash is the identity's proof of work.
//!
//! ```
//! use icebridge::identity::Identity;
//!
//! let id = Identity::from_seed(&[7u8; 32]);
//! assert_eq!(id.public().len(), 32);
//! assert_eq!(id.node_id().len(), 20);
//! ```

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha1::{Digest, Sha1};

/// A signing identity. Holds the secret seed; the secret is zeroized on drop.
///
/// ```
/// use icebridge::identity::Identity;
/// let id = Identity::from_seed(&[3; 32]);
/// assert_eq!(id.sign(b"x"), id.sign(b"x")); // Ed25519 is deterministic
/// ```
#[derive(Clone)]
pub struct Identity {
    /// Separate exchange key advertised by file-backed identities.
    pub(crate) exchange_public: Option<[u8; 32]>,
    /// The Ed25519 signing key.
    key: SigningKey,
    /// The raw public key.
    public: [u8; 32],
}

impl Identity {
    /// Derive the identity of an Ed25519 seed (RFC 8032), exactly as FrostWire's
    /// `IdentityKeys.fromSeed` does.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// // RFC 8032 section 7.1, test 1.
    /// let seed: [u8; 32] = [
    ///     0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
    ///     0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
    ///     0x1c, 0xae, 0x7f, 0x60,
    /// ];
    /// assert_eq!(Identity::from_seed(&seed).public()[0], 0xd7);
    /// ```
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let key = SigningKey::from_bytes(seed);
        let public = key.verifying_key().to_bytes();
        Self {
            key,
            public,
            exchange_public: None,
        }
    }

    /// The raw 32-byte public key.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// assert_eq!(Identity::from_seed(&[0; 32]).public()[0], 0x3b);
    /// ```
    #[must_use]
    pub const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// The X25519 public key for discovery. FrostWire files supply a separate key.
    /// For a bare seed, convert the Ed25519 point to Montgomery form (RFC 7748 section 4.1).
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// let id = Identity::from_seed(&[7; 32]);
    /// assert_ne!(&id.x25519_public(), id.public());
    /// ```
    #[must_use]
    pub fn x25519_public(&self) -> [u8; 32] {
        self.exchange_public
            .unwrap_or_else(|| self.key.verifying_key().to_montgomery().to_bytes())
    }

    /// The 32-byte seed the key was derived from. Treat it as a secret: it is the identity (the
    /// seed phrase is these bytes in words).
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// assert_eq!(Identity::from_seed(&[5; 32]).seed(), [5; 32]);
    /// ```
    #[must_use]
    pub fn seed(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// The 20-byte DHT node id, `SHA-1(public)`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// assert_eq!(Identity::from_seed(&[0; 32]).node_id().len(), 20);
    /// ```
    #[must_use]
    pub fn node_id(&self) -> [u8; 20] {
        node_id_of(&self.public)
    }

    /// Sign a message (deterministic Ed25519).
    ///
    /// ```
    /// use icebridge::identity::{Identity, PeerKey};
    /// let id = Identity::from_seed(&[1; 32]);
    /// let sig = id.sign(b"hi");
    /// assert!(PeerKey::new(id.public()).is_some_and(|k| k.verify(b"hi", &sig)));
    /// ```
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }
}

/// The node id of a raw public key: `SHA-1(public)`.
///
/// ```
/// use icebridge::identity::node_id_of;
/// assert_eq!(node_id_of(&[0; 32]).len(), 20);
/// ```
#[must_use]
pub fn node_id_of(public: &[u8; 32]) -> [u8; 20] {
    Sha1::digest(public).into()
}

/// Leading zero bits of a hash, from the top bit of byte 0 (160 for 20 zero bytes).
///
/// ```
/// use icebridge::identity::leading_zero_bits;
/// assert_eq!(leading_zero_bits(&[0, 0x10]), 11);
/// assert_eq!(leading_zero_bits(&[0x80]), 0);
/// ```
#[must_use]
pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut count = 0;
    for &b in hash {
        if b == 0 {
            count += 8;
        } else {
            count += b.leading_zeros();
            break;
        }
    }
    count
}

/// A peer's public key, parsed once. Parsing decompresses a curve point, which dominates the cost
/// of a verification, so a session keeps its `PeerKey` and every packet reuses it.
///
/// ```
/// use icebridge::identity::{Identity, PeerKey};
/// let id = Identity::from_seed(&[4; 32]);
/// let key = PeerKey::new(id.public()).expect("valid key");
/// assert!(key.verify(b"m", &id.sign(b"m")));
/// ```
#[derive(Clone)]
pub struct PeerKey {
    /// The parsed key.
    key: VerifyingKey,
}

impl PeerKey {
    /// Parse a raw public key; `None` when it is not a valid curve point.
    ///
    /// ```
    /// use icebridge::identity::PeerKey;
    /// let mut not_on_curve = [0u8; 32];
    /// not_on_curve[0] = 2; // y = 2 has no matching x
    /// assert!(PeerKey::new(&not_on_curve).is_none());
    /// ```
    #[must_use]
    pub fn new(public: &[u8; 32]) -> Option<Self> {
        VerifyingKey::from_bytes(public)
            .ok()
            .map(|key| Self { key })
    }

    /// Verify a signature. Strict: non-canonical signatures and small-order keys are rejected.
    ///
    /// ```
    /// use icebridge::identity::{Identity, PeerKey};
    /// let id = Identity::from_seed(&[2; 32]);
    /// let key = PeerKey::new(id.public()).expect("valid key");
    /// let mut sig = id.sign(b"m");
    /// assert!(key.verify(b"m", &sig));
    /// sig[0] ^= 1;
    /// assert!(!key.verify(b"m", &sig));
    /// ```
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        let sig = ed25519_dalek::Signature::from_bytes(signature);
        self.key.verify_strict(message, &sig).is_ok()
    }
}

/// Most signatures [`verify_batch`] checks at once.
pub const MAX_BATCH: usize = 64;

/// Verify up to [`MAX_BATCH`] signatures together. `messages[i]` must have been signed by
/// `keys[i]` as `signatures[i]`. Returns true only when every signature is valid; on false the
/// caller verifies one by one to find the bad ones.
///
/// Batch verification is about 2.5 times cheaper per signature than [`PeerKey::verify`] for a
/// batch of 32 (see `docs/PERFORMANCE.md`). It checks a random linear combination, so a forged
/// signature passes with probability 2^-128, and it accepts signatures with a torsion component
/// that [`PeerKey::verify`] (which is strict) refuses; the keys used here were validated by a strict
/// verification during their handshake.
///
/// ```
/// use icebridge::identity::{verify_batch, Identity, PeerKey};
/// let a = Identity::from_seed(&[1; 32]);
/// let b = Identity::from_seed(&[2; 32]);
/// let (ka, kb) = (PeerKey::new(a.public()).expect("key"), PeerKey::new(b.public()).expect("key"));
/// let sigs = [a.sign(b"one"), b.sign(b"two")];
/// assert!(verify_batch(&[&b"one"[..], &b"two"[..]], &sigs, &[&ka, &kb]));
/// assert!(!verify_batch(&[&b"one"[..], &b"TWO"[..]], &sigs, &[&ka, &kb]));
/// ```
#[must_use]
pub fn verify_batch(messages: &[&[u8]], signatures: &[[u8; 64]], keys: &[&PeerKey]) -> bool {
    let n = messages.len();
    if n == 0 || n > MAX_BATCH || signatures.len() != n || keys.len() != n {
        return false;
    }
    let mut sigs = [ed25519_dalek::Signature::from_bytes(&[0; 64]); MAX_BATCH];
    let mut vks = [keys[0].key; MAX_BATCH];
    for i in 0..n {
        sigs[i] = ed25519_dalek::Signature::from_bytes(&signatures[i]);
        vks[i] = keys[i].key;
    }
    ed25519_dalek::verify_batch(messages, &sigs[..n], &vks[..n]).is_ok()
}
