//! A node's self-signed identity record, the value it publishes on the DHT (BEP 44, salt
//! `frostwire-identity-v1`) so others can find its keys, ports and role (`IdentityRecord`).
//!
//! The record is a bencoded dictionary of text fields, with an Ed25519 signature over the same
//! dictionary without its `sig` member. Versions 1 to 4 exist; older records omit the fields
//! newer ones added and decode with the defaults Java uses.
//!
//! ```
//! use icebridge::identity::Identity;
//! use icebridge::identity_record::IdentityRecord;
//!
//! let id = Identity::from_seed(&[7; 32]);
//! let record = IdentityRecord::create_signed(&id, [9; 32], 6888, 6889, "BOTH", 0b100010, "1.0.0", 1_764_806_400);
//! assert!(record.verify());
//! assert_eq!(IdentityRecord::from_bencode(&record.to_bencode()), Some(record));
//! ```

use crate::app::directory::caps;
use crate::bencode::{decode, encode, Bv};
use crate::identity::{Identity, PeerKey};

/// The newest record version.
pub const VERSION: i32 = 4;
/// The BEP 44 salt under which the record is published.
pub const BEP44_SALT: &str = "frostwire-identity-v1";

/// A signed identity record.
///
/// ```
/// use icebridge::identity::Identity;
/// use icebridge::identity_record::IdentityRecord;
/// let r = IdentityRecord::create_signed(&Identity::from_seed(&[7; 32]), [9; 32], 0, 6889, "BOTH", 0, "", 5);
/// assert_eq!(r.rudp_port, 6889);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    /// `SHA-1(ed25519_pub)`, the DHT node id.
    pub node_id: [u8; 20],
    /// The Ed25519 key.
    pub ed25519_pub: [u8; 32],
    /// The X25519 key.
    pub x25519_pub: [u8; 32],
    /// The uTP port (0 when unused).
    pub utp_port: i32,
    /// The rUDP port (version 2 and later; 0 before).
    pub rudp_port: i32,
    /// `BOTH`, `FORWARDER`, `CLIENT` or any other text (version 2 and later).
    pub role: String,
    /// Capability flags (version 3 and later).
    pub capabilities: i64,
    /// The software version of the publisher (version 4 and later; empty before).
    pub icebridge_version: String,
    /// The record's wire version, 1 to [`VERSION`].
    pub wire_version: i32,
    /// Unix seconds when the identity was first published, positive.
    pub first_seen: i64,
    /// Unix seconds of the latest publication, at least `first_seen`.
    pub last_seen: i64,
    /// Ed25519 signature over [`IdentityRecord::canonical_bytes`].
    pub signature: [u8; 64],
}

impl IdentityRecord {
    /// A new version 4 record signed by `identity`; `first_seen` and `last_seen` are `now`.
    ///
    /// # Panics
    ///
    /// Panics when `now` is not positive.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let id = Identity::from_seed(&[7; 32]);
    /// let r = IdentityRecord::create_signed(&id, [9; 32], 0, 6889, "CLIENT", 0, "", 5);
    /// assert_eq!((r.wire_version, r.first_seen, r.last_seen), (4, 5, 5));
    /// ```
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        identity: &Identity,
        x25519_pub: [u8; 32],
        utp_port: i32,
        rudp_port: i32,
        role: &str,
        capabilities: i64,
        version: &str,
        now: i64,
    ) -> Self {
        assert!(now > 0, "now must be positive");
        Self::sign_as_version(
            identity,
            x25519_pub,
            utp_port,
            rudp_port,
            role,
            capabilities,
            version,
            VERSION,
            now,
            now,
        )
    }

    /// Sign a record of an explicit wire version and times (an older version omits the fields it
    /// predates). Used to republish and to test the older formats.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let id = Identity::from_seed(&[7; 32]);
    /// let v1 = IdentityRecord::sign_as_version(&id, [9; 32], 6888, 6889, "BOTH", 34, "x", 1, 10, 20);
    /// assert!(v1.verify() && v1.wire_version == 1);
    /// assert!(!v1.to_bencode().windows(4).any(|w| w == b"role"), "version 1 has no role");
    /// ```
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_as_version(
        identity: &Identity,
        x25519_pub: [u8; 32],
        utp_port: i32,
        rudp_port: i32,
        role: &str,
        capabilities: i64,
        version: &str,
        wire_version: i32,
        first_seen: i64,
        last_seen: i64,
    ) -> Self {
        let mut r = Self {
            node_id: identity.node_id(),
            ed25519_pub: *identity.public(),
            x25519_pub,
            utp_port,
            rudp_port,
            role: role.to_string(),
            capabilities,
            icebridge_version: version.to_string(),
            wire_version,
            first_seen,
            last_seen,
            signature: [0; 64],
        };
        r.signature = identity.sign(&r.canonical_bytes());
        r
    }

    /// The same identity with a newer `last_seen`, re-signed at version 4 (as FrostWire does each
    /// time it republishes). `None` when `now` is before `first_seen`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let id = Identity::from_seed(&[7; 32]);
    /// let r = IdentityRecord::create_signed(&id, [9; 32], 0, 6889, "BOTH", 0, "1", 100);
    /// let later = r.with_updated_last_seen(&id, 500).unwrap();
    /// assert!(later.verify() && later.last_seen == 500 && later.first_seen == 100);
    /// assert!(r.with_updated_last_seen(&id, 99).is_none());
    /// ```
    #[must_use]
    pub fn with_updated_last_seen(&self, identity: &Identity, now: i64) -> Option<Self> {
        (now >= self.first_seen).then(|| {
            Self::sign_as_version(
                identity,
                self.x25519_pub,
                self.utp_port,
                self.rudp_port,
                &self.role,
                self.capabilities,
                &self.icebridge_version,
                VERSION,
                self.first_seen,
                now,
            )
        })
    }

    /// The dictionary without the signature, with the fields this version carries.
    fn canonical_dict(&self) -> Vec<(String, Bv)> {
        let text = |s: String| Bv::Bytes(s.into_bytes());
        let mut m = vec![
            (
                "ed25519_pub".to_string(),
                text(crate::b64::encode(&self.ed25519_pub)),
            ),
            ("first_seen".into(), Bv::Int(self.first_seen)),
            ("last_seen".into(), Bv::Int(self.last_seen)),
            ("node_id".into(), text(crate::hex::encode(&self.node_id))),
            ("utp_port".into(), Bv::Int(i64::from(self.utp_port))),
            ("v".into(), Bv::Int(i64::from(self.wire_version))),
            (
                "x25519_pub".into(),
                text(crate::b64::encode(&self.x25519_pub)),
            ),
        ];
        if self.wire_version >= 4 {
            m.push(("ib_ver".into(), text(self.icebridge_version.clone())));
        }
        if self.wire_version >= 2 {
            m.push(("rudp_port".into(), Bv::Int(i64::from(self.rudp_port))));
            m.push(("role".into(), text(self.role.clone())));
        }
        if self.wire_version >= 3 {
            m.push(("caps".into(), Bv::Int(self.capabilities)));
        }
        m
    }

    /// The bytes that are signed: the canonical bencoding of the dictionary without `sig`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let r = IdentityRecord::create_signed(&Identity::from_seed(&[7; 32]), [9; 32], 0, 6889, "BOTH", 0, "", 5);
    /// assert!(r.canonical_bytes().starts_with(b"d4:caps"));
    /// ```
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        encode(&Bv::Dict(self.canonical_dict()))
    }

    /// The value published on the DHT: the canonical dictionary plus `sig`.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let r = IdentityRecord::create_signed(&Identity::from_seed(&[7; 32]), [9; 32], 0, 6889, "BOTH", 0, "", 5);
    /// assert!(r.to_bencode().len() > r.canonical_bytes().len());
    /// ```
    #[must_use]
    pub fn to_bencode(&self) -> Vec<u8> {
        let mut m = self.canonical_dict();
        m.push((
            "sig".into(),
            Bv::Bytes(crate::b64::encode(&self.signature).into_bytes()),
        ));
        encode(&Bv::Dict(m))
    }

    /// Whether the record's own key signed it.
    ///
    /// ```
    /// use icebridge::identity::Identity;
    /// use icebridge::identity_record::IdentityRecord;
    /// let mut r = IdentityRecord::create_signed(&Identity::from_seed(&[7; 32]), [9; 32], 0, 6889, "BOTH", 0, "", 5);
    /// assert!(r.verify());
    /// r.rudp_port += 1;
    /// assert!(!r.verify());
    /// ```
    #[must_use]
    pub fn verify(&self) -> bool {
        PeerKey::new(&self.ed25519_pub)
            .is_some_and(|k| k.verify(&self.canonical_bytes(), &self.signature))
    }

    /// Decode and verify a record (`IdentityRecord.fromBencode`). `None` for malformed
    /// bencoding, a version outside 1 to 4, a missing or mistyped field, wrong lengths,
    /// `first_seen` not positive, `last_seen` before `first_seen`, or a bad signature.
    ///
    /// ```
    /// use icebridge::identity_record::IdentityRecord;
    /// assert!(IdentityRecord::from_bencode(b"d1:vi9ee").is_none());
    /// assert!(IdentityRecord::from_bencode(b"not bencode").is_none());
    /// ```
    #[must_use]
    pub fn from_bencode(bytes: &[u8]) -> Option<Self> {
        let d = decode(bytes)?;
        let int = |k: &str| d.get(k).and_then(Bv::as_int);
        let string = |k: &str| d.get(k).and_then(Bv::as_string);
        let wire_version = int("v").filter(|v| (1..=i64::from(VERSION)).contains(v))? as i32;
        // An optional member must be absent or of the right type.
        let opt_int = |k: &str, default: i64| match d.get(k) {
            None => Some(default),
            Some(v) => v.as_int(),
        };
        let opt_string = |k: &str, default: &str| match d.get(k) {
            None => Some(default.to_string()),
            Some(v) => v.as_string(),
        };
        let role = if wire_version >= 2 {
            opt_string("role", "BOTH")?
        } else {
            "BOTH".into()
        };
        let rudp_port = if wire_version >= 2 {
            i32::try_from(opt_int("rudp_port", 0)?).ok()?
        } else {
            0
        };
        let capabilities = match wire_version {
            v if v >= 3 => opt_int("caps", caps::from_role(&role) as i64)?,
            2 => caps::from_role(&role) as i64,
            _ => caps::DEFAULT_BOTH as i64,
        };
        let icebridge_version = if wire_version >= 4 {
            opt_string("ib_ver", "")?
        } else {
            String::new()
        };
        let record = Self {
            node_id: crate::hex::decode::<20>(&string("node_id")?)?,
            ed25519_pub: crate::b64::decode(&string("ed25519_pub")?)?
                .try_into()
                .ok()?,
            x25519_pub: crate::b64::decode(&string("x25519_pub")?)?
                .try_into()
                .ok()?,
            utp_port: i32::try_from(int("utp_port")?).ok()?,
            rudp_port,
            role,
            capabilities,
            icebridge_version,
            wire_version,
            first_seen: int("first_seen")?,
            last_seen: int("last_seen")?,
            signature: crate::b64::decode(&string("sig")?)?.try_into().ok()?,
        };
        (record.first_seen > 0 && record.last_seen >= record.first_seen && record.verify())
            .then_some(record)
    }
}
