//! The names under which FrostWire nodes meet on the BitTorrent DHT (`DhtRendezvous`,
//! `RelayConstants`): a topic is the SHA-1 of its ASCII name, announced with `announce_peer` and
//! found with `get_peers`; an identity record is a BEP 44 mutable item under the node's own key
//! and the salt [`IDENTITY_SALT`].
//!
//! ```
//! use icebridge::rendezvous::{heartbeat_topic, topic_hash, TOPIC_PEERS};
//!
//! assert_eq!(topic_hash(TOPIC_PEERS).len(), 20);
//! assert_eq!(heartbeat_topic(0), "frostwire-heartbeat-v1-0");
//! assert_eq!(heartbeat_topic(3_600_000), "frostwire-heartbeat-v1-1");
//! ```

use sha1::{Digest, Sha1};

/// Where nodes that take part announce themselves.
pub const TOPIC_PEERS: &str = "frostwire-peers-v1";
/// Where nodes that forward for others announce themselves.
pub const TOPIC_RELAYS: &str = "frostwire-relays-v1";
/// Where nodes that serve as bootstrap points announce themselves.
pub const TOPIC_BOOTSTRAP: &str = "frostwire-bootstrap-v1";
/// Prefix of the hourly liveness topic.
pub const TOPIC_HEARTBEAT_PREFIX: &str = "frostwire-heartbeat-v1";
/// Milliseconds in one heartbeat bucket.
pub const HEARTBEAT_BUCKET_MS: i64 = 60 * 60 * 1000;
/// The BEP 44 salt of an identity record.
pub const IDENTITY_SALT: &str = "frostwire-identity-v1";
/// Seconds between identity republications.
pub const IDENTITY_REPUBLISH_INTERVAL_SEC: i64 = 5 * 60;

/// The DHT target of a topic: `SHA-1` of its ASCII text.
///
/// ```
/// use icebridge::rendezvous::topic_hash;
/// assert_eq!(topic_hash("abc")[0], 0xa9); // SHA-1("abc") = a9993e36...
/// ```
#[must_use]
pub fn topic_hash(topic: &str) -> [u8; 20] {
    Sha1::digest(topic.as_bytes()).into()
}

/// The name of the heartbeat topic at wall-clock `epoch_ms`: the prefix and the hour bucket
/// (floor division, so times before 1970 count down).
///
/// ```
/// use icebridge::rendezvous::heartbeat_topic;
/// assert_eq!(heartbeat_topic(3_599_999), "frostwire-heartbeat-v1-0");
/// assert_eq!(heartbeat_topic(-1), "frostwire-heartbeat-v1--1");
/// ```
#[must_use]
pub fn heartbeat_topic(epoch_ms: i64) -> String {
    format!(
        "{TOPIC_HEARTBEAT_PREFIX}-{}",
        epoch_ms.div_euclid(HEARTBEAT_BUCKET_MS)
    )
}
