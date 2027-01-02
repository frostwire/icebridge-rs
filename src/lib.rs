//! IceBridge in Rust.
//!
//! An authenticated peer-to-peer service mesh over UDP (rUDP v2) with rendezvous on the
//! BitTorrent DHT, a port of FrostWire's Java IceBridge. The wire protocol is specified by the
//! white paper in the FrostWire repository (`docs/whitepaper`) and pinned by the test vectors in
//! `spec/vectors`, which are generated from the Java implementation.
//!
//! The crate is **sans-IO**: it never opens a socket or reads a clock. Callers feed it datagrams
//! and the current time and it returns datagrams to send, so the same core runs under any
//! runtime, on a phone through JNI, and inside tests.
//!
//! # Modules
//!
//! * [`wire`]: the byte formats (rUDP packet, relay frame, IBP1 envelope, NODE_META, fragment
//!   reassembly). Decoders borrow the input and never allocate.
//!
//! * [`identity`]: Ed25519 identities and parsed peer keys.
//! * [`node`]: the session state machine, driven through a [`host::Host`].
//! * [`runtime`]: a one-thread UDP driver.
//! * [`limiter`], [`registry`]: admission control and the peer table.
//! * [`auth`]: the handshake bodies and per-packet signatures.
//!
//! See `docs/ROADMAP.md` for what is still to come.

pub mod app;
pub mod auth;
pub mod b64;
pub mod bencode;
pub mod bip39;
pub mod control;
#[cfg(feature = "dht")]
pub mod dht;
#[cfg(feature = "dht")]
pub mod discovery;
pub mod embedded;
pub mod hex;
pub mod host;
pub mod hostcache;
pub mod identity;
pub mod identity_file;
pub mod identity_record;
pub mod json;
pub mod kernels;
pub mod lan;
pub mod limiter;
pub mod miner;
pub mod node;
pub mod registry;
pub mod rendezvous;
pub mod runtime;
mod session;
#[doc(hidden)]
pub mod testing;
pub mod wire;

/// Version of the linked IceBridge library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
