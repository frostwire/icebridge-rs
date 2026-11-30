//! IceBridge in Rust.
//!
//! An authenticated peer-to-peer service mesh over UDP (rUDP v2) with rendezvous on the
//! BitTorrent DHT, a port of FrostWire's Java IceBridge. The wire protocol is specified by the
//! white paper in the FrostWire repository (`docs/whitepaper`) and pinned by the test vectors in
//! `spec/vectors`, which are generated from the Java implementation.
//!
//! The crate is **sans-IO**: it never opens a socket or reads a clock. Callers feed it datagrams
//! and the current time and it returns datagrams to send, so the same core runs under any
//! runtime, on a phone through JNI, and inside tests. Nothing is implemented yet: see
//! `docs/ROADMAP.md`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
