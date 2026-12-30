# Roadmap

Each step ends when the module reproduces the Java test vectors (`spec/vectors`) byte for byte, its
fuzz target has run clean, every public item has a documented example, and the CI pipelines
(coverage floor, benchmarks, interop) are green.

1. **Vectors and spec audit (done).** *Done for the codecs:* vectors for the packet header, relay frame,
   IBP1 envelope, NODE_META and fragment reassembly are in `spec/vectors`, generated and guarded by
   a Java test; the white paper was verified against the code and fixed. Handshake,
   protection and identity vectors are generated from the Java classes too
   (`tools/interop/java/AuthVectorGen.java`); identity-record vectors are still to come.
2. **Codecs (done for the transport).** rUDP packet header and types, handshake payloads, fragment and relay frames, the
   IBP1 envelope, canonical bencode, identity records.
3. **Authentication (done; BIP39 and identity records still to come).** Ed25519 identity from a seed, BIP39 seed phrase, handshake signatures,
   per-packet protection with the transcript hash.
4. **Session state machine (sans-IO) (done).** Handshake, in-order reliability with the 32-packet window
   and the retransmission schedule, fragmentation and reassembly, path challenges, admission
   control, simultaneous open.
5. **Mesh and application protocols (done except karma).** Relay frames and flooding, topology and
   peer registry; search, catalog browse, torrent metadata, index and cluster digests and
   `NODE_META` on the IBP1 protocol ids, with Java-generated vectors (`spec/vectors/app_*.json`) and
   a service (`app::service`) that serves and issues them, interoperating with Java in both
   directions. Karma is not an IBP1 protocol (DHT and Bitcoin header anchored) and comes with the
   DHT work.
6. **Discovery (done).** Identity records (versions 1 to 4), BIP39 seed phrases and `identity.dat` against
   Java vectors; the host cache file, the LAN beacon codec and runner, and the DHT topics against
   Java; DHT rendezvous (BEP 5 announce and lookup, BEP 44 identity records) over
   [`frostwire-dht`](https://github.com/frostwire/frostwire-dht) behind the default `dht` feature, tested on
   a private DHT, and by hand on the public one (see INTEROP.md). `discovery` runs it beside a node
   and `icebridge-relay run` uses it unless `--no-dht`.
7. **Interop (transport done, see docs/INTEROP.md).** A Rust node and a Java node exchanging searches in both directions.
8. **Control surface (done).** The Java daemon's HTTP/JSON control API on loopback, driven by
   FrostWire's own `IceBridgeClient` in the interop tests; `icebridge-relay run --control`.
   **Not planned:** JNI bindings for Android and a daemon for MentisChat or MentisNet (nobody
   asked for them in this phase; the control API is the swap-in path for the desktop client).

Open decisions: the encrypted transport for a future rUDP v3 (QUIC or a Noise-style handshake on
the existing X25519 keys), and the crate home for MentisNet's identity layer.
