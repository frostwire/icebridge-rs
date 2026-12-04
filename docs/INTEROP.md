# Interop with the Java implementation

The Java code in `frostwire/frostwire` (`common/.../search/relay`) is the authority. CI
(`.github/workflows/interop.yml`) builds it from a pinned commit with JDK 27 and checks two things
on every push and nightly:

1. **Vectors.** `tools/interop/regenerate_vectors.sh` regenerates `spec/vectors/*.json` from the
   production classes (FrostWire's own `IceBridgeVectorsTest` for the codecs, and
   `tools/interop/java/AuthVectorGen.java` for identity, handshake and per-packet protection) and
   CI diffs them against the committed copies. The Rust tests (`tests/test_wire_vectors.rs`,
   `tests/test_auth_vectors.rs`) reproduce every vector byte for byte.
2. **Live exchange.** `tools/interop/run.sh` starts the production Java transport in a child JVM
   (`tools/interop/java/JavaPeer.java`) and runs `tests/interop_java.rs` against a Rust node over
   real UDP on loopback, with `ICEBRIDGE_REQUIRE_JAVA=1` so a missing Java side fails the job.

## Matrix (what passes against Java today)

| Scenario | Result |
|---|---|
| Identity discovery by `ip:port` (HELLO with zero recipient, HELLO_ACK, FINISH, READY) with the 20-bit proof of work enforced on both sides | passes |
| Rust to Java and Java to Rust application messages | passes |
| 120 KB and 90 KB messages (fragmentation and reassembly) both ways | passes |
| Java node as relay between two Rust leaves (RELAY_RESPONSE) | passes |
| Rust node as relay between two Java leaves | passes |
| 12 percent datagram loss plus mild reordering (UDP shim), 10 fragmented messages and a 5 KB reply | passes |
| Key rotation (a peer restarting with a new connection id) | covered in Rust simulation only, not yet against Java |
| Hostile packets and the fuzz corpus replayed against the Java node | not done |
| Heavy reordering of a large burst | fails for Java and Rust alike (go-back-N receivers, see `docs/PERFORMANCE.md`) |
| Search, catalog, torrent metadata, index digest, karma messages (the application protocols above IBP1) | not implemented: the Rust node carries IBP1 payloads opaquely |
| DHT rendezvous (BEP 5, BEP 44), host cache, LAN beacon, control HTTP surface | not implemented |
| Android (JNI) and desktop in-process use | not implemented |

## Differences and discoveries

* The Java node's `NodeMetaPayload.decode` returns -1 for an invalid payload and a capability mask
  with the top bit set is a negative long; the Rust decoder maps both to `None`.
* The wire carries a `u32` fragment index; Java reads it as a signed int, so a "negative" index is
  just a value at or above 2^31 and is rejected like any index at or above the fragment total.
* Java never sends a HELLO_ACK for a second HELLO from a different address, only for a repeat from
  the address that opened the session; the Rust node does the same.
* The relay's global admission limit (2000 packets per second) is configurable in Rust and kept at
  Java's value by default.
