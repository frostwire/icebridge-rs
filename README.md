# icebridge-rs

[![docs](https://docs.frostwire.com/badges/icebridge.svg)](https://docs.frostwire.com/icebridge/coverage/)

IceBridge in Rust: an authenticated peer-to-peer service mesh over UDP, with rendezvous on the
BitTorrent DHT.

IceBridge is the transport behind FrostWire's distributed search: nodes identify themselves with
Ed25519 keys, talk over a small reliable datagram protocol (rUDP v2) with per-packet signatures,
find each other through BEP 44 and BEP 5 on the mainline DHT, and relay application messages
(search, catalog browsing, torrent metadata) across a mesh of ultrapeers and leaves. The Java
implementation ships in FrostWire for desktop and Android. This repository is the Rust port, meant
to be shared by FrostWire (through JNI on Android) and by the MentisDB family: MentisChat and
MentisNet.

**Status.** The transport, the application protocols, identity and discovery work and interoperate
with FrostWire's Java implementation in both directions; the node runs as `icebridge-relay`. What
is verified against Java, and what is not, is in [`docs/INTEROP.md`](https://github.com/frostwire/icebridge-rs/blob/master/docs/INTEROP.md); measurements
are in [`docs/PERFORMANCE.md`](https://github.com/frostwire/icebridge-rs/blob/master/docs/PERFORMANCE.md); what is left is in
[`docs/ROADMAP.md`](https://github.com/frostwire/icebridge-rs/blob/master/docs/ROADMAP.md).

| Module | What it is |
|---|---|
| `wire`, `auth`, `session`, `node` | rUDP v2: packets, handshake, per-packet signatures, the sans-IO session state machine (windows, retransmission, fragments, relay frames, out-of-order buffering) |
| `runtime`, `miner`, `bin/icebridge-relay`, `bin/icebridge-load` | the one-thread UDP driver, proof-of-work mining, the relay binary and a load generator |
| `app` | search, catalog browse, torrent metadata and keyword digests (JSON and signatures as Gson writes them), the peer directory, and a service that serves and issues them |
| `control` | the HTTP/JSON control API of the Java daemon, token protected, on loopback |
| `identity`, `identity_record`, `identity_file`, `bip39` | keys, signed identity records, FrostWire's `identity.dat`, 24-word seed phrases |
| `lan`, `hostcache`, `rendezvous`, `dht` (feature) | LAN beacon, host cache file, DHT topics, and rendezvous on the Mainline DHT |

## The specification

The protocol is documented in the **IceBridge white paper**, in the FrostWire repository:
[PDF](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.pdf) ·
[Markdown](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.md) ·
[LaTeX source](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.tex). It was checked claim by claim against the Java code
on 2026-11-30. It is pinned by test vectors generated from the Java implementation (see
[`spec/`](https://github.com/frostwire/icebridge-rs/blob/master/spec/README.md)). The Java code is the authority. This port must interoperate with
FrostWire 7.1.x for desktop and 3.2.x for Android, byte for byte, before it changes anything.

## Design

- **Sans-IO core.** The protocol logic never opens a socket or reads a clock; callers feed it
  datagrams and the time, and it returns datagrams to send. One implementation then runs under any
  async runtime, inside JNI on a phone, and in deterministic tests.
- **No polling.** The Java IceBridge makes the app poll a loopback HTTP control server every
  300 ms, and wakes a retransmit timer every 500 ms whether or not a session exists. On a phone
  that is a steady battery cost. Here the core is event driven and timers exist only while there
  is something to retransmit.
- **Few dependencies,** each justified: Ed25519, SHA-2 and SHA-1, and little else.
- **Fuzzed and vector-tested.** Every parser of untrusted bytes gets a fuzz target, and every
  module must reproduce the vectors from the Java implementation.

## Engineering

Every commit passes `./tools/gates.sh`, which includes the dependency policy of `deny.toml` (`cargo deny`: advisories, licenses, sources; also run daily in CI), and Dependabot opens weekly update pull requests. CI shows a coverage table with per-file numbers on every
run, fuzzes every target (30 s on pushes, 300 s nightly), publishes Criterion medians, builds the
docs with warnings as errors, and proves compatibility with the Java implementation: vectors
generated from the Java code, and end-to-end scenarios between a Rust node and a Java node. Every
public item is documented like a manual page with a runnable example, enforced by the build. The
working rules and the shared Rust skills are in [`AGENTS.md`](https://github.com/frostwire/icebridge-rs/blob/master/AGENTS.md) and [`skills/`](https://github.com/frostwire/icebridge-rs/blob/master/skills/README.md).

The integer checks on packet fields (datagram length, fragment headers, reassembly size,
sequence windows, ack verdicts) live in `src/kernels.rs` and are formally verified with
[Anneal](https://github.com/google/anneal): `make verify` (x86-64 Linux, run by the `verify`
workflow) checks a Lean proof of their exact results for every input. What is proven and what
is not is in [`docs/verification.md`](https://github.com/frostwire/icebridge-rs/blob/master/docs/verification.md).

## License

MIT. See [LICENSE](LICENSE).

## Attribution

The optional `dht` feature builds on [frostwire-dht](https://github.com/frostwire/frostwire-dht)
(BSD-3-Clause), a Rust port of the Kademlia DHT of [libtorrent](https://github.com/arvidn/libtorrent)
(BSD-3-Clause, Copyright (c) 2003-2022 Arvid Norberg and contributors). See [NOTICE](NOTICE).
Documentation: [docs.frostwire.com/icebridge](https://docs.frostwire.com/icebridge/latest/).
