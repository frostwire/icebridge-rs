# icebridge-rs

IceBridge in Rust: an authenticated peer-to-peer service mesh over UDP, with rendezvous on the
BitTorrent DHT.

IceBridge is the transport behind FrostWire's distributed search: nodes identify themselves with
Ed25519 keys, talk over a small reliable datagram protocol (rUDP v2) with per-packet signatures,
find each other through BEP 44 and BEP 5 on the mainline DHT, and relay application messages
(search, catalog browsing, torrent metadata) across a mesh of ultrapeers and leaves. The Java
implementation ships in FrostWire for desktop and Android. This repository is the Rust port, meant
to be shared by FrostWire (through JNI on Android) and by the MentisDB family: MentisChat and
MentisNet.

**Status: just started.** There is no code yet beyond the crate skeleton. The plan is in
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## The specification

The protocol is documented in the **IceBridge white paper**, in the FrostWire repository:
[PDF](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.pdf) ·
[Markdown](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.md) ·
[LaTeX source](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.tex). It was checked claim by claim against the Java code
on 2026-11-30. It is pinned by test vectors generated from the Java implementation (see
[`spec/`](spec/README.md)). The Java code is the authority. This port must interoperate with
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

Every commit passes `./tools/gates.sh`. CI shows a coverage table with per-file numbers on every
run, fuzzes every target (30 s on pushes, 300 s nightly), publishes Criterion medians, builds the
docs with warnings as errors, and proves compatibility with the Java implementation: vectors
generated from the Java code, and end-to-end scenarios between a Rust node and a Java node. Every
public item is documented like a manual page with a runnable example, enforced by the build. The
working rules and the shared Rust skills are in [`AGENTS.md`](AGENTS.md) and [`skills/`](skills/README.md).

## License

MIT. See [LICENSE](LICENSE).
