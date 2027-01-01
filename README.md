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
| `lan`, `hostcache`, `rendezvous`, `dht` and `discovery` (default feature `dht`) | LAN beacon, host cache file, DHT topics, rendezvous on the Mainline DHT, and the loop that meets other nodes there |

## Run a relay

With Rust 1.89 or newer, install the binaries and mine a 20-bit identity once.
Keep the seed private. Messages are signed but unencrypted, so relays can read them.

```sh
cargo install icebridge-rs
umask 077
icebridge-relay mine --bits 20 --out identity.seed
icebridge-relay run --seed identity.seed --bind 0.0.0.0:6889 --relay-profile
```

Allow inbound UDP 6889 through the host and provider firewalls. Give peers your server’s
public address plus the key and port printed as `READY <key> <port>`. Press Ctrl-D to stop
the foreground relay.

To replace a standalone Java relay, keep its existing `identity.dat` private and run

```sh
icebridge-relay run --identity-file identity.dat --forward-searches --bind 0.0.0.0:6889
```

Choose exactly one of `--seed` and `--identity-file`. The latter keeps the node ID and the
separate X25519 public key advertised on the DHT. A missing, empty or invalid file stops
startup. `run` never mines or rewrites the identity.

`--forward-searches` forwards signed searches to known peers. The relay shares no files.
With `--control`, registered consumers take priority and other protocols remain available
through `GET /poll`. Java's `GET /catalog` and `GET /torrent` fetches are unavailable.

### Be found, and find others

From version 0.0.6 on the relay meets other nodes on the public BitTorrent DHT. It announces its
public address and UDP port as a relay and publishes its signed identity record, which anyone can
read. It looks for other nodes, dials up to 64 new ones, pauses for a minute and starts again.
Most addresses it finds are old or behind a router and never answer. Lines that start with
`dht:` on stderr tell what happened.

Add `--bootstrap` only on a server that anyone can reach, since new nodes dial those first.
`--no-dht` turns all of this off: the relay then knows only who calls it. So does a `--bind`
address that is loopback or IPv6.

For systemd, use `--ignore-stdin` to run until terminated even with stdin closed.
It needs version 0.0.5 or later.

```sh
sudo install -m 755 "$HOME/.cargo/bin/icebridge-relay" /usr/local/bin/icebridge-relay
sudo useradd -r -U -d /var/lib/icebridge icebridge
sudo install -d -m 700 -o icebridge /var/lib/icebridge
sudo install -m 600 -o icebridge identity.seed /var/lib/icebridge/identity.seed
```

Save the unit in `/etc/systemd/system/icebridge.service`.

```ini
[Service]
User=icebridge
ExecStart=/usr/local/bin/icebridge-relay run --seed /var/lib/icebridge/identity.seed \
    --bind 0.0.0.0:6889 --relay-profile --ignore-stdin \
    --control 127.0.0.1:6891 --tokens /var/lib/icebridge/tokens.txt
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

On first start with `--control` and no stored token, the relay prints the new bearer
token to stdout. Under systemd it lands in the journal. Restrict access to both the
journal and the token file.

```sh
sudo systemctl daemon-reload
sudo systemctl enable icebridge
sudo systemctl start icebridge
```

## Launch from FrostWire Desktop

The desktop launcher starts `icebridge-relay` (`icebridge-relay.exe` on Windows) as a child.
For example, from a POSIX shell with a private token file already in place, run

```sh
icebridge-relay embedded --rudp-port 0 --relay-port 0 --control-http-port 0 \
  --role CLIENT --host 0.0.0.0 --identity-file identity.dat --no-dht \
  --parent-pid "$$" --auth-tokens-file icebridge-tokens.txt
```

Read one flushed line from stdout, `ICEBRIDGE_CONTROL_PORT=<port>`. Call
`GET /health` on `127.0.0.1` at that port. Send the token in `X-IceBridge-Token`
to `GET /metrics` to learn the bound UDP port in `data.rudpPort`. The app registers
its consumer and handles searches. Closing stdin leaves the relay running.
Exiting the parent stops it, even during first-run mining.

Use the Java identity file here. A missing file or empty placeholder triggers mining.
An invalid nonempty file stops startup and stays untouched. See the
[desktop contract and event filters](docs/INTEROP.md#desktop-child-process).

## Run inside an app

Rust callers can start an [embedded relay](src/embedded.rs) and stop it by calling
`stop()` or dropping it. For Android 8 and later, install the NDK, cargo-ndk and
the Rust targets `aarch64-linux-android` and `x86_64-linux-android`. Run
`make jni-android` and package the ABI folders from `jni/target/jniLibs`.
Declare the [five native methods](jni/tests/com/frostwire/android/core/IceBridgeNative.java)
on `com.frostwire.android.core.IceBridgeNative` and load `icebridge_jni` with
`System.loadLibrary`. The app needs the `INTERNET` permission.

Call `start(identityFile, role, host, udpPort, controlPort, authToken, shared)`
on a worker thread. Use an app-private `identity.dat` path. A missing or empty
file triggers mining. A damaged file raises `IOException`. Roles are 0 (client),
1 (forwarder) and 2 (both). `shared` enables the shared inbox. Use zero for
either port to let the OS choose, then read `udpPort(handle)` and
`controlPort(handle)`. Control listens on 127.0.0.1. Send a random token in
`X-IceBridge-Token` for protected requests. Call `stop(handle)` off the UI
thread to wait for both ports to be released.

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
- **Event-driven delivery.** HTTP clients can use `/poll?waitMs=25000` to wait up to 25 seconds
  for a message. The core schedules timers only while there is something to retransmit.
- **Few dependencies,** each justified: Ed25519, SHA-2 and SHA-1, and little else.
- **Fuzzed and vector-tested.** Every parser of untrusted bytes gets a fuzz target, and every
  module must reproduce the vectors from the Java implementation.

## Engineering

To install from source, run `cargo install --path .` at the root of this checkout.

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

The default `dht` feature builds on [frostwire-dht](https://github.com/frostwire/frostwire-dht)
(BSD-3-Clause), a Rust port of the Kademlia DHT of [libtorrent](https://github.com/arvidn/libtorrent)
(BSD-3-Clause, Copyright (c) 2003-2022 Arvid Norberg and contributors). See [NOTICE](NOTICE).
Documentation: [docs.frostwire.com/icebridge](https://docs.frostwire.com/icebridge/latest/).
