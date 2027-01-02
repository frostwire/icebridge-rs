# Dependencies

Every dependency costs binary size, build time, supply-chain surface and cross-compile risk (this
library ships inside an Android app). Before adding a crate: can 100 lines of tested code do it?
Each entry says why it earns its place and what it costs.

| Crate | Used for | Why not our own | Size delta |
|---|---|---|---|
| `ed25519-dalek` 3 (features `fast`, `zeroize`, `batch`) | Ed25519 identities, handshake and per-packet signatures; `verify_strict` | Constant-time field and scalar arithmetic is not something to hand-roll; it is the RustCrypto/dalek implementation FrostWire's vectors must match (RFC 8032, deterministic). `fast` trades table size for speed on the packet path. | not measured yet (cargo-bloat not available on the build host); pulls `curve25519-dalek`, `subtle`, `zeroize`; `batch` adds `strobe-rs`, `keccak` and `rand_core` for batch verification, 2.5x cheaper per signature |
| `sha2` 0.11 | SHA-256 for the HELLO digest and session transcript | Vetted, hardware-accelerated where the CPU allows | shared with dalek's SHA-512 |
| `getrandom` 0.4 | OS randomness for nonces, connection ids and mining seeds, in the runtime driver and the binary only (the core never reads randomness) | Portable over Linux, macOS, Windows and Android (`getrandom(2)`, `arc4random`, `BCryptGenRandom`); not worth reimplementing | tiny; `libc` on Unix |
| `sha1` 0.11 | DHT node id, `SHA-1(pub)`, and identity proof of work | Same | tiny |
| `curve25519-dalek` 5 (no default features) | X25519 public key of an identity from its stored scalar (`identity_file`), the base point times the clamped scalar | Already in the tree through `ed25519-dalek`; naming it makes the dependency explicit instead of reimplementing field arithmetic | none (same crate) |
| `mio` 1 (net, os-poll) | Wait for a control connection or shutdown without an idle timer | A portable wakeup allocated at startup works even when the process cannot open another socket. Already used by the optional DHT driver. | +48 bytes for the shutdown changes together on macOS arm64 (stripped JNI release, 917,616 to 917,664 bytes) |
| `socket2` 0.6 | The LAN beacon needs `SO_REUSEADDR`/`SO_REUSEPORT` before bind so several nodes (FrostWire, this node) share UDP port 6890; `std::net::UdpSocket` cannot set them | A few `setsockopt` calls through `libc`, which is what `socket2` is; not worth unsafe code in a crate that forbids it | tiny; `libc` on Unix |

Expected first additions: an RFC 8032 Ed25519 implementation (`ed25519-dalek`), SHA-1 and SHA-2
(`sha1`, `sha2`), and `getrandom`. Record the `cargo bloat --release --crates` delta here when each
lands. No async runtime, no `clap`, no `thiserror`/`anyhow` in the core.

## Android JNI

The unpublished `jni/` workspace uses `jni` 0.22 for safe JVM string conversion,
exception reporting and panic containment. It adds zero bytes to the standalone
relay and no dependencies to the published crate. On macOS arm64 the stripped
release library grew from 16,720 bytes for an empty cdylib to 917,664 bytes
with all five entry points (+900,944 bytes including the relay, with DHT off).
CI reports the linked Android sizes by ABI.

## Desktop parent lifetime

The standard library waits for a child it spawned. Here the relay waits for its
parent, including an abrupt exit while mining. Each desktop target uses one safe
binding and one blocking wait in the binary. This keeps polling timers and native
FFI out of the protocol implementation.

| Target | Binding | Notification | Stripped relay size delta |
|---|---|---|---:|
| macOS arm64 | `nix` 0.31, event | kqueue EVFILT_PROC / NOTE_EXIT | +208 bytes |
| Linux x64 | `rustix` 1, process and event | pidfd_open and indefinite poll | +5,744 bytes |
| Windows x64 GNU | `winsafe` 0.0.29, kernel | OpenProcess with SYNCHRONIZE and WaitForSingleObject | +14,848 bytes |

Measured with the same release dependencies, opt-level 3, thin LTO and stripped
symbols, comparing the full relay with a build in which `parent::watch` returns
success immediately. File alignment affects these deltas. See the
[idle measurement](docs/INTEROP.md#desktop-child-process).

## Dev-dependencies

| Crate | Why |
|---|---|
| `serde_json` | Tests read the conformance vectors in `spec/vectors`. Not linked into the library. |

## Features

| Crate | Feature | Why | Cost |
|---|---|---|---|
| `frostwire-dht` 0.3 (crates.io, with its `tokio-driver`) | `dht` | The Mainline DHT (BEP 5 announce and lookup, BEP 44 mutable items) for rendezvous and identity records, ported from libtorrent and maintained by the same team. Published on crates.io; no git or path dependency remains. | Pulls `tokio`, `thiserror`, `crc32c`, `curve25519-dalek`; only when the feature is on |
| `tokio` 1 (`rt`, `rt-multi-thread`, `time`) | `dht` | The DHT driver is async; `dht::Rendezvous` owns a runtime so the rest of the crate stays synchronous | Only when the feature is on |

`dht` is a default feature, since a relay without it meets nobody. With
`default-features = false` the library links no async runtime.

## Policy

`make deny` checks every workspace for RustSec advisories and unknown sources.
It fails if a lockfile needs updating. The root and `jni` workspaces, which ship,
also get the license, ban and duplicate checks in `deny.toml`. A test fails when a
new workspace is missing from `make deny` or Dependabot.

CI runs the audit on pushes to master, pull requests and a daily schedule.
Dependabot opens weekly update pull requests (`.github/dependabot.yml`).
