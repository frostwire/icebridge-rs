# Dependencies

Every dependency costs binary size, build time, supply-chain surface and cross-compile risk (this
library ships inside an Android app). Before adding a crate: can 100 lines of tested code do it?
Each entry says why it earns its place and what it costs.

| Crate | Used for | Why not our own | Size delta |
|---|---|---|---|
| `ed25519-dalek` 2 (features `std`, `fast`, `zeroize`, `batch`) | Ed25519 identities, handshake and per-packet signatures; `verify_strict` | Constant-time field and scalar arithmetic is not something to hand-roll; it is the RustCrypto/dalek implementation FrostWire's vectors must match (RFC 8032, deterministic). `fast` trades table size for speed on the packet path. | not measured yet (cargo-bloat not available on the build host); pulls `curve25519-dalek`, `subtle`, `zeroize`; `batch` adds `merlin` and `rand_core` for batch verification, 2.5x cheaper per signature |
| `sha2` 0.10 | SHA-256 for the HELLO digest and session transcript | Vetted, hardware-accelerated where the CPU allows | shared with dalek's SHA-512 |
| `getrandom` 0.3 | OS randomness for nonces, connection ids and mining seeds, in the runtime driver and the binary only (the core never reads randomness) | Portable over Linux, macOS, Windows and Android (`getrandom(2)`, `arc4random`, `BCryptGenRandom`); not worth reimplementing | tiny; `libc` on Unix |
| `sha1` 0.10 | DHT node id, `SHA-1(pub)`, and identity proof of work | Same | tiny |
| `curve25519-dalek` 4 (no default features) | X25519 public key of an identity from its stored scalar (`identity_file`), the base point times the clamped scalar | Already in the tree through `ed25519-dalek`; naming it makes the dependency explicit instead of reimplementing field arithmetic | none (same crate) |
| `socket2` 0.5 | The LAN beacon needs `SO_REUSEADDR`/`SO_REUSEPORT` before bind so several nodes (FrostWire, this node) share UDP port 6890; `std::net::UdpSocket` cannot set them | A few `setsockopt` calls through `libc`, which is what `socket2` is; not worth unsafe code in a crate that forbids it | tiny; `libc` on Unix |

Expected first additions: an RFC 8032 Ed25519 implementation (`ed25519-dalek`), SHA-1 and SHA-2
(`sha1`, `sha2`), and `getrandom`. Record the `cargo bloat --release --crates` delta here when each
lands. No async runtime, no `clap`, no `thiserror`/`anyhow` in the core.

## Dev-dependencies

| Crate | Why |
|---|---|
| `serde_json` | Tests read the conformance vectors in `spec/vectors`. Not linked into the library. |

## Optional features

| Crate | Feature | Why | Cost |
|---|---|---|---|
| `frostwire-dht` (git, `github.com/frostwire/frostwire-dht`, with its `tokio-driver`) | `dht` | The Mainline DHT (BEP 5 announce and lookup, BEP 44 mutable items) for rendezvous and identity records, ported from libtorrent and maintained by the same team. Used as a git dependency until it is published. | Pulls `tokio`, `thiserror`, `crc32c`, `curve25519-dalek`; only when the feature is on |
| `tokio` 1 (`rt`, `rt-multi-thread`, `time`) | `dht` | The DHT driver is async; `dht::Rendezvous` owns a runtime so the rest of the crate stays synchronous | Only when the feature is on |

The library without features links no async runtime. Add `--features dht` to build the
rendezvous module.
