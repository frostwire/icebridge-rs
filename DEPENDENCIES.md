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

Expected first additions: an RFC 8032 Ed25519 implementation (`ed25519-dalek`), SHA-1 and SHA-2
(`sha1`, `sha2`), and `getrandom`. Record the `cargo bloat --release --crates` delta here when each
lands. No async runtime, no `clap`, no `thiserror`/`anyhow` in the core.

## Dev-dependencies

| Crate | Why |
|---|---|
| `serde_json` | Tests read the conformance vectors in `spec/vectors`. Not linked into the library. |
