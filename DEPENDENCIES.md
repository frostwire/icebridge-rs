# Dependencies

Every dependency costs binary size, build time, supply-chain surface and cross-compile risk (this
library ships inside an Android app). Before adding a crate: can 100 lines of tested code do it?
Each entry says why it earns its place and what it costs.

| Crate | Used for | Why not our own | Size delta |
|---|---|---|---|
| _none yet_ | | | |

Expected first additions: an RFC 8032 Ed25519 implementation (`ed25519-dalek`), SHA-1 and SHA-2
(`sha1`, `sha2`), and `getrandom`. Record the `cargo bloat --release --crates` delta here when each
lands. No async runtime, no `clap`, no `thiserror`/`anyhow` in the core.

## Dev-dependencies

| Crate | Why |
|---|---|
| `serde_json` | Tests read the conformance vectors in `spec/vectors`. Not linked into the library. |
