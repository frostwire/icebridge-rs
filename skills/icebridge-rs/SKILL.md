---
name: icebridge-rs
description: >
  Project skill for icebridge-rs, the Rust port of FrostWire's IceBridge (an
  authenticated peer-to-peer service mesh over UDP with rendezvous on the
  BitTorrent DHT). Covers the protocol-contract rule (the Java code is the
  authority, the test vectors are the conformance suite), the sans-IO and
  no-polling design rules, where logic may live, the gate, test and fuzz layout,
  device measurement, dependency policy, and how agents commit and hand off.
  Load together with rust-engineer (house Rust standards) and, as needed,
  rust-fuzzing, rust-concurrency-patterns, rust-performance-reviewer and
  rust-criterion-benchmarking.
triggers:
  - icebridge
  - icebridge-rs
  - rudp
  - sans-io
  - test vectors
  - wire format
---

# icebridge-rs

IceBridge exists today as Java in `frostwire/frostwire` (`common/src/main/java/com/frostwire/search/relay`),
shipped in FrostWire for desktop and Android. This repository is the Rust port, shared by FrostWire
(through JNI) and by MentisChat and MentisNet. This skill is the project layer on top of
`rust-engineer`; where they disagree, this one wins for this repo.

## 1. The contract comes first

- **The Java implementation is the authority.** The white paper in `frostwire/frostwire`
  (`docs/whitepaper`, source `icebridge-whitepaper.tex`) documents it. Where paper and code differ,
  the code wins and the paper gets corrected there; never "fix" the Rust to match a wrong paragraph.
- **A module is done when it reproduces `spec/vectors` byte for byte** and its fuzz target has run
  clean. Vectors are generated from the Java code, never written by hand and never from our Rust.
- **Silent drops are the failure mode.** Java peers drop what they dislike without an answer. For
  example, the rUDP handshake refuses any key whose `SHA-1(pub)` lacks 20 leading zero bits, so a
  fresh test key is ignored. When an interop test hangs, suspect a silent drop and read the Java
  admission checks before debugging your own code.
- Do not extend or "improve" the wire format. A change needs a new protocol version, agreed with
  the maintainer, and a matching change in FrostWire.

## 2. Design rules that bite

1. **Sans-IO core.** The protocol crate never opens a socket, spawns a thread, or reads a clock or
   an RNG. Time comes in as an argument (a monotonic millisecond counter), randomness through a
   trait the caller supplies. Input is a datagram plus the time; output is datagrams to send plus
   the next deadline. This gives deterministic tests (two nodes, a lossy simulated link), one
   implementation for every runtime, and a thin JNI layer.
2. **No polling, and no timers while idle.** The Java version polls its own loopback HTTP server
   every 300 ms and wakes a retransmit timer every 500 ms with no sessions; measured on a phone
   that was about 1 s of CPU per 25 s of idle. Here a timer exists only while something awaits
   an acknowledgement, and the core reports its next deadline so the host sleeps until then.
3. **No loopback HTTP between an app and its own relay.** Embedders call the library directly.
4. **Never panic on input.** Every byte from the network is untrusted: decoders return errors,
   arithmetic on lengths is checked, sequence numbers compare as unsigned 32-bit with wrapping.
5. **Types carry the protocol.** Newtypes for CID, sequence, public key and transcript hash;
   enums with `TryFrom<u8>` for packet types; each wire struct has `encode` and a `decode` that
   rejects exactly what Java rejects (a drop is a typed error, never a panic).
6. **Memory and queues are bounded** by the limits in white paper Appendix A.2, because Java
   peers enforce them and drop anything larger.

## 3. Where logic lives

```
src/            the sans-IO core (codecs, auth, session state machine, mesh, services)
tests/          ALL tests, integration only; tests/common for the simulated network
spec/vectors/   test vectors generated from the Java implementation
fuzz/           cargo-fuzz workspace: one target per decoder, plus pipeline targets
benches/        Criterion
tools/          gates.sh, vector tooling
```

Later crates (a runtime transport, the JNI layer, a daemon) are separate workspace members that
depend on the core; the core never depends on them.

## 4. The gate (every commit, no exceptions)

`./tools/gates.sh`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` for the
workspace **and** the fuzz workspace, `cargo test`, and `cargo llvm-cov` with a line-coverage floor
of 90 that only ever goes up. Report real numbers, not "should pass".

## 5. Tests and fuzzing

- No `#[cfg(test)]` modules in `src/`; tests live in `tests/test_<topic>.rs`.
- Every decoder of untrusted bytes has a fuzz target asserting real invariants (decode then encode
  round-trips; never a panic; never an allocation beyond the documented limits). Add a pipeline
  target that feeds arbitrary datagrams into a whole session.
- Every crash becomes a named regression test plus a corpus entry. Never weaken a harness to make
  a finding go away.
- Simulation tests: two cores wired through an in-memory link with loss, duplication, reordering
  and rebinding; assert delivery, in-order semantics, the retransmission schedule and the limits.
- Interop tests (later): a Rust node and a Java node exchanging real messages in both directions.

## 6. Performance and devices

- Measure first. The hot paths are Ed25519 verification (every packet is signed), allocations per
  packet, and idle wake-ups. Benchmark codecs and verification with Criterion; keep buffers
  reusable.
- **Measure on a phone.** The worst Telluride bugs were invisible in tests and obvious on a
  device: a native engine's heap is not the Java heap (never size it from `memoryClass`), and a
  cache that stays empty after a "successful" run means a silently ignored failure. For idle cost,
  sample per-thread CPU over 60 s with `adb shell top -H -b -n 1 -p <pid>` twice and diff.
- The JNI crate is its own Cargo workspace: profile settings in a parent workspace do not apply to
  it, so set them in its own `Cargo.toml`.

## 7. Pipelines (what CI runs, and what you run locally)

Every pipeline lives in `.github/workflows` and writes its result to the run page
(`$GITHUB_STEP_SUMMARY`), so a reviewer sees numbers without opening logs.

| Pipeline | What it proves | Where to read it |
|---|---|---|
| `ci.yml` gates | fmt, clippy `-D warnings` (workspace and fuzz workspace), tests, doc tests, rustdoc with warnings as errors, every public item has a documented example, the Python helper tests | job status |
| `ci.yml` coverage | line coverage at or above the floor (90, a ratchet) | an HTML-rendered table on the run page (totals, then every file, lowest first) plus the full `llvm-cov` HTML report as an artifact |
| `ci.yml` portable | the tests pass on Linux arm64, macOS and Windows | job status |
| `fuzz.yml` | every fuzz target runs clean: 30 s each on pushes, 300 s nightly | a table of targets on the run page; crash inputs as artifacts |
| `bench.yml` | Criterion medians of codecs, signature verification and sessions | a medians table on the run page plus the Criterion HTML report as an artifact |
| `docs.yml` | rustdoc builds with private items and doc tests pass | the rustdoc artifact |
| `interop.yml` | the vectors in `spec/vectors` equal what the Java code produces today, and a Rust node and a Java node exchange real messages in both directions | job status, scenario results on the run page |

Locally, `./tools/gates.sh` runs the first group. The interop job checks FrostWire out at a pinned
ref (`FROSTWIRE_REF`); bump it deliberately when the Java protocol changes.

**Documentation is a compile-time rule.** `missing_docs` is denied, rustdoc warnings are errors,
and `tools/check_doc_examples.py` fails when a public function, method, struct, enum, trait or
type alias lacks a fenced example in its docs. Every item reads like a manual page: what it is,
when to use it, what it returns, its errors and panics, and a runnable example that `cargo test
--doc` compiles. Longer prose examples (cookbook style) are extracted and run as tests; see
`cookbook-as-test`.

**Compatibility is proved, not claimed.** Three layers, in order of strength: the vectors (bytes in,
bytes out, generated from Java), deterministic simulations (two Rust cores over a lossy link), and
end-to-end scenarios against a real Java node. A feature is not done until it passes all three.

## 8. Dependencies

Few, and each justified in `DEPENDENCIES.md` with its size delta. Allowed by default: an Ed25519
implementation (RFC 8032, so `ed25519-dalek` or equivalent), SHA-1 and SHA-2, a CSPRNG
(`getrandom`). No async runtime, `clap`, `thiserror` or `anyhow` in the core.

## 9. Commits and handoff

- Granular commits, one concern each; the subject says what changed; the body says why; end with
  the attribution lines the session was given.
- **Commit titles and changelog lines never name adult sites** (describe the kind or mechanism).
- `git add` explicit paths only, then check `git diff --cached --stat`.
- Never force-push, delete a remote branch, or create or move a release tag without asking.
- Fetch and rebase before a fast-forward merge; run the gates after the rebase.
- Parallel workers use git worktrees and branches named `ibrs-<topic>`; the lead merges them.
- When you learn something non-obvious (a silent drop, a wire quirk, a measurement), save it to
  the MentisDB `frostwire` chain as a lesson and add it here if it is a durable rule.
