# Formal verification

Part of this crate is machine-checked with [Anneal](https://github.com/google/anneal),
Google's verifier for Rust. Anneal compiles a crate with a pinned rustc and takes the
compiler's MIR, the low-level program rustc actually generates. It translates that MIR
into the Lean 4 proof assistant, then checks a Lean proof that the MIR meets a
specification. Lean's kernel checks the proof, which may use only Lean's three standard
axioms. Anneal writes a receipt that records the crate, the hash of the specification
and the verdict.

Anneal is an alpha. Its MIR semantics are experimental and it runs on x86-64 Linux only.
It handles only crates without dependencies that use integers and `bool`: no references,
slices, structs or heap. So the verified code is a small module with no dependencies,
`src/kernels.rs`, which holds the integer and boolean checks that rUDP applies to fields
read from the network. `wire/packet.rs`, `wire/fragment.rs` and `session.rs` call these
functions instead of computing the same expressions inline. Behaviour is unchanged, and
the Java implementation is still the reference.

## What is proven

The specification is `verify/Spec.lean`, the only file a reviewer has to read to know
what is claimed. For each function in `src/kernels.rs`, the checked claim covers every
value of every argument (every `u32`, `usize` and `bool`) and makes two promises:

- **Safety.** The function returns. It never panics, never hits undefined behaviour and
  never loops forever.
- **Exact result.** The result equals a formula over unbounded integers. So the check
  itself cannot be fooled by overflow or wrap-around, whatever the packet says.

| Function | Property (`verify/Spec.lean`) | What it says |
|---|---|---|
| `declared_length_ok` | `declaredLengthOk` (line 49) | at least the 22-byte header, payload ≤ 1152, and exactly the declared length |
| `fragment_header_ok` | `fragmentHeaderOk` (line 57) | `1 ≤ total ≤ 256`, `index < total`, `last` only on the final fragment, chunk 1..=1024 bytes |
| `assembled_fits` | `assembledFits` (line 66) | `bytes + chunk ≤ 256 KiB`, with no overflow for any `usize` |
| `has_sequence_capacity` | `hasSequenceCapacity` (line 73) | `count ≥ 1` sequence numbers from `next ≠ 0` fit in `u32` |
| `is_next_in_order` | `isNextInOrder` (line 80) | `sequence = received_through + 1`, never wrapping from `u32::MAX` |
| `is_bufferable` | `isBufferable` (line 88) | `received_through + 2 ≤ sequence ≤ received_through + 32`, never across the wrap from `u32::MAX` |
| `ack_verdict` | `ackVerdict` (line 96) | 0 when the ack is past what was sent, 1 when it is stale, 2 when it advances |
| `retained_cost` | `retainedCost` (line 102) | `2 * (86 + len)`, saturating at `u64::MAX` |

The checked claim is `Expected.claim`, Anneal's `CrateTheorem` for the captured crate
and `Spec.specs`. The proof is `verify/Proof.lean`.

## Finding (fixed)

`isBufferable` made one behaviour explicit. Out-of-order buffering counted distance
modulo 2^32, so with `received_through = u32::MAX - 1` a packet with sequence `1` was at
distance 3 and got buffered. `is_next_in_order` never advances past `u32::MAX`, so that
packet could never be delivered and would hold one of the 32 buffer slots until the
session ended.

`is_bufferable` now uses the rule delivery can honour: `sequence` is 2 to 32 past
`received_through` as plain integers, never across the wrap, so every bufferable
sequence is reachable by `is_next_in_order`. The Java node agrees: it compares
sequences unsigned, never accepts one past `0xFFFFFFFF` and has no reorder buffer, so
the wire behaviour is unchanged. `Node` already answered a sequence at or behind
`received_through` with a re-acknowledgement before it reached the buffer, so no peer
could trigger this through the node; the kernel now enforces it on its own.
`tests/test_kernels_sequence_wrap.rs` is the regression test.

## Running it

```
make verify
```

`make verify` installs `cargo-anneal` (pinned in the Makefile) and its toolchain, then
runs `cargo anneal verify --request verify/request.json`. It needs x86-64 Linux and
stops with a message elsewhere. CI runs the same command in
`.github/workflows/verify.yml` whenever `src/kernels.rs`, `verify/`, the Makefile or
that workflow changes. It uploads the receipt and the captured program as the
`anneal-verification` artifact. With caches warm, the step takes about 70 seconds.

## How the proof works and how to update it

`verify/Proof.lean` is generated. For each function, Anneal's symbolic executor turns
the MIR into a path tree: the branch conditions and the value each path returns. The
proof does three things:

1. It states that tree and checks it with `rfl`.
2. It rewrites every condition and result into integer arithmetic with one `simp` call.
   The lemmas at the top of the file relate Anneal's symbolic scalars to integers.
3. It closes what is left with `omega`.

Safety follows from the same trees: no path ends in a failed assertion.

After changing `src/kernels.rs`, keep the function order that `verify/gen/config.py`
lists and regenerate:

1. Run `make verify` once on Linux, or push and download the `anneal-verification`
   artifact. Copy `capture/Captured.lean` and `generated/Expected.lean` into a scratch
   directory, together with `verify/Spec.lean`.
2. Run `python3 verify/gen/mkprobe.py verify/gen/config.py > Probe.lean`. Then compile
   Captured, Spec, Expected and Probe with Lean 4.35.0, with the Anneal toolchain's
   `share/anneal/prebuilt/lib` on `LEAN_PATH`, and save the output as `trees.txt`.
3. Run `python3 verify/gen/genproof.py trees.txt verify/gen/Lemmas.lean
   verify/gen/Support.lean verify/gen/config.py verify/Proof.lean`.
4. Run `make verify`.

Anneal enforces some rules on these files:

- The specification may import only `Trusted.*`.
- The proof may import bundled `Anneal.*` modules and individual `Init.*` modules. It
  may not import the umbrella `Init` or `Init.Data.List.Lemmas`, which
  `Init.Data.BitVec.Lemmas` pulls in.
- `sorry` and extra axioms are rejected.

## Limits

- The checked program is the MIR that Anneal's pinned rustc (nightly-2026-05-31)
  produces for `src/kernels.rs` in a release build. The rest of the crate is not
  verified. The call sites are what links the two, and they are plain calls.
- Packet encoding and decoding, the session state machine, signatures and the
  services all use references, slices, structs and collections. Anneal's pointer-free
  profile cannot express them, so only the arithmetic they depend on was moved into
  the kernels.
- Anneal trusts its own MIR semantics, its Rust-to-Lean translation, rustc and Lean.
  See Anneal's threat model.
