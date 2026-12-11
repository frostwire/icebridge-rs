module
prelude
public import Trusted.MirSemantics

/-!
# What `src/kernels.rs` is proven to do

Each property below talks about the MIR that rustc produced for one function
of `src/kernels.rs` (release build, so integer arithmetic wraps). Function
indices follow the order of the functions in that file.

Arguments are arbitrary well-formed values of the Rust parameter types: every
`u32`, every `usize`, every `bool`. A property says that the function returns
(no panic, no undefined behaviour, no endless loop) and what value it returns,
as a mathematical integer or a truth value. The statements are over unbounded
integers, so they also rule out silent wrap-around in the checks themselves.
-/

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

/-- Function `i` of `p`, called with `args`, returns a value satisfying
`post`. -/
def Returns (p : Program) (i : Nat) (args : List Val) (post : Val → Prop) : Prop :=
  ∃ v : Val, Behavior (entryProgForBody p i) { args := args } (.returned ⟨v, ⟨[]⟩⟩) ∧ post v

/-- `v` is an integer of width `w` and signedness `s` whose value is `x`. -/
def IsInt (w : IntWidth) (s : Bool) (x : Int) (v : Val) : Prop :=
  ∃ b, v = .scalar ⟨w, s, b⟩ ∧ decodeScalar ⟨w, s, b⟩ = x

/-- `v` is a `bool` that is `true` exactly when `P` holds. -/
def IsBool (P : Prop) (v : Val) : Prop :=
  ∃ b, v = .bool b ∧ (b = true ↔ P)

/-- `b` is a well-formed bit pattern for an integer of width `w`. -/
def Canon (w : IntWidth) (b : BitVec 128) : Prop := truncateBits w b = b

/-- Value of a `u32` or `usize` argument with bits `b`. -/
noncomputable def U32 (b : BitVec 128) : Int := decodeScalar ⟨.i32, false, b⟩
noncomputable def Usize (b : BitVec 128) : Int := decodeScalar ⟨.isize, false, b⟩

def u64Max : Int := 18446744073709551615

/-- `declared_length_ok(len, declared)`: the datagram holds a 22-byte header
and exactly `declared` payload bytes, and `declared` is at most 1152. -/
def declaredLengthOk (p : Program) : Prop :=
  ∀ l d, Canon .isize l → Canon .isize d →
    Returns p 0 [.scalar ⟨.isize, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (IsBool (22 ≤ Usize l ∧ Usize d ≤ 1152 ∧ Usize l - 22 = Usize d))

/-- `fragment_header_ok(index, total, last, chunk_len)`: `1 ≤ total ≤ 256`,
`index < total`, `last` is set exactly on the final fragment and the chunk
holds 1 to 1024 bytes. -/
def fragmentHeaderOk (p : Program) : Prop :=
  ∀ i t (last : Bool) c, Canon .i32 i → Canon .i32 t → Canon .isize c →
    Returns p 1 [.scalar ⟨.i32, false, i⟩, .scalar ⟨.i32, false, t⟩, .bool last,
        .scalar ⟨.isize, false, c⟩]
      (IsBool (1 ≤ U32 t ∧ U32 t ≤ 256 ∧ U32 i < U32 t ∧ (last = true ↔ U32 i = U32 t - 1) ∧
        1 ≤ Usize c ∧ Usize c ≤ 1024))

/-- `assembled_fits(bytes, chunk_len)`: `bytes + chunk_len ≤ 256 KiB`,
computed without overflow for every `usize`. -/
def assembledFits (p : Program) : Prop :=
  ∀ b c, Canon .isize b → Canon .isize c →
    Returns p 2 [.scalar ⟨.isize, false, b⟩, .scalar ⟨.isize, false, c⟩]
      (IsBool (Usize b + Usize c ≤ 262144))

/-- `has_sequence_capacity(next, count)`: `count ≥ 1` sequence numbers
starting at `next ≠ 0` all fit in `u32` (no wrap back to 0). -/
def hasSequenceCapacity (p : Program) : Prop :=
  ∀ n c, Canon .i32 n → Canon .isize c →
    Returns p 3 [.scalar ⟨.i32, false, n⟩, .scalar ⟨.isize, false, c⟩]
      (IsBool (1 ≤ Usize c ∧ U32 n ≠ 0 ∧ U32 n + Usize c - 1 ≤ 4294967295))

/-- `is_next_in_order(received_through, sequence)`: `sequence` is
`received_through + 1`, never wrapping from `u32::MAX` to 0. -/
def isNextInOrder (p : Program) : Prop :=
  ∀ r s, Canon .i32 r → Canon .i32 s →
    Returns p 4 [.scalar ⟨.i32, false, r⟩, .scalar ⟨.i32, false, s⟩]
      (IsBool (U32 s = U32 r + 1))

/-- `is_bufferable(received_through, sequence)`: the distance from
`received_through` to `sequence`, counted modulo 2^32, is 2 to 32. -/
def isBufferable (p : Program) : Prop :=
  ∀ r s, Canon .i32 r → Canon .i32 s →
    Returns p 5 [.scalar ⟨.i32, false, r⟩, .scalar ⟨.i32, false, s⟩]
      (IsBool (2 ≤ (if U32 r ≤ U32 s then U32 s - U32 r else U32 s - U32 r + 4294967296) ∧
        (if U32 r ≤ U32 s then U32 s - U32 r else U32 s - U32 r + 4294967296) ≤ 32))

/-- `ack_verdict(ack_through, highest_sent, acked_through)`: 0 (invalid)
when the peer acknowledges more than was sent, 1 (stale) when it adds
nothing new, 2 (advance) otherwise. -/
def ackVerdict (p : Program) : Prop :=
  ∀ a h k, Canon .i32 a → Canon .i32 h → Canon .i32 k →
    Returns p 6 [.scalar ⟨.i32, false, a⟩, .scalar ⟨.i32, false, h⟩, .scalar ⟨.i32, false, k⟩]
      (IsInt .i8 false (if U32 h < U32 a then 0 else if U32 a ≤ U32 k then 1 else 2))

/-- `retained_cost(len)`: `2 * (86 + len)`, saturating at `u64::MAX`. -/
def retainedCost (p : Program) : Prop :=
  ∀ l, Canon .isize l →
    Returns p 7 [.scalar ⟨.isize, false, l⟩]
      (IsInt .i64 false (if 2 * (86 + Usize l) ≤ u64Max then 2 * (86 + Usize l) else u64Max))

def specs : Specs where
  safety := fun _ _ => True
  property := fun p =>
    declaredLengthOk p ∧ fragmentHeaderOk p ∧ assembledFits p ∧ hasSequenceCapacity p ∧
    isNextInOrder p ∧ isBufferable p ∧ ackVerdict p ∧ retainedCost p

end Spec

end
