import Expected
import Anneal.MirSymExec.SymTree
import Anneal.MirWp.Reflection
import Anneal.MirWp.Scalars
import Anneal.MirTotal.Ops
open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.MirSymExec Anneal.MirTotal

namespace Lemmas

theorem intEmod_eq (x n : Int) : intEmod x n = x % n := by
  cases x <;> cases n <;> rfl

theorem toNat_trunc_encode (w : IntWidth) (x : Int) :
    ((truncateBits w (bvOfInt 128 x)).toNat : Int) = x % (intWidthModulus w : Int) := by
  rw [toNat_truncateBits]
  unfold bvOfInt
  rw [BitVec.toNat_ofNat, intEmod_eq]
  have hp : Int.ofNat (Nat.pow 2 128) = 340282366920938463463374607431768211456 := rfl
  have hp2 : (2:Nat) ^ 128 = 340282366920938463463374607431768211456 := rfl
  rw [hp, hp2]
  have natMod : ∀ a b : Nat, Nat.mod a b = a % b := fun _ _ => rfl
  cases w <;> simp only [intWidthModulus, natMod,
    show Nat.pow 2 8 = 256 from rfl, show Nat.pow 2 16 = 65536 from rfl,
    show Nat.pow 2 32 = 4294967296 from rfl, show Nat.pow 2 64 = 18446744073709551616 from rfl,
    show Nat.pow 2 128 = 340282366920938463463374607431768211456 from rfl] <;> omega

def modulus : IntWidth → Int
  | .i8 => 256
  | .i16 => 65536
  | .i32 => 4294967296
  | .i64 | .isize => 18446744073709551616
  | .i128 => 340282366920938463463374607431768211456

/-- `x` is representable in a Rust integer of width `w` and signedness `s`. -/
def InRange (w : IntWidth) : Bool → Int → Prop
  | true, x => -(modulus w / 2) ≤ x ∧ x < modulus w / 2
  | false, x => 0 ≤ x ∧ x < modulus w

theorem modulus_eq (w : IntWidth) : (intWidthModulus w : Int) = modulus w := by
  cases w <;> rfl
theorem halfModulus_eq (w : IntWidth) : (intWidthHalfModulus w : Int) = modulus w / 2 := by
  cases w <;> rfl

theorem decode_encode {w : IntWidth} {s : Bool} {x : Int} (h : InRange w s x) :
    decodeScalar ⟨w, s, truncateBits w (bvOfInt 128 x)⟩ = x := by
  have hT := toNat_trunc_encode w x
  rw [modulus_eq] at hT
  have hM := modulus_eq w
  have hH := halfModulus_eq w
  have hpos : 0 < modulus w := by cases w <;> decide
  have hev : modulus w / 2 * 2 = modulus w := by cases w <;> decide
  cases s with
  | false =>
    simp only [InRange] at h
    have hm : x % modulus w = x := Int.emod_eq_of_lt h.1 h.2
    rw [decodeScalar_unsigned_of_lt (by omega)]
    simp only [Int.ofNat_eq_natCast]; omega
  | true =>
    simp only [InRange] at h
    cases Int.lt_or_le x 0 with
    | inr hx =>
      have hm : x % modulus w = x := Int.emod_eq_of_lt hx (by omega)
      rw [decodeScalar_signed_of_lt_half (by omega)]
      simp only [Int.ofNat_eq_natCast]; omega
    | inl hx =>
      have hm : x % modulus w = x + modulus w := by
        rw [← Int.add_emod_right]; exact Int.emod_eq_of_lt (by omega) (by omega)
      rw [decodeScalar_signed_of_ge_half (by omega) (by omega)]
      rw [Int.negSucc_eq]; omega

/-- Every decoded scalar is in range of its own type. -/
theorem decode_inRange (w : IntWidth) (s : Bool) (b : BitVec 128) :
    InRange w s (decodeScalar ⟨w, s, b⟩) := by
  have hM := modulus_eq w
  have hH := halfModulus_eq w
  have hpos : 0 < modulus w := by cases w <;> decide
  have hev : modulus w / 2 * 2 = modulus w := by cases w <;> decide
  have hlt : (truncateBits w b).toNat < intWidthModulus w := by
    rw [toNat_truncateBits]; exact Nat.mod_lt _ (intWidth_modulus_pos w)
  have hd : decodeScalar ⟨w, s, b⟩ = decodeScalar ⟨w, s, truncateBits w b⟩ := by
    unfold decodeScalar; dsimp only; rw [truncateBits_idem]
  rw [hd]
  cases s with
  | false =>
    rw [decodeScalar_unsigned_of_lt hlt]
    simp only [InRange, Int.ofNat_eq_natCast]; omega
  | true =>
    cases Nat.lt_or_ge (truncateBits w b).toNat (intWidthHalfModulus w) with
    | inl h =>
      rw [decodeScalar_signed_of_lt_half h]
      simp only [InRange, Int.ofNat_eq_natCast]; omega
    | inr h =>
      rw [decodeScalar_signed_of_ge_half h hlt]
      simp only [InRange, Int.negSucc_eq]; omega

noncomputable abbrev D (env : SymEnv) (e : SymScalar) : Int := decodeScalar (e.eval env)

theorem eval_eta {env : SymEnv} {e : SymScalar} (h : e.wf = true) :
    e.eval env = ⟨e.width, e.signed, (e.eval env).bits⟩ := by
  have ⟨hw, hs, _⟩ := symScalar_eval_meta env e h
  cases hE : e.eval env with
  | mk w s b => rw [hE] at hw hs; dsimp only at hw hs ⊢; rw [hw, hs]

theorem D_inRange (env : SymEnv) {e : SymScalar} (h : e.wf = true) :
    InRange e.width e.signed (D env e) := by
  unfold D; rw [eval_eta h]; exact decode_inRange _ _ _

private theorem widthSign_ok (w : IntWidth) (s : Bool) :
    (intWidthBeqComp w w && boolBeqComp s s) = true := by
  cases w <;> cases s <;> rfl

section Cmp
variable {env : SymEnv} {l r : SymScalar}
  (hl : l.wf = true) (hr : r.wf = true) (hw : r.width = l.width) (hs : r.signed = l.signed)
include hl hr hw hs

private theorem cmp_core (op : BinOp) (_hShift : binOpIsShiftComp op = false) :
    SymBool.eval env (.cmp op l r) =
      (match evalBinOpComp op (.scalar ⟨l.width, l.signed, (l.eval env).bits⟩)
          (.scalar ⟨l.width, l.signed, (r.eval env).bits⟩) with
        | .ok (.bool b) => b
        | _ => false) := by
  have e1 := eval_eta (env := env) hl
  have e2 := eval_eta (env := env) hr
  rw [hw, hs] at e2
  simp only [SymBool.eval]; rw [e1, e2]; rfl

theorem cmp_lt : SymBool.eval env (.cmp .lt l r) = decide (D env l < D env r) := by
  rw [cmp_core hl hr hw hs .lt rfl]
  simp only [evalBinOpComp, binOpIsShiftComp, widthSign_ok]
  rw [decodeScalarComp_eq, decodeScalarComp_eq, intBltComp_eq_dec, D, D, eval_eta hl, eval_eta hr, hw, hs]
  rfl
theorem cmp_le : SymBool.eval env (.cmp .le l r) = decide (D env l ≤ D env r) := by
  rw [cmp_core hl hr hw hs .le rfl]
  simp only [evalBinOpComp, binOpIsShiftComp, widthSign_ok]
  rw [decodeScalarComp_eq, decodeScalarComp_eq, intBleComp_eq_dec, D, D, eval_eta hl, eval_eta hr, hw, hs]
  rfl
theorem cmp_gt : SymBool.eval env (.cmp .gt l r) = decide (D env r < D env l) := by
  rw [cmp_core hl hr hw hs .gt rfl]
  simp only [evalBinOpComp, binOpIsShiftComp, widthSign_ok]
  rw [decodeScalarComp_eq, decodeScalarComp_eq, intBltComp_eq_dec, D, D, eval_eta hl, eval_eta hr, hw, hs]
  rfl
theorem cmp_ge : SymBool.eval env (.cmp .ge l r) = decide (D env r ≤ D env l) := by
  rw [cmp_core hl hr hw hs .ge rfl]
  simp only [evalBinOpComp, binOpIsShiftComp, widthSign_ok]
  rw [decodeScalarComp_eq, decodeScalarComp_eq, intBleComp_eq_dec, D, D, eval_eta hl, eval_eta hr, hw, hs]
  rfl
theorem cmp_eq : SymBool.eval env (.cmp .eq l r) = decide (D env l = D env r) := by
  rw [cmp_core hl hr hw hs .eq rfl]
  simp only [evalBinOpComp, binOpIsShiftComp, widthSign_ok]
  rw [decodeScalarComp_eq, decodeScalarComp_eq, intBeqComp_eq_beq, D, D, eval_eta hl, eval_eta hr, hw, hs]
  rfl
theorem cmp_ne : SymBool.eval env (.cmp .ne l r) = !decide (D env l = D env r) := by
  rw [cmp_core hl hr hw hs .ne rfl]
  simp only [evalBinOpComp, binOpIsShiftComp, widthSign_ok]
  rw [decodeScalarComp_eq, decodeScalarComp_eq, intBeqComp_eq_beq, D, D, eval_eta hl, eval_eta hr, hw, hs]
  rfl
end Cmp

section Arith
variable {env : SymEnv} {l r : SymScalar}
  (hl : l.wf = true) (hr : r.wf = true) (hw : r.width = l.width) (hs : r.signed = l.signed)
include hl hr hw hs

private theorem split_eval :
    ∃ bl br, l.eval env = ⟨l.width, l.signed, bl⟩ ∧ r.eval env = ⟨l.width, l.signed, br⟩ := by
  have e2 := eval_eta (env := env) hr
  rw [hw, hs] at e2
  exact ⟨_, _, eval_eta hl, e2⟩

theorem D_add (h : InRange l.width l.signed (D env l + D env r)) :
    D env (.binOp .add l r) = D env l + D env r := by
  let ⟨bl, br, h1, h2⟩ := split_eval (env := env) hl hr hw hs
  unfold D at h ⊢
  show decodeScalar (match evalBinOpComp .add (.scalar (l.eval env)) (.scalar (r.eval env)) with
    | .ok (.scalar sv) => sv | _ => ⟨l.width, l.signed, BitVec.ofNat 128 0⟩) = _
  rw [h1, h2] at h ⊢
  rw [evalBinOpComp_eq, evalBinOp_add_eq]
  exact decode_encode h

theorem D_sub (h : InRange l.width l.signed (D env l - D env r)) :
    D env (.binOp .sub l r) = D env l - D env r := by
  let ⟨bl, br, h1, h2⟩ := split_eval (env := env) hl hr hw hs
  unfold D at h ⊢
  show decodeScalar (match evalBinOpComp .sub (.scalar (l.eval env)) (.scalar (r.eval env)) with
    | .ok (.scalar sv) => sv | _ => ⟨l.width, l.signed, BitVec.ofNat 128 0⟩) = _
  rw [h1, h2] at h ⊢
  rw [evalBinOpComp_eq, evalBinOp_sub_eq]
  exact decode_encode h

theorem D_mul (h : InRange l.width l.signed (D env l * D env r)) :
    D env (.binOp .mul l r) = D env l * D env r := by
  let ⟨bl, br, h1, h2⟩ := split_eval (env := env) hl hr hw hs
  unfold D at h ⊢
  show decodeScalar (match evalBinOpComp .mul (.scalar (l.eval env)) (.scalar (r.eval env)) with
    | .ok (.scalar sv) => sv | _ => ⟨l.width, l.signed, BitVec.ofNat 128 0⟩) = _
  rw [h1, h2] at h ⊢
  rw [evalBinOpComp_eq, evalBinOp_mul_eq]
  exact decode_encode h
end Arith

theorem ofNat_toNat_self (x : BitVec 128) : BitVec.ofNat 128 x.toNat = x :=
  BitVec.eq_of_toNat_eq (by rw [BitVec.toNat_ofNat]; exact Nat.mod_eq_of_lt x.isLt)

theorem D_cast {env : SymEnv} {e : SymScalar} (w : IntWidth) (s : Bool)
    (h : InRange w s (D env e)) : D env (.cast w s e) = D env e := by
  unfold D at h ⊢
  show decodeScalar (match evalIntToIntCastComp (.scalar (e.eval env)) (.int w s) with
    | .ok (.scalar sv') => sv' | _ => ⟨w, s, BitVec.ofNat 128 0⟩) = _
  rw [evalIntToIntCastComp_eq]
  cases hE : e.eval env with
  | mk we se be =>
    rw [hE] at h
    cases se with
    | true =>
      show decodeScalar ⟨w, s, truncateBits w (BitVec.ofNat 128 (bvOfInt 128 (decodeScalar ⟨we, true, be⟩)).toNat)⟩ = _
      rw [ofNat_toNat_self]
      exact decode_encode h
    | false =>
      show decodeScalar ⟨w, s, truncateBits w (BitVec.ofNat 128 (truncateBits we be).toNat)⟩ = _
      have hd : decodeScalar ⟨we, false, be⟩ = ((truncateBits we be).toNat : Int) := rfl
      have hb : BitVec.ofNat 128 (truncateBits we be).toNat = bvOfInt 128 ((truncateBits we be).toNat : Int) := by
        unfold bvOfInt; rw [intEmod_eq]
        apply congrArg
        have hp : Int.ofNat (Nat.pow 2 128) = 340282366920938463463374607431768211456 := rfl
        rw [hp]
        have := (truncateBits we be).isLt
        have hp2 : (2:Nat) ^ 128 = 340282366920938463463374607431768211456 := rfl
        rw [hp2] at this
        omega
      rw [hb, ← hd]
      exact decode_encode h

/-- Decode a concrete literal. -/
theorem D_lit {env : SymEnv} (sv : ScalarVal) :
    D env (.lit sv) = decodeScalarComp ⟨sv.width, sv.signed, truncateBitsComp sv.width sv.bits⟩ := by
  unfold D; rw [decodeScalarComp_eq]; rfl

theorem width_of_beq {a b : IntWidth} (h : intWidthBeqComp a b = true) : a = b := by
  revert h; cases a <;> cases b <;> intro h <;> first | rfl | cases h
theorem sign_of_beq {a b : Bool} (h : boolBeqComp a b = true) : a = b := by
  revert h; cases a <;> cases b <;> intro h <;> first | rfl | cases h

/-- Side condition for the simp-friendly lemmas: both operands well formed
and of the same Rust type. -/
noncomputable def SameTy (l r : SymScalar) : Bool :=
  l.wf && r.wf && intWidthBeqComp r.width l.width && boolBeqComp r.signed l.signed

theorem sameTy_parts {l r : SymScalar} (h : SameTy l r = true) :
    l.wf = true ∧ r.wf = true ∧ r.width = l.width ∧ r.signed = l.signed := by
  simp only [SameTy, Bool.and_eq_true] at h
  exact ⟨h.1.1.1, h.1.1.2, width_of_beq h.1.2, sign_of_beq h.2⟩

section S
variable {env : SymEnv} {l r : SymScalar}
theorem s_lt (h : SameTy l r = true) : SymBool.eval env (.cmp .lt l r) = decide (D env l < D env r) :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; cmp_lt a b c d
theorem s_le (h : SameTy l r = true) : SymBool.eval env (.cmp .le l r) = decide (D env l ≤ D env r) :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; cmp_le a b c d
theorem s_gt (h : SameTy l r = true) : SymBool.eval env (.cmp .gt l r) = decide (D env r < D env l) :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; cmp_gt a b c d
theorem s_ge (h : SameTy l r = true) : SymBool.eval env (.cmp .ge l r) = decide (D env r ≤ D env l) :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; cmp_ge a b c d
theorem s_eq (h : SameTy l r = true) : SymBool.eval env (.cmp .eq l r) = decide (D env l = D env r) :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; cmp_eq a b c d
theorem s_ne (h : SameTy l r = true) : SymBool.eval env (.cmp .ne l r) = !decide (D env l = D env r) :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; cmp_ne a b c d
theorem s_add (h : SameTy l r = true) (hr : InRange l.width l.signed (D env l + D env r)) :
    D env (.binOp .add l r) = D env l + D env r :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; D_add a b c d hr
theorem s_sub (h : SameTy l r = true) (hr : InRange l.width l.signed (D env l - D env r)) :
    D env (.binOp .sub l r) = D env l - D env r :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; D_sub a b c d hr
theorem s_mul (h : SameTy l r = true) (hr : InRange l.width l.signed (D env l * D env r)) :
    D env (.binOp .mul l r) = D env l * D env r :=
  let ⟨a, b, c, d⟩ := sameTy_parts h; D_mul a b c d hr
end S

/-- A leaf returning a symbolic scalar expression returns its decoded value. -/
theorem leaf_expr {env : SymEnv} {e : SymScalar} {w : IntWidth} {s : Bool} {X : Int}
    (h : e.wf = true) (hw : e.width = w) (hs : e.signed = s) (hX : D env e = X) :
    ∃ b, SymVal.eval env (.scalar e) = .scalar ⟨w, s, b⟩ ∧ decodeScalar ⟨w, s, b⟩ = X := by
  refine ⟨(e.eval env).bits, ?_, ?_⟩
  · show Val.scalar (e.eval env) = _
    rw [eval_eta h, hw, hs]
  · rw [← hw, ← hs, ← hX]; unfold D; rw [← eval_eta h]

/-- A leaf returning a concrete scalar returns its decoded value. -/
theorem leaf_conc {env : SymEnv} {w : IntWidth} {s : Bool} {b : BitVec 128} {X : Int}
    (hX : decodeScalarComp ⟨w, s, b⟩ = X) :
    ∃ b', SymVal.eval env (.conc (.scalar ⟨w, s, b⟩)) = .scalar ⟨w, s, b'⟩ ∧ decodeScalar ⟨w, s, b'⟩ = X :=
  ⟨b, rfl, by rw [← decodeScalarComp_eq]; exact hX⟩

theorem condsHold_nil (env : SymEnv) : Anneal.MirSymExecCall.condsHold env [] = true := rfl

/-! ### Spec-shaped postconditions -/

noncomputable def HasTy (e : SymScalar) (w : IntWidth) (s : Bool) : Bool :=
  e.wf && intWidthBeqComp e.width w && boolBeqComp e.signed s

theorem isInt_expr {env : SymEnv} {e : SymScalar} {w : IntWidth} {s : Bool} {x : Int}
    (h : HasTy e w s = true) : Spec.IsInt w s x (SymVal.eval env (.scalar e)) ↔ D env e = x := by
  simp only [HasTy, Bool.and_eq_true] at h
  have hw := width_of_beq h.1.2
  have hs := sign_of_beq h.2
  constructor
  · intro ⟨b, hv, hd⟩
    have he : e.eval env = ⟨w, s, b⟩ := Val.scalar.inj hv
    unfold D; rw [he]; exact hd
  · intro hd; exact leaf_expr h.1.1 hw hs hd

theorem isInt_conc {env : SymEnv} {w : IntWidth} {s : Bool} {b : BitVec 128} {x : Int}
    (h : (SymScalar.lit ⟨w, s, b⟩).wf = true) :
    Spec.IsInt w s x (SymVal.eval env (.conc (.scalar ⟨w, s, b⟩))) ↔ D env (.lit ⟨w, s, b⟩) = x := by
  constructor
  · intro ⟨b', hv, hd⟩
    have hb : b = b' := by
      have h1 : (⟨w, s, b⟩ : ScalarVal) = ⟨w, s, b'⟩ := Val.scalar.inj hv
      injection h1
    subst hb; unfold D; rw [symScalar_lit_eval h]; exact hd
  · intro hd; refine ⟨b, rfl, ?_⟩; unfold D at hd; rw [symScalar_lit_eval h] at hd; exact hd

theorem isBool_sym {env : SymEnv} {c : SymBool} {P : Prop} :
    Spec.IsBool P (SymVal.eval env (.bool c)) ↔ (SymBool.eval env c = true ↔ P) := by
  constructor
  · intro ⟨b, hv, hb⟩; have : SymBool.eval env c = b := Val.bool.inj hv
    rw [this]; exact hb
  · intro h; exact ⟨_, rfl, h⟩

theorem isBool_conc {env : SymEnv} {c : Bool} {P : Prop} :
    Spec.IsBool P (SymVal.eval env (.conc (.bool c))) ↔ (c = true ↔ P) := by
  constructor
  · intro ⟨b, hv, hb⟩; have : c = b := Val.bool.inj hv
    rw [this]; exact hb
  · intro h; exact ⟨_, rfl, h⟩

theorem D_var {env : SymEnv} {j : Nat} {w : IntWidth} {s : Bool} {b : BitVec 128}
    (he : env j = .scalar ⟨w, s, b⟩) (ht : truncateBits w b = b) :
    D env (.var j w s) = decodeScalar ⟨w, s, b⟩ := by
  unfold D; simp only [SymScalar.eval, he, truncateBitsComp_eq, ht]

theorem b_ne (env : SymEnv) (l r : SymBool) :
    SymBool.eval env (.bin .ne l r) = !(boolBeqComp (SymBool.eval env l) (SymBool.eval env r)) := rfl
theorem b_eq (env : SymEnv) (l r : SymBool) :
    SymBool.eval env (.bin .eq l r) = boolBeqComp (SymBool.eval env l) (SymBool.eval env r) := rfl
theorem b_and (env : SymEnv) (l r : SymBool) :
    SymBool.eval env (.bin .bitAnd l r) = (SymBool.eval env l && SymBool.eval env r) := rfl
theorem b_or (env : SymEnv) (l r : SymBool) :
    SymBool.eval env (.bin .bitOr l r) = (SymBool.eval env l || SymBool.eval env r) := rfl
theorem b_not (env : SymEnv) (a : SymBool) :
    SymBool.eval env (.not a) = !(SymBool.eval env a) := rfl
theorem boolBeq_true (b : Bool) : boolBeqComp true b = b := by cases b <;> rfl
theorem boolBeq_false (b : Bool) : boolBeqComp false b = !b := by cases b <;> rfl
theorem boolBeq_true' (b : Bool) : boolBeqComp b true = b := by cases b <;> rfl
theorem boolBeq_false' (b : Bool) : boolBeqComp b false = !b := by cases b <;> rfl

end Lemmas
