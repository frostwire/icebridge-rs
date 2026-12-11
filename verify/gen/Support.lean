namespace Proof.Support

open Lemmas

/-- Symbolic argument template: argument `i` becomes symbolic variable `i`. -/
def tmplOf : Nat → List MirTy → List SymVal
  | _, [] => []
  | i, .bool :: ts => .bool (.var i) :: tmplOf (i + 1) ts
  | i, .int w s :: ts => .scalar (.var i w s) :: tmplOf (i + 1) ts
  | _, _ :: _ => []

/-- Every parameter is a `bool` or an integer. -/
def scalarTys : List MirTy → Bool
  | [] => true
  | .bool :: ts => scalarTys ts
  | .int _ _ :: ts => scalarTys ts
  | _ :: _ => false

theorem tmplOf_cover (env : SymEnv) : ∀ (tys : List MirTy) (i : Nat) (args : List Val),
    scalarTys tys = true → checkArgsMatch args tys = true →
    (∀ k, k < args.length → env (i + k) = args.getD k (.bool false)) →
    (tmplOf i tys).map (SymVal.eval env) = args
  | [], _, args, _, hC, _ => by rw [checkArgsMatch_nil_iff.mp hC]; rfl
  | ty :: tys, i, args, hS, hC, hE => by
    let ⟨v, rest, hArgs, hV, hR⟩ := checkArgsMatch_cons_iff.mp hC
    subst hArgs
    have hE0 : env i = v := hE 0 (Nat.zero_lt_succ _)
    have hErest : ∀ k, k < rest.length → env (i + 1 + k) = rest.getD k (.bool false) := by
      intro k hk
      have := hE (k + 1) (Nat.succ_lt_succ hk)
      rw [Nat.add_assoc, Nat.add_comm 1 k]; exact this
    cases ty with
    | bool =>
      let ⟨b, hb⟩ := checkVal_bool_iff.mp hV
      subst hb
      show SymVal.eval env (.bool (.var i)) :: (tmplOf (i + 1) tys).map (SymVal.eval env) = _
      rw [tmplOf_cover env tys (i + 1) rest hS hR hErest]
      simp only [SymVal.eval, SymBool.eval, hE0]
    | int w s =>
      let ⟨bits, hb, ht⟩ := checkVal_int_iff.mp hV
      subst hb
      show SymVal.eval env (.scalar (.var i w s)) :: (tmplOf (i + 1) tys).map (SymVal.eval env) = _
      rw [tmplOf_cover env tys (i + 1) rest hS hR hErest]
      simp only [SymVal.eval, SymScalar.eval, hE0, truncateBitsComp_eq, ht]
    | _ => cases hS

theorem cover_of_tys {body : Body} {tys : List MirTy}
    (hTys : (body.locals.drop 1).take body.argumentCount = tys) (hS : scalarTys tys = true) :
    ∀ args : List Val, ValidEntryArgs body args →
      ∃ env : SymEnv, (tmplOf 0 tys).map (SymVal.eval env) = args := by
  intro args hV
  refine ⟨fun j => args.getD j (.bool false), tmplOf_cover _ tys 0 args hS ?_ ?_⟩
  · unfold ValidEntryArgs at hV; rw [hTys] at hV; exact hV
  · intro k _; rw [Nat.zero_add]

/-- A path tree with no side conditions, guards or call cuts. -/
def treeClean : SymPathTree → Bool
  | .ret _ conds => conds.isEmpty
  | .splitBool _ f t => treeClean f && treeClean t
  | .splitScalar _ _ m n => treeClean m && treeClean n
  | .assertGuard _ _ _ => false
  | .callCut _ _ _ _ => false

theorem holds_of_clean {p : Program} {env : SymEnv} :
    ∀ t : SymPathTree, treeClean t = true → SymTreeHolds p env (fun _ => True) t
  | .ret v conds, h => by
    cases conds with
    | nil => exact ⟨rfl, trivial⟩
    | cons _ _ => cases h
  | .splitBool c f t, h => by
    simp only [treeClean, Bool.and_eq_true] at h
    exact ⟨fun _ => holds_of_clean f h.1, fun _ => holds_of_clean t h.2⟩
  | .splitScalar d b m n, h => by
    simp only [treeClean, Bool.and_eq_true] at h
    exact ⟨fun _ => holds_of_clean m h.1, fun _ => holds_of_clean n h.2⟩
  | .assertGuard _ _ _, h => by cases h
  | .callCut _ _ _ _, h => by cases h

/-- Safety from a clean symbolic execution: every well-typed call of the body
returns without undefined behaviour, panic or divergence. -/
theorem bodyVerified_of_clean {p : Program} {defId : DefId} {body : Body} {fuel : Nat}
    {argsT : List SymVal} {pre : List Val → Prop}
    (hBody : Trusted.MirSemantics.getElem? p.bodies defId = some body)
    (hAdm : BodyStaticAdmitted p body = true)
    (hClean : (symProgExecTree (entryProgForBody p defId) [] fuel
      (symProgEntry defId body argsT)).map treeClean = some true)
    (hCover : ∀ args : List Val, ValidEntryArgs body args →
      ∃ env : SymEnv, argsT.map (SymVal.eval env) = args) :
    BodyVerified p defId body pre := by
  cases hT : symProgExecTree (entryProgForBody p defId) [] fuel (symProgEntry defId body argsT) with
  | none => rw [hT] at hClean; cases hClean
  | some t =>
    rw [hT] at hClean
    have hc : treeClean t = true := Option.some.inj hClean
    exact bodyVerified_of_symProgExecTree hBody hAdm hT (fun args hV _ =>
      let ⟨env, hMap⟩ := hCover args hV
      ⟨env, hMap, holds_of_clean t hc⟩)

theorem checkArgs_cons (v : Val) (rest : List Val) (ty : MirTy) (tys : List MirTy) :
    checkArgsMatch (v :: rest) (ty :: tys) = (checkVal v ty && checkArgsMatch rest tys) := rfl
theorem checkArgs_nil : checkArgsMatch [] [] = true := rfl
theorem checkVal_bool (b : Bool) : checkVal (.bool b) .bool = true :=
  checkVal_bool_iff.mpr ⟨b, rfl⟩
theorem checkVal_int {w : IntWidth} {s : Bool} {b : BitVec 128} (h : truncateBits w b = b) :
    checkVal (.scalar ⟨w, s, b⟩) (.int w s) = true :=
  checkVal_int_iff.mpr ⟨b, rfl, h⟩

/-- Functional result from a symbolic path tree. -/
theorem returns_of_tree {p : Program} {i : Nat} {body : Body} {tys : List MirTy}
    {t : SymPathTree} {post : Val → Prop} {args : List Val}
    (hBody : Trusted.MirSemantics.getElem? p.bodies i = some body)
    (hAdm : BodyStaticAdmitted p body = true)
    (hTys : (body.locals.drop 1).take body.argumentCount = tys)
    (hS : scalarTys tys = true)
    (hTree : symProgExecTree (entryProgForBody p i) [] 200
      (symProgEntry i body (tmplOf 0 tys)) = some t)
    (hV : checkArgsMatch args tys = true)
    (hHolds : ∀ env : SymEnv, (∀ k, k < args.length → env k = args.getD k (.bool false)) →
      SymTreeHolds (entryProgForBody p i) env post t) :
    Spec.Returns p i args post := by
  let env : SymEnv := fun j => args.getD j (.bool false)
  have hEnv : ∀ k, k < args.length → env k = args.getD k (.bool false) := fun _ _ => rfl
  have hMap := tmplOf_cover env tys 0 args hS hV (fun k _ => by rw [Nat.zero_add])
  have hArgs : ValidEntryArgs body ((tmplOf 0 tys).map (SymVal.eval env)) := by
    rw [hMap]; unfold ValidEntryArgs; rw [hTys]; exact hV
  have hRes := (symProgExecTree_entry_behavior hBody hAdm env hArgs hTree (hHolds env hEnv)).2.2.2
  rw [hMap] at hRes
  exact hRes

theorem returns_mono {p : Program} {i : Nat} {args : List Val} {post post' : Val → Prop}
    (h : Spec.Returns p i args post) (hm : ∀ v, post v → post' v) : Spec.Returns p i args post' :=
  let ⟨v, hb, hp⟩ := h; ⟨v, hb, hm v hp⟩

end Proof.Support
