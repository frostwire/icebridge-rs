# Function index, parameter types and the Spec property each function proves.
# Order follows src/kernels.rs. Regenerate verify/Proof.lean with genproof.py.
U32 = ('.i32', 'false'); USZ = ('.isize', 'false')
BODIES = {
  0: dict(tys='[.int .isize false, .int .isize false]', spec='declaredLengthOk', args=[('l', USZ), ('d', USZ)]),
  1: dict(tys='[.int .i32 false, .int .i32 false, .bool, .int .isize false]', spec='fragmentHeaderOk',
          args=[('i', U32), ('t', U32), ('last', 'bool'), ('c', USZ)]),
  2: dict(tys='[.int .isize false, .int .isize false]', spec='assembledFits', args=[('b', USZ), ('c', USZ)]),
  3: dict(tys='[.int .i32 false, .int .isize false]', spec='hasSequenceCapacity', args=[('n', U32), ('c', USZ)]),
  4: dict(tys='[.int .i32 false, .int .i32 false]', spec='isNextInOrder', args=[('r', U32), ('s', U32)]),
  5: dict(tys='[.int .i32 false, .int .i32 false]', spec='isBufferable', args=[('r', U32), ('s', U32)]),
  6: dict(tys='[.int .i32 false, .int .i32 false, .int .i32 false]', spec='ackVerdict',
          args=[('a', U32), ('h', U32), ('k', U32)]),
  7: dict(tys='[.int .isize false]', spec='retainedCost', args=[('l', USZ)]),
}
UNFOLD = 'Spec.u64Max'
TAIL = '''public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · have hAll : BodiesVerified Captured.program Spec.specs 0 Captured.program.bodies :=
      ⟨body0_verified, body1_verified, body2_verified, body3_verified, body4_verified,
        body5_verified, body6_verified, body7_verified, True.intro⟩
    intro defId body found
    have hSub := bodiesVerified_getElem hAll defId body found
    rw [Nat.zero_add] at hSub
    exact hSub
  · exact ⟨declaredLengthOk_proof, fragmentHeaderOk_proof, assembledFits_proof,
      hasSequenceCapacity_proof, isNextInOrder_proof, isBufferable_proof, ackVerdict_proof,
      retainedCost_proof⟩
'''
