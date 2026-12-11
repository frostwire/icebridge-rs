#!/usr/bin/env python3
"""Write Probe.lean, which prints the symbolic path tree of every function.

usage: mkprobe.py config.py > Probe.lean
Compile it next to the Captured.lean/Expected.lean of a `make verify` run
(target/anneal/artifacts) and save the output as trees.txt for genproof.py.
"""
import importlib.util, sys

spec = importlib.util.spec_from_file_location("cfg", sys.argv[1])
cfg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cfg)

def template(tys):
    out, i = [], 0
    for ty in tys.strip('[]').split(','):
        ty = ty.strip()
        if ty == '.bool':
            out.append(f'.bool (.var {i})')
        else:
            _, w, s = ty.split()
            out.append(f'.scalar (.var {i} {w} {s})')
        i += 1
    return '[' + ', '.join(out) + ']'

print('import Expected\nimport Anneal.MirSymExec.SymTree\n'
      'open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.MirSymExec '
      'Anneal.MirSymExecCall Anneal.MirSymExec.SymTree\n'
      'set_option pp.fieldNotation false')
for i, b in sorted(cfg.BODIES.items()):
    print(f'#print "BODY {i}"\nset_option maxRecDepth 1000000 in\nset_option maxHeartbeats 0 in\n'
          f'#reduce (proofs := false) (types := false) symProgExecTree '
          f'(entryProgForBody Captured.program {i}) [] 200\n'
          f'  (symProgEntry {i} Captured.body_{i} {template(b["tys"])})')
