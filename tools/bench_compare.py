#!/usr/bin/env python3
"""Compares Criterion medians with a committed baseline and flags regressions.

Usage:
  bench_compare.py <target/criterion> [--baseline benches/baseline.json]   compare, print a table
  bench_compare.py <target/criterion> --write [--baseline FILE]            record the medians

The baseline holds the median of every benchmark in nanoseconds, taken from a CI run (shared
runners are noisy, so refresh it from a CI artifact, not from a laptop). A benchmark is flagged when
its median is more than 30 % above the baseline (more than 60 % for benchmarks under 50 ns, which
jitter more). A flag is a GitHub warning annotation and a mark in the table; the script always
exits 0, so noise cannot block a merge, but the warning shows on the run page.
"""
import json
import sys
from pathlib import Path

DEFAULT_BASELINE = Path("benches/baseline.json")
THRESHOLD = 1.30
THRESHOLD_FAST = 1.60
FAST_NANOS = 50.0


def read_medians(root):
    """Returns {benchmark name: median in ns} from Criterion's `new/estimates.json` files."""
    medians = {}
    for estimates in sorted(Path(root).glob("**/new/estimates.json")):
        data = json.loads(estimates.read_text())
        name = "/".join(estimates.relative_to(root).parts[:-2])
        medians[name] = data["median"]["point_estimate"]
    return medians


def regressions(current, baseline):
    """Returns [(name, baseline ns, current ns, ratio)] of benchmarks over their threshold."""
    flagged = []
    for name, now in sorted(current.items()):
        before = baseline.get(name)
        if not before:
            continue
        ratio = now / before
        limit = THRESHOLD_FAST if before < FAST_NANOS else THRESHOLD
        if ratio > limit:
            flagged.append((name, before, now, ratio))
    return flagged


def render(current, baseline):
    """Returns the Markdown table and the list of GitHub annotations."""
    lines = ["### Benchmarks against the baseline\n", "| Benchmark | Baseline | Now | Change |", "|---|---:|---:|---:|"]
    flagged = {name for name, *_ in regressions(current, baseline)}
    notes = []
    for name, now in sorted(current.items()):
        before = baseline.get(name)
        if before:
            change = f"{(now / before - 1) * 100:+.1f} %" + (" **regressed**" if name in flagged else "")
            lines.append(f"| `{name}` | {before:.1f} ns | {now:.1f} ns | {change} |")
        else:
            lines.append(f"| `{name}` | (new) | {now:.1f} ns | |")
    for name, before, now, ratio in regressions(current, baseline):
        notes.append(f"::warning title=Benchmark regression::{name} went from {before:.1f} ns to {now:.1f} ns ({(ratio - 1) * 100:+.0f} %)")
    return "\n".join(lines), notes


def main(argv=None):
    """Entry point; returns the process exit status (always 0 for a comparison)."""
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return 2
    root = argv[0]
    baseline_path = Path(argv[argv.index("--baseline") + 1]) if "--baseline" in argv else DEFAULT_BASELINE
    current = read_medians(root)
    if "--write" in argv:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps({k: round(v, 3) for k, v in sorted(current.items())}, indent=2) + "\n")
        print(f"wrote {len(current)} medians to {baseline_path}")
        return 0
    if not baseline_path.exists():
        print(f"No baseline at {baseline_path}; run with --write from a CI artifact to create one.")
        return 0
    table, notes = render(current, json.loads(baseline_path.read_text()))
    print(table)
    for note in notes:
        print(note)
    return 0


if __name__ == "__main__":
    sys.exit(main())
