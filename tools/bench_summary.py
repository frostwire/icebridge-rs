#!/usr/bin/env python3
"""Prints the median of every Criterion benchmark as a Markdown table.

Usage: bench_summary.py <target/criterion>

Reads `<group>/<bench>/new/estimates.json` files and prints name, median and unit, for the CI run
summary. Compare absolute medians between runs, not only Criterion's own "regressed" label.
"""
import json
import sys
from pathlib import Path


def unit(nanos):
    """Formats nanoseconds with a readable unit."""
    for factor, name in ((1e9, "s"), (1e6, "ms"), (1e3, "us")):
        if nanos >= factor:
            return f"{nanos / factor:.2f} {name}"
    return f"{nanos:.1f} ns"


def main(argv=None):
    """Entry point; returns the process exit status."""
    argv = sys.argv[1:] if argv is None else argv
    root = Path(argv[0] if argv else "target/criterion")
    rows = []
    for estimates in sorted(root.glob("**/new/estimates.json")):
        data = json.loads(estimates.read_text())
        name = "/".join(estimates.relative_to(root).parts[:-2])
        rows.append((name, data["median"]["point_estimate"]))
    print("### Criterion medians\n")
    if not rows:
        print("No benchmark results found.")
        return 0
    print("| Benchmark | Median |")
    print("|---|---:|")
    for name, median in rows:
        print(f"| `{name}` | {unit(median)} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
