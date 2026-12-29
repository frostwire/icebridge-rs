#!/usr/bin/env python3
"""Renders a `cargo llvm-cov --json` report as Markdown/HTML tables for a CI run summary.

Usage: coverage_summary.py <title> <llvm-cov.json> [--fail-under-line PERCENT] [--worst N]

Prints the totals (lines, functions, regions), then one row per source file, lowest line coverage
first (`--worst N` limits the rows). CI appends the output to $GITHUB_STEP_SUMMARY, where the tables
render as HTML on the run page. With --fail-under-line the exit status is 1 when total line
coverage is below PERCENT, or when the report has no lines. Only files under src/ count.
"""
import argparse
import json
import sys


def pct(covered, count):
    """Percentage string for covered/count; 'n/a' when there is nothing to cover."""
    return f"{100.0 * covered / count:.1f}%" if count else "n/a"


def totals_of(files, key):
    """Sums one metric ('lines', 'functions', 'regions') over the files."""
    covered = sum(f["summary"][key]["covered"] for f in files)
    count = sum(f["summary"][key]["count"] for f in files)
    return covered, count


def load_files(path):
    """The source files of a report, filtered to src/."""
    with open(path) as handle:
        report = json.load(handle)
    files = [f for f in report["data"][0]["files"] if "/src/" in f["filename"].replace("\\", "/")]
    return files


def render(title, files, worst):
    """Markdown text with a totals table and a per-file table."""
    out = [f"### {title}", ""]
    out.append("| Metric | Covered | Total | Coverage |")
    out.append("|---|---:|---:|---:|")
    for label, key in (("Lines", "lines"), ("Functions", "functions"), ("Regions", "regions")):
        covered, count = totals_of(files, key)
        out.append(f"| {label} | {covered} | {count} | {pct(covered, count)} |")
    out += ["", "<details open><summary>Files, lowest line coverage first</summary>", ""]
    out.append("| File | Lines | Functions | Regions |")
    out.append("|---|---:|---:|---:|")

    def line_ratio(f):
        s = f["summary"]["lines"]
        return s["covered"] / s["count"] if s["count"] else 1.0

    rows = sorted(files, key=line_ratio)
    if worst:
        rows = rows[:worst]
    for f in rows:
        name = f["filename"].replace("\\", "/").split("/src/", 1)[1]
        s = f["summary"]
        out.append(
            f"| `src/{name}` | {pct(s['lines']['covered'], s['lines']['count'])} "
            f"({s['lines']['covered']}/{s['lines']['count']}) "
            f"| {pct(s['functions']['covered'], s['functions']['count'])} "
            f"| {pct(s['regions']['covered'], s['regions']['count'])} |"
        )
    out += ["", "</details>", ""]
    return "\n".join(out)


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser()
    parser.add_argument("title")
    parser.add_argument("path")
    parser.add_argument("--fail-under-line", type=float, default=None)
    parser.add_argument("--worst", type=int, default=0)
    args = parser.parse_args(argv)
    files = load_files(args.path)
    print(render(args.title, files, args.worst))
    if args.fail_under_line is not None:
        covered, count = totals_of(files, "lines")
        if not count:
            print("The report has no source lines, so the floor cannot be checked.")
            return 1
        if 100.0 * covered / count < args.fail_under_line:
            print(f"Line coverage {pct(covered, count)} is below the floor of {args.fail_under_line}%.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
