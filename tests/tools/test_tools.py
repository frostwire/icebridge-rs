"""Tests of the CI helper scripts: run with `python3 -m unittest discover -s tests/tools`."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import check_doc_examples  # noqa: E402
import bench_compare  # noqa: E402
import coverage_summary  # noqa: E402


def metric(covered, count):
    return {"covered": covered, "count": count, "percent": 100.0 * covered / count if count else 0}


def report(files):
    return {"data": [{"files": [
        {"filename": f"/work/repo/src/{name}", "summary": {
            "lines": metric(*lines), "functions": metric(*lines), "regions": metric(*lines)}}
        for name, lines in files.items()]}]}


class CoverageSummary(unittest.TestCase):
    def run_main(self, files, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(report(files), handle)
        try:
            return coverage_summary.main(["Title", handle.name, *extra])
        finally:
            os.unlink(handle.name)

    def test_passes_above_the_floor(self):
        self.assertEqual(0, self.run_main({"a.rs": (95, 100)}, "--fail-under-line", "90"))

    def test_fails_below_the_floor(self):
        self.assertEqual(1, self.run_main({"a.rs": (50, 100)}, "--fail-under-line", "90"))

    def test_lowest_coverage_comes_first_and_only_src_counts(self):
        data = report({"good.rs": (9, 10), "bad.rs": (1, 10)})
        data["data"][0]["files"].append({"filename": "/work/repo/tests/x.rs", "summary": {
            "lines": metric(0, 10), "functions": metric(0, 1), "regions": metric(0, 1)}})
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(data, handle)
        try:
            files = coverage_summary.load_files(handle.name)
        finally:
            os.unlink(handle.name)
        text = coverage_summary.render("T", files, 0)
        self.assertLess(text.index("bad.rs"), text.index("good.rs"))
        self.assertNotIn("tests/x.rs", text)
        self.assertIn("| Lines | 10 | 20 | 50.0% |", text)

    def test_an_empty_report_fails_only_when_there_is_a_floor(self):
        self.assertEqual(1, self.run_main({}, "--fail-under-line", "90"))
        self.assertEqual(0, self.run_main({}))


class Workflows(unittest.TestCase):
    """GitHub runs a step without `shell:` as `bash -e`, where `gate | tee` succeeds when the gate fails.
    `shell: bash` adds pipefail."""

    PIPED = re.compile(r"^\s*(?:run:\s*)?(?!#|echo\b|run:\s*echo\b)\S.*\|\s*tee\b")

    def hidden(self, text):
        """The lines that pipe a command into tee in a job where its failure is lost."""
        jobs = re.split(r"(?m)^(?=  [\w-]+:\s*$)", text)
        found = []
        for job in jobs:
            safe = re.search(r"(?m)^\s+shell: bash\s*$", job) or "pipefail" in job or "PIPESTATUS" in job
            found += [line.strip() for line in job.splitlines() if not safe and self.PIPED.match(line)]
        return found

    def test_no_job_hides_a_failure_behind_tee(self):
        for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            with self.subTest(path.name):
                self.assertEqual([], self.hidden(path.read_text()))

    def test_the_check_finds_a_hidden_failure(self):
        job = "jobs:\n  one:\n    steps:\n      - run: |\n          make gate | tee out\n"
        self.assertEqual(["make gate | tee out"], self.hidden(job))
        self.assertEqual([], self.hidden(job.replace("    steps:", "    defaults:\n      run:\n        shell: bash\n    steps:")))
        self.assertEqual([], self.hidden(job.replace("make gate", "echo done")))


class DocExamples(unittest.TestCase):
    def scan(self, source):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "m.rs"
            path.write_text(source)
            return list(check_doc_examples.offenders(path))

    def test_documented_with_example_passes(self):
        self.assertEqual([], self.scan("/// Adds.\n///\n/// ```\n/// assert_eq!(1 + 1, 2);\n/// ```\npub fn add() {}\n"))

    def test_doc_without_example_is_reported(self):
        found = self.scan("/// Adds.\npub fn add() {}\n")
        self.assertEqual([(2, "fn", "add")], found)

    def test_attributes_between_doc_and_item_are_skipped(self):
        self.assertEqual([], self.scan("/// Doc.\n/// ```\n/// x();\n/// ```\n#[derive(Debug)]\npub struct S;\n"))

    def test_private_items_and_hidden_items_are_ignored(self):
        self.assertEqual([], self.scan("fn private() {}\n#[doc(hidden)]\npub fn hidden() {}\n"))

    def test_crate_private_items_are_not_public_api(self):
        self.assertEqual([], self.scan("pub(crate) fn internal() {}\npub(super) struct S;\n"))

    def test_methods_enums_traits_and_aliases_are_checked(self):
        found = self.scan("impl X {\n    pub fn m(&self) {}\n}\npub enum E {}\npub trait T {}\npub type A = u8;\n")
        self.assertEqual(["m", "E", "T", "A"], [name for _, _, name in found])


class DependencyAudit(unittest.TestCase):
    """A workspace that nobody audits or updates goes stale without a word."""

    @classmethod
    def setUpClass(cls):
        locks = subprocess.run(["git", "ls-files", "Cargo.lock", "**/Cargo.lock"], cwd=ROOT,
                               capture_output=True, text=True, check=True).stdout.split()
        cls.workspaces = [Path(lock).parent.as_posix() for lock in locks]

    def test_make_deny_checks_every_workspace(self):
        commands = subprocess.run(["make", "-n", "deny"], cwd=ROOT, capture_output=True,
                                  text=True, check=True).stdout.splitlines()
        checked = {Path(found.group(1)).parent.as_posix() if found else "."
                   for found in (re.search(r"--manifest-path (\S+)", line)
                                 for line in commands if line.startswith("cargo deny"))}
        self.assertEqual(set(self.workspaces), checked)

    def test_dependabot_updates_every_workspace(self):
        config = (ROOT / ".github/dependabot.yml").read_text()
        cargo = config.split("package-ecosystem: cargo", 1)[1].split("package-ecosystem:", 1)[0]
        updated = re.search(r"directories: \[(.*)\]", cargo).group(1).split(", ")
        self.assertEqual(set(self.workspaces), {path.lstrip("/") or "." for path in updated})


class BenchCompare(unittest.TestCase):
    def criterion(self, medians):
        root = tempfile.mkdtemp()
        for name, nanos in medians.items():
            path = Path(root, *name.split("/"), "new")
            path.mkdir(parents=True)
            (path / "estimates.json").write_text(json.dumps({"median": {"point_estimate": nanos}}))
        return root

    def test_reads_medians_by_benchmark_name(self):
        root = self.criterion({"codec/decode": 2.0, "node/data": 1000.0})
        self.assertEqual({"codec/decode": 2.0, "node/data": 1000.0}, bench_compare.read_medians(root))

    def test_flags_slow_benchmarks_with_a_wider_margin_for_fast_ones(self):
        baseline = {"slow": 1000.0, "fast": 10.0, "gone": 5.0}
        current = {"slow": 1400.0, "fast": 15.0, "new": 3.0}
        flagged = [name for name, *_ in bench_compare.regressions(current, baseline)]
        self.assertEqual(["slow"], flagged)  # +40 % of a slow one; +50 % of a fast one is noise
        current["fast"] = 17.0
        self.assertIn("fast", [name for name, *_ in bench_compare.regressions(current, baseline)])

    def test_renders_a_table_and_annotations(self):
        table, notes = bench_compare.render({"a": 2000.0, "b": 10.0, "c": 7.0}, {"a": 1000.0, "b": 10.0})
        self.assertIn("**regressed**", table)
        self.assertIn("(new)", table)
        self.assertEqual(1, len(notes))
        self.assertTrue(notes[0].startswith("::warning title=Benchmark regression::a "))

    def test_writes_and_compares_a_baseline(self):
        root = self.criterion({"x/y": 100.0})
        baseline = Path(tempfile.mkdtemp(), "sub", "baseline.json")
        self.assertEqual(0, bench_compare.main([root, "--write", "--baseline", str(baseline)]))
        self.assertEqual({"x/y": 100.0}, json.loads(baseline.read_text()))
        self.assertEqual(0, bench_compare.main([root, "--baseline", str(baseline)]))
        self.assertEqual(0, bench_compare.main([root, "--baseline", str(baseline) + ".missing"]))
        self.assertEqual(2, bench_compare.main([]))


if __name__ == "__main__":
    unittest.main()
