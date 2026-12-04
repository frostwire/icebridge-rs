"""Tests of the CI helper scripts: run with `python3 -m unittest discover -s tests/tools`."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import check_doc_examples  # noqa: E402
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

    def test_an_empty_report_is_not_a_failure(self):
        self.assertEqual(0, self.run_main({}, "--fail-under-line", "90"))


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


if __name__ == "__main__":
    unittest.main()
