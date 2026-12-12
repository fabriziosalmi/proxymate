#!/usr/bin/env python3
"""Tests for sync_citation.py. Run: python3 scripts/test_sync_citation.py"""

import contextlib
import importlib.util
import io
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("sync_citation", ROOT / "scripts" / "sync_citation.py")
sync_citation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync_citation)

FILES = ("proxymate.xcodeproj/project.pbxproj", "docs/release-notes.md", "CITATION.cff")
SECTION = "## 9.8.7: a title\n\n*Released 2031-02-03*\n\n"


class Citation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in FILES:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_bytes((ROOT / name).read_bytes())

    def edit(self, name, pattern, replacement, count=0):
        path = self.root / name
        before = path.read_text(encoding="utf-8")
        after = re.sub(pattern, replacement, before, count=count, flags=re.M)
        self.assertNotEqual(after, before, f"the edit of {name} changes nothing")
        path.write_text(after, encoding="utf-8")

    def release(self):
        self.edit("proxymate.xcodeproj/project.pbxproj", r"(MARKETING_VERSION = )[0-9.]+", r"\g<1>9.8.7")
        self.edit("docs/release-notes.md", r"\A", SECTION)

    def run_script(self, *arguments):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            return sync_citation.main(list(arguments), self.root), errors.getvalue()

    def test_the_citation_names_the_current_release(self):
        self.assertEqual(self.run_script("--check"), (0, ""))

    def test_a_release_moves_the_version_and_the_day_and_no_other_line(self):
        expected = [
            'version: "9.8.7"' if line.startswith("version:")
            else 'date-released: "2031-02-03"' if line.startswith("date-released:")
            else line
            for line in (ROOT / "CITATION.cff").read_text(encoding="utf-8").splitlines()
        ]
        self.release()
        self.assertEqual(self.run_script("--check")[0], 1)
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual((self.root / "CITATION.cff").read_text(encoding="utf-8").splitlines(), expected)
        self.assertEqual(self.run_script("--check")[0], 0)

    def test_the_check_names_another_day(self):
        self.edit("CITATION.cff", r"^date-released: .*$", 'date-released: "2001-01-01"')
        status, errors = self.run_script("--check")
        self.assertEqual(status, 1)
        self.assertIn("date-released is 2001-01-01", errors)

    def test_a_version_without_a_section_is_an_error(self):
        self.edit("proxymate.xcodeproj/project.pbxproj", r"(MARKETING_VERSION = )[0-9.]+", r"\g<1>9.8.7")
        self.assertEqual(self.run_script()[0], 1)

    def test_targets_at_different_versions_are_an_error(self):
        self.edit("proxymate.xcodeproj/project.pbxproj", r"(MARKETING_VERSION = )[0-9.]+", r"\g<1>9.8.7", count=1)
        self.assertEqual(self.run_script("--check")[0], 1)

    def test_a_missing_line_is_an_error(self):
        whole = (self.root / "CITATION.cff").read_bytes()
        for field in ("version", "date-released"):
            self.edit("CITATION.cff", rf"^{field}: .*\n", "")
            self.assertEqual(self.run_script("--check")[0], 1)
            self.assertEqual(self.run_script()[0], 1)
            (self.root / "CITATION.cff").write_bytes(whole)


if __name__ == "__main__":
    unittest.main()
