#!/usr/bin/env python3
"""Positive and adversarial fixtures for exact-path and byte-pinned ABI exceptions."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "header_boundaries", ROOT / "scripts/verify-header-boundaries.py")
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class HeaderBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.fixture = tempfile.TemporaryDirectory()
        self.addCleanup(self.fixture.cleanup)
        self.root = Path(self.fixture.name)
        (self.root / "src/gateway").mkdir(parents=True)
        (self.root / "sdk/cpp").mkdir(parents=True)
        for name in CHECKER.APPROVED:
            shutil.copyfile(ROOT / name, self.root / name)
        (self.root / "src/gateway/owner.cppm").write_text(
            "export module fixture.owner;\n", encoding="utf-8")

    def test_accept_only_identical_audited_bridges(self):
        self.assertEqual(CHECKER.violations(self.root), [])

    def test_reject_unlisted_project_header_even_when_copied_from_bridge(self):
        approved = next(iter(CHECKER.APPROVED))
        shutil.copyfile(self.root / approved, self.root / "src/gateway/unapproved.hpp")
        self.assertIn("unapproved project header: src/gateway/unapproved.hpp",
                      CHECKER.violations(self.root))

    def test_reject_modified_bridge_content(self):
        approved = next(iter(CHECKER.APPROVED))
        with (self.root / approved).open("a", encoding="utf-8") as target:
            target.write("\nnamespace forbidden { struct DomainLogic {}; }\n")
        self.assertIn(f"audited ABI bridge changed without review: {approved}",
                      CHECKER.violations(self.root))

    def test_reject_sdk_header_and_mixed_case_extension(self):
        (self.root / "sdk/cpp/unapproved.HPP").touch()
        self.assertIn("unapproved project header: sdk/cpp/unapproved.HPP",
                      CHECKER.violations(self.root))

    def test_reject_alternate_header_extension(self):
        (self.root / "src/gateway/unapproved.hxx").touch()
        self.assertIn("unapproved project header: src/gateway/unapproved.hxx",
                      CHECKER.violations(self.root))

    def test_reject_symlink_to_hide_project_header(self):
        (self.root / "src/gateway/hidden.hpp").symlink_to(
            self.root / next(iter(CHECKER.APPROVED)))
        self.assertIn("symlink in source root: src/gateway/hidden.hpp",
                      CHECKER.violations(self.root))

    def test_reject_symlinked_source_ancestor(self):
        (self.root / "sdk").rename(self.root / "hidden-sdk")
        (self.root / "sdk").symlink_to(self.root / "hidden-sdk", target_is_directory=True)
        self.assertIn("missing or unsafe source root: sdk/cpp",
                      CHECKER.violations(self.root))

    def test_reject_missing_source_tree(self):
        (self.root / "sdk/cpp").rmdir()
        self.assertIn("missing or unsafe source root: sdk/cpp",
                      CHECKER.violations(self.root))


if __name__ == "__main__":
    unittest.main()
