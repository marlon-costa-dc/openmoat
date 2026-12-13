#!/usr/bin/env python3
"""Exercise the release checker through its CLI against temporary repositories.

    python3 -I scripts/ci/test_check_versions.py
"""

# Copyright (c) 2026 Datacosmos. All rights reserved.
# SPDX-License-Identifier: MIT OR Apache-2.0

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECKER = Path(__file__).with_name("check-versions.py")


class ReleaseVersions(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.checker = self.root / "scripts/ci/check-versions.py"
        self.checker.parent.mkdir(parents=True)
        shutil.copyfile(CHECKER, self.checker)

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def repository(self, version="0.32.0-dc1"):
        latest = f"The latest release is `{version}`\n"
        banner = f"OpenMoat {version} · protecting the agents on this machine\n"
        link = f"[what {version} changes](INSTALL.md#from-0310-to-{version.replace('.', '')})\n"
        lock = f'[[package]]\nname = "openmoat-core"\nversion = "{version}"\n'
        files = {
            "Cargo.toml": (
                '[workspace]\nmembers = ["crates/openmoat-core"]\n'
                f'[workspace.package]\nversion = "{version}"\n'
                '[workspace.dependencies]\n'
                f'openmoat-core = {{ version = "{version}" }}\n'
            ),
            "crates/openmoat-core/Cargo.toml": '[package]\nversion.workspace = true\n',
            "Cargo.lock": lock,
            "fuzz/Cargo.lock": lock,
            "sdk/js/package.json": json.dumps({"version": version}),
            "README.md": latest + banner + link,
            "docs/ROADMAP.md": latest,
            "docs/README.md": link,
            "docs/USAGE.md": (
                f'\n{version} changes for you\n"version": "{version}", "dry_run": false\n'
                + link
            ),
            "docs/INSTALL.md": banner + f"### From 0.31.0 to {version}\n",
            "CHANGELOG.md": f"## [Unreleased]\n\n## [{version}] - 2026-12-13\n",
        }
        for path, text in files.items():
            self.write(path, text)

    def run_checker(self):
        return subprocess.run(
            [sys.executable, "-I", str(self.checker)],
            text=True, capture_output=True, check=False, timeout=10,
        )

    def test_stable_and_fork_releases(self):
        for version in ("0.32.0", "1.2.3", "0.32.0-dc1", "0.32.0-dc12"):
            with self.subTest(version=version):
                self.repository(version)
                result = self.run_checker()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"release version strings agree on {version}", result.stdout)

    def test_malformed_workspace_versions_fail(self):
        for version in ("0.32", "01.32.0", "0.32.0-dc", "0.32.0-dc1junk"):
            with self.subTest(version=version):
                self.repository(version)
                result = self.run_checker()
                self.assertEqual(result.returncode, 1)
                self.assertIn("invalid release version", result.stdout)

    def test_stale_and_malformed_output_is_not_ignored(self):
        for version in ("0.32.0", "0.32.0-dc2", "0.32.0-dc1junk"):
            with self.subTest(version=version):
                self.repository()
                self.write("docs/INSTALL.md", f"OpenMoat {version} · installed\n"
                           "### From 0.31.0 to 0.32.0-dc1\n")
                result = self.run_checker()
                self.assertEqual(result.returncode, 1)
                self.assertIn("docs/INSTALL.md:", result.stdout)

    def test_stale_and_malformed_upgrade_links_fail(self):
        for anchor in ("0320", "0320-dc2", "0320-dc1junk"):
            with self.subTest(anchor=anchor):
                self.repository()
                self.write("docs/README.md", "[what 0.32.0-dc1 changes]"
                           f"(INSTALL.md#from-0310-to-{anchor})\n")
                result = self.run_checker()
                self.assertEqual(result.returncode, 1)
                self.assertIn("docs/README.md:", result.stdout)

    def test_upstream_note_does_not_replace_the_fork_upgrade_note(self):
        self.repository()
        self.write("docs/INSTALL.md", "OpenMoat 0.32.0-dc1 · installed\n"
                   "### From 0.31.0 to 0.32.0\n")
        result = self.run_checker()
        self.assertEqual(result.returncode, 1)
        self.assertIn("no '### From … to 0.32.0-dc1' upgrade note", result.stdout)

    def test_artifact_and_release_versions_still_must_agree(self):
        for path, text in {
            "crates/openmoat-core/Cargo.toml": '[package]\nversion = "0.32.0"\n',
            "Cargo.lock": '[[package]]\nname = "openmoat-core"\nversion = "0.32.0"\n',
            "fuzz/Cargo.lock": '[[package]]\nname = "openmoat-core"\nversion = "0.32.0"\n',
            "sdk/js/package.json": '{"version": "0.32.0"}',
            "docs/ROADMAP.md": "The latest release is `0.32.0`\n",
            "CHANGELOG.md": "## [Unreleased]\n\n## [0.32.0] - 2026-12-13\n",
        }.items():
            with self.subTest(path=path):
                self.repository()
                self.write(path, text)
                result = self.run_checker()
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"{path}:", result.stdout)


if __name__ == "__main__":
    unittest.main()
