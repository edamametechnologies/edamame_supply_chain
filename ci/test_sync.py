#!/usr/bin/env python3
"""Tests of sync.sh on a throwaway workspace: python3 -m unittest discover -s ci -p 'test_sync.py'"""

import json
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ("sync.sh", "deny.toml", "audit.yml.template", "audit-lockfiles.yml.template",
         "renovate.json.template", "renovate.json")


def listed(name):
    """The repositories sync.sh names in one of its arrays."""
    block = re.search(name + r"=\(\n(.*?)\n\)", (ROOT / "sync.sh").read_text(), re.S).group(1)
    return block.split()


class Sync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.canon = self.work / "edamame_supply_chain"
        self.canon.mkdir()
        for name in FILES:
            shutil.copy2(ROOT / name, self.canon / name)
        for repo in listed("RUST_REPOS"):
            (self.work / repo).mkdir()
            (self.work / repo / "Cargo.toml").write_text("")
        for repo in listed("LOCKFILE_REPOS"):
            (self.work / repo).mkdir()

    def sync(self, *args):
        run = subprocess.run([str(self.canon / "sync.sh"), *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return run.returncode, run.stdout.decode()

    def test_each_kind_of_repository_gets_its_files_and_check_passes_after(self):
        self.assertEqual(self.sync("--check")[0], 1)
        self.assertEqual(self.sync()[0], 0)
        code, out = self.sync("--check")
        self.assertEqual(code, 0, out)
        rust, other = self.work / listed("RUST_REPOS")[0], self.work / listed("LOCKFILE_REPOS")[0]
        self.assertIn("cargo-deny:", (rust / ".github/workflows/audit.yml").read_text())
        self.assertNotIn("cargo-deny:", (other / ".github/workflows/audit.yml").read_text())
        self.assertFalse((other / "deny.toml").exists())
        self.assertTrue((other / "renovate.json").exists())

    def test_check_sees_an_edited_copy_in_either_kind(self):
        self.sync()
        for repo in (listed("RUST_REPOS")[-1], listed("LOCKFILE_REPOS")[-1]):
            audit = self.work / repo / ".github/workflows/audit.yml"
            kept = audit.read_text()
            audit.write_text(kept + "# edited here\n")
            code, out = self.sync("--check")
            self.assertEqual(code, 1, repo)
            self.assertIn("DRIFT .github/workflows/audit.yml", out)
            audit.write_text(kept)
        (self.canon / "renovate.json").write_text("{}")
        self.assertEqual(self.sync("--check")[0], 1)


class Licences(unittest.TestCase):
    def test_only_a_repository_of_ours_can_be_exempt_from_the_licence_gate(self):
        """The organization also hosts forks of other people's crates: neither its address nor a
        fork may be exempt."""
        policy = tomllib.loads((ROOT / "deny.toml").read_text())["licenses"]["private"]
        ours = {f"https://github.com/edamametechnologies/{r}" for r in listed("RUST_REPOS") + ["edamame_posture_cli"]}
        self.assertLessEqual({u.removesuffix(".git") for u in policy.get("ignore-sources", [])}, ours)

    def test_our_own_terms_are_accepted_for_the_core_alone(self):
        policy = tomllib.loads((ROOT / "deny.toml").read_text())["licenses"]
        self.assertFalse([x for x in policy["allow"] if x.startswith("LicenseRef-")])
        self.assertEqual(policy["exceptions"], [{"allow": ["LicenseRef-EDAMAME"], "crate": "edamame_core"}])


class Preset(unittest.TestCase):
    """What the Renovate preset promises (the schema is Renovate's to check)."""

    def setUp(self):
        self.preset = json.loads((ROOT / "renovate-base.json").read_text())

    def test_nothing_merges_itself_and_only_the_fast_lane_skips_the_release_age(self):
        def walk(node):
            if isinstance(node, dict):
                yield node
                for value in node.values():
                    yield from walk(value)
            elif isinstance(node, list):
                for value in node:
                    yield from walk(value)
        self.assertEqual(self.preset["minimumReleaseAge"], "7 days")
        for node in walk(self.preset):
            self.assertIsNot(node.get("automerge", False), True)
        self.assertEqual(self.preset["vulnerabilityAlerts"]["minimumReleaseAge"], "0 days")
        self.assertIs(self.preset["lockFileMaintenance"]["enabled"], False)

    def test_a_priority_pull_request_does_not_say_why(self):
        """Neither Renovate's advisory text ({{{notes}}}) nor the upstream release notes, which
        name what a version fixes, and no [SECURITY] in the title."""
        lane = self.preset["vulnerabilityAlerts"]
        self.assertNotIn("notes", lane["prBodyTemplate"])
        self.assertNotIn("changelogs", lane["prBodyTemplate"])
        self.assertEqual(lane["commitMessageSuffix"], "")

    def test_the_scanner_moves_with_its_checksum_in_both_templates(self):
        manager = next(m for m in self.preset["customManagers"]
                       if m.get("depNameTemplate") == "google/osv-scanner")
        files = re.compile(manager["managerFilePatterns"][0].strip("/"))
        pin = re.compile(manager["matchStrings"][0].replace("(?<", "(?P<"))
        for name in ("audit.yml.template", "audit-lockfiles.yml.template"):
            self.assertTrue(files.search(name))
            text = (ROOT / name).read_text()
            self.assertEqual(len(pin.findall(text)), text.count("/osv-scanner/releases/"), name)
            # Renovate asks GitHub for the release by the value as it is written.
            self.assertIn("/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/", text)

    def test_at_most_four_repositories_share_a_monday(self):
        covered = {"edamame_posture_cli" if r == "edamame_posture" else r
                   for r in listed("RUST_REPOS") + listed("LOCKFILE_REPOS")} | {"edamame_supply_chain"}
        later = [[r.split("/")[1] for r in rule["matchRepositories"]]
                 for rule in self.preset["packageRules"] if "matchRepositories" in rule]
        named = [r for week in later for r in week]
        self.assertEqual(len(named), len(set(named)))
        self.assertLessEqual(set(named), covered)
        first = covered - set(named)
        for week in later + [sorted(first)]:
            self.assertLessEqual(len(week), 4, week)


if __name__ == "__main__":
    unittest.main()
