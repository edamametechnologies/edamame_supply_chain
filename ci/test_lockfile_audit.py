#!/usr/bin/env python3
"""Tests of ci/lockfile_audit.py: python3 -m unittest discover -s ci -p 'test_lockfile_audit.py'

osv-scanner is replaced by a fake that answers from a table keyed by the
content of the lockfile, so the tests need no network (git is needed)."""

import contextlib
import datetime
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lockfile_audit as la  # noqa: E402

FAKE = """#!{python}
import json, sys
args = sys.argv[1:]
lock = open(args[args.index("-L") + 1]).read()
out = args[args.index("--output-file") + 1]
answers = json.load(open({answers!r}))
for needle, answer in answers.items():
    if needle in lock:
        break
else:
    answer = {{"rc": 0, "packages": [{{"package": {{"name": "clean", "version": "1.0"}}}}]}}
if answer.get("packages") is not None:
    json.dump({{"results": [{{"packages": answer["packages"]}}]}}, open(out, "w"))
print(answer.get("said", "scanned"))
sys.exit(answer["rc"])
"""


def package(name, version, *advisories):
    """advisories: (id, max_severity, database label or None)."""
    return {
        "package": {"name": name, "version": version},
        "groups": [{"ids": [i], "max_severity": s} for i, s, _ in advisories],
        "vulnerabilities": [
            {"id": i, "database_specific": {"severity": label} if label else {}}
            for i, _, label in advisories
        ],
    }


CANARY = {"rc": 1, "packages": [package("dio", "4.0.6", ("GHSA-9324-jv53-9cc8", "7.5", "HIGH"))]}


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.answers = {"dio:": CANARY}

    def track(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        subprocess.run(["git", "-C", str(self.repo), "add", "-f", name], check=True)

    def gate(self):
        answers = self.tmp / "answers.json"
        answers.write_text(json.dumps(self.answers))
        fake = self.tmp / "osv-scanner"
        fake.write_text(FAKE.format(python=sys.executable, answers=str(answers)))
        fake.chmod(0o755)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = la.main([str(self.repo), "--scanner", str(fake)])
        return code, out.getvalue()

    def answer(self, needle, *packages, **extra):
        self.answers[needle] = {"rc": 1, "packages": list(packages), **extra}

    def test_a_vulnerable_pub_package_stops_the_build(self):
        self.track("pubspec.lock", "PINS-A")
        self.answer("PINS-A", package("dio", "4.0.6", ("GHSA-9324-jv53-9cc8", "7.5", "HIGH")))
        code, out = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("::error::pubspec.lock: dio 4.0.6: GHSA-9324-jv53-9cc8 (7.5 HIGH)", out)

    def test_medium_and_low_are_listed_and_pass(self):
        self.track("requirements.txt", "PINS-A")
        self.answer("PINS-A", package("x", "1", ("GHSA-m", "6.9", "MODERATE"), ("GHSA-l", "3.3", "LOW")))
        code, out = self.gate()
        self.assertEqual(code, 0)
        self.assertIn("x 1: GHSA-m (6.9 MODERATE)", out)
        self.assertNotIn("::error::", out)

    def test_the_database_label_counts_as_much_as_the_score(self):
        self.track("requirements.txt", "PINS-A")
        self.answer("PINS-A", package("x", "1", ("GHSA-h", "", "HIGH")))
        self.assertEqual(self.gate()[0], 1)
        self.answer("PINS-A", package("x", "1", ("GHSA-h", "6.0", "CRITICAL")))
        self.assertEqual(self.gate()[0], 1)

    def test_an_unscored_advisory_stops_the_build(self):
        self.track("package-lock.json", "PINS-A")
        self.answer("PINS-A", package("evil", "1", ("MAL-2026-1", "", None)))
        code, out = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("MAL-2026-1 (unscored): no published severity", out)

    def test_a_scanner_that_reports_nothing_on_the_canary_is_a_failure(self):
        self.track("pubspec.lock", "PINS-A")
        self.answers = {"dio:": {"rc": 0, "packages": [package("dio", "4.0.6")]}}
        code, out = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("nothing was measured", out)

    def test_a_scanner_that_fails_is_a_failure(self):
        self.track("pubspec.lock", "PINS-A")
        self.answers["PINS-A"] = {"rc": 127, "packages": None, "said": "api.osv.dev: no such host"}
        code, out = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("pubspec.lock: not measured: osv-scanner exited 127: api.osv.dev", out)

    def test_a_scanner_that_fails_and_still_writes_a_report_is_a_failure(self):
        # Without its database osv-scanner lists the packages, with no advisory, and exits 127.
        self.track("pubspec.lock", "PINS-A")
        self.answers["PINS-A"] = {"rc": 127, "packages": [package("dio", "4.0.6")], "said": "could not load db"}
        code, out = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("pubspec.lock: not measured: osv-scanner exited 127: could not load db", out)

    def test_a_lockfile_read_as_empty_is_a_failure(self):
        self.track("pubspec.lock", "PINS-A")
        self.answers["PINS-A"] = {"rc": 0, "packages": []}
        code, out = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("read no package", out)

    def test_every_format_is_found_and_cargo_is_left_to_cargo_deny(self):
        names = ["pubspec.lock", "a/Package.resolved", "requirements.txt", "b/requirements-sign.txt",
                 "android/gradle.lockfile", "android/buildscript-gradle.lockfile", "web/package-lock.json"]
        for name in names + ["Cargo.lock", "src/test/Cargo.lock", "ios/Podfile.lock", "notes.txt"]:
            self.track(name, "clean")
        (self.repo / "yarn.lock").write_text("untracked")
        readable, unreadable = la.tracked_lockfiles(self.repo)
        self.assertEqual(readable, sorted(names))
        self.assertEqual(unreadable, ["ios/Podfile.lock", "src/test/Cargo.lock"])
        code, out = self.gate()
        self.assertEqual(code, 0)
        self.assertIn("ios/Podfile.lock: not measured", out)
        self.assertIn("src/test/Cargo.lock: not measured", out)
        self.assertNotIn("::notice::Cargo.lock", out)

    def test_a_repository_without_lockfile_needs_no_scanner(self):
        self.track("Cargo.lock", "clean")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(la.main([str(self.repo), "--scanner", "/nonexistent"]), 0)


class Accepted(unittest.TestCase):
    def test_every_accepted_advisory_says_why_and_until_when(self):
        accepted = tomllib.loads((HERE.parent / "osv-scanner.toml").read_text())
        for entry in accepted.get("IgnoredVulns", []):
            with self.subTest(id=entry.get("id")):
                self.assertTrue(entry.get("reason", "").strip())
                self.assertIsInstance(entry.get("ignoreUntil"), datetime.date)


class Templates(unittest.TestCase):
    """The two workflow templates run the same lockfile steps."""

    @staticmethod
    def steps(name):
        text = (HERE.parent / name).read_text()
        start = text.index("      # The lockfiles that are not Rust")
        return text[start:text.index("      - name: EDAMAME Posture vulnerability gate", start)]

    def test_the_lockfile_steps_are_the_same_text(self):
        self.assertEqual(self.steps("audit.yml.template"), self.steps("audit-lockfiles.yml.template"))

    def test_every_download_is_checked_against_a_pinned_checksum_before_it_is_used(self):
        for name, downloads in (("audit.yml.template", 2), ("audit-lockfiles.yml.template", 1)):
            steps = re.split(r"(?m)^      - ", (HERE.parent / name).read_text())
            fetching = [s for s in steps if re.search(r"\b(curl|wget)\b", s)]
            self.assertEqual(len(fetching), downloads, name)
            for step in fetching:
                with self.subTest(template=name, step=step.splitlines()[0]):
                    pin = re.search(r"(?m)^          (\w+_SHA256): [0-9a-f]{64}$", step)
                    self.assertTrue(pin)
                    check = re.search(r'echo "\$\{%s\}  (\$\S+)" \| sha256sum -c -\n' % pin[1], step)
                    self.assertTrue(check)
                    self.assertIn('-o "%s"' % check[1], step[:check.start()])
                    self.assertNotRegex(step[:check.start()], r"\btar -|chmod|\|\s*(ba)?sh\b")

    def test_a_repository_without_the_llm_key_gets_a_gate_that_can_answer(self):
        """The posture gate waits for the LLM when a job asks for one: without its key every
        finding, however low, would be held back and the job would fail."""
        mode = "adjudication_mode: ${{ secrets.EDAMAME_LLM_API_KEY != '' && 'llm' || 'deterministic' }}"
        for name in ("audit.yml.template", "audit-lockfiles.yml.template"):
            text = (HERE.parent / name).read_text()
            self.assertGreater(text.count("agentic_provider: edamame"), 0)
            self.assertEqual(text.count(mode), text.count("agentic_provider: edamame"), name)


if __name__ == "__main__":
    unittest.main()
