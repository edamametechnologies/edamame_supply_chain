#!/usr/bin/env python3
"""Fail on a Critical or High advisory in the lockfiles cargo-deny does not read.

cargo-deny reads the Cargo.lock at the root of a repository and nothing else.
This reads the other lockfiles a repository tracks (pub, SwiftPM, pip, npm,
Gradle, ..., and a Cargo.lock below the root) through osv-scanner and decides
on severity, which osv-scanner itself does not do: it exits 1 on any advisory
at all.

    lockfile_audit.py REPO [--scanner osv-scanner] [--config osv-scanner.toml]

It fails (exit 1) on:
  * an advisory scored 7.0 or more, or one its database calls HIGH or CRITICAL;
  * an advisory nobody has scored (a malicious-package report has no score):
    it counts as High until someone reads it and lists it with a reason;
  * a lockfile the scanner could not read, or read as holding no package.
Lower advisories are listed and do not fail. A lockfile nothing reads is named
as not measured: CocoaPods, for which no advisory database exists.

Before the repository, it scans a pub lockfile it writes itself, pinning a
release with a published High advisory: if that one does not come back, the
scanner or its database is not answering, and "nothing found" means nothing.

An advisory that does not apply is accepted in this repository's
osv-scanner.toml, with its reason and an end date, never in the consumer. For a
Cargo.lock, deny.toml's list of accepted advisories applies: a crate is
accepted once for the workspace, whichever lockfile holds it.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HIGH = 7.0

# Lockfile names osv-scanner reads.
READABLE = re.compile(
    r"^(pubspec\.lock|Package\.resolved|requirements[^/]*\.txt|poetry\.lock|uv\.lock"
    r"|Pipfile\.lock|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml"
    r"|gradle\.lockfile|buildscript-gradle\.lockfile|go\.mod|Gemfile\.lock|composer\.lock|Cargo\.lock)$"
)
UNREADABLE = {"Podfile.lock": "no advisory database covers CocoaPods"}
# The one cargo-deny reads.
CARGO_DENY = "Cargo.lock"

# dio 4.0.6: GHSA-9324-jv53-9cc8, High, fixed in 5.0.0.
CANARY_PACKAGE = "dio"
CANARY = """packages:
  dio:
    dependency: "direct main"
    description:
      name: dio
      sha256: "7d328c4d898a61efc3cd93655a0955858e29a0aa647f0f9e02d59b3bb275e2e8"
      url: "https://pub.dev"
    source: hosted
    version: "4.0.6"
sdks:
  dart: ">=2.12.0 <3.0.0"
"""


class ScanError(Exception):
    """The scanner did not answer, so nothing can be said about the file."""


def tracked_lockfiles(repo):
    """The lockfiles git tracks in repo: (readable, unreadable), sorted."""
    out = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True, stdout=subprocess.PIPE,
    ).stdout.decode()
    names = sorted(n for n in out.split("\0") if n and n != CARGO_DENY)
    readable = [n for n in names if READABLE.match(Path(n).name)]
    unreadable = [n for n in names if Path(n).name in UNREADABLE]
    return readable, unreadable


def accepted_crates(deny):
    """The advisories deny.toml accepts, with their reasons."""
    ignored = tomllib.loads(deny.read_text())["advisories"].get("ignore", [])
    return {entry["id"]: entry["reason"] for entry in ignored}


def holds_own_crates_only(lockfile):
    """Whether this Cargo.lock names crates and none from a registry or git: osv-scanner
    fails on it, for want of anything to look up."""
    try:
        crates = tomllib.loads(lockfile.read_text()).get("package", [])
    except ValueError:
        return False
    return bool(crates) and not any("source" in crate for crate in crates)


def scan(scanner, config, lockfile):
    """[(package, version, ids, score, label)] for one lockfile."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "osv.json"
        cmd = [scanner, "scan", "source", "--no-resolve", "--all-packages",
               "--format", "json", "--output-file", str(out)]
        if config:
            cmd += ["--config", str(config)]
        cmd += ["-L", str(lockfile)]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        said = run.stdout.decode(errors="replace").strip().splitlines()
        # 0: no advisory, 1: some. Everything else is a scanner that failed.
        if run.returncode not in (0, 1) or not out.is_file():
            raise ScanError(f"osv-scanner exited {run.returncode}: {' / '.join(said[-2:])}")
        try:
            report = json.loads(out.read_text())
        except ValueError as err:
            raise ScanError(f"osv-scanner wrote no JSON ({err})") from err

    packages = [p for r in report.get("results") or [] for p in r.get("packages") or []]
    if not packages:
        raise ScanError("osv-scanner read no package from it")
    found = []
    for entry in packages:
        labels = {
            v.get("id"): str((v.get("database_specific") or {}).get("severity") or "").upper()
            for v in entry.get("vulnerabilities") or []
        }
        for group in entry.get("groups") or []:
            ids = group.get("ids") or []
            try:
                score = float(group.get("max_severity") or 0)
            except ValueError:
                score = 0.0
            label = next((x for x in ("CRITICAL", "HIGH") if x in {labels.get(i) for i in ids}),
                         next((labels[i] for i in ids if labels.get(i)), ""))
            found.append((entry["package"].get("name", "?"), entry["package"].get("version", "?"),
                          ids, score, label))
    return found


def blocking(finding):
    """Why this finding fails the gate, or None."""
    _, _, _, score, label = finding
    if score >= HIGH or label in ("CRITICAL", "HIGH"):
        return "Critical or High"
    if not score and not label:
        return "no published severity: read it"
    return None


def describe(finding):
    name, version, ids, score, label = finding
    grade = " ".join(x for x in (f"{score:g}" if score else "", label) if x) or "unscored"
    return f"{name} {version}: {', '.join(ids)} ({grade})"


def check_canary(scanner):
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "pubspec.lock"
        lock.write_text(CANARY)
        # Without the accepted list: this must be the scanner's own answer.
        found = scan(scanner, None, lock)
    if not any(f[0] == CANARY_PACKAGE and blocking(f) for f in found):
        raise ScanError("it reports nothing on a release with a published High advisory")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repo", type=Path)
    parser.add_argument("--scanner", default="osv-scanner")
    parser.add_argument("--config", type=Path,
                        default=Path(__file__).resolve().parent.parent / "osv-scanner.toml")
    parser.add_argument("--deny", type=Path,
                        default=Path(__file__).resolve().parent.parent / "deny.toml")
    args = parser.parse_args(argv)

    readable, unreadable = tracked_lockfiles(args.repo)
    for name in unreadable:
        print(f"::notice::{name}: not measured, {UNREADABLE[Path(name).name]}")
    if not readable:
        print("No other lockfile the scanner reads.")
        return 0

    try:
        check_canary(args.scanner)
    except (ScanError, OSError) as err:
        print(f"::error::The scanner does not answer, nothing was measured: {err}")
        return 1

    crates = accepted_crates(args.deny)
    failed = False
    for name in readable:
        if Path(name).name == "Cargo.lock" and holds_own_crates_only(args.repo / name):
            print(f"{name}: no crate from a registry or git, nothing to look up")
            continue
        try:
            found = scan(args.scanner, args.config, args.repo / name)
        except ScanError as err:
            print(f"::error::{name}: not measured: {err}")
            failed = True
            continue
        if Path(name).name == "Cargo.lock":
            for finding in [f for f in found if crates.keys() & set(f[2])]:
                found.remove(finding)
                print(f"    {describe(finding)}: accepted in deny.toml")
        stops = [f for f in found if blocking(f)]
        print(f"{name}: {len(found)} advisories, {len(stops)} that stop the build")
        for finding in found:
            why = blocking(finding)
            if why:
                failed = True
                print(f"::error::{name}: {describe(finding)}: {why}")
            else:
                print(f"    {describe(finding)}")
    if failed:
        print("Move the package to a fixed release. If the advisory does not apply, accept it in "
              "edamame_supply_chain/osv-scanner.toml with a reason and an end date "
              "(a crate: in its deny.toml).")
        return 1
    print("OK: no Critical or High advisory in the lockfiles cargo-deny does not read.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
