# EDAMAME supply-chain policy

Canonical source of truth for dependency-policy enforcement across the
EDAMAME workspace. Each Rust repo mirrors `deny.toml`, the `audit.yml` CI
workflow, and the per-repo `renovate.json` from this repository via
`sync.sh`; the app and the threat models, whose lockfiles are not Rust,
mirror the last two. Renovate's per-repo config also `extends` the
`renovate-base.json` here.

This repository is public so:

* The per-repo `audit.yml` workflow can fetch the canonical `deny.toml`
  and the lockfile gate without a cross-repo Personal Access Token.
* Renovate's per-repo `renovate.json` `extends` URL resolves cleanly
  for every consumer (most of which are public crates).

Nothing in this repo carries secrets, internal URLs, or unreleased
feature details; everything here is policy + process documentation
that is fine for external readers to inspect.

## Files in this directory

| File | Purpose |
|---|---|
| [`deny.toml`](deny.toml) | Canonical `cargo-deny` policy. Mirrored into each Rust repo by `sync.sh`. |
| [`audit.yml.template`](audit.yml.template) | CI workflow template of a Rust repo (cargo-deny, drift check, lockfiles cargo-deny does not read). Stamped into each repo by `sync.sh`. |
| [`audit-lockfiles.yml.template`](audit-lockfiles.yml.template) | The same without cargo-deny, for a repo with no Rust crate at its root. |
| [`ci/lockfile_audit.py`](ci/lockfile_audit.py) | The gate both workflows run on the lockfiles cargo-deny does not read. |
| [`osv-scanner.toml`](osv-scanner.toml) | The advisories that gate accepts, each with a reason and an end date. |
| [`renovate.json.template`](renovate.json.template) | Per-repo Renovate config template that `extends` `renovate-base.json`. Stamped into each repo by `sync.sh`. |
| [`renovate-base.json`](renovate-base.json) | Renovate base config that every per-repo `renovate.json` extends. Lives here (not in the private `edamame_rules`) so Renovate can resolve the `extends` URL for public consumers without a token. |
| [`sync.sh`](sync.sh) | Idempotent script that mirrors `deny.toml`, the `audit.yml` templates, and `renovate.json.template` into every repo it covers. |

## Policy summary

Hard gates wired into each repo's CI (`.github/workflows/audit.yml`):

* **`advisories.vulnerability = deny`** -- any RustSec CVE in any transitive
  dependency fails the build.
* **`advisories.yanked = deny`** -- a yanked version in the lockfile fails
  the build.
* **Unmaintained advisories fail the build too** (cargo-deny 0.18+ has no
  `warn` level for them) -- each one is either replaced or listed in
  `[advisories.ignore]` with the crate to migrate to.
* **`licenses`** -- explicit allow-list. Anything outside it fails. No
  crate is exempt: the forks of third-party crates this organization
  hosts are read like any other.
* **Lockfiles cargo-deny does not read** (pub, SwiftPM, pip, npm, Gradle,
  and a `Cargo.lock` below the root) -- a
  Critical or High advisory fails the build (`ci/lockfile_audit.py`, on
  osv-scanner pinned by checksum). So does an advisory nobody has scored
  yet, a lockfile the scanner cannot read, and a scanner that reports
  nothing on a release known to be vulnerable, which the gate scans first
  on every run. Lower advisories are listed. No scanner reads
  `Podfile.lock`: no advisory database covers CocoaPods, and the gate says
  "not measured".
* **`bans.multiple-versions = warn`** -- visibility, does not gate.
* **`bans.deny`** -- a second TLS stack (`aws-lc-rs`, `native-tls`,
  `openssl-sys`) in what a build compiles fails the build: the workspace
  uses rustls with the ring provider.
* **`bans.wildcards = warn`** with `allow-wildcard-paths = true` -- real
  `foo = "*"` declarations are surfaced, but git/path workspace deps are
  permitted (`flip local` mode and the canonical EDAMAME workspace
  convention).
* **`sources.unknown-registry = deny`** -- only crates.io.
* **`sources.unknown-git = warn`** with explicit allow-list of git sources
  (currently `github.com/edamametechnologies/*` plus a small set of
  upstream forks).

Renovate runs as a scheduled workflow of the workspace, with its image
pinned by digest; no hosted app is involved. `renovate-base.json` says:

* **Two lanes.** The routine lane is one pull request per repository per
  month, always on the branch `renovate/routine`: minor and patch versions
  and action pins together. A quarter of the repositories has its turn each
  Monday, so about three open a week. The priority lane opens any day, one
  pull request per dependency, for a version that carries a fix worth
  having at once; it is labelled `priority`, takes the lowest version that
  has the fix, and waits for nothing.
* **Majors wait to be asked for.** A major, and a minor of a `0.x`, is
  listed on the repository's Dependency Dashboard and becomes a pull
  request when someone ticks it there. So does a Rust requirement written
  `=x.y.z`, which is held on purpose.
* `minimumReleaseAge: "7 days"` -- one-week buffer between an upstream
  upload and our PR. Single most effective defense against same-day
  malicious uploads.
* `automerge: false` -- always operator-approved.
* Open pull requests are rebased when they conflict, not each time the
  base branch moves, and are refreshed on the repository's Monday only: a
  rebase re-runs the repository's CI. The checkbox in the pull request
  rebases it at any time.
* Versions: Rust keeps the `Cargo.toml` requirements and moves
  `Cargo.lock`, raising a requirement only when the new version falls
  outside it (exact pins would break resolution between the workspace
  crates that depend on one another). pub keeps the caret of
  `pubspec.yaml` and raises its floor. pip and npm pin exact versions, and
  a requirements file pinned by hash gets its new hashes.
* No lock-file maintenance: it refreshes a whole lockfile at once, our own
  git dependencies included, with no release age. So Renovate moves direct
  dependencies; an advisory on a transitive one is the audit workflow's to
  report, and is fixed by hand.
* The Rust toolchain (`rust-toolchain.toml`) moves only when approved from
  the Dependency Dashboard: a new toolchain adds and renames clippy lints,
  so its bump recounts the clippy ratchet baselines and lands in every
  repository together. The Dart and Flutter toolchains, the versions a
  setup action installs, the runner images and `flutter_rust_bridge` (one
  version across Dart, Rust and generated code) move by hand.
* EDAMAME workspace crates (`edamame_*`, `flodbadd`, `undeadlock`,
  `threatmodels-rs`, `extended-isolation-forest`) are disabled in every
  Renovate manager, by name and by git URL, because their lockfile
  cascade is owned by `commit_all.sh` in `edamame_app`. Our forks of
  third-party crates (`mdns`, `swift-rs`, `if-watch`, `dns-parser`) are
  disabled by git URL only, so the crates.io packages of the same names
  stay managed: a fork moves with the change that needs it.
* `pinDigests: true` on `github-actions` so workflows reference commit
  SHAs (defense against tag-rewrite attacks). Every `uses:` already
  carries one in the tree, in the form `owner/repo@<40-hex sha> # v1.2.3`
  (branch refs as `# main`), and Renovate bumps the digest and the comment
  together. The one exception is our own posture action,
  `edamametechnologies/edamame_posture_action@v1`, which Renovate leaves
  alone (see below).
* The `audit.yml` copies are left alone: the pins move in this
  repository's templates, and `sync.sh` carries them.

The full operational policy (when `commit_all.sh` runs the
`cargo deny check advisories` gate, how new advisories are triaged,
what `[advisories.ignore]` reasons must contain) is documented in the
internal `edamame_app/.cursor/rules/workspace.mdc` "Supply-chain
hardening (MUST follow)" section. This README is intentionally scoped
to the public-facing surface.

## Threat model

Each gate in this policy maps to a specific attack class. None of them
overlaps with another -- removing any one of them leaves a corresponding
class of attack undefended.

### 1. Same-day malicious upload (xz-utils class)

> *An attacker compromises a maintainer's crates.io account and ships a
> backdoored version. Anyone who runs `cargo update` in the next hours
> pulls it.*

**Defended by `renovate-base.json::minimumReleaseAge: "7 days"`.**
Renovate will not even open a PR for a new upstream version until 7
days after upload. By then RustSec or community detection typically
yanks/flags it; on day 7 the `cargo deny check advisories` gate
blocks the merge. cargo-deny alone cannot defend against this --
RustSec entries appear in the DB after detection, not at upload time.

### 2. Tag-rewrite attacks on GitHub Actions

> *An attacker (or compromised maintainer) force-pushes a malicious
> commit to an existing `@v4` tag of a popular GitHub Action. Workflows
> that reference the tag pull the malicious code with their normal
> permissions on the next run.*

**Defended by `renovate-base.json::pinDigests: true`** for the
`github-actions` manager. Tag references in `.github/workflows/*.yml`
are rewritten to immutable commit SHAs. When the maintainer ships a
real new version, Renovate opens a PR to bump the SHA, operator-reviewable.

The pins are in the tree, not only in Renovate's config: a repository
without a `renovate.json` (or where Renovate does not run) is still
pinned. `edamame_app/tools/pin_actions.py` writes and checks them
(standard library only, read-only GitHub API calls, cached):

* `pin_actions.py --check <repo>...` exits non-zero on any `uses:` that
  is not a 40-hex commit SHA (local `./` actions and the named exemption
  below excepted); it reads `.github/workflows/`, `action.yml` and the
  `*.yml.template` files such as this repository's `audit.yml.template`;
* `pin_actions.py <repo>...` pins what is not pinned yet (after a merge
  brought a new `@v4`), keeping the ref as the trailing comment;
* `pin_actions.py --upgrade --only owner/action <repo>...` is the version
  bump: it moves the pin to the newest tag of the same major
  (`# v4.2.2` -> the commit of `v4` -> its exact tag). An exact tag never
  moves without it;
* `pin_actions.py --refresh --only edamametechnologies/.github/ <repo>...`
  moves the `# main` pins of the org's reusable workflows
  (`slack-notify.yml`) to the commit main names now. Run it after a change
  to the reusable workflow has MERGED on the org's main, never before: a
  caller is never pinned to a commit that is not on that main. The order is
  the org repository's PR first, then the callers' re-pin.

The org's reusable workflows are pinned like third-party actions: they
receive secrets and the caller's token, and a branch would run whatever
was pushed last.

One reference is exempt, by name, in `pin_actions.py` (`EXEMPT`) and in
`renovate-base.json`: our own posture action,
`edamametechnologies/edamame_posture_action@v1`. Only an organization admin
moves `v1` (`v*` tags are admin-only), after the release is verified, and
`release_all.sh` decides what the release jobs will do from `action.yml`
at `refs/tags/v1`: a commit pin would keep every gate on the action and
posture release it names. Any other reference to that action (`@main`, an
exact `@v1.2.8`) is checked like every other `uses:`.

### 3. Yanked / known-CVE / banned-license / banned-source slipping into the lockfile

> *An existing transitive dependency drifts into a yanked version (the
> upstream maintainer pulled it for a reason), or a CVE is published
> against a version we already ship, or a transitive dep changes
> license to something we cannot redistribute, or a fork appears under
> a non-allowlisted git origin.*

**Defended by `deny.toml::advisories.{vulnerability, yanked} = "deny"`,
`deny.toml::licenses.allow` allow-list, `deny.toml::sources.unknown-registry = "deny"`,
`deny.toml::sources.allow-git` allow-list, and for the lockfiles
cargo-deny does not read by `ci/lockfile_audit.py`.** Per-repo `audit.yml`
runs `cargo-deny --all-features check {advisories,licenses,bans,sources}`
and the lockfile gate on every push and PR that touches a lockfile, plus a
daily 04:00 UTC cron, so a regression is caught within at most 24h
regardless of dev activity.

### 4. Drift / latent CVE accumulation

> *Without routine bumps, dep versions drift months behind upstream.
> When a critical CVE drops in `tokio` or `hyper`, the security patch
> requires a multi-major-version migration that takes weeks under
> time pressure.*

**Defended by `renovate-base.json` monthly rotation + grouping.**
Renovate proposes minor + patch bumps grouped into one PR per repo
per month, a quarter of the repos each Monday. Versions stay within
~5 weeks of upstream, so any future security bump is a small,
reviewable diff instead of an emergency refactor. A version that carries
a fix gets the priority lane (`vulnerabilityAlerts` block, no delay).

### 5. Out-of-band edits to the per-repo policy mirror

> *A contributor with write access to a Rust repo edits the local
> `deny.toml` to suppress a real CVE and ships, bypassing the
> centralized policy.*

**Defended by `audit.yml.template::drift-check`** -- a daily CI job
that fetches `deny.toml` from this repo at `main` and `diff -u`'s it
against the per-repo copy. Any out-of-band edit fails the build.
The drift-check needs no PAT because this repo is public.

### What is NOT yet defended

* **Provenance / human review of upstream code.** No one on the
  EDAMAME team has read the source of every transitive dep we ship.
  This is what `cargo-vet` is designed to address (Phase 3,
  not yet adopted).
* **Build reproducibility / SBOM.** Releases do not yet carry a
  signed SBOM listing exact bytes. Planned for `release_all.sh`
  Phase 1 integration.

These are documented as known gaps so external auditors do not
mistake the current policy for a complete supply-chain story.

## Accepting an advisory

Rust, whichever `Cargo.lock` holds the crate: an entry in
`deny.toml::[advisories]` with its reason. Anything else:
an `[[IgnoredVulns]]` entry in `osv-scanner.toml` with a reason and an
`ignoreUntil` date. Both live here only: the audit workflow reads the
canonical copies, so a repository cannot accept an advisory on its own.

## Editing the policy

```bash
cd edamame_supply_chain
$EDITOR deny.toml          # edit policy
./sync.sh --check          # preview drift before applying
./sync.sh                  # mirror to every repo cloned as a sibling
python3 -m unittest discover -s ci -p 'test_*.py'
git add deny.toml
git commit -m "supply-chain: <descriptive change>"
git push
```

`sync.sh` is idempotent: re-running with no changes produces a clean
working tree across the workspace. Each consumer repo's `audit.yml`
drift-check job also verifies the per-repo `deny.toml` matches the
copy in this repository, so an out-of-band edit is caught on the next
CI run.

After `sync.sh` runs, the working tree of each consumer repo
will carry the propagated changes; commit and push each consumer
repo with its own descriptive commit message. Land this repository
first: a consumer's `audit.yml` runs the gate and reads the policy from
this repository's `main`.

## Per-repo verification

From any Rust repo in the workspace:

```bash
cargo install --locked cargo-deny@0.19.7
cargo deny check
```

Specific subsets are useful for fast feedback:

```bash
cargo deny check advisories  # CVE / yanked
cargo deny check licenses    # license allow-list
cargo deny check bans        # wildcards, multiple-versions, banned crates
cargo deny check sources     # crates.io / git allow-list
```

The lockfiles cargo-deny does not read, from any repo (osv-scanner installed):

```bash
python3 ../edamame_supply_chain/ci/lockfile_audit.py .
```

## Repos covered by `sync.sh`

The Rust repos, each with a `Cargo.toml` at the root (leaf -> root in the
dep graph):

```
threatmodels-rs       (PUBLIC)
undeadlock            (PUBLIC)
flodbadd              (PUBLIC)
edamame_backend       (PUBLIC)
edamame_foundation    (PUBLIC)
edamame_core          (INTERNAL)
edamame_helper        (PUBLIC)
edamame_posture       (PUBLIC)
edamame_cli           (PUBLIC)
```

The repos with no Rust crate at the root:

```
edamame_app           (INTERNAL)  pub, SwiftPM, pip
threatmodels          (PUBLIC)    pip, and the Cargo.lock of its tests
```

Each has a `.github/workflows/audit.yml` synced from
[`audit.yml.template`](audit.yml.template) or
[`audit-lockfiles.yml.template`](audit-lockfiles.yml.template) here. The
workflow:

1. Runs `cargo-deny --all-features check {advisories,licenses,bans,sources}`
   in a matrix on `ubuntu-latest` (Rust repos).
2. Runs `EDAMAME Posture` for runtime attack-pattern detection during
   the audit (lifts the org IP allow list for the runner and gates the
   job on a clean detector outcome).
3. Runs a drift check that fetches this repository at `main` and
   confirms the consumer repo's `deny.toml` matches the canonical copy
   (Rust repos).
4. Runs `ci/lockfile_audit.py` on the lockfiles cargo-deny does not read.

## License

The contents of this repository (configuration files and helper scripts)
are licensed under the Apache License 2.0. See [`LICENSE`](LICENSE).
