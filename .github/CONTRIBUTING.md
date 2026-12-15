# Contributing to irlume

Thanks for your interest. irlume is **GPL-3.0-or-later** and intends to stay
fully open source forever. There is **no CLA** and no commercial relicensing;
your contributions remain under the same copyleft terms everyone else enjoys.

Ways to help, in rough order of usefulness right now:

- **Hardware reports** from laptops and webcams with IR sensors, working or
  not. These feed [`docs/reference/HARDWARE.md`](../docs/reference/HARDWARE.md), which is generated
  from measured evidence, and they shape which capture paths get fixed next.
  Use the *Hardware report* issue template for misbehaving hardware, or the
  **Hardware & Distros** category in
  [Discussions](https://github.com/archledger/irlume/discussions/categories/hardware-distros)
  for working or partial setups.
- **Bug reports** with the file `irlume support-report` writes, camera model,
  distro and package. Use the *Bug report* issue template; the more of its
  fields you fill, the faster the triage.
- **Code and docs**: fixes, tests, and documentation improvements, following
  the ground rules below.
- **Packaging**: the Fedora, Arch, Debian/PPA, and Nix lanes live under
  `packaging/` and `nix/`; distro-specific fixes are welcome there.
- **Questions and triage**: setup questions, working hardware notes, and design
  talk happen in [Discussions](https://github.com/archledger/irlume/discussions)
  (confirmed bugs stay in [issues](https://github.com/archledger/irlume/issues));
  answering other people's questions there is a real contribution.

How the project is run (who merges, how releases are signed and published) is
documented in [`GOVERNANCE.md`](GOVERNANCE.md).

Using a coding agent? Point it, and yourself, at [`AGENTS.md`](../AGENTS.md).

## Developer Certificate of Origin (DCO)

We use the [DCO](https://developercertificate.org/) instead of a CLA. It's a
lightweight statement that you wrote (or have the right to submit) the code you
contribute. Just sign off your commits:

```sh
git commit -s -m "your message"
```

This appends a `Signed-off-by: Your Name <you@example.com>` line. By signing off
you certify the DCO. That's it: no forms, no rights assignment.

The check wants **exactly one** `Signed-off-by` trailer per commit. If you
rebase or cherry-pick and the trailer gets duplicated, the build fails until it
is back to one; `git commit --amend -s --no-edit` fixes a missing one.

`main` also enforces signed commits (GPG or SSH signature verified by GitHub),
so sign commits with `git commit -S -s` (or configure `commit.gpgsign = true`).
If your fork PR arrives unsigned, a maintainer can either ask you to sign it or
re-sign the commits as committer while preserving your authorship and DCO.

Commits carry no AI co-author trailers and no "Generated with" lines; the one
`Signed-off-by` is yours, and you are responsible for every line under it.
Your PR description says briefly whether and how an AI tool helped.

## Pull request process

- PRs merge as a **single squash commit** back to `main`, with a
  `type(scope): summary (#number)` subject, scope optional (`fix(camera):`,
  `feat(tui):`, `docs:`, and so on).
  You do not need to squash your branch yourself; review happens on your
  commits, the squash happens at merge.
- Labels are added for you, from that title prefix and the files a PR
  changes, and on issues from the title and the bug report's Area field
  (rules in `.github/labels.toml`). A wrong one can simply be removed; it is
  not added back.
- **First PR from a fork**: GitHub holds a fork's workflows (CI, CodeQL, DCO)
  in *action required* until a maintainer approves them to run. If the checks
  panel looks empty a few minutes after opening, that is why; it is not a
  problem with your PR, and no action is needed from you.
- CI runs on every push and PR: `cargo fmt --check`, `cargo clippy -D
  warnings`, build, workspace tests on Rust 1.88, `test (stable)`, cargo-deny
  (advisories, licenses, duplicate versions), the fuzz corpus, systemd unit
  verification, and the DCO check, plus CodeQL and the nix flake check. A green
  local `cargo fmt` / `cargo clippy` / `cargo test` means a green CI.
- Fill in the PR template. The checkboxes are the same gates CI and review
  will apply, including hardware validation for anything touching PAM, the
  daemon, or capture.

## Ground rules for a security project

- **Never commit biometric data**: no captured frames, embeddings, or
  templates, even as test fixtures. Use synthetic or your own clearly-consented
  data, kept out of the repo. This applies to issue attachments too: excerpt
  the journal line you need, never a raw capture or a template file.
- **Keep the model BOM permissive.** Any new model must be clean at all three
  layers (code, weights, training data). No InsightFace buffalo_l/antelopev2 or
  other non-commercial weights; they conflict with GPL.
- **Tests are required for new functionality.** Major new functionality must
  land with automated tests for it in the same PR, added to the `cargo test`
  suite (or, for parser-facing code, the fuzz corpus). A PR that adds
  behavior without tests for that behavior will not be merged; the exception
  is code that only runs against physical hardware, which gets an `#[ignore]`
  test plus a written validation note instead.
- **Liveness/PAD changes** should come with a self-test against the relevant
  ISO/IEC 30107-3 attack class: run `IRLUME_DEV=1 irlume padcapture` /
  `padreport` and
  include the per-species APCER/BPCER numbers. See
  [`docs/security/PAD_SELFTEST.md`](../docs/security/PAD_SELFTEST.md) for the methodology and protocol.
  Optional IR-only full-path evaluation additionally follows
  [`docs/security/IR_ONLY_QUALIFICATION.md`](../docs/security/IR_ONLY_QUALIFICATION.md); the component
  self-test does not qualify the proposed login mode.
- **Fork PRs and CodeQL:** GitHub's default code scanning does not run on fork pull requests. External PRs still run ordinary CI (`clippy -D warnings`, `cargo-deny`, fuzz corpus, `zizmor`, `actionlint`), and `main` is scanned after merge. (Measured as of 2026-07: 29 of 30 recent merged PRs from repo branches ran CodeQL; 1 from a fork ran none. Re-measure before relying on counts.) Maintainers who want pre-merge CodeQL on a fork PR can push the branch into this repo and open a PR from there.
- **Local formatting & checks:** Run `cargo fmt`, `cargo clippy`, and `cargo test` before opening a PR (CI runs the same checks on Rust 1.88). Run `git config blame.ignoreRevsFile .git-blame-ignore-revs` once so `git blame` skips the bulk-format commit.

## Changes that touch cameras, PAM, or the daemon

Authentication behavior cannot be judged from code alone, so changes to
capture, PAM integration, or the daemon's auth path get validated on real
hardware before merging, on the maintainer's test machines. You cannot run
that gate yourself and are not expected to. What helps review move fast:

- Say what you tested, on what hardware (camera model, RGB-only or rgb+ir,
  distro and package version), and what happened, including relevant
  `journalctl -u irlumed` lines. A pull request is public: replace user,
  computer and face profile names in those lines and delete match scores.
- A change that adds or reclassifies a PAM service should name where the
  service ships (the distro, greeter, or lock screen that creates the
  `/etc/pam.d/` file); classifications are sourced, not guessed.
- Design-level changes to security posture (grant arms, consent flow, rate
  limiting, fallbacks) usually need an ADR; sketching one in the PR description
  early saves a round trip. Existing examples live in
  [`docs/architecture/adr/`](../docs/architecture/adr/).

## Writing style

Plain punctuation only: no em dashes (`U+2014`) anywhere in docs, commits, issues, or PR text (use commas, periods, or parentheses instead). Match the house tone: concrete, terse, numbers over adjectives, short paragraphs (2 to 4 lines in user guides), and canonical terminology ("capture schedule", "capture qualification", "support report", "diagnostic trace"). `python3 -B scripts/ci/sync-docs.py --check` enforces zero em dashes and banned terms in curated docs.

### Where documentation goes

Put new documentation in the page that owns its content type instead of appending reference caveats to quickstart or how-to guides:

| What you are documenting | Target page |
|:--|:--|
| First-time install, enroll, wire, verify | [`docs/user/SETUP.md`](../docs/user/SETUP.md) |
| Keyring/wallet unlock or opt-in face-`sudo` | [`docs/user/KEYRING.md`](../docs/user/KEYRING.md), [`docs/user/SUDO.md`](../docs/user/SUDO.md) |
| Symptom-first troubleshooting | [`docs/user/DEBUGGING.md`](../docs/user/DEBUGGING.md) |
| Config files, `IRLUME_*` vars, PAD routes, IR emitter | [`docs/reference/CONFIGURATION.md`](../docs/reference/CONFIGURATION.md) |
| PAM overrides, `--adjust-jumps`, reconcile units | [`docs/reference/PAM-WIRING.md`](../docs/reference/PAM-WIRING.md) |
| Retry limits, cooldowns, `pam_faillock` | [`docs/reference/RETRY-ACCOUNTING.md`](../docs/reference/RETRY-ACCOUNTING.md) |
| Manual uninstall & TPM key cleanup | [`docs/reference/UNINSTALL-RECOVERY.md`](../docs/reference/UNINSTALL-RECOVERY.md) |
| Experimental IR-only or private LiteRT modes | [`docs/reference/EXPERIMENTAL-MODES.md`](../docs/reference/EXPERIMENTAL-MODES.md) |
| Journal fields, bounded traces, schemas, `pamtester` | [`docs/reference/TRACING.md`](../docs/reference/TRACING.md) |
| Distro build dependencies, vendoring, bundled runtimes | [`docs/reference/PACKAGING.md`](../docs/reference/PACKAGING.md) |
| Threats, at-rest storage, verification, audit guide | [`docs/security/`](../docs/security/) |

## Reporting security issues

Do not open a public issue for anything security-sensitive. Follow
[`SECURITY.md`](SECURITY.md); private reporting is enabled on the repository.

## Conduct

By participating you agree to the [code of conduct](CODE_OF_CONDUCT.md). Be
aware that this is a biometrics project: treat other people's face data with
the same rules as your own (see the ground rules above).

## Setting up a dev environment

See [`docs/architecture/DEVELOPMENT.md`](../docs/architecture/DEVELOPMENT.md) for the full walkthrough. The
quickest path is Nix: `nix develop` gives you the whole pinned toolchain
(Rust, libclang, TPM/PAM libs, the ONNX runtime) on any distro with one
command; the guide also lists the per-distro `dnf`/`apt`/`pacman` dependencies
if you'd rather install them by hand. Note the models are fetched from a
release (`bash scripts/fetch-models.sh`), and real face/camera/TPM/PAM testing
needs a physical machine.

## Where to start

### Ways to help without reading the whole Rust workspace

- **Submit hardware census data:** Run `irlume camera census --json` and `irlume camera diagnostics --json` and share working or broken IR laptop setups in [Hardware & Distros Discussions](https://github.com/archledger/irlume/discussions/categories/hardware-distros) or the *Hardware report* issue template.
- **Reproduce security and anti-spoofing checks:** Follow [VERIFY.md](../docs/security/VERIFY.md) or run the [PAD self-test](../docs/security/PAD_SELFTEST.md) on your own camera and lighting conditions to help broaden real-world hardware evidence.
- **Audit a small Critical- or High-tier crate:** `irlume-pam` (Critical tier, ~1,900 prod LOC, 5 `unsafe` blocks) and `irlume-liveness` (High tier, ~930 prod LOC, 0 `unsafe` blocks) can be reviewed independently using [AUDIT-GUIDE.md](../docs/security/AUDIT-GUIDE.md). Report any security bug privately through [`SECURITY.md`](SECURITY.md).

### Coding smoke test

Look for `todo!()` / `TODO` markers in the code. A good first smoke test of a
working dev setup is the alignment self-test:
`IRLUME_DEV=1 irlume selftest align --model models/glintr100.onnx`
(dev/benchmark subcommands are gated behind `IRLUME_DEV=1`). Issues labeled
*good first issue* are picked to be self-contained.
