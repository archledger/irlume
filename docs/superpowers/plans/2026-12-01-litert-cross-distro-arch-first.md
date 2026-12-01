# LiteRT Opt-In Beyond Debian 12, Arch First: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver steps 1 to 3 of the design's section 5.6: the prerequisites P1 to P4, one data-driven admission table that keeps Debian 12 exactly as it is, and the Arch capable base, payload and rows, so that Arch with Plasma Login on archhost becomes the first admitted combination through the nightly lane with local packages.

**Architecture:** A new `irlume-common` module, `backend_platform`, holds the table: families (os-release identity, admitted systemd majors with their fixture, stock unit values and absence diagnostic, stock unit bytes, package manager) with nested display-manager rows. The receipt check, the payload environment contract, the systemd adapter and the package locks read the family and row instead of the Debian constants. The adapter's own reads, behind a recording `Host`, become the fixture capture tool. Arch reuses the release PKGBUILD with an opt-in capable mode and the existing nFPM payload manifest with an Arch override.

**Tech Stack:** Rust 1.88.0 (edition 2021, `cargo +1.88.0`), systemd 252 and 262 through `busctl --json=short`, Linux-PAM with pam_wrapper and pamtester for the PAM tests, makepkg from pacman 7.1, nFPM v2.49.0, Python 3 for packaging checks.

**Spec:** [LiteRT opt-in beyond Debian 12](../specs/2026-12-01-litert-cross-distro-design.md), sections 5.1, 5.2, 5.3 (P1 to P4), 5.5 (Arch only) and 5.6 steps 1 to 3.

**Evidence:** the research behind this plan is private evidence kept in the project's shared ledger and is not distributed with the repository. The plan and the spec carry every fact a task depends on: the systemd version per distribution and what its D-Bus interface exposes, the PAM layout per family and display manager, the lock behavior per package manager, and the runtime's symbol floor (GLIBC 2.34, GLIBCXX 3.4.30, spec section 4; re-derive with `objdump -T` on the payload's `libtensorflowlite_c.so` against each distribution's glibc and libstdc++ packages). Each fact names its primary source in the task that uses it: upstream systemd sources, each distribution's package database and source packages, pacman's and rpm's sources, the upstream display-manager sources, and the files of this repository. A worker without the notes can re-derive any of them from those sources.

Out of scope: Fedora and Ubuntu rows and recipes, the Arch SDDM row (spec 5.6 step 4, after the pilot), P5 (no GDM row here), the qualification run of 5.4 (it needs the owner's separate authorization for live tests), the ADR-0043 amendment beyond the paragraph Task 11 needs, and publishing the payload anywhere.

## Pull requests

| PR | Tasks | Subject | Ends with |
|---|---|---|---|
| 1 | 1 to 4 | `test(backend): pin the password floor across a daemon stop (P1 to P4)` | Task 4 Step 6, the gate |
| 2 | 5 to 11 | `feat(backend): admit platforms from one table` | Task 11 Step 9, the gate |
| 3 | 12 to 16 | `feat(backend): admit Arch with Plasma Login and LightDM` | Task 16 Step 5, the gate |

Each PR is a branch off the previous one's merge and merges on its own. PR 2 changes no behavior on Debian 12 apart from the tier line the spec asks for (5.2). PR 3 is the first that admits a new combination, and it admits exactly two Arch rows, Plasma Login and LightDM, as the spec's 5.6 step 3 names them. The Arch SDDM row is not part of PR 3: it follows later (spec 5.6 step 4), after the pilot's lessons.

## Global Constraints

- Toolchain for every command: `cargo +1.88.0`. MSRV 1.88: no let-chains.
- Three things never break: authentication correctness, the password fallback, biometric privacy. Every PAM path that is not a confirmed grant stays `PAM_IGNORE`; no task adds a `PAM_ABORT` or `PAM_AUTH_ERR` path.
- Tests never write real system paths: private `mkdtemp` trees, the `Scripted` host, `testenv::lock()` (common) and `crate::testenv::ENV_LOCK` (cli). No task touches `/etc/pam.d`, `/etc/irlume`, installed units, packages, the TPM or a camera. The one observation of a real system is Task 10's capture on archhost, which is read-only.
- Every `unsafe` block has a `// SAFETY:` comment; new public fallible functions document `# Errors`.
- Everything written into the repository: plain punctuation, no em dashes (check `grep -nP '\x{2014}' <files>`), and the attribution rule of the root `AGENTS.md` ("Commits and pull requests").
- No `Request` or `Response` change. `--json` output does not change.
- The receipt format (`version`, four SHA-256 fields), the selector record and the Hybrid restore do not change (spec 5.7).
- Systemd majors admitted: Debian 12 at 252, Arch at 262. Admission is by major, read as the leading decimal number of `Manager.Version` (spec 5.1).
- pacman is busy when `db.lck` exists in its configured database directory (spec 5.1), as libalpm locks it. The directory comes from `pacman-conf DBPath` at admission (`/var/lib/pacman/` on archhost), never from a compiled-in path; when that query fails or its reply is not one absolute path, admission refuses (Task 8).
- TUI label, exact: `admitted, not yet live-qualified on this system` (spec 5.2).
- Publishing the payload on any channel waits for the two holds of spec section 2. Built packages are installed only by the owner.
- Commits: `git commit -S -s`, one `Signed-off-by`, subject `type(scope): summary`, no other trailer.

## Review Focus

- A derivative distribution whose os-release says `ID=endeavouros` or `ID=manjaro` with `ID_LIKE=arch`: it must get no row and a refusal naming its `ID`, never the Arch row (Task 5 `os_release_of_arch_selects_the_arch_family_only`).
- A pacman lock left behind by a crash (pacman's or irlume's own): a `Busy` refusal naming `db.lck` in the directory `pacman-conf DBPath` reports (`/var/lib/pacman/db.lck` on archhost), and irlume removes `db.lck` only while it is still the file irlume created. The identity check and the unlink are not atomic, so the removal is best effort: if `db.lck` is deleted and recreated between them, the guard can remove the new file, a window that only an administrator deleting the lock mid-transaction opens and that irlume does not support (Task 8, `a_leftover_pacman_lock_refuses_and_is_never_removed`, `the_pacman_lock_is_removed_only_while_it_is_the_file_irlume_created`). A `DBPath` that cannot be read refuses admission rather than guessing a lock path (Task 12 `an_arch_dbpath_that_cannot_be_read_refuses`).
- A Plasma Login upgrade that changes the vendor PAM file after `irlume login enable`: the stack still carries irlume's lines but is no longer exactly the recipe, so admission refuses and names `sudo irlume login enable --apply` (Task 13 `a_wired_override_whose_vendor_copy_moved_on_is_not_the_recipe`).
- A systemd version string outside the plain form (`263~rc1-7.fc46`, `262`, `v262`, empty): read by major or refused naming `Manager.Version`, never matched by prefix (Task 5 `systemd_major_reads_the_leading_number`, Task 7 `a_major_without_a_fixture_is_refused_naming_the_version`).
- A qualification record for a PAM stack that has since changed (a display-manager upgrade, a rewiring that changes a vendor file, or an update to an included stack such as `system-login` with the greeter file untouched): the stack digest differs, so the row reads as admitted again (Task 11 `a_record_for_another_pam_stack_leaves_the_tier_admitted`, Task 13 `the_recipe_digest_names_the_exact_stack`, `a_changed_included_stack_changes_the_digest_and_the_tier`).
- A qualification record that names another build, is malformed, oversized or a symlink: the tier stays admitted and admission is unchanged (Task 11 `a_record_for_another_build_leaves_the_tier_admitted`, `an_untrusted_or_malformed_record_is_no_qualification`).

## File Map

| Path | Responsibility | Tasks |
|---|---|---|
| `crates/irlume-common/src/client.rs` | Socket client; tests pin the return on close, reset and a stopped socket | 1 |
| `crates/irlume-pam/tests/pamwrap.rs` | PAM stack tests: close, reset, typed password on the greeter recipe | 2 |
| `crates/irlume-pam/src/lib.rs` | `DAEMON_REPLY_BUDGET` | 3 |
| `docs/security/PAM_REPLY_BUDGET.md` (new) | P2 measurement method and record | 3 |
| `crates/irlume-cli/tests/backend_systemd/transaction.rs` | Stop-order pins; family-aware transaction tests | 4, 7, 8, 12 |
| `crates/irlume-common/src/backend_platform.rs` (new) | The admission table and its readers | 5, 11, 12 |
| `crates/irlume-common/src/backend_receipt.rs` | Receipt verified against the family's stock bytes | 5 |
| `crates/irlume-common/src/backend_env.rs`, `tests/backend_env.rs` | ORT row of the payload contract per family | 6 |
| `crates/irlume-daemon/src/backend_runtime.rs`, `backend_payload.rs` | Pass the family's units to the contract | 6 |
| `crates/irlume-cli/src/backend_systemd.rs`, `backend_systemd/admit.rs` | Adapter and admission read the family and row | 7, 8, 13 |
| `crates/irlume-common/src/backend.rs`, `platform.rs` | Package locks per manager; `pacman-conf` tool | 8 |
| `crates/irlume-cli/src/backend_systemd/capture.rs` (new) | Recording host and fixture writer | 9 |
| `crates/irlume-cli/src/main.rs` | `backendcapture` developer command | 9 |
| `crates/irlume-cli/tests/fixtures/backend-arch-262.json` (new) | The archhost capture | 10 |
| `crates/irlume-cli/tests/backend_systemd/scripted.rs`, `admission.rs` | Replay per fixture and family | 7, 9, 10, 12, 13 |
| `crates/irlume-cli/src/backend_control.rs`, `tui.rs` | Tier in `auth backend status` and the Preferences page | 11 |
| `crates/irlume-cli/src/pamwire.rs` | `greeter_recipe_current` | 13 |
| `packaging/arch/10-ort.conf` (new) | The Arch family's stock drop-in bytes; installed by the capable base | 5, 14 |
| `packaging/arch/PKGBUILD`, `packaging/arch-git/PKGBUILD` (generated), `packaging/arch/test-litert-packages.py` (new) | Arch capable base and its check | 14, 15 |
| `packaging/debian/build-litert-backend.sh`, `packaging/debian/nfpm-litert-backend.yaml` | One payload manifest and builder for deb and archlinux | 15 |
| `docs/reference/COMMANDS.md`, `docs/reference/TUI.md`, `docs/security/LITERT_OPT_IN_QUALIFICATION.md`, `docs/architecture/adr/0043-machine-wide-inference-backend.md`, `CHANGELOG.md` | Docs | 9, 11, 16 |

Gate at the end of each PR (root `AGENTS.md`, with the toolchain pinned):

```sh
cargo +1.88.0 fmt --all --check
cargo +1.88.0 clippy --locked --all-targets -- -D warnings
cargo +1.88.0 clippy --locked -p irlume-vision -p irlume-auth -p irlume-daemon --features irlume-daemon/litert-backend --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.88.0 doc --workspace --no-deps --locked --document-private-items
cargo +1.88.0 build --release --locked
./scripts/run-tests-guarded.sh --min 2720 -- cargo +1.88.0 test --workspace --locked
IRLUME_REQUIRE_PAM_TOOLS=1 ./scripts/run-tests-guarded.sh --min 59 -- cargo +1.88.0 test -p irlume-pam --locked -- --include-ignored --test-threads=1
python3 -B scripts/ci/sync-docs.py --check
grep -rnP '\x{2014}' $(git diff --name-only origin/main...HEAD) || true
```

Expected: every `test result: ok`, the guarded runners print their `run-tests-guarded:` pass line, the sync check exits 0, and the last grep prints nothing.

---

## PR 1: prerequisites P1 to P4

P4 is qualified by profile: a typed password sends no daemon request on the `ondemand` profile. Under `facefirst` (older or undetected GDM, `pamwire.rs:1585-1617`) the module skips the active password probe (`crates/irlume-pam/src/lib.rs:684-691, 764-776`), so the face request precedes the password; there the password floor rests on P1 and P3, with a silent daemon bounded by the reply budget. The wiring is not changed in this plan.

Note: Task 2's session-phase test (`pamwrap_daemon_failing_in_the_session_phase_still_opens_the_session`) is added to the already executed PR 1 branch as a follow-up commit before that pull request merges.

### Task 1: The client returns at once on a closed or reset connection (P1)

**Files:**
- Modify: `crates/irlume-common/src/client.rs` (tests module only, beside `server_closing_without_a_reply_is_unexpected_eof` at `:1201-1223`)

**Interfaces:**
- Consumes: `pub fn request_with_timeout(req: &Request, rw_timeout: Duration) -> io::Result<Response>` (`client.rs:259`), the test helper `sock(tag: &str) -> PathBuf` (`:725`).
- Produces: nothing new outside the tests.

The read loop returns any result but `WouldBlock`, `TimedOut` and `Interrupted` (`client.rs:641-650`), so EOF and `ECONNRESET` return on the first read. These tests pin that with time bounds, which no test of `request_with_timeout`'s close or reset path does today (the existing timed tests in `client.rs` cover the poll deadline; check with `grep -n elapsed crates/irlume-common/src/client.rs`). On Linux a Unix stream peer closed with unread data in its receive queue reports `ECONNRESET` to the other end (`net/unix/af_unix.c`, `unix_release_sock`).

- [ ] **Step 1: Write the four tests,** each under `let _g = testenv::lock();` with `IRLUME_SOCKET` set to a `sock(..)` path and removed at the end, the server on a joined `std::thread`:
  - `a_closed_connection_returns_before_the_read_budget`: the server reads the request line, then drops the stream. `let started = Instant::now(); let err = request_with_timeout(&Request::Ping, Duration::from_secs(25)).unwrap_err();` then `assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof); assert!(started.elapsed() < Duration::from_secs(2));`
  - `a_reset_connection_returns_before_the_read_budget`: the server accepts, reads one byte with `(&stream).read(&mut [0u8; 1])` (which blocks until the request arrives), then drops the stream. The client sends the request in one write, so the rest of it stays unread and Linux resets the peer. `UnixStream::peek` is not used: it is unstable on Rust 1.88 (E0658). Same call; `assert_eq!(err.kind(), io::ErrorKind::ConnectionReset); assert!(started.elapsed() < Duration::from_secs(2));`
  - `a_stopped_socket_refuses_at_once`: bind and drop a listener so the file stays with nobody listening (as `missing_daemon_error_names_the_service_and_the_fix` does). `assert!(matches!(err.kind(), ConnectionRefused | ConnectionReset | BrokenPipe)); assert!(started.elapsed() < Duration::from_secs(1));`
  - `a_silent_daemon_is_held_exactly_to_the_read_budget`: the server reads the line and waits on an `mpsc` receiver; the client uses `Duration::from_millis(400)`. `assert_eq!(err.kind(), io::ErrorKind::TimedOut); assert!(started.elapsed() >= Duration::from_millis(400)); assert!(started.elapsed() < Duration::from_secs(2));` then the test sends to release the server.

- [ ] **Step 2: Run them,** one filter per run (the test harness takes one): `for t in a_closed_connection a_reset_connection a_stopped_socket a_silent_daemon; do cargo +1.88.0 test --locked -p irlume-common --lib -- "$t" || break; done`. Expected: four runs, each `test result: ok. 1 passed`. These pin behavior that exists, so they pass first.

- [ ] **Step 3: Prove they bite.** Temporarily change the `result => return result` arm (`client.rs:649`) so `Ok(0)` also loops; then run `cargo +1.88.0 test --locked -p irlume-common --lib -- a_closed_connection`. Expected: `a_closed_connection_returns_before_the_read_budget` FAILS on the elapsed assertion after 25 s. Revert the change; `git diff --stat` shows only the test additions.

- [ ] **Step 4: Commit.** `git commit -S -s -m "test(client): pin the return at once on a closed, reset or stopped socket"`

### Task 2: The PAM module leaves for the password at once, and on `ondemand` a typed password reaches no daemon (P1, P4)

**Files:**
- Modify: `crates/irlume-pam/tests/pamwrap.rs` (helpers beside `serve` and `serve_garbage` at `:716-755`; tests after `pamwrap_typed_password_never_fires_the_camera` at `:2250`)

**Interfaces:**
- Consumes: `Harness::try_new`, `Harness::write_service`, `Harness::run`, `Harness::auth_line(control, args) -> String` (`:307`), `serve(sock, respond) -> Arc<Mutex<Vec<Request>>>`.
- Produces: test helpers `fn serve_then_close(sock: &Path) -> Arc<AtomicUsize>` (reads the request line, drops the stream, counts connections) and `fn serve_then_reset(sock: &Path) -> Arc<AtomicUsize>` (reads one byte of the request, which blocks until it arrives, then drops the stream with the rest unread, counts).

With `ondemand`, a transport error never falls back to another request (crate `AGENTS.md`, "Three other bounded paths"), so each authentication-phase test below sees exactly one connection; the session-phase test sees one per session request. P4's first half: on `ondemand`, a non-empty typed token returns `PAM_IGNORE` before any request (`lib.rs:764-778`); the existing test covers `unseal` alone, these cover the line irlume writes for a greeter. Under `facefirst` the probe is skipped and only a token already cached is seen (`lib.rs:764-776`), so the face request goes first; the `facefirst` test below pins that the password still follows at once when the daemon closes or resets (P1). On that path a transport error returns `UnsealAttempt::Failed` (`lib.rs:1470-1487`), which falls back to no second request (`lib.rs:838-844`).

- [ ] **Step 1: Write the tests,** each `#[ignore = "needs pam_wrapper + pamtester (CI installs them; see this file's header)"]`:
  - `pamwrap_daemon_closing_mid_request_leaves_the_password_at_once`: service `irlume-closed` with `h.auth_line("sufficient", "unseal ondemand")` then `"auth required pam_permit.so"`; `serve_then_close`; input `"\n"` (empty Enter selects face). Assert `ok` (the stand-in password module decided), the counter is `1`, and the run took under 5 s (`Instant` around `h.run`).
  - `pamwrap_daemon_resetting_mid_request_leaves_the_password_at_once`: the same with `serve_then_reset`.
  - `pamwrap_greeter_recipe_typed_password_reaches_no_daemon`: service `plasmalogin` with the auth lines irlume writes on archhost's `/etc/pam.d/plasmalogin`, in order: `h.auth_line("optional", "begin reseal service=plasmalogin")`, `h.auth_line("sufficient", "unseal ondemand kr defer_wallet")`, `"auth required pam_permit.so"` (stand-in for `include system-login`), `h.auth_line("optional", "reseal")`; `serve(&h.socket, |_| grant())`; input `"hunter2\n"`. Assert `ok` and `log.lock().unwrap().is_empty()`. The session half against a daemon that answers (`ResealPassword`, `UnsealKeyring`) stays pinned by `pamwrap_reseal_stashes_on_auth_and_reseals_on_session`.
  - `pamwrap_daemon_failing_before_a_facefirst_password_leaves_it_at_once`: service `irlume-facefirst` with `h.auth_line("sufficient", "unseal facefirst")` then `"auth required pam_permit.so"` (stand-in for `pam_unix`), as irlume writes for older or undetected GDM; input `"hunter2\n"`. Run once against `serve_then_close` and once, on a fresh socket, against `serve_then_reset`. Each run: assert `ok` (the stand-in password module decided), the counter is at least `1` (on `facefirst` the face request reaches the daemon before the password; that is what this test covers) and the run took under 5 s.
  - `pamwrap_daemon_failing_in_the_session_phase_still_opens_the_session`: P4's second half. A typed-password sign-in sends `ResealPassword` and then `UnsealKeyring` when the session opens (`open_session`, `try_reseal_session` and `deliver_keyring_secret` in `lib.rs`). Service `irlume-session-closed` with the stack of `pamwrap_reseal_stashes_on_auth_and_reseals_on_session`: `format!("auth required {}", h.set_items.display())`, `h.auth_line("required", "reseal")`, `"auth required pam_permit.so"`, `format!("session required {} reseal", h.module.display())`, `"session required pam_permit.so"`. Run `h.run(.., &["authenticate", "open_session", "close_session"], "", Some("hunter2"))` once against `serve_then_close` and once, on a fresh socket, against `serve_then_reset`. Each run: assert `ok` (the session opened: both session lines returned `PAM_IGNORE` and `pam_permit.so` decided), the counter is `2` (the reseal, then the delivery query, each failing on its own connection with no retry) and the run took under 5 s.

- [ ] **Step 2: Run them,** one filter per run (the test harness takes one): `IRLUME_REQUIRE_PAM_TOOLS=1 cargo +1.88.0 test --locked -p irlume-pam --test pamwrap -- pamwrap_daemon_ --include-ignored --test-threads=1`, then the same with `pamwrap_greeter_recipe_` in place of `pamwrap_daemon_`. Expected: `test result: ok. 4 passed`, then `test result: ok. 1 passed`. With the tools missing the variable makes them fail; install `pam_wrapper` and `pamtester` (or set `PAM_WRAPPER_SO`) rather than report a pass.

- [ ] **Step 3: Prove the time bound bites.** Temporarily make `serve_then_close` sleep 30 s before the drop; Step 2 must fail on the 5 s assertion for the close test and the close runs of the `facefirst` and session tests only. Revert.

- [ ] **Step 4: Commit.** `git commit -S -s -m "test(pam): pin the password floor on a closed or reset daemon and a typed greeter password"`. On the executed PR 1 branch the session-phase test lands as its own follow-up commit: `git commit -S -s -m "test(pam): open the session at once when the daemon fails after a typed password (P4)"`.

### Task 3: The wait bound for a silent daemon, from measurement (P2)

**Files:**
- Modify: `crates/irlume-pam/src/lib.rs:1736-1742`
- Create: `docs/security/PAM_REPLY_BUDGET.md`
- Modify: `docs/security/LITERT_OPT_IN_QUALIFICATION.md` (one sentence under "Release holds" linking the new page)

**Interfaces:**
- Produces: `const DAEMON_REPLY_BUDGET: Duration = Duration::from_secs(25);` in `crates/irlume-pam/src/lib.rs`, used by `fn request(req: &Request) -> std::io::Result<Response>` as `request_with_timeout(req, DAEMON_REPLY_BUDGET)`. Its doc comment names `docs/security/PAM_REPLY_BUDGET.md` and says the value changes only with a recorded measurement.

The number stays 25 s in this PR: the spec forbids cutting it unmeasured (section 8, call 2), and the measurement needs a camera and the owner's authorization, which no task here has. This task fixes the method so the run is repeatable and the later change is one constant and one test value.

- [ ] **Step 1: Write the failing test** in the `lib.rs` tests module: `daemon_reply_budget_is_the_recorded_bound`: `assert_eq!(DAEMON_REPLY_BUDGET, Duration::from_secs(25));` and `assert!(include_str!("lib.rs").contains("request_with_timeout(req, DAEMON_REPLY_BUDGET)"));`

- [ ] **Step 2: Run it.** `cargo +1.88.0 test --locked -p irlume-pam --lib daemon_reply_budget`. Expected: FAIL to compile, `cannot find value DAEMON_REPLY_BUDGET`.

- [ ] **Step 3: Add the constant** and use it in `request`; keep the existing doc sentence about capture, liveness and match.

- [ ] **Step 4: Run it.** Same command. Expected: `test result: ok. 1 passed`. Then `try_verify_prompts_one_action_line_from_the_reply_situation` (it reads `lib.rs` as text) still passes: `cargo +1.88.0 test --locked -p irlume-pam --lib`.

- [ ] **Step 5: Write `docs/security/PAM_REPLY_BUDGET.md`** with these sections and values:
  - **What is bounded:** one number for every install, Hybrid included, because the module cannot know the engine without the socket (spec P2). It covers every request a sign-in and a session opening send: `Health` and `FaceSensorStatus` (already under their own 1.5 s deadline), `UnsealPassword` or `Authenticate`, `ResealPassword` and `UnsealKeyring`. The wallet-salt helper keeps its own 15 s (`client.rs:41`).
  - **Machine:** the slowest supported machine the owner names, recorded by CPU model, memory and storage; both engines.
  - **States:** cold (`sudo systemctl stop irlumed.service`, socket left active, so the request socket-activates the daemon) and warm.
  - **Runs:** 10 per engine, state and request kind on the CLI stand-ins, plus a confirmed sign-in: a live enrolled face at the real greeter for the face kinds, a typed-password sign-in for the session kinds.
  - **Timing and decision rule:** the method lives in `docs/security/PAM_REPLY_BUDGET.md` and this plan does not restate it. In short: each run is timed on the client side with a CLI stand-in (`irlume identify` for the face kinds, `irlume status` for the session kinds); no stand-in performs the TPM work, so for each request kind that unseals, the TPM-work time observed in a confirmed sign-in on the same machine (the `span_us` of its operation in a trace recording) is added to the measured time; a campaign with no confirmed sign-in for an unsealing kind sets no bound. `DAEMON_REPLY_BUDGET` stays 25 s until a recorded campaign changes it.
  - **Record:** the table in that document, which each campaign appends to; the change to `DAEMON_REPLY_BUDGET` cites its campaign's rows.

- [ ] **Step 6: Check the docs.** `python3 -B scripts/ci/sync-docs.py --check` exits 0; `grep -nP '\x{2014}' docs/security/PAM_REPLY_BUDGET.md` prints nothing.

- [ ] **Step 7: Commit.** `git commit -S -s -m "docs(pam): name the daemon reply budget and record how it is measured (P2)"`

### Task 4: The transaction stops the socket before the service on every path (P3)

**Files:**
- Modify: `crates/irlume-cli/tests/backend_systemd/transaction.rs`

**Interfaces:**
- Consumes: `Scripted::running()`, `host.script.stop_refused`, `host.before(event, later) -> bool`, `switch(host, Backend, bool)`, `MANUAL_STOP: [&str; 2]` (`backend_systemd.rs:60-63`), `UNITS` order (`:66`).

`Systemd::stop` walks `UNITS`, socket first, returns on the first failed stop and proves both units dead with nothing bound to `/run/irlume.sock` (`backend_systemd.rs:973-1042`). `a_litert_switch_runs_in_the_admitted_order` pins the order for LiteRT only. Stopping the socket does not close the listener the running daemon inherited through socket activation, so only with both units stopped does `connect()` fail at once; between the two stops a client can still connect, and a request accepted then is closed when the daemon stops (spec P3). These tests pin the order only. The client half of that window is pinned by Task 1's closed-connection tests, and the live half is measured in spec 5.4 (the "service mid-restart" state).

- [ ] **Step 1: Write the tests:**
  - `the_socket_stops_before_the_service_on_both_targets`: for LiteRT (`serving(&mut host)`, then `switch(host, Backend::LiteRt, true)`) and for the Hybrid restore (`host.record = Err(SelectionError::Invalid)`, `switch(host, Backend::Hybrid, true)`): `assert!(host.before("stop irlumed.socket", "stop irlumed.service"))` and `assert!(host.before("stop irlumed.service", "bound:/run/irlume.sock"))`.
  - `a_refused_socket_stop_never_stops_the_service`: `stop_refused.insert(SOCKET_UNIT)`, both targets: outcome `Err(ActivationError::Quiescence(QuiesceReason::StopFailed))` and `!host.log.iter().any(|l| l == "run:Systemctl --system stop irlumed.service")`.
  - `manual_stop_names_the_socket_first`: `assert_eq!(MANUAL_STOP, ["systemctl stop irlumed.socket", "systemctl stop irlumed.service"]);`

- [ ] **Step 2: Run them,** one filter per run: `for t in the_socket_stops a_refused_socket_stop manual_stop_names; do cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- "$t" || break; done`. Expected: every run `test result: ok`, three tests passed in all.

- [ ] **Step 3: Prove they bite.** Swap the two entries of `UNITS`; Step 2 fails in the first two tests. Revert.

- [ ] **Step 4: Run the crate.** `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd`. Expected: `test result: ok`.

- [ ] **Step 5: Commit.** `git commit -S -s -m "test(backend): pin the socket-first stop on every transaction path (P3)"`

- [ ] **Step 6: PR 1 gate.** Run the gate under [File Map](#file-map). No CHANGELOG entry: nothing a user sees changed.

---

## PR 2: the admission table

### Task 5: The table, the platform gate and the receipt's stock bytes

**Files:**
- Create: `crates/irlume-common/src/backend_platform.rs`, and `packaging/arch/10-ort.conf` with exactly `[Service]\nEnvironment="ORT_DYLIB_PATH=/usr/lib/libonnxruntime.so"\n` (the Arch family's stock drop-in bytes; no package installs it until Task 14)
- Modify: `crates/irlume-common/src/lib.rs` (`pub mod backend_platform;`), `crates/irlume-common/src/backend_receipt.rs:33-36, 161-198, 228-245, 294-312, 429-439`, `crates/irlume-cli/src/backend_control.rs:91`, `crates/irlume-cli/src/backend_systemd.rs:1804-1815`

**Interfaces:**
- Produces, in `irlume_common::backend_platform`:
  - `pub enum Release { Version(&'static str), Rolling }` (`Rolling`: `VERSION_ID` absent).
  - `pub enum PackageManager { Dpkg, Pacman }`.
  - `pub enum PamWiring { LightDmPrivateView, SharedStack { service: &'static str } }`.
  - `pub struct StockUnits { pub service: &'static [u8], pub socket: &'static [u8], pub ort_drop_in: &'static [u8], pub ort_dylib_path: &'static str }`.
  - `pub struct StockUnitValues { pub service_wants: &'static [&'static str], pub service_mounts: &'static [&'static str], pub base_requires: &'static [&'static str], pub conflicts: &'static [&'static str], pub service_type: &'static str, pub restart: &'static str, pub notify_access: &'static str, pub configuration_directory_mode: u32 }` and `pub const STOCK_V1: StockUnitValues` with the values now in `backend_systemd.rs:607-620, 656` and `admit.rs:493-521`: wants `["irlumed.socket", "tmp.mount"]`, mounts `["/etc/irlume", "/var/tmp"]`, base requires `["-.mount", "sysinit.target", "system.slice"]`, conflicts `["shutdown.target"]`, `simple`, `on-failure`, `main`, `0o755`.
  - `pub struct SystemdMajor { pub major: u32, pub fixture: &'static str, pub socket_service_absent: &'static [u8], pub stock: &'static StockUnitValues }`.
  - `pub struct DisplayManagerRow { pub id: &'static str, pub unit: &'static str, pub pam: PamWiring }`.
  - `pub struct PlatformFamily { pub id: &'static str, pub os_id: &'static str, pub release: Release, pub systemd: &'static [SystemdMajor], pub units: &'static StockUnits, pub package_manager: PackageManager, pub display_managers: &'static [DisplayManagerRow] }` with `pub fn major(&self, manager_version: &str) -> Option<&SystemdMajor>`, `pub fn row(&self, unit: &str) -> Option<&DisplayManagerRow>` and `pub fn stock_exec_env(&self) -> [(&'static str, &'static str); 8]` (the six model paths and the socket as today, the eighth `ORT_DYLIB_PATH` from `units.ort_dylib_path`).
  - `pub static DEBIAN_12: PlatformFamily`: id `debian-12`, os_id `debian`, `Release::Version("12")`, one major `252` with fixture `backend-bookworm-252.json`, the absence diagnostic now at `backend_systemd.rs:78` and `&STOCK_V1`; units `include_bytes!` of `packaging/systemd/irlumed.service`, `packaging/systemd/irlumed.socket`, `packaging/debian/10-ort.conf` and `/opt/irlume/onnxruntime/lib/libonnxruntime.so`; `Dpkg`; one row `debian-12-lightdm`, `lightdm.service`, `LightDmPrivateView`.
  - `pub static ARCH: PlatformFamily`, the Arch family identity only: id `arch`, os_id `arch`, `Release::Rolling`, `systemd: &[]` (no admitted major), units `include_bytes!` of `packaging/systemd/irlumed.service`, `packaging/systemd/irlumed.socket`, `packaging/arch/10-ort.conf` and `/usr/lib/libonnxruntime.so`, `Pacman`, `display_managers: &[]`. Identifying a host and admitting it are two steps. `installed_family()` recognizes Arch by its os-release identity alone, with no display-manager row, and Task 10's capture needs only that: it runs on `Installed`, whose `stock_daemon` calls `installed_family()`. Admission is the step that refuses: from Task 7 on, it refuses a recognized family with no display-manager row (`no admitted display-manager row for this family`) and a systemd major with no fixture (`Manager.Version`). Task 12 fills in the major and the rows.
  - `pub static FAMILIES: &[&PlatformFamily] = &[&DEBIAN_12, &ARCH];`
  - `pub fn systemd_major(version: &str) -> Option<u32>`: the leading ASCII digits, which must be followed by the end, `.`, `-` or `~`.
  - `pub fn family_for_os_release(text: &str) -> Option<&'static PlatformFamily>`: `ID` once and equal to `os_id`; `VERSION_ID` once and equal for `Version`, absent for `Rolling`; quoting as `bookworm` accepts today (`backend_receipt.rs:294-312`); over 8192 bytes is `None`.
  - `pub fn installed_family() -> io::Result<&'static PlatformFamily>`: identifies the host only. It reads `OS_RELEASE_PATH` through `trusted_open` and returns the family whose os-release identity matches (`family_for_os_release`), whether or not that family has a major or a display-manager row; it never checks admission. Not x86_64 or no matching identity is `io::ErrorKind::Unsupported` with `"backend package requires a known distribution: debian 12, arch"`, the list built from every family in `FAMILIES`, so it names the identities it knows.
- Changes: `verify_platform` and `bookworm` are removed; `Receipt::verify_installed(&self) -> io::Result<VerifiedInstall>` calls `installed_family()` and checks the three files against `family.units`; `VerifiedInstall` gains `pub family: &'static PlatformFamily`. `STOCK_EXEC_ENV` stays for now and is removed in Task 7. `backend_control::read_litert_eligibility` and `Installed::stock_daemon` call `installed_family()` where they called `verify_platform()`.

- [ ] **Step 1: Write the failing tests** in `backend_platform.rs`:
  - `os_release_selects_a_family_by_id_and_release_only`: `"ID=debian\nVERSION_ID=\"12\"\n"` gives `debian-12`; `None` for `"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"12\"\n"`, `"ID=debian\nVERSION_ID=\"13\"\n"`, `"ID=debian\nID=debian\nVERSION_ID=\"12\"\n"`, `"ID=debian\nVERSION_ID=\"12\" \"13\"\n"` (the moved cases of `backend_receipt_platform_does_not_infer_debian_from_like_or_repeated_keys`, which is deleted).
  - `systemd_major_reads_the_leading_number` (the version strings are the `systemd` package versions in each distribution's package database on 2026-11-30: Debian bookworm, Arch `core`, Fedora 44, Ubuntu 24.04 `noble-updates`; `263~rc1-7.fc46` is a synthetic pre-release in Fedora's form; the running value is `Manager.Version` on `org.freedesktop.systemd1`): `252.39-1~deb12u2` 252, `262.2-1-arch` 262, `259.10-1.fc44` 259, `255.4-1ubuntu8.19` 255, `263~rc1-7.fc46` 263, `262` 262; `None` for `""`, `"v262"`, `"252x"`.
  - `every_major_names_a_fixture_that_exists`: for every family and major, `Path::new(env!("CARGO_MANIFEST_DIR")).join("../irlume-cli/tests/fixtures").join(major.fixture)` is a file.
  - `the_debian_family_keeps_the_v1_stock_bytes` (source: this repository's `packaging/` files and `crates/irlume-common/src/backend_receipt.rs:38-63`): `DEBIAN_12.units.ort_drop_in == b"[Service]\nEnvironment=\"ORT_DYLIB_PATH=/opt/irlume/onnxruntime/lib/libonnxruntime.so\"\n"` and `DEBIAN_12.stock_exec_env() == STOCK_EXEC_ENV`.
  - `rows_are_unique_within_and_across_families`: no two families share `(os_id, release)`; no row id repeats; no unit repeats within a family.
  - `os_release_of_arch_selects_the_arch_family_only` (moved here from Task 12, since this task adds the identity): `"ID=arch\nBUILD_ID=rolling\n"` gives `arch`; `None` for `"ID=endeavouros\nID_LIKE=arch\n"`, `"ID=manjaro\nID_LIKE=arch\nVERSION_ID=26.0\n"`, `"ID=arch\nVERSION_ID=1\n"`, `"ID=arch\nID=arch\n"`.
  - `the_arch_family_ships_its_own_ort_drop_in` (moved here from Task 12): `ARCH.units.ort_drop_in == include_bytes!("../../../packaging/arch/10-ort.conf")`, its text contains `ORT_DYLIB_PATH=/usr/lib/libonnxruntime.so`, and `ARCH.units.service == DEBIAN_12.units.service`.
  - `the_arch_identity_admits_nothing_yet`: `ARCH.systemd` and `ARCH.display_managers` are empty; `ARCH.major("262.2-1-arch")` and `ARCH.row("plasmalogin.service")` are `None`; the `installed_family` message names both `debian 12` and `arch`, because identification does not depend on rows.

- [ ] **Step 2: Run them.** `cargo +1.88.0 test --locked -p irlume-common --lib backend_platform`. Expected: FAIL to compile, `unresolved module backend_platform`.

- [ ] **Step 3: Implement** the module and the receipt change.

- [ ] **Step 4: Run** the module tests, then `cargo +1.88.0 test --locked -p irlume-common --lib backend_receipt` and `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd`. Expected: all `ok`; the receipt tests pass unchanged apart from the moved platform case.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): one admission table with the Debian 12 family and the Arch identity (spec 5.1)"`

### Task 6: The payload contract takes the family's ORT path

**Files:**
- Modify: `crates/irlume-common/src/backend_env.rs:164-167, 214-224` and its tests, `crates/irlume-common/tests/backend_env.rs:76`, `crates/irlume-daemon/src/backend_runtime.rs:257-274`, `crates/irlume-daemon/src/backend_payload.rs` (the `check_payload_env` call in `mod enabled`)

**Interfaces:**
- Changes: `pub fn check_payload_env(environment: impl IntoIterator<Item = (OsString, OsString)>, units: &StockUnits) -> Result<(), Refusal>`. The `ORT_DYLIB_PATH` row becomes `Contract::OrtRuntime { key: "ORT_DYLIB_PATH" }`, admitting exactly `units.ort_dylib_path` and refusing any other value as `Refusal::Value("ORT_DYLIB_PATH")`. Both daemon callers pass `installed_family()?.units`; an error there refuses LiteRT start-up with the existing wording.

- [ ] **Step 1: Write the failing test** in `backend_env.rs`: `the_ort_row_admits_only_the_family_path`: with `DEBIAN_12.units`, `/opt/irlume/onnxruntime/lib/libonnxruntime.so` passes and `/usr/lib/libonnxruntime.so` gives `Err(Refusal::Value("ORT_DYLIB_PATH"))`; with a test-local `StockUnits { ort_dylib_path: "/usr/lib/libonnxruntime.so", .. }` the verdicts swap.

- [ ] **Step 2: Run it.** `cargo +1.88.0 test --locked -p irlume-common --lib backend_env`. Expected: FAIL to compile (wrong number of arguments).

- [ ] **Step 3: Implement,** updating every caller and `tests/backend_env.rs`.

- [ ] **Step 4: Run** `cargo +1.88.0 test --locked -p irlume-common`, then `cargo +1.88.0 build --locked -p irlume-cli` and `cargo +1.88.0 test --locked -p irlume-daemon --features litert-backend backend_`. Expected: `test result: ok` in each.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): check the ORT runtime path the family's base package pins"`

### Task 7: The systemd adapter admits by family, major and display manager

**Files:**
- Modify: `crates/irlume-cli/src/backend_systemd.rs:78, 127-172, 557-567, 602-673, 759-816, 819-869, 1181-1191, 1731-1861`, `crates/irlume-cli/src/backend_systemd/admit.rs:21-34, 194-229, 256-296, 493-521, 568-600, 628-681`, `crates/irlume-cli/tests/backend_systemd/scripted.rs:150-210, 398-500`, `admission.rs`, `transaction.rs`, `crates/irlume-cli/tests/fixtures/backend-bookworm-252.json`, `crates/irlume-common/src/backend_receipt.rs:38-63` (`STOCK_EXEC_ENV` removed), `crates/irlume-common/src/backend_env.rs` tests (`:260`, `:357`), `crates/irlume-common/tests/backend_env.rs:76`, and Task 5's `the_debian_family_keeps_the_v1_stock_bytes`, whose comparison with `STOCK_EXEC_ENV` becomes the eight literal pairs now at `backend_receipt.rs:39-63`

**Interfaces:**
- Produces: `Host::family(&mut self) -> io::Result<&'static PlatformFamily>` (Installed: `installed_family()`; Scripted: the family it was built for). `Scripted::on(fixture: &'static str, family: &'static PlatformFamily) -> Self`; `Scripted::running()` stays `Scripted::on(BOOKWORM_252, &DEBIAN_12)` at `Phase::Running`.
- Changes: `Snapshot.display_manager: Option<DisplayManagerSeen>` with `pub(crate) struct DisplayManagerSeen { pub unit: String, pub object: String, pub alias: String }`: the adapter resolves `display-manager.service` with `GetUnit`, reads that object's `Unit.Id`, requires `LoadState == "loaded"`, and resolves `GetUnit(<Id>)` to the same object. `admit(snapshot, packaged, require_paired, target, family: &PlatformFamily) -> Result<Admitted, Refusal>`. `Admitted` gains `pub row: &'static str` (the row id). `STOCK_EXEC_ENV` is removed; `environment()` takes `family.stock_exec_env()`. `unit_edges` and the service checks read `major.stock`; the `Socket.Service` absence compares with `major.socket_service_absent`. Primary source for the properties and their types per major: upstream systemd's property tables (`src/core/dbus-unit.c`, `dbus-service.c`, `dbus-socket.c`, `src/core/dbus-manager.c`) at each tag from `v252` to `v262`; `Socket.Service` is in none of them, which is why busctl prints the absence diagnostic the fixtures record.
- Refusals (reason, property, detail): no family is `Unsupported`, `os-release`, the `installed_family` message; a major with no entry is `Unsupported`, `Manager.Version`, the version string; a recognized family with no display-manager row at all is `Unsupported`, `display-manager.service`, `no admitted display-manager row for this family: <family id>` (Arch until Task 12); a display manager with no row in a family that has rows is `Unsupported`, `display-manager.service`, `resolves to <unit>; admitted here: <units of the family>`; on LiteRT an alias that does not resolve is `Unsupported`, `display-manager.service`, `not loaded`.
- Fixture: `backend-bookworm-252.json` renames `lightdm_service` to `display_manager: {"unit": "lightdm.service", "object": "/org/freedesktop/systemd1/unit/lightdm_2eservice"}` and adds `"renamed": "lightdm_service became display_manager on 2026-12-01; no value changed"` to `_provenance`. No other byte of it changes.

- [ ] **Step 1: Write the failing tests** in `admission.rs`:
  - `a_major_without_a_fixture_is_refused_naming_the_version`: `script.manager` `Version` set to `"263.1-1"` gives `(Unsupported, "Manager.Version", "263.1-1")`; `"252.40-1~deb12u3"` is admitted.
  - `an_unlisted_display_manager_is_refused_by_unit`: the alias pointed at an `sddm.service` object the script loads gives `(Unsupported, "display-manager.service", ...)` whose detail contains `sddm.service` and `lightdm.service`.
  - `the_admitted_row_is_named`: the stock capture's `Admitted.row == "debian-12-lightdm"`.
  - `a_recognized_family_without_rows_is_refused_by_admission`: the stock capture replayed with a test-local family that matches the Debian identity, has major 252 and no display-manager row gives `(Unsupported, "display-manager.service", ..)` whose detail is `no admitted display-manager row for this family: <its id>`; with `ARCH` (no major) the version check refuses `(Unsupported, "Manager.Version", ..)` or the row check refuses as above, and nothing is admitted.

- [ ] **Step 2: Run them,** one filter per run: `for t in a_major_without an_unlisted_display the_admitted_row a_recognized_family_without; do cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- "$t" || break; done`. Expected: FAIL to compile.

- [ ] **Step 3: Implement** the adapter, admission and replay changes.

- [ ] **Step 4: Run** the whole target: `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd`. Expected: `test result: ok`, and every test that existed before passes with no assertion changed except `every_admission_refusal_names_its_property` gaining the new property names. This is the Debian 12 "no behavior change" proof.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): admit by family, systemd major and display manager row"`

### Task 8: Package-manager busy checks and architecture per family

**Files:**
- Modify: `crates/irlume-common/src/backend.rs:330-450` and its tests (`:1693-1830`), `crates/irlume-common/src/platform.rs:18-52`, `crates/irlume-cli/src/backend_systemd.rs:98-123, 163, 300-310, 854-860, 1181-1213, 1839-1844`, `admit.rs:281-290`, `tests/backend_systemd/scripted.rs` (`dpkg` field, `package_locks`, the assertion at `:178`), `transaction.rs`, and `tests/fixtures/backend-bookworm-252.json`, whose `dpkg_architecture` key becomes `package_architecture` with the `_provenance.renamed` note extended to say so

**Interfaces:**
- Produces, in `irlume_common::backend`: `pub const PACMAN_LOCK_NAME: &str = "db.lck";` `pub enum PackageLocks { Dpkg, Pacman { db_dir: PathBuf } }`; `pub fn pacman_db_dir(reply: &str) -> Option<PathBuf>`, which reads the stdout of `pacman-conf DBPath`: exactly one line, an absolute path with no `.` or `..` component and no NUL, its trailing `/` dropped (archhost prints `/var/lib/pacman/`); anything else is `None`. `pub fn try_package_locks(locks: &PackageLocks) -> Result<Vec<PackageLock>, PackageLockError>` (dpkg exactly as today); `pub fn package_lock_count(manager: PackageManager) -> usize` (2 and 1). The `path` of `PackageLockError::{Busy, Untrusted, Io}` (`backend.rs:345-366`, now `&'static str`) becomes a `PathBuf`, because the pacman lock path is read at run time. In `PackageManager`: `pub fn lock_label(self) -> &'static str` (`"dpkg locks"`, `"pacman lock"`), `pub fn architecture_query(self) -> (SystemCommand, &'static [&'static str], &'static str)`: `(Dpkg, ["--print-architecture"], "amd64")` and `(PacmanConf, ["Architecture"], "x86_64")`, and `pub fn database_query(self) -> Option<(SystemCommand, &'static [&'static str])>`: `None` for dpkg, `(PacmanConf, ["DBPath"])` for pacman.
- Produces: `SystemCommand::PacmanConf` (basename `pacman-conf`); `Tool::PacmanConf` at `/usr/bin/pacman-conf`. `Host::package_locks(&mut self, locks: &PackageLocks)`. `Snapshot.dpkg_architecture` becomes `package_architecture: Option<String>`, and `Snapshot` gains `package_db_dir: Option<PathBuf>`, read with `database_query` beside the architecture query. The refusal property stays `dpkg --print-architecture` on Debian and is `pacman-conf Architecture` on Arch. On a pacman family, admission refuses `(Unverified, "pacman-conf DBPath", ..)` when the query fails, exits non-zero or `pacman_db_dir` gives `None`; it never falls back to a compiled-in path. `supported_platform` requires `[Busctl, Systemctl, <family's tool>]` instead of `Tool::ALL`. `prepare` takes `PackageLocks::Pacman { db_dir }` from the snapshot and compares `taken` with `package_lock_count`.
- Hybrid restore: `supported_platform` returns early for Hybrid and admits nothing (`backend_systemd.rs:1181-1184`), so a restore has no snapshot, yet `prepare` (`:1193-1205`) runs for both targets and takes the package locks. For Hybrid, `prepare` resolves the lock set from `Host::family()` alone (Installed: `installed_family()`, the identity lookup, which needs no row and no admission): on Debian the dpkg locks exactly as today; on a pacman family it runs the family's `database_query` itself (after checking the `pacman-conf` tool as `supported_platform` checks tools on LiteRT) and takes `PackageLocks::Pacman { db_dir }`. The guard is held through the restore and released where it is today (`packages_held`, `:300-310`). A failed `DBPath` query, or a lock that cannot be taken, refuses the restore with the same reasons and the family's `lock_label` note, as a failed dpkg lock refuses it today; a restore never runs without the fence. When `installed_family()` recognizes no family, Hybrid keeps today's dpkg lock set, so an unrecognized system restores exactly as it does now.
- Primary sources: pacman's own source for `pacman-conf` (`src/pacman/pacman-conf.c`, `DBPath` printed with its trailing `/`) and libalpm, where `alpm_initialize` (`lib/libalpm/alpm.c`) builds the lock file name from the database path and `_alpm_handle_lock` takes it; the dpkg lock pair stays as `backend.rs:330-450` already pins it.
- pacman lock, as libalpm takes it (`lib/libalpm/handle.c`, `_alpm_handle_lock`: the lock file is the configured database directory plus `db.lck`, opened `O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC`, mode `0000`; released by `unlink`): open `db_dir` through the trusted walk (root-owned, not group or other writable, no symlink), then `openat(dir, "db.lck", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW, 0)`. `EEXIST` is `Busy { path: db_dir.join(PACMAN_LOCK_NAME) }`. The guard keeps the directory descriptor and the created file's device and inode; on drop it `fstatat`s `db.lck` and `unlinkat`s it only when the identity is still its own. The guarantee is limited, not absolute: the identity check (the lock file still has the device and inode irlume created) and the unlink are not atomic, so if `db.lck` is deleted and recreated between them, the guard can remove the new file. The removal is best effort; the window is the transaction's own, and an administrator deleting `db.lck` during a transaction is outside what irlume supports (pacman itself removes its lock with no identity check). irlume never removes a lock it did not create, as far as that check can tell. This holds pacman off from admission to readiness as the dpkg locks hold dpkg (ADR-0043 6.2).

- [ ] **Step 1: Write the failing tests** in `backend.rs`, on the private tree with `owner` standing in for root as `backend_package_locks_exclude_another_process_in_dpkg_order` does:
  - `pacman_lock_is_taken_by_exclusive_creation_and_removed_on_release`: with `db_dir` the tree's `var/lib/pacman`, after the call `db.lck` exists there with mode `0000`; a second call is `Busy { path: <db_dir>/db.lck }`; after the guard drops the file is gone.
  - `a_leftover_pacman_lock_refuses_and_is_never_removed`: a pre-existing `db.lck` gives `Busy` and still exists afterwards.
  - `the_pacman_lock_is_removed_only_while_it_is_the_file_irlume_created`: after a normal drop the file irlume created is gone; when, while the guard lives, `db.lck` is replaced with a new file, the replacement still exists after the drop. It pins the identity check, not atomicity: a replacement made between the check and the unlink is not covered.
  - `an_untrusted_pacman_directory_refuses`: directory mode `0777` gives `Untrusted { path: <db_dir>/db.lck }` and creates nothing.
  - `the_pacman_lock_follows_the_configured_dbpath`: `pacman_db_dir("/var/lib/pacman/\n")` is `/var/lib/pacman` and `pacman_db_dir("/opt/pacdb\n")` is `/opt/pacdb`; `None` for `""`, `"var/lib/pacman/\n"`, `"/var/lib/../pacman/\n"` and `"/a/\n/b/\n"`. With `db_dir` the tree's `opt/pacdb`, the lock is created there and nothing is created under the tree's `var/lib/pacman`.
  - `package_lock_count_matches_the_manager`: `2` and `1`.
  - In `transaction.rs`, on the Scripted host (its `package_locks` logs `package-locks` for the dpkg set, as today, and `package-locks:pacman:<db_dir>` for a pacman set; its `pacman-conf DBPath` reply defaults to `/var/lib/pacman/`): `an_arch_hybrid_restore_holds_the_pacman_lock`: `Scripted::on(BOOKWORM_252, &ARCH)` (a restore reads no major and no row, so the Debian capture serves), `host.record = Err(SelectionError::Invalid)`, `switch(host, Backend::Hybrid, true)`. The log holds `run:PacmanConf DBPath` and `package-locks:pacman:/var/lib/pacman`, and no plain `package-locks` entry; `report.package_locks == Some(1)`; `host.before("package-locks:pacman:/var/lib/pacman", "stop irlumed.socket")`, and `package-locks-released` comes after the restore's last unit action. With the `DBPath` reply set to a non-zero exit the restore refuses and the log holds no `stop` line. The existing Debian restore tests (`a_restore_on_an_absent_record_touches_no_unit`, `a_restore_removes_an_invalid_or_a_litert_record_and_observes_the_default`, `disabled_units_stay_disabled_and_are_not_restarted_on_restore`, `a_restore_leaves_a_masked_unit_masked_and_says_so`) pass unchanged.

- [ ] **Step 2: Run them,** one filter per run: `cargo +1.88.0 test --locked -p irlume-common --lib pacman` (the five pacman tests; no existing test name in the crate contains `pacman`), then `cargo +1.88.0 test --locked -p irlume-common --lib package_lock_count` and `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- an_arch_hybrid_restore`. Expected: FAIL to compile.

- [ ] **Step 3: Implement** the locks, the tool and the adapter changes. Every `unsafe` for `openat`, `fstatat` and `unlinkat` carries its `// SAFETY:` comment.

- [ ] **Step 4: Run** the common tests, then `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd`. Expected: `ok`; `the_package_locks_are_held_from_admission_and_a_busy_one_refuses` still passes with Debian's two locks and the `dpkg locks` note.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): hold the pacman lock as libalpm takes it, and ask each manager its architecture"`

### Task 9: The fixture capture tool

**Files:**
- Create: `crates/irlume-cli/src/backend_systemd/capture.rs` (declared in `backend_systemd.rs` with `#[path = "backend_systemd/capture.rs"] pub(crate) mod capture;`)
- Modify: `crates/irlume-cli/src/main.rs:90-110` (`DEV_CMDS` gains `backendcapture`) and its dispatch, `docs/reference/COMMANDS.md` ("Developer and benchmark tools" table), `crates/irlume-cli/tests/backend_systemd/admission.rs`

**Interfaces:**
- Produces: `pub(crate) struct Recording<H> { pub inner: H, pub calls: Vec<(Tool, Vec<String>, Output)>, pub named: BTreeMap<String, io::Result<Identity>> }` implementing `Host` by delegation and recording every `run` and `named`. `pub(crate) fn capture<H: Host>(host: H, label: &str) -> Result<serde_json::Value, String>`: builds `Systemd::new(Recording { .. }, Backend::LiteRt)`, runs the read-only snapshot (it reads the family through `Host::family`, which is identification only, and never calls `admit`, so a recognized family with no major or row is captured like any other), and writes the schema of `backend-bookworm-252.json` (`RUNNING`, `STOPPED`, `manager`, `loaded_aliases`, `display_manager`, `daemon_executable`, `authentication_socket`, `files`, `package_architecture`, `_provenance`, and on a pacman family `package_db_dir`, the `pacman-conf DBPath` reply). It refuses (`Err`) unless both units are `active`. `STOPPED` is `RUNNING` with `ActiveState` `inactive`, `SubState` `dead`, `Job` `[0, "/"]` and `MainPID` `0` and nothing else changed, and `_provenance.stopped` says so. It removes what the Debian provenance lists as removed (the daemon pid, exec row times and pids). `_provenance.capture` carries `label` and the manager version.
- Produces: `IRLUME_DEV=1 irlume backendcapture --label TEXT --output FILE.json`: runs `capture(Installed::default(), label)` and writes the file with mode `0644`, refusing an existing path. It calls only `busctl` `get-property` and `call GetUnit`/`ListJobs`, the package manager's architecture query and, for pacman, its `DBPath` query, `named` and `/proc/net/unix`: no `systemctl`, no lock, no write outside `--output`, root not needed.

- [ ] **Step 1: Write the failing test** in `admission.rs`: `capturing_the_replayed_bookworm_host_reproduces_its_fixture`: every value `capture(Scripted::running(), "replay")` holds under `RUNNING`, `manager`, `loaded_aliases`, `display_manager`, `authentication_socket.bound_RUNNING` and `package_architecture` equals the published fixture's, every property the replay was asked for is present in the capture, and each derived `STOPPED` value equals the published `STOPPED` one except `Service.ExecStartEx` (the published fixture keeps properties the adapter does not read; those are not required). Also `capture` of a host whose service is `inactive` is `Err` naming `irlumed.service`, and its log holds no `run:Systemctl` line.

- [ ] **Step 2: Run it.** `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd capturing_the_replayed`. Expected: FAIL to compile.

- [ ] **Step 3: Implement** `capture.rs` and the developer command; document it in `COMMANDS.md` as read-only and needing both units running.

- [ ] **Step 4: Run** the test, then `cargo +1.88.0 test --locked -p irlume-cli` and `python3 -B scripts/ci/sync-docs.py --check`. Expected: `ok` and exit 0.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): capture a systemd fixture with the adapter's own reads"`

### Task 10: The Arch systemd 262 capture

**Files:**
- Create: `crates/irlume-cli/tests/fixtures/backend-arch-262.json`
- Modify: `crates/irlume-cli/tests/backend_systemd/admission.rs`

**Interfaces:**
- Consumes: the `backendcapture` command (Task 9), `Scripted::on` (Task 7), and the Arch family identity `ARCH` (Task 5). The capture runs on `Installed`, whose `stock_daemon` calls `installed_family()`; that identifies archhost as Arch because Task 5 put the Arch identity in the table. The capture uses the identity and never admission, so the missing major and rows do not stop it; admission on Arch still refuses in this PR (no admitted display-manager row for this family).
- Produces: `const ARCH_262: &str = "backend-arch-262.json"` in `scripted.rs`, and in the test module a probe family `static ARCH_PROBE: PlatformFamily` (os_id `arch`, `Rolling`, major 262 with this fixture, `ARCH.units`, `Pacman`, row `probe-plasmalogin` on `plasmalogin.service` with `LightDmPrivateView` so no PAM read happens yet). The replay needs the probe because `ARCH` itself admits no major and no row. Task 12 gives `ARCH` its major and rows, replaces the probe with it and deletes the probe.

On 2026-11-30 archhost runs systemd `262.2-1-arch`, `display-manager.service` resolves to `plasmalogin.service`, both irlume units are active, and the 262 `Socket.Service` diagnostic is byte-identical to the 252 one (read-only `busctl` checks while writing this plan; primary source: the host itself, re-checkable with `busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager Version` and the same reads the capture makes, and Arch's package database for `core/systemd 262.2-1`). The installed base is the standard one: no ORT drop-in and no `ORT_DYLIB_PATH` in the unit.

- [ ] **Step 1: Capture on archhost, read-only.** Build the branch's CLI (`cargo +1.88.0 build --release --locked -p irlume-cli`), then as the desktop user, not root: `IRLUME_DEV=1 target/release/irlume backendcapture --label "archhost, Arch, systemd 262.2-1-arch, irlume-git standard base, Plasma Login" --output crates/irlume-cli/tests/fixtures/backend-arch-262.json`. Nothing is stopped, started, installed or written outside the output file. Check the file for any user, host or device name beyond those in the label; there should be none, because the capture holds unit properties only.

- [ ] **Step 2: Decide the stock values for 262.** Compare the capture's `Unit.Wants`, `Unit.RequiresMountsFor`, `Unit.Requires`, `Unit.Conflicts`, `Service.Type`, `Service.Restart`, `Service.NotifyAccess` and `Service.ConfigurationDirectoryMode` with `STOCK_V1`. Equal: the 262 entry uses `&STOCK_V1`. Different: add `pub const STOCK_262: StockUnitValues` with the captured values and a comment naming the fixture. Record which in the commit body.

- [ ] **Step 3: Write the tests:**
  - `the_262_capture_reads_every_property_cleanly`: `Scripted::on(ARCH_262, &ARCH_PROBE)` admitted for LiteRT refuses with `(Unsupported, "Service.Environment", "the stock key ORT_DYLIB_PATH is missing")`: every property up to the environment parsed, and the standard base is correctly not admitted.
  - `the_262_absence_diagnostic_is_the_252_text`: the fixture's recorded `Socket.Service` stderr equals `DEBIAN_12.systemd[0].socket_service_absent`.

- [ ] **Step 4: Run them.** `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd the_262_`. Expected: `test result: ok. 2 passed`. A different refusal means a 262 difference the adapter does not read yet: stop and report it with the property named.

- [ ] **Step 5: Commit.** `git commit -S -s -m "test(backend): the systemd 262 capture from Arch"`

### Task 11: The tier, the record file and the label

**Files:**
- Modify: `crates/irlume-common/src/backend_platform.rs`, `crates/irlume-cli/src/backend_control.rs:73-98, 170-200`, `crates/irlume-cli/src/pamwire.rs:1553` (`active_display_manager` becomes `pub(crate)`), `crates/irlume-cli/src/tui.rs:733-770, 9133-9144`, `docs/reference/TUI.md` ("Inference backend"), `docs/reference/COMMANDS.md:51-52`, `docs/architecture/adr/0043-machine-wide-inference-backend.md` (end), `CHANGELOG.md`

**Interfaces:**
- Produces, in `backend_platform`: `pub const QUALIFICATION_PATH: &str = "/usr/share/irlume/backend-qualification-v1.json";` `pub enum Tier { Admitted, Qualified }`; `pub fn tier_from_records(records: &[u8], row: &str, daemon_sha256: &str, receipt_sha256: &str, payload_sums_sha256: &str, pam_stack_sha256: Option<&str>) -> Tier` (pure; `None` for the stack is `Admitted`); `pub fn installed_tier(row: &str, pam_stack_sha256: Option<&str>) -> Tier` (reads the record, the receipt and `/usr/share/doc/irlume-litert-backend/SHA256SUMS` through `trusted_open`; any error is `Tier::Admitted`).
- Record format: at most 65536 bytes, `{"version":1,"records":[{"row":"...","date":"YYYY-MM-DD","daemon_sha256":"<64 hex>","receipt_sha256":"<64 hex>","payload_sha256sums_sha256":"<64 hex>","pam_stack_sha256":"<64 hex>"}]}`, `deny_unknown_fields`, decoded like the receipt (an object, lowercase hex). `pam_stack_sha256` is the identity of the exact PAM stack the row was qualified with: the SHA-256 Task 13's exact-recipe validator computes over the recursively resolved stack of the row's PAM service (the normalized contents, canonical path, owning uid and mode of the service file and of every file it includes or substacks). `Qualified` only when one record names this `row` and the three hashes and the stack identity all equal. A changed stack (a display-manager upgrade, a rewiring that changes a vendor file, or a change to an included stack such as `system-login`) gives another digest, so the row reads as admitted until it is qualified again. `LightDmPrivateView` rows are excluded from the record for now: LightDM runs a private view of the PAM directory, not the host's (`packaging/lightdm/50-irlume-pam.conf:12-14` binds the host's `/etc/pam.d` and `/usr/lib/pam.d` read-only under `/run/irlume-lightdm-source/` as the view's sources, then binds the generated `/run/irlume-lightdm/pam.d` over `/etc/pam.d` inside LightDM's namespace), so a digest of the host's `/etc/pam.d` would describe a stack LightDM does not run. No stack identity is computed for those rows, `tier_from_records` is given `None` for them, and they stay at the admitted tier whatever the record says. A view-aware digest, over the generated view and the sources it is generated from once the view records them, is what would let them become qualified; that is a follow-up, not part of this plan.
- Produces, in `backend_systemd`: `pub(crate) fn admission_for_status<H: Host>(host: H) -> Result<Admitted, Refusal>`, the read-only snapshot and `admit` for LiteRT that preflight runs, with no lock, no `systemctl` and no write (the reads Task 9's capture makes, root not needed). It checks every admission condition preflight checks but one: the package manager's lock. `admit` reports `Busy` only for systemd jobs (`admit.rs:292, 295, 351`); preflight's `prepare` takes the package lock and refuses as busy while another holder has it (`backend_systemd.rs:1193-1205`). Status never takes a package lock, so a held lock is not observed there, and the status and TUI text say so.
- Produces, in `backend_control`: `pub(crate) enum TierLine { NotAdmitted { property: String, detail: String }, Tier(Tier) }` and `pub(crate) fn read_litert_tier() -> Option<TierLine>`. The tier is what the admission code decides for this host, the family, the systemd major and the display-manager row together, never the row alone: it first calls `admission_for_status(Installed::new(..))`; a refusal is `NotAdmitted` with the refusal's property and detail; only `Ok(admitted)` goes on to `installed_tier(admitted.row, ..)`. It is `None` only when `installed_family()` recognizes no family. It passes `None` as the stack identity until Task 13 supplies the digest, so on this branch no install reads as qualified. `auth backend status` prints, after the `Active:` line, `Tier: admitted, not yet live-qualified on this system`, `Tier: qualified`, or `Tier: not admitted on this system (<property>: <detail>)`, and nothing when `None`. After an admitted or qualified tier it prints `  The package manager's lock is not checked here; preflight takes it and refuses as busy while it is held.` A host whose systemd major is not admitted never shows "admitted".
- TUI: `BackendSnapshot` gains `tier: Option<TierLine>`, the same `TierLine` the status command prints, loaded where `litert` is (`:766`) from `read_litert_tier()`, so the TUI can render both the admitted line and the refusal's property and detail. The `NeedsPreflight` line becomes `  LiteRT: selection requires CLI preflight; admitted, not yet live-qualified on this system.` for `TierLine::Tier(Tier::Admitted)`, becomes `  LiteRT: not admitted on this system (<property>: <detail>).` for `TierLine::NotAdmitted`, and stays as it is for `TierLine::Tier(Tier::Qualified)` or `None`. Beside an admitted or qualified tier the page adds `  The package manager's lock is not checked here; preflight takes it and refuses as busy while it is held.` The `Unsupported` line becomes `  LiteRT: unsupported install (needs an admitted system and capable base package).`

- [ ] **Step 1: Write the failing tests:**
  - In `backend_platform.rs`: `a_matching_record_qualifies_the_row`; `a_record_for_another_build_leaves_the_tier_admitted` (each hash changed in turn, and another row id); `a_record_for_another_pam_stack_leaves_the_tier_admitted` (the three hashes equal, `pam_stack_sha256` differs or is `None`); `an_untrusted_or_malformed_record_is_no_qualification` (`[]`, an unknown field, `version: 2`, uppercase hex, 65537 bytes: all `Admitted`).
  - In `tui.rs` tests (`let _g = dead_socket(); test_app()`, `draw_text`): `backend_page_shows_the_admitted_label_beside_the_choice`, `backend_page_shows_no_label_when_qualified` and `backend_page_shows_the_refusal_when_not_admitted` (a snapshot with `tier: Some(TierLine::NotAdmitted { property: "Manager.Version", detail: "263.1-1-arch" })` draws `not admitted on this system (Manager.Version: 263.1-1-arch)` and no `admitted,`); the admitted and qualified cases also draw the package-lock note.
  - In `backend_control.rs` tests: `status_names_the_tier_only_when_a_row_applies`, and `status_says_not_admitted_with_the_refusal_reason` (the line rendered for `TierLine::NotAdmitted { property: "Manager.Version", detail: "263.1-1" }` is `Tier: not admitted on this system (Manager.Version: 263.1-1)` and contains no `admitted,`), and `status_says_the_package_lock_is_not_checked` (the lines for `TierLine::Tier(Tier::Admitted)` and `TierLine::Tier(Tier::Qualified)` include the package-lock note; the `NotAdmitted` line does not).
  - In `admission.rs`: `an_unadmitted_major_on_arch_is_not_admitted_for_status`: `admission_for_status(Scripted::on(ARCH_262, &ARCH_PROBE))` with `Manager.Version` set to `263.1-1-arch` is `Err` with `(Unsupported, "Manager.Version", "263.1-1-arch")` although the probe's Plasma Login row matches, and the log holds no `run:Systemctl` line; with the captured version it is `Ok` naming `probe-plasmalogin`.
  - In `admission.rs`: `status_admission_does_not_observe_a_held_package_lock`: with the Scripted host's `package_locks` set to `Err(PackageLockError::Busy { .. })`, `admission_for_status` on the captured version is still `Ok`, the log holds no `package-locks` entry (status never asks for the lock) and no `run:Systemctl` line, and nothing is written.

- [ ] **Step 2: Run them,** one filter per run: `cargo +1.88.0 test --locked -p irlume-common --lib backend_platform`, `cargo +1.88.0 test --locked -p irlume-cli --bin irlume -- backend_page_shows`, `cargo +1.88.0 test --locked -p irlume-cli --bin irlume -- status_names_the_tier`, `cargo +1.88.0 test --locked -p irlume-cli --bin irlume -- status_says_not_admitted`, `cargo +1.88.0 test --locked -p irlume-cli --bin irlume -- status_says_the_package_lock`, `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- an_unadmitted_major` and `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- status_admission_does_not`. Expected: FAIL to compile.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run** the seven commands. Expected: `ok`. Then the gallery: `cargo +1.88.0 test --locked -p irlume-cli --bin irlume synthetic_visual_gallery`; update its frame count only if a frame was added.

- [ ] **Step 5: Docs.** `TUI.md` and `COMMANDS.md`: the label, what admitted and qualified mean, and that preflight runs on admitted systems rather than "Debian 12 amd64 LightDM". ADR-0043: a dated `## Amendment 2026-12-01: admission from a table` of three to five sentences: sections 4.2 and 6.3 now read their platform, systemd version, display manager and stock bytes from `crates/irlume-common/src/backend_platform.rs`, Debian 12 with LightDM is its first row, the tier is a label only, and the full amendment follows with spec step 7.

- [ ] **Step 6: CHANGELOG** under `## [Unreleased]`, `### Changed`: one bullet, present tense, citing ADR-0043 and the spec: the backend admission reads one table; Debian 12 with LightDM shows "admitted, not yet live-qualified", and stays at that tier even when a record exists, because it is a private-view row and its view-aware digest is not specified yet.

- [ ] **Step 7: Check text.** `grep -nP '\x{2014}'` over the changed docs prints nothing; `python3 -B scripts/ci/sync-docs.py --check` exits 0.

- [ ] **Step 8: Commit.** `git commit -S -s -m "feat(backend): show the admitted or qualified tier (spec 5.2)"`

- [ ] **Step 9: PR 2 gate,** plus `python3 scripts/test-machine-api-conformance.py` to confirm the machine API did not change. Say in the PR that Debian 12 behavior is unchanged except the tier line, and that no live run was made.

---

## PR 3: Arch

### Task 12: The Arch family and its three rows

**Files:**
- Modify: `crates/irlume-common/src/backend_platform.rs`, `crates/irlume-cli/tests/backend_systemd/admission.rs`, `transaction.rs`, `scripted.rs`

**Interfaces:**
- Changes: `pub static ARCH: PlatformFamily`, whose identity, units and package manager Task 5 added with no major and no row, gains one major `262` (fixture `backend-arch-262.json`, the diagnostic, the stock values Task 10 chose) and rows `arch-plasmalogin` (`plasmalogin.service`, `SharedStack { service: "plasmalogin" }`) and `arch-lightdm` (`lightdm.service`, `LightDmPrivateView`), exactly the two rows spec 5.6 step 3 names. No `arch-sddm` row is added here; it comes in a later change after the pilot (spec 5.6 step 4). Its units stay as Task 5 set them: `packaging/systemd/irlumed.service`, `packaging/systemd/irlumed.socket`, `packaging/arch/10-ort.conf` and `/usr/lib/libonnxruntime.so` (archhost: `onnxruntime-cpu 1.29.0-3` owns `/usr/lib/libonnxruntime.so`, a symlink to `libonnxruntime.so.1.29.0`; primary source: Arch's package database, `pacman -Qo /usr/lib/libonnxruntime.so` or the `extra/onnxruntime-cpu` file list). This is the first point at which Arch is admitted; `installed_family()` already recognized it from Task 5. The probe of Task 10 is deleted.
- Test helper: `fn arch_capable(host: &mut Scripted)` turns the standard-base capture into the capable layout: `Service.Environment` gains `ORT_DYLIB_PATH=/usr/lib/libonnxruntime.so`, `Unit.DropInPaths` names `/usr/lib/systemd/system/irlumed.service.d/10-ort.conf`, and `host.fixture["files"]` binds that path to the `drop-in` stand-in. Its doc comment says this is synthesized from the standard capture.

Until Task 13, admission does not read a row's `pam` field, so the one shared-stack row (`arch-plasmalogin`) is admitted without a PAM check on this branch; Task 13 adds the check and its refusals. PR 3 merges only whole.

- [ ] **Step 1: Write the failing tests** (the Arch os-release and drop-in tests are Task 5's; `the_arch_identity_admits_nothing_yet` is replaced by `arch_admits_262_only` below):
  - `the_arch_capture_is_admitted_for_plasma_login_in_the_capable_layout`: `Scripted::on(ARCH_262, &ARCH)`, `arch_capable`, LiteRT preflight is `Ok` and `Admitted.row == "arch-plasmalogin"`.
  - `arch_admits_262_only`: `262.2-1-arch` and `262.9-1-arch` admitted; `261.3-1-arch` and `263.1-1-arch` refused `(Unsupported, "Manager.Version", ..)`.
  - `arch_lightdm_resolves_through_the_alias`: alias rewritten to a `lightdm.service` object gives row `arch-lightdm`. The commit body says this row is not a live capture.
  - `an_unlisted_alias_on_arch_is_refused_by_unit`: an alias rewritten to `sddm.service`, then to `gdm.service`: each refuses `(Unsupported, "display-manager.service", ..)` with a detail naming that unit and the two admitted units, `plasmalogin.service` and `lightdm.service`.
  - In `transaction.rs`: `an_arch_switch_holds_the_pacman_lock_and_runs_in_the_admitted_order`: the order pairs of `a_litert_switch_runs_in_the_admitted_order` hold, `report.package_locks == Some(1)`, the checker environment is `ARCH.stock_exec_env()` plus `PATH`, the lock is taken in the directory the capture's `package_db_dir` names, and the only `run:` prefixes are `busctl`, `systemctl`, `run:PacmanConf Architecture` and `run:PacmanConf DBPath`.
  - In `admission.rs`: `an_arch_dbpath_that_cannot_be_read_refuses`: on the capable layout, the `pacman-conf DBPath` reply set to a non-zero exit, then to `"var/lib/pacman/\n"` (not absolute): each refuses `(Unverified, "pacman-conf DBPath", ..)` and no lock is taken.

- [ ] **Step 2: Run them,** one filter per run: `cargo +1.88.0 test --locked -p irlume-common --lib backend_platform` and `cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- arch_` (matches the six tests above, all of whose names contain `arch_`, and Task 8's `an_arch_hybrid_restore_holds_the_pacman_lock`, which passes already; no other test in the target does). Expected: the `backend_systemd` run FAILS to compile (`arch_capable` undefined).

- [ ] **Step 3: Implement** the major and the rows.

- [ ] **Step 4: Run** the two commands and the whole `backend_systemd` target. Expected: `ok`, the Debian tests unchanged.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): the Arch family with Plasma Login and LightDM rows"`

### Task 13: A shared PAM stack must be the one irlume writes

**Files:**
- Modify: `crates/irlume-cli/src/pamwire.rs:1982-2010` (extract the per-greeter recipe), its tests, `crates/irlume-cli/src/backend_systemd.rs` (Host, Installed), `admit.rs`, `crates/irlume-cli/src/backend_control.rs:219, 258` and `read_litert_tier` (Task 11), `crates/irlume-cli/src/main.rs` (the `backendcapture` dispatch), `crates/irlume-cli/tests/backend_systemd/scripted.rs`, `admission.rs`, and for the Arch record reader's gzip dependency: the root `Cargo.toml` (`[workspace.dependencies]`), `crates/irlume-common/Cargo.toml`, `Cargo.lock` and `fuzz/Cargo.lock` (the fuzz workspace depends on `irlume-common`, so its graph changes too; root `AGENTS.md`, "Security and privacy")

**Interfaces:**
- Produces, in `pamwire.rs`: `fn greeter_recipe(s: &Svc) -> (bool, bool, bool)` returning `(face_line, keyring_line, ondemand)` exactly as `walk_surfaces` computes them now (`wants()`, `gnome_shell_major()`, `remote_seats::face_blocked`, `dm_profile`), and `walk_surfaces` uses it, so the recipe exists once.
- Produces, in `pamwire.rs`, an exact validator that does not go through the write planner. The planner is not one: `wire_greeter_impl` returns a stack unchanged as soon as it holds any `pam_irlume.so` line (`pamwire/transform.rs:151-153`, `content_has_module`), and the in-place path compares irlume's lines only (`pamwire/overrides.rs:2481-2515`, `in_place`), so `AlreadyCorrect` does not mean the stack is the recipe. `pub(crate) struct StackFile { pub text: String, pub path: PathBuf, pub uid: u32, pub mode: u32 }` (the canonical path, owning uid and mode come from `fstat` of the descriptor the text was read from) and `type StackRead<'a> = &'a dyn Fn(&Path) -> io::Result<StackFile>`; the test readers return the same shape. `fn expected_greeter_stack(s: &Svc, face: bool, keyring: bool, ondemand: bool, read: StackRead, record: ShippedRecord) -> Result<Option<String>, String>` computes the recipe from content its package shipped, never from what the current file says. The base is the vendor copy when the service is a vendor-only override, and only after its bytes match the package's record for it. For a package-owned file irlume edited in place, the base is that file with irlume's lines taken out (`unwire_lines`, which removes exactly what irlume added, `pamwire.rs:3565-3570`), again only after those bytes match the package's record; if the stripped bytes do not match it, there is no base and the check refuses. The expected stack is `wire_greeter_impl(base, face, keyring, ondemand)` with `scope_attempt_markers` applied, as the writer applies it (`wire_service_with`, `pamwire.rs:3516-3524`), and `None` when the recipe finds no anchor. `fn recipe_current_in(s: &Svc, face: bool, keyring: bool, ondemand: bool, read: StackRead, record: ShippedRecord) -> Result<RecipeCheck, String>` with `pub(crate) enum RecipeCheck { Recipe, NotRecipe { file: PathBuf, check: &'static str } }`: `Recipe` when `face` is true, the expected stack exists, the service file's normalized stack equals the normalized expected one, and every file the stack traverses passes the package check below; otherwise `NotRecipe` naming the first file that fails and the check it failed (`"irlume's lines"`, `"package record"` or `"no package record"`). In the tests below, `Ok(true)` reads `Ok(RecipeCheck::Recipe)` and `Ok(false)` any `NotRecipe`. Normalized: comment and blank lines dropped (so the override header does not count), each remaining line split into whitespace-separated tokens with a bracketed control kept as one token, and nothing else changed; type, control flag, module and every argument must match in order. A line whose control flag differs, for example `required` for `sufficient`, is not the recipe. `pub(crate) fn greeter_recipe_current(service: &str, read: StackRead, record: ShippedRecord) -> Result<RecipeCheck, String>`: finds the `GREETERS` entry whose `service_name` is `service`, then `recipe_current_in(s, ..greeter_recipe(s), read, record)`.
- The package check, for every file the stack traverses. irlume's lines must equal the recipe exactly, and the rest of the file must be what its package shipped, verified by that family's package manager record. The top-level file passes through the comparison above. Every included or substacked file must hold no irlume line and its bytes must match its package's record. A file that no package owns, other than irlume's own override, fails with `no package record`. Any other local edit, an appended or replaced rule included, fails with `package record`, so admission refuses naming the file and the check. `pub(crate) enum Shipped { Sha256([u8; 32]), Md5([u8; 16]) }` and `type ShippedRecord<'a> = &'a dyn Fn(&Path) -> io::Result<Option<Shipped>>` (`None`: no package owns the file); every record file is read through `trusted_open`.
- The record per family, and what was verified:
  - Arch, implemented in this task (`pacman_shipped(db_dir, path)` in `irlume_common::backend`, `db_dir` from Task 8's `pacman-conf DBPath`): the owning package is the one whose `local/<pkg>/files` lists the path under `%FILES%`; its `local/<pkg>/mtree` (gzip-compressed) records each file with a `sha256digest=`, and `%BACKUP%` in `files` records the MD5 of each backup (configuration) file as installed. Verified: pacman(8), "Handling Config Files", documents the MD5 of the original installed backup file and the use of the mtree by `-Qkk`. Observed read-only on archhost: `local/pambase-20260616-1/mtree` holds `./etc/pam.d/system-login ... sha256digest=...`, its `files` lists `etc/pam.d/system-login` with an MD5 under `%BACKUP%`, and `plasma-login-manager`'s mtree records `./usr/lib/pam.d/plasmalogin` with a `sha256digest`. Not verified: the mtree `sha256digest` field is not described in pacman(8), and libalpm's source was not opened, so the field's presence in every package is an observation, not a documented guarantee. If an mtree entry has no `sha256digest`, the check uses the `%BACKUP%` MD5 when the file is a backup file and otherwise fails with `package record`. Reading the mtree needs a gzip reader. `flate2` is already in `Cargo.lock` as a transitive dependency (1.1.10, through `edgefirst-tflite-sys`, `png` and `zip`) and is not in `fuzz/Cargo.lock`; confirm both at implementation. Making it a direct dependency of `irlume-common` follows the dependency rules of the root `AGENTS.md`: a `[workspace.dependencies]` entry used with `flate2.workspace = true`, both lockfiles committed, and a dependency audit note in the PR (crates.io source, a `deny.toml`-allowed license, why it is needed, the features enabled).
  - Fedora, for the later rows (not implemented here): the rpm database holds each installed file's digest, and `rpm -V` compares "the size, digest, permissions, type, owner and group of each file" with it (rpm's `docs/man/rpm.8.scd`, `-V`/`--verify`). Not verified: how irlume reads that digest without running `rpm`.
  - Debian, for later rows (not implemented here; the Debian LightDM row reads no PAM stack): `dpkg -V` compares an MD5 of each file's contents with "the stored value in the files database" and marks conffiles with `c` (dpkg(1), bookworm 1.21.22, `--verify`). Not verified: where dpkg keeps a conffile's original digest, and whether irlume reads it without running `dpkg`.
- Produces, in `pamwire.rs`, the stack identity the qualification record uses (Task 11): `pub(crate) struct StackEvidence { pub files: Vec<StackFile>, pub check: RecipeCheck }` and `pub(crate) fn greeter_stack_evidence(service: &str, read: StackRead, record: ShippedRecord) -> Result<StackEvidence, String>`: one trusted read of every traversed file, shared by the recipe check and the digest; `greeter_recipe_current` returns its `check`. `fn stack_digest(evidence: &StackEvidence) -> Option<String>` hashes the collected files with no further read. `pub(crate) fn greeter_recipe_digest(service: &str, read: StackRead, record: ShippedRecord) -> Result<Option<String>, String>` is `stack_digest(&greeter_stack_evidence(service, read, record)?)`: the lowercase hex SHA-256 of the recursively resolved stack, and `Some` only when the check is `RecipeCheck::Recipe`; a stack that is not the recipe has no identity. The resolved stack is every file the check reads through `read`: the top-level service file, its vendor copy, and every stack its `include`, `@include` and `substack` lines name, at any depth. They are taken in a fixed order, depth first in the order libpam reaches them, the top-level file first and each file once at its first visit. For each file the digest takes its canonical path, its owning uid and its mode (both as decimal text) and its contents normalized as `recipe_current_in` normalizes them, each field length-prefixed (8 bytes, big-endian) so that no two sequences of files hash the same input. A change in any of them, an included `system-login` as much as the greeter file, changes the digest, so the row returns to admitted (5.2). The contents come from the same `trusted_open` reads the validator already makes, so no file is read twice or in another way. It is computed only for `SharedStack` rows. `LightDmPrivateView` rows get no digest: the host's `/etc/pam.d` is not the stack LightDM runs (`packaging/lightdm/50-irlume-pam.conf:14` binds `/run/irlume-lightdm/pam.d` over `/etc/pam.d` inside LightDM's namespace), so `read_litert_tier` passes `None` for them and they stay admitted (Task 11). A view-aware digest over the generated view and its recorded sources is the follow-up that would qualify them. `read_litert_tier` makes no second read: the admission read that `admission_for_status` already performs yields the digest. `Wiring::Recipe` carries `digest: String` from `stack_digest` of that read's evidence, `Admitted` gains `pub pam_stack_sha256: Option<String>` (`Some` only for a `SharedStack` row whose stack is the recipe), and `read_litert_tier` passes `admitted.pam_stack_sha256.as_deref()` to `installed_tier`, replacing Task 11's `None`; `None` leaves the tier admitted.
- Every file the check reads goes through `read`: the service file, its vendor copy, and every stack an `include`, `@include` or `substack` names, at any depth, found where libpam finds it (`etc/pam.d`, then `usr/lib/pam.d`, as `stack_reader` searches, `pamwire.rs:3953-3982`). The check installs `read` with `with_stack_reader` in place of `stack_reader`, which reads with plain `std::fs::read_to_string` and checks no owner or mode. Any error from `read`, for a nested file as for the top one, is an error of the check, never "absent" or "not the recipe".
- Produces, in the adapter: `pub(crate) enum Wiring { Recipe { digest: String }, Other, Absent }`; `Host::pam_stack(&mut self, service: &str) -> io::Result<Wiring>`. `Installed` becomes `Installed::new(recipe: fn(&str, StackRead, ShippedRecord) -> Result<StackEvidence, String>)` (`backend_systemd.rs` must not name `crate::pamwire`, because the test crate includes it by path); `backend_control.rs:219, 258` and the `backendcapture` dispatch in `main.rs` (Task 9) pass `crate::pamwire::greeter_stack_evidence`; `Installed::pam_stack` maps `RecipeCheck::Recipe` to `Wiring::Recipe { digest }` (the digest from the same evidence) and `NotRecipe` to `Other`. `Installed::pam_stack` first opens `/etc/pam.d/<service>` with `trusted_open` (root-owned, not group or other writable, no symlink; `NotFound` is `Absent`, `InvalidData` an error), then calls `recipe` with a reader that opens each path through `trusted_open` and reads it, and with the family's `ShippedRecord` (on Arch, `pacman_shipped` over the snapshot's `package_db_dir`). A nested stack that is missing, a symlink, not root's or writable by group or others is an error, so admission refuses `Unverified`.
- Admission, for `SharedStack` rows on LiteRT only: `Recipe` passes; `Other` and `Absent` refuse `(Unsupported, "/etc/pam.d/<service>", "not the stack irlume writes for this login screen: run sudo irlume login enable --apply")`, and `Other` carries the failing file and check from `RecipeCheck::NotRecipe`, which the detail names (for example `/etc/pam.d/system-login: package record`); an error, including one from a nested stack, refuses `Unverified` with the same property and a detail naming the file that could not be verified. `LightDmPrivateView` rows read nothing, as Debian today. Hybrid restore never reads PAM.

- [ ] **Step 1: Write the failing tests** in `pamwire.rs` tests, on a temp root with `under_root` and `ship_vendor_only` as `:5201-5233` do:
  - `a_freshly_wired_arch_plasmalogin_override_is_the_recipe`: vendor `/usr/lib/pam.d/plasmalogin` is upstream's Arch file (the `UPSTREAM_*` constants at `:7647`, copied from KDE `plasma-login-manager` `data/pam/<os>/plasmalogin`; Arch's `plasma-login-manager` package installs it, and its `include system-login` resolves to Arch's `pambase` package, which itself includes `system-auth`), wired by `wire_service(.., apply = true, ..)`, then `recipe_current_in(.., true, false, true, &plain_read, &test_record) == Ok(true)` (`plain_read`, a test reader over the temp root with no ownership check; `test_record`, a map from each shipped file the stack traverses, the vendor copy, `system-login` and the stacks it includes, to the SHA-256 of its bytes as written, standing in for the package database).
  - `a_hand_edited_control_is_not_the_recipe`: the face line's `sufficient` replaced by `required`, every other byte kept, gives `Ok(false)`. The validator computes the recipe and compares the normalized stack with it, independent of the write planner, so a line with irlume's module and arguments but another control flag is not the recipe. The test also asserts that `wire_greeter_impl` on the edited file returns it unchanged (it already holds `pam_irlume.so`), which is why a check that feeds the current file to the transform would pass it.
  - `an_unwired_stack_is_not_the_recipe`: the vendor file alone gives `Ok(false)`.
  - `a_wired_override_whose_vendor_copy_moved_on_is_not_the_recipe`: wire, then append a line to the vendor file and update the test record for it, as a package upgrade does: `Ok(false)`. Without the record update the vendor copy fails `package record`.
  - `a_non_irlume_line_appended_after_wiring_is_not_the_recipe`: the regression for this check. Wire, then append `auth optional pam_example.so` to the wired `/etc/pam.d/plasmalogin`: `NotRecipe` naming that file and `irlume's lines`; then, on a fresh wiring, append the same line to `system-login` with its package record unchanged: `NotRecipe` naming `system-login` and `package record`. In neither case does the appended rule enter the expected recipe.
  - `a_file_no_package_owns_is_not_the_recipe`: `system-login` with no record: `NotRecipe` naming it and `no package record`.
  - `walk_surfaces_and_the_admission_recipe_agree`: for each `GREETERS` entry, `greeter_recipe` gives the flags `walk_surfaces` visits with.
  - `every_stack_the_recipe_reads_goes_through_the_reader`: the wired Arch override, its vendor copy, `system-login` and the stacks it includes are served by a recording reader from an in-memory map, and the temp root holds none of these files, so a read that bypasses the reader finds nothing. `recipe_current_in` is `Ok(true)`, and the reader saw the service file, the vendor copy, `system-login` and every stack `system-login` includes in turn.
  - `the_recipe_digest_names_the_exact_stack`: on the wired Arch override, `greeter_recipe_digest(.., &plain_read, &test_record)` is `Some` of 64 lowercase hex characters and the same on a second call; after a line is appended to the vendor file and the service is rewired, it is `Some` of another value; on a hand-edited control it is `None`.
  - `a_changed_included_stack_changes_the_digest_and_the_tier`: the regression for an included file. On the wired Arch override, take the digest `d1`; then change only `system-login` (one `auth` line appended) and its entry in the test record, as a package upgrade does, leaving the greeter service file and its vendor copy byte-for-byte as they were. `recipe_current_in` is still `Ok(true)`, the new digest `d2` differs from `d1`, and with a record that names the row, the three build hashes and `d1`, `tier_from_records(.., Some(&d1))` is `Qualified` while `tier_from_records(.., Some(&d2))` is `Admitted`. The same holds when only the mode or the owning uid the reader reports for `system-login` changes.
  - `the_digest_and_the_recipe_check_share_one_read`: with a counting reader on the wired Arch override, `greeter_stack_evidence` reads each traversed file exactly once, its `check` is `Recipe`, and `stack_digest` of that evidence equals `greeter_recipe_digest` with the counts unchanged (it reads nothing more).
  - `an_unverifiable_nested_stack_is_an_error`: the reader refuses `system-login` with `InvalidData`, as `trusted_open` does for a group-writable file: `recipe_current_in` is `Err` naming that path, not `Ok(false)`.
  - In `admission.rs`: `a_shared_stack_that_is_not_the_recipe_is_refused_naming_the_command` (`Other`, `Absent` and an error, on `arch-plasmalogin`; the error case is the one a nested stack that cannot be verified produces, refused `Unverified`), and `the_lightdm_rows_read_no_pam_stack` (no `pam:` entry in the log), and `the_status_tier_takes_its_digest_from_the_admission_read` (with `script.pam` answering `Recipe { digest: d }` for `plasmalogin`, `admission_for_status` is `Ok` with `pam_stack_sha256 == Some(d)` and the log holds exactly one `pam:plasmalogin`; on `arch-lightdm` it is `None` with no `pam:` entry).

- [ ] **Step 2: Run them,** one filter per run: `for t in a_freshly_wired_arch a_hand_edited_control an_unwired_stack a_wired_override_whose walk_surfaces_and every_stack_the_recipe an_unverifiable_nested the_recipe_digest a_changed_included_stack a_non_irlume_line a_file_no_package the_digest_and_the_recipe; do cargo +1.88.0 test --locked -p irlume-cli --bin irlume -- "$t" || break; done`, then `for t in a_shared_stack the_lightdm_rows the_status_tier_takes; do cargo +1.88.0 test --locked -p irlume-cli --test backend_systemd -- "$t" || break; done`. Expected: FAIL to compile.

- [ ] **Step 3: Implement.** The test-side `Scripted::pam_stack` answers from a `script.pam: BTreeMap<&'static str, io::Result<Wiring>>` defaulting to `Recipe { digest }` with a fixed 64-hex test digest, and logs `pam:<service>`.

- [ ] **Step 4: Run** both loops, then `cargo +1.88.0 test --locked -p irlume-cli`. Expected: `ok`; the existing pamwire tests are unchanged. Then the dependency gate for the new direct dependency: `cargo deny check advisories bans licenses sources`, `cargo deny --manifest-path fuzz/Cargo.toml check advisories` and `(cd fuzz && cargo fetch --locked)`. Expected: each exits 0. Write the audit note into the PR description.

- [ ] **Step 5: Commit.** `git commit -S -s -m "feat(backend): admit a shared login stack only as irlume writes it"`

### Task 14: The Arch capable base

**Files:**
- Modify: `packaging/arch/PKGBUILD` (top level, `build()`, `package_irlume()`), then regenerate `packaging/arch-git/PKGBUILD` and its `.SRCINFO` with `python3 scripts/arch-git-pkgbuild.py`
- Create: `packaging/arch/test-litert-packages.py`

**Interfaces:**
- Produces: `IRLUME_LITERT_CAPABLE=1 makepkg` builds the capable base; without the variable the recipe and its output are byte-for-byte what they are today.
  - Top level: when `IRLUME_LITERT_CAPABLE` is `1`, `options=('!strip' '!debug')`. makepkg strips after `package()` (`/usr/bin/makepkg:978-982` on pacman 7.1: `run_package`, then `tidy_install`, then `create_package`; `/etc/makepkg.conf` `OPTIONS` has `strip` and `debug`), so a hash taken in `package()` would not match the installed daemon.
  - `build()`: adds `--features irlume-daemon/litert-backend` when capable.
  - `package_irlume()` when capable, after the units are installed: `strip --strip-all "$pkgdir/usr/bin/irlumed"`; `install -Dm0644 packaging/arch/10-ort.conf "$pkgdir/usr/lib/systemd/system/irlumed.service.d/10-ort.conf"`; write `$pkgdir/usr/share/irlume/backend-activation-v1.json`, mode `0644`, as one line plus newline in Debian's form: `{"version":1,"daemon_sha256":"<installed irlumed>","service_sha256":"<installed service>","socket_sha256":"<installed socket>","ort_drop_in_sha256":"<installed drop-in>"}` (`packaging/debian/build-deb.sh:149-151`); `provides+=("irlume-backend-activation-v1-$(sha256sum < receipt | cut -d' ' -f1)")`.
- Produces: `python3 -B packaging/arch/test-litert-packages.py --base BASE.pkg.tar.zst [--payload PAYLOAD.pkg.tar.zst]`, reading the archives with `bsdtar`: the receipt decodes, its four hashes equal the archive's files, the drop-in equals `packaging/arch/10-ort.conf`, service and socket equal `packaging/systemd/`, `.PKGINFO` has exactly one `provides = irlume-backend-activation-v1-<sha256 of the receipt>`, and `readelf -S` shows no `.symtab` in `usr/bin/irlumed`. With `--payload`, Task 15's checks.

- [ ] **Step 1: Write the checker** and its self-test `python3 -B packaging/arch/test-litert-packages.py --self-test`, which builds two small synthetic archives with `bsdtar` in a temp dir (one correct, one whose receipt names a wrong drop-in hash) and expects exit 0 and exit 1.

- [ ] **Step 2: Run the self-test.** Expected: `self-test: ok`.

- [ ] **Step 3: Change the PKGBUILD** and regenerate: `python3 scripts/arch-git-pkgbuild.py`, then `python3 scripts/arch-git-pkgbuild.py --check` exits 0, `python3 -B scripts/test-arch-git-pkgbuild.py` and `python3 -B scripts/test-check-aur-recipe.py` pass, `bash scripts/check-packaging-parity.sh` passes, and `bash -n packaging/arch/PKGBUILD` is silent.

- [ ] **Step 4: Build locally, without installing.** In a scratch directory copy `packaging/arch-git/PKGBUILD`, point its first source at the branch (`irlume::git+file://<worktree>#branch=<branch>`), and run `IRLUME_LITERT_CAPABLE=1 makepkg --noconfirm --cleanbuild` as an ordinary user. Then `python3 -B packaging/arch/test-litert-packages.py --base irlume-git-*.pkg.tar.zst`. Expected: `ok`. Build once more without the variable and confirm the archive has no receipt and no drop-in, and `.PKGINFO` has no capability.

- [ ] **Step 5: Commit.** `git commit -S -s -m "build(arch): opt-in capable base with the receipt and the ORT drop-in"`

### Task 15: The Arch payload from the one manifest

**Files:**
- Modify: `packaging/debian/nfpm-litert-backend.yaml`, `packaging/debian/build-litert-backend.sh`, `packaging/arch/test-litert-packages.py`

**Interfaces:**
- Manifest: top-level `version_schema: none` (nFPM: "skip trying to parse the version string and just use what is passed in"; the Arch base version is like `0.16.0.r139.g3a88567d`), and `overrides: archlinux: depends: ["irlume=${IRLUME_LITERT_PACKAGE_VERSION}", "${IRLUME_LITERT_CAPABILITY}"]`, because nFPM writes Arch dependency strings verbatim and `irlume (= x)` is not pacman syntax (primary sources: nFPM's Arch packager, `arch/arch.go`, which writes each `depends` entry into `.PKGINFO` as given, and the `depends` syntax in pacman's `PKGBUILD(5)`). `irlume-git` provides `irlume=${pkgver}` with no release; pacman compares releases only when both sides carry one (`vercmp 0.16.0 0.16.0-1` prints `0` with pacman 7.1), so that provision satisfies `irlume=<pkgver>-<pkgrel>`. The manifest sets nFPM's `version` to the base's `pkgver`, its `release` to the base's `pkgrel` and, when present, its `epoch`, because nFPM's Arch packager writes `.PKGINFO` `pkgver` as `version-release` and names the file `name-version-release-arch.pkg.tar.zst` (`arch/arch.go:73-82, 295-300` at v2.49.0).
- Script: `build-litert-backend.sh [--format deb|archlinux] CAPABLE-BASE VERIFIED-PAYLOAD-DIR HISTORICAL-SIGNED-OFFER-DIR PRIVATE-OUTPUT-DIR`, default `deb` (today's behavior and output, unchanged). For `archlinux`: needs `bsdtar` instead of `dpkg-deb`; reads `pkgname` (`irlume` or `irlume-git`), `pkgver`, `arch = x86_64` and `provides` from `bsdtar -xOf BASE .PKGINFO`. makepkg writes that `pkgver` field as the full version, `[epoch:]pkgver-pkgrel` (`get_full_version` in makepkg's `util/pkgbuild.sh`, written by `write_pkginfo`; on this machine a cached `a52dec-0.8.0-3` package's `.PKGINFO` reads `pkgver = 0.8.0-3`), so the script splits it: an optional `epoch:` prefix, then at the last `-` into `pkgver` and `pkgrel`, refusing a value with no `-`; extracts with `bsdtar -xf BASE -C "$stage/base"`; compares the units with `packaging/systemd/` and the drop-in with `packaging/arch/10-ort.conf`; `nfpm package --packager archlinux`; target `irlume-litert-backend-<pkgver>-<pkgrel>-x86_64.pkg.tar.zst` (with the epoch where nFPM puts it), never a second `-1`. Everything between the base check and `nfpm` (pins, offer signature, members, `SHA256SUMS`, provenance) is shared, not copied.
- Two versions, kept apart. The script holds `app_version` and `package_version`:
  - `app_version` is the base application's version: the Cargo package version the base was built with (`[workspace.package] version` in the root `Cargo.toml`, `0.16.0` today). It alone goes into the ABI marker: `printf 'irlume-litert-v1 %s\n' "$app_version" > models/payload-abi` (today `"$version"`, `build-litert-backend.sh:73`). The engine refuses a payload whose marker is not byte-equal to `PAYLOAD_ABI`, which is `concat!("irlume-litert-v1 ", env!("CARGO_PKG_VERSION"), "\n")` (`crates/irlume-vision/src/litert.rs:26`, checked by `check_abi` at `:261-266`). A nightly `pkgver` such as `0.16.0.r139.g3a88567d` carries a VCS suffix, so a marker taken from it would be refused; the marker is never the package version. For `archlinux` the script reads `app_version` from the root `Cargo.toml` of the tree it runs from and refuses unless the base's `usr/bin/irlumed` contains the exact bytes `irlume-litert-v1 <app_version>\n` (the compiled-in `PAYLOAD_ABI`), so a base built from another version is refused rather than paired with a wrong marker. If those bytes cannot be found in a correct capable build, stop and report: the marker then needs another source, not the package version.
  - `package_version` is the base's full package version, `[epoch:]pkgver-pkgrel`, carried consistently: nFPM's `version`, `release` and `epoch` are its parts, so the payload's own `.PKGINFO` `pkgver` equals it; the file name is built from it; and the dependency is `IRLUME_LITERT_PACKAGE_VERSION="$package_version"`, so it reads `irlume=<pkgver>-<pkgrel>`, exactly the base's declared version.
  - For `deb` both are today's `version` from `packaging/debian/nfpm.yaml`, which the script already requires to equal the base's Debian `Version` (`build-litert-backend.sh:21-24`) and which is the application version there, so the deb output is unchanged.
- Checker: with `--payload`, the payload's `.PKGINFO` has `pkgver = <the base's full version>`, `depend = irlume=<the base's full version>` (the base's `.PKGINFO` `pkgver` field, `[epoch:]pkgver-pkgrel`) and `depend = <the base's capability>`, and the archive's file name carries that version once; the payload's `usr/share/irlume/litert-v1/payload-abi` is exactly `irlume-litert-v1 <the base's application version>\n`, the application version being the one whose marker bytes the base's `usr/bin/irlumed` contains, and it is never equal to a `pkgver` that differs from that version; and the file list equals the manifest's `contents` destinations.

- [ ] **Step 1: Extend the self-test** with two synthetic payload archives against a synthetic base whose `.PKGINFO` has `pkgver = 0.16.0.r139.g3a88567d-1` and whose `usr/bin/irlumed` holds `irlume-litert-v1 0.16.0\n`: one whose `depend` uses the Debian form, one whose marker is `irlume-litert-v1 0.16.0.r139.g3a88567d\n` (the package version), and one whose `pkgver` and file name read `0.16.0.r139.g3a88567d-1-1` (a release appended twice). Expected exit 1 for each; the correct payload (marker `irlume-litert-v1 0.16.0\n`, `pkgver = 0.16.0.r139.g3a88567d-1`, `depend = irlume=0.16.0.r139.g3a88567d-1`, file `irlume-litert-backend-0.16.0.r139.g3a88567d-1-x86_64.pkg.tar.zst`) exits 0.

- [ ] **Step 2: Run it.** Expected: FAIL until the payload checks exist; then implement them and expect `self-test: ok`.

- [ ] **Step 3: Change the manifest and the script.** Check the deb path is unchanged: `bash -n packaging/debian/build-litert-backend.sh`, `python3 -B packaging/debian/test-litert-backend-package.py --help` still runs, and `bash scripts/check-packaging-parity.sh` passes.

- [ ] **Step 4: Build the payload locally** from Task 14's capable archive and the owner's private payload and offer directories (the same inputs as the Debian lane, `LITERT_OPT_IN_QUALIFICATION.md`), into a mode-0700 directory: `bash packaging/debian/build-litert-backend.sh --format archlinux BASE PAYLOAD OFFER OUT`, then `python3 -B packaging/arch/test-litert-packages.py --base BASE --payload OUT/irlume-litert-backend-*.pkg.tar.zst`. Expected: `ok`. If the private inputs are not on the machine, stop here and say so; do not fetch or publish them.

- [ ] **Step 5: Commit.** `git commit -S -s -m "build(arch): the LiteRT payload from the one nFPM manifest"`

### Task 16: Arch lane docs and the PR 3 gate

**Files:**
- Modify: `docs/security/LITERT_OPT_IN_QUALIFICATION.md`, `docs/reference/COMMANDS.md:51`, `CHANGELOG.md`

- [ ] **Step 1: Qualification guide.** A section "Arch nightly lane (local packages)": build the capable base (`IRLUME_LITERT_CAPABLE=1 makepkg`), build the payload (`--format archlinux`), check both with `test-litert-packages.py`, install in two steps with `sudo pacman -U` (base first), wire with `sudo irlume login enable --apply`, then `sudo irlume auth backend preflight litert`. It states that the admitted rows are `arch-plasmalogin` and `arch-lightdm`, that the LightDM row was not captured live, that SDDM on Arch is not admitted yet and gets its row after the pilot (spec 5.6 step 4), that the qualification of 5.4 needs the owner's authorization, and that the payload is not published while the two holds stand. The closing sentence becomes: "Results on one row do not qualify another distribution, display manager or PAM stack."

- [ ] **Step 2: COMMANDS.md.** The preflight row says "on an admitted system: Debian 12 with LightDM, or Arch with Plasma Login or LightDM".

- [ ] **Step 3: CHANGELOG** `### Added`: one bullet, citing ADR-0043 and the spec, for the Arch Plasma Login and LightDM rows and the local capable base and payload.

- [ ] **Step 4: Commit.** `git commit -S -s -m "docs(backend): the Arch nightly lane for the LiteRT opt-in"`

- [ ] **Step 5: PR 3 gate,** plus `bash scripts/check-packaging-parity.sh`, `python3 scripts/arch-git-pkgbuild.py --check`, and `systemd-analyze verify packaging/systemd/irlumed.service` (no unit changed; the drop-in is checked by Task 14's build). In the PR, list what was not run: no install, no live sign-in, no qualification, no LightDM capture, and no Arch SDDM row (deferred to spec 5.6 step 4). After the owner installs the capable base on archhost, a second read-only `backendcapture` can replace the synthesized capable layout in `arch_capable`; that is recorded as an open item, not done here.

---

## Self-review record

- Spec coverage: 5.1 family identity and release (Tasks 5, 12), majors with fixtures (5, 9, 10, 12), stock unit values per major (5, 10), display manager and PAM wiring (7, 12, 13), stock unit bytes (5), package manager (8), tier (11); 5.2 (11); 5.3 P1 (1, 2), P2 (3), P3 (4), P4 (2); 5.5 Arch capable base (14), payload from one manifest (15), capability relation unchanged (14, 15), publishing held (Global Constraints, 16); 5.6 steps 1 to 3 (PRs 1 to 3); 5.7 rollback needs no task (a row or a record file is removed). Not covered by design: P5 (no GDM row here), 5.4 (owner-authorized), the AUR `-bin` recipe (publishing is held; the spec's interim is the local nFPM package, Task 15).
- Names used across tasks: `PlatformFamily`, `DisplayManagerRow`, `StockUnits`, `StockUnitValues`, `SystemdMajor`, `PackageManager`, `PamWiring`, `Tier`, `installed_family`, `family_for_os_release`, `systemd_major`, `stock_exec_env`, `check_payload_env(.., &StockUnits)`, `PackageLocks`, `pacman_db_dir`, `try_package_locks(&PackageLocks)`, `package_lock_count`, `Host::family`, `Host::package_locks`, `Host::pam_stack`, `Wiring`, `Scripted::on`, `capture`, `expected_greeter_stack`, `recipe_current_in`, `greeter_recipe_current`, `greeter_recipe_digest`, `StackFile`, `StackRead`, `RecipeCheck`, `Shipped`, `ShippedRecord`, `pacman_shipped`, `read_litert_tier`, `installed_tier`.
