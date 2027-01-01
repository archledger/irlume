# AGENTS.md: irlume-pam

The root [AGENTS.md](../../AGENTS.md) applies. `pam_irlume.so` is loaded into
login, sudo, polkit, greeter and lock-screen processes: a bug here grants a
login or locks a person out. It is critical-tier
([SECURITY.md](../../.github/SECURITY.md)); the `src/lib.rs` header and the comments in
`authenticate` document the modes and arguments.

## Safety rules

- Apart from the two `PAM_ABORT` paths below and `setcred`'s constant
  `SUCCESS`, every path that is not a confirmed grant returns `PAM_IGNORE`:
  errors, timeouts, no-match, an unavailable or older daemon, odd replies,
  remote sessions, a failed unseal, or a refused one with no identity
  fallback. Never `PAM_AUTH_ERR`; the password is the floor (.github/SECURITY.md
  "Threat model (summary)").
- Two paths return `PAM_ABORT` on purpose; keep them and add no other: a
  consumed `yes` or empty intent token that `clear_authtok` cannot clear
  (`IntentConfirmation::Abort`, from `resolve_intent_input` or
  `confirm_cosmic_face`); and an older daemon's explicit polkit decline
  (`declined_by_gesture` and `is_polkit_consent` in `try_verify`), which
  `abort=die` in `POLKIT_VERIFY_STANZA` makes one failed attempt. The
  control on the line decides what an abort does: plain `sufficient` and a
  `success=1 default=ignore` jump ignore it, and the stack goes on to the
  password module.
- In `authenticate`, `PAM_SUCCESS` only for a daemon grant. In unseal mode that
  is a release whose secret reached its consumer (`code_for`, `Released`,
  `only_a_real_delivery_continues_the_stack`) or the identity-only fallback
  below, which delivers nothing; a lock screen running as the user unlocks
  that way. `defer_wallet` also accepts a face-released KDE key in zeroizing,
  user/service-bound PAM data when only the runtime directory is missing.
  It requires a matching `reseal` session consumer and never sets AUTHTOK.
- Keep every implemented entry point inside `firewall`, which maps a panic to
  `PAM_IGNORE`; without it the pinned `pamlume` dispatcher returns the panic as
  `PAM_SYSTEM_ERR` instead of cascading cleanly to the password module.
- Decide `PAM_SUCCESS` only in explicit arms: a match on an irlume enum that can
  yield `SUCCESS` has no catch-all (`code_for` on `Released`), and a `_ =>` arm
  on a daemon reply returns only `PAM_IGNORE` (`try_verify`). A catch-all that
  answered `SUCCESS` is how #365 happened.
- The module holds no camera, models, templates or images and decides no
  grant: it maps each daemon reply to a PAM code
  ([docs/architecture/ARCHITECTURE.md](../../docs/architecture/ARCHITECTURE.md) "Privilege separation").
  Before privileged intent, camera-free `Health` and, for convenience tier,
  `FaceSensorStatus { user: None }` share a 1.5-second deadline. Known RGB-only
  (a `convenience` tier without reported `split_trust`) without explicit
  IR-only policy returns IGNORE before prompting or consuming input; unknown
  health keeps the existing consent and daemon authorization.
  Three other bounded paths send more than one request, and all stay: `wait` retries
  `try_verify` or `try_unseal` until a match, until either returns a
  terminal outcome (`stop_wait: true`), or until no further retry can
  begin before `WAIT_BUDGET` (20 s); `try_verify` and `try_unseal` send
  `structured_errors: true` so they can read typed `Response::OperationError`
  (and `Response::UnsealDenied` on unseal) replies (falling back to `PAM_IGNORE`
  with `stop_wait: false` on legacy `Response::Error`), emit the same
  numbers-free `situation_prompt` while suppressing `pamh.info` on
  `OutcomeCause::LidClosed`, add no `PAM_ABORT` path, and set
  `stop_wait: true` only on terminal operational outcomes (`LidClosed`,
  `PrivacyShutter`, `StartupTimedOut`, `OperationErrorCode::StartupTimedOut`,
  `OperationErrorCode::DeadlineExpired`,
  `OperationErrorCode::EnrollmentWaitExhausted`), never on `CameraInUse` /
  `CameraBusy` or another `SetupUnavailable` failure;
  with `facefirst` or `ondemand` an `UnsealUnavailable`
  (release refused before any face attempt) falls back to one identity-only
  `try_verify`; in `unseal wait` (without `facefirst` or `ondemand`)
  `UnsealUnavailable` sets `stop_wait: true` and exits immediately without
  retrying; a denial, transport error or failed delivery never falls back
  (`wait` retries non-terminal outcomes until the budget runs out); and the
  `reseal` session line can send `ResealPassword` and then one `UnsealKeyring`
  query (`try_reseal_session`, `deliver_keyring_secret`).
- The `keyring` auth line requests nothing: PAM keeps running `optional`
  lines after a failed `required` anchor or substack, and the module cannot
  ask what the lines above it returned, so the release happens in
  `open_session` on the `reseal` session line, which PAM runs only after
  authentication and account management succeeded (ADR-0003's 2026-10-06
  amendment). That session query is exempt from the warm rule: the session
  being opened needs its secret although logind already lists the account as
  live. The reply is routed by kind (a GNOME token to the keyring control
  socket, a wallet key to `irlume-kwallet-init`, and a login password to
  `irlume-kwallet-init` when a KDE wallet salt is readable and
  `PAM_KWALLET5_LOGIN` is unset plus `irlume-gkr-unlock --password`, which
  probes for `oo7` or absent legacy `login.keyring` after dropping privileges
  inside `HELPER_BUDGET` rather than running NSS/home lookups in PAM), and a
  transaction-local consumed state makes a handle deliver at most once per
  authentication attempt.
  Deferred credentials and reseal passwords are bound to the PAM user and
  service and cleared before a new primary authentication attempt. Managed
  login stacks also begin with `begin reseal service=SERVICE`, which resets state before a
  password or fingerprint provider can short-circuit the remaining auth rules.
  Only the named top-level PAM service resets, so nested markers preserve
  outer credentials. The `reseal` carrier keeps this line non-authenticating
  on older modules. irlumed
  still withholds auth-phase releases on a warm or unreadable account for
  modules from before that amendment. `IRLUME_LOGIND_DIR` is a fixture
  override read through `secure_env`; setuid callers use the fixed system
  paths. The pamwrap harness keeps `IRLUME_GETENT` as a tripwire pointing
  at hostile scripts: the `keyring` auth line may never run an account probe
  again, and a re-introduced one that reads the fixture overrides fails the
  inert-line test on time. `kr`'s cold-login check on a face line
  (`user_has_live_session_for_uid` from the daemon-supplied
  `PasswordUnsealed.uid`, falling back to `user_has_live_session` only for
  older daemons, after a released password) is separate.
- It runs in setuid stacks with the caller's environment: read socket and
  helper paths only through `irlume_common::client::secure_env` (`socket_path`,
  `secure_helper_path`). Anything else that environment can change, such as
  `privileged_face_consent_required()`, must be re-checked by the daemon.
- `is_remote_session` keeps the camera off for known remote signals: a
  non-local `PAM_RHOST`, an X display on another host in `PAM_XDISPLAY` or
  `PAM_TTY` (`names_remote_x_display`), the names in
  `is_remote_desktop_service`, a consent prompt whose requesting agent is in a
  remote or unresolvable logind session (`consent_requester_is_local`), an
  elevation or screen-unlock service whose own process is
  (`elevation_caller_is_local`, `process_session_is_local`), and
  `SSH_CONNECTION` or `SSH_TTY` in the calling process's environment. Known
  blind spots include remote control of the genuine local seat and a GNOME
  Remote Desktop headless login through `gdm-password` without `PAM_RHOST`
  (its comment in `src/lib.rs`).
- Privileged intent: only a hidden `yes` selects a face attempt: ASCII, at most
  16 bytes, compared after trimming whitespace and ignoring case
  (`classify_intent_input`; its test pins ` YES ` and `\tyEs\r\n`). Other
  non-empty input stays the password for the next module, and empty input never
  starts the camera (ADR-0010, ADR-0011). With `privileged_face_consent=0` the
  attempt starts at the prompt instead, and the daemon re-checks that key before
  honoring `IntentAttestation::PolicyWaived` (ADR-0018).
- Every copy the module makes of a secret (`PAM_AUTHTOK`, released secrets)
  must be zeroized: hold it in `SecretBytes` (the `session_state` PAM-data
  slot stores them that way) or in `Zeroizing` (the `set_token` `CString`
  from `secret_cstring`, which also wipes the copy a rejected one leaves).
  Never log one. A GNOME keyring token never rides `PAM_AUTHTOK`
  (`session_state`).
- Service kinds are classified, from a named source, in
  `crates/irlume-common/src/pam_service.rs`
  ([its AGENTS.md](../irlume-common/AGENTS.md)). `src/lib.rs` also matches
  names itself: `is_remote_desktop_service` (the camera-off deny-list) and
  `cosmic-greeter` (the COSMIC choice prompt). A remote service the module
  must stand down for goes in that deny-list.
- Stacks using the module arguments (`unseal`, `wait`, `reseal`, `keyring`,
  `kr`, `facefirst`, `ondemand`, `defer_wallet`, `begin`) are written by
  `crates/irlume-cli/src/pamwire.rs` and
  `crates/irlume-cli/src/pamwire/stanzas.rs` (every argument but `wait`), on
  NixOS by `nix/module.nix` (`unseal ondemand`, plus `kr` on `login`-profile
  lines, with its own controls), and on test boxes by
  `scripts/deploy-keyring-unlock.sh` (`wait`, `unseal`, `ondemand`, `defer_wallet`,
  `reseal`, `begin`). A change to an argument's meaning or to the allowed
  controls updates all three and runs
  `nix flake check --no-build --show-trace` beside the CLI wiring tests. An
  argument that already-wired greeter stacks must gain also goes in pamwire's
  `login_recipe_stale`, so `irlume login reconcile` re-applies the recipe
  there. Face lines are `sufficient`,
  `[success=1 default=ignore]` or, on polkit consent prompts and the Omarchy
  lock (`omarchy-lock-password`), `POLKIT_VERIFY_STANZA` (`sufficient` plus
  `abort=die`); keyring and `reseal` lines are `optional`; never `required` or
  `requisite`. irlumed accepts `ResealPassword` from root only, so a `reseal`
  line belongs only in a stack that opens its session as root (a display
  manager's), never in one a lock screen runs as the user.

## Testing

- Unit tests: `cargo test --locked -p irlume-pam`. The tests in
  `tests/pamwrap.rs` and `tests/pamwrap/cosmic.rs` that need PAM tools are
  `#[ignore]`d (run them with `--include-ignored`, as below). They drive the
  real `.so` through a real PAM stack with pamtester and pam_wrapper, against
  an in-process fake daemon at `IRLUME_SOCKET`; no root, no daemon.
  - Fedora: `dnf install pam_wrapper pamtester`. Debian and Ubuntu:
    `apt-get install libpam-wrapper pamtester`. Elsewhere set
    `PAM_WRAPPER_SO=/path/to/libpam_wrapper.so`.
  - Run as CI does:
    `IRLUME_REQUIRE_PAM_TOOLS=1 ./scripts/run-tests-guarded.sh --min 59 -- cargo test -p irlume-pam --locked -- --include-ignored --test-threads=1`
  - The pamtester and COSMIC runners remove `SSH_CONNECTION`, `SSH_TTY`,
    `PAM_RHOST`, `PAM_XDISPLAY` and `PAM_TTY` from what they pass on
    (`remove_remote_env`), so the suite runs the same over SSH; set a marker
    on purpose with `run_with_env`.
  - Without pamtester or libpam_wrapper.so most ignored `tests/pamwrap.rs`
    tests return early and pass (libtest hides its "skipping" note), while
    `pamwrap_reseal_clears_before_locality_check_and_recovers` and the COSMIC
    tests fail even without `IRLUME_REQUIRE_PAM_TOOLS=1`, so a filtered run
    that leaves them out tests no PAM stack. `IRLUME_REQUIRE_PAM_TOOLS=1`, set
    in the CI PAM lanes, makes every ignored test fail instead; set it, as
    above, before you report a pass.
    `nix develop` has neither tool. The COSMIC tests compile a C driver, and
    the `tests/pamwrap.rs` tests that use a `tests/pamwrap/*.c` fixture
    compile it (`cc`, libpam headers).
- The fake daemon must send the real wire text
  ([daemon AGENTS.md](../irlume-daemon/AGENTS.md)).
- Shared-greeter tests run the real daemon with this module; they compile a C
  driver, find pam_wrapper only at distro paths (not `PAM_WRAPPER_SO`), load
  the real engine (models and ONNX Runtime, see the root AGENTS.md) and need
  `/usr/bin/bwrap` with unprivileged user namespaces
  (`bash scripts/ci-bubblewrap.sh --check`). CI wraps the test command in
  `./scripts/run-tests-guarded.sh` with one `--require` per test, since a
  filter that matches nothing exits 0:
  ```sh
  cargo build -p irlume-pam --locked
  cargo test -p irlume-daemon --locked -- --ignored shared_greeter_real_daemon --test-threads=1
  ```
- Two tests read `src/lib.rs` as text:
  `try_verify_prompts_one_action_line_from_the_reply_situation`, whose markers
  stay in and just after `try_verify`, and
  `daemon_reply_budget_is_the_recorded_bound`, which pins the 25 s
  `DAEMON_REPLY_BUDGET` and requires `request` to pass it to
  `request_with_reply_budget`, never to `request_with_timeout`. Keep them, or
  update the test in the same change.
- pamtester cannot drive `setcred` or a real display manager's conversation;
  that needs maintainer hardware validation, so say so in the PR.
- Never install the module or edit `/etc/pam.d` on your machine to try it.
