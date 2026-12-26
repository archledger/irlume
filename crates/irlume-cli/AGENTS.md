# AGENTS.md: irlume-cli

The root [AGENTS.md](../../AGENTS.md) applies; this adds rules for the `irlume`
CLI, TUI and machine API. `src/tui.rs` holds core TUI state, types and the
entrypoint (~1.8k lines; test-only hooks around `MockSudoStatus`); TUI logic is
split across sibling modules (`src/tui/observations.rs`, `src/tui/diagnostics.rs`,
`src/tui/workers.rs`, `src/tui/input.rs`, `src/tui/render.rs`, `src/tui/views/`,
`src/tui/sheets/`, and `src/tui/widgets/`), while its `mod tests` block includes
the sibling `src/tui/*_tests.rs` suites: search for the names below.

## CLI

- `src/main.rs` parses argv by hand (`flag`, `flag_present` accept `--x v` and
  `--x=v`) and dispatches to focused command modules (`src/enroll_cmd.rs`,
  `src/keyring_cmd.rs`, `src/daemon_client.rs`, `src/dev_tools.rs`, and
  `src/doctor/`); commands are documented in [docs/reference/COMMANDS.md](../../docs/reference/COMMANDS.md).
  Update `src/cli-help.txt` when terminal help changes. Refresh the generated
  section with `python3 -B scripts/ci/sync-docs.py` from the repository root.
- Internal entry points, not in docs/reference/COMMANDS.md, change their arguments only
  with their callers: `--internal-token-delivery-lock-v1` (checked first in
  `main`, run by irlumed's `token_delivery`; `tests/token_lock.rs`) and the
  `login lightdm-*` hooks, run between them by `packaging/systemd/`,
  `packaging/lightdm/` and `nix/module.nix`.
- `DEV_CMDS` need `IRLUME_DEV` set (any value) and are never an auth path.
  The capture ones open the camera directly; `eval`, `irbench`, `normprobe`,
  `padreport`, `suncal` and `selftest align` read saved files or synthetic
  data; `backendcapture` reads the systemd manager and writes one new
  fixture file. `selftest liveness` is ungated because the TUI runs it, and goes
  through the daemon; keep its camera access there.
- The daemon is the camera authority while it runs: ask it through
  `crate::camera_pair()` or `crate::caps()`, which probe locally only when
  it is proven absent. Otherwise open a video node directly only in a dev
  command or a foreground check such as `doctor` or `camera census`.
  `tests/camera_authority.rs` flags only literal
  `irlume_camera::select_pair` and `irlume_camera::capabilities` calls not
  marked `// deliberate camera probe:` or `// the one permitted probe`.
- `src/pamwire.rs` and `src/pamwire/` write the `irlume login` PAM stacks
  (allowed controls: [the PAM AGENTS.md](../irlume-pam/AGENTS.md));
  `src/fingerprint.rs` makes the `irlume fingerprint` PAM edits. The login
  plan, apply, verify and rollback commands are in `src/machine.rs`; their
  records and rollback digest checks are in `src/logintx.rs`.
  `src/pamwire/lightdm_view.rs` builds LightDM's private PAM view and never
  rewrites shared host stacks. Each LightDM service file in the view opens
  with a deliberate `session [success=ignore default=die]` line on a retained
  copy of `pam_irlume_view.so` (crate `irlume-pam-view`), outside the
  `pam_irlume.so` controls.
  `irlume login reconcile` rewires only when one of its checks fires, so a
  change to a line irlume writes also teaches a stale check, such as
  `login_recipe_stale` (greeters) or `polkit_stanza_stale` (polkit), the old
  shape; otherwise upgraded installs keep the old wiring.

## Machine API (`--json`)

Contract 1 is public ([docs/reference/MACHINE-API.md](../../docs/reference/MACHINE-API.md)): one
JSON document on stdout except `-events` streams, fields only added, no
`--contract` means 1. `src/machine.rs` is deliberately narrower than the socket
protocol. The KCM consumes it and the `tui --page` slugs (`PAGE_NAMES` in
`src/tui/launch.rs`): never rename them.

1. Change output in `src/machine.rs`.
2. Describe it in `schemas/machine-api-v1.schema.json` (new properties stay
   out of `required`) and MACHINE-API.md. `--strict` conformance closes only
   described objects, so it checks no field of a `data` the schema leaves
   undefined.
   `scripts/machine-api-conformance.py` skips a capability listed in neither
   `CAPABILITY_COMMANDS` nor `STREAMING_CAPABILITY_REFUSALS`.
3. A new `doctor` check id (emitted from `doctor_run` in `src/doctor/mod.rs`) goes
   in MACHINE-API.md's `| Check id |` table
   (`every_doctor_check_id_is_documented_and_every_documented_id_exists`);
   one not emitted on every run also goes in that test's
   `CONDITIONALLY_PRESENT`.
4. Do not regenerate `schemas/fixtures/`: `scripts/capture-machine-fixtures.py`
   needs a running installed daemon and is run before a release (its
   docstring). Say in the PR that the fixtures need a re-capture.
5. Run the conformance commands from the root AGENTS.md.

## TUI rules

[ADR-0030](../../docs/architecture/adr/0030-tui-interaction-model.md) section 1 and
[docs/reference/TUI.md](../../docs/reference/TUI.md) are the rules; new code follows them even
where older pages break them.

- Enter opens and never mutates; Esc closes the innermost thing and never
  quits. Every side effect has its own letter; one that writes or runs as
  root asks first, through the confirmation dialog (`ConfirmAct`) or, for a
  flow that collects text, a typed entry (`Pending`).
- Global keys are fixed (docs/reference/TUI.md "Keys that mean the same thing on every
  page"): `1`-`9`, Tab, Shift-Tab, arrows, `j`, `k`, `g`, `G`, `h`, `v`, `?`,
  `q`, `M`, `A`, `L`, `r` (refresh only), `i` (Test Recognition only), Home,
  End, PageUp, PageDown, F2, F3, F4, F6. `on_key` takes all but `r` and `i`
  before any page arm; pages bind those two in `on_action`, with only that
  meaning. `on_key` also takes Esc, so a new closable panel adds its Esc arm
  there, before `go_home`. Page letters (verbs) never reuse a global key;
  check the ones `page_action_keys_never_collide_with_global_keys` does not.
- Advertise a key in exactly two places that agree: `screen_actions()` (every
  bound key, primary first) and the page's action rows (`push_page_actions`,
  `push_page_action` or `push_action_row`). Prose never embeds a key.
- Five status glyphs only: `●` ready, `○` off, `◐` unobserved or pending, `✕`
  absent, `⚠` needs attention. Rows state facts, not "yes". Truncate with an
  ellipsis. Node paths, `vid:pid`, NV handles and hashes stay in details or
  Diagnostics. Never show a score, threshold or similarity (section 5).
- Rendering never opens a device or blocks: loads drain in `poll`, and daemon
  work goes through `start_async` or `start_async_task`, routed by `OpTag`.
  Device text passes through `printable` (`src/tui/render.rs`); camera names arrive
  already cleaned by `irlume_camera::camera_display_name`.
- Internal names differ from labels: `SC_WELCOME` Overview, `SC_REPAIR`
  Diagnostics, `SC_PROFILES` Faces, `SC_KEYRING` Password Wallet, `SC_PAM`
  Login & Apps, `SC_SETTINGS` Preferences, `SC_CAMERA_CONTROLS` Camera Controls.

## Recipe: add a TUI action

1. Pick a verb letter that passes the global-key test.
2. Add an `(SC_X, KeyCode::Char('x'))` arm in `on_action`, which `on_key` falls
   through to after the global keys. Only read-only daemon work sends at once,
   with `start_async(label, OpTag::..., Request::..., map_fn)`, routed in
   `poll`. A write or root action sets
   `self.confirm = Some((prompt, label, ConfirmAct::...))` and runs only when
   the dialog is confirmed; a text flow sets `self.input` and acts in
   `submit_input`. Copy an arm that asks first, not one that acts at once.
3. List the key in `screen_actions()` and the page's `draw_*` action rows.
4. Put pure logic in a `src/tui/*.rs` module that takes the clock as an
   argument (see `tui/attempts.rs`, `tui/dates.rs`).
5. Map `Response::Error("bad request")` to "needs a newer irlumed". A request
   the TUI sends gets a `request_effect` sentence; a More actions entry goes in
   `tui/actions.rs` `ACTIONS` and the docs/reference/TUI.md command table. Test, and
   update docs/reference/TUI.md and the CHANGELOG.

## Tests

- TUI behavior: `let _g = dead_socket();` (holds the env lock), `test_app()`,
  `on_key`, then, before the guard drops, wait for all it started:
  `wait_op_done`, `wait_enroll_done` or `drain_loads`, plus `wait_live_done`
  after anything that calls `refresh()` (a finished op or enrollment does),
  since `drain_loads` leaves its live load running. For a mock daemon, use
  `serve_one` (it points `IRLUME_SOCKET` at a fake that answers one request,
  then removes its socket) or, for several connections, `accept_wanted` in
  the fake's loop. Both answer one line-JSON request per connection and reply
  with an error to any request the test did not ask for: a worker another
  test left running can connect first.
- `test_app()` starts with every capability false. Set `app.caps` for a
  camera-gated key; `poll` re-derives it from Health and the live snapshot,
  so a test that polls sets those (see `live_test_app`). `reported_caps`
  only feeds navigation and the Overview attempt record. Pin time with
  `app.clock_override` and `app.wall_override` (which zeroes the zone).
  Render with `draw_text` or `draw_text_at(app, w, h)` and `row_with`.
- Gallery (`synthetic_visual_gallery_all_screens_and_overlays` in
  `tui/visual_tests.rs`): synthetic state only, never `App::new`, `poll`,
  `enter_screen` or a dispatch; update its `SCREENS.len() * 3 + N` count when
  adding frames. `IRLUME_TUI_GALLERY_DIR=<absolute dir>` exports the frames.
- A new page key must pass `every_advertised_key_does_something_on_its_screen`
  (pressed on a plain `test_app()`, it changes something visible) and
  `every_screen_survives_every_key`.
  `help_overlay_lists_every_bound_key_of_the_screen` and
  `footer_lists_each_screens_action_keys` check only the labels they list:
  add the new one. Test helper: `fake_op()`.
- A new background load or worker-owning sheet (`pam_plan_load`, `doctor_sheet`,
  `camera_diag_sheet`, `support_report_sheet`, `logs_drawer`, `auth_test_sheet`)
  is an `App` field: add it to `App::new`, the `test_app()` literal,
  `drain_loads`, `any_overlay_open()` (for sheets), and `daemon_task_running()`
  (for daemon-backed sheets), with explicit cancellation/child cleanup on close
  and `Drop`, or its worker outlives the guard and reads the next test's
  `IRLUME_SOCKET`.
- Other env tests hold `crate::testenv::ENV_LOCK`. Black-box tests
  (`tests/cli.rs`: `Sandbox`, `serve`) run the binary directly under the
  sandbox environment overrides. Tests built on
  `support::isolated_root_command` need `/usr/bin/bwrap`: `isolated_root_cmd`
  for fixed-path root probes, and tests that bind fixture directories at fixed
  paths such as `/etc/pam.d` (its `binds`). `isolated_mount_root_command` is
  the same with `CAP_SYS_ADMIN` inside the namespace, for the LightDM view
  tests. `tests/lightdm_enforce.rs` also compiles a PAM probe and modules
  from `tests/support/lightdm_pam_probe.c` with `$CC` (else `cc`) and
  `-lpam`, so it needs a C compiler and the libpam headers.
  Other tests run on a host without bubblewrap.
