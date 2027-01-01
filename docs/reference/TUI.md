# TUI and CLI workflows

Open **Irlume** from your desktop application menu, or run `irlume tui` as your own user. The menu entry launches your desktop terminal without running the whole interface as root (a terminal-capable launcher and terminal emulator are required). Pass `--user ACCOUNT` to manage another account (requires administrator privileges); check the account name in the header before making changes.

## Window size, navigation, and input

- **Minimum terminal size:** **80 columns x 24 rows**. Smaller windows show a resize prompt while live observations keep refreshing; hidden controls cannot activate. `Esc` requests cancellation of an active enrollment, and `q` quits (general daemon tasks continue running).
- **Single-instance handoff:** Launching `irlume tui` while one is already running switches the active instance to the requested screen (for example `irlume tui --page faces` prints `irlume TUI is already running; switching it to faces`) and exits. The handoff channel is navigate-only, accepts only your own user's processes, cannot raise the terminal window, and requires `$XDG_RUNTIME_DIR` (if the running instance is unreachable or `$XDG_RUNTIME_DIR` is unset, a new instance starts). Pass `--new` to start a parallel instance deliberately.
- **Simple and Advanced views (`v` or header toggle):** The top header carries a clickable **`Simple | Advanced`** pill (persisted per user in `$XDG_CONFIG_HOME/irlume/tui.toml`, overridable for non-root users via a clean absolute `IRLUME_TUI_CONFIG` path with `O_NOFOLLOW` ancestor ownership and mode verification; ignored when running as root, where only clean root login shells use `/root/.config/irlume/tui.toml`; UI-only and never read by `irlumed`). **Simple Mode** (default) shows four everyday pages (`Overview`, `Faces`, `Login & Apps` with inline Password Wallet and Recovery setup, and `Health & Help`, plus `Fingerprint` if present), hides the idle Activity strip and raw technical diagnostics until needed, shows a dismissible setup checklist on Overview while login is unwired, and trims the footer to the primary action, **More**, and **Help**. **Advanced Mode** opens the full grouped cockpit (`Password Wallet`, `Recovery`, `Diagnostics`, `Cameras`, `Camera Controls`, `Preferences`, plus `Fingerprint` if present), persistent Activity strip, and `F4 details` header telemetry. Launching an Advanced-only page via `--page` or KDE System Settings (`goto:`) switches the session to Advanced without overwriting a saved `mode = "simple"` preference.
- **Mouse controls:** Move the pointer over sidebar items, footer chips, inline toggle switches, action rows, split dividers, and dialog buttons for terminal-native hover highlights (ANSI-only, `NO_COLOR`-safe; cleared automatically on keyboard input). Click sidebar items, status rows, inline setting switches (`[ ● ON ]` / `[ ○ OFF ]` on Preferences and unwired `[ ○ not wired ]` badges on Login & Apps, each opening its confirmation dialog), and action buttons (including wrapped multi-line action rows on narrow `80x24` and `90x24` viewports; blank space and explanatory text do nothing). Mouse wheel scrolling inside the right-hand Inspector pane stays pane-local even when the inspector fits without overflowing, so it never moves the left list selection. In **More actions** (`F2`), single-click selects a row to read its description, double-click (or **Open**) runs it, and `PgUp`/`PgDn`/`Home`/`End` or the vertical scrollbar navigate large command lists with a live `filtered / total` match count. Right-click (or press `Shift+F10`, `Alt+Enter`, or `Menu`) on rows in **Faces**, **Cameras**, **Diagnostics**, **Login & Apps**, **Camera Controls**, and **Preferences** to open a floating Context Menu (every mutating, root, or camera-opening item routes through its confirmation or input dialog; **Copy CLI command** uses gated OSC 52 with an Activity/toast fallback). Drag vertical scrollbars on overflowing pages, inspectors, dialogs, **More actions**, **Command Palette**, and **Session history** (grabbing the painted thumb anchors without jumping, while clicking the track outside the thumb jumps), and drag the wide master-detail split divider (clamped to `35..=70%`, saved to `tui.toml` as `split_ratio_pct`, surfacing a non-blocking notice if saving fails; double-click the divider to reset to default width). Click inside inline text fields (modal prompts, `F2` search, `Ctrl+K` palette, and `/` filter bar) to place the cursor directly. Non-destructive overlays (**Help**, **More actions**, **Sections**, **Current observations**, **Command Palette**, context menus, and **Session history**) include a top-right **`[×]`** close button and dismiss on outside clicks (on **Session history**, only `[F4] Current status` and `[×]` on the top border are clickable); safety-locked confirmations, text inputs, and errors always render on top with exclusive keyboard and pointer ownership, stay open on outside clicks, and require an explicit **Continue**, **Confirm**, **Cancel**, or **Close** button (typed confirmations require exact text; masked password/passphrase inputs support cursor editing, bracketed paste, and a **`[Tab] Show` / `[Tab] Hide`** toggle). Modals clamp cleanly inside the main content area so they never collide with **Session activity**. Quick completions stack in up to three dismissible non-blocking status toast cards inside the bottom-right corner of the main pane (opposite Simple/Advanced mode notices replace each other rather than stacking). Press `M` to release mouse capture for terminal text selection/copy (canceling any active drag cleanly), and `M` again to re-enable mouse navigation.
- **Confirmation safety:** Page shortcuts that modify state or run as root always ask first (even repeatable operations such as refreshing pcrlock). Canceling a daemon-start confirmation also cancels a queued enrollment (an unrelated later command will not resume it). Read-only unprivileged checks run directly. If a command fails or is interrupted, some edits may already have landed; check terminal output and refreshed status before retrying.

## Keys that mean the same thing on every page

Global keys stay consistent across every page ([ADR-0030](../architecture/adr/0030-tui-interaction-model.md) §1.3):

| Key | Action |
|:--|:--|
| `0` to `9` | Jump directly to a section (`1` Overview, `2` Faces, `3` Password Wallet, `4` Recovery, `5` Login & Apps, `6` Diagnostics, `7` Cameras, `0` Camera Controls, `8` Preferences, `9` Fingerprint; digits are shown in both the sidebar and `F3`). Hidden sections explain why (missing hardware or technical view off). |
| `Ctrl+K` | Open **Command Palette** (fuzzy subsequence search with highlighted match spans, grouped `Recent`, `Sheets & Actions`, `Screens`, `Camera Controls`, and `Preferences` categories, right-aligned shortcut and `in-TUI`/`sudo`/`camera` badges, live `N / M` count, draggable scrollbar, 2-line preview footer, and quick entries for all in-TUI sheets, all 23 registered settings including offline saved camera controls, custom `grace_ms` (`0..=60000 ms`), V4L2 inspect, section and all-settings resets (`config reset --all --yes`), IR-only preflight, daemon restart, and screens). |
| `/` / `Ctrl+F` | Open the inline list filter bar on **Diagnostics**, **Cameras**, **Faces**, **Camera Controls**, and **Preferences** (`Enter` keeps filter active while leaving edit mode; `Esc` clears and closes). |
| `Tab` / `Shift+Tab`, `←` / `→` | Step between sections. |
| `Alt+←` / `Alt+→` | Navigate backward and forward through visited screen history (up to 32 entries, skipping hidden sections). |
| `F3` | Open **Sections** menu (works on narrow terminals where the sidebar is hidden). |
| `F6` | Toggle focus between page content and page actions (`Up`/`Down` select, `Enter`/`Space` activate; `PageUp`/`PageDown` scrolls the page while actions are focused, otherwise Activity). |
| `Shift+F10` / `Alt+Enter` / `Menu` | Open the floating Context Menu for the selected row on **Faces**, **Cameras**, **Diagnostics**, **Login & Apps**, **Camera Controls**, or **Preferences** (`Alt+Enter` works in terminals like KDE Konsole that reserve `Shift+F10`). |
| `F2` | Open **More actions** (guided filterable launcher for extra CLI tasks, with `PgUp`/`PgDn`/`Home`/`End`, draggable scrollbar, and live `filtered / total` counter). |
| `F4` | Open **Current observations** (live daemon worker, queue, source freshness; also clickable via `F4 details` in the top border). |
| `A` / `Shift+L` / `Ctrl+L` | Expand or collapse Activity strip (`A`); open full-height **Session history** (`Shift+L` or `Ctrl+L`). |
| `↑` / `↓`, `j` / `k`, `g` / `G` | Move list selection; jump to first/last row. |
| `Home` / `End` | Jump to oldest/newest Activity (or top/bottom in scrollable dialogs and **More actions**; start/end of line in inline text inputs). |
| `Enter` | Open a row, details panel, or section (read-only on rows and content; activates the focused action when page actions have `F6` focus, which may prompt and mutate state). |
| `Esc` | Close innermost overlay, filter bar, or details panel, or return to Overview when idle (never quits). |
| `r` / `Ctrl+R` | Refresh only the current page's observations (Diagnostics re-runs checks, Cameras re-lists pairs, others re-poll). |
| `i` | Test RGB recognition for the header account, even with IR-only login. To check the configured sensor policy (dual RGB+IR or experimental IR-only), press `t` on **Faces**, open `Ctrl+K`, or use `F2` -> **Test authentication for this account** to open the confirmed in-TUI **Auth Test** sheet. |
| `v` | Toggle Simple vs Advanced view (also clickable in the header; saved to `tui.toml`). |
| `M` | Toggle mouse capture on/off for terminal copy/paste. |
| `?` / `h` / `q` / `Ctrl+Q` | Page help (`?`), return to Overview (`h`), quit (`q` or `Ctrl+Q`; confirms when a daemon task or guided enrollment is active). |

Page-local shortcuts shifted to avoid colliding with global keys: rename on Faces is `n`, reseal on Password Wallet is `b`, IR-only on Preferences is `o` (readiness check `c`), and logs on Diagnostics is `w`.

### Status glyphs and wide layouts

Five status glyphs apply consistently across pages and checklists (and read cleanly under `NO_COLOR=1`): `●` ready/on, `○` off/unselected, `◐` unobserved/pending, `✕` absent/failed check, `⚠` needs attention.

Wide terminals display an inline right-hand scrollable Inspector column ([ADR-0030](../architecture/adr/0030-tui-interaction-model.md) §1.8; wheel scroll, `Alt+↑`/`Alt+↓`, draggable scrollbar on overflow, and draggable split divider) starting at **118 columns** on Camera Controls and Preferences, **120 columns** on Diagnostics, **122 columns** on Overview, Faces, Password Wallet, Recovery, and Login & Apps, and **142 columns** on Cameras (when the sidebar is open). `Enter` always opens the full readable details panel on narrower or shorter windows where table rows or side columns truncate with an ellipsis.

Note: Fingerprint shows the selected method without promising face availability (**Enable Fingerprint** keeps password fallback and picks the hardware-supported method). Terminal focus changes dim the active border softly when unfocused (`NO_COLOR`-safe) and trigger a lightweight live status refresh on focus return; after suspended root commands return while `irlumed` is still starting, the TUI reconnects asynchronously (`Reconnecting to irlumed…`) so resize, navigation, and quit stay immediately responsive.

## More actions (`F2`)

**F2** opens a filterable list of additional CLI tasks from any idle screen. Type a task or command name, pick with `Up`/`Down`, press `Enter` to open guided fields, and review the target account, effects, and exact CLI arguments before running.

- Blank optional fields use CLI defaults; required fields cannot be blank; fields are passed directly as arguments (never shell-evaluated); prefix paths starting with `-` with `./`.
- Executes the same running `irlume` binary (using `sudo` for admin tasks, keeping password and recovery inputs private in the terminal) and returns to the TUI when you press `Enter`.

## Overview

![irlume TUI Overview showing Hero readiness card, clickable 2x2 subsystem tiles, and right-hand System summary Inspector](../assets/tui-overview.png)

Overview leads with the header account's last face attempt from the daemon's attempt record ([ADR-0030](../architecture/adr/0030-tui-interaction-model.md) §2, §5):

```text
Last unlock · 2 h ago · Logitech BRIO · refused: not recognized as an enrolled face · 1.4 s
```

- **Format:** Surface (**Last login**, **Last unlock**, **Last admin prompt**, **Last app sign-in**, **Last authentication**, or **Last recognition test**), relative age (`just now`, `N min/h/days ago`, then date), recorded camera name, outcome (`granted`, `refused`, `did not complete`), plain-word reason from the closed list below (never a score or threshold), and duration.
  - Closed reason list: `no face seen (were you in frame?)`, `the liveness check did not pass`, `not recognized as an enrolled face`, `camera shutter closed`, `camera unavailable`, `not enrolled on this camera`, `Could not use the enrollment. Check Faces and Recovery.`, `cancelled`, `timed out`, `face unlock is not the configured method`, `refused by policy`, `configuration problem`, `Face attempt limited; use your password. Check irlume retry status.`, `the daemon was still starting`, `camera in use by another app`, `laptop lid closed`, `camera did not start in time`, or `no reason recorded`.
- **Test vs real sign-in:** A recognition test never hides the last real sign-in; when a test is newest, a second line shows the last real authentication (for example `Last unlock: granted, 3 h ago`).
- **Camera identity labels:** Shows the camera name as recorded (`no longer connected` if detached, `different port` if matching descriptor moved ports, `replaced unit` if another camera sits in that port, `before a camera was chosen` when refused before capture). Overview never opens camera devices to list them.
- **Unavailable states:** Displays `Last attempt: checking…`, `No face attempt retained yet` (also covers unreadable records), `this daemon predates the attempt record`, `readable only by root or ACCOUNT`, or `unavailable (daemon not answering)`. Hosts without a face camera omit the line.
- **Refresh & narrow windows:** Reloads on entering Overview (`Esc`/`h`), after actions, on `r`, and every 15 seconds while idle. On roomy viewports Overview displays an elevated **Hero Readiness Card** (`● Ready` / `⚠ Setup Needed` / `✕ Action Needed` with tactile primary and secondary action buttons) above a clickable **2x2 Interactive Subsystem Tile Grid** (**Faces** with inline 6-cell pose-coverage bar `░▒▓█` + `N/6`, **Login & Apps** with live surface status pills, **Password Wallet** with arm/tier and TPM state, and **Diagnostics** with a proportional patterned health bar; clicking any tile jumps straight to that screen). Wide terminals (`>= 122` columns with the sidebar open) also show a scrollable right-hand **System summary** and **Recent sign-ins** Inspector while keeping the Last Attempt banner full-width. On minimum-size or compact windows (`80x24`), Overview reflows into a compact single-column stack where outcome/reason stay on line 1 while camera/elapsed time trim gracefully so the recommended action stays visible (windows smaller than `80x24` display the resize prompt instead).

## Activity and device transparency

- **Session history (`Shift+L`) and Activity (`A`):** Compact Activity shows one summary per entry so older messages never hide the newest result. Click **History** or press **Shift+L** to open full-height scrollable history (`Up`/`Down`, wheel, `PageUp`/`PageDown`, `Home`/`End`; scrolling up holds your place while reading older lines, and `End` resumes following new lines; `Esc`/`Shift+L` closes). Bounded in memory to 200 messages, 32 KiB total, and 4,096 bytes per entry (truncation is shown explicitly).
- **Current observations (`F4`):** Shows live daemon worker activity, queued work, background capture qualification (including other clients), and per-source observation age. Keeps refreshing inside dialogs and enrollments using copied metadata (never captures frames or touches TPM; not a full OS audit or hardware-off proof). Explicit diagnostic actions disclose when they open a camera.
- **Observation freshness:** Each source expires independently (`unavailable` never means OFF, empty profiles, or idle daemon). Live status polls roughly every second; one-shot tests and qualification results remain past observations until re-run. Older daemons without live-status support show that source as unavailable.

## Cameras

The Cameras page follows connected UVC devices from the daemon's passive monitor, naming each pair by USB product string (else sysfs name, or `video0+video2` if unnamed), its role (`Primary camera`, `Added camera #N`, or `not enrolled`), and shutter/readiness state ([ADR-0029](../architecture/adr/0029-camera-selection.md)).

- **Privacy-preserving role correlation ([ADR-0030](../architecture/adr/0030-tui-interaction-model.md) §4):** The daemon matches bindings via opaque handles so normal users see accurate labels without reading device serials (older daemons show `role unknown` when a serial is withheld).
- **Details & actions:** Camera pairs render as 2-line topology cards (`├─ RGB /dev/videoX` / `└─ IR /dev/videoY`) paired with a wrapping tactile action toolbar. `Enter` shows identity (warning when a USB descriptor has no serial), nodes, USB link, enrollment facts, privacy shutter guidance (distinguishing Lenovo SMBIOS mechanical sliders vs electronic keyboard privacy keys when available), and last capture-schedule observation. Wide terminals (`>= 142` columns with the sidebar open) display the right-hand Inspector with a labeled per-camera **Capture latency** sparkline (`latest X ms · avg Y ms (N samples)`, computed passively from already-retained attempt records without opening cameras) and the **IR emitter (850nm)** guide. Press `u` to select a pair as the daemon's active camera (confirms, then runs `sudo irlume set-cameras`). Press `a` on an unenrolled or secondary pair to confirm enrolling it as a secondary camera (`irlume enroll --add-camera`, preserving the primary camera). Press `d` (or choose **Run camera diagnostics** in `Ctrl+K` / `F2`) to open the confirmed in-TUI **Camera Diagnostics** sheet (`Request::CameraDiagnostics`), which discloses opening the camera and best-effort restoration of temporary session controls on close, checks active capture locks, and renders side-by-side RGB/IR negotiated formats, delivered FPS gauges, startup and AE warmup timing, pairing skew, pre-tuning RGB V4L2 controls, and the rate-floor verdict (`F2` `--concurrent` and `--compare-formats` keep their CLI routes). When UVC inventory is empty on systems with passive MIPI/ISP/IPU or vendor bridge pipelines, Cameras and Diagnostics surface an actionable hardware advisory explaining why standard UVC candidates are absent.
- **Inventory changes:** While open and idle, inventory changes run camera-role inspection (which can open device nodes to identify RGB/IR roles without re-running capture qualification). Inspection failures show separately from an empty list, selection tracks device identity, and hotplug changes invalidate open camera-switch confirmations.
- **Split-pair visibility ([ADR-0032](../architecture/adr/0032-cross-device-pairing-by-administrator-pin.md)):** The Cameras page displays a read-only `split pairs` status line from daemon `Health` (`experimental`, `disabled`, `unsupported (older daemon)`, or `unobserved` when the daemon is unavailable) without exposing privileged device paths, serials, or USB topology and without offering in-TUI split mutation controls (administrators manage split authorizations via `sudo irlume split setup` / `sudo irlume split status` and the experimental opt-in via `irlume split experimental`).
- **Quick-jump to Camera Controls:** Press `o` (or click `[o] open Camera Controls`) to jump directly to **Camera Controls** while keeping `c` bound to **Inspect Qualification**.

## Camera Controls

Available in **Advanced Mode** (`0`, `--page camera-controls`, `[o]` from Cameras, or `Ctrl+K`), **Camera Controls** renders every camera-section setting dynamically from the shared `/etc/irlume/settings.conf` registry (`irlume-common::settings::ALL_SETTINGS`) using background daemon `SettingsStatus` observations (camera-free, non-secret, with automatic fallback labels for older or unreachable daemons).

- **Sub-tabs & controls:** Filter across **All**, **RGB Lighting**, **IR & Washout**, and **Hardware Policy** via mouse clicks or `f`. Navigate with `Up`/`Down`/`j`/`k`/`g`/`G` (vertical scrollbar on overflow), toggle/cycle values with `Space` or direct toggle/segment clicks (`[ ● ON ]`/`[ ○ OFF ]`, `[ Auto | Boost | Keep | Zero ]`, `[ Auto | Ignore ]`, `[ Auto | RGB-first | Parallel ]`), press `Enter` to toggle compact narrow-viewport details (read-only), and press `R` to confirm resetting the `camera` section to defaults.
- **Inspector & on-demand V4L2 inspect:** Wide terminals (`>= 118` columns with the sidebar open, where content width reaches `>= 90` columns; compact bottom strip at `90x24` and `80x24`) show the selected setting's provenance (`default`, `◆ saved`, `▲ env override`, `▲ invalid`, `▲ unreadable`), `settings.conf` key/value, local vs daemon `IRLUME_*` override state, live vs restart effect, exact `sudo irlume config set` command, and safety guidance. Press `p` or click **`[p] Inspect V4L2`** (asks first via confirmation modal) to run on-demand camera diagnostics (`Request::CameraDiagnostics`), which briefly opens the camera, reads pre-tuning RGB V4L2 controls before session tuning, and restores temporary session controls on close (best-effort; does not write persistent config; never runs passively on screen open).
- **Safety banners & right-click menu:** Declarative read-only symlinks (such as NixOS `environment.etc."irlume/settings.conf"`) display a warning banner and block mutations with a toast; local `IRLUME_*` env overrides block edits with a toast naming the variable while daemon systemd drop-in overrides display drop-in guidance (and block `privileged_face_consent` / `enforce_biopolicy` changes to match Preferences); mutating a restart-requiring/recommended setting surfaces an inline **`[x] Restart irlumed`** banner. Right-clicking any setting row opens a floating Context Menu (**Toggle / Cycle value**, **Reset key to default**, **Copy CLI command** via safe OSC 52 on supported TTYs, falling back to an informational toast when clipboard copy is unavailable). All writes delegate through `sudo irlume config set` / `reset` after explicit elevated confirmation.

## Enrollment framing guide

![irlume TUI enrollment framing guide showing 2x half-block silhouette, qualitative Framing/Light/IR gauges, and scan progress](../assets/tui-framing-guide.png)

When terminal dimensions allow, enrollment centers the instruction, framing box, and accepted scan count:

- **Visual cue:** On capable terminals (`>= 96` columns), the viewfinder renders a 2x-resolution half-block live canvas (`Marker::HalfBlock` in color, `Marker::Braille` under `NO_COLOR=1` and `--high-contrast`) with a centered reticle and dynamically positioned selfie-mirrored head silhouette driven by `PositionReport` telemetry (apparent face size, not measured distance), plus a qualitative **Framing / Light / IR** telemetry strip, dual-styled scan progress bar, segmented step dots, and a multi-step enrollment wizard header (`1. Name` -> `2. Frame` -> `3. Capture` -> `4. Done`). Follow the text for angle, lighting, and left/right direction (from your perspective); corner marks are visual guides rather than a readiness check. Biometric match scores, similarity values, PAD probabilities, and thresholds are never shown.
- **In-TUI Auth Test (`t` on Faces, `Ctrl+K`, or `F2` -> Test authentication for this account):** Confirms camera open, honors the configured sensor policy (dual RGB+IR or experimental IR-only), reuses the framing viewfinder alongside live 8-state guidance badges and an elapsed timer, supports `Esc` cancellation, and reports a plain-word verdict and reason without scores or thresholds.
- **Privacy & fallback:** Camera video and landmarks never leave `irlumed`. The box stays visible during approval, capture, and results (marker clears outside live capture; older daemons, root, or other-account sessions may omit live markers). Compact terminals, short wide terminals where text would clip, and `IRLUME_REDUCE_MOTION=1` use the text-only guide.
- **Cancellation:** Click **Cancel enrollment** or press `Esc` to request cancellation (checked between samples and before new requests, including older-daemon fallbacks; does not undo already-received daemon work). Other page actions stay disabled while enrollment runs.

## Leaving an action in progress

While a general daemon task, background support report, or guided enrollment runs, pressing `q` on the main page or `Ctrl+Q` globally (including over open read-only overlays such as `?`, `F2`, `F3`, and `F4`; `q` closes `?` Help, edits search in `F2` More actions, and is ignored in `F3`/`F4`) opens a blocking confirmation modal exclusively on top, explaining explicitly that daemon tasks keep running in the background (or that leaving stops the guided capture session while keeping any already-accepted scans); confirming with `y` exits while `n`/`Esc` restores the active operation or underlying overlay. Other page actions stay inactive during active tasks. Starting an action reports a request (not completion), cancellation reports as requested until confirmed, and an exited worker without a result clears the busy state while explaining the unknown outcome in Activity. Refresh status before retrying mutations.

## Appearance and accessibility

- **Adaptive light/dark theme & elevation:** On local interactive TrueColor and 256-color terminals, `irlume tui` probes terminal background polarity once at startup (DA1-fenced OSC 11 with a 350 ms ceiling plus 150 ms in-flight escape completion grace and `$COLORFGBG` fallback; skipped under `NO_COLOR=1`, `--high-contrast`, SSH sessions, `TMUX`/`STY` multiplexers, non-TTY streams, 16-color terminals, and `TERM=dumb`/`linux`/`vt*`) and classifies polarity by WCAG 2.2 linear relative luminance so text (`>= 4.5:1`) and borders (`>= 3.0:1`) stay readable across light, dark, mid-gray, and saturated backgrounds. Capable terminals render calm selection surfaces with a `▎` left accent bar, dimmed modal scrims with overlay drop shadows, and stacked toast cards anchored inside the main pane. On bare Linux virtual consoles (`TERM=linux`), the TUI keeps normal intensity (avoiding low-contrast `DIM` / `DarkGray` and brown/dark VGA hues) and switches to CP437/ASCII borders and symbols so stock console fonts stay legible. On other 16-color or unknown-polarity terminals it keeps `Color::Reset` backgrounds and `BOLD | REVERSED` highlights.
- **High-contrast & environment controls:** Pass `irlume tui --high-contrast` (or set `high_contrast = true` in `$XDG_CONFIG_HOME/irlume/tui.toml`) for a monochrome bold/underlined focus mode with terminal-default colors. Set `NO_COLOR=1` to emit zero ANSI color SGR codes, or `IRLUME_REDUCE_MOTION=1` for static activity marks and the text-only enrollment guide. Keyboard shortcuts keep working when mouse capture is off (`M`).
- **Layout & status glyphs:** Clean section spacing, scrollable wrapped panels, middle-ellipsis truncation for long header account names (with the full managed account visible in `F4`), responsive Cameras status protection, pinned Overview primary actions at `80x24`, and full keyboard/dialog access down to `80x24`. Status badges combine text and symbols (`●`, `○`, `◐`, `✕`, `⚠`) and segmented health bars use distinct segment patterns (`█`, `▓`, `✕`, `░`) without relying on color alone.

## Preferences

Preferences renders all 7 settings in the same 2-line elevated row grammar as **Camera Controls** (**Face Sensor Policy** `[ Dual | IR-only ]`, **Require Confirmation** `[ ● ON ]`/`[ ○ OFF ]`, **Enforce Biopolicy** `[ ● ON ]`/`[ ○ OFF ]` with `[env locked]` when overridden, plus `privileged_grouped_pad_evidence`, `allow_external_split_cameras`, `grace_ms`, and `model_cache`), reading daemon-observed state in the background so normal users can inspect root-only settings without running the TUI as root. Disconnected/older daemons are labeled explicitly (local observation is not confirmed daemon state), and active local or daemon `IRLUME_PRIVILEGED_FACE_CONSENT` / `IRLUME_ENFORCE_BIOPOLICY` overrides lock and disable their respective controls (stale daemon state never triggers an override).

| Key | Action |
|:--|:--|
| `o` | Toggle experimental IR-only vs dual RGB+IR (requires accepting the warning to enable). |
| `c` | Run camera-free IR-only preflight for the header account (policy and readiness stay separate). |
| `p` | Toggle hands-free privileged face auth vs required `yes` confirmation (explains scope and confirms). |
| `b` | Toggle biopolicy operation-class gating. |
| `s` | Open machine-wide inference backend switch confirmation (or show why unavailable; account in header does not scope this). |
| `e` | Enter a custom Auth Grace Window (`grace_ms`, `0..=60000 ms`, or blank for per-service defaults) when the Auth Grace Window row is selected (advertised in the footer/F6 actions and page action bar only while that row is selected). |
| `f` / `Space` / `R` | Cycle **All / General & Security / Performance & Cache** sub-tabs (`f`), toggle/cycle the selected `settings.conf` key (`Space`, including `privileged_grouped_pad_evidence`, `allow_external_split_cameras`, `grace_ms`, and `model_cache`), or confirm resetting the `settings` section (`R`). Wide terminals (`>= 118` columns with the sidebar open) display the right-side Inspector pane; right-clicking a row opens the Context Menu. |

Admin approval is requested per action, state refreshes even after failed commands, and unknown state never guesses a toggle direction. F2 also exposes sensor status/readiness, privileged confirmation status, and retry status/resets (password-verified and administrator).

### Inference backend

**Configured** shows the saved backend; **Active** is confirmed only when the daemon's passive status matches (never starts the daemon; missing, older, restarting, or stale reports leave Active unconfirmed; engine readiness does not qualify sign-in).

- **LiteRT tier labels:** Mirrors `irlume auth backend status` ([COMMANDS.md](COMMANDS.md#inference-backend)): `"admitted, not yet live-qualified on this system"`, no extra label when qualified, `"not admitted on this system"` (with property/observed detail, even alongside unsupported/missing-payload lines), or `"admission unconfirmed on this system"` while systemd is busy.
- **Polling & freshness:** Backend status expires after 10 seconds (listed as **Backend status** in `F4` Current observations; stale/missing shows `"some observations unavailable"`). Tier reads run on entering/returning to Preferences and at most once per minute without delaying backend status; a read older than 2 minutes or failed is hidden. Admitted/qualified rows note that package locks are checked only by root preflight and list root-only skipped checks.
- **Switching & recovery:** LiteRT remains listed when unsupported or missing its payload without prompting for elevation on load. A known LiteRT install always offers **Restore Hybrid** even if LiteRT is down. Verify password sign-in and admin recovery before switching (switches affect every account, while enrollments stay per backend); use the [administrator CLI](COMMANDS.md#setup-and-status) if approval is unavailable in the TUI.

## Password Wallet and Recovery

**Password Wallet** displays a live 3-node **TPM Unlock Pipeline** card (`[● IR Face Login] ──▶ [● TPM 2.0 · Tier N] ──▶ [● Login Password]`, stacked vertically on narrow viewports), seal status, secret kind, last PCR check, TPM status, and seal tier (`Tier 2 · pcrlock`, `Tier 1 · signed policy`, or `Tier 3 · literal PCRs`; full policy appears in `F4` Current observations and Diagnostics), alongside a wide-viewport **How Automatic Unlock Works** Inspector guide. The page never shows the pcrlock NV index. **Recovery** pairs a **Recovery Vault** 3-slot status card (`Passphrase`, `Encryption`, `Password Fallback`) with a wide-viewport **Recovery Guide** Inspector and a wrapping tactile action toolbar.

- **Wallet actions (shared row, F6 order):** `a` arm/re-arm, `b` reseal (once armed; same seal-type handling as CLI), `f` forget (refuses GNOME keyring tokens and unknown kinds), `p` refresh pcrlock (Tier 2 only), `d` check current PCRs (once armed). Narrow windows wrap actions cleanly.
- **GNOME & NixOS notes:** The arm prompt warns before password entry that GNOME token arms cannot be undone in this release; Fedora 43/44 token holders see the Fedora 45 upgrade notice on Wallet and Diagnostics. NixOS seals only the login password. Arming confirms sealing only; check Login & Apps for session delivery.
- **Recovery actions (shared row):** `s` set (masked passphrase, minimum 12 characters enforced locally and by `irlumed`), `t` restore (older passphrases still restore), `f` forget (confirms first).
- **Unavailable daemon states:** Unanswered daemon facts print the exact reason (`daemon not answering`, `daemon still starting`, `this account may not connect to the daemon`, `daemon did not report it`, `no answer yet`) and offer `r` refresh plus `6` Diagnostics (which holds the Daemon fix).

## Login & Apps

Manages greeter, lock screen, `sudo`, polkit, and Bitwarden app unlock in a structured **PAM integration matrix** (`Surface | Status | Mode | Role`) paired with a wrapping tactile action toolbar. Uninstalled display managers fold into an interactive collapsible disclosure row (`▸ N uninstalled hidden` / `▾ N uninstalled shown`, clickable or toggled with `Enter`/`Space`). Wide terminals (`>= 122` columns with the sidebar open) show an off-thread read-only **Live PAM plan preview** Inspector summarizing planned edits alongside the fail-safe password fallback guarantee. Bitwarden setup appears only after a background check detects an installation missing its polkit action (absent, configured, Snap-managed, or unobserved installs hide it) and re-checks host state before prompting for administrator confirmation.

## Diagnostics

![irlume TUI Diagnostics in wide layout with 9-page sidebar, segmented health bar, filter pills, inline Fix button, and right-hand Inspector](../assets/tui-diagnostics.png)

Shows a top proportional segmented **Health Summary Bar** (real passed, advisory, failed, and unknown counts) and clickable category filter pills (`All`, `Failed`, `Advisory`, `Unknown`, `Passed`; keyboard `c` cycles categories) followed by expandable check rows with inline clickable `[ Fix ]` / `[ Fix (sudo) ]` badges on actionable findings (`Enter` or second click expands in place without mutating state; wide `>= 120` column terminals also display the selected check's full diagnosis, fix, and a clickable **`[y] Copy Command`** button using safe OSC 52 when a safe runnable CLI command applies in a scrollable right-hand Inspector column with wheel/`Alt+↑`/`Alt+↓`/scrollbar navigation), then platform facts (TPM, Secure Boot, boot mode, PCR policy) and a wrapping tactile action toolbar.

- **Coexistence & PAM observation:** Distinguishes face-auth rules from keyring delivery and resealing, reports both methods configured only with current camera and enrollment data, reads admin PAM overrides before vendor stacks (keeping dangling/unreadable overrides unknown), and never treats unknown enrollment as empty or asks fingerprint-only hosts to enroll a face.
- **Fix Selected Issue (`f`):** Launches the matching repair workflow (asking first for root actions). Never offers daemon restart from the Cameras row while models load or access is denied (access-denied opens read-only SELinux status). Fingerprint-only repair preserves method; fingerprint-reader claim errors keep their diagnosis/restart action even if enrollments are unavailable (restarting interrupts active fingerprint sessions). Wallet/PCR fixes verify TPM and unlock-hardware prerequisites before opening Password Wallet; missing template keys offer Recovery Restore when a backup exists (otherwise explain re-enrollment, matching `irlume doctor`). Physical actions (privacy shutter, firmware) stay manual instructions. Deep-linking from an Overview problem focuses the matching Diagnostics row directly, and after confirming a repair the row displays `"Checking again"` (`◐`) across the list, category filters, summary counts, and Inspector until the required post-repair refresh workers settle.
- **Diagnostics checks:** Reflects the active inference backend (reporting LiteRT without claiming ONNX Runtime when LiteRT is active, and marking unconfirmed backends unknown), ADR-0047 model-cache status, passive ADR-0023/ADR-0045 camera-profiles policy (schema v2 `preferred_rgb_format` and schema v3 `preferred_rgb_blc`) and malformed-profile warnings, Lenovo SMBIOS camera privacy shutter guidance, passive MIPI/ISP/IPU pipeline advisories when UVC inventory is empty, per-user IR center/edge calibration, legacy eyes-open policy blockers, combined drop-in and live daemon `Health.debug_logging_active` debug tracing state, and off-thread AppArmor confinement checks alongside TPM, Secure Boot, PAM, and wallet checks. On-page action rows surface `a` (TPM Diagnostics), `T` (Record 60s Trace), and `t` (Toggle Debug Logs with live ON/OFF status) for visible `F6` keyboard focus.
- **Full Diagnostics, reports & logs:** **Full Diagnostics** (`d`) opens a passive, camera-free interactive in-TUI sheet running read-only `irlume doctor` checks off-thread without opening `/dev/video*` or leaving the TUI (`All`/`Fail`/`Warn`/`Unknown` filter chips, scrollable list, expandable diagnosis and remediation, and `[y]` gated OSC 52 copy fix command; root-only TPM checks show `unknown` with explicit `Run as admin:` guidance, and live camera node/stream probes point to Cameras `[d]` or `sudo irlume doctor`); **Full Diagnostics as Administrator** (`D`) confirms then runs `sudo irlume doctor --user <account>` (read-only). **Create Support Report** (`s`) confirms then generates the read-only camera-free default report off-thread inside an in-TUI progress-to-result sheet displaying the saved `~/...` path, `[y]` copy path, and clean line-bounded scrollable share-safe preview with a pinned truncation notice when truncated; IR tests and camera probes stay explicit actions. **Show Logs** (`w`) opens a live off-thread source-aware `journalctl` log drawer bounded to 500 lines (`h` toggles between `Auth` units/greeters/lockers and `Helpers` local PAM/keyring helpers such as `irlume-gkr-unlock` without `-g` message pre-dropping, `All`/`ERR`/`WARN`/`INFO` filter pills, `/` text filter, `Space` pause/follow while live, `[y]` copy selected line, clean child process cleanup on close, and a confirmed `[S]` administrator handoff offered only when `journalctl` fails with permission denied).

## Faces

Lists profiles with scan counts grouped by camera ([ADR-0030](../architecture/adr/0030-tui-interaction-model.md) §2):

```text
● Alice · 3 of 10 scans (capture target)
  ▾ primary camera · 3 scans · Mar 3 to Sep 24, 2026 · 1 undated
      ↳ Face Scan 1 · date not recorded
      ↳ Face Scan 2 · Mar 3, 2026
      ↳ Face Scan 3 · Sep 24, 2026
  ▪ added camera #1 · 10 scans · capture target met · calibrated · Sep 24, 2026 · connected, selected
● Bob · 12 scans · capture target met
  ▸ primary camera · 12 scans · Sep 24, 2026
```

- **Profile & primary group rows:** Counts scans for the loaded recognizer against the 10-scan capture target (noting `for the loaded recognizer` when other recognizer scans exist; counts describe stored templates, not readiness). Primary groups expand/collapse (`▸`/`▾`) via `Enter` or second click to show per-scan dates (`date not recorded` for pre-dated or older-daemon scans).
- **Added camera rows ([ADR-0024](../architecture/adr/0024-multi-camera-enrollment.md)):** Show scan count, IR calibration (`calibrated`, `uncalibrated`, `no IR calibration`), date range, `connected`/`not connected`, `selected`, and `stale: re-add it` when invalidated by primary re-enrollment. Non-expandable; `d` removes the camera group (all profiles on it, confirming camera/account + OS polkit approval; primary unchanged). Orphaned added cameras show `profile 'NAME' no longer present` and remain removable; internal group IDs stay hidden; unreadable added-camera stores show a `⚠` failure-kind line under the list.
- **Shortcuts & action row:** `e` enroll person, `a` improve recognition on selected profile/camera/scan, `R` generational scan refresh (`Request::RefreshScan`, confirms before capturing fresh scans and pruning the oldest scans at the 30-scan limit), `n` rename profile or scan, `d` delete profile/scan/added camera, `t` tier-aware **Test Auth** sheet, and `i` test RGB recognition (also shown as a clickable action row below the list when terminal height allows). Wide terminals (`>= 122` columns with the sidebar open) display a scrollable right-hand Profile / Camera / Scan Inspector with IR compatibility, calibration, and 6-segment visual pose-coverage heatbars (`Yaw` and `Pitch` `░▒▓█` + `N/6`, readable under `NO_COLOR=1`). Selection tracks items by name across refreshes (keeping expanded primary groups open). Right-click or press `Shift+F10` / `Alt+Enter` on any row for a quick context popover.
- **Recognition test (`i`):** Runs one capture for the header account from any page (no separate page; `--page identify` opens Faces), displaying results in Activity, under Faces (`Last recognition test`), and on Overview (`recognized: Alice`, `refused: ...`, or `did not complete: ...`, never scores/thresholds; warns when daemon is older than TUI; skips opening the camera once the loaded list confirms zero enrolled faces).

### IR compatibility in Faces

Each profile reports IR compatibility for the loaded recognizer, separating missing, unknown, and incompatible IR scans. Press `a` (**Improve Recognition**) with an IR camera to add fresh IR scans without deleting existing ones (`irlume profiles list` prints the same guidance). A paused-calibration notice means unknown IR scans block stored calibration until cleared: compatible IR scans still match without calibration, and adding scans alone does not remove the restriction while unknown scans remain. Older daemons show `"not reported"`.

## Several people on one account

Each profile represents one person: up to **3 people per account** (any enrolled person unlocks that account), up to **30 scans per profile per recognizer**, **30 per camera group**, and **64 scans account-wide across camera groups** ([ADR-0024](../architecture/adr/0024-multi-camera-enrollment.md)).

**Enroll Face (`e`)** handles both new and already-enrolled faces:

1. Enter an unused profile name (or leave blank for an automatic name).
2. Complete the framing guide and initial countdown (1-minute framing timeout; login requests can interrupt the guide; camera releases before the OS polkit approval prompt). Approve once for the full batch (10 scans for enrollment, 5 for **Improve Recognition**).
3. Quality, liveness, and identity checks run continuously per scan.
4. If the face matches an existing profile, the TUI asks whether to add improvement scans to that profile instead (60-second confirmation timeout; in the guided flow, canceling discards pending scans and nothing saves until confirmed).
5. Unmatched faces create a new profile if a slot is open (at 3 profiles, existing people can still improve recognition; a 4th person is refused). Added scans matching a different enrolled profile are rejected (keep only the intended person in view).

Operational caveats:

- Interruptions before final save discard pending scans (a connection drop right after save can hide confirmation; refresh Faces before retrying).
- Against an older daemon lacking guided batch or continuous framing support, the TUI warns and falls back to per-scan approval/checks. In that fallback, the first matching scan is saved before the merge confirmation; canceling starts an asynchronous deletion that can fail (or refuse if the face store changed), leaving that scan stored. Check Faces on the original backend if the undo is unconfirmed. Update and restart `irlumed` for the bounded guided flow; mid-session failures stop rather than switching flows silently.
- Use **F2** for custom scan counts or **Replace face enrollment** (`--reset`, which replaces all profiles after capture succeeds).

## CLI and TUI parity

| CLI task | TUI route |
|---|---|
| `setup`, `status`, `detect` | Overview, guided setup, and Diagnostics |
| `doctor`, `sudo irlume doctor`, `diag` | Diagnostics: in-TUI Full Diagnostics sheet (`d`), Full Diagnostics as Administrator (`D`), TPM Diagnostics (`a`) |
| `deps`, `version` | F2: runtime dependencies and version |
| `enroll` | Faces: Enroll Face (`e`); matching faces offer improvement |
| `enroll --scans`, `enroll --reset` | F2: chosen scan count or Replace face enrollment |
| `enroll --add-camera` | Cameras: Add Secondary Camera (`a`, confirmed; prompts for target `--name` when 2+ profiles exist); F2: Enroll secondary camera pair; Faces lists added cameras |
| `profiles list` | Faces; F2 lists full recognizer tags |
| `enroll --improve`, `profiles add-scan` | Faces: Improve Recognition (`a`); F2 accepts scan count |
| `enroll --improve --refresh`, `profiles add-scan --refresh` | Faces: Refresh Scans (`R`, confirmed); F2: generational scan refresh |
| `profiles remove-camera --group ID` | Faces: Delete (`d`) on an added camera row (with confirmation) |
| `profiles rename`, `profiles delete`, `profiles delete --all` | Faces: select profile/scan then Rename/Delete; F2 adds confirmed full-account wipe (`profiles delete --all`) and works without camera navigation |
| `profiles forget-model`, `profiles eyes-open off` | F2: remove recognizer scans or clear legacy blocker |
| `identify` | Test Recognition (RGB) (`i`) on any page (header account only; root multi-user stays CLI-only) |
| `auth consent status/required/hands-free` | Preferences (`p`); F2 status |
| `auth sensor status/dual/ir-only` | Preferences (`o`); F2 status |
| `auth sensor preflight [--user U]` | Preferences (`c`); F2 readiness |
| `auth backend status`, `auth backend preflight litert`, administrator `auth backend set <target> --yes` | Preferences passive status and `s` machine-wide confirmation; F2 adds `auth backend status` and root `auth backend preflight litert` |
| `config list`, `config get`, `config set`, `config reset` (`--section`, `--all`) | Camera Controls (`0`, `--page camera-controls`) and Preferences (`8`, `--page settings`; `e` enters custom `grace_ms` `0..=60000 ms` when selected) with Inspector, sub-tabs, `Ctrl+K` Command Palette (including offline saved camera controls, custom `grace_ms`, and atomic `config reset --all --yes`), and right-click Context Menu |
| `retry status/reset`, administrator `retry reset` | F2: status, password-verified reset, or administrator reset |
| `auth test` | Faces: in-TUI Test Auth sheet (`t`), `Ctrl+K`, or `F2`: Test authentication (JSON `granted` is the verdict in CLI mode) |
| `keyring arm/status/forget`, `reseal` | Password Wallet |
| `recovery status/setup/restore/forget` | Recovery; F2 works with camera disconnected |
| `fingerprint status/add/verify/reset/enable/disable` | Fingerprint |
| `fingerprint enable --fingerprint-only` | F2: Enable fingerprint-only login |
| `login status/enable/disable` | Login & Apps |
| `login enable --with-sudo/--with-polkit` | Login & Apps; F2 can apply both together |
| `login reconcile` | Diagnostics repair or F2: Reconcile login wiring |
| login preview and `login plan/apply/verify/rollback` (`--json` preview and `--apply`) | F2: preview, prepared transaction, verification, dry-run rollback preview (`login rollback --json`), and applied rollback |
| `bitwarden status/setup` | Login & Apps: app unlock |
| `biopolicy` | Preferences |
| `logs`, `logs --since`, `logs -f` | Diagnostics: in-TUI source-aware live Logs drawer (`w`, `h` toggles `Auth`/`Helpers`, confirmed `sudo` handoff on permission denied); F2: history window (accepts `-90s` relative offsets) or live follow |
| `logs debug on/off` | Diagnostics: Toggle Debug Logs (`t`) |
| `trace record` | Diagnostics: Record Trace (`T`); F2 accepts duration/output (writes root-owned `0600` private trace) |
| `trace explain`, `trace summary`, `trace analyze` | F2: admin `trace summary` for root-owned `0600` traces plus user-readable summary, explain, and analyze routes |
| `support-report` | Diagnostics: in-TUI Create Support Report sheet (`s`); F2 accepts output/history |
| `support-report --probe` | F2: report with camera probe (explicit review) |
| `camera census`, `camera diagnostics` (`--rgb-format`, `--concurrent`, `--compare-formats`, `--concurrent --compare-formats`), `camera-mode` | Cameras: in-TUI Camera Diagnostics sheet (`d`), `Ctrl+K`, or `F2`: human-readable camera diagnostics; `F2` keeps all devices, `--rgb-format`, `--concurrent`, `--compare-formats`, `--concurrent --compare-formats`, and full qualification CLI routes |
| `split list`, `split status`, `split experimental status` | F2: read-only split camera authorization listing, root store status, and saved-vs-running split status; Cameras shows read-only running split status summary |
| `set-cameras`, `ir-setup`, `ir-setup --dry-run` | Cameras: select pair, Set Up Emitter, List Units |
| `camera-tune` (`--rounds`, `--emit-record`, `--verify-record`) | Cameras: Tune Capture; F2 accepts round count, emits a qualification record (`--emit-record`), or replays and verifies a reference record (`--verify-record`) |
| `selftest liveness` | Diagnostics: Test Infrared Camera |
| `selinux status/load` | Diagnostics repair; F2 shows full SELinux status |
| `update`, `update --check` | Overview: Update; F2: Check for updates |
| `uninstall`, `uninstall --keep-data` | Overview: Uninstall; F2: uninstall while keeping enrollment data |

Machine-only JSON contract negotiation and `IRLUME_DEV=1` developer tools remain CLI-only (More actions displays raw terminal output where an operation is machine-only). Standalone `auth test` does not exercise PAM or polkit, exit `0` does not imply a passing diagnostic verdict (read the verdict field), and a face failure followed by password login is password approval even though the overall operation succeeded.
