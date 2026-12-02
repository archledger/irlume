# TUI and CLI workflows

Open **Irlume** from your desktop's application menu, or run `irlume tui` as your
account. The menu entry asks your desktop to open its terminal application;
it does not run the whole interface as root. A terminal-capable desktop launcher
and an installed terminal are required. `--user ACCOUNT` selects the same account as
the CLI; managing another account still requires the existing administrator
permissions. Read the account name in the header before making changes.

The minimum window size is **80 columns × 24 rows**. Below either dimension,
only a resize message is shown with the current and required size. Enlarge the
terminal to restore the current page or dialog; hidden controls cannot activate.
Live observations continue refreshing. Esc can request cancellation of an active
enrollment, and `q` exits (a general daemon task can keep running).

Tab/Shift-Tab and Left/Right switch sections. **F3 opens Sections**, including
on a supported narrow terminal where the sidebar is hidden. **F6 switches page/action
focus**: use Up/Down to select a control and Enter or Space to activate it. The
focused action scrolls into view and uses the same confirmation as its mouse
button or shortcut. PageUp/PageDown reads the page while actions have focus;
otherwise it scrolls Activity. `?` shows this screen's shortcuts. The
technical Cameras section appears once the daemon reports its camera
inventory; `v` lists it before that. **F2 opens More actions**
from any idle screen. Type a task or CLI command to filter the list, use Up/Down
to select, and Enter to open it. Esc closes the list or cancels a field.

Mouse users can click the sidebar, status rows and action buttons, including
in-page Wallet, Recovery, Login, Fingerprint, Cameras, Diagnostics,
Preferences and completion actions. An action alone on its row activates from
its label and wrapped explanation alike. Where several actions share a row
(Password Wallet and Recovery), each activates only from its own words, and
the space between them does nothing. Blank space and
ordinary explanatory text do not activate commands. In More
actions, click a row to select it and read its description, then click **Open**.
Dialogs have separate **Continue**, **Confirm**, **Cancel** or **Close** buttons;
clicking outside a dialog does nothing. Typed confirmations still require the
exact requested text.

The mouse wheel moves through the list under the pointer (Faces, Cameras or
More actions). Over Activity it scrolls the activity history.
The wheel also scrolls longer information/action panels, including Wallet,
Recovery, Login and Diagnostics. Long dialogs scroll within their own body while
the buttons remain visible.
Use Up/Down to scroll long non-text dialogs without activating their buttons.
Press `M` to release mouse capture for the terminal's text selection and copy
controls; press it again to resume mouse navigation.

More actions supplies guided fields for less frequent tasks and shows the
account, effects, and literal command arguments before asking you to run it.
Blank optional fields use the CLI default; required fields cannot be blank.
It executes the same running CLI build, then returns to the TUI after you
press Enter. Commands needing administrator access use sudo; password and
recovery prompts stay in the command's private terminal input. Fields in the
menu are never shell commands. Paths beginning with `-` can use a `./` prefix.

If a command fails or is interrupted, some changes may already have been
applied. Review its terminal output and the refreshed status before retrying.
An unsuccessful daemon-start command does not automatically resume enrollment.

Page shortcuts that write or run as administrator first show a confirmation,
even for repeatable operations such as refreshing the PCR policy. Cancelling
the daemon-start confirmation also cancels the queued enrollment; an unrelated
later command cannot resume it. Read-only, unprivileged status commands remain
direct.

## Keys that mean the same thing on every page

The TUI keeps a small set of global keys that no page reuses with another
meaning (ADR-0030 §1.3): `1`–`9` jump to sections by a fixed table — `1`
Overview, `2` Faces, `3` Password Wallet, `4` Recovery, `5` Login & Apps, `6`
Diagnostics, `7` Cameras, `8` Preferences, `9` Fingerprint — whatever the
sidebar currently shows (a hidden section's digit says why it is hidden: missing hardware, or the technical view being off), `Tab`/`Shift-Tab` and `←`/`→` step through them, `↑`/`↓`
and `j`/`k` move the selection and `g`/`G` go to the first and last row on
pages that show a list, `r`
refreshes the current page's observations (Diagnostics re-runs its checks,
Cameras re-lists the pairs, every other page re-polls its sources), `i`
runs the recognition test for the account in the header and stays on the
page, `v` toggles the advanced view, which lists Cameras even before the
daemon's camera inventory does, `?` opens the help for the current page,
`h`
returns to Overview and `q` quits. Enter opens things — a row, a details
panel, a section — and never changes state; every action that writes or
runs as root has its own letter and asks first. Esc closes the innermost
open thing (help, a dialog, a details panel) and, with nothing open, goes to
Overview; it never quits. Because of this rule a few page letters moved:
rename on Faces is `n`, reseal on Password Wallet is `b`, IR-only on
Preferences is `o` and its readiness check `c`, and the logs on Diagnostics
are `w`. Status uses five glyphs everywhere: `●` ready or on, `○` off or
not selected, `◐` unobserved or pending, `✕` absent or not connected, `⚠`
needs attention (a failed check is `✕`: the check failed, whatever the
component's presence); the same glyphs mark the enrollment checklist,
and they read the same with `NO_COLOR`. Wide terminals get a details column
(ADR-0030 §1.8): with the sidebar open, Diagnostics shows the selected check's
details in a right-hand column from 120 terminal columns, and Cameras shows the
selected camera's from 142, where its rows keep room for their status. Enter
still opens the full details on the page itself, in place on Diagnostics and as
a panel with the camera's actions below the list on Cameras: the readable copy
on a short window, where a details column that does not fit ends in an
ellipsis. Camera list rows also end in an ellipsis when the name, role and
status do not fit; Enter retains the full details. Narrower terminals have
only the Enter details. `r` on a page refreshes only what that page shows.

Fingerprint shows the selected method without promising that face is also
available. **Enable Fingerprint** keeps password fallback; the command chooses
the supported method for the hardware. Setup Status summarizes observations,
not authentication readiness. Closing that page does not stop irlumed.

## Overview

Overview leads with your account's last face attempt, read from the
daemon's attempt record (ADR-0030 §2, §5):

```
Last unlock · 2 h ago · Logitech BRIO · refused: not recognized as an enrolled face · 1.4 s
```

The first words name what the attempt was for: **Last login**, **Last
unlock**, **Last admin prompt** (sudo and other administrator prompts),
**Last app sign-in**, or **Last authentication** when the daemon could not
tell the surface; a recognition test reads **Last recognition test**. Then
come when it happened (`just now`, `N min ago`, `N h ago`, `N days ago`,
then a date), the camera by its name, the outcome (`granted`, `refused` or
`did not complete`), for a refusal or a failure the reason in plain words,
and how long the attempt took. The reasons come from one closed list: no
face seen (were you in frame?), the liveness check did not pass, not
recognized as an enrolled face, camera shutter closed, camera unavailable,
not enrolled on this camera, nothing enrolled to compare with, cancelled,
timed out, face unlock is not the configured method, refused by policy,
configuration problem, too many attempts; wait a moment, the daemon was
still starting, or no reason recorded. The line never shows a score or a
threshold.

A recognition test never hides the last real sign-in: when the test is the
most recent attempt, a second line reports the last authentication, for
example `Last unlock: granted, 3 h ago`.

The camera is named as the record saw it. A camera that is no longer
attached reads `no longer connected`. When the Cameras page's current
listing shows a unit with the same descriptor at another USB port, the line
says `different port`, and another unit in the same port reads `replaced
unit`; the attempt is never attributed to the connected camera by its name.
An attempt refused before a camera was chosen (for example while retries
were throttled) says `before a camera was chosen`. Overview never lists the
cameras itself, because that listing opens devices.

Without a record the line says why: `Last attempt: checking…` while it
loads; `No face attempt retained yet` for an empty record, which also covers
a record the daemon could not read, so it never claims that you have not
tried; `this daemon predates the attempt record` for an older daemon;
`readable only by root or ACCOUNT` when the TUI runs as someone the daemon
does not let read that account's record; and `unavailable (daemon not
answering)`. A machine without a face camera shows no attempt line. The
line is reloaded on entering Overview (by any route, including Esc and
`h`), after every action, on `r`, and every 15 seconds while Overview is
open and idle, so an unlock at the lock screen appears without a keypress.

When the attempt does not fit on one line, the outcome and the reason keep
the first line and the camera moves to a line of its own (`on Logitech
BRIO, no longer connected`) if the window has a row to spare. Without one,
the camera's name is shortened first, then the elapsed time and then the
camera are left out; any Overview line still too wide ends in `…`. On a
short window the blank rows and the "Recommended method" label give way, so
the recommended action stays on screen.

## Activity and device transparency

**A** expands or collapses recent Activity. **Shift+L** opens full-height
**Session history**; you can also click its History control. This view shows
elapsed session timestamps, text status labels, and the retained message details.
Use Up/Down, the wheel, PageUp/PageDown, Home and End to read history. End follows
new messages; Esc or Shift+L closes history without running a page action.

The compact strip shows one summary per message so a long older explanation
cannot hide the newest result. Open history to read wrapped details. While you
read older entries, arriving messages do not pull you to the bottom. History is
bounded to 200 messages and 32 KiB of text; individual messages are bounded to
4096 bytes. Omission/truncation is displayed, and history is kept only in this
process's memory.

Session history describes this TUI's actions and observations. Live daemon
status separately shows the current worker operation, queued work, and automatic
background camera qualification, including requests from another Irlume client.
Press **F4** to open **Current observations**, with operation details and the age
of each source. It continues refreshing while dialogs or
an enrollment are open. The observer reads copied metadata; it does not capture
frames or inspect the TPM. These observations are not a complete operating-system
audit or proof of camera/IR-emitter shutdown. Explicit setup and test actions
can use the camera or TPM and change configuration. F2 provides
existing system/login history, diagnostics and explicit trace tools when more
detail is needed; camera diagnostics explicitly discloses that it captures.

**One TUI at a time.** Launching `irlume tui` while another is running does
not open a second terminal: the new launch switches the running TUI to its
requested screen (`irlume tui --page faces` -> the Faces screen) and exits,
printing `irlume TUI is already running; switching it to faces`. The
handoff channel is navigate-only (it can change the visible screen,
nothing else) and accepts only your own user's processes. If the running
instance cannot be reached, the new one starts anyway rather than refusing.
`irlume tui --new` skips the guard and starts a parallel instance (for a
second session or debugging). The guard needs `$XDG_RUNTIME_DIR`; without
it (a bare SSH session, say) the guard is off and every launch opens its
own TUI. A handoff navigates the running TUI but cannot raise or focus its
terminal window; bring the window forward yourself.

Status fields carry observation freshness. A failed or expired check becomes
unavailable; it does not mean OFF, an empty profile list, or an idle daemon.
Each source is checked separately, so a successful camera refresh cannot make
an older wallet result current. Live status is polled about once a second; other
sources refresh at bounded intervals and after relevant changes. This is observed
state, so a change can take time to reach the display. One-shot recognition and qualification results
remain past observations until you explicitly run another test. An older daemon
without live-status support is shown as unavailable for that source.

The Cameras page automatically follows connected devices. New UVC candidates
appear from the daemon's passive connection monitor, and disconnected choices
are removed. Each pair is listed by the camera's own name (the USB product
string, else the node's sysfs name; `video0+video2` only when the daemon
sends no name) with its role for the selected account — `Primary camera`,
`Added camera #N` (the group's position in the store) or `not enrolled`
— and whether it is ready or its privacy shutter is on (ADR-0029). Names are
for people; identity is still the USB descriptor. The daemon does the
correlation (ADR-0030 §4): each listed pair carries an opaque handle and the
enrollment reply names the connected pair each binding matches by that
handle, so an ordinary account gets the right label without ever seeing a
serial; against an older daemon the TUI matches on what it can see and says
`role unknown` where a withheld serial leaves it unsure. Enter opens a details
panel with the identity (and a warning when the descriptor carries no
serial, since two units of that model then cannot be told apart), the device
nodes, connection, enrollment facts and the last capture-schedule
observation; `u` makes the selected pair the one the daemon uses (confirmed,
then `sudo irlume set-cameras`). Added cameras (ADR-0024) are also listed
on the Faces page, by the same number, under each profile with scans on
them; `d` there removes one (see [Faces](#faces)), and a pair marked
`not enrolled` says in its details how to add it: with no face enrolled,
enroll one on Faces first; otherwise `irlume enroll --add-camera` (with
`--name <profile>` when the account has several profiles) adds the
daemon's configured pair, so a pair that is not configured is first made
the daemon's camera with `u`.
When the page is open and idle, a changed inventory triggers a
camera-role inspection; that inspection can open device nodes to identify RGB
and infrared endpoints. It does not repeatedly run capture qualification.
Inspection failure is shown separately from an empty device list. Selection
follows device identity, and a connection change invalidates an open camera
switch confirmation rather than silently choosing a replacement.

## Enrollment framing guide

When the terminal has room, the enrollment screen centers the instruction,
framing guide, and scan count with one blank row between sections. Follow the
text for position, angle, and lighting. When the guide can tell which way
to move, it says left or right from your perspective. The marker is mirrored
like a selfie. It grows or shrinks with how large your face appears in the
frame, not a measured distance. The corner marks are a visual reference,
not a readiness check.

The box stays during approval, capture, and the result. The marker clears
during approval, finishing, and the result, or when no fresh position is
available. During capture it uses the enrollment operation's own RGB
observations; a missing marker does not mean a scan was rejected.
The count shows accepted scans. The result reports success only after
the daemon saves the enrollment. Webcam video and
facial landmarks stay inside the daemon. Older daemons, root, and
other-account sessions may show a box with no live capture marker.
Compact terminals and `IRLUME_REDUCE_MOTION=1` keep the text-only guide.
On a wide but short terminal, Irlume switches to the text-only layout
when wrapped guidance or details would be cut off beside the framing box.

During enrollment, click **Cancel enrollment** or press Esc to request cancellation.
The guide checks cancellation after waiting or sampling, and the client checks
again before sending a new capture request, including the older-daemon fallback.
Cancellation does not undo work the daemon has already received.
Other page actions stay inactive while enrollment is in progress.

## Leaving an action in progress

For a general daemon task, the **quit** control exits the TUI and explicitly says
the task keeps running. Other page controls stay inactive during these operations.

An action's start describes a request, not confirmed success. Cancellation is
reported as requested until an outcome is known. A worker that ends without a
result no longer leaves the interface permanently busy: Activity explains the
unknown outcome or stale observation. Refresh status before retrying a mutation.

## Appearance and accessibility

Sections use blank rows and clear headings to separate related settings. Labels,
values and controls have visible spacing; long explanations wrap inside scrollable
panels. Supported narrow layouts (at least 80×24) keep navigation and dialog controls accessible.

State badges combine text and symbols: green **ON**, neutral **OFF**, and amber
**UNKNOWN**. Red is reserved for errors and adverse states; switching an optional
setting off is not inherently an error. Selection and keyboard focus remain
visible independently of color. The palette follows the terminal's colors
without assuming that truecolor means a dark background.

Set `NO_COLOR=1` to disable color. `IRLUME_REDUCE_MOTION=1` uses static
activity marks and hides the moving enrollment marker. Keyboard shortcuts
remain available with mouse capture released.

## Preferences

Preferences shows **ON**, **OFF**, or **UNKNOWN** for experimental IR-only,
hands-free privileged face authentication, and the biopolicy gate. State is
read from the daemon in the background, so a normal user can inspect root-only
settings without running the entire TUI as root. A disconnected or older daemon
is explicitly labeled; any available local observation is not a confirmed
daemon state. A local or currently observed daemon consent override hides
the Preferences consent toggle from the page and action walk and blocks its
keyboard shortcut. Stale daemon data does not establish an override.

Click an action or use its key:

- **o** switches IR-only on or restores dual-camera authentication. Enabling
  experimental IR-only requires the displayed warning to be accepted.
- **c** checks IR-only prerequisites for the account shown in the header,
  without opening a camera. Enabled policy and readiness are separate facts.
- **p** switches hands-free privileged authentication on or restores required
  confirmation. Enabling hands-free explains its scope and asks first.
- **b** switches the biopolicy operation-class gate on or off.
- **s** opens the machine-wide inference backend confirmation, or explains
  why a change is unavailable. In action focus, Enter or Space opens the
  same confirmation; Esc cancels it. The account shown in the header does
  not limit the switch.

Administrator approval is requested by the action itself. State refreshes after
it returns, including after a failed command. An unknown observation never
chooses a toggle direction. Login/app wiring and fingerprint enable/disable
controls remain in their dedicated sections.

F2 includes sensor status, readiness, privileged confirmation status, face retry
status, password-verified retry reset, and a separately labeled administrator
retry reset. Password Wallet's Reseal uses the same seal-type handling as the CLI.
Forget removes a sealed login password or KDE wallet key; it refuses a GNOME
token, which is retained while token disarm is unavailable, and refuses an
unsuccessful inspection. No command needs to be typed for these workflows.

### Inference backend

**Configured** is the saved backend. **Active** is confirmed only when the
daemon's passive status matches the saved selection. The page reads backend
status in the background without starting the daemon. A missing or older
daemon can leave Active unconfirmed; a restart in progress can report that
the engine is starting. A stale report does not confirm an active engine.
If a known unsupported install does not report engine status, Preferences
says so without interpreting it as a daemon failure. Engine readiness does
not qualify face sign-in.

The LiteRT line carries the tier `irlume auth backend status` prints
([Inference backend](COMMANDS.md#inference-backend)). On an admitted system
that is not yet live-qualified it says "admitted, not yet live-qualified on
this system" beside the choice; a qualified system shows no label; a system
admission refuses shows "not admitted on this system" with the property and
what was seen, also after a line that says the install is unsupported, the
payload is missing or eligibility is unconfirmed. While the system manager
is busy, with a queued job or no answer in time, it says "admission
unconfirmed on this system" instead. Admitted means every admission check
passes for the distribution family, systemd major and display manager,
except that the tier read does not require the service and socket to be
running together or stopped together (preflight still requires that before
a switch);
qualified means a qualification record names this row, build and PAM
stack. The label never decides a switch. The tier is read when Preferences
is entered or the terminal returns to it from a command, and at most once a
minute after, apart from the backend status,
which it never delays. A tier stays drawn while the next read runs; one
whose read started two minutes ago or more, or whose read failed, is not
drawn. Beside an
admitted or qualified tier, where the selection needs the CLI preflight,
the page says that the package manager's lock is not checked there
(preflight takes it and refuses as busy while it is held) and names any
check that needs root.

LiteRT stays listed if the install is unsupported, its optional payload is
missing, or eligibility is unconfirmed. The TUI does not run preflight or
request elevation on page load. The administrator CLI verifies the package,
units and payload before selecting LiteRT; seeing files locally does not
verify them. A known LiteRT selection offers **Restore Hybrid** even if
LiteRT is down. An unsupported install without an available switch offers
read-only status guidance. Otherwise, for an unknown selection or if
approval is unavailable in the TUI, use the matching
[administrator CLI](COMMANDS.md#setup-and-status) to inspect status and
explicitly choose a target.

A switch can interrupt face sign-in for every account. Verify password
sign-in and administrator recovery before confirming. Enrollments remain
with their own backend. Enroll again only if the profile for the selected
backend is missing or invalid. Preferences refreshes passive status when
you return to the TUI, even after a failed command.

The page header's observation age includes the backend status, which expires
after 10 seconds: a stale or unavailable status shows "some observations
unavailable". F4's **Current observations** lists it as **Backend status**
under Preferences.

## Password Wallet and Recovery

Password Wallet shows whether a secret is sealed for your login and which
secret it is, the last explicit PCR check, the TPM, and the seal's binding by
its tier: `Tier 2 · pcrlock`, `Tier 1 · signed policy` or `Tier 3 · literal
PCRs`. The page never shows the pcrlock NV index; F4's **Current
observations** lists the full seal policy under the wallet's observation age,
and Diagnostics shows it as the PCR policy. The page's actions share one row,
in the order F6 walks them: arm or re-arm (`a`), reseal (`b`, once armed),
forget (`f`), refresh the pcrlock policy (`p`, Tier 2 seals only) and check the
current PCRs (`d`, once armed). A window too narrow for all of them continues
the row below. Forget on a GNOME keyring token is refused (token disarm is
unavailable, and the envelope is retained); so is a seal whose kind the daemon
does not report. With a GNOME keyring
token armed on Fedora 43 or 44, the page and Diagnostics carry the upgrade
notice: retain the sealed token and postpone that upgrade.

The arm prompt says, before a password is typed, that a GNOME keyring token
arm cannot be undone in this release. On NixOS, where only the login password
is sealed, it asks for the password alone.

A successful arm confirms that the secret was sealed. It does not establish
working session delivery; check Login & Apps for the required integration.

Recovery shows whether the face templates are encrypted and whether a recovery
passphrase is set. Its actions share one row too: set (`s`), restore (`t`) and
forget (`f`). Passphrases are typed into a masked field, and forget asks first.
A new recovery passphrase needs at least 12 characters, as
`irlume recovery setup` requires: the page refuses a shorter one before
sending it, and irlumed applies the same minimum to every client. A passphrase
set earlier still restores.

A fact the daemon has not answered reads unknown with the reason: `daemon not
answering`, `daemon still starting`, `this account may not connect to the
daemon`, `daemon did not report it` or `no answer yet`. The TPM row says
whether the system checks are pending, did not finish or are out of date. An
action row under the facts then offers refresh (`r`) and, while the daemon is
down or refuses this account, Diagnostics (`6`), whose Daemon check carries
the fix. F6 reaches these actions while the row is shown, before the page's
own actions.

## Login & Apps

On Login & Apps, Bitwarden setup appears in the page, help and F6 action walk
only after a background observation finds an installation missing its system
authentication action. An absent, already configured, Snap-managed or still
unobserved installation does not offer that setup action. Activation checks
the current host state again before asking for administrator confirmation.

## Diagnostics

The page opens with the number of passed, warning, failed and unknown checks,
then one row per check: its status, its name, the start of its diagnosis
(ending in an ellipsis when the row cannot hold it) and whether an automatic
fix exists. Enter, or a second click on the selected row, expands that row in
place: the full, wrapped diagnosis, then its fix as an action row, or what to
do when there is no automatic repair. Enter again or Esc closes it, and while
it is open, moving the selection opens the next check instead. Expanding never
changes anything. At 120 columns or wider the selected check's diagnosis and
fix also stand in a right-hand column without Enter. The platform facts (TPM,
Secure Boot, boot mode and the seal's PCR policy) follow the list, then the
page's actions. The whole page scrolls with the mouse wheel, and moving the
selection brings the selected check into view. Pending system checks are
labeled, and an unavailable automatic fix does not imply a pass.

The coexistence wiring check distinguishes face-authentication rules from
keyring delivery and password resealing. It reports both methods configured
only with current camera and enrollment observations; login surfaces can
still differ. Unknown enrollment is not treated as empty, and unreadable PAM
wiring does not trigger rewiring advice. Automatic mode does
not require adding face enrollment to a fingerprint-only machine.
Wiring observations read an existing administrator override first, otherwise
the vendor stack. An unreadable or dangling override remains unknown rather
than borrowing the vendor's policy.

**Fix Selected Issue** (`f`, or a click on the fix's action row) starts the
appropriate existing workflow, and a fix that runs as root asks first. A daemon
that is loading models or denying this account access is not offered a restart
from the Cameras row. Access-denied inspection opens the read-only SELinux
status action. Fingerprint-only wiring repair preserves the selected method.
An observed fingerprint-reader claim error keeps its diagnosis and restart
action even if the enrollment list is unavailable. The list remains unknown;
restarting requires confirmation and interrupts active fingerprint sessions.
Wallet connection and PCR resealing open Password Wallet's guided flows.
Missing template keys offer Recovery Restore when a recovery backup is present;
without a backup, the diagnosis explains the need to re-enroll. The CLI's
status, recovery status and Doctor use the same recovery distinction, and
Doctor reports a missing template key as a failed check.

Physical actions such as opening a privacy shutter or changing firmware settings
remain instructions. Recheck, Full Diagnostics, logs, support reports and explicit
camera tests remain available.

**Full Diagnostics** runs `irlume doctor` for the selected account, as the user
who started the TUI. The TPM checks (firmware, PCR bank, lockout, storage keys
and endorsement) come from irlumed's root-only requests, so they read
`unknown` there. **Full Diagnostics as Administrator** asks first, then runs
`sudo irlume doctor --user <account>`, the CLI's root readout; it changes
nothing. Both readouts end with where to report a problem when a check
warns or fails. The default support report does not capture
camera data; an IR test or camera probe still requires an explicit action.
After writing the report, the TUI prints its path, with your home shown as
`~` (in full when the TUI runs as root), and where to report a problem.

## Faces

Faces lists each profile, then its scans grouped by the camera that
captured them (ADR-0030 §2):

```
● Alice · 3 of 10 scans (capture target)
  ▾ primary camera · 3 scans · Mar 3 to Sep 24, 2026 · 1 undated
      ↳ Face Scan 1 · date not recorded
      ↳ Face Scan 2 · Mar 3, 2026
      ↳ Face Scan 3 · Sep 24, 2026
  ▣ added camera #1 · 10 scans · capture target met · calibrated · Sep 24, 2026 · connected, selected
● Bob · 12 scans · capture target met
  ▸ primary camera · 12 scans · Sep 24, 2026
```

The profile's line counts its scans against the capture target, the 10
scans an enrollment collects. The count is of the scans for the loaded
recognizer, since only those can match; when that is not every stored
scan, the line says `for the loaded recognizer`. The count states what is
stored: it never says recognition is ready and says nothing about glasses
or lighting, which the tips under the list still cover. The profile's IR
compatibility lines follow it (see [IR compatibility in
Faces](#ir-compatibility-in-faces)).

The primary camera's group is collapsed (`▸`) with its scan count and
capture dates. Enter on it or on its profile, or a second click on the
selected row, opens it (`▾`) to list each scan with the local day it was
captured; Enter again closes it. Opening a group changes only the view. A
range carries the year on both ends when they differ. Scans from before
capture dates, and every scan an older daemon reports, read
`date not recorded`, and a group with some undated scans says how many.

Each added camera (ADR-0024) the profile has scans on follows as one row,
numbered as on the Cameras page. Its facts are the scans against the
capture target, the camera's IR calibration (`calibrated`, `uncalibrated`
or `no IR calibration`), the capture dates, `connected` or
`not connected`, `selected` when it is the pair the daemon would use, and
`stale: re-add it` when the primary enrollment changed after it was added
(a stale camera cannot authenticate until it is added again). An added
camera reports counts, not scan names, so it does not open. `d` on it
removes that camera group, with its scans and calibration for every
profile on it, after a confirmation naming the camera and the account
(OS approval follows for non-root users); the primary camera is
unchanged. An added camera whose profile is gone (renamed or deleted
since) is listed after all the profiles with
`profile 'NAME' no longer present` and can still be removed. The group's
internal id is never shown, on the row or in Activity. When the added
cameras cannot be read, a `⚠` line under the list says so, with the kind
of failure (the file could not be read, is damaged, failed its checks or
has an unsupported format version, or the account's template key is
unavailable) but not the store's detail, so no profile looks as if it
had its primary camera only.

`e` adds a person, and `a` improves recognition for the profile of the
selected row (the profile, its camera rows or one of its scans). `n`
renames the selected profile or scan (a camera row has no name to change),
and `d` deletes the selected profile or scan; the primary camera's scans go
with their profile or one at a time.

`i` runs the recognition test on any page, for the account in the header:
one capture compared with that account's enrolled faces only. The TUI stays
on the page where you pressed it; there is no Test Recognition page, and
`irlume tui --page identify` opens Faces. The result shows in Activity, as
a `Last recognition test` line under the Faces list with how long ago it
ran, and on Overview's last-attempt line. A match names the profile
(`recognized: Alice`); a miss gives the outcome and the reason in
Overview's words, such as `refused: not recognized as an enrolled face`,
or `did not complete: camera unavailable` when the test could not run.
When the daemon turns the test away unrun, for example for a busy camera,
the result reads `did not complete:` with the daemon's own reason, or
`did not complete: the daemon was still starting` while it loads its
models; a test refused for too many attempts, or because face unlock is
not the configured method, reads `refused:` with that reason, as on
Overview. No result shows a score or a threshold. The Faces line stays
at the foot of the page while the list reloads after the test, and wraps.
When the available footer space is too small, an ellipsis marks overflow;
Activity retains the result under its normal history limits. Once the Faces
list has been read and holds no face, `i` says so and opens no camera; while
the list is still loading, `i` runs the test, and the camera opens before
the daemon finds nothing to compare with.
Against a daemon older than the TUI, the result reads
`recognition test needs a newer irlumed; restart it after the upgrade`.

## Several people on one account

A profile represents one person. An account supports up to **three people**;
any enrolled person can authenticate as that account. Scans represent that
person's appearances or conditions, such as glasses or different lighting.
Use **Improve Recognition** (`a`) on that person's profile to add scans.
The current limits are 30 scans per profile for each recognizer, 30 per
camera group, and 64 scans account-wide across camera groups (ADR-0024).

**Enroll Face** (`e`) also handles a face that is already enrolled:

1. Enter a name to use if this is a new person, or leave it blank for an
   automatic name. A supplied name must be unused.
2. Follow the framing guide and initial countdown, then approve the system
   authorization prompt once for the whole capture operation. Enrollment collects
   10 scans; Improve Recognition collects 5, subject to the profile's available room.
3. Watch the continuous scan progress. Quality, liveness and identity checks still
   apply to each capture; only the initial framing guide and countdown are repeated
   when starting a new operation.
4. If the capture matches an existing profile, the TUI names it and asks
   whether to improve recognition instead of creating another profile. Yes keeps
   the pending probe and captures the remaining scans. Cancel discards the pending
   scans. Nothing is saved while this confirmation is open. A target discovered
   only after later captures also requires confirmation before saving.
5. If the face does not match an existing profile, enrollment creates a new
   profile, provided a person slot is available. At three profiles, an existing
   person can still take the improvement route; a fourth person is refused.

The framing guide keeps the RGB camera open through its initial checks and
countdown. It loads the account's calibration once and requests a new report
for each check. Framing ends after one minute if you have not completed the
guide; start again when ready. Cancelling releases the camera, and login
requests can interrupt the guide. After interruption, start a new operation.

The camera is released before the system authorization prompt. The authorized
capture operation then uses one connection and has a bounded duration. A merge
prompt expires after 60 seconds. Cancellation or interruption before the final
save discards the pending batch. A connection lost after the save can hide the
success reply; refresh the profile list before starting again.

During an upgrade, an older daemon may reject the new guided request. The TUI
then warns and uses its older per-scan flow. That flow repeats approval/countdown
and saves the first matching scan before confirmation; Cancel attempts to remove
it, and abrupt termination can leave it saved. Update and restart the daemon to
use the bounded guided flow.

If only the framing-session request is unsupported, the TUI uses individual
framing checks, with the same cues and countdown. Update and restart the daemon
to use the continuous framing session. A failure after a session starts stops
the operation; it does not silently switch to the older flow.

Use F2 for custom scan counts or **Replace face enrollment**. Replacement
replaces all profiles for the account after successful capture, so it is a
different task from improving one person's recognition. The review screen
explains the scope before it runs.

The daemon rejects added scans that match a different enrolled profile.
This is a check against known profiles, not a guarantee that every unrecognized
person will be classified correctly. Only the intended person should be in
view during an enrollment or improvement session.

Selection follows a profile, camera row or scan by name when the list
refreshes, and an opened primary camera group stays open for as long as
its profile is listed for the same account. If the selected item
disappears or is renamed elsewhere, selection clears until you choose a
row again. Mouse selection follows the visible rows even in long, scrolled
scan lists. Rename and Delete confirmations name their exact target.

## CLI and TUI parity

| CLI task | TUI route |
|---|---|
| `setup`, `status`, `detect` | Overview, guided setup and Diagnostics |
| `doctor`, `sudo irlume doctor`, `diag` | Diagnostics: Full Diagnostics, Full Diagnostics as Administrator and TPM Diagnostics |
| `deps`, `version` | F2: runtime dependencies and version |
| `enroll` | Faces: Enroll Face (`e`); matching faces offer improvement |
| `enroll --scans`, `enroll --reset` | F2: chosen scan count or Replace face enrollment |
| `enroll --add-camera` | Faces lists each added camera under the profiles with scans on it; Cameras' details for a `not enrolled` pair say how to add it with the CLI command |
| `profiles list` | Faces; F2 lists full recognizer tags |
| `profiles add-scan` | Faces: Improve Recognition (`a`); F2 accepts a chosen scan count |
| `profiles remove-camera --group ID` | Faces: Delete (`d`) on an added camera row removes that camera group (with confirmation) |
| `profiles rename`, `profiles delete` | Faces: select profile/scan, then Rename/Delete; F2 also works without camera navigation |
| `profiles forget-model`, `profiles eyes-open off` | F2: remove recognizer scans or clear the legacy blocker |
| `identify` | Test Recognition (`i`) on any page, for the account in the header only; root's search of every account stays in the CLI |
| `auth consent status/required/hands-free` | Preferences (`p`); F2 status |
| `auth sensor status/dual/ir-only` | Preferences (`o`); F2 status |
| `auth sensor preflight [--user U]` | Preferences (`c`); F2 readiness for the selected account |
| `auth backend status`, administrator `auth backend set <target> --yes` | Preferences shows passive status; `s` opens the machine-wide confirmation when available |
| `retry status/reset`, administrator `retry reset` | F2: status, password-verified reset or administrator reset |
| `auth test` | F2: Test authentication for this account; JSON `granted` is the verdict |
| `keyring arm/status/forget`, `reseal` | Password Wallet |
| `recovery status/setup/restore/forget` | Recovery; F2 also works with the camera disconnected |
| `fingerprint status/add/verify/reset/enable/disable` | Fingerprint |
| `fingerprint enable --fingerprint-only` | F2: Enable fingerprint-only login |
| `login status/enable/disable` | Login & Apps |
| `login enable --with-sudo/--with-polkit` | Login & Apps; F2 can apply both together |
| `login reconcile` | Diagnostics repair or F2: Reconcile login wiring |
| login preview and `login plan/apply/verify/rollback` | F2: preview, prepared transaction, verification and rollback |
| `bitwarden status/setup` | Login & Apps: app unlock |
| `biopolicy` | Preferences |
| `logs`, `logs --since`, `logs -f` | Diagnostics: Show Logs; F2: history window or live follow |
| `logs debug on/off` | Diagnostics: Toggle Debug Logs (`t`) |
| `trace record` | Diagnostics: Record Trace (`T`); F2 accepts duration/output |
| `trace explain` | F2: Explain a recorded trace |
| `support-report` | Diagnostics: Create Support Report (`s`); F2 accepts output/history |
| `support-report --probe` | F2: report with camera probe, with explicit review |
| `camera census`, `camera diagnostics --json`, `camera-mode` | F2: all devices, diagnostics or full qualification; Cameras shows the active summary |
| `set-cameras`, `ir-setup`, `ir-setup --dry-run` | Cameras: select pair, Set Up Emitter, List Units |
| `camera-tune` | Cameras: Tune Capture; F2 accepts a chosen round count |
| `selftest liveness` | Diagnostics: Test Infrared Camera |
| `selinux status/load` | Diagnostics repair; F2 shows full SELinux status |
| `update`, `update --check` | Overview: Update; F2: Check for updates |
| `uninstall`, `uninstall --keep-data` | Overview: Uninstall; F2: uninstall while retaining enrollment data |

JSON contract negotiation and event framing are automation formats, rather
than separate end-user tasks. Where an operation is machine-only, More actions
displays that output in the terminal. Developer tools gated by `IRLUME_DEV=1`
remain CLI-only: they include direct camera access and raw research outputs
and are outside the normal operator interface.

The standalone authentication test does not exercise PAM or polkit. A
successful command exit also does not imply its diagnostic verdict passed;
read the reported verdict. A face failure followed by a successful password
is password approval, even when the overall system operation succeeds.

### IR compatibility in Faces

Each profile shows IR compatibility for the recognizer currently loaded by
the daemon. Missing, unknown and incompatible IR scans are listed separately.
Use **[a] Improve Recognition** on that profile with an IR camera to add fresh
IR coverage; existing scans remain. The CLI shows the same explanation in
`irlume profiles list`, with a command targeting the selected account/profile.

A paused-calibration message means unknown IR scans still prevent use of that
profile's stored calibration. Compatible IR scans can still match without it;
adding scans alone does not remove the restriction while unknown scans remain.
Older daemons show “not reported”, not an empty or broken IR enrollment. These
counts describe templates and do not certify camera or authentication readiness.
