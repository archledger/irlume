# PAM wiring, overrides, and reconcile reference

This reference documents how `irlume login enable`, `irlume login disable`, and the reconcile units edit PAM stacks safely, preserve administrator edits, handle bracketed numeric jumps, and isolate LightDM remote seats.

For everyday off-switches, see [Turning irlume off](../user/DISABLE.md).

## Backups and `/etc/pam.d` overrides

- Real `/etc/pam.d` files are backed up to `<file>.pre-irlume` before editing.
- Services a distribution ships only under `/usr/lib/pam.d` (for example `plasmalogin`, `cosmic-greeter`, and `polkit-1` on Fedora; `greetd` and `gdm-password` on Fedora 45; `kde` on Arch; `sddm`, `gdm-password`, `lightdm`, and `sudo` on openSUSE Tumbleweed) receive an `/etc/pam.d` override created from the vendor copy.
- The override's second line records the SHA-256 of the vendor file and of every line in the override except irlume's own lines (`pam_irlume.so` module paths plus irlume-tagged `pam_permit.so` and `pam_gnome_keyring.so` lines).
- A line that mentions `pam_irlume.so` only in an argument or comment (such as a `pam_exec.so` check) counts as an administrator line.
- When an override has no administrator edits and the vendor file changes, irlume rebuilds the override automatically so distro updates take effect. Moving irlume's own lines without adding other rules is not preserved across rebuilds.

### Overrides with administrator edits

- When an override contains administrator lines, irlume edits only its own lines and does not rebuild from a newer vendor file.
- `irlume login enable` reports how the override differs from the vendor copy and lists modified overrides in the preview. `sudo irlume login enable --apply --force` rebuilds it from the vendor copy while saving the prior override as `<file>.pre-irlume` (add `--with-sudo` or `--with-polkit` for those services), refusing until any existing `<file>.pre-irlume` holding a different file is moved away.
- `--force` still refuses if irlume's lines would shift a numeric jump in the vendor file (such as `[success=1 default=ignore]` right above the password line).
- Never delete an edited override to force a rebuild: doing so drops your local rules immediately. Before any manual repair, save a root-only copy, compare it against the vendor file, verify every jump target, preview wiring, and test password fallback in a separate session.
- Blank lines, comment lines, and comments appended to vendor lines do not count as administrator lines. A duplicated vendor line does count as yours (as does the vendor's copy, since irlume cannot distinguish identical copies).
- Legacy overrides from releases before hash tracking gain the tracking line on the first reconcile if they still match the vendor file; drifted overrides stay untouched and are reported by `irlume doctor` (`login-overrides` check).

### Missing vendor copies

If a package removes the vendor copy under `/usr/lib/pam.d`, the `/etc/pam.d` override is the service's only configuration. irlume never deletes it; it updates only its own lines in place. When administrator lines are also present without a vendor file to compare against, irlume will not move its lines past any other line until the vendor package is restored.

## Ordering, numeric jumps, and `--adjust-jumps`

irlume preserves the relative position of its lines against every administrator line (a `faillock` or group gate above irlume stays above it). If an update would move an irlume line past one of yours or shift where a numeric jump lands, `irlume login enable` leaves the file untouched, explains why, and exits 1.

### Adjusting jumps on `enable`

When the only obstacle is a bracketed numeric jump that irlume's new lines would land inside (for example `[success=1 default=ignore] pam_fprintd.so` directly above the password substack):

- Plain `irlume login enable` reports the exact adjustment `--adjust-jumps` would apply, naming lines strictly by line number (never quoting module lines, because arguments can hold secrets).
- `sudo irlume login enable --apply --adjust-jumps` updates the jump digits alongside irlume's lines so each jump skips the same administrator lines and lands on the same target.
- **Exception for `pam_fprintd.so` `success`:** When irlume places its `pam_permit.so` landing directly after the skipped lines, `pam_fprintd.so`'s `success` jump lands on that `pam_permit.so` line (for example `success=1` becomes `success=2`) so verified fingerprint success flows into irlume's keyring and reseal lines. Other actions (such as `default=1` or `pam_succeed_if.so` success) skip past the landing so they never record an unearned success.
- Formatting around `=` is preserved (`[success = 1 default=ignore]` becomes `[success = 2 default=ignore]`).

### Inactive `# irlume-inert` slots and `disable --adjust-jumps`

When `login disable` (or an `enable` removing a no-longer-selected surface) strips irlume's lines from a customized override or in-place stack without a restorable backup:

- If a numeric jump in your lines counts or lands on irlume's lines, plain `disable` replaces irlume's lines with inactive `pam_permit.so` placeholders tagged `# irlume-inert` so jumps keep their exact targets.
- `sudo irlume login disable --apply --adjust-jumps` removes those lines and lowers the counting jumps instead (restoring jumps that landed on irlume's lines to the first line after them, and leaving vendor-file jumps as the vendor wrote them).
- If an override contains `# irlume-inert` lines left by a plain `disable`, a later `enable --adjust-jumps` asks you to run `sudo irlume login disable --apply --adjust-jumps` first, then `sudo irlume login enable --apply --adjust-jumps`.
- When irlume removes its lines because a stack changed in place (for example switching to an RGB-only camera that no longer does face login), `enable` activates only the lines still needed and keeps `# irlume-inert` where a jump still requires the slot.

### Cases `--adjust-jumps` never alters

Neither `enable --adjust-jumps` nor `disable --adjust-jumps` rewrites a jump when it cannot prove target preservation:

- A jump crossing an `include`, a jump past the end of the stack, an unbracketed control, or a disable jump that would land past the end of the stack once irlume's lines are removed.
- An `include` above irlume's lines whose target stack contains a jump that could land past its end or onto irlume's auth line (an unreadable included stack counts as unsafe).
- A `substack` whose file irlume cannot read where PAM finds it or cannot parse as PAM does (PAM counts an unloadable substack as two modules: the substack and a failing rule).

## Parser safety and anchor qualification

### Refused files (line continuations, CRLF, malformed syntax)

- **Trailing `\` line continuations:** Neither `enable` nor `disable` modifies a file containing a line ending in `\`, because removing one physical line can merge neighboring rules. Join the continued line or remove irlume's lines manually.
- **Lines PAM parses differently:** `enable` refuses (and never creates an override from) any file containing an unknown PAM type (for example `auht`, or leading no-break space, vertical tab, or form feed), non-space/tab field separators, carriage returns outside comments and closed bracketed controls (including CRLF line endings), NUL bytes, bare `@include` or `substack` with no target, or an empty module path. Save the file with LF endings and rerun.
- **`disable` on non-standard files:** `disable` strips irlume's lines byte-preservingly (keeping CRLF elsewhere) only when no numeric jump or included stack above irlume's lines could count them; otherwise it leaves the file untouched and exits 1. Unedited overrides are still deleted and matching backups restored.

### Anchor qualification rules

When wiring a file that has no irlume lines yet:

- Shared-stack services anchor next to the recognized password `substack`, `include` (`system-auth`, `system-login`, `system-local-login`, `common-auth`), or Debian `@include` (`common-auth*`, `login*`), below lines above it.
- Stacks without a recognized shared password stack qualify only when the first auth line is a qualifying password step (`pam_unix.so`, `pam_unix2.so`, or `pam_sss.so` without `ignore_unknown_user`/`ignore_authinfo_unavail`, with `required`, `requisite`, or a non-jumping bracketed control that fails on every failure and marks `ok`/`done` on `success`), or an `include` (followed up to 4 levels deep under `/etc/pam.d` then `/usr/lib/pam.d`) whose first line is that password step and whose remaining lines contain only non-password modules (`pam_env.so`, `pam_nologin.so`, `pam_faillock.so`, `pam_succeed_if.so`, `pam_permit.so`, `pam_deny.so`, keyring modules, or non-auth Debian `@include`s) with no jumps or `reset`.
- Files containing an auth line PAM treats as always-failing (missing control/module or bogus bracketed control) are left unwired (`no anchor to wire`) so a face line never bypasses a failing rule.
- Stacks wired by an older release around a now-disqualified anchor (such as `auth include login` starting with `pam_nologin.so` on Arch `ly` or `cinnamon-screensaver`) have irlume's lines stripped cleanly on the next `enable` or `reconcile`. An unreadable auth rule keeps existing irlume lines in place until repaired.
- LightDM on openSUSE (`auth include xdm`) and Alpine (`auth include base-auth`) qualify under the 4-level include rule.

## Reconcile units

While login wiring is enabled, deleting an `/etc/pam.d` override for the active greeter, KDE lock screen, `sudo`, or `polkit-1` does not disable face login: the reconcile unit treats the missing override as a regression and regenerates it from the vendor copy. Use `sudo irlume login disable --apply` to remove wiring permanently.

To keep wiring but stop automatic re-application after distro PAM updates:

```sh
sudo systemctl disable --now irlume-reconcile.path irlume-reconcile.timer irlume-reconcile.service
```

Package upgrades preserve disabled or masked units. Fresh installs (and Arch upgrades from before v0.6.1) enable all three; upgrades from before v0.7.0 enable and start the timer once (which also triggers `irlume-reconcile.service`), so re-run the disable command after upgrading from pre-v0.7.0.

## LightDM remote-seat protection and private PAM view

- **Remote-seat safety pass:** When LightDM's remote-seat check blocks face authentication (XDMCP or VNC enabled), `login enable` keeps face and fingerprint lines out (leaving only keyring hand-off/reseal lines), and `reconcile` immediately replaces existing `pam_irlume` authentication and credential-release rules with inert slots (preserving numeric jumps) before waiting on `irlumed` or querying capabilities. Reseal lines and other services stay untouched. Continued/unrecognized lines, symlinks, or explicit non-inert `PAM_IGNORE` actions refuse the rewrite and are reported. If capabilities stay unavailable, `reconcile` exits 1 without adding or restoring rules.
- **Private read-only PAM view:** With irlume's LightDM units installed, `irlume-lightdm-prepare.service` builds a private read-only PAM view under `/run/irlume-lightdm` before each LightDM start. While XDMCP or VNC is enabled, that view replaces `pam_fprintd` and irlume credential rules with inert slots without modifying shared `/etc/pam.d` stacks.
- **Removal:** Uninstalling removes the `lightdm.service.d` drop-in and view units so LightDM returns to ordinary shared stacks after `systemctl daemon-reload` (packaged removal hooks across Debian, Ubuntu PPA, Fedora, and Arch stop the refresh path/timer and worker without stopping LightDM, and Debian/Ubuntu reload systemd automatically). Runtime files under `/run/irlume-lightdm` remain until reboot so active sessions keep working.
