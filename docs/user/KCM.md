# KDE System Settings module (Plasma 6)

On KDE Plasma 6, irlume offers an optional System Settings module (KCM). Search **irlume** in System Settings (under **Personalization**), or open it standalone:

```sh
kcmshell6 kcm_irlume
```

## What it shows

The KCM is a read-only dashboard backed by irlume's versioned machine API (contract 1). Overview completes `irlume version --json` contract-1 and `status-json` capability negotiation before requesting or displaying status, showing a clear status banner rather than stale or partial data when the binary is incompatible or omits `status-json`. Pages whose capability is absent on the installed binary stay hidden rather than broken.

Every status uses both an icon and explicit text (`OK`, `needs attention`, `problem`, `not determined`, or neutral info) for color-independence and screen readers:

- **Overview (`irlume status --json`):** Top readiness summary card, grouped Face & Security status rows with inline terminal handoff actions (daemon state, enrollment, face sensors, keyring unlock and sealing tier, template encryption, recovery passphrase, and fingerprint reader when present or active), and navigation rows for deeper pages and preferences. Treats `camera.capture_blocked` as a high-priority problem in both the Face sensors row and the top readiness card (taking precedence over fingerprint-only mode, missing sealed template keys, and positive sensor readiness while suppressing unusable capture actions and advising camera disconnect, password fallback, integrated-camera checks, diagnostics inspection, and safe `irlumed` restart), flags missing sealed keys with recovery instructions (`irlume recovery restore` or re-enroll), warns when stored profiles have `enrollment.has_compatible_scans: false` for the active recognizer (without turning unknown compatibility on older replies into zero), tailors RGB-only onboarding and status copy to eligible live-session lock screens rather than login or wallet unlock, routes IR-only zero-enrollment hosts to diagnostics or cameras instead of face enrollment, and reports daemon connection errors cleanly.
- **Diagnostics (`irlume doctor --json`):** Enforces contract 1 and groups checks into collapsible cards with problems first (`Failing`, `Warnings`, `Not determined`, `Passing`, `Informational`). Passing and informational groups start collapsed when attention is needed; clicking any row expands its full plain-text detail and check ID copy action. Only explicit `reason: "requires_admin"` rows (and legacy permission-denied emitter checks) are counted as administrator-only checks explaining that `sudo irlume doctor` is needed, keeping non-permission I/O or non-directory failures visible locally as actionable unknowns. The footer **Copy check IDs and states** button exports strictly check states, check IDs, and pass/info counts (never arbitrary detail lines), and the **Support report** card offers an explicit **Open Diagnostics to create a support report** handoff into `irlume tui` (with zero automatic report creation or camera probes), showing desktop-entry fallback instructions (`Diagnostics -> Create Support Report`) when `xdg-terminal-exec` is unavailable or fallback launch is used.
- **Cameras (`irlume camera census --json`):** Enforces contract 1 and groups an unambiguous single paired RGB+IR USB device into one card with verdict badges and plain-text evidence chips (keeping ambiguous multi-device models, unpaired, and MIPI entries separate), tucking metadata and test nodes into a compact bottom card. Reports closed privacy shutters at the top of the page.
- **Login wiring (`irlume login status --json`):** Enforces contract 1 and shows the active login manager and SELinux module state (shown as `not determined` for unprivileged users on SELinux hosts), followed by human-labeled authentication surfaces with PAM service IDs, trigger modes (`cosmic-greeter` on-demand wiring instructs typing `yes` at the prompt rather than pressing an empty Enter, and privileged `sudo`/`polkit` `verify` surfaces distinguish `type yes unless hands-free, password as fallback` from generic prompt verification), and `Wired` / `Not wired` badges. On declarative NixOS hosts (`declarative_pam: true`), the page displays declarative PAM guidance (`services.irlume.pam.services` and `nixos-rebuild`) and hides the interactive **Change wiring in irlume** action. When a surface carries a governed remote-seat exclusion such as `blocked_reason: "remote_seat_lightdm"`, the page displays a top warning banner and marks that surface `Excluded` (or `Wired (excluded)` when wired) with a plain-text explanation unless a PAM file read error takes precedence (in which case the row shows the read-error badge such as `Unreadable` or `non-UTF-8` while the top exclusion warning still appears), keeping other surfaces (such as wired lock screens) intact.

Errors render as structured status banners with a **Retry** action when retryable. The module holds no persistent state and never polls in the background; press **Refresh** (`F5`) to re-query.

## Making changes

The KCM never edits configuration or PAM files directly. Action buttons (**Enroll face**, **Arm/Manage wallet unlock**, recovery actions, **Choose cameras**, and wiring controls) launch `irlume tui` in a terminal, deep-linked to the matching page when `xdg-terminal-exec` is available, and guard deep links against unavailable hardware or TPM state: an absent required fingerprint reader routes to Diagnostics rather than Settings, **Arm wallet unlock** is hidden when no TPM or eligible sensor pair/reader is available, face enrollment and recovery page links fall back away from unreachable tabs when no RGB camera is available, and **Change wiring in irlume** is hidden on declarative NixOS hosts (`declarative_pam: true`). On the Recovery passphrase row, the button adapts to the reported state for both initial setup and rotation: **Restore recovery key** when the sealed template key is missing, a backup passphrase is set, and TPM presence is not reported absent (`tpm_present !== false`), **Set recovery passphrase** or **Change recovery passphrase** when recovery setup or rotation prerequisites are reported or inferred available (including older replies with encrypted templates and `key_present: true` when `tpm_present` is omitted), **Open recovery** when recovery state is known but prerequisites cannot be determined from an older or incomplete status reply, and hidden when prerequisites (such as a TPM, face enrollment, or a backup passphrase when the sealed key is missing) are reported absent. When `xdg-terminal-exec` is unavailable or a desktop-entry fallback launch occurs from Diagnostics, the Support report card shows manual navigation instructions (`Diagnostics -> Create Support Report`).

Because `irlume tui` is single-instance ([TUI reference](../reference/TUI.md)), clicking multiple buttons switches pages inside the existing terminal rather than spawning duplicates. Launch failures are displayed in a banner at the top of the requesting page.

## Packaging

The KCM is optional everywhere (`irlumed`, `irlume`, and `pam_irlume` work without it) and requires Qt 6.5+ and KDE Frameworks 6.2+:

| Distro | Package | Notes |
|---|---|---|
| Fedora (Copr) | `irlume-kcm` | Subpackage in `archledger/irlume` |
| Arch (AUR) | `irlume-kcm` | Split package (or `irlume-kcm-git` for nightly) |
| Ubuntu 26.04 (PPA) | `irlume-kcm` | Binary package for resolute and resolute-based derivatives |
| NixOS | `services.irlume.kcm.enable = true` | Off by default pending NixOS loading check (`nixpkgs#296999`) |
| Universal `.deb` | Not included | Debian 12 base lacks KF6 |

## Testing

`.github/workflows/kcm.yml` builds with `-DBUILD_TESTING=ON` in Fedora and Arch containers and runs `kcmshell6`, `qmllint`, and three automated test binaries:

- `kcm_loadtest`: plugin metadata, factory, and CLI bridge against a contract stub.
- `kcm_bridgetest`: signal kill, timeout, superseded request, and missing-binary failure paths.
- `kcm_pagetest`: offscreen rendering of every page against synthetic fixtures in `kcm/tests/fixtures/` at `420px` and `1530px` widths (failing on QML warnings, clipping, or rich-text rendering of plain-text details).

## Security posture

The KCM runs inside `systemsettings` as your normal user, preferring the packaged `/usr/bin/irlume` binary and falling back to `PATH` only if `/usr/bin/irlume` is unavailable (the desktop launcher entry also resolves `irlume` on `PATH`). It renders JSON details as plain text, never reads or writes enrollment or PAM files, and ships no privileged helper.

*Contributor note: rejected architecture alternatives (including a KAuth helper) are recorded in the [KCM design spec](../superpowers/specs/2026-09-18-kcm-plasma-settings-design.md).*
