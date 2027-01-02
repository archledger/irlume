# Security Policy

irlume is biometric authentication software: a bug here can mean unauthorized
login.

## Status

**Pre-1.0, not yet suitable for production.** There is no long-term-support
branch; security fixes land on `main` and ship in the next release.

## Supported versions

| Version | Supported |
|---|---|
| `main` / latest release | ✅ |
| the [nightly channel](../docs/user/PLATFORMS.md#nightly-channel) (builds of `main`) | ✅ |
| older pre-1.0 tags | ❌ |

## Component risk tiers

| Tier | Components | Why |
|---|---|---|
| **Critical** | `irlume-pam` (auth path), `irlume-daemon` (privileged) | A flaw grants login or root |
| **High** | `irlume-vision` (inference + match), `irlume-liveness` (PAD), bundled model integrity | Bypass of recognition or anti-spoofing |
| **Medium** | `irlume-camera` (device/IR control), `irlume-core` (TPM/storage), packaging/systemd units | Trust boundary + secret handling |
| **Medium** | `irlume-gkr-unlock`, `irlume-kwallet-init`, `irlume-password-verify` (privileged helpers) | Run elevated during login/unlock flows |
| **Low** | `irlume-cli` (unprivileged client), `irlume-auth` (engine library, exercised by the daemon's tests), `irlume-common` (IPC schema), `irlume-fingerprint` (fingerprint tooling wrapper), `kcm/irlume-kcm` (Plasma System Settings module: unprivileged view over the machine API + TUI launcher; no privileged helper) | Client-side or library surfaces behind the above |

## Threat model (summary)

Full detail in [`docs/security/THREAT_MODEL.md`](../docs/security/THREAT_MODEL.md). Primary concerns:

- **Authentication bypass:** `PAM_SUCCESS` without a genuine live match; FFI
  unsoundness in the PAM module. The module never grants on error: any error,
  timeout, or unavailable daemon returns `PAM_IGNORE` (a neutral result, never
  `SUCCESS`), so the stack falls through to the password.
- **Presentation/injection attacks:** Printed, screen, or 3D-mask spoofs and
  Windows Hello-class USB IR-frame injection (CVE-2021-34466). Defended by the
  algorithmic IR liveness gate, device-trust binding, and cross-spectrum RGB↔IR
  consistency.
- **Biometric data leakage:** Templates and embeddings are sensitive. Exposure
  surfaces (keys, secrets, IPC buffers) are zeroized; frames and embeddings stay
  transient in daemon memory and are never logged, and the unlock secret is
  TPM-sealed (not the template).
- **Side channels:** Match comparison is value-independent in timing so a
  similarity score cannot be inferred from response time.
- **Model integrity:** Shipped weights follow an audited, permissive BOM:
  - **Release pinning:** Weights are pinned by SHA-256 in `models/SHA256SUMS`
    (`scripts/fetch-models.sh` verifies release-hosted files before use) and
    ship inside distro packages under each package manager's integrity checks.
  - **Hybrid manifest check (warn-first default):** At startup and after a
    worker panic, the daemon checks each model against the digests for its
    role in the embedded `models/SHA256SUMS`. The loader consumes those
    same bytes. Unknown or wrong-role digests warn by default so custom paths
    and self-trained adapters remain usable. The loader can still reject them.
  - **Strict mode (`IRLUME_MODELS_STRICT=1`):** The hardened option. Missing,
    unreadable, or wrong-role detection, recognition, mesh, or Blaze weights
    prevent startup or rebuild. Each role requires a matching release digest.
    Either shipped mesh qualifies. Only a file-not-found error allows the
    optional IR adapter to be absent. Other lookup errors, including a
    symlink loop, prevent startup or rebuild. No adapter ships, so strict
    mode rejects any present adapter.
  - **PAD cues ([ADR-0019](../docs/architecture/adr/0019-fail-closed-pad-availability.md)):**
    Handled separately from core models. Disabled cues skip checksum checking
    and loading; missing cues are unavailable; read errors, strict checksum
    rejections, and load errors leave the cue unavailable without stopping the
    daemon, and face grants requiring that cue fall back to the password.
  - **Loader errors:** Separate from checksum policy. Load failures for the
    detector, recognizer, or a present Blaze model or IR adapter are
    startup-fatal. Outside strict mode, if reading Blaze or the adapter
    fails, the daemon checks the path's metadata. If that lookup also
    fails, even for lack of permission, the model counts as absent.
    If the lookup succeeds, the read error propagates. A missing or
    failed mesh disables rescue alignment in this mode.

## Reporting a vulnerability

**Do not open a public issue for security bugs.** Instead:

- Use GitHub **Private Vulnerability Reporting** on this repository, or
- Email **security@irlume.org** (optional OpenPGP encryption:
  [public key](https://irlume.org/.well-known/security-pgp-key.asc),
  fingerprint `E117 F01E 0DD2 3D8C 5084 8E66 8CAA 836A CA1A 1B10`, also
  discoverable via WKD).

Please include affected version/commit, a description, and a reproduction if
possible.

## Process & timelines

- **Acknowledgement:** within 48 hours.
- **Assessment:** within 7 days.
- **Fix target:** 30 days for Critical/High severity.
- **Disclosure:** coordinated, with a 90-day window. Reporters are credited in
  the release notes (opt-in).
- **CVE IDs:** requested through GitHub Security Advisories (GitHub is a CVE
  Numbering Authority for repository vulnerabilities), so a confirmed
  vulnerability gets a CVE and a published advisory alongside the fix release,
  and the fix is named in that release's notes.

## Scope

In scope: anything that bypasses authentication, leaks biometric data, escalates
privilege, or defeats the liveness gate. Out of scope: attacks requiring a
pre-compromised root account, physical destruction, or social engineering of the
enrolled user.
