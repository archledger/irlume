# Frequently asked questions

For what irlume does not do and measured security limits, read [Honest limitations](../reference/LIMITATIONS.md) first.

**Jump to:**
[Windows Hello comparison](#is-this-windows-hello-for-linux) ·
[Howdy comparison](#how-is-irlume-different-from-howdy) ·
[Adaptive learning](#does-it-learn-my-face-over-time) ·
[IR camera requirement](#do-i-need-an-ir-camera) ·
[AI assistance](#is-this-ai-generated) ·
[Mint/Cinnamon fingerprint order](#on-linux-mintcinnamon-why-does-typing-at-the-lock-screen-ask-for-my-fingerprint-first) ·
[Self-verification](#can-i-verify-these-claims-myself) ·
[Glasses and re-enrollment](#glasses-beards-outdoors-when-should-i-re-enroll) ·
[Distro and desktop support](#does-it-work-on-ubuntu--fedora--arch-gnome--kde-wayland) ·
[Changed login password](#i-changed-my-login-password-and-now-my-keyringwallet-wont-open) ·
[Speed and confirmation](#how-fast-is-face-authentication-and-when-does-it-ask-for-confirmation)

## Is this "Windows Hello for Linux"?

Yes, that is the goal. irlume unlocks your login screen, lock screen, `sudo`, and desktop keyring or wallet using the same infrared (Windows Hello) camera built into many laptops.

Where Windows Hello is closed-source, irlume ships a fully open Rust stack with default-on anti-spoofing models and AES-256-GCM templates sealed under a TPM 2.0 key on TPM hosts (without a TPM, templates stay root-only plaintext; pre-v0.14 secondary multi-camera stores migrate on the next authorized write).

## How is irlume different from Howdy?

[Howdy](https://github.com/boltgolt/howdy) positions itself honestly as a convenience feature and notes in its README that a printed photo can fool it. In [howdy issue #822](https://github.com/boltgolt/howdy/issues/822), an Ubuntu 22.04 laptop unlocked to a photo on a phone because no presentation-attack detection (PAD) ran in the path.

irlume takes the opposite default:

- Shipped anti-spoofing (PAD) models run by default for the active authentication route (ViT RGB and FLIR IR for paired RGB+IR, ViT RGB for RGB-only screen unlock, FLIR IR for automatic dark or experimental IR-only routes; see [Anti-spoofing models](../reference/CONFIGURATION.md#anti-spoofing-pad-models)) and refuse printed photo and screen attacks, backed by a reproducible [ISO/IEC 30107-3 self-test](../security/PAD_SELFTEST.md).
- Templates are encrypted with AES-256-GCM under a TPM-sealed key on TPM hosts, cameras are device-pinned, and RGB-only webcams are restricted strictly to screen unlock.

Read [Honest limitations](../reference/LIMITATIONS.md) before treating any biometric login as a security boundary.

## Does it learn my face over time?

No, by design ([ADR-0017](../architecture/adr/0017-no-adaptive-enrollment.md)). Templates update only when you explicitly enroll or add scans.

Silently adapting templates from accepted logins lets near-miss impostor probes drift your template toward an attacker and invalidates measured thresholds. If your appearance changes enough to fail matching, add scans to your profile in `irlume tui` or via `irlume profiles add-scan`.

## Do I need an IR camera?

No, though an IR camera unlocks the full feature set:

- **IR (Windows Hello) camera:** Full Secure tier (login screen, lock screen, `sudo`, app prompts, TPM keyring unlock, works in the dark).
- **Standard RGB webcam:** Convenience tier (supported lock screens only; never cold login, `sudo`, or polkit).
- **Fingerprint reader:** Works as a companion factor on either tier.

## Is this AI-generated?

AI-assisted, human-directed, and openly disclosed. A human maintainer sets architecture and security boundaries, reviews every change, signs releases, and validates behavior on real hardware (Fedora, Arch, and Ubuntu machines with IR cameras, TPM 2.0, and fingerprint readers). Historical git commits also carry `Co-Authored-By` trailers from earlier development.

You do not need to trust the AI or the author to evaluate whether `irlume` is safe to run:

- **Small, inspectable critical surface:** `irlume-pam` is under 2,000 lines of production Rust with 5 `unsafe` expressions, and `irlume-auth` / `irlume-liveness` have 0 `unsafe` expressions in library code. Start with the 30-minute walkthrough in [Auditing irlume](../security/AUDIT-GUIDE.md).
- **Mechanical gates over trust:** Every PR must pass the required CI checks (`clippy -D warnings` with `undocumented_unsafe_blocks`, `cargo-deny`, over 6,000 unit and integration tests including `pam_wrapper` PAM FFI, real `gnome-keyring`, and `v4l2loopback` capture, parser fuzzing, Nix flake check, systemd unit checks, and DCO). Additional workflows run CodeQL (on pushes/PRs targeting `main` and weekly), AddressSanitizer (on branch pushes matching crate/build paths and weekly), workflow audits, and real-TPM hardware checks ([Code review requirements](../architecture/CODE_REVIEW.md)).
- **Reproducible measurements:** Every security claim, threat model, error rate, and spoof-test procedure is committed in the repo and mapped to commands in [Verification](../security/VERIFY.md).
- **Honest status:** `irlume` is pre-1.0, solo-maintained, and has not yet undergone an independent third-party human security audit. Targeted reviews of the Critical-tier crates are welcomed.

## On Linux Mint/Cinnamon, why does typing at the lock screen ask for my fingerprint first?

That comes from Debian/Ubuntu's stock `common-auth` ordering, not irlume. Enabling `pam_fprintd` places fingerprint before password in `common-auth`, and Cinnamon's lock screen runs one PAM conversation for every factor.

Any typed input therefore waits behind the fingerprint prompt for about 10 seconds until the reader times out, then immediately accepts your password (or unlocks right away if you touch the reader). Face unlock on Cinnamon stays on empty **Enter**; typed input never starts the camera.

## Can I verify these claims myself?

Yes. [Verification](../security/VERIFY.md) maps every claim to a runnable check: inspect your camera's anti-spoof scores, verify that stored templates are encrypted ciphertext (never images), run presentation-attack tests against your own photos or phone screens, reproduce false-accept rates on LFW, and run the test suite.

## Glasses, beards, outdoors: when should I re-enroll?

One enrollment usually lasts. A face can own only one profile, so add extra **scans** to your existing profile instead of creating a second one:

- **Glasses or new facial hair:** Run `irlume profiles add-scan` (or press `a` on **Faces** in `irlume tui`) while wearing them.
- **Bright sunlight:** Strong ambient infrared can wash out the emitter; add scans captured in that environment if needed.

Profiles are per-user and deletable at any time.

## Does it work on Ubuntu / Fedora / Arch, GNOME / KDE, Wayland?

Yes. irlume authenticates through PAM and matches the detected login manager:

- **Validated live on real hardware:** Fedora KDE Wayland (IR greeter, lock screen, `sudo`, TPM keyring), Ubuntu GNOME (RGB lock screen, fingerprint, password-only login/`sudo`), and Arch (IR dual grants with BRIO/NexiGo, packaging, CLI/daemon).
- **Login managers:** Plasma Login Manager (`plasmalogin`), KDE lock screen, GDM (on-demand on GNOME 46+, face-first earlier), SDDM, LightDM (gtk/slick, X11), `greetd` (`tuigreet`), `ly`, and COSMIC (`yes` prompt and fallback checked).

See [Platform support](PLATFORMS.md) for the exact matrix and boundaries.

## I changed my login password and now my keyring/wallet won't open

Changing your Linux password (`passwd`) updates `/etc/shadow`, not your KWallet or GNOME Keyring encryption key. Because irlume delivers whatever password was armed, bring all three back in sync:

1. Your login password is already updated.
2. Update your wallet password to match in **KWallet Manager > Change Password** (KDE) or **Seahorse > Login > Change Password** (GNOME).
3. Re-seal the new password in irlume with `irlume keyring arm`.

**GNOME token arms work differently:** Your keyring is keyed to a random token rather than your password, so steps 2 and 3 are unnecessary. The next time you type your new password at a wired login screen, irlume updates the password-wrapped backup copy automatically. Complete one typed-password login before making a firmware or Secure Boot change; see [Keyring and wallet unlock](KEYRING.md) for recovery rules and AppArmor/LDAP caveats.

## How fast is face authentication, and when does it ask for confirmation?

On an integrated IR camera (ASUS Zenbook reference hardware, CPU inference), a typical face login takes about **2.5 seconds**. Most of that time is camera startup and auto-exposure rather than neural network inference; concurrent RGB+IR capture trims capture time by roughly a third. See [Logs and pipeline tracing](../reference/TRACING.md) to time each stage on your own hardware.

Privileged prompts (`sudo`, `su`, `doas`, polkit) ask for hidden literal `yes` by default before starting the camera; pressing Enter or typing anything else skips the camera for password/fingerprint. Login and lock screens do not ask for `yes` (except COSMIC, which ignores empty Enter).

To opt out of `yes` on configured privileged prompts machine-wide, run `sudo irlume auth consent hands-free --yes` (or **TUI Settings > Privileged consent (`p`)**); restore confirmation anytime with `sudo irlume auth consent required`. See [Face-sudo and privileged confirmation](SUDO.md#choosing-privileged-face-confirmation) for trade-offs.
