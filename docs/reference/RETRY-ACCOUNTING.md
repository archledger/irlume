# Retry accounting and password-verified reset

Face verification and face-gated credential release share durable per-account retry limits enforced in software by `irlumed`. These controls protect local authentication ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/introduction/) covers network authentication) and never block ordinary password login.

## Cumulative ceiling and short cooldown

- **50-request cumulative ceiling:** Before starting engine work, `irlumed` reserves one charge for the request (shared across internal presence retries, grouped capture, and fallbacks). The 50th charged request can still succeed; once 50 charges remain recorded, further face requests are refused until cleared.
- **What clears vs. retains charges:** Only an admitted face grant written and flushed in full attempts to clear the count. Cancellations, errors, interruptions, and no-face/setup outcomes after reservation keep their charge. One narrow pre-capture exception applies on automatic-camera hosts: `irlumed` still reserves the charge upfront before engine and enrollment preparation (so already-throttled accounts fail immediately before worker/TPM work), and explicitly releases only that current pending reservation (`FaceAttempt::release_reservation()`) if automatic route selection refuses pre-camera for camera availability or service policy, preserving all prior counts, strikes, and cooldown state. If preparation aborts or crashes before that admission check, or if releasing fails before publishing the updated record, the charge stays recorded; if releasing fails only on the post-rename directory sync (`VisibleNotDurable`), the decremented count is already visible on disk even though crash durability is not guaranteed.
- **Short cooldown:** Defaults to a 30-second cooldown after 5 qualifying strikes (hard spoof and below-threshold rejections, plus abandoned reservations on next observation). No-face and uncertain-evidence outcomes do not consume short strikes.
- **Non-charging configuration refusals:** Missing/empty enrollment, scans belonging only to another recognizer model, retired eyes-open settings, and invalid/retired consent settings end without adding or clearing strikes. Camera-binding refusals, PAD failures, and grouped capture timeouts retain normal strike behavior.
- **Shared across the account:** Both counters survive daemon restarts and apply across all profiles, modes, and PAM services for one Linux account. When a cooldown expires, short strikes reset to zero while the cumulative count stays intact. Ordinary password login does not reset either counter.

## Persistent retry records

<a id="persistent-retry-records"></a>

`irlumed` stores version-2 retry records in `/var/lib/irlume/retry/<uid>.json` (directory root-owned `0700`, files root-owned `0600`). The path is fixed and unaffected by enrollment directory overrides.

Each record stores the account UID/name, short strikes, cumulative count, pending-request flag, optional monotonic deadline, boot identifier, and original cooldown duration. No biometric data or credentials are stored.

### Tuning, reboot, and write-ahead semantics

- **Environment limits:** `IRLUME_RATE_LIMIT` accepts `1` to `5` (default `5`); `IRLUME_RATE_COOLDOWN_SECS` accepts `30` to `86400` (default `30`). Invalid values (including `0`) fall back to defaults with a diagnostic. Neither variable can disable or raise the 50-request cumulative ceiling.
- **Restarts and reboots:** A same-boot daemon restart preserves the monotonic deadline unaffected by wall-clock changes. Across a reboot, partial counts stay intact and an active cooldown restarts for its original duration.
- **Legacy migration:** The first reservation starts an explicit prospective epoch for missing or strictly valid version-1 records while preserving short strikes and cooldown. `irlume retry status` does not migrate files and distinguishes unknown legacy history from a known zero count.
- **Locking and delivery boundary:** No engine work runs before the reservation commits to disk. `irlumed` holds the account lock through response delivery and resets the counter only after final admission and a full write/flush. A crash between delivery and reset conservatively keeps the charge; a failed reset never retracts a delivered grant.
- **Busy state:** `face retry state is busy` means a temporary lock contention (for example another reply or status/reset call holds the lock), not damaged records. Use your password or retry later; do not delete records because of this message.

### Repair and security boundaries

Malformed, oversized, unreadable, wrongly owned, or UID/name-mismatched records refuse face authentication and fall back to password.

To repair a damaged record:

1. Sign in with your password and inspect `journalctl -u irlumed`.
2. Stop `irlumed.socket` and `irlumed.service`.
3. Check the exact UID with `id -u <account>`, fix ownership/permissions/binding without following symlinks or modifying other users' files, and preserve recorded counts and deadlines whenever possible. Removing the file acts as an explicit administrator reset.
4. Start `irlumed.socket` and `irlumed.service`.

Version-1-only daemons refuse version-2 records, and older daemons without persistent retry support do not enforce this ceiling. Never delete records or restore smaller counts during a binary rollback.

Because the TPM does not count face attempts ([ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md)), these records cannot resist root deletion, offline edits to `/var/lib/irlume`, or booting an older filesystem snapshot on a boot chain the TPM seal accepts. Full-disk encryption unlocked by a passphrase or PIN restricts offline tampering to someone who can unlock the disk, without providing rollback freshness. The ceiling of 50 bounds composite authentication requests, not individual frames or a certified false-accept rate.

## Password-verified retry reset

<a id="password-verified-retry-reset"></a>

```sh
irlume retry status
irlume retry reset
sudo irlume retry reset --user <account>   # explicit administrator override
```

- `irlume retry status` inspects face and reset-password counters without opening a camera or prompting for a password.
- `irlume retry reset` checks daemon support and reset availability first, then prompts for your current login password (no echo). Non-root callers can reset only their own account.
- Verified password reset clears both the face retry record and the reset-password budget without touching your password, enrollment, template key, or consent settings. Root resets skip the password prompt.
- Face state commits before clearing the reset-password budget; if interrupted between writes, face history may clear while keeping a conservative password-check charge. Run `irlume retry status` to confirm.

### Requirements and reset-password budget

- Requires an updated daemon plus the packaged root-only password verifier and its `irlume-retry-reset` PAM service.
- Supports local Linux passwords via `pam_unix`; LDAP, SSSD, and `systemd-homed` accounts are not qualified. Self-service reset is unavailable under enforcing AppArmor; use password login and administrator reset (`sudo irlume retry reset --user <account>`).
- Reset password checks use a separate write-ahead budget in `/var/lib/irlume/retry/<uid>.reset.json` (root-owned `0600`). After 5 failed password checks, each further attempt requires a 30-second wait; after 50 failures, an administrator reset is required. Interrupted checks still consume an attempt, and the budget never spends the face budget or blocks normal password login.
- `irlume recovery restore` is separate: it restores a TPM template key using your recovery passphrase and never clears retry counters. Polkit approvals and open keyrings do not satisfy retry-reset password verification. Keep both retry files intact if rolling back binaries.
