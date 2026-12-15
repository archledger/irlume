# Uninstall internals and manual recovery

This reference documents `irlume uninstall` teardown steps, deliberate residual files, TPM storage root key (SRK) eviction, and the administrator recovery procedure when `/var/lib/irlume-uninstall-srk-retention` blocks another uninstall attempt.

For standard uninstall commands, see [Turning irlume off](../user/DISABLE.md#remove-everything).

## Teardown sequence and residuals

After confirmation, `sudo irlume uninstall` runs these steps in order:

1. Writes and syncs the durable retention barrier (`/var/lib/irlume-uninstall-srk-retention`).
2. Resolves a single daemon and store snapshot, then unwires PAM.
3. Stops `irlumed` and its activation units, confirms execution identity did not change, disarms non-token keyring seals, and wipes enrollment, state, and configuration (unless `--keep-data` is passed).
4. Disables and removes service units only after cleanup succeeds.
5. Removes the installed package via the distro package manager (or removes a source install directly), so no second `dnf`/`apt`/`pacman` command is needed.

### `--keep-data` and refusal behavior

- `--keep-data` keeps enrollment, template-key/recovery state, and configuration (normally `/etc/irlume`), while still removing binaries, packaged models, contributor camera profiles, service units/drop-ins, and non-token keyring seals.
- A successful `--keep-data` uninstall or an intentional envelope-directory override prints a **WARNING** naming the retained record. Later uninstall attempts will refuse (even with `--yes` or `--keep-data`), and reinstalling does not reset the record.
- If PAM cannot be unwired, a store cannot be read or removed, or daemon identity changes, package removal is refused. Do not bypass the refusal with your package manager while PAM still references `pam_irlume.so`. Fixing the error alone does not clear a `retain` barrier; follow [Manual uninstall recovery](#manual-uninstall-recovery).

### Interrupted GNOME-token teardown

After `irlumed` stops, teardown re-checks the keyring stores. If it detects a GNOME keyring token (or cannot complete the read), it refuses with data intact, PAM unwired, and `irlumed` stopped, so the token is not delivered at login.

To restore normal token delivery immediately:

- Reboot (units keep their enabled state until the final step), **or**
- On a packaged install, recreate `/run/lock/irlume` and restart the socket:

```sh
sudo systemd-tmpfiles --create irlume.conf
sudo systemctl start irlumed.socket
```

(On a source install, run `sudo systemctl start irlumed` instead.) Then re-wire login with `sudo irlume login enable --apply` and any previous flags (`--with-sudo`, `--with-polkit`). Reconcile units resume at the next boot. The retention record remains `retain` until reconciled below.

### Deliberate residuals and TPM SRK eviction

- `/var/lib/irlume-uninstall-srk-retention` always stays on disk even when clean. Never unlink its lock-bearing inode.
- Bitwarden's polkit policy file (`irlume bitwarden setup --apply`) survives uninstall because it belongs to Bitwarden. Journald logs, filesystem snapshots, and backups also survive.
- Kept state retains its TPM storage root keys (SRKs). A fully completed eligible wipe attempts to evict both the original key at `IRLUME_SRK_HANDLE` and the DA-exempt key ([ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md) section 3) at any owner handle, each only after a fresh template derivation proves ownership. Both use `irlumed`'s configured `IRLUME_TCTI` and `IRLUME_SRK_HANDLE` verified against the running daemon ([#1088](https://github.com/archledger/irlume/issues/1088)), and both results are reported separately. For any remaining persisted key tracked in `irlumed`'s record (original, DA-exempt, or a key superseded by it), `uninstall` reports its handle, TPM name, and the manual `tpm2_evictcontrol` command (including `-T` when an explicit `IRLUME_TCTI` transport is configured).

## Manual uninstall recovery

<a id="manual-uninstall-recovery"></a>

`/var/lib/irlume-uninstall-srk-retention` holds only a single versioned state bit. It records **no phase, failure reason, historical configuration, store paths, or envelope inventory**, and there is no automatic recovery or force-reset command.

It contains exactly one newline-terminated ASCII line:

```text
irlume-uninstall-srk-v1: retain
irlume-uninstall-srk-v1: clean
```

- `retain` blocks any new destructive teardown. Confirmed teardowns write and sync `retain` before observing units or touching PAM, so early refusals, interruptions, `--keep-data`, and override keeps can all leave `retain`. Empty, malformed, or unsafe files also refuse.
- `clean` means the record itself does not block a fresh uninstall; it does not prove prior TPM eviction succeeded or that no other data exists.
- Argument/root checks, user cancellation, and the initial token-store preflight run before creating a barrier (though an older `retain` record can already exist). Never infer record state from an exit code, current unit file, or missing file.

### Preserve evidence before a confirmed uninstall

Outside any wipe directory, keep private root-controlled records (paths and non-secret metadata only, never envelope contents, passwords, tokens, or biometric data; never include in support reports) covering:

- Earlier and current systemd units, drop-ins, and environment-file settings.
- Resolved `IRLUME_STATE_DIR`, `IRLUME_KEYRING_DIR`, `IRLUME_RECOVERY_DIR`, and `IRLUME_TEMPLATE_KEY_DIR` paths (including defaults, service inheritance, and CLI overrides).
- Source-install roots, account homes, separate envelope stores, and any moved or replaced directories (with device/inode and ownership facts).
- Exact refusal output plus the configuration and daemon binary active before any stop or deployment change.

### Administrator recovery procedure

An administrator may authorize a fresh uninstall only after completing all six steps:

1. **Reconstruct every implicated store.** Account for every earlier store referenced by the retained attempt, including both sides of any deployment change or directory move. If you cannot reconstruct the inventory, stop and retain the data and SRK. Fixing only a PAM or unlink error is not reconciliation.
2. **Account for every surviving envelope and owner.** Restore store references or perform explicitly authorized cleanup covering those stores. Never mark `clean` while an earlier store sits outside the next teardown's discovery. Never move or delete a GNOME token envelope (token disarm is unavailable, and no irlume command deletes token envelopes). After `--keep-data`, retained state still needs its SRK.
3. **Coordinate a maintenance window.** Stop other uninstall attempts, deployments, and store writers, and wait for prior uninstalls or package transactions to finish. Preserve running-daemon store evidence before stopping services. The file lock serializes uninstall participants only; it does not freeze package managers.
4. **Lock the existing inode via file descriptors.** Use an FD-based tool: pin `/var/lib/irlume-uninstall-srk-retention` with `O_PATH | O_NOFOLLOW`; verify root ownership, mode `0600`, single hard link, regular file, and root-controlled parent; reopen read-write via `/proc/self/fd` **without truncating**; acquire `flock(LOCK_EX | LOCK_NB)` (stop if busy); re-verify the path still points to the same device/inode with the same ownership/type/link count.
5. **Write `clean` in place under the lock.** Revalidate the reconstructed inventory and stable configuration. Seek to offset 0 on the locked descriptor, write `irlume-uninstall-srk-v1: clean\n`, truncate to that exact byte length, `fsync`, and read back the exact line under the lock. On any error, treat completion as unverified, retain data/SRK, and do not run another teardown. Release the lock only after confirmation.
6. **Start a fresh uninstall.** Running `sudo irlume uninstall` afterward begins a new attempt (not a resumed transaction), writing `retain` again before inspecting current state.

> [!CAUTION]
> **Never unlink, rename, replace, recreate, shell-redirect, or editor-save `/var/lib/irlume-uninstall-srk-retention` while an uninstaller may hold it.** Replacing the path creates a second inode that breaks `flock` serialization and discards the safety barrier.
