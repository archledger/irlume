# Biometric data at rest: security model + audit (2026-07-02)

How irlume stores your face and how hard it is for an attacker to get it. Live-tested on real hardware (Fedora TPM box + Arch TPM box); results below.

## At a glance

| Layer | What it protects | Mechanism | Explicit boundary / degraded-host caveat |
|---|---|---|---|
| **1. Filesystem** | Local non-root reads of templates and sealed keys | `0600 root:root` under `/var/lib/irlume` | Live root can read files directly; root is the trust boundary |
| **2. Encryption at rest** | Enrollment templates and migrated secondary camera stores | AES-256-GCM (random 96-bit nonce per write, GCM auth tag) | On **no-TPM** hosts, templates stay `0600` root-only **plaintext**; unmigrated v0.13.0 secondary files stay plaintext until next authorized write |
| **3. TPM key custody** | 32-byte AES template key and armed keyring secrets | TPM 2.0 SRK-wrapped key with Tier 2 (`systemd-pcrlock`, PCR 0..7) or Tier 3 (literal PCR 7) | Binds the **boot chain**, not an unencrypted root filesystem; passphrase/PIN full-disk encryption is needed against physical offline tampering |
| **4. IPC authorization** | Daemon profile and credential access over the local socket | `SO_PEERCRED` (profiles to target user or root; keyring secrets to root only) | Live root on the original machine can still ask the daemon to unseal |

## Schema and storage updates

### Multi-camera stores (2026-09-18/19)

Since `0.13.0`, each secondary enrolled camera lives in its own group inside `/var/lib/irlume/cameras/<user>.json`. `0.13.0` initially wrote that file as root-only plaintext JSON, a gap against this document's bar recorded in `ADR-0024` and since closed:

- Secondary stores are now AES-256-GCM encrypted under the same account template key as the primary store (owner-only file, upgrade-on-write from `0.13.0`-era plaintext).
- Encryption claims below apply to secondary stores only after migration. Installing `v0.14.0` or reading an existing store does not encrypt it; the next authorized write does.
- Older plaintext files and backups retain their earlier exposure.

### Split-pair bindings (2026-10-04)

The account binding codec distinguishes ordinary identity objects from canonical `split1;...` JSON strings containing both role-labelled unit identities and USB locations:

- Ordinary primary values keep their historical representation, and secondary stores keep their existing limits.
- Frozen old struct readers reject a split value (including after decrypting an envelope) instead of dropping an unfamiliar tag and treating the binding as ordinary or unbound. An older secondary reader rejects the whole split-containing store.
- Encryption, primary-snapshot activation, and the account template-key lifecycle stay unchanged.
- These storage and matching foundations do not enable split enrollment or authentication: split pairs stay disabled unless the owner opts in (`split_camera_pairs=experimental`, `ADR-0032` amendment `2026-10-13`), and supported activation awaits the acceptance matrix in `#1030`.

## What is stored and what is NOT

**Never an image.** irlume stores only **L2-normalized 512-D face embeddings** (AuraFace output): a list of floats (one vector per enrolled scan), plus IR embeddings and a few liveness calibration scalars. No JPEG, PNG, or raw frame ever touches disk (`storage.rs`: "We store L2-normalized embeddings, never raw images"; verified by grep, there is no image-write path). This applies to both the primary store (`/var/lib/irlume/<user>.json`) and the secondary store (`/var/lib/irlume/cameras/<user>.json`).

- **No core dumps:** `irlumed` sets `LimitCORE=0` in its systemd unit and enforces a zero core limit plus a cleared dumpable flag at startup, so a crash or watchdog abort writes no core file containing frames, embeddings, or decrypted templates.
- **Swap caveat:** Only secret buffers are locked in memory; while `irlumed` runs, the kernel may page ordinary process memory to swap. Encrypted swap (or no swap) keeps transient frames and embeddings off disk.
- **Capture timestamps:** Each scan captured since `ADR-0030 C2` also records a non-biometric unix timestamp so the TUI can display a capture date range. It lives inside the same payload as the embeddings (encrypted on TPM hosts, `0600` plaintext on no-TPM hosts).
- **One-way projection:** You cannot re-render the enrollment photo from an embedding, and an attacker cannot reuse it elsewhere as a photo or fingerprint. Academic "template inversion" can produce a *blurry look-alike* from some embeddings, not the original image, and irlume matching also requires passing IR liveness (which an inverted RGB image cannot satisfy).

## How it is protected: four layers

### 1. Filesystem: root-only

Enrollment files (`/var/lib/irlume/<user>.json`) and sealed keys (`/var/lib/irlume/template-keys/<user>.json`) are `0600 root:root`.

*Tested:* running `cat` as a normal user returns **Permission denied** on both files.

### 2. Encryption at rest: AES-256-GCM

On a TPM host, embeddings are encrypted with AES-256-GCM (random 96-bit nonce per write, GCM auth tag) in both the primary store and new or migrated secondary multi-camera stores (same account template key, separate envelope).

*Original primary-store test:* the on-disk file's `enc` field is opaque base64; grepping it for `rgb`, `embedding`, `scans`, or any `NN.NNNN` float returns **nothing** (no plaintext leak).

### 3. Key custody: TPM-sealed, never on disk in the clear

The AES key is a random 32-byte key sealed by the TPM. The stored key envelope contains only TPM `public`/`private` blobs; `private` is wrapped under the TPM's Storage Root Key (SRK) with a **PCR policy**, and the plaintext key exists only transiently in daemon memory (zeroized on drop).

#### TPM policy tiers

- **Tier 2 (`systemd-pcrlock`, preferred):** A provisioned `systemd-pcrlock` NV policy covering at least one firmware-measured PCR (`0` to `7`). This is the tier that can bind boot-component measurements (PCR 4, once locked; see below).
- **Tier 3 (literal PCR 7, default on most machines):** Binds to Secure Boot **state** (PCR 7), not the loaded kernel or initrd, so a validly signed but modified kernel does not change it.
- **Tier 1 (signed PCR 11, retired for new seals):** Preferred by earlier releases on UKI machines, but binds only what the OS measures itself. New seals no longer use it, and existing Tier 1 envelopes move to Tier 2 or Tier 3 on their next reseal.

#### What a TPM seal does not cover, and how to close it

A TPM seal binds the **boot chain** it measures, not the root filesystem. Without disk encryption or root verification, two physical-access attack paths remain on the original machine:

1. **Offline modification of an unencrypted system:** Where `/var/lib/irlume` and the installed system are not on encrypted storage, an attacker with physical access can edit the installed system offline (for example, adding a root service) and boot the unchanged boot chain. The PCRs match any policy, so the template key and any armed keyring secret (including the login password, for the login-password kind) unseal on that machine.
2. **Booting another OS signed with the same keys:** Any policy that does not cover the boot loader code (PCR 4) allows another OS signed with the same keys to reproduce the policy and unseal secrets directly without touching the installed system. This holds for:
   - Literal PCR 7 (Tier 3)
   - Literal `IRLUME_PCRS` without PCR 4 (PCRs 0 to 3 measure machine firmware, configuration, and option ROMs, which stay identical across OSes)
   - Signed PCR 11 (Tier 1)
   - A `systemd-pcrlock` policy (Tier 2) without PCR 4

**How PCR 4 and `systemd-pcrlock` behave:** `systemd-pcrlock` omits every PCR whose measurements do not match locked components. Covering PCR 4 requires locking its binaries before running `make-policy` (`lock-pe` for a boot loader, `lock-uki` for a unified kernel image; the binary lives at `/usr/lib/systemd/systemd-pcrlock`, outside `PATH`). Even then, PCR 4 closes path 2 only when the boot loader measures what it loads next (as a UKI does); a GRUB boot leaves the initrd and kernel command line to PCRs 9 and 8, which a pcrlock policy omits by default. PCR 4 never closes path 1.

**What actually protects sealed secrets at rest:**

- **Full-disk encryption unlocked by a passphrase or PIN** (a volume unlocked by the TPM alone or a key file does not count), **or**
- **An integrity-verified root filesystem (`dm-verity`)** covering everything the boot runs and reads configuration from (including `/etc`), with its root hash bound by a pcrlock policy or signature, **paired with** a pcrlock policy covering PCR 4 (a UKI command-line root hash is covered with the UKI; a GRUB command line goes into PCR 8, omitted by default).
- **Writable state caveat:** A verified root protects the installed system, not the writable `/var/lib/irlume` directory. Without passphrase/PIN FDE covering `/var/lib/irlume`, an offline writer controls enrollments, sealed keys, and retry records ([ADR-0034](../architecture/adr/0034-attempt-limiting-stays-in-software.md)).

A pcrlock policy is worth provisioning **in addition to** encryption, not instead of it. Once provisioned, existing seals migrate automatically: the keyring secret at `irlume keyring arm` or the next password-login reseal, and the template key at `irlumed`'s next start.

#### Storage probe diagnostics (`sealed-storage`)

`irlume keyring arm` (after arming), `irlume doctor` (check `sealed-storage`), `irlume setup`, `irlume keyring reseal`, and the TUI's Password Wallet report this posture for the account:

- **What it probes:** Looks for a `dm-crypt` layer under the sealed-data directories (keyring and template-key directories as `irlumed` resolves them) and the installed system (`/`, `/usr`, `/etc`); the least protected path decides.
- **What it cannot detect:** Hardware drive encryption, filesystem-native encryption, a verified root (`dm-verity`), or whether a `dm-crypt` volume requires a passphrase/PIN rather than TPM-only or key-file unlock.
- **Severity and guidance:**
  - **Warning** when a keyring secret or template key is sealed and no `dm-crypt` layer is found, or storage cannot be established (so verified-root hosts remain a warning).
  - **Information** when all checked directories sit on `dm-crypt`. Names each sealed secret's policy that another OS may reproduce (a keyring policy without PCR 4, PCR 4 on a boot loader that does not measure its next stage, or an unreadable policy; plus the template key's policy, which the daemon does not report directly and is the literal policy whenever pcrlock is unused). With an `IRLUME_PCRS` override, names the bound PCRs. Also notes that pre-unlock boot files (ESP, unencrypted `/boot`) can be altered offline to capture the passphrase or PIN regardless of TPM policy; Secure Boot verifying everything via a signed UKI narrows this, whereas GRUB config and initrd are unverified.
- **Daemon-first probe contract:** The CLI asks `irlumed` first via a read-only request open to any local peer (no per-account data, camera access, or TPM access). Root receives paths and detailed reasons for unknown results; non-root callers receive `keyring` and `template-key` labels and generic reasons. The daemon resolves symlinks inside its state directory and relative overrides against its own working directory and environment, so CLI overrides cannot skew the answer.
- **Fallback and unknowns:** The CLI falls back to its own probe (from CLI environment and systemd) only on an older daemon's `bad request` reply or a proven absent daemon. Uncreated directories are judged by their nearest existing parent; directories the caller cannot inspect stay unknown (a hidden symlink could point to different storage), and timeouts or denied connections leave storage unknown with the unresolved directories and reasons named.

### Compared with Windows Enhanced Sign-in Security

Windows describes Enhanced Sign-in Security (ESS) with vocabulary that partly maps onto irlume and partly does not. ESS isolates the biometric path using Virtualization Based Security (VBS) and TPM 2.0 ([Microsoft's ESS overview](https://support.microsoft.com/en-us/windows/security/identity-signin/enhanced-sign-in-security-in-windows)), plus an OEM-configured SDEV ACPI table describing the biometric hardware chain and, for fingerprint sensors, Microsoft-issued factory certificates (preserved in [the camera-landscape research](../research/2026-08-27-camera-landscape-research.md) after Microsoft retired the hardware page documenting them).

- **What corresponds:** Both seal biometric-derived secrets to a TPM 2.0 and gate release on firmware-measured state. irlume's pcrlock policy (Tier 2) is the closest analog to SDEV-style firmware attestation of the sensor chain: a check before credential release that the machine below matches what was measured. Literal PCR 7 (Tier 3) is the weaker corner (boot-chain *state*, not component measurements).
- **What does not correspond:** ESS isolates the matching engine inside a hypervisor; Linux has no equivalent, so irlume runs inside the normal kernel/user boundary and compensates with fail-closed design (capture errors and PAD misses deny to password, never grant), TPM-gated credential release, and camera pinning. Where ESS is an OEM firmware program, irlume reads cameras through the ordinary kernel driver and records what hardware reports (census, illumination metadata) rather than attesting it.
- **Deliberate difference:** irlume's recovery passphrase provides a user-controlled escape hatch to re-arm a lost seal, which a pure-attestation model omits. This is a vocabulary mapping, not a claim of equivalence.

### 4. IPC: SO_PEERCRED

The daemon releases profile data only to the target user or root, and releases the sealed *login password* (keyring) only to a root peer.

*Tested:* a CLI peer asking for another user's profiles returns **"not authorized"**.

## Records belong to an account uid

### Backend namespaces and account-wide removal

The default Hybrid backend keeps the historical file paths below. The separate LiteRT v1 namespace under `litert-v1/` keeps its own primary enrollment, added-camera store, template key, and recovery envelope. Enrollment data is never copied across backends; retry state, wallet credentials, and camera host policy stay shared.

An explicitly authorized account-wide face removal checks ownership for both stores before erasing either, leaving unverifiable data intact for administrator repair. Once the removal record is durable, both stores refuse face use and conflicting enrollment writes until the same account's authorized removal is retried or completes. No inactive engine or model is required, and a daemon that cannot serve the request has not completed it.

### UID binding and NSS resolution

irlume stores each account's records under the account name, and also records the account's numeric `uid` inside the enrollment (`<user>.json`, inside ciphertext when encrypted), sealed template key (`template-keys/<user>.json`), keyring envelope (`keyring/<user>.json`), and recovery envelope (`recovery/<user>.json`, beside the sealed blob). Implementation: `crates/irlume-core/src/account.rs`.

Each load compares the stored `uid` against the account's current `uid` resolved through NSS (covering LDAP, SSSD, and `systemd-homed` accounts):

- **Non-root caller:** Passes `irlumed`'s authorization check only when the account name resolves to the caller's `uid`; every record loaded or written checks and records that `uid`.
- **Root caller naming an account:** Resolves the name once via NSS when `irlumed` registers the request (never taking a `uid` held by another active request) and uses that `uid` until the request ends. An enrollment captured or keyring password verified for one account is saved or sealed for that `uid` even if the name changes before the write. While one request holds a `uid` for a name, any concurrent request for the same name resolving to a different `uid` is refused before checking or writing records.
- **Other lookups:** A name with no account (or a failed lookup) is re-queried on each record check. Authentication retry records use the request's held `uid` with no second lookup. Cached profile listings are served only while the name still resolves to the `uid` used at load.

| Record | Recorded uid differs from the current one | Current uid cannot be resolved |
|---|---|---|
| Enrollment and template key | Account reads as not enrolled; key is not unsealed. `irlume enroll` enrolls again under a new key and, once saved, removes the replaced key's recovery envelope and the replaced enrollment's added-camera store (if saving fails, restores the replaced key and removes neither) | Error; face falls back to the password |
| Keyring envelope | Not released (face or fingerprint path), not re-sealed, and not returned for re-arm or disarm. `irlume keyring arm` re-arms over a login password or KDE Wallet key; a GNOME keyring token is kept because token disarm is unavailable (`irlume keyring forget --force` does not erase it) | Not released |
| Recovery envelope | `irlume recovery restore` refuses it; `irlume recovery setup` writes a new one after re-enrolling | Refused |

A name that no account owns counts as a different `uid`. `irlumed` logs every unused record with both `uid` values and the next step.

### Legacy records and durable key replacement

- **Pre-`0.14.0` records without `uid`:** Accepted and stamped with the `uid` on their next write (enroll, add scans, rename/delete profile, template-key or keyring reseal, keyring arm, or `irlume recovery setup`). A keyring envelope also stamps `uid` on the first login whose verified password matches the sealed secret (or opens a keyring token's password wrap) during session-open checks, even if neither secret nor TPM policy changed. Writes for a nonexistent account record no `uid`.
- **Preserving `uid` during key migration:** Moving a template key to a stronger policy or onto irlume's DA-exempt storage key (at `irlumed` start or on load; `ADR-0034 §3.3`) keeps whatever `uid` (or none) the key already recorded, because the account name may have changed since enrollment.
  - An enrollment write does not reuse such a key if the enrollment under it records another `uid`, or if neither records a `uid` (or no enrollment exists) and the key's recovery envelope records another `uid` (`irlume recovery setup` records the wrapped `uid`, and the write inspects only that field). In those cases the account gets a new key and the old recovery envelope is removed once the new enrollment saves.
  - If that recovery envelope exists when needed but cannot be read or parsed, the write is refused with nothing written or removed; remove it with `irlume recovery forget` (removes a file or a symlink to an existing target without touching the target; anything else such as a directory must be moved away) and retry.
  - Enrollment writes, added-camera store writes, and `irlume recovery setup` inspect the key on a read-only load first and migrate it only after deciding to keep it, so refused or failed writes leave the old key file intact.
- **Durable replacement record (`template-keys/<user>.replacing`):** Before replacing another `uid`'s enrollment, an enrollment write durably records the replaced key envelope and digests of the enrollment, recovery envelope, added-camera store, and commit journal in `template-keys/<user>.replacing`. The record is deleted once the replacement finishes (or rolls back) and syncs.
  - If `irlumed` stops partway, power is lost before the new enrollment is durable, or a step fails, the next operation taking the account's state lock settles the record first (any write, enrollment or template-key load including face auth, or `irlumed` start for an account with a key).
  - If the stored enrollment is still the replaced one, the replaced key is restored; otherwise, the replaced recovery envelope, added-camera store, and commit journal are deleted only while their digests still match. If removal fails, writes refuse while loads log and continue. An unreadable replacement record or un-restorable key refuses those operations with recovery instructions.
  - Read-only loads (IR readiness assessment, evaluation tools) and added-camera writes on no-TPM hosts leave the record for the next settling operation.

### Recovery, immutability, added-camera stores, and retry records

- **Recovery ownership guards:** `irlume recovery setup` refuses to wrap a template key if the enrollment under it records another `uid`. When neither key nor enrollment records a `uid` (or no enrollment exists), an existing recovery envelope recorded for another `uid` is kept and both `recovery setup` and `recovery forget` refuse (pointing to `irlume enroll` first). `irlume recovery restore` seals nothing if the enrollment opened by the restored key records another `uid`.
- **Writes never change an existing `uid`:** Load-modify-write operations (add scans, rename profile, delete a non-last profile, disable `require-eyes-open`, template-key/keyring reseal, recovery restore) write back under the `uid` checked at load and refuse before writing if the account name now resolves to another `uid` or no account. Deleting the last profile removes the account's records instead of rewriting them. A legacy enrollment counts as its template key's `uid` when the key has one, or as the load-time resolved `uid` when neither does. New enrollments, keys, arms, and recovery envelopes record the current `uid`.
- **Unresolvable `uid`:** Writes preserve an existing `uid`, and any write that would create or rewrite a record without a `uid` (new enrollment/key/arm/recovery envelope or rewriting a legacy record) refuses before writing.
- **No automatic deletion of unused records:** If an account's `uid` changes and later changes back, its records work again. To remove unused records manually, stop `irlumed` and delete the account's files under `/var/lib/irlume` (`<user>.json`, `cameras/<user>.json`, `template-keys/<user>.json`, `template-keys/<user>.replacing`, `recovery/<user>.json`, `keyring/<user>.json`).
- **Added-camera stores (`cameras/<user>.json`):** Carry no `uid` of their own; they are encrypted under the template key and used only alongside the primary enrollment (on no-TPM hosts they are plaintext, still unusable without a matching primary enrollment). Profile listings omit them when the primary enrollment or template key belongs to another `uid`. Store writes reuse an existing key only when an enrollment write would, refusing cleanly on foreign keys or unreadable recovery envelopes (`irlume enroll` creates a fresh key after removing an unreadable envelope). Replacing an enrollment removes the old store and commit journal only after durable publication of the new enrollment; deleting the last profile removes the store, journal, and staging files together. If a primary enrollment is removed manually leaving an orphaned store, listings show its groups as stale until removed.
- **Retry records (`retry/<uid>.json`):** Already keyed by `uid`. Attempts are filed for the request's `uid` only while that `uid` still owns the requested account name.
- **Backward compatibility:** The `uid` field is additive; older `irlumed` versions ignore it and continue matching records by name.

### Repair an account-wide face removal

`irlume profiles delete --all` reports the artifact kind and refusal reason without revealing private paths or file contents. Before retrying:

- **Unverified ownership or binding:** Confirm the current account UID and original backend of each affected artifact. An added-camera store or journal must match the verified primary snapshot (a readable or authenticated stale store is not enough). Do not move artifacts between accounts or backends, edit ownership, or recreate a primary just to make removal pass.
- **Unreadable artifact or interrupted replacement:** Check the state volume, access permissions, and matching template key availability. Preserve current state before any repair. Use only a verified private backup of the matching account and backend, and leave state intact if the original binding cannot be established.
- **Pending removal:** Do not delete, edit, or replace the removal record to clear the refusal. Fix the reported storage problem or reconcile the changed artifact with the original authorized removal. If the record itself is unreadable or its account cannot be proved, preserve it and remaining artifacts for diagnosis; do not re-enroll to bypass it.

Once resolved, retry the same authorized `profiles delete --all` request for that account so the daemon can verify and complete it. If the selected daemon cannot serve it, repair the daemon or explicitly return to a working backend before retrying; switching backends alone does not finish removal or restore eligibility.

## Disk-theft test

Simulated a full exfiltration: copied **both** the encrypted enrollment and the sealed key envelope off the Fedora box and planted them on the Arch box (a *different* machine with its *own* TPM), then forced the daemon to load them.

**Result: `tpm: integrity check failed`.** Arch's TPM refuses to unseal a key sealed by Fedora's TPM. The stolen ciphertext is undecryptable off the original machine, even on hardware with its own TPM and even with the key envelope in hand. Cleaned up all artifacts afterward.

Realistic attacks and outcomes:

| Attacker capability | Outcome |
|---|---|
| Normal user account on the box | Cannot read either file (`0600 root`) |
| Steals the disk / backup image (**TPM host**) | Encrypted primary and migrated secondary ciphertext will not unseal on another TPM; unmigrated `v0.13.0` secondary files and old plaintext backups remain exposed |
| Steals the disk / backup image (**no-TPM host**) | Templates are root-only but **plaintext** (see [Degraded hosts](#degraded-hosts-no-tpm--no-secure-boot)): recoverable 512-D embeddings, not an image |
| Steals disk AND has the physical machine, no root | Seal binds the boot chain, not the root filesystem. Without passphrase/PIN FDE on `/var/lib/irlume`, offline rootfs edits on the unchanged boot chain unseal template keys and armed keyring secrets under any policy; policies without PCR 4 (such as Tier 3 literal PCR 7) also allow another OS signed with the same keys to unseal them (Tier 2 pcrlock with PCR 4 closes that path). Remedies: passphrase/PIN FDE, or `dm-verity` verified root bound by pcrlock/signature plus passphrase/PIN FDE for writable `/var/lib/irlume` (`ADR-0034`; see layer 3 above) |
| Root on the live original machine | Game over: root can ask the daemon to unseal (true of any at-rest scheme; root is the trust boundary) |
| Recovers only the embedding plaintext (somehow) | Gets a 512-float vector, not a photo; cannot replay it past IR liveness |

## Degraded hosts: no TPM / no Secure Boot

- **No TPM:** No hardware to seal a key, so templates are stored **root-only plaintext** (still `0600 root`, invisible to normal users, not encrypted at rest) and keyring auto-unlock cannot be armed. Face login and `sudo` still work. The Repair tab flags this with a "TPM" row.
- **Secure Boot off (TPM present):** TPM sealing still works, but binds to a PCR-7 value not anchored to a trusted boot chain, weakening tamper resistance (altering the boot path does not invalidate the seal). Repair flags this with a "Secure Boot" row.

## How this compares to Windows Hello

Hello keeps biometric templates in a **VBS/TPM-backed enclave** and gates them behind a hardware-isolated process; the OS never sees raw template material. irlume is not enclave-isolated: the daemon is a normal (root) process that holds decrypted embeddings in memory while matching, so **root on the live machine is the trust boundary** (as for most Linux secrets).

- **Where irlume matches Hello:** No raw images stored, strong at-rest encryption, hardware key custody bound to boot state, and disk theft yields nothing.
- **Where Hello is stronger:** Runtime isolation of templates from a compromised OS kernel. Closing that gap requires a TEE/enclave path (out of scope today; noted).

## Residual gaps / follow-ups

- **In-memory embeddings during matching:** Embeddings live in daemon RAM during matching (unavoidable without a TEE); they are `zeroize`d where feasible, but a live root-level memory attacker on the original machine can reach them (the Hello-vs-irlume delta above).
- **No early-boot PCR lockout (`ADR-0035`):** irlume does not lock its envelopes out of the TPM after early boot the way BitLocker extends PCR 11. A live root process could still ask the daemon for the keyring secret and read its memory unless the host enables Yama ptrace scope `3` and kernel lockdown in confidentiality mode; on most installs only an initrd step irlume does not have could close the window before userspace, and hibernation would reopen it and write the key into the image ([ADR-0035](../architecture/adr/0035-no-phase-locked-daemon-key.md)).
- **No-TPM at-rest encryption:** No-TPM hosts store root-only plaintext embeddings. A software passphrase-encrypted mode (Argon2id, like the recovery envelope) could encrypt at rest even without a TPM; candidate hardening.
