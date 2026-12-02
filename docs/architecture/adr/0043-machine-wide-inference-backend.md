# ADR-0043: Machine-wide inference backend selection

## Status

Proposed 2026-11-27. It records the source contract built for the LiteRT
opt-in: the activation record, its transaction, the engine lease, the base
package receipt and the passive status socket. It depends on ADR-0013 and
ADR-0019 (PAD cues are deny-only, and a missing required PAD model refuses),
ADR-0017 (authentication never changes enrollment) and ADR-0030 §5 (the
attempt record). It amends nothing.

The Bookworm systemd adapter and the CLI `set` and `preflight` paths are
implemented in source. Only the private LiteRT-capable Debian base build
packages the receipt. Hybrid stays the default on both bases; full installed
qualification is still open.

## Context

One daemon owns the engine every client shares, so the inference backend is
a property of the machine, chosen by an administrator. The enrollment
contract gives each account one enrollment per backend and moves neither.
Irlume ships ONNX Runtime and TFLite as the default. LiteRT is an opt-in
that needs an optional, version-matched payload, and a switch changes face
login for every account on the host.

Four facts shape the design.

1. Ordinary packages do not install the receipt and keep the stock start-up
   when no selector exists. The capable base uses the lease and trusted path
   even before LiteRT is selected, but only an explicit LiteRT selection
   triggers platform, packaged image and payload checks.
2. A daemon on the capable base and an administrator's transaction must not
   both act on the selector. The daemon holds an engine lease from before it
   reads the selector until it exits. The transaction stops the units, proves
   they are quiet, takes that lease exclusively, publishes, lets the lease
   go and only then starts the service.
3. Password sign-in must survive every refusal. A selected backend that
   cannot load or revalidate makes face unavailable and never retries with
   the other engine. The PAM module answers `PAM_IGNORE` and the password
   proceeds.
4. Status must not start anything. A read of the socket-activated
   authentication socket starts the daemon, so backend status has its own
   passive endpoint.

## Decision

### 1. The record

1. The selection is one file, `/etc/irlume/inference-backend-v1.json`: a
   JSON object with `version` 1, a `backend` of `hybrid` or `litert`, and a
   nonzero `generation` of 32 lowercase hex digits, at most 1024 bytes. A
   positional array is not a record.
2. In a trusted walk, an absent record or missing directory beneath a trusted
   ancestor is the default: Hybrid, generation zero. Other read failures, an
   invalid record and an untrusted path never establish the default. The
   stock start-up without a receipt uses the presence-only check in §2.
3. The path is trusted only when it is the dedicated filename under
   root-owned directories that group and others cannot write, with no
   symlink anywhere in the walk. The walk opens one component at a time
   from a verified `/` and acts through the checked descriptors.
4. A record is published by writing a temporary file in the same directory,
   syncing it, renaming it over the record and syncing the directory. The
   caller learns whether the rename landed and whether the directory sync
   succeeded as two facts. A package never rewrites the record.

### 2. Start-up order

A daemon that is not root, or that does not serve the stock socket, keeps
the stock path and reads nothing. Otherwise it looks for the base receipt.
Without one, it looks up the selector path once, without a trusted walk or
lease. Only ENOENT keeps the stock path with no passive socket. Any entry
(including a dangling final symlink) or other lookup error fails closed.
A group-writable or symlinked configuration directory does not block this
path when the lookup proves there is no selector.

For profile changes the CLI and TUI use the same presence-only check when
receipt absence is known. A permission error is not absence: a non-root
client may refuse the legacy route even when the root daemon sees no
selector. With a receipt the client still requires the trusted selector
read, and an explicit selection still requires a matching listing generation.

With a receipt present:

1. Take the shared engine lease before reading the selector. Contention
   and any other lease error are fatal; no configuration directory means
   no lease.
2. Read the selector once through trusted directories.
   - Absent: the stock Hybrid engine. With a lease held, the passive status
     socket runs. No receipt contents, platform, unit, image or payload
     environment checks run.
   - A record naming LiteRT: fail closed unless the listener is the
     packaged one, the receipt is valid for this platform and layout, the
     running image is the one it names and the environment satisfies the
     payload contract (§5).
   - A record naming Hybrid: the stock Hybrid engine with generation
     binding only, and no check the default path does not apply.
   - Invalid or untrusted: fail closed.
3. A record without a lease fails closed.

The worker readiness gate is installed for an explicit selection only. An
absent selector on the capable base still has the lease and trust checks above.

### 3. The lease

1. Two lock files in the configuration directory, created on first use and
   never removed or replaced by Irlume: `inference-backend-engine.lock` and
   `inference-backend-writer.lock`. Each must be a regular file with one
   link, owned by root, mode `0600`. An untrusted lock error names the
   path and gives the repair only if the lock file itself is malformed:
   remove it as root with the daemon stopped and no transaction holding it.
   Contention says a backend change is in progress and gives no removal
   advice. Other errors name the path without that repair.
2. A daemon holds a shared `flock` on the engine lock for its process
   lifetime. A transaction holds the writer lock from before reading the
   selector through its result, and the engine lock exclusively across
   publication. A lease is released when its guard drops (including if a
   child inherited a copy of the descriptor) or when the process exits.
3. Two first acquirers may race on creating a lock file. The loser opens
   and re-verifies the file the winner created; only the lock decides.
4. An absent configuration directory holds no lease. systemd provisions it
   before the service starts.

### 4. The receipt

1. Only the private Debian base built with `--litert-capable` installs
   `/usr/share/irlume/backend-activation-v1.json`: version 1 and the SHA-256
   of the packaged daemon, the service unit, the socket unit and the vendor
   ORT drop-in. It is part of the privileged package boundary, not a new
   signing mechanism.
2. An explicit LiteRT selection verifies it: the release is Debian 12
   amd64, the three unit files match their tracked stock bytes and the
   receipt, and the daemon image hashed through its descriptor matches the
   receipt and the running executable's inode.
3. At start-up only an explicit LiteRT selection reads receipt contents.
   An old, mismatched, unsafe or absent receipt is never authority for a
   checker. Hybrid recovery may use a valid receipt to verify the daemon it
   restarts, but removal does not require one.
4. Every file is opened through root-owned directories that group and
   others cannot write, following no symlink, and is read from the
   descriptor whose metadata was checked. A receipt that vanishes between
   the first look and the open is absence only when a second look finds it
   gone.

### 5. The payload environment contract

1. One table is the preflight's contract and nothing else: the six Hybrid
   model paths, the IR adapter, `IRLUME_TFLITE_LIB`, `ORT_DYLIB_PATH`, the
   two PAD switches, `IRLUME_CONFIG_DIR` and `IRLUME_SOCKET`. The preflight
   and daemon start-up share the table. On explicit LiteRT, `IRLUME_SOCKET`
   is absent or `/run/irlume.sock`. The watchdog checks this path even
   with an inherited listener. Hybrid keeps the existing override behavior.
2. The contract applies to an explicit LiteRT selection only. Any other
   variable is permitted, `irlume logs debug on` and the documented TPM
   knobs included. The daemon journals unrelated `IRLUME_*` and TPM
   variables by name, never by value.
3. A PAD switch that is off or unreadable refuses LiteRT, as the preflight
   does: the existing required PAD policy is part of the payload.

### 6. The transaction

`activate` owns the ordering and takes its steps through a trait, so a
fixture can refuse at each boundary with a typed reason.

1. Require root and an explicit acknowledgement. LiteRT makes a preliminary,
   read-only admission. Take the writer lease, then read the selector. For
   LiteRT draw a nonzero generation different from the preceding one.
2. For an actual transaction acquire whole-file, nonblocking `fcntl` write
   locks on `/var/lib/dpkg/lock-frontend` then `/var/lib/dpkg/lock`. Close
   both on exec. Hold them through the outcome, not just the selector
   write. Hybrid recovery skips lock files that are absent.
3. LiteRT admits Debian 12 amd64, systemd 252, LightDM and the verified
   package layout. Read the loaded units with typed `busctl` replies, not
   `systemctl show`. Bind the fragments to the packaged files by inode
   (including the merged `/lib` alias), require trusted drop-ins in the
   unit's directory under `/etc`, `/usr/lib` or `/lib`, and require the
   stock effective exec, identity, socket, mount and environment settings.
   In `Requires`, additional mounts must be named for an admitted
   `RequiresMountsFor` path or an ancestor, such as `var.mount` for
   `/var/tmp`. Other direct dependencies stay pinned.
   Pending reloads and jobs refuse. A manager-wide failed-unit count is
   not a gate. `Socket.Service` is not available on Bookworm 252. The
   adapter recognizes that version's exact C-locale absence diagnostic
   only after a successful typed read of `Socket.Accept`.
   Recheck after taking the package locks, before commit and before start.
4. The camera-free checker executes the receipt-verified daemon descriptor
   with `--check-litert-payload`. The environment is the eight stock
   assignments from the loaded service and a fixed system `PATH`. No caller
   or manager-wide environment is copied. Standalone preflight performs
   the same admission and check without writing the selector or acting on
   units.
5. Recheck installed and loaded identity, the manager's jobs and the
   unit states after the checker. LiteRT refuses before stopping either
   unit if identity or pairing changed, or a job is pending.
   Stop the socket then the service. Prove both are `inactive/dead` with
   no job, service `MainPID=0`, and no bound `/run/irlume.sock` in
   `/proc/net/unix`; a leftover socket node does not prove a listener.
   Never connect to the authentication socket. Take the exclusive engine
   lease, recheck, then publish once with both leases held.
6. Before publication, after any stop began, attempt to resume the prior
   state with the fence released and the writer held. Re-admit before
   issuing any start. Allow up to five seconds for manager jobs to settle
   during that re-admission. If resume fails, report both units stopped only
   after proving the stop again; otherwise report what can be observed
   about each unit.
7. After publication do not roll back or retry. Uncertain directory sync
   means report the observed backend and generation (or the readback
   failure) under both leases, but start nothing. If publication was
   durable, release the fence, recheck and
   start only if appropriate. Clear the failed state on the two units
   only, and start socket then service. Deliberately stopped units stay
   stopped. Within the confirmation budget, accept only the passive root
   peer reporting the requested generation ready, with PID equal to the
   manager's `MainPID` and a verified executable identity. Otherwise report
   the selection saved and not confirmed active.

### 7. Hybrid is the absence of a record

Restoring Hybrid removes the record. The legacy profile protocol, listing
cache and absent-selector start-up path apply on that same base. Removing
an invalid regular record is the same repair. An untrusted entry is never
removed. The removal primitive syncs the directory even if the leaf was
already absent. It distinguishes not removed, removed and durable, and
removed with durability uncertain.

Restoring with an absent selector is a no-op under the writer lease:
no package locks, preflight or unit actions. On a host with a selector,
recovery needs a responding manager and the two loaded units, a proven stop
and the exclusive lease. It does not require a responsive old daemon,
receipt or LiteRT payload. A masked or disabled pair is not started.
Restart needs independently verified stock unit and daemon identity. With
no receipt, the trusted installed stock executable may establish process
identity, but MainPID alone never confirms readiness. Invalid receipt or
unverifiable restart evidence does not authorize starting the units.
Hybrid restart does not depend on LightDM or the LiteRT payload: the
adapter permits the Hybrid IR adapter and PAD controls while retaining the
stock environment and loader checks. When restart cannot be verified, the
removal remains saved, the command reports the reason and freshly observed
unit states, and the administrator can inspect or repair the units and
start the known socket and service through systemd.

### 8. The passive status socket

1. The daemon binds `/run/irlume-backend-status-v1.sock` itself, under a
   staging name that it renames into place, only while it holds a lease.
   No unit owns it and no read starts anything.
2. It answers one bounded `BackendStatus` frame with the applied selection
   and a readiness of `starting` or `ready`, and nothing about an account.
   A readiness this build does not know decodes as unknown and never
   confirms an engine. The main socket refuses that request.
3. A connection takes a slot at accept: 16 in all, 4 reserved for root, at
   most 4 for one uid, 200 ms for one exchange. An administrator's query is
   never delayed behind other readers, and ordinary users keep read access.
   A refused connection is closed unread.
4. An accept error is logged, bounded, and the listener continues.
5. The CLI confirms an active engine only when a root peer answers `ready`
   with the backend and generation the trusted selector names, read again
   after the reply.

## Consequences

- An ordinary package with no selector keeps the stock start-up. The
  capable base takes the shared lease through the trusted configuration
  directory even without a selector, creating
  `/etc/irlume/inference-backend-engine.lock` if needed. An administrator
  transaction creates the writer lock. Packaging and confinement must allow
  the directory, receipt and status socket with its staging name.
- Start-up checks receipt presence, not its contents, on the default path.
  An image mismatch in the receipt does not by itself stop default Hybrid.
  The next explicit LiteRT start checks the image and receipt again.
- The environment gate proves the payload contract, not the whole unit. A
  drop-in that sets an unrelated variable no longer refuses an explicit
  selection. Unit identity is the transaction's rechecks' job.
- The platform check opens `/usr/lib/os-release` as a regular file. The
  disposable Debian 12 lane must confirm that the supported image has one
  there: a symlink would refuse every explicit LiteRT start until the walk
  admits that alias.
- A refused switch after the stop attempts to resume the prior state.
  A failed resume reports the observed unit states rather than inferring
  they are still stopped. Password sign-in remains available.
- A reader of an older daemon sees no status socket and reports the active
  backend as unconfirmed. It never falls back to the main socket.
- A client refused by the status socket, having sent its frame, reads a
  reset or an end of file. Both are "unconfirmed"; neither is an error the
  CLI reports as a fault.

## Phasing

1. The record, lease, transaction ordering, receipt verification and status
   socket exist in source with private fixture and child-process tests, on
   the default build and on the LiteRT-enabled build.
2. The service manager adapter, the CLI `set` and `preflight` paths and
   offline Hybrid restore come with a loaded Bookworm 252 unit fixture. The
   adapter validates the effective loaded unit graph and takes the package
   locks; the transaction's rechecks are its boundaries.
3. The capable package generates the receipt from the staged bytes.
   [The qualification guide](../../security/LITERT_OPT_IN_QUALIFICATION.md)
   distinguishes the installed-path checks from the remaining release holds.

## Acceptance tests

- `crates/irlume-common/src/backend.rs`: the record codec and its trusted
  path, the two fences' independence, refusal of untrusted ancestors and
  lock members and of any mode but `0600`, a lost creation race
  (`backend_leases_loser_of_a_creation_race_opens_the_winners_file`), no
  lease without the directory, and removal with its durability distinction.
- `crates/irlume-common/src/backend_receipt.rs`: the object-only decoder,
  absence confirmed by a second look, the trusted walk, each file check
  of the receipt (`backend_receipt_requires_the_packaged_daemon_shape`), and
  the image's shape judged on its own
  (`backend_receipt_judges_the_image_shape_on_its_own`).
- `crates/irlume-common/src/backend_status.rs`: the single-frame protocol,
  the root peer check, each path clause refusing before connecting on its
  own, and the unknown readiness arm.
- `crates/irlume-common/tests/backend_activation.rs`: the transaction, with
  a typed reason at each boundary, the resume after a refused switch and a
  failed resume, both rechecks, the removal that restores Hybrid from an
  invalid and from a valid LiteRT record, and the no-op on an absent host.
- `crates/irlume-daemon/src/backend_runtime.rs`: the start-up order behind
  a recording step trait
  (`backend_startup_takes_the_lease_before_it_reads_the_selector`), and the
  status listener's slots, its reserve for root and its recovery from an
  accept error.
- `crates/irlume-common/src/backend_env.rs`: the shared contract admits only
  its own variables and refuses each row's subject.
- `crates/irlume-daemon/src/main.rs`: the main socket refuses the status
  request without queueing.
- `crates/irlume-daemon/tests/backend_startup/cases.rs`: the real daemon on the
  installed paths in a private root, with and without the receipt, on
  another platform, with a mismatched receipt, for each refusal and for each
  backend. With no selector, the group-writable configuration directory is
  accepted without a receipt and refused with one.
- `crates/irlume-cli/tests/backend_systemd.rs`: replay the Bookworm typed
  capture, mutate admission properties, order the locks and actions, and
  require authenticated readiness. No host manager commands run.

## Amendment 2026-11-30: conditions, asserts and reverse stop edges are pinned

Section 6.3 also pins `Unit.Conditions` and `Unit.Asserts` empty on both
units: a trusted drop-in with `ConditionPathExists=` would otherwise let
the manager skip the start while the unit still looks admitted. The pinned
direct dependencies now include the reverse edges along which a stop
reaches another unit: `ConsistsOf`, `RequiredBy`, `BoundBy`, `RequisiteOf`
and `PropagatesStopTo`, all empty in the stock layout. The 2026-11-30
re-capture of the same released package records these values. Every
recheck reads them again; an entry that appears after admission is a
changed unit. The same pins apply to the restart check of a Hybrid
switch (section 7): such a unit makes the restart unverified, so the
record is removed and both units stay stopped (#1448).

## Amendment 2026-11-30: each unit resumes its own state

Sections 6.6 and 6.7: a Hybrid restore remembers each unit's own state
from the read before the stop, and both the resume before publication
and the start after it start only the units that were not stopped
(inactive/dead) then, socket first. A service that is started brings
its socket in through its `Wants=irlumed.socket`. A listening socket
whose service was stopped comes back as a listening socket, and the
service is left to socket activation. Nothing then confirms the
selection, so the reply says it is saved and not confirmed active.
Masked or disabled units stay stopped, and a pair that was stopped is
not started. LiteRT keeps section 6.5: an unpaired pair is refused
before anything is stopped (#1448).

## Amendment 2026-11-30: the directory overrides stay outside the payload environment contract

Section 5 is unchanged: an explicit LiteRT selection keeps permitting
`IRLUME_STATE_DIR`, `IRLUME_TEMPLATE_KEY_DIR`, `IRLUME_KEYRING_DIR` and
`IRLUME_RECOVERY_DIR` (5.2). They locate enrollment data, not the inference
payload; only root can set them for the daemon, through a unit drop-in, and
the daemon journals them by name. The LiteRT store keeps its template-key
and recovery directories under `IRLUME_STATE_DIR/litert-v1`, so
`IRLUME_TEMPLATE_KEY_DIR` and `IRLUME_RECOVERY_DIR` do not move LiteRT
data. For LiteRT, `EnrollmentStore::require_layout` keeps accepting each
of its directories only when it is absent or a real directory, not a
symlink. The privacy of the state root stays with its ownership:
`/var/lib/irlume` is root-owned and at most 0700, provisioned by
systemd-tmpfiles (`packaging/tmpfiles.d/irlume.conf`) (#1453).

## Amendment 2026-11-30: a missing lock file is published with its final mode

Section 3.3 refined. A first acquirer creates a missing lock file
unnamed, sets mode `0600` and links it into place without replacing
anything, so no acquirer can see it with another mode or two links.
Where the filesystem or a confinement profile refuses that (the shipped
AppArmor profile cannot name an unnamed inode and refuses the link),
the acquirer creates it by name and sets the mode right after creation,
which the unit's umask of `0027` keeps at `0600`. In both cases only the
lock decides. A daemon started outside the shipped unit with a umask
that masks owner bits can publish the file with another mode until its
fchmod, and a concurrent acquirer then refuses it as malformed. Under
the shipped AppArmor profile the daemon's first creation logs two
refused link operations in the audit log; that is expected, because the
profile cannot name an unnamed inode (#1449).

## Amendment 2026-12-01: admission from a table

Sections 4.2 and 6.3 now read the platform, the systemd version, the
display manager and the stock unit bytes from one table,
`crates/irlume-common/src/backend_platform.rs`, instead of fixing Debian 12
amd64, systemd 252 and LightDM in the code. Debian 12 with LightDM is its
first row. `irlume auth backend status` and TUI Preferences show a tier,
a label that never decides a switch: admitted, or qualified when a
qualification record names the row, the build and the PAM stack. The tier
read computes no PAM stack identity yet, so no row reads as qualified. The full amendment, with the table reference
and the record format, follows with step 7 of the
[LiteRT cross-distribution design](../../superpowers/specs/2026-12-01-litert-cross-distro-design.md).
