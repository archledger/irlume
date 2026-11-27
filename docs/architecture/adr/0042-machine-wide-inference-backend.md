# ADR-0042: Machine-wide inference backend selection

## Status

Proposed 2026-11-27. It records the source contract built for the LiteRT
opt-in: the activation record, its transaction, the engine lease, the base
package receipt and the passive status socket. It depends on ADR-0013 and
ADR-0019 (PAD cues are deny-only, and a missing required PAD model refuses),
ADR-0017 (authentication never changes enrollment) and ADR-0030 §5 (the
attempt record). It amends nothing.

The service manager adapter, the CLI `set` and `preflight` paths and the
package that generates the receipt are not built yet. Nothing here changes
the default backend: a host that never opted in starts as it does today.

## Context

One daemon owns the engine every client shares, so the inference backend is
a property of the machine, chosen by an administrator. The enrollment
contract gives each account one enrollment per backend and moves neither.
Irlume ships ONNX Runtime and TFLite as the default. LiteRT is an opt-in
that needs an optional, version-matched payload, and a switch changes face
login for every account on the host.

Four facts shape the design.

1. The default must not come to depend on the opt-in's machinery. The
   receipt ships in the universal package, so Debian 13 and Ubuntu receive
   it too, where the platform check answers "unsupported". A start-up that
   verifies the receipt on every boot would stop face login and engine-free
   keyring release on default hosts at upgrade.
2. A daemon and an administrator's transaction must not both act on the
   selector. The daemon holds an engine lease from before it reads the
   selector until it exits. The transaction stops the units, proves they
   are quiet, takes that lease exclusively, publishes, lets the lease go and
   only then starts the service.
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
2. An absent record, or an absent trusted directory under a trusted
   ancestor, is the default: Hybrid, generation zero. Every other read
   failure, an invalid record and an untrusted path are errors, never the
   default.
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
the stock path and reads nothing. Otherwise start-up follows this order,
and nothing reads the selector before step 1 has held the lease.

1. If a receipt is installed and the trusted configuration directory
   exists, take the shared engine lease. Contention on a leased path, and
   any other lease error, is fatal.
2. Read the selector once.
   - Absent: the stock Hybrid engine. With a lease held, the passive status
     socket runs. No receipt, platform, unit, image or environment check
     runs.
   - A record naming LiteRT: fail closed unless the listener is the
     packaged one, the receipt is valid for this platform and layout, the
     running image is the one it names and the environment satisfies the
     payload contract (§5).
   - A record naming Hybrid: the stock Hybrid engine with generation
     binding only, and no check the default path does not apply.
   - Invalid or untrusted: fail closed.
3. A record without a lease, which is what a host without the receipt
   has, fails closed. An absent selector on such a host is today's stock
   path: no lease and no status socket.

The worker readiness gate is installed for an explicit selection only. The
default path is unchanged.

### 3. The lease

1. Two lock files in the configuration directory, created on first use and
   never removed or replaced by Irlume: `inference-backend-engine.lock` and
   `inference-backend-writer.lock`. Each must be a regular file with one
   link, owned by root, mode `0600`. Any other shape is refused, and the
   repair is to remove the file as root while the daemon is stopped.
2. A daemon holds a shared `flock` on the engine lock for its process
   lifetime. A transaction holds the writer lock from admission to its
   result and the engine lock exclusively across publication.
3. Two first acquirers may race on creating a lock file. The loser opens
   and re-verifies the file the winner created; only the lock decides.
4. An absent configuration directory holds no lease. systemd provisions it
   before the service starts.

### 4. The receipt

1. The supported Debian base package installs
   `/usr/share/irlume/backend-activation-v1.json`: version 1 and the SHA-256
   of the packaged daemon, the service unit, the socket unit and the vendor
   ORT drop-in. It is part of the privileged package boundary, not a new
   signing mechanism.
2. An explicit LiteRT selection verifies it: the release is Debian 12
   amd64, the three unit files match their tracked stock bytes and the
   receipt, and the daemon image hashed through its descriptor matches the
   receipt and the running executable's inode.
3. Only an explicit LiteRT selection reads the receipt. An old, mismatched,
   unsafe or absent receipt is never authority, and never a reason to stop
   a host that did not opt in.
4. Every file is opened through root-owned directories that group and
   others cannot write, following no symlink, and is read from the
   descriptor whose metadata was checked. A receipt that vanishes between
   the first look and the open is absence only when a second look finds it
   gone.

### 5. The payload environment contract

1. One table is the preflight's contract and nothing else: the six Hybrid
   model paths, the IR adapter, `IRLUME_TFLITE_LIB`, `ORT_DYLIB_PATH`, the
   two PAD switches and `IRLUME_CONFIG_DIR`. The preflight and daemon
   start-up check the same table.
2. The contract applies to an explicit LiteRT selection only. Any other
   variable is permitted, `irlume logs debug on` and the documented TPM
   knobs included. The daemon journals unrelated `IRLUME_*` and TPM
   variables by name, never by value.
3. A PAD switch that is off or unreadable refuses LiteRT, as the preflight
   does: the existing required PAD policy is part of the payload.

### 6. The transaction

`activate` owns the ordering and takes its steps through a trait, so a
fixture can refuse at each boundary with a typed reason.

1. Authority, the explicit recovery acknowledgement and platform admission
   come before any side effect. The writer lock follows.
2. A zero or reused generation is refused before anything stops.
3. For LiteRT the camera-free payload check runs before anything stops.
4. The socket and the service are stopped and proven quiescent, the engine
   lease is taken exclusively, the admitted unit and binary identity is
   rechecked, and the selector is published once with both guards held.
5. A refusal from step 4 on, after any stop began, returns the host to its
   prior running selection through an ordered resume, with the fence
   released and the writer held. A failed resume is its own outcome and
   says that the units are stopped.
6. After publication there is no rollback and no automatic retry. A rename
   without a confirmed directory sync reports the selection read back under
   both guards and the uncertain durability. The fence is released, the
   identity is rechecked, and the service starts and is confirmed ready
   against the published backend and generation. A failure there reports
   the selection as saved and not confirmed active.

### 7. Hybrid is the absence of a record

Restoring Hybrid removes the record. A restored host is byte-identical to a
default host: the legacy profile protocol, the listing cache and the
default start-up all apply. Removing an invalid regular record is the same
repair, and a removal keeps the publication distinction: not removed,
removed and durable, removed with durability uncertain. An untrusted entry
is never removed. On a host that is already absent, restoring Hybrid is a
no-op that reports the current state and touches no unit.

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

- A host that never opted in keeps its start-up, with one difference on a
  supported package: the daemon creates
  `/etc/irlume/inference-backend-engine.lock` at its first start. An
  administrator transaction creates the writer lock. Packaging and
  confinement must allow the directory, the receipt, `/usr/share/irlume/`
  and the status socket with its staging name.
- The daemon reads the receipt only for an explicit LiteRT selection, so an
  upgrade that replaces the receipt or the daemon does not stop a default
  host. The next LiteRT start verifies both again.
- The environment gate proves the payload contract, not the whole unit. A
  drop-in that sets an unrelated variable no longer refuses an explicit
  selection. Unit identity is the transaction's rechecks' job.
- The platform check opens `/usr/lib/os-release` as a regular file. The
  disposable Debian 12 lane must confirm that the supported image has one
  there: a symlink would refuse every explicit LiteRT start until the walk
  admits that alias.
- A refused switch after the stop restarts the prior selection. The
  administrator sees the refusal and a running daemon, or a second outcome
  that says the units are stopped.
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
3. The package generates the receipt from the staged bytes, and the
   installed layout, confinement and downgrade are qualified on the
   disposable Debian 12 machine.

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
- `crates/irlume-daemon/src/backend_payload.rs`: the contract admits only
  its own variables and refuses each row's subject.
- `crates/irlume-daemon/src/main.rs`: the main socket refuses the status
  request without queueing.
- `crates/irlume-daemon/tests/backend_startup/cases.rs`: the real daemon on the
  installed paths in a private root, with and without the receipt, on
  another platform, with a mismatched receipt, for each refusal and for each
  backend.

## Amendment 2026-11-27: a host without the receipt is not walked

Section 2's order holds where a receipt is installed. Without one, step 1
does not apply: no lease is taken and no directory is trusted. Start-up
looks the record path up once, as the shipped daemon does. An absent path
is the stock path, with no lease and no status socket. Anything present at
the path, of any kind, fails closed with the base-package refusal, and any
other lookup error is fatal. A host that never opted in must not start
more strictly than it does today, so a configuration directory the trusted
walk would refuse, group-writable or a symlink, does not stop it.

## Amendment 2026-11-27: `IRLUME_SOCKET` joins the payload contract

Section 5.1 gains a row. For an explicit LiteRT selection `IRLUME_SOCKET`
is absent or `/run/irlume.sock`; any other value refuses, naming the key.
The variable is not inert: the socket watchdog, older than this decision,
exits the daemon when that path does not exist, whichever listener is
served, so a packaged listener inherited under an override is left about
three seconds after the daemon starts serving. A Hybrid record and the
default path keep their rules: the variable is theirs to set.

## Amendment 2026-11-27: a failed resume says what the stop left

Section 6.5, and the consequence that repeats it, said a failed resume
reports the units stopped. It reports what the stop left. After a stop
that was refused, a unit still running or with a pending job, the units
may be stopped or still running; only a stop that was proven leaves them
reported as stopped. Password sign-in works in both.

## Amendment 2026-11-27: an absent removal syncs before it reports durable

Section 7's removal keeps its distinction on a host that is already
absent: the directory is synced before the absence is reported durable,
as it is after an unlink, and a sync that fails reports the absence with
durability uncertain.

## Amendment 2026-11-27: a lease refusal names the lock file and the repair

Section 3.1's repair now reaches the administrator. The journal line of a
start-up that could not take the engine lease names
`/etc/irlume/inference-backend-engine.lock` and the repair of section 3.1.
The error does not say whether a path component or the lock file failed
the check, so the repair is stated as a condition on the lock file.

## Amendment 2026-11-27: a lease refusal for contention names no repair

The earlier amendment today printed the removal repair for every lease
refusal, contention included. Contention means a switch transaction holds
the lock file exclusively; removing the file then would let the next start
lock a new inode while the transaction holds the old one. The journal line
now says a backend change is in progress and names no repair. The removal
repair is printed for an untrusted path or lock file alone, and any other
failure names the lock file and no repair.
