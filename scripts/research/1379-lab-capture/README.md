# Book 2 lab capture worker library (rung 1)

`irlume-book2-lab-capture` is a private research crate: the library half of
the lab capture worker for the Book 2. Given an operation line from the
supervisor and a reservation file, it runs an RGB/IR/RGB or IR/RGB/IR
operation: it records the attempt in a journal, binds and configures the IR
route, streams and arms one burst per armed IR phase under the supervisor's
clearance, runs the RGB helper for each RGB phase, writes one receipt per
phase that passes its after-phase checks, restores the media graph and
resolves the attempt, or holds. It is
its own Cargo workspace, depends only on `libc` 0.2.191, and nothing in the
product depends on it.

This rung is host code and tests only:

- No guest boots, and no device node is opened by any test except
  `/dev/null`. The fake driver in `src/dev/fake.rs` is a model of the pinned
  IPU3 CIO2, OV7251 and media nodes, written from Linux
  [`988117cc`](https://github.com/gregkh/linux/tree/988117cc1bb17338c586a4e21ade88b5397eac33)
  (v7.3.5); it is not the driver. The real `libc` node in `src/dev/sys.rs`
  is exercised only on `/dev/null`.
- No libcamera is built or loaded, no C++ helper exists (tests use a fake
  helper, the test binary re-executed), no simulator changes, and no
  hardware, camera, strobe or TPM is involved.
- Every frame is synthetic. Journal records, receipts and logs carry
  metadata and SHA-256 digests, never pixel bytes.
- Rung 2 Stage C adds `/lab/capture-worker` (`src/worker.rs` and
  `examples/capture_worker.rs`), unifies `SysNode::open` and `same_node` on
  `/sys/dev/char/<major>:<minor>` `kernfs` inodes, aligns `rgb_phase` with
  supervisor-bound `helper-home.<ord>` directories, checks `KIND_STOP_REPORT`
  for `status == 0`, resets Phase-1 front links before Phase 3 in `rgb-ir-rgb`,
  parks unreaped child pidfds in `Exit::Hold`, and eliminates all `cpp-unknown`
  oracle exceptions in `fixtures/reservation/validity.txt` (`14/14` exact).

## Layout

| Path | Contents |
| --- | --- |
| `src/uapi/` | `#[repr(C)]` mirrors of the media, V4L2 and subdevice UAPI with size, offset and request-number assertions |
| `src/sha256.rs` | SHA-256 for receipts, records and the operation digest |
| `src/reservation.rs`, `src/operation.rs` | The reservation parser, the operation line parser, `accept_operation` and `run_operation` |
| `src/worker.rs`, `examples/capture_worker.rs` | The Stage C guest capture worker, `/lab/capture-worker`: receives one `operation v1` line on fd 4, writes worker lines on fd 5, runs `run_operation`, and parks held handles in `pause()` until teardown |
| `src/journal.rs` | Attempt, undo and per-arm records, resolve, refusal of a follow-up start |
| `src/ip3y.rs` | Geometry, validation and unpacking of `ip3y` frames |
| `src/channel.rs` | Line framing and the worker side of the supervisor protocol |
| `src/dev/`, `src/topology.rs` | `NodeIo`, `NodeFactory`, `Clock`, the fake driver, the `libc` node, the topology reader |
| `src/ir/` | The IR phase: bind and configure, stream and arm, restore and close |
| `src/helper/` | Control messages, the sealed output memfd, the spawn contract and the pidfd wait |
| `src/rgb_phase.rs`, `examples/rgb_phase.rs` | The lab guest's RGB phase launcher, `/lab/rgb-phase`: one parameter line in, the helper run once, one result line out (stage B) |
| `src/receipts.rs` | Typed receipts |
| `src/testing.rs` | Test support only |
| `guards.py` | The four guards that keep the crate outside the product |
| `native/uapi_witness.c`, `native/check_uapi.sh` | UAPI sizes, offsets, constants and request numbers from the pinned headers |
| `native/reservation_oracle.cpp` | The verdict of the C++ lab reservation parser on one file |
| `fixtures/uapi-host.txt`, `fixtures/reservation/` | Committed values the host runner derives again |
| `fixtures/rgb-memfd-golden.sha256` | The digest of the RGB helper's golden image, which the C++ helper tests and `rgb_phase` both rebuild |
| `run_host.py` | The host runner |

## Running it

You need Rust 1.88.0 (`cargo +1.88.0`), GCC and G++, Python 3.11 or newer,
bubblewrap at `/usr/bin/bwrap` with user and network namespaces, and the
exported headers of the pinned tree. Build those from a clean checkout of
Linux `988117cc1bb17338c586a4e21ade88b5397eac33` with
`make ARCH=x86 O="$SCRATCH/kbuild" INSTALL_HDR_PATH="$UAPI" headers_install`
(the recipe of `../1379-lab-discovery/build_discovery_guest.sh`), and write
`$UAPI/source.txt` with the lines `source: <commit>` and `dirty_lines: 0`
(the line count of `git status --porcelain` in that checkout). Never
substitute the host's `/usr/include`. `UAPI` and `SCRATCH` must be canonical
directories under `/tmp/opencode`. `/lib` and `/lib64` must resolve to
`/usr/lib`, as on Arch (`../1379-stage-a/run_isolated.py:51-53`); elsewhere
the runner refuses with "unexpected Arch loader path".

From the repository root:

```sh
S=scripts/research/1379-lab-capture
SCRATCH=$(mktemp -d /tmp/opencode/book2-r1.XXXXXXXX)
python3 -B "$S/run_host.py" "$SCRATCH" "$UAPI"
```

The runner checks that the working tree is clean before its first gate and
again after its last, and builds every gate from an export of the commit it
recorded, never from the working tree. It runs these gates in order and
stops at the first failure with `Host run refused at <gate>: <reason>` on
stderr and exit status 1:

1. `commit`: `git status --porcelain --untracked-files=all` must be empty,
   else the run is refused with the changed paths; `HEAD` is recorded in
   `summary.txt`. Commit before running it. Every `git` call of the runner
   (the repository root, this gate's, the merge base, `export` and
   `tree-end`) and of guards 1 and 3 runs with an explicit environment
   too, from `git_env` in `guards.py`: `PATH=/usr/bin`, `LC_ALL=C` and the
   caller's `HOME` when set, so no `GIT_DIR`, `GIT_WORK_TREE` or other `GIT_*`
   variable of the caller's points it at another repository.
2. `guards`: the four guards of `guards.py`, with the base resolved as
   `git merge-base HEAD origin/main`, else `main`. Any finding, or a guard
   that cannot run, stops the run before anything is built. Guard 1 reports
   a path outside the crate, `scripts/research/1379-lab-discovery/` and
   `docs/superpowers/` that differs from the
   base in the working tree, in the index, in `HEAD`, or as an untracked
   file that is not ignored. Guard 2 runs `cargo +1.88.0 metadata
   --format-version 1 --no-deps --offline` on the root workspace, in the
   working tree, with the Cargo of the run described below the list, and
   reports a root workspace package that is, or depends on, the crate.
   Guard 3 reports a product file that names
   the crate as `irlume_book2_lab_capture`, `irlume-book2-lab-capture`,
   `book2_lab_` or `1379-lab-capture`. Guard 4 reports any `env::` path,
   `use std::env`, `env!`, `getenv` or `environ` in the crate's non-test
   code, `examples/` included, and any path through a name a non-test `use` item of the same file
   binds `env` to (`use std::env as e;`, `use std::{env::{self as e}};`).
   The guards and the Stage A helpers the runner imports are read from the
   working tree, which the `commit` gate found equal to `HEAD`.
3. `export`: `git archive` of the recorded commit at this crate,
   `../1379-lab-discovery` and `../1379-stage-a/native/check_headers.py`
   (which `check_uapi.sh` runs), unpacked into `export/`. Every later gate
   that compiles or runs crate code takes its sources, fixtures and manifest
   from there, so an edit of the working tree during the run, even one
   reverted before `tree-end`, reaches no gate; `summary.txt` says so.
4. `uapi-witness`: `$UAPI/source.txt` must name the pinned commit and a
   clean checkout; the export's `native/check_uapi.sh` runs into an empty
   directory the runner creates, compiling against `$UAPI/include` only
   and checking the header trace; its `uapi.txt` must equal the export's
   `fixtures/uapi-host.txt` byte for byte. The witness prints every
   mirrored size, the offset of every field the crate's non-test code
   reads or writes, and every mirrored constant and request number.
5. `oracle`: the export's `native/reservation_oracle.cpp` is built with
   its `../1379-lab-discovery/lab/lab_contract.cpp`, every kernel header
   taken from `$UAPI/include` through `-isystem`, and its `-H` trace is
   checked to stay there. Its verdict on each fixture must equal `validity.txt`, except
   for the `cpp-unknown` fixtures (those with `ir` or `state` records, which
   the C++ parser refuses as unknown). `validity.txt` must name exactly the
   fixture files, sorted, and at least one verdict must be compared.
6. `test-build`: `cargo +1.88.0 test --locked --offline --no-run
   --message-format=json` of the export's `Cargo.toml`, run in the export's
   crate directory (so no Cargo configuration of the working tree applies),
   into a target directory under `SCRATCH`, with the Cargo of the run
   described below the list and `CARGO_TARGET_DIR` naming that directory.
   Cargo searches the crate directory and every ancestor up to `/`, and its
   home, so the gate first refuses, naming the file, when any of the
   directories holds `.cargo/config.toml` or `.cargo/config`, or the home
   holds `config.toml` or `config`. Of every
   `compiler-artifact` with `profile.test` true and an executable, of any
   target, there must be exactly one, and it must be the library
   `irlume_book2_lab_capture` (target kind `lib`): an integration test or a
   binary would add a second, which refuses. Its SHA-256 receipt is written
   beside it.
7. `isolation`: the Stage A preflight runs inside the sandbox and must find
   no video, media, subdevice or TPM node, an empty `/run`, `/home`, `/sys`
   and `/etc`, and user and network namespaces other than the host's.
8. `sandboxed-tests`: the receipt is checked again and the test executable
   runs as `/lab-test` in a second bubblewrap instance, built the same way
   as the isolation check's; the namespace ids in `summary.txt` are those of
   the isolation check's instance. Its output must hold one
   `running N tests` line and one
   `test result: ok. N passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`
   line with the same N, greater than 0, and N passing test lines. An empty,
   failed, ignored or filtered run fails.
9. `tree-end`: the `commit` gate's check again, after the last gate: the
   tree must still be clean and `HEAD` the commit recorded, else the run is
   refused, with `HEAD moved from <first> to <last>` when it moved;
   `summary.txt` ends with the line that says the tree was checked again.

The Cargo of a run is defined once, in `guards.py`, for guard 2 and
`test-build` alike: rustup's proxy at `bin/cargo` in the Cargo home
(`$CARGO_HOME` when set, else `$HOME/.cargo`), run by absolute path, never
a `cargo` on the caller's `PATH`, with the environment `cargo_env` builds
and nothing else of the caller's: `PATH=/usr/bin`, `LC_ALL=C`, the caller's
`HOME`, `CARGO_HOME` and `RUSTUP_HOME` only when the caller set them, and
`CARGO_TARGET_DIR` for the test build only. No `RUSTFLAGS`, `RUSTC_WRAPPER`
or other `CARGO_*` variable of the caller's reaches either call. With
neither variable naming a directory, or no executable file at that path,
the gate refuses. Guard 2 does not check for Cargo configuration files: it
runs in the working tree, where the repository's committed
`.cargo/config.toml` applies to every Cargo command, and with `--no-deps` no
configuration changes what it lists.

The test executable never runs on the host. Everything the runner writes
goes into a fresh `run-host.*` directory under `SCRATCH`: `summary.txt`
(the record of each gate, also printed), `export/`, `check_uapi.log` and
`uapi/` (with the header trace `uapi-headers.log`), `oracle/` (with
`oracle-headers.log`), `cargo-test-build.log`, `rust-target/`, and the
sandboxed run's `lab-test.out` and `lab-test.err`. Nothing is written inside
the repository, with or without `-B`: the runner turns bytecode writing off
before its imports.

The runner runs its own gates only. Formatting, clippy, rustdoc, the release
build and the Python tests are run by hand with the commands below; a green
run of the runner is not those. The individual checks:

```sh
cargo +1.88.0 fmt --manifest-path "$S/Cargo.toml" --all --check
cargo +1.88.0 clippy --manifest-path "$S/Cargo.toml" --all-targets --locked --offline -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.88.0 doc --manifest-path "$S/Cargo.toml" --locked --offline --no-deps --document-private-items
cargo +1.88.0 build --release --locked --offline --manifest-path "$S/Cargo.toml"
bash "$S/native/check_uapi.sh" "$UAPI" "$SCRATCH/uapi"
python3 -B -m unittest discover -s "$S" -p 'test_*.py'
```

Set `CARGO_TARGET_DIR="$SCRATCH/rust-target"` for the Cargo commands, so no
build output lands in the tree; the crate's `.gitignore` ignores a
`/target/` left by a plain `cargo` command in the crate. `check_uapi.sh`
refuses an output directory outside `/tmp/opencode`.

Running the tests on the host during development is supported:
`cargo +1.88.0 test --locked --offline --manifest-path "$S/Cargo.toml"` with
a `CARGO_TARGET_DIR` outside the tree. The `[lib]` section sets
`doctest = false`, so no doc example runs. The runner's sandboxed run is the
evidence. The operation line accepts only paths of at most 100 bytes from
`[A-Za-z0-9._/-]`, so a `TMPDIR` outside that charset fails the tests run
this way. `test_guards.py` also checks that the crate's lockfile pins the
same `libc` version and checksum as the root `Cargo.lock`.

## Formats

This section is the current reference: it is what the crate implements,
including the rulings made while it was built. The plan's Formats section
is not: the plan's "Amendments from execution" section amends it.

### Operation line

The supervisor's first line on fd 4 after `ready`: `operation v1`, then one
`key=value` token per field in this order, one ASCII space apart, printable
ASCII, at most 512 bytes (checked on the whole line before any field):
`route`, `nonce`, `reservation`, `journal`, `helper`, `armed`, `rgb-mode`,
`rgb-frames`, `rgb-deadline-ms`, `ir-frames`, `ir-exposure`, `ir-gain`,
`ir-first-frame-ms`, `ir-frame-ms`, `clearance-ms`, `phase-confirm-ms`,
`ports-ms`, `control-ms`, `helper-uid`. Every field is required; an unknown,
missing, reordered or out-of-range field refuses the operation before
anything is written.

- `route` is `rgb-ir-rgb` or `ir-rgb-ir`; `nonce` is 32 lowercase hex digits
  equal to the reservation's.
- `reservation`, `journal` and `helper` are absolute paths of
  `[A-Za-z0-9._/-]+`, at most 100 bytes.
- `armed` is the armed IR ordinals, ascending and comma separated, or
  `none`; an RGB ordinal, a repeat or an ordinal above 3 refuses.
- `rgb-mode` is `sim-1280x960` or `unit-1280x960` (1280x960 NV12, strides
  1280, 1843200 bytes per frame) or `unit-640x480` (640x480 NV12, strides
  640, 460800 bytes).
- `rgb-frames` and `ir-frames` are 1 to 64; `ir-exposure` and `ir-gain` 1 to
  100000; every `-ms` field 1 to 600000.
- `helper-uid` is the decimal uid that must own `helper` and its directory.
- Numbers are spelled strictly: no sign and no leading zero. uid 4294967295
  is refused, as it is `(uid_t)-1`, the invalid uid Linux defines.

The lab schedule every test and this example use (387 bytes, one line):

```text
operation v1 route=ir-rgb-ir nonce=0123456789abcdef0123456789abcdef reservation=/run/book2-lab/reservation journal=/run/book2-lab/attempt helper=/lab/rgb-helper armed=1,3 rgb-mode=sim-1280x960 rgb-frames=16 rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 ir-first-frame-ms=500 ir-frame-ms=200 clearance-ms=1000 phase-confirm-ms=5000 ports-ms=2000 control-ms=5000 helper-uid=0
```

### Worker and supervisor lines

Lowercase tokens, one ASCII space apart, printable ASCII, at most 512 bytes,
one trailing newline. A `reason` matches `[a-z0-9-]{1,64}`. An ordinal is 1,
2 or 3, the phase's place in the route.

| From | Line |
| --- | --- |
| worker | `ready` |
| supervisor | the operation line |
| worker | `operation-accepted <64 hex>` (SHA-256 of the line) or `operation-refused <reason>` |
| supervisor | `go` |
| worker | `attempt-recorded` |
| worker | `phase-begin <ordinal> <rgb or ir>` |
| worker | `arm-request <ordinal>` |
| supervisor | `clear <ordinal> <16 hex>` or `deny <ordinal> <reason>` |
| worker | `arm-recorded <ordinal> <64 hex>` (SHA-256 of the bytes of the `arm.<ordinal>` record) |
| worker | `ports-query` |
| supervisor | `ports-idle` or `ports-busy <port>` |
| worker | `phase-end <ordinal> <rgb or ir> <done or refused-at-step>` |
| supervisor | `phase-confirmed <ordinal>` or `hold <reason>` |
| worker | `graph-restored` |
| worker | `release-request` |
| supervisor | `released` or `hold <reason>` |
| worker | `complete` or `refused <reason>` |
| worker | `hold <reason>` |

- The `<port>` of `ports-busy` is any printable text without a space.
- The `<step>` of `phase-end` is validated by shape only,
  `[a-z0-9-]{1,64}`; the worker writes an `IrStep` name in kebab case there
  (for example `refused-at-video-format`), or `helper-2` or `helper-3` for
  an RGB phase whose helper refused.
- Before each request the supervisor answers (`arm-request`,
  `ports-query`, `phase-end` and `release-request`) the worker reads the
  channel without waiting; any supervisor line already waiting, a `hold`
  among them, is consumed and held as out of order: `ir-held-at-clearance`
  before `arm-request`, `ir-held-at-ports-idle` before `ports-query`, and
  `protocol` before the other two.
- Timeouts: the operation line within the bound the caller of
  `accept_operation` supplies; `go` and `released` within `control-ms`;
  `clear` within `clearance-ms`; `ports-idle` within `ports-ms`;
  `phase-confirmed` within `phase-confirm-ms`. Bytes read at or after a
  positive deadline are late: a line they complete is not taken, stays
  buffered, and the next quiet check refuses it. The clearance window of
  `clearance-ms` from `arm-request` must still be open when the arm record
  is written and again when the strobe is written.

The operation is two functions. `accept_operation` sends `ready`, receives
and parses the operation line within a bound the caller supplies, and
answers `operation-accepted` or `operation-refused`; nothing is opened or
written. A line already waiting behind a valid operation line, such as a
`go` written with it, is refused (`operation-refused unexpected-line`). `run_operation` then runs from the supervisor's `go`. The caller
opens the journal; the operation first verifies that the operation line's
`journal` names that journal's directory (else `refused journal-mismatch`),
then that no record is unresolved and the directory is unused.

Every wait of the operation runs in real time. Only the clearance,
first-frame and per-frame deadlines of an IR burst run on the injected
`Clock`.

#### Holds and refusals

A hold writes nothing further except the drains the IR fault policy allows,
leaves `attempt.unresolved` in place, begins no later phase, and parks every
open node in `Exit::Hold { parked }` instead of dropping it. The library
returns `Exit::Complete`, `Exit::Refused(reason)` or
`Exit::Hold { reason, parked }`.

The rules of the IR fault policy as the crate applies them:

- Every cleanup in the IR phase names its own step. When a cleanup
  completes, the fault keeps its own step and outcome. When a cleanup call
  fails, the hold names that call's step: for a fault from `Queue` on,
  `ir-held-at-disarm` for a failed disarm (the strobe may still be 1 and the
  stream on) and the drain's own step (`ports-idle`, `stop`, `unmap` or
  `release`) for an incomplete drain; for a `Buffers` fault, `unmap`,
  `release` or the link restore's step; for the restore after a format
  fault, after a failed link enable and in `finish`, `restore-link` for the
  link setup or its readback and `clear-undo` for removing the undo record.
- Every topology read of the IR phase must report the version the CIO2
  `bind-media` record reserved before an id from it is used: a
  re-registered graph can render the same records with other identities.
  `bind` compares it when it reads the topology and refuses at `topology`
  before opening any node. The enable's readback, the read the restore
  after a refusal makes before its write, and `finish`'s read hold on
  another version (`ir-held-at-enable-link`, `ir-held-at-restore-link`),
  so no `MEDIA_IOC_SETUP_LINK` follows a changed version.
- Control preflight reads the strobe's value as soon as its control answers
  `QUERYCTRL`, before judging the control's shape. Any value other than 0
  holds (`ir-held-at-control-preflight`); a misshaped control that reads 0
  refuses, and a failed query or read refuses.
- After a `clear`, a second waiting answer or a token already in an `arm.*`
  record holds before the clearance and frame deadlines are judged, so a
  late `clear` that also breaks either rule holds instead of refusing.
- After `arm-recorded` is sent, a supervisor line already waiting before
  the strobe write, such as a second `clear` sent while the arm record
  was written, holds at `clearance` without writing the strobe, before the
  clearance and frame deadlines are judged again, as after a `clear`; the
  drain follows with its own `ports-query`.
- A frame dequeued at or after the deadline that applied before its
  dequeue is late and refuses at `capture`, even when `poll` reported it
  ready at that instant; this holds in the clearance wait too.
- The clearance window (`arm-request` plus `clearance-ms`) and the frame
  deadline are judged on the phase clock before the arm record is
  written, and again once `arm-recorded` is sent and the channel is found
  quiet, immediately before the strobe write.
  A closed window refuses at `clearance` and a lapsed frame deadline at
  `capture`, without writing the strobe; at the later check the arm
  record stays and the receipt says `armed 0`. The drain then runs
  as for any capture fault.

The reasons `run_operation` sends as `hold <reason>` (from
`src/operation.rs`):

| Reason | When |
| --- | --- |
| `unresolved-attempt`, `unresolved-undo`, `unresolved-arm` | the journal holds such a record at start |
| `journal-unreadable` | at start, the journal's directory cannot be listed, or holds a name that is not UTF-8 or an `undo.` or `arm.` name without a canonical ordinal |
| `attempt-record-failed` | the attempt record cannot be written |
| `protocol` | after the attempt record: a worker line cannot be sent; a supervisor line is unexpected or malformed, or was already waiting before `phase-end` or `release-request`; or the channel reports an I/O error or an end of file |
| `graph-unreadable`, `graph-mismatch` | a media node, or a node a `fmt` state names, cannot be opened or read, or a graph or ACTIVE format differs from the reservation's records, or a media node's topology version differs from the version its `bind-media` record reserved (at the baseline read and every read after); every node of a phase's `fmt` states is opened and read before any is compared, and a hold parks them all |
| `helper-home-failed`, `helper-spawn-failed` | the helper's home directory or the spawn fails |
| `helper-malformed-output` | the helper exited 0 but the exit seal of its output memfd (`F_SEAL_WRITE` and `F_SEAL_SEAL`) fails, or the memfd does not parse, or it sent a malformed control record (`MalformedControl`) |
| `helper-exited`, `helper-signalled`, `helper-killed`, `helper-unreaped` | any other helper outcome |
| `receipt-failed` | a receipt cannot be written |
| `supervisor-hold` | the supervisor answered `hold` to `phase-end` or `release-request` |
| `confirmation-missing` | no `phase-confirmed` within `phase-confirm-ms` |
| `ir-held-at-<step>` | an IR fault the fault policy marks held, `<step>` its `IrStep` token: the step that failed, which for a failed cleanup call is that call's step; a completed cleanup leaves the fault's refusal and its step |
| `restore-failed` | restoring a link to its record fails: in the final restore, an immutable link, a pad its read does not list, or a failed `MEDIA_IOC_SETUP_LINK`. Each write of the final restore follows a fresh read of its media node at the reserved version and takes the link, its pads and their ids from that read; another version holds `graph-mismatch` and writes nothing |
| `release-missing` | no `released` within `control-ms` |
| `resolve-failed` | the attempt record cannot be resolved to `attempt.complete` or `attempt.refused` |

`run_operation` refuses with `refused <reason>`, before anything is opened or
written, for `go-missing`, `go-unexpected`, `channel-error`,
`journal-mismatch`, `journal-used`, `reservation-unreadable` (the file
cannot be opened, is not a regular file or is longer than 64 KiB; a symlink
is followed), `reservation-invalid`, `reservation-nonce`,
`reservation-binding` and `binding-changed`; after a phase that ended
`refused-at-<step>`, it restores, releases and resolves the attempt as
refused with `refused refused-at-<step>`.

### Helper spawn

argv `--contract <decimal u64> --mode <rgb-mode> --frames <rgb-frames>
--deadline-ms <rgb-deadline-ms>`, contract id `0x42324C4142524731`. The
environment is exactly `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3`,
`HOME=<journal>/helper-home.<ordinal>` and
`XDG_CONFIG_HOME=<journal>/helper-home.<ordinal>`. When the reservation
carries `helper-binding` entries (such as the guest journal at
`/run/book2-lab/journal`), the operation validates the supervisor-created empty
mode `0700` directory without creating it; when no `helper-binding` entries
are present, the operation creates that directory, empty and mode `0700`,
through the journal's held directory descriptor (`mkdirat`), one per RGB phase.
`check_helper` reads every name on the helper's path with
`fstatat(AT_SYMLINK_NOFOLLOW)`. First the file and its directory must be
owned by `helper-uid`, the file regular with mode `0755` and the directory
`0755`. Then every directory above the helper's own, from `/` down, must
be a directory (a symlink is refused), owned by root or `helper-uid`, and
either not writable by group or others or sticky; the first that fails is
refused by name. A sticky directory such as a `1777` `/tmp` is safe here
because only an entry's owner, the directory's owner or a holder of
`CAP_FOWNER` may remove or replace the entry, and the walk has checked
both owners. In the child, fds 0 and 1 are
`/dev/null`, 2 the stderr pipe, 3 the control `SOCK_SEQPACKET` socket and
4 the output memfd; nothing else survives. Exit 0 is a complete burst, 2 a
refusal before any effect, 3 a stop after an effect; anything else is
unknown. Control messages are 32 bytes, little-endian: magic `0x424C4D53`,
version 1, kind (1 `stage`, 2 `frames`, 3 `refused`, 4 `stop-report`), code,
arg, 16 zero bytes.

The launcher (`run_helper` in `src/helper/spawn.rs`):

- The child calls `execve` itself, with the program, arguments and
  environment above. std's child would call `execvp`, which on glibc runs
  the file with `/bin/sh` when the kernel refuses it with `ENOEXEC`. When
  `execve` fails, for a missing interpreter or a file the kernel cannot
  execute, the child exits 127, as it does when its parent has changed;
  the operation holds with `helper-exited`.
- At the deadline the launcher sends `SIGKILL` through the pidfd and waits
  5000 ms for the exit; a `poll` wake at or after the deadline takes this
  path even when it reports the exit. When `pidfd_open` fails after the
  spawn, it sends `SIGKILL` with `kill` and polls `waitpid(WNOHANG)` every
  10 ms for the same 5000 ms. A child still not reaped is `Unreaped`
  (`helper-unreaped`); a reaped one leaves the spawn error
  (`helper-spawn-failed`).
- A control datagram of another length than 32 bytes, an empty one
  included, one that does not decode, or a 1025th is malformed: once the
  child is reaped the run ends `MalformedControl`, whatever its exit, and
  the operation holds with `helper-malformed-output`. Only a failed read on
  the launcher's side is an error (`helper-spawn-failed`). An empty
  datagram and the peer's shutdown both read as 0 bytes; the launcher's
  end sets `SO_PASSCRED`, so a received datagram reports `MSG_CTRUNC` and
  the end of the stream does not (`Reader::read_control`).

### Output memfd

`memfd_create("book2-lab-rgb", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, sized
`64 + rgb-frames * (64 + bytes-per-frame)` and sealed at two moments.
Before the spawn: `F_SEAL_GROW | F_SEAL_SHRINK`, read back and required to
be exactly those, or those and `F_SEAL_EXEC`, which the kernel adds to a
memfd created without an exec flag when `vm.memfd_noexec` is 1 or more
(`check_sysctl_memfd_noexec` in `mm/memfd.c`). After the pidfd has
reported the exit, and before one byte is parsed: `F_SEAL_WRITE |
F_SEAL_SEAL`, read back and required to hold all four seals, with at most
`F_SEAL_EXEC` and `F_SEAL_FUTURE_WRITE` besides, which only forbid more.
From then on no holder of the file can write it or map it writable
(`EPERM`). A writable shared mapping still alive, a pinned page, or a seal
on sealing the helper added itself makes that seal fail (`EBUSY` or
`EPERM`, `memfd_add_seals` in `mm/memfd.c`), and the operation holds with
`helper-malformed-output` instead of parsing (`OutputMemfd::parse`). A 64-byte header (`B2LABRG1`,
version 1, header length 64, contract id, frames written, width, height,
Y and UV strides, bytes per frame, zeros), then per frame a 64-byte record
(sequence, status, `CLOCK_MONOTONIC` timestamp in ns, zeros, SHA-256 of the
frame) and the NV12 frame. In file order each frame's sequence must be
greater than the one before it; gaps are allowed and timestamps are not
compared, and any other order is malformed output (`helper-malformed-output`).

### Journal records

In the journal directory, mode `0600`, `create_new`, the file and then the
directory fsynced; text, the version line `journal v1` first. A record read back (an
`arm.*` record, for its clearance) is opened nonblocking, must be a regular
file and is read within 4096 bytes; one that reaches the cap is
unreadable.

| File | Lines after the version |
| --- | --- |
| `attempt.unresolved` | `nonce <hex>`, `route <r>`, `operation <64 hex>`; renamed to `attempt.complete` or `attempt.refused` with `RENAME_NOREPLACE` |
| `undo.<ordinal>` | `nonce`, `ordinal`, `link <src-id>:<pad> <sink-id>:<pad> <flags>`, `sensor <code> <w>x<h>`, `receiver <code> <w>x<h>`, `video <fourcc> <w>x<h> <bytesperline> <sizeimage>`, `strobe 0`; removed when the finished phase reads back |
| `arm.<ordinal>` | `nonce`, `ordinal`, `clearance <16 hex>`, `operation <64 hex>`; never removed |

The undo record's video line is `video <fourcc> <w>x<h> <bytesperline>
<sizeimage>`, with the prior FourCC in `0x` hex.

### Receipts

`receipt.<ordinal>`, mode `0600`, created through the journal's held
directory descriptor like the journal records, the file and then the
directory synced: `receipt v1`; `phase <ordinal> <rgb or
ir>`; `outcome <done or refused-at-step>`; `frames <n>`; for an IR phase
`pre-arm`, `partial`, `gaps`, `padding-chunks`, `armed <0 or 1>` and
`formats <checked or unchecked>`; then `frame <sequence> <timestamp-ns>
<64 hex>` per frame. `armed` is 1 exactly when that burst issued the strobe
write of 1, never merely because the schedule asked for it. A refused IR
phase's counts are what its burst observed before the fault (zeros for a
refusal before any dequeue), and it lists no frames. A receipt
exists only for a phase whose after-phase checks passed (`phase-confirmed`,
both graphs, the `fmt` states, and for an IR phase `finish` and then both
complete graphs again, compared with the same records except that the IR
link is at its `link` record, so a link another client changed after the
first comparison holds `graph-mismatch`): it is written once they pass,
and a hold before then leaves no
receipt for that phase. `formats checked` therefore means the ordinal has
`fmt` states and they were compared and matched.

### Reservation records this rung adds

The Rust parser ports the C++ lab grammar and adds `ir <sensor> <csi2>
<video> <0xcode>` (exactly once), `state <ordinal> <role> <src>:<pad>
<sink>:<pad> <0xflags>` and `state <ordinal> fmt <entity> <pad> <0xcode>
<W>x<H>`.

An `entity` graph record names each pad by its flags: `sink`, `source`,
or `must-connect-sink` for `MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT`,
which the pinned `ipu3-cio2` sets on its receiver and video sink pads
(`src/topology.rs:227-235`). Any other flag has no record and refuses the
graph. Both reservation parsers accept the three tokens, and the records
compare as strings, so a record that names a must-connect pad plain `sink`
does not match it and the operation holds `graph-mismatch`. The route
check counts either sink token as a sink.

### Fake device tape

Tests assert one timeline of `dev`, `wrk>`, `wrk<` and `jrn` lines, with the
names of the plan's Test timeline table. Where that table has no line, the
fake writes `poll error` and `dqbuf error` for a failed `poll` or `DQBUF`,
and `close <role>` when a media node closes.

## Rung 2 handoff

Each item is a fact about the existing lab code or this crate that rung 2's
plan must resolve.

- The libcamera guard refuses any `LIBCAMERA_*`, `HOME=` or
  `XDG_CONFIG_HOME=` entry (`lab_contract.cpp:1084-1093`), and
  `env_override_variants_refuse` pins `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3`
  as a refusal (`test_lab_contract.cpp:374-384`). The helper's environment
  is exactly those three entries, so the guard must admit exactly them and
  its test must change with it. Stage B's guard does so only for a bound
  home: with `helper-home` records in the reservation,
  `helper_home_ordinal` (`lab_contract.cpp:1040-1067`) and
  `check_helper_environment` (`:1121-1135`) admit the environment only when
  `HOME` and `XDG_CONFIG_HOME` both name one record's empty directory and
  `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3` is set, each once, with no other
  `LIBCAMERA_*` entry. Without the record the rule above is unchanged.
- The worker's seccomp filter in stage A killed `fork`, allowed `clone`
  only with `CLONE_THREAD`, and admitted ioctls only from
  `kDiscoveryRequests` (`discovery_supervisor.cpp:385-435`); the worker's
  second stage killed every `execve` (`discovery_worker.cpp:46-60`). In
  rung 2 stage B, `rgb-helper/rgb_helper_sandbox.cpp` defines both `F_L`
  (`launcher_filter()`, admitting `/lab/rgb-phase` process creation,
  `ftruncate`, `AF_UNIX` `socketpair`, `SOL_SOCKET`/`SO_PASSCRED`
  `setsockopt`, `capget`, `landlock_*`, `guard_requests()`, `TCGETS2 / TCGETS -> ENOTTY`)
  and its subset `F_H` (`helper_filter()`, plus Landlock `landlock_rules()`);
  both run in `SECCOMP_RET_KILL_PROCESS` form across all 13 `RGB_CASES`. The
  worker binary's remaining filesystem/journal syscalls (`fsync`, `renameat2`,
  `unlinkat`, `mkdirat`, `chmod` family, `setrlimit`, `close_range`) stay for
  stage C.
- In stage A the guard was called only from `match()` and `registerCameras()`.
  In stage B, `libcamera/book2-lab.patch` extends `Guard` to
  `PipelineHandlerIPU3::configure()`, `start()`, and `stopDevice()`,
  skips already-disabled pipe links in `configure()`'s reset, and cancels
  remaining `queuedRequests_` on a failed `stopDevice()` after a latched
  `STREAMOFF`.
- The C++ reservation parser refuses unknown records in `parse()`
  (`lab_contract.cpp:284-418`), so it must learn the `ir` and `state`
  records before the supervisor writes them in stage C (in stage B it
  learned `helper-home`, `guard-verdict`, and `effect <configure|start|stop>`).
- The supervisor gives the discovery worker four pipes and a log file, and
  persists no hold (`discovery_supervisor.cpp:502-592`); its `read_line`
  reads at most 256 bytes (`:451-475`), and the lab operation line is 387
  bytes; it writes the reservation without fsync (`:723-734`). Stage B adds
  the `/lab/rgb-phase` launch path (`120 s` result-read wait on descriptor 1,
  separate from the `30 s` helper deadline and the later launcher exit wait,
  params on descriptor 3, `/run/book2-lab/journal` `0711`); stage C still
  needs the full-operation worker launch, operation line, clearance, holds,
  and `ir`/`state` records.
- Closing a video descriptor makes the kernel stop the stream. This rung
  therefore parks every open node in `Exit::Hold { parked }` instead of
  dropping it. The rung 2 binary must keep `parked` alive and block until
  the supervisor ends it, never exiting on a hold, so that a hold leaves the
  device state exactly as the worker last wrote it. After a `hold` at
  `disarm` the stream is still on and the strobe may still be armed: the
  supervisor must engage the modeled cutoff at once, keep it engaged, and
  end the worker only through the guest's shutdown.
- There is no cancellation in this rung and no worker-to-helper `stop`
  message. The design's cancel path is a stage C or product decision.
- The observer's stage record format, its binding fields, the terminal
  stage bitmap and the classifier for them are implemented in stage A/B
  for CIO2, ImgU, and the RGB phase (`classify_rgb`); the rung 1 worker
  crate still waits for `phase-confirmed` until stage C wires it into the
  guest operation.
- The helper's home is made through the held journal directory, but in
  stage B the helper still receives it only as a path in `HOME` and
  `XDG_CONFIG_HOME` (alongside `helper-home`/`guard-verdict` records bound
  to `/run/book2-lab/journal` in stage B); stage C decides whether the
  helper gets a descriptor instead.
- When `resolve`'s rename succeeds and the directory sync after it fails,
  the operation holds `resolve-failed`, but the next start sees a
  resolved attempt and refuses `journal-used` instead of holding
  `unresolved-attempt`. No device is touched either way; making the next
  start hold needs a two-step resolve, left to stage C.
- The helper path and uid are parameters here so the library can be tested;
  stage B's `examples/rgb_phase.rs` compiles in `/lab/rgb-helper` and uid `0`
  before calling `rgb_phase::run` (leaving only the full-operation worker
  binary for stage C).
- Stage A ported pinned `ipu3-cio2` (`GPL-2.0`) and added the behavioral ImgU
  model and OV7251 strobe/optics model (`V4L2_CID_FLASH_STROBE_OE`, `0xaa`
  cache); stage B set pinned ImgU colorimetry, `stats=ok`, buffer/stream
  records, ImgU stop stage bitmaps, and firmware/start refusal fixtures.
- Stage B added `/lab/rgb-helper`, `/lab/rgb-phase`, `CONFIG_SECURITY_LANDLOCK=y`,
  and the `/dev/null` device-cgroup rule for the helper's stdio; stage C adds
  the full-operation Rust worker binary and its fd contract.
- The Linux `988117cc` and libcamera `df8e348d` trees were rebuilt offline
  on Archhost (`build_discovery_guest.sh`).
- The worker binary must know the journal path before the operation line
  arrives, as it must for the helper, and must supply the bound for the
  operation line itself, because `control-ms` is a field of that line.
- A mapped plane is read only through `NodeIo::copy_mapping`, which
  copies the bytes into an owned buffer while the `Mapping` is borrowed,
  so no slice of driver memory outlives the call or the dequeue; the cost
  is one copy of about 400 KB per 640x480 frame. Each `Mapping` is bound
  to the node that made it, and another node refuses it with `EINVAL`.
  A copy is refused with `EBUSY` unless the mapping's buffer is dequeued
  at that moment, so it never overlaps a write by the device. The Linux
  node (`src/dev/sys.rs`) marks a buffer dequeued only by a successful
  `DQBUF`, clears it at the `QBUF` of that buffer, and clears every buffer
  at `STREAMOFF` and at any `REQBUFS`, before the ioctl, so even a failed
  call only refuses more; a mapping of an earlier allocation, or of an
  offset `QUERYBUF` did not report, is never copied. The fake refuses
  unless its buffer's state is dequeued, as vb2's is after `REQBUFS` and
  `STREAMOFF`, where the Linux node is stricter.
- A start whose operation line names another journal is refused before the
  journal's unresolved records are read, and an unreadable journal or
  record holds. The rung 2 binary must open the path the line names.
- The worker holds on any supervisor answer that was already waiting
  before its request. The supervisor must answer each request only after
  the request arrives.
- The helper inherits the worker's working directory, umask, signal mask
  and ignored signals (std resets only `SIGPIPE`); the design lists none of
  them.
- The helper's control messages and its stderr are discarded in
  `src/operation.rs` (`rgb_phase`): an exit 0 with a `stop-report partial` or
  `refused` message counts as `done` in `operation.rs`. Stage B's launcher
  (`src/rgb_phase.rs`, D3) checks the final `stop-report` when the helper
  exits 0 and emits `malformed` if it is nonzero (`failed` identifies a
  `run_helper()` error), and `classify_rgb` decides only from driver/model
  records; stage C decides whether `operation.rs` also rejects non-0
  `stop-report` codes.
- The pinned `ipu3-cio2.c` (lines 1518-1519 and 1529) marks its sink pads
  `MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT`. Decided in rung 2's
  stage A: both graph-record parsers name such a pad `must-connect-sink`,
  and the ported driver keeps its pad flags; see "Reservation records this
  rung adds".
- Exposure and gain are never checked against their queried ranges, and the
  fake's exposure range is the backport's, 1 to 1704, while the lab
  simulator's is 1 to 32; only the fake's gain range is the lab's.
- A phase that holds before its after-phase checks pass writes no
  receipt, so frames captured before the hold are on no record; the
  `arm.<n>` record still shows the armed window. Decided: a hold owes no
  receipt; its evidence is the attempt record, the arm records and the
  hold reason.
- `arm-recorded` carries the SHA-256 of the bytes of the `arm.<ordinal>`
  record, so the supervisor can later hash the record and compare (the
  owner's decision, recorded in the design).
- The reservation parser is a line-for-line port of the C++ one, so it
  accepts leading zeros and any byte but space and newline in the `front`,
  `media`, `ipa` and path tokens, and any `u32` as the `ir` bus code.
  Decided: it stays the port, its leniency accepted, until the supervisor
  writes reservations.
- `burst` returns `parked: None` on a hold while `bind` and `finish` return
  `Some`; the one caller is right today, and the type does not enforce it.
  Make `burst` consume the phase or return a token that `finish` requires.
- A hold whose disarm failed is safe only while the process lives. Exit
  closes the video node and the kernel stops the stream, but the strobe
  cache stays at 1.
- `Unreaped` leaves the hold no handle on a helper that may still hold
  camera nodes (the two `Unreaped` returns of `run_helper` in
  `src/helper/spawn.rs`). The first follows a failed `pidfd_open`, so only
  the child handle is dropped; the second, after `kill_and_wait`, drops
  the pidfd and the child handle. Rung 2 carries the pidfd inside the hold.
- A clearance expires with `clearance-ms`: the window from `arm-request`
  must still be open when the arm record is written and again when the
  strobe is written, else the burst refuses without arming (the owner's
  decision, recorded in the design).
- The check immediately before the strobe write also judges the frame
  deadline: when the two disk syncs and the `arm-recorded` send take
  longer than `ir-frame-ms` since the last pre-arm dequeue (or than
  `ir-first-frame-ms` since `STREAMON`, before any frame), a healthy burst
  refuses at `capture` without arming. Rung 2 must size `ir-frame-ms` with
  that in mind; the refusal is the safe direction.
- A `clear` that arrives at once arms the burst before the clearance wait
  has dequeued any frame; the frames of the four buffers queued before the
  strobe write are still pre-arm (the next note). If the supervisor must
  see pre-arm frames before it clears, that is the supervisor's rule.
- A frame counts as armed only if its buffer was queued after the strobe
  write of 1; no timestamp is compared. The pinned driver stamps a buffer
  when it services the interrupt (`u64 ns = ktime_get_ns()` in
  `cio2_buffer_done`, `ipu3-cio2.c:558`, written at `:586`) and only then
  hands it to vb2 (`:593`), whose done list alone makes it visible to a
  poll (`videobuf2-core.c:1207`): neither a stamp nor a poll before the
  write can place a frame that completed before the write but was
  serviced after it. The hardware fills only a buffer the worker has
  queued, so such a frame came from a buffer queued before the write. A
  frame from a buffer queued before the write is validated, counted as
  pre-arm and requeued, which moves that buffer into the armed era: at
  most four frames, one per buffer, are set aside after the write.
- The one residual is a frame from a buffer queued after the strobe
  write: it completed after the write but may have been exposed partly
  before it. The first such frame is the `partial` frame, validated and
  not counted; excluding every such frame needs the sensor's exposure and
  readout times, which belong to rung 2.
- The helper's frame sequences must strictly increase, as the IR rule
  requires; gaps are lost frames and timestamps are not compared (the
  owner's decision, recorded in the design).
