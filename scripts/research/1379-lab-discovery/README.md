# Book 2 discovery guard proof (B03)

This disposable QEMU guest has no physical device, disk or network;
`-no-user-config` keeps a host `qemu.conf` from adding one. A
guest-only kernel driver publishes a simulated IPU3 graph: two media
devices named like the pinned `ipu3-cio2` and `ipu3-imgu` drivers, four
CSI-2 receivers, two ImgU pipes and three sensors. The CIO2 media device,
its four receivers and four video nodes come from the pinned `ipu3-cio2`
driver itself, ported to a platform device by `cio2-port.patch` and bound
to a simulated register block. The sensors and the ImgU mirror what the
pinned drivers publish (names, entity functions, pads, link flags,
capabilities and control ids); the sensors stream through the ported
driver in the [stream cases](#stream-cases), and the ImgU is a behavioral
model that streams in the ImgU stream cases and in Stage B's RGB cases. The ported
driver's receiver and video sink pads carry `MEDIA_PAD_FL_MUST_CONNECT`,
as the pinned driver's do, and a graph record names such a pad
`must-connect-sink`. Sensor names,
port order, control ranges and frame sizes are synthetic until an approved
passive inventory of the exact Book 2 exists. The driver logs the
operations through which discovery can change its state (subdevice and
video opens and releases, control set attempts, link changes, format and
selection sets) to a root-only debugfs file, which the PID 1 supervisor
prints as `EFFECT` records for the host verifier. The worker's seccomp
filter admits only discovery ioctls, so every state change it can request
passes through that log.

Build from clean checkouts of Linux
[`988117cc1bb17338c586a4e21ade88b5397eac33`](https://github.com/gregkh/linux/tree/988117cc1bb17338c586a4e21ade88b5397eac33)
and libcamera `v0.8.0`
([`df8e348d64b4932a0676256ed24f0da3ee9438bc`](https://github.com/libcamera-org/libcamera/tree/df8e348d64b4932a0676256ed24f0da3ee9438bc),
fetched with the real tag) as an ordinary user, with a verified `bc` on
`PATH`, `MESON` set to a verified Meson 1.9.1 binary, QEMU x86-64 11.1.4
(or 8.2.2 in the hosted Ubuntu 24.04 Rung 3 CI lane via `ci_book2_lab.py`)
with TCG, Python 3.11 or newer and a fresh scratch directory under
`/tmp/opencode`.

Private prerequisites need no root and no system install. For `bc`, take
the URL from `pacman -Sp bc` and the digest from `%SHA256SUM%` in the
local sync database, download the package and its `.sig`, check them with
`gpgv --keyring /etc/pacman.d/gnupg/pubring.gpg`, require equal digests,
extract only `usr/bin/bc` into a private directory on `PATH` and check
that `printf '8^2\n' | bc` prints 64. For Meson, make a venv, download
the `meson==1.9.1`, `Jinja2`, `MarkupSafe`, `ply` and `PyYAML` wheels
with `pip download --only-binary=:all: --no-deps`, compare each sha256
with `digests.sha256` from `https://pypi.org/pypi/<name>/<version>/json`,
install with `--no-index --require-hashes`, and point `MESON` at the
venv's `meson`, which must print `1.9.1`. The venv breaks when the host
Python is upgraded. The build hardlinks the Linux tree into the scratch,
so that tree must sit on the scratch's filesystem; keep a master copy
elsewhere and clone it back after a reboot. Keep the record of a restore
(commands, versions, digests, signer) with the run's evidence. Then:

```sh
lab=scripts/research/1379-lab-discovery
MESON="$meson" bash "$lab/build_discovery_guest.sh" "$linux" "$libcamera" "$scratch/build"
g++ -std=c++20 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
    "$lab/lab/test_lab_contract.cpp" "$lab/lab/lab_contract.cpp" -o "$scratch/test_lab_contract"
"$scratch/test_lab_contract"
g++ -std=c++20 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I "$lab/lab" \
    "$lab"/rgb-helper/{test_rgb_helper,rgb_helper_output,rgb_helper_sandbox}.cpp "$lab/lab/lab_contract.cpp" \
    -o "$scratch/test_rgb_helper"
"$scratch/test_rgb_helper" scripts/research/1379-lab-capture/fixtures/rgb-memfd-golden.sha256
python3 -B -m unittest discover -s "$lab" -p 'test_*.py'
```

The build refuses a pinned checkout that is, contains or lies inside a
path it deletes or rewrites. It copies its own inputs to `inputs/` in the
new build directory, hashes that copy into `inputs.sha256` and builds only
from it. It hardlinks the pinned Linux tree, adds only the driver directory
and its two `Kconfig`/`Makefile` lines, checks that change set with
`git status` through a private index, and rechecks that the pinned
checkout is still clean. Meson runs with `--wrap-mode=nodownload`, a
native file that disables CMake and libyuv forced to its unused fallback,
so a missing dependency fails the build instead of fetching a subproject
and pkg-config finds no package outside the private view. Meson still
finds the compiler's `atomic`, `dl` and `threads` libraries. Every `NEEDED`
entry of a staged libcamera file must be one of nine allowed libraries,
and the lab image does not ship the isolated IPA proxy. The guest kernel enables KASAN and lock
proving; any kernel `BUG`, `WARNING`,
KASAN or lockdep report refuses the run.

`topology` reads both media devices under a scope that admits only the
two media nodes and requires the graph to equal the graph records of
`contract/front.contract`. `sim-controls` shows that re-registering the
graph keeps the device number and topology version but changes the kernfs
inode, which is why device numbers and versions alone cannot detect a
replacement. It also checks that adding an entity bumps the version and
that a third media device appears. Both cases compare their effect records
exactly with `contract/expected-effects.txt`.

`stock-baseline` boots `stock.cpio`: unpatched libcamera v0.8.0 built with
only the IPU3 pipeline and IPA, IPA signing through gnutls, and no udev,
libdw, libunwind or tracing. A private `PKG_CONFIG_LIBDIR` exposes only
`gnutls`, `yaml-0.1` and their required files, and the runtime closure is
resolved from `NEEDED` entries without running anything. The supervisor
enables the IR link, grants every node, and starts the worker as UID 65532
under two seccomp stages: deny by default, discovery ioctls only, no
process creation, no exec. The run must show the stock effects exactly:
the global link reset, both ImgUs opened, flip writes on the IR sensor
before it fails validation, and three flip writes and two formats on each
RGB sensor. This case validates the observer; it never passes on the lab
image.

The lab image carries libcamera v0.8.0 with `libcamera/book2-lab.patch` and
the files in `lab/` and `libcamera/`. The supervisor parses
`contract/front.contract`, refuses a live graph that differs from it, binds
it to this boot (media and node device numbers, kernfs inodes, topology
versions, IPA identity) and writes a read-only reservation to
`/run/book2-lab/reservation`. The worker may open only the front role's
nodes: both media devices, the front sensor, its receiver and video node,
and ImgU pipe 1 with its five nodes. Pipe 1 is chosen so that a handler
assuming ImgU 0 fails. Inside libcamera the guard checks the whole
reservation before any effect. Every open and ioctl passes its gate, which
admits only the listed effects, one at a time: a second effect before the
first one's recheck is refused, and only the thread that admitted an
effect settles it. A control or format target listed twice must name one
value, so the order of the effects cannot decide the final state. The lab IPU3 handler never resets links,
initializes only the reserved pipe and port, and registers one camera.
Pinned libcamera probes every entity node with `access()` during
enumeration, which a front-only device grant cannot satisfy, so the lab
patch removes that probe and leaves each decision to the open.

| Case | Change before the worker runs | Required result |
| --- | --- | --- |
| `lab-front` | none | one camera, exactly the listed effects |
| `graph-ir-link-enabled` | IR link enabled after reserving | refuse `link-state`, no worker effect |
| `graph-extra-entity` | entity added after reserving | refuse `version`, no worker effect |
| `hotplug-extra-media` | third media device after reserving | refuse `unreserved-open`, no worker effect |
| `sim-port-variant` | front sensor on port 3 at boot | supervisor refuses before reserving |
| `effect-unlisted-link` | link effect removed from the reservation | refused at the link, after the listed sensor effects; hold `partial-effects` |
| `effect-unlisted-ctrl` | test-pattern control removed from the reservation | refused at that control, after the flips; hold `partial-effects` |
| `effect-unlisted-fmt` | both format effects removed from the reservation | refused at the first format, after the IPA loads; hold `partial-effects` |
| `replace-before-discovery` | graph re-registered after reserving | same number and version, new inode; refuse `identity` before any open |
| `generation-during-discovery` | entity added inside the front format set | hold `version` after that effect, no camera |
| `hotplug-during-discovery` | media device added inside the front format set | hold `extra-media` after that effect, no camera |
| `replace-during-discovery` | graph re-registered while the worker waits after the front format | hold `snapshot`, then `HOLD replaced` |
| `worker-cgroup-sibling` | no worker; a root probe joins the worker's device cgroup | the front sensor opens; the IR and rear sensors are refused with `EPERM` |
| `replace-after-discovery` | graph re-registered before release | ownership unknown |

Every open is bracketed by the registration's kernfs inode: equal before
and after the open, with a matching `st_rdev`. Before each listed effect the
guard rereads the media device set, both topologies and every bound inode:
a change refuses the effect. After the effect it rereads them again: a
change latches a hold. A media entry whose `dev` attribute is not exactly
`major:minor` makes the set unreadable, and two entries with one device
number count as an extra entry. When the reservation lists more than one update of
a link, the expected state is that of the last update applied, in the
order the guard admitted them or the driver logged them.

Two test-only pause points in the simulated driver hold the worker inside
the front link enable or the front format set, after the driver applies
it, until the supervisor writes `resume`, or for at most 20 s. While the
worker waits, a case can replace the IPA module, or re-register the graph
at the format pause; the link pause holds the CIO2 graph lock. A
re-registered graph is seen by the guard's recheck after that effect,
which latches a hold. The guard's route check refuses a replaced module
when the factory runs (`ipa-identity`). No case changes the state between
that recheck and the check before the next effect.

The supervisor writes a canary record just before each lab launch. After
the worker exits, it classifies the attempt from trusted evidence only:
exit status, driver log and open counts, kernfs inodes, the media set and
the live graph. The log must start with one `dropped 0` header, number its
records without gaps and hold exactly one canary, and the open counts must
list every granted node, each listed count at zero. Missing or malformed
evidence holds as `observer`; dropped records, another process, an
ungranted node or an open handle hold as `dropped`, `foreign-process`,
`ungranted-node` or `open-handles`.
`Known` needs every listed effect exactly once, counted per control record,
and the bound IPA module mapped in the worker; a format record must also
carry the media bus code the contract lists as its result. Only then does
the stand-in second
backend `/lab/ir-stub` run. A refusal with no worker effect releases
without continuing the schedule. Anything else is `HOLD <reason>` and
blocks the second backend.

The worker cannot add receipt lines: its standard descriptors are a pipe
and its log file. The cgroup probe and the IR stub start with an `O_PATH`
handle of `/` as their standard descriptors, the stub keeping only its
stdout pipe, and check that they cannot write them. The supervisor reduces its report to
`CAMERAS <n>` or `START_FAILED <n>` and the guard's verdict to printable
ASCII, and escapes worker log bytes. The verifier splits the serial log on
`\n` only and refuses a receipt line with a control character. It also
checks four outcome rules independently of the case table: no release
after refusal once a worker effect exists, no second backend after a hold
or without a known owner release, and a replacement receipt that proves the
same number and a new inode. In the lab cases every worker release record
must follow the worker's last other record. Stock libcamera reopens
devices during discovery, so `stock-baseline` compares its releases only
as a multiset.

The lab factory decides the IPA route once, at the branch, before any
proxy exists, and can only build the threaded proxy. The lab IPU3 handler
runs the same check as a preflight right after the graph check, before
any effect. The route must satisfy all of these:

- a valid signature;
- no `LIBCAMERA_*`, `HOME` or `XDG_CONFIG_HOME` in the environment and no
  configuration file;
- the contract's module name and version;
- the bound path, device, inode and size;
- a SHA-256 of the module bytes equal to the build's digest.

While the worker is alive, the supervisor requires the bound inode in
`/proc/<worker>/maps` before it reports `IPA_ROUTE threaded <sha256>`. It
reports `IPA_MAPPED_UNBOUND`, which no case accepts, when another file is
mapped at the bound path or the bound file under another path. Such a
mapping, or a known owner whose worker did not map the bound module, holds
the attempt as `ipa-route`, and the second backend stays blocked.

| Case | Change before the worker runs | Required result |
| --- | --- | --- |
| `ipa-bad-signature` | one bit of `ipa_ipu3.so.sign` flipped | refuse `ipa-signature`, IPA not mapped |
| `ipa-force-isolation` | `/etc/libcamera/configuration.yaml` forcing isolation | refuse `configuration` |
| `ipa-env-override` | `LIBCAMERA_IPA_FORCE_ISOLATION=1` | refuse `environment` |
| `ipa-identity-mismatch` | module replaced by a byte-identical copy | refuse `ipa-identity` (new inode) |
| `ipa-replaced-before-factory` | module replaced while the worker waits after the front link | the factory refuses `ipa-identity` after the preflight admitted; hold `partial-effects` |

The first four end with a release and no next phase, because the graph
stays as reserved and the worker made no effect. `ipa-replaced-before-factory`
holds `partial-effects` instead: its sensor and link effects come before
the factory's refusal. The environment and configuration
cases are refused by the same check at the start of discovery, before the
route preflight runs; the route guard repeats it. Without the route guard,
a corrupted signature makes the unchanged factory construct the isolated
proxy after the sensor effects. Only the worker's seccomp filter, which
refuses the proxy's socket pair, then keeps the proxy process from
starting.

Run the complete set in two independent rounds, B03's cases, the [stream cases](#stream-cases),
the Stage B RGB cases, and the Stage C [full-operation cases](#stage-c-full-operation-cases-op_cases),
each case in a fresh emulator instance, then enforce round independence:

```sh
for round in 1 2; do
    mkdir -p "$scratch/round$round"
    for case in topology sim-controls stock-baseline lab-front graph-ir-link-enabled \
        graph-extra-entity hotplug-extra-media sim-port-variant effect-unlisted-link \
        effect-unlisted-ctrl effect-unlisted-fmt replace-before-discovery \
        generation-during-discovery hotplug-during-discovery replace-during-discovery \
        replace-after-discovery worker-cgroup-sibling ipa-bad-signature ipa-force-isolation \
        ipa-env-override ipa-identity-mismatch ipa-replaced-before-factory \
        stream-ir empty-entry stream-front try-fmt link-validate shared-channel \
        halt-late halt-never receiver-stuck sensor-start-fail sensor-stop-fail \
        frame-faults frame-repeat strobe-idle-then-stream strobe-left-armed \
        cutoff-missing detector-absent detector-uncalibrated \
        imgu-pipe imgu-import imgu-stop-sp0-idle imgu-stop-sp0-term \
        imgu-stop-isp-idle imgu-stop-cleanup imgu-fw-no-binary \
        imgu-fw-start-fail imgu-subdev-fmt-fail imgu-fw-absent \
        rgb-burst rgb-twice rgb-env-scrubbed rgb-cfg-unlisted-link \
        rgb-cfg-imgu-fmt-refused rgb-alloc-refused rgb-start-input-refused \
        rgb-start-teardown-refused rgb-imgu-css-start-fail rgb-qbuf-sensor-start-fail \
        rgb-ctrl-unlisted rgb-imgu-stop-timeout rgb-front-halt-never \
        op-ir-rgb-ir-unarmed op-rgb-ir-rgb-unarmed op-ir-rgb-ir-armed \
        op-rgb-ir-rgb-armed op-rgb-cfg-refused-restore op-ir-ports-busy \
        op-ir-halt-never op-ir-sensor-stop-fail op-ir-disarm-fail \
        op-ir-cutoff-missing op-restore-link-fail op-mid-op-replace \
        op-restart-hold-after-fault op-journal-used-refused op-ir-clearance-denied \
        op-ir-clearance-timeout op-ir-strobe-left-armed op-ir-detector-absent \
        op-ir-detector-uncalibrated op-observer-dropped op-ir-frame-stall \
        op-worker-cgroup-rear-denied; do
        python3 -B "$lab/run_discovery.py" "$scratch/build" "$scratch/round$round/$case" "$case" || exit 1
    done
done
python3 -B "$lab/run_discovery.py" --verify-rounds "$scratch/round1" "$scratch/round2"
```

Every run needs a new receipt directory and uses its own nonce. The
runner writes the receipt's verdict to `verified.txt`: the nonce and the
case, then a line `judged-by <file>=<sha256> ...` naming the seven files
that judge a receipt, by their paths from this directory, as the
checkout that ran holds them: `verify_stream.py`, `verify_op.py`, `run_discovery.py`,
`contract/expected-stream.txt`, `contract/expected-effects.txt`,
`contract/front.contract` and `../1379-lab-boot/run_guest.py`, whose
serial helpers all verifiers use. Then come the events and the records.
Receipts of the first proof predate that line. The Stage C proof runs
85 cases per round across two independent verified rounds (22 B03, 20 Stage A
stream, 8 Stage B ImgU stream, 13 Stage B RGB, and 22 Stage C OP = 170 receipts,
with `run_discovery.py --verify-rounds` rejecting reused nonces, aliased receipt
directories, mixed `judged-by` digests, and development stamps), plus standalone
`ro-media-link`, and the five B01/B02 cases in `scripts/research/1379-lab-boot`
if unchanged. Keep `build.sha256`, `inputs.sha256`, `guest.config`,
all build logs, the watcher/run log, and each case's `serial.log`,
`verified.txt`, `qemu.log`, and `invocation.txt` with the signed source
revision and tool versions. Do not attach a guest image to a support issue.

## Stream cases

The CIO2 driver in this guest is the pinned `ipu3-cio2.c` and
`ipu3-cio2.h`, produced at build time by `lab_cio2.py` from the pinned
tree and the two patches in `kernel/book2-lab-sim/`. `cio2-port.patch`
changes only the hardware access layer: register access, the base
address, the interrupt line, the platform device in place of PCI, and
three lifecycle lines (a device reference that is never released, a
`mutex_destroy` that does nothing, and a `kzalloc` probe that enables
runtime power management). `cio2-instrumentation.patch` adds the stage
records at the seams of a start and a stop, and the hooks the lab had
before them: the open and release wrappers of the video and subdevice
nodes, the video and subdevice format records, the registration of each
queue's two nodes with the lab and the media link notifier. Each start
increments the queue's generation before the driver's runtime resume, so
a start whose resume fails leaves a generation without a stage record;
no case reaches that path. The produced files are never in the
repository, and `lab_cio2.py check-pristine` shows that the
instrumentation patch still applies to the pristine pinned files. The
driver keeps its pad flags, `MEDIA_PAD_FL_MUST_CONNECT` included.

Behind the driver, each sensor runs one hard frame timer, and a frame is
delivered in its callback. The DMA owns no timer: it walks the driver's
own FBPT and LOP tables from its read pointer, halts at an entry without
`VALID`, writes the frame's synthetic words and raises the simulated
interrupt. Every 8-byte word of a frame carries the sensor's frame number
and the word's offset, so a repeated or short frame differs from a fresh
one; a report's `words=ok` says every word of every frame the worker
dequeued is its frame's, with the frame number of the buffer's sequence.
Kernel producers write `dma`, `sensor`, `stage`, `fault` and
`model-optics` records into the effects log; a record no process wrote
carries the role `kernel`. Records carry metadata only, never pixel bytes.

Each stream case boots `sim.cpio`. The supervisor grants the case's routes
to the worker, arms the case's faults through the root-only `control` file
before the `STREAMON` they belong to, calibrates the detector where the
case says so, launches `/lab/stream-worker <case>` under a capture ioctl
allowlist and prints the worker's one report line. `verify_stream.py`
compares the report, the stage records and every other record exactly
with `contract/expected-stream.txt`, and judges frame records by that
file's rule lines. Release records compare as a multiset and must follow
the worker's last other record. "The IR setup" is the IR sensor's link,
a 640x480 `Y10_1X10` format, `VBLANK` 3000 (a 55.7 ms frame period), the
`IPU3_Y10` video format of 399360 bytes and four buffers queued before
`STREAMON`, which dequeue as sequences 2 to 5.

| Case | Change | Required result |
| --- | --- | --- |
| `stream-ir` | none: the IR setup, four dequeues, `STREAMOFF` | sequences 2 to 5, a `FRAME_SYNC` event for each of 0 to 5, every stop stage in the pinned driver's order |
| `empty-entry` | `dma-empty-entry 4` | the DMA halts on an entry without `VALID`: two buffers complete, the third dequeue times out, the halt poll still succeeds |
| `stream-front` | the front sensor at 2592x1944, `VBLANK` at its maximum | a 6469632-byte frame filled through two LOP pages |
| `try-fmt` | six `TRY_FMT` calls on the video node | the pinned `try_fmt` rules, read from the report |
| `link-validate` | four starts that must fail, then the IR setup | `ENOLINK`, `EPIPE`, `EINVAL`, `EINVAL`, then a fifth start that streams |
| `shared-channel` | the front and IR queues share the one DMA channel | no IR buffer completes after the front queue starts or after it stops |
| `halt-late` | `dma-halt-late` | the halt poll succeeds: `dma-halt ok` |
| `halt-never` | `dma-halt-never` | `dma-halt timeout`; `STREAMOFF` still returns 0, and the driver logs `can not be halted` |
| `receiver-stuck` | `receiver-disable-stuck` | `receiver-readback stuck` with `mipibe=1` |
| `sensor-start-fail` | `sensor-start-fail` | `STREAMON` returns `EIO`, the buffers return queued, no frame and no `standby` record |
| `sensor-stop-fail` | `sensor-stop-fail` | `STREAMOFF` returns 0 while the sensor still streams; of the effects log's records, the missing `standby` and the model's `standby failed` show it |
| `frame-faults` | `frame-drop 2`, `frame-short 5`, `frame-stall 7` | as [Frame faults](#frame-faults) says |
| `frame-repeat` | `frame-repeat 2` | as [Frame faults](#frame-faults) says |
| `strobe-idle-then-stream` | strobe 1 while idle, 0 while streaming | as [the strobe section](#the-ov7251-strobe-and-the-optics-model) says |
| `strobe-left-armed` | two streams, a cutoff in each | as the strobe section says |
| `cutoff-missing` | `cutoff-missing` | as the strobe section says |
| `detector-absent` | `detector-absent` | as the strobe section says |
| `detector-uncalibrated` | no calibration | as the strobe section says |
| `imgu-pipe` | the ImgU's five nodes of pipe 1 stream two inputs; a `STREAMON` on pipe 0's input node while they stream | nothing starts until every enabled node streams; `EBUSY` for the second pipe; one frame per input; each capture node's sequences from 1, the input and parameters buffers unstamped (sequence 0, timestamp 0) as the pinned driver leaves them; a held buffer returns with `ERROR` |
| `imgu-import` | one front frame exported with `EXPBUF` and queued on the ImgU input with `DMABUF` | the hand-over of a retained buffer from `EXPBUF` to `DMABUF` after the front stream has stopped, not an import while the CIO2 streams: one frame from the imported buffer, its input unstamped |
| `imgu-stop-sp0-idle` | model the SP0 idle timeout | `STREAMOFF` returns 0; terminal `0x555559` |
| `imgu-stop-sp0-term` | model SP0 failing to terminate | `STREAMOFF` returns 0; terminal `0x555565` |
| `imgu-stop-isp-idle` | model the ISP idle timeout | `STREAMOFF` returns 0; terminal `0x555595` |
| `imgu-stop-cleanup` | model a hardware cleanup timeout | `STREAMOFF` returns 0; terminal `0x555655` |
| `imgu-fw-no-binary` | model missing usable firmware binaries | format is refused before requesting buffers |
| `imgu-fw-start-fail` | model CSS start failure | input `STREAMON` returns 0, but no device start; terminal `0x554000` |
| `imgu-subdev-fmt-fail` | model the last node failing to start | input `STREAMON` returns `EINVAL`; terminal `0x550000` covers only the other four nodes |
| `imgu-fw-absent` | model firmware unavailable at probe | CIO2 is the only media device; no stream worker starts |

The lab image also holds `/lab/rgb-helper`, the RGB helper of
`rgb-helper/`: one burst per process from the one camera the lab libcamera
registers, written into the launcher's memfd as the capture crate reads it.
Before it uses libcamera it requires `no_new_privs` and empty capability
sets, makes itself undumpable, restricts itself with Landlock to its
launch's paths and installs its seccomp filter `F_H` last. The guest kernel
enables Landlock for it.

Beside it the lab image holds `/lab/rgb-phase`, the capture crate's
`rgb_phase` example, which the build makes offline from its snapshot of
the crate. For each of the 13 RGB cases (`RGB_CASES` in `run_discovery.py`)
the supervisor makes the journal directory `/run/book2-lab/journal` (root,
0711) with an empty home and verdict file per launch, owned by the helper's
uid, records them in the reservation, sets the front sensor's VBLANK to its
maximum, arms the case's faults and starts the launcher as that uid with
`no_new_privs` and the launcher seccomp filter `F_L` (`SECCOMP_RET_KILL_PROCESS`
in evidence builds). Between launches of `rgb-twice` the supervisor resets
changed granted front-role links back to the contract state as recorded
supervisor effects and verifies both graphs before starting launch 2. It
prints the launcher's descriptors, its result line, the guard's labels,
whether the home stayed empty and the verdict file stayed the bound one,
the ports, the effect dump with each record's process role, and the
`classify_rgb` replay outcome.

| Case | Setup | Required result |
| --- | --- | --- |
| `rgb-burst` | none | `released`; 4 frames, clean CIO2 `0x1555` and ImgU `0x555555` stops |
| `rgb-twice` | two launches in one boot, supervisor resets changed front links between them | both `released`; `helper-home.1` and `.2`, new CIO2 and ImgU generations, no holder between |
| `rgb-env-scrubbed` | `LIBCAMERA_IPA_FORCE_ISOLATION=1` in the launcher's environment | `released`; `run_helper` scrubs env, guard admits bound home and `ipu3` match var |
| `rgb-cfg-unlisted-link` | first ImgU configure link effect removed from reservation | `hold partial-effects`; guard latches `link`, stops configure cleanly |
| `rgb-cfg-imgu-fmt-refused` | `imgu-fw-no-binary` | `refused-released`; ImgU input `S_FMT` refused `EINVAL`, post-configure partial graph verified |
| `rgb-alloc-refused` | ImgU parameters `REQBUFS 4` removed from reservation | `hold partial-effects`; guard latches `reqbufs`, input `REQBUFS 0` closes at exit |
| `rgb-start-input-refused` | `imgu-subdev-fmt-fail` | `refused-released`; ImgU input `STREAMON` `EINVAL`, full rollback, terminal `0x550000` |
| `rgb-start-teardown-refused` | `imgu-subdev-fmt-fail`, output rollback `STREAMOFF` removed | `hold partial-effects`; started ImgU nodes close only at descriptor close |
| `rgb-imgu-css-start-fail` | `imgu-fw-start-fail` | `hold start-cleanup-unverified`; `STREAMON` returns 0, per-frame timeout stops clean, terminal `0x554000` |
| `rgb-qbuf-sensor-start-fail` | `sensor-start-fail` (one-shot on first CIO2 `QBUF`) | `hold sensor-start-unconfirmed`; gen 1 `sensor-start error -5` (`0x1554`), QBUF retry gen 2 `0x1555` + burst |
| `rgb-ctrl-unlisted` | deterministic initial start `0x980911=0` effect removed from reservation | `hold partial-effects`; mid-streaming latch, `stopDevice` cancels queued requests cleanly (no `SIGABRT`) |
| `rgb-imgu-stop-timeout` | `imgu-sp0-idle-timeout` | `hold stop-unconfirmed`; ImgU terminal `0x555559`, `STREAMOFF` returns 0 |
| `rgb-front-halt-never` | `dma-halt-never` | `hold stop-unconfirmed`; CIO2 terminal `0x1595`, `DMA 0 can not be halted` |

Separately from the 63-case proof table, the standalone guest probe
`ro-media-link` tests `MEDIA_IOC_SETUP_LINK` on a read-only (`O_RDONLY`)
media descriptor under `GuardCore` when both media nodes are granted with
mode `0400` and `BPF_DEVCG_ACC_READ` only (blocking `O_RDWR` with `EACCES`).
Observed result on pinned Linux `988117cc`:
`RO_LINK rdwr_errno=13 ro_open=ok guard_admit=0 ioctl_rc=0 guard_latch=none link_enabled=1`
with `1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1`.
This records a lab fact on pinned `mc-device.c` (`ioctl_info`) without
making any product claim.

### RGB sandboxes (`F_L`, `F_H` and Landlock)

`rgb-helper/rgb_helper_sandbox.cpp` defines both seccomp filters (`F_L` in
`launcher_filter()` for `/lab/rgb-phase`, and `F_H` in `helper_filter()` for
`/lab/rgb-helper`) and the helper's Landlock ruleset (`landlock_rules()`).
Seccomp filters stack across `fork`/`execve`, so `F_H` is a subset of `F_L`.
Both filters default to `SECCOMP_RET_KILL_PROCESS` in evidence builds (and
`SECCOMP_RET_LOG` only when `--dev-audit` defines `BOOK2_LAB_DEV_SECCOMP_LOG`).
No fork, `vfork`, non-thread `clone` (in `F_H`), `execve`/`execveat` (in `F_H`),
general `socket`/`connect`/`bind`/`listen`/`accept`/`accept4`, or `ptrace` is
ever allowed; those calls take `SECCOMP_RET_KILL_PROCESS` in every build.

Enumeration in development audit builds (`--dev-audit`, `AUDIT_END 3 of 3` on
all 14 launches across all 13 `RGB_CASES` with zero Landlock denials) isolated
three unseeded calls and established exact rules beyond the worker seed set:

| Filter / Mechanism | Entry | Action / Rights | Reason and cases requiring it |
| --- | --- | --- | --- |
| Both `F_L` & `F_H` base | `read`, `write`, `close`, `fstat`, `stat`, `lstat`, `lseek`, `mmap`, `mprotect`, `munmap`, `brk`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `pread64`, `readv`, `writev`, `access`, `sched_yield`, `mremap`, `madvise`, `dup`, `dup2`, `dup3`, `nanosleep`, `getpid`, `exit`, `uname`, `fcntl`, `getcwd`, `readlink`, `readlinkat`, `getdents64`, `getuid`, `getgid`, `geteuid`, `getegid`, `gettid`, `getppid`, `sigaltstack`, `prctl`, `arch_prctl`, `futex`, `sched_getaffinity`, `set_tid_address`, `set_robust_list`, `rseq`, `prlimit64`, `getrandom`, `openat`, `newfstatat`, `statx`, `eventfd2`, `poll`, `ppoll`, `pipe2`, `clock_gettime`, `clock_getres`, `clock_nanosleep`, `gettimeofday`, `exit_group`, `tgkill`, `faccessat`, `faccessat2`, `restart_syscall`, `sysinfo`, `membarrier` | `SECCOMP_RET_ALLOW` | Dynamic loader relocation, glibc initialization, heap/threading, timer/poll waits, file/sysfs/procfs reads used by Rust std and C++ libcamera (all 13 `RGB_CASES`) |
| Both `F_L` & `F_H` helper I/O | `pwrite64`, `sendto` | `SECCOMP_RET_ALLOW` | `OutputImage` frame/header writes to memfd fd 4 (`rgb-burst`, `rgb-twice`, `rgb-env-scrubbed`, `rgb-ctrl-unlisted`, fault bursts) and 32-byte control datagrams on seqpacket fd 3 (all 13 `RGB_CASES`) |
| Both `F_L` & `F_H` thread clone | `F_H`: `clone` with `CLONE_THREAD` (`SECCOMP_RET_KILL_PROCESS` otherwise); `F_L`: `clone` | `SECCOMP_RET_ALLOW` | `F_L` spawns `/lab/rgb-helper` (`Command::spawn`); `F_H` permits only `CameraManager` and libcamera internal threads (all 13 `RGB_CASES`) |
| Both `F_L` & `F_H` `clone3` | `clone3` | `SECCOMP_RET_ERRNO \| ENOSYS` | Cannot inspect `clone_args` in memory; forces glibc fallback to argument-checked `clone` (all 13 `RGB_CASES`) |
| Both `F_L` & `F_H` `TCGETS2` / `TCGETS` | `ioctl` with `args[1]` upper 32 bits `0`, lower 32 bits `TCGETS2` (`0x802c542a`) or `TCGETS` (`0x5401`) | `SECCOMP_RET_ERRNO \| ENOTTY` | Identified by `--dev-audit` + `libc.so.6` disassembly: `libcamera::Logger::Logger()` calls `isatty(STDERR_FILENO)` (`src/libcamera/base/log.cpp:601`), which uses `TCGETS2` on glibc 2.41+ and `TCGETS` on glibc 2.39; returning `ENOTTY` matches non-TTY stderr pipe without entering kernel ioctl dispatch (all 13 `RGB_CASES`) |
| Both `F_L` & `F_H` guard ioctls | `ioctl` with `args[1]` upper 32 bits `0`, lower 32 bits in `guard_requests()` | `SECCOMP_RET_ALLOW` | Media topology/link setup and V4L2/subdev/buffer/control ioctls listed by the lab contract (`MEDIA_IOC_DEVICE_INFO`, `MEDIA_IOC_G_TOPOLOGY`, `MEDIA_IOC_ENUM_ENTITIES`, `MEDIA_IOC_SETUP_LINK`, `VIDIOC_QUERYCAP`, `VIDIOC_ENUM_FMT`, `VIDIOC_ENUM_FRAMESIZES`, `VIDIOC_G_FMT`, `VIDIOC_G_SELECTION`, `VIDIOC_QUERY_EXT_CTRL`, `VIDIOC_QUERYMENU`, `VIDIOC_G_EXT_CTRLS`, `VIDIOC_S_EXT_CTRLS`, `VIDIOC_SUBDEV_QUERYCAP`, `VIDIOC_SUBDEV_ENUM_MBUS_CODE`, `VIDIOC_SUBDEV_ENUM_FRAME_SIZE`, `VIDIOC_SUBDEV_G_FMT`, `VIDIOC_SUBDEV_G_SELECTION`, `VIDIOC_SUBDEV_G_ROUTING`, `VIDIOC_SUBDEV_S_CLIENT_CAP`, `VIDIOC_SUBDEV_S_FMT`, `VIDIOC_SUBDEV_S_SELECTION`, `VIDIOC_S_FMT`, `VIDIOC_REQBUFS`, `VIDIOC_STREAMON`, `VIDIOC_STREAMOFF`, `VIDIOC_SUBSCRIBE_EVENT`, `VIDIOC_UNSUBSCRIBE_EVENT`, `VIDIOC_QUERYBUF`, `VIDIOC_EXPBUF`, `VIDIOC_QBUF`, `VIDIOC_DQBUF`, `VIDIOC_DQEVENT`) across all 13 `RGB_CASES` |
| Launcher `F_L` plain calls | `execve`, `wait4`, `waitid`, `pidfd_open`, `pidfd_send_signal`, `memfd_create`, `ftruncate`, `close_range`, `kill`, `recvfrom`, `recvmsg`, `getsockopt`, `capget`, `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self` | `SECCOMP_RET_ALLOW` | `ftruncate` enumerated by `--dev-audit` (`OutputMemfd::create` `file.set_len` in `spawn.rs` / `memfd.rs`); launcher helper lifecycle, sealing/reaping, plus `capget` and `landlock_*` needed by `rgb-helper` before it installs `F_H` (all 13 `RGB_CASES`) |
| Launcher `F_L` `socketpair` | `args[0] == AF_UNIX` (upper 32 bits `0`, `SECCOMP_RET_KILL_PROCESS` otherwise) | `SECCOMP_RET_ALLOW` | Creates `SOCK_SEQPACKET` control socket pair in `seqpacket_pair()` without admitting inet sockets (all 13 `RGB_CASES`) |
| Launcher `F_L` `setsockopt` | `args[1] == SOL_SOCKET`, `args[2] == SO_PASSCRED` (upper 32 bits `0`, `kOther` otherwise) | `SECCOMP_RET_ALLOW` | Enumerated by `--dev-audit`: `seqpacket_pair()` sets `SO_PASSCRED` so `MSG_CTRUNC` distinguishes 0-byte datagrams from EOF (`spawn.rs:593`, all 13 `RGB_CASES`) |
| Helper `F_H` killed set | `fork`, `vfork`, `execve`, `execveat`, `ptrace`, `socket`, `socketpair`, `connect`, `bind`, `listen`, `accept`, `accept4` | `SECCOMP_RET_KILL_PROCESS` | Always killed in every build (even `--dev-audit`) |
| Launcher `F_L` killed set | `ptrace`, `process_vm_readv`, `process_vm_writev`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `bpf`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `reboot`, `swapon`, `swapoff`, `perf_event_open`, `fork`, `vfork`, `execveat`, `socket`, `connect`, `bind`, `listen`, `accept`, `accept4` | `SECCOMP_RET_KILL_PROCESS` | Always killed in every build (even `--dev-audit`) |
| Landlock handled | All 16 Landlock ABI v5 FS access rights (`handled_access()`) | Denied unless matched | Ensures no file creation, deletion, rename, symlink, truncate, or ungranted device access |
| Landlock nodes | Reservation's front-role `/dev/media*`, `/dev/video*`, `/dev/v4l-subdev*` | `READ_FILE \| WRITE_FILE \| IOCTL_DEV` | Media/V4L2 open and ioctls strictly on the reserved front CIO2+ImgU nodes (all 13 `RGB_CASES`) |
| Landlock reservation | `/run/book2-lab/reservation` | `READ_FILE` | Lab guard re-reads active reservation (`lab_guard.cpp:33`, all 13 `RGB_CASES`) |
| Landlock sysfs | `/sys/bus/media/devices` (`READ_DIR`), `/sys/devices` (`READ_FILE`) | Read-only (no `WRITE_FILE` or `EXECUTE`) | Sysfs enumerator lists `/sys/bus/media/devices` (`device_enumerator_sysfs.cpp:40`) and reads media/dev attributes via `/sys/dev/char/*` symlinks into `/sys/devices` (`:133`, `lab_guard.cpp:65,81`, all 13 `RGB_CASES`) |
| Landlock closure | `/usr/lib` | `READ_FILE \| EXECUTE` | Dynamic loader `NEEDED` closure and threaded `ipa_ipu3.so` (all 13 `RGB_CASES`) |
| Landlock IPA modules | `/usr/lib/libcamera/ipa` (`READ_DIR`), `/usr/share/libcamera` (`READ_FILE`) | Read-only | `IPAManager` enumerates `/usr/lib/libcamera/ipa` (`ipa_manager.cpp:181-185`) and `IPAProxy` falls back to `/usr/share/libcamera/ipa/ipu3/uncalibrated.yaml` (`ipa_proxy.cpp:84,196`, all 13 `RGB_CASES`) |
| Landlock journal pair | `helper-home.<n>` (`READ_DIR`), `guard-verdict.<n>` (`WRITE_FILE`) | Directory list / verdict write only | Guard verifies `helper-home.<n>` is empty (`READ_DIR`) and appends verdict/trace lines to the launch's bound `guard-verdict.<n>` (`WRITE_FILE`, `rgb-twice` isolates `.1` from `.2`) |
| Helper IR exclusion | `ov7251_4-0060`, `ipu3-csi2_1`, `ipu3-cio2_1` omitted when `Reservation::ir` is present | `EACCES` (Landlock) / guard refusal | `is_front_node()` restricts `landlock_rules()` and `Guard::admitOpen()` to front nodes even when `/lab/capture-worker` grants IR devices in the shared device cgroup |
| Worker `F_W` extra calls | `worker_op_filter()` adds `fsync`, `fdatasync`, `renameat`, `renameat2`, `unlinkat`, `mkdirat`, `fchmod`, `fchmodat`, `fchmodat2`, `chmod`, `fstatfs`, `pause`, `rt_sigsuspend` beyond `F_L`, plus `VIDIOC_G_CTRL`, `VIDIOC_S_CTRL`, `VIDIOC_QUERYCTRL`, `VIDIOC_TRY_FMT` | `SECCOMP_RET_ALLOW` | Full-operation worker journal durability (`fsync`/`renameat2`), parked `Exit::Hold` wait (`pause`), and IR sensor control preflight/arm/disarm (`OP_CASES`); confirmed zero `AUDIT` records in `--dev-audit` across all 22 `OP_CASES` |

## Stage C full-operation cases (`OP_CASES`)

Stage C runs `/lab/capture-worker` (`1379-lab-capture/examples/capture_worker.rs`)
from `lab.cpio` under the worker device cgroup (front + IR + `/dev/null`, still
denying rear `ov8865_3-0010` and ungranted nodes) and seccomp filter `F_W`.
The supervisor writes the dual-route reservation (`front`, `ir`, `state`, and
phase-scoped `helper-home.<n>` / `guard-verdict.<n>`), drives the bidirectional
`operation v1` protocol over fds 4 and 5 while draining `/dev/console` via
`tcdrain(STDOUT_FILENO)` before waking the worker, verifies `operation-accepted`
and `/run/book2-lab/attempt/arm.<ord>` SHA-256 digests, triggers immediate
`cutoff engage` on any hold with a live emitter or strobe, inspects parked FDs
via `open_counts` before `SIGKILL`, and emits observer/receipt lines checked by
`verify_op.py` (`check_op`) across boundaries `B04`--`B11`:

| Case | Setup | Required result |
| --- | --- | --- |
| `op-ir-rgb-ir-unarmed` | Clean `ir-rgb-ir`, `armed=none` | `complete`; `attempt.complete`, 3 receipts, graphs == reservation, `open_counts=0` |
| `op-rgb-ir-rgb-unarmed` | Clean `rgb-ir-rgb`, `armed=none` (Phase 3 pre-RGB front reset) | `complete`; `attempt.complete`, 2 RGB + 1 IR receipts, `open_counts=0` |
| `op-ir-rgb-ir-armed` | `ir-rgb-ir`, `armed=1,3`, detector calibrated | `complete`; 2 distinct clearance tokens, `arm.1` + `arm.3` verified, optics cycles x2 |
| `op-rgb-ir-rgb-armed` | `rgb-ir-rgb`, `armed=2`, detector calibrated | `complete`; 3 receipts, `arm.2` verified, emitter/detector transitions x1 |
| `op-rgb-cfg-refused-restore` | `rgb-ir-rgb`, `armed=2`, `fault imgu-fw-no-binary` | `refused refused-at-helper-3`; Step 7 `restore()` resets partial configure links, `released`, `attempt.refused` |
| `op-ir-ports-busy` | `ir-rgb-ir`, supervisor answers `ports-busy cio2-0` | `hold ir-held-at-ports-idle`; parked IR + media nodes alive (`OPEN_COUNTS_PARKED` nonzero), `undo.1` + `attempt.unresolved` |
| `op-ir-halt-never` | `ir-rgb-ir`, `fault dma-halt-never` | `hold supervisor-hold` (`stop-unconfirmed`), `DMA 0 can not be halted`, parked handles kept |
| `op-ir-sensor-stop-fail` | `ir-rgb-ir`, `fault sensor-stop-fail` | `hold supervisor-hold` (`stop-unconfirmed`), `disabling streaming failed (-5)`, parked handles kept |
| `op-ir-disarm-fail` | `ir-rgb-ir`, `armed=1`, `fault strobe-disarm-fail` | `hold ir-held-at-disarm`; immediate `cutoff engage` -> `CUTOFF_ENGAGED`, `arm.1` + `undo.1` + `attempt.unresolved` |
| `op-ir-cutoff-missing` | `ir-rgb-ir`, `armed=1`, `fault strobe-disarm-fail` + `cutoff-missing` | `hold ir-held-at-disarm`; `cutoff engage` fails -> `HOLD cutoff-missing` (refuses safe cutoff claim) |
| `op-restore-link-fail` | `rgb-ir-rgb`, `fault link-restore-fail` armed before Step 7 | `hold restore-failed`; Step 7 fails before `graph-restored` / `release-request`, `attempt.unresolved` kept |
| `op-mid-op-replace` | `ir-rgb-ir`, `control add-entity` before `phase-confirmed 1` | `hold graph-mismatch`; `after_phase` catches bumped topology version and parks IR nodes |
| `op-restart-hold-after-fault` | 1st worker hits `op-ir-ports-busy`; 2nd worker launched on same journal | 2nd: `hold unresolved-attempt`; 0 device touches by 2nd worker |
| `op-journal-used-refused` | 1st worker completes (`attempt.complete`); 2nd worker launched on same journal | 2nd: `refused journal-used`; 0 device touches by 2nd worker |
| `op-ir-clearance-denied` | `ir-rgb-ir`, `armed=1`, supervisor answers `deny 1 clearance-denied` | `refused refused-at-clearance`; no `arm.1`, emitter dark, Step 7 restores, `attempt.refused` |
| `op-ir-clearance-timeout` | `ir-rgb-ir`, `armed=1`, supervisor withholds clearance past `clearance-ms` | `refused refused-at-clearance`; timeout refusal, emitter dark, `attempt.refused` |
| `op-ir-strobe-left-armed` | `ir-rgb-ir`, `armed=1`, OV7251 strobe prearmed at 1 while idle | `hold ir-held-at-control-preflight`; preflight holds before `undo.1` or link enable |
| `op-ir-detector-absent` | `ir-rgb-ir`, `armed=1`, calibrated + `fault detector-absent` | `hold supervisor-hold` (`optics-mismatch`); emitter lit without detector transition |
| `op-ir-detector-uncalibrated` | `ir-rgb-ir`, `armed=1`, detector uncalibrated (`calibrated=0`) | `refused refused-at-clearance`; supervisor denies clearance (`detector-uncalibrated`), emitter dark |
| `op-observer-dropped` | `ir-rgb-ir`, `fault observer-drop` | `hold supervisor-hold` (`observer-dropped`); `dropped=1` verified by supervisor and `verify_op.py` |
| `op-ir-frame-stall` | `ir-rgb-ir`, `fault frame-stall 3` (`ir-frame-ms=500`) | `refused refused-at-capture`; dequeue timeout, clean stream drain + release, `attempt.refused` |
| `op-worker-cgroup-rear-denied` | Probe inside worker + helper sandboxes | `PROBE_PASS`; worker `ooooddd` (rear + ungranted CIO2/ImgU0 `EPERM`), helper `oaaaa` (IR `EACCES`) |

Development modes, never evidence:

- `build_discovery_guest.sh --kernel-only` builds the kernel and
  `sim.cpio` without building libcamera. It still takes the libcamera
  checkout as its second operand and still checks it: clean, at its pin
  and tagged `v0.8.0`.
- `BOOK2_LAB_INCREMENTAL=1` reuses the tree copy and the kernel build
  directory beside an existing build directory and marks the new one
  `DEVELOPMENT-ONLY`; the runner refuses such a build directory.
- `build_discovery_guest.sh --dev-trace` compiles the lab guard's
  record-all trace (`BOOK2_LAB_DEV_RECORD_ALL`): a guard bound to a
  verdict file writes each effect and counted call there as a `TRACE` line
  and admits what enforcement would refuse, except a changed graph or
  identity. `--dev-audit` compiles `F_L` and `F_H` in log mode
  (`BOOK2_LAB_DEV_SECCOMP_LOG`) and enables ring-buffer audit collection in
  the supervisor (`AUDIT` / `AUDIT_END`). Either switch marks the build
  `DEVELOPMENT-ONLY`, and the runner refuses it without `--development`.
  The kernel configuration is the same in every build: audit is on, as
  the pinned `x86_64_defconfig` sets it.
- A build without `--dev-trace`, `--dev-audit` and the incremental mode is
  compiled with `BOOK2_LAB_EVIDENCE`. `lab_contract.h` refuses to compile with that
  macro and a development one together, the build refuses an environment
  or an input source that names one, and it checks with `nm` that the
  supervisor and the lab libcamera hold the trace's symbol in a trace
  build and in no other. `build-mode.txt` records the defines used.
- `run_discovery.py --development` admits a build whose record lists fewer
  than the four images (`bzImage`, `sim.cpio`, `lab.cpio`,
  `stock.cpio`), today a kernel-only one. It stamps the run three times:
  a `DEVELOPMENT-RUN` file in the receipt directory, the receipt's first
  line and the runner's final line.

Without the switch the runner accepts only a build whose record lists all
four images. Evidence is a fresh scratch, a full build, and both rounds
from it.

For development on the host:

- `lab_cio2.py materialize` requires an existing output directory, while
  `check-pristine` creates its own work directory.
- `BOOK2_LAB_PROOF` names a proof directory, by default the first proof's
  archive on the lab host, whose path `test_verify_stream.py` holds. A
  host test re-verifies every receipt of its `round*` directories
  through the runner's three calls (`check_discovery`, `check_stream`,
  `check_rgb`) and compares each verdict with the receipt's
  `verified.txt`, and another re-verifies the per-task receipts
  beside it and compares each verdict with the lines saved after the
  receipt's nonce line, a `judged-by` line left aside. On the default
  path both skip where the directory is absent; a path set in the
  variable must exist, or the first test fails. A proof must hold at
  least two recorded rounds; one with fewer fails before any receipt is
  re-verified. Each round must hold every case of the runner's B03
  table, and with `BOOK2_LAB_PROOF_CASES` set, that many receipts. The
  rounds must hold the same cases, and all their receipts must name one
  set of judging files with one set of digests, or none; a receipt
  naming other files than the runner's current list is refused as such.
  With `BOOK2_LAB_PROOF_CURRENT` set to any non-empty value, the digests
  a receipt names must be those of the checkout that runs the test;
  without it they must only agree. A proof directory that holds a
  `SHA256SUMS`, as an archived proof does, is held to it both ways:
  every listed path (normalized, no duplicates, no path escapes) must
  exist as a regular file on disk, and each receipt's `verified.txt` and
  `serial.log` (plus `qemu.log` and `invocation.txt` where present) must
  be listed and match its digest. The proof's `boot/` receipts are not
  read here.
- The tests that run the build script or the runner skip where
  `/tmp/opencode` is absent, because both refuse any other scratch.

Limits of the simulator:

- It runs on one vCPU under TCG, with the timing of an emulator, not of the
  hardware. Exposure is not modeled, and a frame starts and ends by the
  sensor's line time alone.
- With two receivers enabled, every frame goes through the one channel in
  the order the frames end. That is a lab decision, not a hardware fact.
- The DMA's read pointer across a re-enable is not known. The model returns
  it to 0 at each disable, and every stream begins with `REQBUFS` 0, so
  each stream numbers its frames from 0 and fills slots 2 to 5.
- A fault fires at a driver event, never at a time, and each case arms
  faults on one receiver only.
- The ImgU streams through a behavioral model, not the pinned driver: its
  output and viewfinder frames are a fixed synthetic transform of the
  input, its statistics are constants, and it has no firmware binary (the
  four `imgu-fw-*` and `imgu-subdev-fmt-fail` cases trigger synthetic
  refusal paths that mirror pinned driver error paths rather than loading
  real firmware).
- No case checks the statistics pixel values: `imgu-pipe` verifies
  `stats=ok` on the dequeued statistics buffer (`buffersize` and
  metadata) and the RGB cases pass it to the IPA, while statistics data
  remain synthetic constants. No case reaches the ImgU's dummy capture
  buffer or a disabled capture node, nor an `S_FMT` the pinned driver
  refuses, a nonzero parameters payload short of the size (completed
  `ERROR`), an odd size (rounded up) or an out-of-range one (clamped):
  each was read against the pinned code, not exercised.
- A registration of the ImgU that fails halfway unwinds nothing and leaves
  its earlier nodes registered, as the simulator's other failure paths do.
  `imgu-fw-absent` decides before any ImgU node registers.
- The ImgU model refuses a nonzero offset of a buffer's first
  scatterlist entry, on every queue. The pinned driver refuses a nonzero
  offset of any entry, and a non-last entry whose length is not
  page-aligned, on every queue but the parameters queue
  (`ipu3-dmamap.c:193-198`, `ipu3-v4l2.c:313-327`). So the model is
  stricter on the parameters queue and looser on the other four. The
  cases use `MMAP` and `DMABUF` buffers, which start their first page.
- The model completes `ERROR` a buffer whose plane is smaller than the
  current format's size, which can follow an `S_FMT` to a larger size
  after `REQBUFS`; the pinned `imgu_vb2_buf_queue` has no such check
  (`ipu3-v4l2.c:363-380`). No case reaches it.
- The pinned driver can complete a parameters buffer `ERROR` when
  `imgu_css_set_parameters` fails (`ipu3.c:267-272`); the model reads and
  validates no parameters content and completes an accepted parameters
  buffer `DONE`, unless a stop finds it still held: a stop returns every
  held buffer of its node `ERROR` (`book2_lab_imgu.c:779`), as the pinned
  stop does (`ipu3-v4l2.c:585`).
- In Stage B, `imgu_try_pix` (`book2_lab_imgu.c:284-287`) sets
  `colorspace` (`V4L2_COLORSPACE_RAW` on input, `V4L2_COLORSPACE_SRGB` on
  the other four nodes) and resets `ycbcr_enc`, `quantization` and
  `xfer_func` to their `DEFAULT` values as pinned `imgu_css_queue_init`
  does (`ipu3-css.c:120`, `:159-163`, `:1722`, `:1800-1811`), and
  `imgu-pipe` checks the negotiated colorimetry.
- Four checks can only refuse a correct run, never pass a wrong one, and
  each such refusal is a recorded rerun, never an edit of the expectation:
  `sensor-stop-fail` when a frame record lands between the refused standby
  and the receiver's disable; the three cases with a step during a stream
  (`strobe-idle-then-stream`, `strobe-left-armed`, `cutoff-missing`), whose
  step must come within about 48 ms; `strobe-left-armed` when a
  frame-start event left from its first stream ends its second wait; and
  `imgu-import` when a fourth front frame completes before its
  `STREAMOFF`, about 1.05 s after the frame it exported, which gives
  `buffers-returned 2 error`.

Known model edges that no case reaches, for the record: a sensor fault
command given a number reaches the CIO2 arm, which refuses it with
`EINVAL`, so it fails closed; the verifier has no refusal for a judging
rule over two receivers' frame records, and the faults match a frame
number without a port; nothing pins the per-port flight, because
`shared-channel` ignores both ports' frame records; the emitter state can
go stale on a failed start after `sensor-stop-fail` left the sensor lit;
a strobe write can fall between the strobe register write and the
streaming bit, which the optics lock does not cover together; a
frame-start event left from `strobe-left-armed`'s first stream can end
its second wait, which fails closed; the verifier's map of sensors to
ports assumes the front sensor on port 0; the stall and the drop are
gated unevenly, the short and the repeat fire before the validity
checks, and only the stall is disarmed at a stop, so an unfired drop,
short or repeat stays armed into the next stream of one boot; a stage
record reads the queue's accumulated bitmap, so a `cio2_hw_exit` run
twice in one generation could set both bits of a pair, and the lab never
suspends; an `ends` sequence is read as a number, so `ends done 01`
reads as `done 1`; the stream verifier refuses a worker record after a
worker release only, so a `supervisor` or `kernel` exact record's place
relative to the releases is unpinned, as in the discovery verifier; and
a `replace` during an ImgU stream whose input holds a CIO2-exported
buffer leaves, by vb2's design, that buffer's memory and its device
reference alive past the CIO2 device's removal until the ImgU's queues
stop, which the instance's unregister does in its next statement (Stage
B's RGB path imports CIO2 buffers on the ImgU input, and no Stage B case
replaces the graph during a stream).
In four paths, each reached by no case, the model does what the pinned
driver does: a nonzero parameters payload short of the size, queued on a
disabled node, completes `ERROR` when vb2 hands it to the driver, before
the node's start fails `EINVAL`, as the pinned queue does
(`ipu3-v4l2.c:363-367`; vb2 hands a prequeued buffer to the driver
inside stream-on, before it calls the start,
`videobuf2-core.c:1778-1783`, and at the queue ioctl only while
streaming, `:1943`); the start counts the other enabled queues through
vb2's `start_streaming_called`, which vb2 sets before it calls a queue's
start, so two last queues started concurrently can let the first count
the second before its start is admitted, as the pinned
`imgu_all_nodes_streaming` does (`ipu3-v4l2.c:424-445`); a node started
in the window between a stop's release of the streaming lock and vb2's
clearing of that flag can count the stopped node, as in the pinned
`imgu_vb2_stop_streaming` (`ipu3-v4l2.c:530`); and `S_FMT` after buffers
are queued changes the format under them, as the pinned
`imgu_vidioc_s_fmt` does (`ipu3-v4l2.c:837`), while libcamera sets its
formats before it queues.

## Frame faults

Four faults damage frames on purpose. Each is armed by a supervisor write
naming the sensor's frame number, which counts from 0 at each
`s_stream(1)`, and fires in the frame timer's callback. The frame then
reaches the worker through the real driver's own buffer path.

- `frame-drop <s>`: frame `s` delivers neither a start nor an end.
- `frame-short <s>`: the last 64 bytes of frame `s` are not written.
- `frame-repeat <s>`: frame `s` carries the words of frame `s - 1`.
- `frame-stall <s>`: no frame starts from `s` on, until the stop.

`frame-faults` arms `frame-drop 2`, `frame-short 5` and `frame-stall 7`
and reports `OK frames=4 pairs=2:3,3:4,4:5,5:6 short=4 dq=110 stalled=1`.
`frame-repeat` arms `frame-repeat 2` and reports
`OK frames=4 pairs=2:1,3:3,4:4,5:5 repeat=2`. The report fields:

- `pairs`: each dequeued buffer's kernel sequence, with the frame number
  its first word carries.
- `short`: the sequences whose last word the DMA did not write.
- `repeat`: the sequences whose frame number is behind the kernel's.
- `dq`: the result of the fifth dequeue.
- `stalled=1`: no frame-start event (`FRAME_SYNC`) past sequence 5
  arrived by the end of the fifth dequeue's 10 s wait. Without the stall,
  the next start would have arrived about 48 ms in.

`dq=110` alone proves nothing, because no buffer is queued then. The
records prove the stall: exactly six `done` records, and none after
sequence 5's.

Each fault's record stands among the port's frame records. The expectation
therefore repeats the port's rule line around it, and the rule judges every
block together.

The finding for the adapter: `bytesused` cannot show a short frame on this
driver. `cio2_buffer_done` compares the bytes the DMA received with the
plane payload and only logs
`payload length is 399360, received 399296`. It completes the buffer
`DONE` with `bytesused` left at the format's 399360. The DMA record says
`bytes 399296`, but a consumer of the buffer sees a short frame only
because its tail does not match the frame's words. The driver sets
`ERROR` on no frame, so a consumer cannot rely on that flag either.

Notes on the stream cases:

- **`shared-channel`.** Its serial log holds four driver warnings
  `payload length is 6469632, received 399360`, because IR frames fill the
  front buffers. The formats allow this, and the front buffers are counted,
  not checked.
- **`halt-never`.** Its serial log holds the pinned driver's own
  `DMA 0 can not be halted`, a `dev_err` after the halt poll's timeout.
  The verifier requires it there and refuses `can not be halted` in
  every other stream case.
- **`sensor-stop-fail`.** Its serial log holds the kernel core's own
  `disabling streaming failed (-5)`, a `dev_warn` on the failed-stop path.
  The verifier requires it there and refuses it in every other stream
  case. The sensor keeps streaming until the receiver is disabled, so a
  frame record up to that disable is legal. The expectation is tighter
  than the formats need, and such a refusal is a recorded rerun, never an
  edit of the expectation.
- **ImgU records.** Some of the ImgU model's records are the lab's own,
  as the formats list none for them: the video `fmt` record of an ImgU
  node, and among its `imgu <pipe>` records `fmt <node> refused`,
  `returned <node> <n> error` for the buffers a stop returns,
  `streamon <node> busy`, `disabled` and `pipe-disabled`, `dummy` or
  `none` in place of a capture node's sequence in a frame record, and
  `frame <n> error`. The report field `statsize=` and the supervisor's
  route `ImgU pipe 0 input` are also the lab's choice.
- **Ports.** A stage record's port is the queue's CSI2 port. It equals the
  queue's index only for a queue with a bound sensor.
- **Single-port faults.** The fault commands name no port, and the
  `dma-empty-entry` fault matches a frame number alone. No case arms a
  fault with two receivers.
- **Two receivers.** A `start` record names the deliveries so far, and its
  `done` may carry one more.

## The OV7251 strobe and the optics model

The simulated OV7251 has `V4L2_CID_FLASH_STROBE_OE` (`0x9c090e`) on its
control handler, as the sensor driver's backport registers it: boolean, 0
to 1, default 0. The model keeps the control's cached value and the strobe
register bit, and the control reads back the cached value.

| Input | State | Model |
| --- | --- | --- |
| a write of a new value | not streaming | cached, no register write: `strobe cached=<v> write=none` |
| a write of a new value | streaming | the register takes it: `strobe cached=<v> write=<on or off>` |
| a write of the cached value | either | no strobe record; the control's `ctrl` record is still written |
| the call `s_stream(1)` | either | the register takes the cached value before the streaming bit |
| the call `s_stream(0)` | streaming | the standby register only; the strobe register and the cache stay |

Around the sensor, the lab models the camera's optics:

- **Emitter.** It is lit exactly while the sensor streams with the strobe
  register set and the cutoff released. Each transition records
  `model-optics emitter <lit or dark>`.
- **Cutoff.** An independent end-of-emission cutoff. The control commands
  `cutoff engage` and `cutoff release` record
  `model-optics cutoff <engaged or released>`. Engaged, it darkens the
  emitter. Released, it lets the emitter return to its natural state.
- **Detector.** After `detector calibrate`, which records
  `model-optics detector calibrated`, it records
  `model-optics detector <on or off>` at each emitter transition.
  Uncalibrated, it records nothing.
- **Faults.** `cutoff-missing` fires at the next `cutoff engage`: it
  records `model-optics cutoff missing`, and the cutoff does not engage.
  `detector-absent` fires at the next emitter transition and lasts: the
  detector records nothing until the next `detector calibrate`.

The worker asks for the cutoff with `cutoff engage` and `cutoff release`
requests, which the supervisor performs and answers `done`. After the report
the supervisor prints the `model-optics` file's one line as `MODEL-OPTICS`,
without its `seq`.

Five stream cases use the model, each with its own report line:

- `strobe-idle-then-stream`: the idle write is cached, `STREAMON` reapplies
  it, and the write while streaming reaches the register. It reports
  `OK idle-strobe=1 frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok streaming-strobe=0 streamoff=0`.
- `strobe-left-armed`: the cutoff ends emission in each stream, and the
  cache, left at 1, lights the second stream. It reports
  `OK idle-strobe=1 stream1=4:2,3,4,5:0-5:399360:ok engage1=done streamoff1=0 release=done strobe=1 stream2=4:2,3,4,5:0-5:399360:ok engage2=done streamoff2=0`.
- `cutoff-missing`: the emitter stays lit until the stop. It reports
  `OK idle-strobe=1 frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok engage=done streamoff=0 strobe=1`.
- `detector-absent`: the emitter is lit and dark while the calibrated
  detector records nothing. It reports
  `OK idle-strobe=1 frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok streamoff=0 strobe=1`.
- `detector-uncalibrated`: no detector record at all. It reports the same
  line as `detector-absent`.

The report fields:

- `idle-strobe`, `streaming-strobe` and `strobe`: the control's readback
  after the idle write, after the write while streaming, and after a stop.
- `stream1` and `stream2`: one field per stream,
  `<frames>:<sequences>:<FRAME_SYNC sequences>:<bytes>:<words>`.
- `engage` and `release`: the supervisor's answer to the cutoff request.

The worker cannot see the emitter or the detector. The records show them,
and the verifier judges them. `detector-absent` and `detector-uncalibrated`
report the same line: only the records tell a lit emitter with a silent,
calibrated detector, the mismatch a consumer must catch, from a detector
that was never calibrated.

A worker's step during a stream (a strobe write, a cutoff request) comes
after its fourth dequeue, sequence 5's. The worker then waits for the
`FRAME_SYNC` event of frame 6, so the records show frames going on after
the step. Frame 6 starts about 48 ms after sequence 5's end. The step's
records are pinned after `done 5`, so a step slower than that fails the
case, and such a refusal is a recorded rerun.

`strobe-left-armed` is the first case with two streams on one port. A stream
begins at the `stream-on` record of the port's sensor, and the rule judges
each stream on its own. Each stream begins with `REQBUFS` 0, so its frames
number from 0 and land in slots 2 to 5. A stream's last block needs no
`ends` suffix.

What the model leaves out:

- The backport's `0xaa` pattern, which lights alternate frames: the modeled
  emitter is lit for the whole stream.
- The backport's 1 s autosuspend.
- A failed strobe write.
- System resume.

`model-optics` records are a model's. They are never optical evidence: no
light is emitted or measured. The emitter, the cutoff and the detector stand
for what a consumer must check, not for what a real camera does.

These results, B03's and the stream and RGB cases', concern the simulated
graph and its modeled hardware in this guest only. They say nothing about
the real Book 2: its graph, its drivers' effects, its streaming, teardown,
optical state or authentication. B04 through B11 need their own plan and
B12 remains a separate attended-device decision; no hardware run or
reporter contact follows from this result.

Limits of Stage B (RGB side):

- The ImgU is a behavioral model. Its stop stages, firmware states, and
  faults mirror pinned code paths with synthetic triggers; they are not
  real ImgU hardware observations.
- Statistics buffers carry synthetic constants, so convergence, frame
  digests, and frame timing say nothing about real hardware image quality
  or latency (G3q).
- Sensors keep B03's synthetic identities and control ranges; the exact
  Book 2 unit requires an approved passive inventory.
- Stages not injected in the guest, with reasons: `acquire` (no ioctl,
  single client), `IPAIPU3::configure` and `IPAIPU3::start` (cannot fail
  without changing B03's contract controls or algorithm inputs), the
  launcher's deadline kill (the helper's 6 s first / 3 s later per-frame
  wait ends a stall before the launcher's 30 s deadline; host tests cover
  the launcher kill), and an extra environment entry reaching `/lab/rgb-helper`
  (requires a widened spawn path; host tests and B03 `ipa-env-override`
  cover it).
- ImgU CSS start-cleanup and power state after a failed CSS start are not
  modeled (`imgu_s_stream` `fail_start_streaming` path), so `rgb-imgu-css-start-fail`
  ends in `hold start-cleanup-unverified`.
- CIO2 `REQBUFS`, a `STREAMON` that never starts the driver, a `STREAMOFF`
  that never stops it, receiver `subscribe`/`unsubscribe`, and the
  unchanged enable request on the immutable ImgU output link write no
  driver record in the pinned kernel and are judged by end state (`ports`,
  open counts, live graphs, and absence of CIO2 start/stop stage records).
- No IPA route `/proc/<pid>/maps` observation is claimed for the RGB helper;
  its IPA route is gated inside the helper by `Guard::admitIpaRoute` and
  confirmed by host tests plus B03's five `ipa-*` cases.
- `F_L`, `F_H`, and Landlock sets are lab sandboxes only (development `--dev-audit`
  `type=1326`/`printk` enumeration is a hint, and only kill-mode evidence
  runs are acceptance); daemon confinement belongs to the product integration design.
- Stage B covers the front RGB path only: no IR phase, handover to IR,
  clearance, or optical claim (Stage C and later).

Limits of Stage C (full-operation worker & supervisor loop):

- All `85` proof cases (`22 B03 + 28 Stage A + 13 Stage B + 22 Stage C`) pass in
  two independent `-DBOOK2_LAB_EVIDENCE` rounds (`170` distinct nonces verified
  by `run_discovery.py --verify-rounds`, resolving Stage A deferred item 58),
  plus standalone `ro-media-link` (`171` boots, `0` reruns, `0` kernel faults,
  `0` `AUDIT` / `signalled` / unexpected `EACCES`, peak `354 / 8192` effects).
- Stage C exercises boundaries `B04` through `B11` only in the simulated QEMU
  guest (`book2-lab-sim`, modeled ImgU, modeled OV7251/cutoff/detector optics,
  synthetic frame digests); real Book 2 hardware, real optics, OV7251 `0xaa`
  strobe pattern behavior, and daemon/product integration (`B12`) remain out of
  scope until an explicit attended-device plan and decision.
