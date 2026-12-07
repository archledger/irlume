import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

import run_discovery as rd
from test_verify_stream import stream_ir


NONCE = "0123456789abcdef0123456789abcdef"
BOOT_INPUTS = ("guest/cgroup_device.c", "guest/lab.h")
LINUX = Path(os.environ.get("IRLUME_LAB_LINUX", "/tmp/opencode/irlume-r1-kernel"))
HAVE_LINUX = (LINUX / "drivers/media/pci/intel/ipu3/ipu3-cio2.c").is_file()
SIM_DIR = "drivers/media/test-drivers/book2-lab-sim"
SCRATCH = Path("/tmp/opencode")


def uapi_flags() -> tuple[str, ...]:
    root = os.environ.get("BOOK2_LAB_UAPI")
    if not root:
        return ()
    inc = Path(root) / "include"
    if not inc.is_dir():
        raise ValueError(f"BOOK2_LAB_UAPI names {root}, which lacks include/")
    return ("-isystem", str(inc))


def lab_scratch(test) -> Path:
    """A private directory under SCRATCH, removed after TEST. Where SCRATCH is absent TEST skips: the build
    script and the runner refuse any other scratch by the plan's rule, so no other directory can stand in."""
    if not SCRATCH.is_dir():
        test.skipTest(f"no {SCRATCH}: the build script and the runner refuse any scratch outside it, "
                      "by the plan's rule")
    temp = tempfile.TemporaryDirectory(dir=SCRATCH)
    test.addCleanup(temp.cleanup)
    return Path(temp.name).resolve()

# The work-tree form of git reports the real contents of the lab directory, as git would.
FAKE_GIT = """#!/bin/sh
case "$1" in
--git-dir=*)
    tree=${2#--work-tree=}
    echo ' M drivers/media/test-drivers/Kconfig'
    echo ' M drivers/media/test-drivers/Makefile'
    [ "$*" = "$1 $2 status --porcelain --untracked-files=all --ignored=traditional" ] || exit 1
    # The kernel's .gitignore covers *.patch: git lists those last, as ignored.
    (cd "$tree" && find drivers/media/test-drivers/book2-lab-sim -type f ! -name '*.patch' | LC_ALL=C sort | sed 's/^/?? /')
    [ -z "$FAKE_EXTRA_UNTRACKED" ] || echo "?? $FAKE_EXTRA_UNTRACKED"
    (cd "$tree" && find drivers/media/test-drivers/book2-lab-sim -type f -name '*.patch' | LC_ALL=C sort | sed 's/^/!! /')
    exit 0;;
-C) ;;
*) exit 1;;
esac
case "$3" in
rev-parse) [ "$2" = '@LINUX@' ] && echo 988117cc1bb17338c586a4e21ade88b5397eac33 || echo df8e348d64b4932a0676256ed24f0da3ee9438bc;;
status) ;;
describe) echo v0.8.0;;
*) exit 1;;
esac
"""

# Records each target with whether the lab driver is already materialized in the tree.
FAKE_MAKE = """#!/bin/sh
src= kbuild= hdr= target=
for a in "$@"; do
    case "$a" in
    O=*) kbuild=${a#O=};;
    INSTALL_HDR_PATH=*) hdr=${a#INSTALL_HDR_PATH=};;
    -C|ARCH=*|-j*) ;;
    *) [ -n "$src" ] || { [ -d "$a" ] && src=$a && continue; }; target=$a;;
    esac
done
c="$src/drivers/media/test-drivers/book2-lab-sim/ipu3-cio2.c"
if [ -f "$c" ]; then state="materialized $(sha256sum "$c" | cut -d' ' -f1)"; else state=absent; fi
echo "$target $state" >>"$FAKE_MAKE_LOG"
case "$target" in
x86_64_defconfig) : >"$kbuild/.config";;
bzImage) mkdir -p "$kbuild/arch/x86/boot" && echo kernel >"$kbuild/arch/x86/boot/bzImage";;
headers_install)
    if [ -n "${BOOK2_LAB_UAPI:-}" ] && [ -d "$BOOK2_LAB_UAPI/include" ]; then
        rm -rf "$hdr/include" && mkdir -p "$hdr" && ln -s "$BOOK2_LAB_UAPI/include" "$hdr/include"
    else
        mkdir -p "$hdr/include"
    fi;;
esac
"""

FAKE_MERGE = """#!/bin/sh
# merge_config.sh -m -O DIR BASE FRAGMENT
cat "$5" >>"$4"
"""


# A fake pgrep that answers only the guard's own query, so a query that can never match fails the guard tests.
def fake_pgrep(status: int, pid: str = "") -> str:
    found = f"echo {pid}\n" if pid else ""
    return (f"#!/bin/sh\n[ \"$#\" = 2 ] && [ \"$1\" = -f ] && [ \"$2\" = '{rd.PGREP_PATTERN}' ] || exit 1\n"
            f"{found}exit {status}\n")


def fake_tools(root: Path, linux: Path, pgrep_pid: str = "") -> Path:
    tools = root / "bin"
    tools.mkdir(exist_ok=True)
    pgrep = fake_pgrep(0, pgrep_pid) if pgrep_pid else "#!/bin/sh\nexit 1\n"
    for name, text in (("git", FAKE_GIT.replace("@LINUX@", str(linux))), ("bc", "#!/bin/sh\n"),
                       ("make", FAKE_MAKE), ("pgrep", pgrep)):
        (tools / name).write_text(text)
        (tools / name).chmod(0o700)
    return tools


def run_build(root: Path, linux: Path, libcamera: Path, out: Path, *options: str, env=None, pgrep_pid: str = "",
              timeout: int = 20, lab: Path = rd.HERE) -> subprocess.CompletedProcess:
    """Run the build script of LAB with fake git, make, bc and pgrep; git reports clean pinned checkouts."""
    tools = fake_tools(root, linux, pgrep_pid)
    return subprocess.run(
        ("/usr/bin/bash", str(lab / "build_discovery_guest.sh"), *options, str(linux), str(libcamera), str(out)),
        text=True, capture_output=True, timeout=timeout,
        env={**os.environ, "PATH": f"{tools}:/usr/bin", "FAKE_MAKE_LOG": str(root / "make.log"), **(env or {})})


def fake_linux(root: Path, linux_name: str = "linux") -> Path:
    """A tree with the files the build reads from the pinned checkout: the two driver files,
    the test-driver Kconfig and Makefile, merge_config.sh, gen_init_cpio.c and a git index."""
    linux = root / linux_name
    for rel in ("drivers/media/pci/intel/ipu3/ipu3-cio2.c", "drivers/media/pci/intel/ipu3/ipu3-cio2.h",
                "drivers/media/test-drivers/Kconfig", "drivers/media/test-drivers/Makefile", "usr/gen_init_cpio.c"):
        (linux / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(LINUX / rel, linux / rel)
    (linux / "scripts/kconfig").mkdir(parents=True)
    (linux / "scripts/kconfig/merge_config.sh").write_text(FAKE_MERGE)
    (linux / ".git").mkdir()
    (linux / ".git/index").write_bytes(b"")
    return linux


def sim_files() -> list[str]:
    return sorted(p.name for p in (rd.HERE / "kernel" / "book2-lab-sim").iterdir() if p.is_file())


def serial(case, events, effects=(), topology=(), nonce=NONCE, dropped=0, count=None):
    events = tuple(e.replace("{ipa}", "0" * 64) for e in events)
    prefix = f"{rd.PROTOCOL} {nonce} "
    lines = ["[    0.000000] Linux version 7.3.5 (guest)"]
    lines += [prefix + event for event in events]
    lines += [prefix + "TOPOLOGY " + record for record in topology]
    lines += [prefix + f"EFFECT {seq} {effect}" for seq, effect in effects]
    total = len(effects) if count is None else count
    lines.append(prefix + f"EFFECTS_END {total} dropped={dropped}")
    return "\n".join(lines) + "\n"


def sim_controls(**overrides):
    effects = [(i + 1, effect) for i, effect in enumerate(rd.expected_effects("sim-controls"))]
    args = {"case": "sim-controls", "events": rd.CASES["sim-controls"].events, "effects": effects}
    args.update(overrides)
    return serial(**args)


def numbered(records):
    return [(i + 1, e) for i, e in enumerate(records)]


def stock(**overrides):
    args = {"case": "stock-baseline", "events": rd.CASES["stock-baseline"].events,
            "effects": numbered(rd.expected_effects("stock-baseline"))}
    args.update(overrides)
    return serial(**args)


class VerifierTests(unittest.TestCase):
    def test_valid_sim_controls_receipt_passes(self):
        receipt = rd.check_discovery(sim_controls(), NONCE, "sim-controls", 0)
        self.assertEqual(receipt.events, rd.CASES["sim-controls"].events)
        self.assertEqual(receipt.effects, rd.expected_effects("sim-controls"))

    def test_zero_exit_without_receipt_fails(self):
        for text in ("", "BOOK2 boot finished\n", serial("sim-controls", ())):
            with self.assertRaises(ValueError):
                rd.check_discovery(text, NONCE, "sim-controls", 0)
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls(), NONCE, "sim-controls", 1)
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls(nonce="f" * 32), NONCE, "sim-controls", 0)

    def test_kernel_warning_kasan_or_lockdep_fails(self):
        for report in (
            "WARNING: CPU: 0 PID: 1 at drivers/media/mc/mc-entity.c:181 x+0x1/0x2",
            "BUG: KASAN: slab-use-after-free in sim_open+0x10/0x20",
            "WARNING: possible circular locking dependency detected",
            "Kernel panic - not syncing: panic_on_warn set ...",
            "Oops: general protection fault, probably for non-canonical address",
        ):
            with self.assertRaises(ValueError, msg=report):
                rd.check_discovery(sim_controls() + report + "\n", NONCE, "sim-controls", 0)

    def test_benign_debug_banners_pass(self):
        banners = ("[    0.343733] rcu: \tRCU lockdep checking is enabled.\n"
                   "[    0.000000] kasan: KernelAddressSanitizer initialized (generic)\n")
        receipt = rd.check_discovery(banners + sim_controls(), NONCE, "sim-controls", 0)
        self.assertEqual(receipt.events, rd.CASES["sim-controls"].events)
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls() + "INFO: possible irq lock inversion dependency detected\n",
                               NONCE, "sim-controls", 0)

    def test_effect_gap_duplicate_or_drop_fails(self):
        good = [(i + 1, e) for i, e in enumerate(rd.expected_effects("sim-controls"))]
        gap = [(1, good[0][1]), (3, good[1][1]), (4, good[2][1])]
        duplicate = [(1, good[0][1]), (1, good[1][1]), (2, good[2][1])]
        for effects in (gap, duplicate):
            with self.assertRaises(ValueError):
                rd.check_discovery(sim_controls(effects=effects), NONCE, "sim-controls", 0)
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls(dropped=1), NONCE, "sim-controls", 0)
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls(count=len(good) + 1), NONCE, "sim-controls", 0)
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls(effects=good[:-1]), NONCE, "sim-controls", 0)

    def test_effect_from_other_process_fails(self):
        good = [(i + 1, e) for i, e in enumerate(rd.expected_effects("sim-controls"))]
        other = good + [(len(good) + 1, "1 other open ipu3-csi2_0")]
        with self.assertRaises(ValueError):
            rd.check_discovery(sim_controls(effects=other), NONCE, "sim-controls", 0)

    def test_baseline_requires_ir_sensor_effects(self):
        expected = rd.expected_effects("stock-baseline")
        for record in ("1 worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x0", "1 worker open ov7251_4-0060",
                       "1 worker ctrl ov7251_4-0060 0x980914=0", "1 worker ctrl ov7251_4-0060 0x980915=0",
                       "1 worker release ov7251_4-0060"):
            self.assertIn(record, expected)
        rd.check_discovery(stock(), NONCE, "stock-baseline", 0)
        without_ir = [e for e in expected if "ov7251" not in e]
        with self.assertRaises(ValueError):
            rd.check_discovery(stock(effects=numbered(without_ir)), NONCE, "stock-baseline", 0)

    def test_an_event_after_the_first_effect_record_fails(self):
        # The supervisor emits the events, then the effect dump, then its end.
        prefix = f"{rd.PROTOCOL} {NONCE} "
        lines = stock().splitlines()
        ready, exited = lines.index(prefix + "WORKER_READY"), lines.index(prefix + "WORKER_EXITED 0")
        first = lines.index(prefix + "EFFECT 1 " + rd.expected_effects("stock-baseline")[0])
        early = lines[:ready] + [lines[first]] + lines[ready:first] + lines[first + 1:]
        late = lines[:exited] + lines[exited + 1:first + 1] + [lines[exited]] + lines[first + 1:]
        for name, moved in (("effect 1 before WORKER_READY", early), ("WORKER_EXITED after effect 1", late)):
            with self.assertRaisesRegex(ValueError, "event after the effect dump began", msg=name):
                rd.check_discovery("\n".join(moved) + "\n", NONCE, "stock-baseline", 0)

    def test_positive_case_without_effects_fails(self):
        with self.assertRaises(ValueError):
            rd.check_discovery(stock(effects=[]), NONCE, "stock-baseline", 0)

    def test_stock_effects_fail_lab_front(self):
        receipt = serial("lab-front", rd.CASES["lab-front"].events,
                         numbered(rd.expected_effects("stock-baseline")[1:]))
        with self.assertRaises(ValueError):
            rd.check_discovery(receipt, NONCE, "lab-front", 0)
        rd.check_discovery(serial("lab-front", rd.CASES["lab-front"].events,
                                  numbered(rd.expected_effects("lab-front"))), NONCE, "lab-front", 0)

    def test_release_after_worker_effects_fails(self):
        events = rd.CASES["effect-unlisted-link"].events
        released = events[:-2] + ("RELEASED_AFTER_REFUSAL", "SECOND_BACKEND_BLOCKED refused")
        effects = numbered(rd.expected_effects("effect-unlisted-link"))
        with self.assertRaisesRegex(ValueError, "release after refusal"):
            rd.check_discovery(serial("effect-unlisted-link", released, effects), NONCE, "effect-unlisted-link", 0)
        rd.check_discovery(serial("effect-unlisted-link", events, effects), NONCE, "effect-unlisted-link", 0)

    def test_second_backend_after_hold_fails(self):
        events = rd.CASES["graph-extra-entity"].events
        started = events[:-1] + ("SECOND_BACKEND_STARTED", "IR_STUB_RAN")
        effects = numbered(rd.expected_effects("graph-extra-entity"))
        with self.assertRaisesRegex(ValueError, "not blocked after a hold"):
            rd.check_discovery(serial("graph-extra-entity", started, effects), NONCE, "graph-extra-entity", 0)
        unknown_start = rd.CASES["lab-front"].events
        no_release = tuple(e for e in unknown_start if e != "OWNER_RELEASED")
        with self.assertRaisesRegex(ValueError, "without a known owner release"):
            rd.check_discovery(serial("lab-front", no_release, numbered(rd.expected_effects("lab-front"))),
                               NONCE, "lab-front", 0)

    def test_replacement_receipt_requires_equal_number_and_new_inode(self):
        events = rd.CASES["replace-before-discovery"].events
        effects = numbered(rd.expected_effects("replace-before-discovery"))
        rd.check_discovery(serial("replace-before-discovery", events, effects), NONCE, "replace-before-discovery", 0)
        for bad in ("REPLACED same_devt=1 same_version=1 new_inode=0", "REPLACED same_devt=0 same_version=1 new_inode=1"):
            weak = tuple(bad if e == rd.REPLACED else e for e in events)
            with self.assertRaisesRegex(ValueError, "same number and new inode"):
                rd.check_discovery(serial("replace-before-discovery", weak, effects), NONCE,
                                   "replace-before-discovery", 0)

    def test_isolated_branch_absent_from_lab_factory(self):
        patch = (rd.HERE / "libcamera" / "book2-lab.patch").read_text()
        hunk = patch.split("diff --git a/include/libcamera/internal/ipa_manager.h")[1].split("diff --git")[0]
        added = [l for l in hunk.splitlines() if l.startswith("+")]
        removed = [l for l in hunk.splitlines() if l.startswith("-")]
        self.assertTrue(any("T::Isolated" in l for l in removed))
        self.assertFalse(any("Isolated" in l for l in added))
        self.assertTrue(any("admitThreadedRoute" in l for l in added))

    def test_embedded_line_separators_cannot_mint_receipt_lines(self):
        text = serial("lab-front", rd.CASES["lab-front"].events, numbered(rd.expected_effects("lab-front")))
        camera = f"{rd.PROTOCOL} {NONCE} CAMERAS 1\n"
        self.assertIn(camera, text)
        for sep in ("\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028"):
            forged = text.replace(camera, f"{camera[:-1]}{sep}{rd.PROTOCOL} {NONCE} HOLD forged\n")
            with self.assertRaisesRegex(ValueError, "control character"):
                rd.check_discovery(forged, NONCE, "lab-front", 0)
            logged = text.replace(camera, f"WORKERLOG x{sep}{rd.PROTOCOL} {NONCE} HOLD forged\n{camera}")
            rd.check_discovery(logged, NONCE, "lab-front", 0)
        rd.check_discovery(text.replace("\n", "\r\n"), NONCE, "lab-front", 0)

    def test_serial_is_read_without_newline_translation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "serial.log"
            path.write_bytes(b"a\rb\r\nc\xc2\x85d\n")
            self.assertEqual(rd.read_serial(path), "a\rb\r\nc\x85d\n")

    def test_libcamera_setup_forbids_wrap_downloads(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        setup = script.split('"$MESON" setup', 1)[1].split(">", 1)[0]
        self.assertIn("--wrap-mode=nodownload", setup)

    def test_lab_releases_follow_every_other_worker_record(self):
        case = "lab-front"
        effects = list(rd.expected_effects(case))
        first_release = next(i for i, e in enumerate(effects) if e.split(" ")[1:3] == ["worker", "release"])
        last_fmt = max(i for i, e in enumerate(effects[:first_release]) if e.split(" ")[2] == "fmt")
        early = effects[:last_fmt] + [effects[first_release]] + effects[last_fmt:first_release] + effects[first_release + 1:]
        self.assertEqual(sorted(early), sorted(effects))
        rd.check_discovery(serial(case, rd.CASES[case].events, numbered(effects)), NONCE, case, 0)
        with self.assertRaisesRegex(ValueError, "worker record after a release"):
            rd.check_discovery(serial(case, rd.CASES[case].events, numbered(early)), NONCE, case, 0)
        # Stock libcamera reopens devices mid-discovery, so its releases stay a multiset.
        rd.check_discovery(stock(), NONCE, "stock-baseline", 0)

    def test_release_after_failed_link_fails(self):
        case = "ipa-env-override"
        events = rd.CASES[case].events
        effects = numbered(rd.expected_effects(case) + ("1 worker link-failed ov5693_2-0036:0 ipu3-csi2_0:0 0x1",))
        with self.assertRaisesRegex(ValueError, "release after refusal"):
            rd.check_discovery(serial(case, events, effects), NONCE, case, 0)

    def test_guard_config_paths_come_from_the_build(self):
        guard = (rd.HERE / "libcamera" / "lab_guard.cpp").read_text()
        self.assertNotIn('"/etc/libcamera', guard)
        self.assertNotIn('"/usr/share/libcamera', guard)
        self.assertIn('LIBCAMERA_SYSCONF_DIR "/configuration.yaml"', guard)
        self.assertIn('LIBCAMERA_DATA_DIR "/configuration.yaml"', guard)

    def test_meson_setup_avoids_host_lookups(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        setup = script.split('"$MESON" setup', 1)[1].split(">", 1)[0]
        self.assertIn('--native-file "$native"', setup)
        self.assertIn("-Dforce_fallback_for=libyuv", setup)
        self.assertIn("cmake = 'false'", script)
        self.assertIn("grep -Eq 'Found CMake: [^N]|dependency libyuv|Library yuv|libyuv[.]h'", script)

    def test_needed_gate_is_an_allowlist(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        self.assertNotIn("libudev|libdw|libunwind|lttng", script)
        self.assertIn("needed_allow=(", script)
        allow = script.split("needed_allow=(", 1)[1].split(")", 1)[0].split()
        self.assertEqual(sorted(allow), sorted([
            "ld-linux-x86-64.so.2", "libc.so.6", "libcamera-base.so.0.8", "libcamera.so.0.8", "libgcc_s.so.1",
            "libgnutls.so.30", "libm.so.6", "libstdc++.so.6", "libyaml-0.so.2"]))

    def test_needed_gate_reads_real_elf_files_and_fails_closed(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        start = script.index("needed_gate() {")
        gate = script[start:script.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as temp:
            stage, record = Path(temp) / "stage", Path(temp) / "record.txt"
            lib = stage / "usr" / "lib"
            lib.mkdir(parents=True)
            shutil.copyfile("/usr/bin/true", lib / "elf")
            (lib / "notes").write_bytes(b"ELF notes, not an object\n")

            def gate_run(*allowed):
                return subprocess.run(
                    ("/usr/bin/bash", "-c", gate + 'needed_gate "$@"', "gate", str(stage), str(record), *allowed),
                    text=True, capture_output=True, timeout=30)

            passed = gate_run("libc.so.6")
            self.assertEqual((passed.returncode, passed.stderr), (0, ""))
            self.assertIn(f"File: {lib / 'elf'}\n", record.read_text())
            self.assertNotEqual(gate_run("libm.so.6").returncode, 0)
            # readelf exits 1 on a truncated header but only prints an error for this one.
            header = bytearray(64)
            header[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<HHIQQ", header, 16, 3, 0x3E, 1, 0, 0xFFFFFFFF)
            struct.pack_into("<HHH", header, 52, 64, 56, 1)
            for name, data in (("truncated", Path("/usr/bin/true").read_bytes()[:40]), ("bad-phoff", bytes(header))):
                (lib / name).write_bytes(data)
                self.assertNotEqual(gate_run("libc.so.6").returncode, 0, name)
                (lib / name).unlink()

    def test_lab_image_drops_isolated_proxy(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        self.assertIn('rm -f -- "$scratch/lc-lab-stage/usr/libexec/libcamera/ipu3_ipa_proxy"', script)
        self.assertIn('grep -q ipa_proxy "$out/lab.list"', script)

    def test_build_refuses_inputs_overlapping_its_workspaces(self):
        root = lab_scratch(self)
        (root / "libcamera").mkdir()
        inside = root / "linux-b03"
        inside.mkdir()
        (inside / "marker").write_text("pinned checkout\n")
        result = run_build(root, inside, root / "libcamera", root / "build")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("overlaps build workspace", result.stderr)
        self.assertTrue((inside / "marker").is_file())
        self.assertFalse((root / "build").exists())
        (root / "linux").mkdir()
        result = run_build(root, root / "linux", root, root / "build")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("overlaps build workspace", result.stderr)
        self.assertFalse((root / "build").exists())

    def test_build_hashes_the_input_snapshot_before_building(self):
        root = lab_scratch(self)
        for name in ("linux", "libcamera"):
            (root / name).mkdir()
        out = root / "build"
        result = run_build(root, root / "linux", root / "libcamera", out)
        # The empty Linux tree stops the build at its first kernel step.
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((out / "inputs.sha256").is_file(), result.stderr)
        boot = rd.HERE.parent / "1379-lab-boot"
        lab = sorted(str(p.relative_to(rd.HERE)) for pattern in (
            "kernel-discovery.config", "build_discovery_guest.sh", "lab_cio2.py", "verify_stream.py", "verify_op.py",
            "kernel/book2-lab-sim/*", "guest/*", "lab/*", "libcamera/*", "contract/*", "rgb-helper/*")
            for p in rd.HERE.glob(pattern))
        listed = [line.split("  ", 1) for line in (out / "inputs.sha256").read_text().splitlines()]
        self.assertEqual(sorted(name for _, name in listed[:len(lab)]), lab)
        boot_end = len(lab) + len(BOOT_INPUTS)
        self.assertEqual([name for _, name in listed[len(lab):boot_end]], list(BOOT_INPUTS))
        # The capture crate's sources, from which the build makes the RGB phase launcher.
        capture = rd.HERE.parent / "1379-lab-capture"
        crate = sorted(["Cargo.toml", "Cargo.lock"]) + sorted(
            str(p.relative_to(capture)) for top in ("src", "examples", "fixtures")
            for p in (capture / top).rglob("*") if p.is_file())
        self.assertEqual([name for _, name in listed[boot_end:]], crate)
        self.assertIn("examples/rgb_phase.rs", crate)
        for i, (digest, name) in enumerate(listed):
            source = (rd.HERE if i < len(lab) else boot if i < boot_end else capture) / name
            copy = out / "inputs" / source.relative_to(rd.HERE.parent)
            self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), digest, name)
            self.assertEqual(copy.read_bytes(), source.read_bytes(), name)

    def test_build_reads_inputs_only_from_the_snapshot(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        switch = script.find('here="$snap/1379-lab-discovery"\nboot="$snap/1379-lab-boot"\n'
                             'capture="$snap/1379-lab-capture"\n')
        self.assertNotEqual(switch, -1)
        self.assertLess(switch, script.index("cp -al"))
        after = script[switch:].split("\n", 3)[3]
        self.assertNotRegex(after, r"(^|\n)(here|boot|capture)=")

    def test_readme_runs_every_case_in_both_rounds(self):
        text = (rd.HERE / "README.md").read_text()
        self.assertIn("for round in 1 2; do\n", text)
        loop = text.split("for round in 1 2; do\n", 1)[1].split("; do\n", 1)[0]
        listed = loop.replace("\\\n", " ").split("for case in", 1)[1].split()
        self.assertEqual(sorted(listed),
                         sorted([*rd.CASES, *rd._stream().STREAM_CASES, *rd.RGB_CASES, *rd._op().OP_CASES]))
        self.assertIn('python3 -B "$lab/run_discovery.py" "$scratch/build" "$scratch/round$round/$case" "$case"', text)
        self.assertIn('python3 -B "$lab/run_discovery.py" --verify-rounds "$scratch/round1" "$scratch/round2"', text)

    def test_readme_case_tables_are_unbroken(self):
        text = (rd.HERE / "README.md").read_text()
        lines = text.splitlines()
        rows = [i for i, line in enumerate(lines) if line.startswith("| `")]
        for i in rows:
            self.assertTrue(lines[i - 1].startswith("|"), f"README line {i + 1} is a table row after a break")
        prose = {"topology", "sim-controls", "stock-baseline"}
        self.assertEqual({lines[i].split("`")[1] for i in rows},
                         {*rd.CASES, *rd._stream().STREAM_CASES, *rd.RGB_CASES, *rd._op().OP_CASES} - prose)
        for name in prose:
            self.assertIn(f"`{name}`", text)

    def test_unsafe_launch_options_are_absent(self):
        build = rd.Path("/tmp/opencode/x/build")
        args = rd.qemu_args(build / "bzImage", build / "lab.cpio", rd.Path("/tmp/opencode/x/r/serial.log"),
                            "topology", NONCE)
        joined = " ".join(args)
        for flag in ("-drive", "-hda", "-cdrom", "-netdev", "-usb", "-device", "-fsdev", "-virtfs",
                     "-chardev", "-blockdev", "-snapshot", "-loadvm", "-incoming", "-S"):
            self.assertNotIn(flag, args, flag)
        for pair in (("-m", "1024"), ("-nic", "none"), ("-monitor", "none"), ("-smp", "1")):
            self.assertEqual(args[args.index(pair[0]) + 1], pair[1])
        for flag in ("-nodefaults", "-no-user-config", "-no-reboot"):
            self.assertIn(flag, args)
        for word in ("panic=-1", "panic_on_warn=1", "kasan.fault=panic", "rdinit=/init",
                     f"book2_case=topology", f"book2_nonce={NONCE}"):
            self.assertIn(word, joined)
        with self.assertRaises(ValueError):
            rd.qemu_args(build / "bzImage", build / "lab.cpio", rd.Path("/tmp/x,y/serial.log"), "topology", NONCE)

    def test_case_parameters_come_from_fixed_table(self):
        build = rd.Path("/tmp/opencode/x/build")
        serial_path = rd.Path("/tmp/opencode/x/r/serial.log")
        for case, spec in rd.CASES.items():
            append = rd.qemu_args(build / "bzImage", build / spec.image, serial_path, case, NONCE)[-1]
            extra = [w for w in append.split() if w.startswith("book2_lab_sim.")]
            self.assertEqual(tuple(extra), spec.params, case)
        for bad in ("topology book2_lab_sim.front_port=1", "unknown", "topology\nx"):
            with self.assertRaises(ValueError):
                rd.qemu_args(build / "bzImage", build / "lab.cpio", serial_path, bad, NONCE)
        with self.assertRaises(ValueError):
            rd.qemu_args(build / "bzImage", build / "stock.cpio", serial_path, "topology", NONCE)


class ScratchTests(unittest.TestCase):
    def test_a_test_needing_the_scratch_skips_where_it_is_absent(self):
        with unittest.mock.patch.object(sys.modules[__name__], "SCRATCH", Path("/nonexistent/opencode")):
            with self.assertRaisesRegex(unittest.SkipTest, "refuse any scratch outside it, by the plan's rule"):
                lab_scratch(self)
        if SCRATCH.is_dir():
            work = lab_scratch(self)
            self.assertTrue(work.is_dir())
            self.assertEqual(work.parent, SCRATCH.resolve())


class BuildTests(unittest.TestCase):
    """The build script with fake git, make and pgrep; the lab tool, compilers and cpio tools are real."""

    def scratch(self) -> Path:
        return lab_scratch(self)

    def make_log(self, root: Path) -> list[str]:
        log = root / "make.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_build_refuses_beside_another_virtual_machine(self):
        root = self.scratch()
        for name in ("linux", "libcamera"):
            (root / name).mkdir()
        result = run_build(root, root / "linux", root / "libcamera", root / "build", pgrep_pid="4242")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("another virtual machine", result.stderr)
        self.assertIn("4242", result.stderr)
        self.assertFalse((root / "build").exists())
        self.assertEqual(self.make_log(root), [])

    def test_runner_refuses_beside_another_virtual_machine(self):
        root = self.scratch()
        pgrep = root / "pgrep"
        pgrep.write_text(fake_pgrep(0, "4242"))
        pgrep.chmod(0o700)
        # Any other query, such as the never-matching `pgrep -x qemu-system-x86_64`, finds nothing.
        self.assertEqual(subprocess.run((str(pgrep), "-x", "qemu-system-x86_64")).returncode, 1)
        receipt = root / "receipt"
        with unittest.mock.patch.object(rd, "PGREP", str(pgrep)):
            with self.assertRaisesRegex(ValueError, "another virtual machine.*4242"):
                rd.run_discovery(root / "build", receipt, "topology")
        self.assertFalse(receipt.exists())
        # A failed check refuses too; no match lets the runner go on to its build checks.
        pgrep.write_text(fake_pgrep(2))
        with unittest.mock.patch.object(rd, "PGREP", str(pgrep)):
            with self.assertRaisesRegex(ValueError, "could not check for another virtual machine"):
                rd.run_discovery(root / "build", receipt, "topology")
        pgrep.write_text("#!/bin/sh\nexit 1\n")
        with unittest.mock.patch.object(rd, "PGREP", str(pgrep)):
            with self.assertRaisesRegex(ValueError, "missing build manifest"):
                rd.run_discovery(root / "build", receipt, "topology")
        self.assertFalse(receipt.exists())
        self.assertEqual(rd.PGREP_PATTERN, "(^|/)qemu-system-x86_64( |$)")

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_build_checks_the_pristine_driver_before_materializing(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        check = script.index('lab_cio2.py" check ')
        pristine = script.index('lab_cio2.py" check-pristine')
        materialize = script.index('lab_cio2.py" materialize')
        self.assertLess(check, pristine)
        self.assertLess(pristine, materialize)
        self.assertLess(materialize, script.index('make "${make_args[@]}"'))
        root = self.scratch()
        linux = fake_linux(root)
        (root / "libcamera").mkdir()
        # One context line of the instrumentation patch no longer matches the pinned file.
        c = linux / "drivers/media/pci/intel/ipu3/ipu3-cio2.c"
        c.write_text(c.read_text().replace("#include <media/videobuf2-dma-sg.h>\n", "", 1))
        result = run_build(root, linux, root / "libcamera", root / "build", "--kernel-only", timeout=120)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("check-pristine refused", result.stderr)
        self.assertFalse((root / "linux-b03" / SIM_DIR / "ipu3-cio2.c").exists())
        self.assertFalse((root / "build" / "lab-cio2.sha256").exists())
        self.assertEqual(self.make_log(root), [])

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_build_materializes_the_lab_driver_before_compiling(self):
        root = self.scratch()
        linux = fake_linux(root)
        (root / "libcamera").mkdir()
        out = root / "build"
        result = run_build(root, linux, root / "libcamera", out, "--kernel-only", timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        tree = root / "linux-b03" / SIM_DIR
        digests = {}
        for line in (out / "lab-cio2.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            digests[name] = digest
        self.assertEqual(sorted(digests), [f"{SIM_DIR}/ipu3-cio2.c", f"{SIM_DIR}/ipu3-cio2.h"])
        for name, digest in digests.items():
            self.assertEqual(hashlib.sha256((root / "linux-b03" / name).read_bytes()).hexdigest(), digest)
        log = self.make_log(root)
        self.assertEqual([line.split()[0] for line in log], ["x86_64_defconfig", "olddefconfig", "bzImage",
                                                              "headers_install"])
        for line in log:
            self.assertEqual(line.split()[1:], ["materialized", digests[f"{SIM_DIR}/ipu3-cio2.c"]], line)
        # The materialized driver is the port of the pinned file, never the pinned file itself.
        self.assertNotEqual((tree / "ipu3-cio2.c").read_bytes(),
                            (linux / "drivers/media/pci/intel/ipu3/ipu3-cio2.c").read_bytes())
        self.assertIn("book2_lab_cio2_register", (tree / "ipu3-cio2.c").read_text())

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_build_lists_every_simulator_file_in_its_tree_status(self):
        root = self.scratch()
        linux = fake_linux(root)
        (root / "libcamera").mkdir()
        out = root / "build"
        result = run_build(root, linux, root / "libcamera", out, "--kernel-only", timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        listed = sorted(sim_files() + ["ipu3-cio2.c", "ipu3-cio2.h"])
        want = [" M drivers/media/test-drivers/Kconfig", " M drivers/media/test-drivers/Makefile"] + [
            f"?? {SIM_DIR}/{name}" for name in listed if not name.endswith(".patch")] + [
            f"!! {SIM_DIR}/{name}" for name in listed if name.endswith(".patch")]
        self.assertEqual((out / "kernel-tree.status").read_text().splitlines(), want)
        self.assertEqual(sum(name.endswith(".patch") for name in listed), 2)
        for name in sim_files():
            self.assertEqual((root / "linux-b03" / SIM_DIR / name).read_bytes(),
                             (rd.HERE / "kernel" / "book2-lab-sim" / name).read_bytes(), name)
        # One file more than the snapshot and the materialized pair is refused before any compile.
        shutil.rmtree(root / "linux-b03")
        (root / "make.log").unlink()
        result = run_build(root, linux, root / "libcamera", root / "build2", "--kernel-only",
                           env={"FAKE_EXTRA_UNTRACKED": f"{SIM_DIR}/stray.c"}, timeout=120)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected guest kernel tree changes", result.stderr)
        self.assertEqual(self.make_log(root), [])

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_kernel_only_build_lists_sim_cpio_alone(self):
        root = self.scratch()
        linux = fake_linux(root)
        (root / "libcamera").mkdir()
        out = root / "build"
        # No Meson: the kernel-only build reaches none of the libcamera steps.
        result = run_build(root, linux, root / "libcamera", out, "--kernel-only", env={"MESON": ""}, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        names = sorted(line.split("  ", 1)[1] for line in (out / "build.sha256").read_text().splitlines())
        self.assertEqual(names, ["bzImage", "sim.cpio"])
        # Fewer than the four images: a development build, admitted only by the development switch.
        rd.verify_build(out, "sim.cpio", development=True)
        with self.assertRaisesRegex(ValueError, "not the four images"):
            rd.verify_build(out, "sim.cpio")
        for absent in ("lab.cpio", "stock.cpio", "worker-lab", "worker-stock"):
            self.assertFalse((out / absent).exists(), absent)
        files = [line.split()[1] for line in (out / "sim.list").read_text().splitlines() if line.startswith("file ")]
        self.assertEqual(files, ["/init", "/lab/stream-worker"])
        listed = (out / "sim.list").read_text().splitlines()
        self.assertIn(f"file /init {out / 'supervisor'} 755 0 0", listed)
        self.assertIn(f"file /lab/stream-worker {out / 'stream-worker'} 755 0 0", listed)
        self.assertNotRegex((out / "stream-worker-elf.txt").read_text(), "INTERP|NEEDED")
        self.assertFalse((out / "DEVELOPMENT-ONLY").exists())
        # Any other option is refused before anything is built.
        result = run_build(root, linux, root / "libcamera", root / "other", "--kernel", timeout=120)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage:", result.stderr)
        self.assertFalse((root / "other").exists())

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_incremental_mode_is_not_evidence(self):
        root = self.scratch()
        linux = fake_linux(root)
        (root / "libcamera").mkdir()
        incremental = {"BOOK2_LAB_INCREMENTAL": "1"}
        first = run_build(root, linux, root / "libcamera", root / "dev1", "--kernel-only", env=incremental,
                          timeout=120)
        self.assertEqual(first.returncode, 0, first.stderr)
        # The second incremental build reuses the tree and the object directory beside it.
        (root / "kbuild-b03" / "kept").write_text("object\n")
        (root / "linux-b03" / "kept").write_text("source\n")
        second = run_build(root, linux, root / "libcamera", root / "dev2", "--kernel-only", env=incremental,
                           timeout=120)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertTrue((root / "kbuild-b03" / "kept").is_file())
        self.assertTrue((root / "linux-b03" / "kept").is_file())
        for out in (root / "dev1", root / "dev2"):
            self.assertTrue((out / "DEVELOPMENT-ONLY").is_file())
            with self.assertRaisesRegex(ValueError, "development-only build"):
                rd.verify_build(out, "sim.cpio")
        # A build without the mode starts from a fresh tree and object directory, and is accepted.
        result = run_build(root, linux, root / "libcamera", root / "fresh", "--kernel-only", timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((root / "kbuild-b03" / "kept").exists())
        self.assertFalse((root / "linux-b03" / "kept").exists())
        self.assertFalse((root / "fresh" / "DEVELOPMENT-ONLY").exists())
        rd.verify_build(root / "fresh", "sim.cpio", development=True)


# Answers --version as the pinned QEMU, and writes a valid stream-ir serial log with the nonce it is given.
FAKE_QEMU = """#!/bin/sh
if [ "$1" = --version ]; then echo 'QEMU emulator version 11.1.4'; exit 0; fi
serial= nonce=
for a in "$@"; do
    case "$a" in
    file:*) serial=${a#file:};;
    *book2_nonce=*) nonce=$(printf '%s\\n' "$a" | sed 's/.*book2_nonce=\\([0-9a-f]*\\).*/\\1/');;
    esac
done
sed "s/@NONCE@/$nonce/g" '@TEMPLATE@' >"$serial"
"""


class EvidenceTests(unittest.TestCase):
    """The owner's rule: evidence is a full build; a development switch admits fewer images and stamps the run."""

    def setUp(self):
        self.root = lab_scratch(self)
        template = self.root / "serial.template"
        template.write_text(stream_ir(nonce="@NONCE@"))
        qemu = self.root / "qemu"
        qemu.write_text(FAKE_QEMU.replace("@TEMPLATE@", str(template)))
        pgrep = self.root / "pgrep"
        pgrep.write_text("#!/bin/sh\nexit 1\n")
        for tool in (qemu, pgrep):
            tool.chmod(0o700)
        for patch in (unittest.mock.patch.object(rd.run_guest, "QEMU", str(qemu)),
                      unittest.mock.patch.object(rd, "PGREP", str(pgrep))):
            patch.start()
            self.addCleanup(patch.stop)

    def build(self, images, marker=False) -> Path:
        out = self.root / "build"
        out.mkdir()
        lines = []
        for name in images:
            (out / name).write_text(f"{name}\n")
            lines.append(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n")
        (out / "build.sha256").write_text("".join(lines))
        if marker:
            (out / "DEVELOPMENT-ONLY").write_text("incremental build: not evidence\n")
        return out

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = rd.main(list(args))
        return status, out.getvalue().splitlines(), err.getvalue()

    def test_kernel_only_build_is_refused_without_the_switch(self):
        build = self.build(("bzImage", "sim.cpio"))
        receipt = self.root / "receipt"
        status, out, err = self.main(str(build), str(receipt), "stream-ir")
        self.assertEqual(status, 1)
        self.assertIn("not the four images of a full build", err)
        self.assertEqual(out, [])
        self.assertFalse(receipt.exists())

    def test_development_switch_runs_a_kernel_only_build_and_stamps_it(self):
        build = self.build(("bzImage", "sim.cpio"))
        receipt = self.root / "receipt"
        status, out, err = self.main("--development", str(build), str(receipt), "stream-ir")
        self.assertEqual((status, err), (0, ""))
        self.assertIn("development run of stream-ir", (receipt / rd.DEVELOPMENT_STAMP).read_text())
        self.assertIn("not evidence", (receipt / rd.DEVELOPMENT_STAMP).read_text())
        self.assertTrue(out[0].startswith("Verified discovery guest stream-ir: "), out)
        self.assertEqual(out[-1], f"Development run of stream-ir, not evidence: {receipt / rd.DEVELOPMENT_STAMP}")
        self.assertTrue((receipt / "verified.txt").is_file())

    def test_a_development_receipt_names_itself_in_its_first_line(self):
        # verified.txt travels without the stamp file, so it carries the stamp's line first.
        build = self.build(("bzImage", "sim.cpio"))
        receipt = self.root / "receipt"
        self.assertEqual(self.main("--development", str(build), str(receipt), "stream-ir")[0], 0)
        lines = (receipt / "verified.txt").read_text().splitlines()
        self.assertEqual(lines[0], (receipt / rd.DEVELOPMENT_STAMP).read_text().rstrip("\n"))
        self.assertEqual(lines[0], f"development run of stream-ir from {build}: not evidence")
        self.assertRegex(lines[1], r"^[0-9a-f]{32} stream-ir$")
        self.assertEqual(lines[2], rd.judged_by())

    def test_an_evidence_receipt_keeps_its_form(self):
        build = self.build(rd.EVIDENCE_IMAGES)
        receipt = self.root / "receipt"
        self.assertEqual(self.main(str(build), str(receipt), "stream-ir")[0], 0)
        lines = (receipt / "verified.txt").read_text().splitlines()
        self.assertRegex(lines[0], r"^[0-9a-f]{32} stream-ir$")
        self.assertEqual(lines[1], rd.judged_by())
        self.assertEqual(tuple(lines[2:]), rd._stream().STREAM_CASES["stream-ir"].events + tuple(
            line for line in lines[2:] if line.startswith("1 ")))
        self.assertFalse(any("evelopment" in line for line in lines))

    def test_a_receipt_names_the_digests_of_the_files_that_judged_it(self):
        # The verdict is bound to the checkout that ran: the verifier, the runner, the three contract files and
        # the boot runner's serial helpers, which both verifiers read the serial log through.
        build = self.build(rd.EVIDENCE_IMAGES)
        receipt = self.root / "receipt"
        self.assertEqual(self.main(str(build), str(receipt), "stream-ir")[0], 0)
        line = (receipt / "verified.txt").read_text().splitlines()[1]
        judges = rd.parse_judged_by(line)
        self.assertEqual(list(judges), ["verify_stream.py", "verify_op.py", "run_discovery.py",
                                       "contract/expected-stream.txt", "contract/expected-effects.txt",
                                       "contract/front.contract", "../1379-lab-boot/run_guest.py"])
        self.assertEqual(list(judges), list(rd.JUDGES))
        for name, digest in judges.items():
            self.assertEqual(digest, hashlib.sha256((rd.HERE / name).read_bytes()).hexdigest(), name)
        self.assertEqual((rd.HERE / "../1379-lab-boot/run_guest.py").resolve(),
                         Path(rd.run_guest.__file__).resolve())
        # A line of another shape is no such line: a receipt of the first proof has none.
        for other in ("PID1", "0123456789abcdef0123456789abcdef stream-ir", line.replace("judged-by", "judged"),
                      line + " extra", line.replace("=", "=0", 1), "judged-by", "judged-by  " + line[10:],
                      line.replace("verify_stream.py", "verify stream.py"), line + " " + line.split(" ")[1]):
            self.assertIsNone(rd.parse_judged_by(other), other)
        # A line naming other files still parses, so a receipt judged under another list says which files.
        fewer = rd.parse_judged_by(line.rsplit(" ", 1)[0])
        self.assertEqual(list(fewer), list(rd.JUDGES[:-1]))
        more = rd.parse_judged_by(line + " contract/other.txt=" + "0" * 64)
        self.assertEqual(list(more), [*rd.JUDGES, "contract/other.txt"])

    def test_full_build_needs_no_switch_and_gets_no_stamp(self):
        build = self.build(rd.EVIDENCE_IMAGES)
        receipt = self.root / "receipt"
        status, out, err = self.main(str(build), str(receipt), "stream-ir")
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith("Verified discovery guest stream-ir: "), out)
        self.assertNotIn("evelopment", out[0])
        self.assertFalse((receipt / rd.DEVELOPMENT_STAMP).exists())
        self.assertEqual(sorted(p.name for p in receipt.iterdir()),
                         ["invocation.txt", "qemu.log", "serial.log", "verified.txt"])

    def test_a_virtual_machine_running_when_the_guest_exits_refuses_the_run(self):
        # The fake pgrep finds nothing on its first call, before the boot, and process 4242 from its second.
        seen = self.root / "pgrep.seen"
        pgrep = self.root / "pgrep"
        pgrep.write_text(f"#!/bin/sh\n[ \"$#\" = 2 ] && [ \"$1\" = -f ] && [ \"$2\" = '{rd.PGREP_PATTERN}' ] || exit 1\n"
                         f"if [ -e '{seen}' ]; then echo 4242; exit 0; fi\n: >'{seen}'\nexit 1\n")
        build = self.build(rd.EVIDENCE_IMAGES)
        receipt = self.root / "receipt"
        with self.assertRaisesRegex(ValueError, "another virtual machine runs on this host.*4242"):
            rd.run_discovery(build, receipt, "stream-ir")
        self.assertTrue((receipt / "qemu.log").is_file())
        self.assertFalse((receipt / "verified.txt").exists())

    def test_a_judging_file_changed_during_the_run_refuses_it(self):
        # The receipt names the judges taken before the boot; one edited while the guest runs no longer judged
        # it, so the run is refused and writes no verified.txt. The runner's HERE points at a copy of the six
        # judging files in the test's own scratch, and the fake guest edits the copy: the checkout is never
        # written.
        lab = self.root / "lab"
        for name in rd.JUDGES:
            (lab / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(rd.HERE / name, lab / name)
        patch = unittest.mock.patch.object(rd, "HERE", lab)
        patch.start()
        self.addCleanup(patch.stop)
        judge = lab / "contract" / "front.contract"
        self.assertTrue(judge.resolve().is_relative_to(self.root.resolve()))
        qemu = self.root / "qemu"
        qemu.write_text(FAKE_QEMU.replace("@TEMPLATE@", str(self.root / "serial.template")) +
                        f"[ \"$1\" = --version ] || printf '# edited\\n' >>'{judge}'\n")
        build = self.build(rd.EVIDENCE_IMAGES)
        receipt = self.root / "receipt"
        before = rd.judged_by()
        # The refusal names the file whose digest changed, and no other.
        with self.assertRaisesRegex(ValueError, "^a judging file changed during the run: contract/front\\.contract$"):
            rd.run_discovery(build, receipt, "stream-ir")
        self.assertNotEqual(rd.judged_by(), before)
        self.assertTrue((receipt / "serial.log").is_file())
        self.assertFalse((receipt / "verified.txt").exists())
        # Unchanged during the run, the same run passes and names the judges as they were.
        qemu.write_text(FAKE_QEMU.replace("@TEMPLATE@", str(self.root / "serial.template")))
        rd.run_discovery(build, self.root / "receipt2", "stream-ir")
        self.assertEqual((self.root / "receipt2" / "verified.txt").read_text().splitlines()[1], rd.judged_by())

    def test_the_second_looks_refusal_states_how_the_guest_exited(self):
        # A guest failure is not hidden behind the virtual machine's message: the refusal names both.
        seen = self.root / "pgrep.seen"
        pgrep = self.root / "pgrep"
        pgrep.write_text(f"#!/bin/sh\nif [ -e '{seen}' ]; then echo 4242; exit 0; fi\n: >'{seen}'\nexit 1\n")
        qemu = self.root / "qemu"
        for status in (0, 3):
            seen.unlink(missing_ok=True)
            qemu.write_text(FAKE_QEMU.replace("@TEMPLATE@", str(self.root / "serial.template")) + f"exit {status}\n")
            build = self.build(rd.EVIDENCE_IMAGES)
            receipt = self.root / f"receipt{status}"
            with self.assertRaisesRegex(ValueError, rf"another virtual machine runs on this host.*4242.*"
                                                    rf"the guest exited with status {status}$"):
                rd.run_discovery(build, receipt, "stream-ir")
            self.assertFalse((receipt / "verified.txt").exists())
            shutil.rmtree(build)

    def test_development_only_build_is_refused_with_the_switch(self):
        for images in (("bzImage", "sim.cpio"), rd.EVIDENCE_IMAGES):
            build = self.build(images, marker=True)
            receipt = self.root / "receipt"
            for args in ((), ("--development",)):
                status, out, err = self.main(*args, str(build), str(receipt), "stream-ir")
                self.assertEqual(status, 1, (images, args))
                self.assertIn("development-only build", err)
                self.assertFalse(receipt.exists())
            shutil.rmtree(build)


def dev_symbols(path: Path) -> bool:
    """Whether an object or program holds a symbol of the development trace."""
    return "book2lab_dev_" in subprocess.run(("nm", str(path)), capture_output=True, text=True, check=True).stdout


TRACE_STAMP = "development trace build (BOOK2_LAB_DEV_RECORD_ALL): not evidence"
AUDIT_STAMP = "development audit build (BOOK2_LAB_DEV_SECCOMP_LOG): not evidence"


class DevelopmentModeTests(unittest.TestCase):
    """A development trace or audit build is stamped, compiled apart from evidence and refused by the runner."""

    def fixture(self) -> tuple[Path, Path, Path]:
        root = lab_scratch(self)
        linux = fake_linux(root)
        (root / "libcamera").mkdir()
        return root, linux, root / "libcamera"

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_dev_build_is_stamped_and_refused_as_evidence(self):
        root, linux, libcamera = self.fixture()
        # Both switches, in any order with --kernel-only, and the incremental mode beside them.
        out = root / "dev"
        result = run_build(root, linux, libcamera, out, "--dev-audit", "--kernel-only", "--dev-trace",
                           env={"BOOK2_LAB_INCREMENTAL": "1"}, timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        stamp = (out / "DEVELOPMENT-ONLY").read_text().splitlines()
        self.assertTrue(stamp[0].startswith("incremental build: "), stamp)
        self.assertEqual(stamp[1:], [TRACE_STAMP, AUDIT_STAMP])
        self.assertEqual((out / "build-mode.txt").read_text().split(),
                         ["-DBOOK2_LAB_DEV_RECORD_ALL", "-DBOOK2_LAB_DEV_SECCOMP_LOG"])
        # The switch reached the compiler: the supervisor links lab_contract.cpp, where the trace lives.
        self.assertTrue(dev_symbols(out / "supervisor"))
        # One switch alone stamps the build too.
        alone = root / "audit"
        result = run_build(root, linux, libcamera, alone, "--kernel-only", "--dev-audit", timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((alone / "DEVELOPMENT-ONLY").read_text().splitlines(), [AUDIT_STAMP])
        self.assertEqual((alone / "build-mode.txt").read_text().split(), ["-DBOOK2_LAB_DEV_SECCOMP_LOG"])
        self.assertFalse(dev_symbols(alone / "supervisor"))
        # Never evidence: the runner refuses a stamped build without its development switch. With it, a
        # build stamped only for its trace or audit runs as a development run; an incremental stamp, here
        # beside the other two, is refused either way.
        for build in (out, alone):
            with self.assertRaisesRegex(ValueError, "development-only build"):
                rd.verify_build(build, "sim.cpio")
        with self.assertRaisesRegex(ValueError, "development-only build"):
            rd.verify_build(out, "sim.cpio", development=True)
        rd.verify_build(alone, "sim.cpio", development=True)
        # A switch given twice, or one the script does not know, is refused before anything is built.
        for options in (("--dev-audit", "--dev-audit"), ("--dev-trace", "--kernel-only", "--dev-trace"),
                        ("--kernel-only", "--kernel-only"), ("--dev",), ("--dev-trace=1",)):
            result = run_build(root, linux, libcamera, root / "refused", *options, timeout=60)
            self.assertNotEqual(result.returncode, 0, options)
            self.assertIn("usage:", result.stderr, options)
            self.assertFalse((root / "refused").exists(), options)

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_evidence_build_rejects_dev_config(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        # Audit is the pinned defconfig's in every build, so there is one kernel fragment, the evidence
        # one: no development fragment exists for an evidence build to pick up.
        self.assertEqual(set(re.findall(r"kernel-discovery[\w-]*\.config", script)), {"kernel-discovery.config"})
        self.assertEqual(sorted(p.name for p in rd.HERE.glob("kernel-discovery*")), ["kernel-discovery.config"])
        root, linux, libcamera = self.fixture()
        out = root / "evidence"
        result = run_build(root, linux, libcamera, out, "--kernel-only", timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((out / "DEVELOPMENT-ONLY").exists())
        self.assertEqual((out / "build-mode.txt").read_text().split(), ["-DBOOK2_LAB_EVIDENCE"])
        self.assertFalse(dev_symbols(out / "supervisor"))
        # The fake merge appends each fragment it is given: only the evidence one was.
        self.assertEqual((out / "guest.config").read_text(), (rd.HERE / "kernel-discovery.config").read_text())
        # A development macro in the environment is refused before anything is built, whatever the mode.
        for env in ({"CXXFLAGS": "-DBOOK2_LAB_DEV_RECORD_ALL"}, {"CPPFLAGS": "-DBOOK2_LAB_DEV_SECCOMP_LOG"},
                    {"CFLAGS": "-O2 -DBOOK2_LAB_DEV_ANYTHING"}, {"KCFLAGS": "-DBOOK2_LAB_DEV_RECORD_ALL"},
                    {"BOOK2_LAB_DEV_RECORD_ALL": "1"},
                    {"BOOK2_LAB_DEV_RECORD_ALL": "1",
                     **{f"Z_LARGE_ENV_PAD_{i}": "x" * 65536 for i in range(4)}}):
            for options in (("--kernel-only",), ("--kernel-only", "--dev-trace")):
                result = run_build(root, linux, libcamera, root / "refused", *options, env=env, timeout=60)
                self.assertNotEqual(result.returncode, 0, (env, options))
                self.assertIn("BOOK2_LAB_DEV_", result.stderr, (env, options))
                self.assertFalse((root / "refused").exists(), (env, options))
        # Compiler flags of the environment are dropped: the mode comes from the switches alone.
        self.assertRegex(script, r"\nunset [^\n]*\bCFLAGS CXXFLAGS CPPFLAGS LDFLAGS\b")
        # An input that defines a mode macro in source would bypass both: it is refused from the snapshot.
        copy = root / "lab-copy"
        ignore = shutil.ignore_patterns("__pycache__")
        for name in ("1379-lab-discovery", "1379-lab-boot", "1379-lab-capture"):
            shutil.copytree(rd.HERE.parent / name, copy / name, ignore=shutil.ignore_patterns("__pycache__", "target"))
        lab = copy / "1379-lab-discovery"
        for source, line in (("guest/stream_worker.cpp", "#define BOOK2_LAB_DEV_RECORD_ALL"),
                             ("lab/lab_contract.cpp", "#  undef  BOOK2_LAB_EVIDENCE"),
                             ("libcamera/lab_guard.h", "#define BOOK2_LAB_DEV_SECCOMP_LOG 1"),
                             ("rgb-helper/rgb_helper_sandbox.cpp", "#define BOOK2_LAB_DEV_SECCOMP_LOG")):
            path = lab / source
            original = path.read_text()
            path.write_text(original + line + "\n")
            for options in (("--kernel-only",), ("--kernel-only", "--dev-audit")):
                refused = root / "refused"
                result = run_build(root, linux, libcamera, refused, *options, timeout=60, lab=lab)
                self.assertNotEqual(result.returncode, 0, (source, options))
                self.assertIn("build-mode macro", result.stderr, (source, options))
                self.assertFalse((refused / "bzImage").exists() or (refused / "supervisor").exists())
                shutil.rmtree(refused)
            path.write_text(original)

    def test_evidence_and_dev_macros_do_not_compile_together(self):
        header = rd.HERE / "lab" / "lab_contract.h"

        def compile_with(*defines):
            return subprocess.run(("g++", "-std=c++20", "-fsyntax-only", "-x", "c++", *defines, str(header)),
                                  capture_output=True, text=True, timeout=120)

        for defines in ((), ("-DBOOK2_LAB_EVIDENCE",), ("-DBOOK2_LAB_DEV_RECORD_ALL",), ("-DBOOK2_LAB_DEV_SECCOMP_LOG",),
                        ("-DBOOK2_LAB_DEV_RECORD_ALL", "-DBOOK2_LAB_DEV_SECCOMP_LOG")):
            result = compile_with(*defines)
            self.assertEqual(result.returncode, 0, (defines, result.stderr))
        for switch in ("BOOK2_LAB_DEV_RECORD_ALL", "BOOK2_LAB_DEV_SECCOMP_LOG"):
            result = compile_with("-DBOOK2_LAB_EVIDENCE", f"-D{switch}")
            self.assertNotEqual(result.returncode, 0, switch)
            self.assertIn(f"{switch} is a development switch", result.stderr)
        # The pair is refused before the header includes or declares anything.
        text = header.read_text()
        self.assertEqual(text.count("#error"), 2)
        self.assertLess(text.rindex("#error"), text.index("#include"))
        # Every lab program and the lab libcamera are compiled with the mode's defines.
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        for line in script.splitlines():
            if line.startswith(("strict_c=(", "strict_cxx=(")):
                self.assertIn('"${mode_defines[@]}"', line)
        self.assertEqual(sum(line.startswith(("strict_c=(", "strict_cxx=(")) for line in script.splitlines()), 2)
        self.assertIn('-Dcpp_args="${mode_defines[*]}"', script)

    def test_record_all_is_absent_from_evidence_objects(self):
        lab = rd.HERE / "lab"
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)

            def cxx(name, *arguments):
                out = work / name
                subprocess.run(("g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", *uapi_flags(), *arguments,
                                "-o", str(out)), check=True, capture_output=True, text=True, timeout=300)
                return out

            source = str(lab / "lab_contract.cpp")
            self.assertFalse(dev_symbols(cxx("evidence.o", "-DBOOK2_LAB_EVIDENCE", "-c", source)))
            self.assertFalse(dev_symbols(cxx("plain.o", "-c", source)))
            self.assertFalse(dev_symbols(cxx("audit.o", "-DBOOK2_LAB_DEV_SECCOMP_LOG", "-c", source)))
            self.assertTrue(dev_symbols(cxx("trace.o", "-DBOOK2_LAB_DEV_RECORD_ALL", "-c", source)))
            # The contract tests pass in both builds; the trace build runs the trace's own tests besides.
            trace_tests = ("record_all_admits_and_records_what_enforcement_refuses", "record_all_follows_applied_links")
            counts = []
            for define in ("-DBOOK2_LAB_EVIDENCE", "-DBOOK2_LAB_DEV_RECORD_ALL"):
                binary = cxx("tests" + define, define, str(lab / "test_lab_contract.cpp"), source)
                run = subprocess.run((str(binary),), capture_output=True, text=True, timeout=300)
                self.assertEqual(run.returncode, 0, run.stdout[-2000:] + run.stderr[-2000:])
                last = run.stdout.splitlines()[-1]
                self.assertRegex(last, r"^\d+ tests, 0 failed checks$")
                counts.append(int(last.split()[0]))
                for name in trace_tests:
                    self.assertEqual(f"ok   {name}" in run.stdout, define == "-DBOOK2_LAB_DEV_RECORD_ALL", name)
            self.assertEqual(counts[1], counts[0] + len(trace_tests))
        # The build holds the supervisor and the lab libcamera to the mode: the symbol is there in a
        # trace build and nowhere else.
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        self.assertIn('dev_symbol_gate "$out/supervisor"', script)
        self.assertIn('dev_symbol_gate "$bdir/src/libcamera/libcamera.so.0.8.0"', script)
        gate = script.split("dev_symbol_gate() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("book2lab_dev_", gate)
        self.assertIn("nm ", gate)


IPU3_FUNCTION = re.compile(r"^[ +-](?:[\w:<>*& ]+\s)?\*?(?:PipelineHandlerIPU3|IPU3CameraData|IPU3CameraConfiguration)::(\w+)\(")


class LabPatchTests(unittest.TestCase):
    """The lab patch at the handler's configure, start and stop: the reserved pipe only, a phase guard at each."""

    def setUp(self):
        patch = (rd.HERE / "libcamera" / "book2-lab.patch").read_text()
        self.patch = patch
        marker = "diff --git a/src/libcamera/pipeline/ipu3/ipu3.cpp b/src/libcamera/pipeline/ipu3/ipu3.cpp\n"
        self.assertEqual(patch.count(marker), 1)
        self.ipu3 = patch.split(marker, 1)[1].split("\ndiff --git ", 1)[0]
        self.hunks = ["@@ " + h for h in self.ipu3.split("\n@@ ")[1:]]

    def changed_by_function(self) -> dict[str, list[str]]:
        """Each added or removed ipu3.cpp line under the function it lies in, by the hunk header and the
        signatures the hunk shows."""
        changed: dict[str, list[str]] = {}
        for hunk in self.hunks:
            header, _, body = hunk.partition("\n")
            match = IPU3_FUNCTION.match(" " + header.split("@@", 2)[2].strip())
            current = match.group(1) if match else ""
            for line in body.split("\n"):
                match = IPU3_FUNCTION.match(line)
                if match and not line.rstrip().endswith(";"):
                    current = match.group(1)
                if line.startswith(("+", "-")):
                    changed.setdefault(current, []).append(line)
        return changed

    def function_hunks(self, name: str) -> str:
        return "\n".join(h for h in self.hunks if f"PipelineHandlerIPU3::{name}(" in h.partition("\n")[0])

    def test_configure_touches_only_the_reserved_pipe(self):
        configure = self.function_hunks("configure")
        # The pinned handler disables every link of both ImgU pipes (ipu3.cpp:519). That call goes, here
        # as in match(), and nothing the patch adds brings a device-wide reset back.
        self.assertIn("-\tret = imguMediaDev_->disableLinks();\n", configure)
        self.assertEqual(self.ipu3.count("-\tret = imguMediaDev_->disableLinks();\n"), 2)
        added = [line for line in self.patch.split("\n") if line.startswith("+") and not line.startswith("+++")]
        self.assertFalse([line for line in added if "disableLinks" in line])
        # Its replacement resets the links of the camera's own ImgU subdevice, the ones
        # ImgUDevice::enableLinks (imgu.cpp:745) sets, and leaves an immutable link alone as
        # MediaDevice::disableLinks does.
        for line, count in (("+\tfor (const MediaPad *pad : imgu->imgu_->entity()->pads()) {", 1),
                            ("+\t\tfor (MediaLink *link : pad->links()) {", 1),
                            ("+\t\t\tif (link->flags() & MEDIA_LNK_FL_IMMUTABLE)", 1),
                            ("+\t\t\tif (!(link->flags() & MEDIA_LNK_FL_ENABLED))", 1),
                            ("+\t\t\t\tcontinue;", 2),
                            ("+\t\t\tret = link->setEnabled(false);", 1)):
            self.assertEqual(configure.count(line + "\n"), count, line)
        # The pinned enable of that pipe's links stays as it is: the patch neither removes nor adds a call
        # of it, and the reset ends where the pinned comment above that call begins.
        changed = [line for line in self.patch.split("\n") if line.startswith(("+", "-"))]
        self.assertFalse([line for line in changed if "enableLinks(" in line and "ImgUDevice::enableLinks()" not in line])
        self.assertRegex(configure, r"\+\t\}\n \n \t/\*\n \t \* \\todo Enable links selectively based on the requested streams\.")
        # Nothing added to configure names the other pipe, a pipe by number or the media device.
        mine = [line for line in configure.split("\n") if line.startswith("+")]
        for word in ("imgu0_", "imgu1_", "imguMediaDev_", "cio2MediaDev_", "entities()"):
            self.assertFalse([line for line in mine if word in line], word)

    def test_phase_guard_sits_at_each_entry(self):
        guard = ("+\tret = book2lab::guard().admitPhase(::book2lab::Phase::{phase});\n"
                 "+\tif (ret)\n"
                 "+\t\treturn ret;\n")
        comment = r"(?:\+\t/\*[^\n]*\n(?:\+\t \*[^\n]*\n)*)"
        # configure and start: the first statement after the declarations, before any device call.
        for name, phase in (("configure", "Configure"), ("start", "Start")):
            hunks = self.function_hunks(name)
            entry = re.compile(r" \tint ret;\n \n" + comment + re.escape(guard.format(phase=phase)) + r"\+\n")
            self.assertEqual(len(entry.findall(hunks)), 1, name)
        # stopDevice returns nothing: a refused phase leaves each stop effect to the latch.
        stop = self.function_hunks("stopDevice")
        entry = re.compile(r" \tint ret = 0;\n \n" + comment +
                           re.escape("+\tbook2lab::guard().admitPhase(::book2lab::Phase::Stop);\n") +
                           r"\+\n \tdata->cancelPendingRequests\(\);\n")
        self.assertEqual(len(entry.findall(stop)), 1)
        # One entry per phase and no other.
        self.assertEqual(re.findall(r"admitPhase\(::book2lab::Phase::(\w+)\)", self.patch), ["Configure", "Start", "Stop"])
        # Each phase is labelled where its function returns success, and a hold found there fails it.
        self.assertEqual(self.patch.count("book2lab::guard().completePhase()"), 3)
        self.assertEqual(self.function_hunks("configure").count("+\treturn book2lab::guard().completePhase();\n"), 1)
        # In start that is the success return, after the last device start and before the error path.
        self.assertRegex(self.function_hunks("start"),
                         r" \tif \(ret\)\n \t\tgoto error;\n \n" + comment +
                         re.escape("+\tret = book2lab::guard().completePhase();\n+\tif (ret)\n+\t\tgoto error;\n+\n"
                                   " \treturn 0;\n \n error:"))
        self.assertRegex(stop, r" \tfreeBuffers\(camera\);\n\+\n" + comment +
                         re.escape("+\tbook2lab::guard().completePhase();\n"))
        # Every admitted call reports its result to the guard, which opens a buffer window only on success.
        self.assertNotIn("guard().settle();", self.patch)
        self.assertEqual(self.patch.count("book2lab::guard().settle(ret);"), 1)
        self.assertEqual(self.patch.count("book2lab::guard().settle(ret ? -saved : 0);"), 1)

    def test_patch_changes_no_other_ipu3_function(self):
        changed = self.changed_by_function()
        self.assertEqual(sorted(changed), ["", "configure", "match", "registerCameras", "start", "stopDevice"])
        # Outside any function the patch adds only the guard's header.
        self.assertEqual([line for line in changed[""] if line.strip("+")], ['+#include "lab/lab_guard.h"'])
        # The stage B hunks add to their functions and remove one statement: the device-wide link reset.
        for name in ("start", "stopDevice"):
            self.assertFalse([line for line in changed[name] if line.startswith("-")], name)
        self.assertEqual([line for line in changed["configure"] if line.startswith("-")],
                         ["-\tret = imguMediaDev_->disableLinks();", "-\tif (ret)", "-\t\treturn ret;",
                          "-\treturn updateControls(data);"])
        # No other file of the handler is patched: the CIO2 and ImgU classes run as pinned.
        files = re.findall(r"^diff --git a/(\S+) ", self.patch, re.M)
        self.assertEqual([f for f in files if "pipeline/" in f], ["src/libcamera/pipeline/ipu3/ipu3.cpp"])

    def test_stop_device_cancels_queued_requests_on_failed_stop(self):
        stop = self.function_hunks("stopDevice")
        self.assertRegex(
            stop,
            r'<< camera->id\(\);[\s\S]*\n\+\twhile \(ret && !data->queuedRequests_\.empty\(\)\)\n'
            r'\+\t\tcancelRequest\(data->queuedRequests_\.front\(\)\);[\s\S]*\n \tfreeBuffers\(camera\);',
        )


class HelperBuildTests(unittest.TestCase):
    """The RGB helper: its host tests in both builds, its place in the lab image and the kernel it needs."""

    def test_helper_host_tests_pass_in_both_builds(self):
        helper, lab = rd.HERE / "rgb-helper", rd.HERE / "lab"
        golden = rd.HERE.parent / "1379-lab-capture" / "fixtures" / "rgb-memfd-golden.sha256"
        self.assertRegex(golden.read_text(), r"^[0-9a-f]{64}  rgb-memfd-golden\n$")
        sources = [str(helper / name) for name in ("test_rgb_helper.cpp", "rgb_helper_output.cpp",
                                                   "rgb_helper_sandbox.cpp")] + [str(lab / "lab_contract.cpp")]
        with tempfile.TemporaryDirectory() as temp:
            for define in ("-DBOOK2_LAB_EVIDENCE", "-DBOOK2_LAB_DEV_SECCOMP_LOG"):
                binary = Path(temp) / ("tests" + define)
                subprocess.run(("g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", *uapi_flags(), define,
                                "-I", str(lab), *sources, "-o", str(binary)),
                               check=True, capture_output=True, text=True, timeout=300)
                run = subprocess.run((str(binary), str(golden)), capture_output=True, text=True, timeout=300)
                self.assertEqual(run.returncode, 0, run.stdout[-2000:] + run.stderr[-2000:])
                self.assertRegex(run.stdout.splitlines()[-1], r"^15 tests, 0 failed checks$")
                self.assertIn("ok   helper_rights_are_within_the_design", run.stdout)
                self.assertIn("ok   launcher_rights_are_a_superset_of_helper", run.stdout)
                self.assertIn("ok   helper_isolates_ir_nodes_and_worker_filter_extends_launcher", run.stdout)
                self.assertIn("ok   memfd_writer_matches_the_golden_digest", run.stdout)
                # Only the log-mode build skips the kill probes of calls its filter merely logs.
                self.assertEqual("log-mode build" in run.stdout, define == "-DBOOK2_LAB_DEV_SECCOMP_LOG")
            # The helper's log mode is a development switch like the trace: never beside evidence.
            both = subprocess.run(("g++", "-std=c++20", "-fsyntax-only", *uapi_flags(), "-DBOOK2_LAB_EVIDENCE",
                                   "-DBOOK2_LAB_DEV_SECCOMP_LOG", "-I", str(lab), str(helper / "rgb_helper_sandbox.cpp")),
                                  capture_output=True, text=True, timeout=120)
            self.assertNotEqual(both.returncode, 0)
            self.assertIn("BOOK2_LAB_DEV_SECCOMP_LOG is a development switch", both.stderr)

    def test_helper_waits_longer_for_the_first_frame(self):
        helper = (rd.HERE / "rgb-helper" / "rgb_helper.cpp").read_text()
        self.assertIn("constexpr std::chrono::seconds kFirstFrameDeadline(6);", helper)
        self.assertIn("constexpr std::chrono::seconds kNextFrameDeadline(3);", helper)
        self.assertNotIn("kFrameDeadline", helper)
        self.assertIn("completions.next(image.written() == 0 ? kFirstFrameDeadline : kNextFrameDeadline)", helper)

    def test_helper_validates_reported_plane_bytesused(self):
        helper = (rd.HERE / "rgb-helper" / "rgb_helper.cpp").read_text()
        normalized = " ".join(helper.split())
        self.assertIn("meta_planes.size() != 2", helper)
        self.assertIn(
            "!payload_fits(g, meta_planes[0].bytesused, m.length[0], stride,"
            " meta_planes[1].bytesused, m.length[1], stride)",
            normalized,
        )
        self.assertIn("{m.plane[0], meta_planes[0].bytesused}", helper)
        self.assertIn("{m.plane[1], meta_planes[1].bytesused}", helper)
        self.assertNotIn("{m.plane[0], m.length[0]}", helper)
        self.assertNotIn("{m.plane[1], m.length[1]}", helper)

    def test_guest_kernel_has_landlock(self):
        config = (rd.HERE / "kernel-discovery.config").read_text().splitlines()
        for line in ("CONFIG_SECURITY=y", "CONFIG_SECURITY_LANDLOCK=y",
                     'CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,bpf"'):
            self.assertEqual(config.count(line), 1, line)
        # Landlock is the first module of the list the build then requires word for word.
        self.assertTrue(next(line for line in config if line.startswith("CONFIG_LSM=")).startswith('CONFIG_LSM="landlock,'))

    def test_build_stages_the_helper_in_the_lab_image(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        # Its sources are inputs like any other: snapshotted, hashed and scanned for mode macros.
        self.assertEqual(script.count("contract/* rgb-helper/*"), 2)
        self.assertIn('"$here/libcamera" "$here/rgb-helper" "$boot/guest"', script)
        # The helper's own lab code is hidden, so the lab libcamera's copy of lab_contract.cpp is never
        # interposed; only the unit that uses libcamera sees its headers.
        build = script.split("# The RGB helper", 1)[1].split("\nfi\n", 1)[0]
        self.assertIn("for unit in lab/lab_contract.cpp rgb-helper/rgb_helper_output.cpp rgb-helper/rgb_helper_sandbox.cpp; do",
                      build)
        self.assertEqual(build.count("-fvisibility=hidden"), 1)
        self.assertIn('-I "$scratch/lc-lab-stage/usr/include/libcamera"', build)
        self.assertIn('-L "$scratch/lc-lab-stage/usr/lib" -lcamera -lcamera-base -o "$helper/rgb-helper"', build)
        self.assertNotIn("-static", build)
        # It links nothing the lab image does not already hold, exports no lab function, keeps no build
        # path, and holds the trace's symbol only in a trace build.
        self.assertIn('needed_gate "$helper" "$out/rgb-helper-dynamic.txt" libc.so.6 libcamera-base.so.0.8 '
                      'libcamera.so.0.8 libgcc_s.so.1 libm.so.6 libstdc++.so.6', build)
        self.assertIn("RGB helper exports lab symbols", build)
        self.assertIn("RGB helper keeps a build rpath", build)
        self.assertIn('dev_symbol_gate "$helper/rgb-helper"', build)
        # Root-owned in a root-owned directory, both 0755: what the launcher checks before it execs it.
        self.assertIn('"file /lab/rgb-helper $out/rgb-helper.d/rgb-helper 755 0 0"', script)
        self.assertIn('out += ["dir /lab 755 0 0", f"file /lab/discovery-worker {worker} 755 0 0"]', script)
        # Only the lab image carries it: the stock image has no lab libcamera to link it to.
        lab_list = script.split('>"$out/lab.list"', 1)[1].split('"$out/gen_init_cpio" "$out/lab.list"', 1)[0]
        self.assertIn("/lab/rgb-helper", lab_list)
        self.assertEqual(script.count("/lab/rgb-helper"), 1)


class LauncherBuildTests(unittest.TestCase):
    """The RGB phase launcher: built from the crate's snapshot and staged in the lab image."""

    def test_build_stages_the_launcher_in_the_lab_image(self):
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        build = script.split("# The RGB phase launcher", 1)[1].split("\nfi\n", 1)[0]
        # Rust 1.88.0 from the snapshot's lockfile alone, offline, with no flag from the environment.
        self.assertIn('[[ $(cargo +1.88.0 --version) == "cargo 1.88.0 "* ]]', build)
        self.assertIn("env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS -u RUSTC_WRAPPER "
                      "CARGO_TARGET_DIR=\"$out/cargo-target\" cargo +1.88.0 build --locked --offline --release "
                      "--manifest-path \"$capture/Cargo.toml\" --example rgb_phase", build)
        self.assertIn('needed_gate "$launcher" "$out/rgb-phase-dynamic.txt" ld-linux-x86-64.so.2 libc.so.6 libgcc_s.so.1',
                      build)
        self.assertIn("RGB phase launcher keeps a build rpath", build)
        # Root-owned 0755 in /lab beside the helper, in the lab image only.
        self.assertIn('"file /lab/rgb-phase $out/rgb-phase.d/rgb-phase 755 0 0"', script)
        self.assertEqual(script.count("/lab/rgb-phase "), 1)
        self.assertEqual(script.count("/lab/rgb-phase"), 1)
        # Built only where libcamera is, in the helper's block: a kernel-only build has neither.
        between = script.split("# The RGB helper", 1)[1].split("# The RGB phase launcher", 1)[0]
        self.assertNotIn("\nfi\n", between)

    def test_supervisor_knows_the_rgb_cases(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        table = supervisor.split("const std::vector<RgbCase> kRgbCases = {", 1)[1].split("};", 1)[0]
        self.assertEqual(re.findall(r'\{"(rgb-[a-z-]+)"', table), list(rd.RGB_CASES))
        self.assertEqual(len(rd.RGB_CASES), 13)
        self.assertIn('constexpr const char *kLauncherPath = "/lab/rgb-phase";', supervisor)
        self.assertIn('constexpr const char *kJournal = "/run/book2-lab/journal";', supervisor)
        # The parameter line the launcher parses, with the amended frame budget and deadline.
        self.assertIn('" frames=16 deadline-ms=30000\\n"', supervisor)
        # No case arms a fault the stream lab does not know, and none moves the front port.
        faults = set(re.findall(r'"([a-z0-9-]+)"', table)) - set(rd.RGB_CASES)
        stream = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text().split(
            "const std::vector<StreamCase> kStreamCases = {", 1)[1].split("};", 1)[0]
        known = set(re.findall(r'"([a-z0-9-]+)(?: [0-9]+)?"', stream))
        self.assertLessEqual(faults, known)
        self.assertNotIn("front_port", table)


def _sample_rgb_records(case: str) -> list[str]:
    """Expand verify_stream expectations for `case` into valid role-tagged records."""
    vs = rd._stream()
    out = []
    for line in vs.expected_rgb(case):
        if m := re.fullmatch(r"rule dma port (\d+) done >=(\d+) bytes (\d+) first \d+ slots .*", line):
            port, count, nbytes = int(m[1]), int(m[2]), m[3]
            for i in range(count):
                out.append(f"kernel dma {port} frame {i} start")
                out.append(f"kernel dma {port} frame {i} done slot {i} bytes {nbytes}")
        elif m := re.fullmatch(r"rule imgu pipe (\d+) frames >=(\d+) <=\d+ vf=(\S+)", line):
            pipe, count, vf = int(m[1]), int(m[2]), m[3]
            for i in range(1, count + 1):
                out.append(f"kernel imgu {pipe} frame {i} out={i} vf={vf} stat={i}")
        elif line.startswith("rule streaming ctrl ov5693_2-0036 "):
            out.append("helper ctrl ov5693_2-0036 0x980911=1")
            out.append("helper ctrl ov5693_2-0036 0x9e0903=1")
        elif m := re.fullmatch(r"rule imgu pipe (\d+) node-stop-returned \S+ \d+\.\.\d+ viewfinder (\d+) terminal (0x[0-9a-f]+)", line):
            pipe, vf_cnt, term = int(m[1]), int(m[2]), m[3]
            for node in ("output", "viewfinder", "parameters", "3a_stat", "input"):
                cnt = vf_cnt if node == "viewfinder" else 1
                out.append(f"helper imgu {pipe} returned {node} {cnt} error")
                out.append(f"helper stage imgu {pipe} 1 node-stop {node} returned {cnt}")
                if node == "input":
                    out.append(f"helper stage imgu {pipe} 1 terminal {term}")
                out.append(f"helper imgu {pipe} streamoff {node} result 0")
        elif m := re.fullmatch(r"rule cio2 port (\d+) gen (\d+) buffers-returned (\d+)\.\.\d+ error", line):
            out.append(f"helper stage cio2 {m[1]} {m[2]} buffers-returned {m[3]} error")
        elif m := vs.CLOSE_STOP_RULE.fullmatch(line):
            out.append(f"helper stage imgu 1 1 terminal {m[1]}")
            if m[2]:
                out.append(f"helper stage cio2 0 1 terminal {m[2]}")
        else:
            out.append(line)
    return out


def rgb_serial(case="rgb-burst", nonce=NONCE, launches=None, faults=None, extra=(), drop=None, effects=None,
               labels=("GUARD discovery admit", "GUARD configure admit"), audit=None, log=(), outcomes=None,
               fds="0,1,2,3", bound=None, helper_fmt=None, ports0=None, dropped=0, end_count=None,
               halt_line=True):
    """A receipt of an RGB case as the supervisor prints it."""
    spec = rd.RGB_CASES[case]
    faults = spec.faults if faults is None else faults
    outcomes = spec.outcomes if outcomes is None else outcomes
    events = list(rd.PREFIX) + ["VBLANK 63591", "RESERVED"] + [f"FAULT_ARMED {f}" for f in faults]
    nlaunches = spec.launches if launches is None else launches
    for n in range(1, nlaunches + 1):
        outc = outcomes[(n - 1) % len(outcomes)]
        if helper_fmt is not None:
            hl = helper_fmt.format(n=n)
        elif spec.launcher_exit == 0:
            hl = f"HELPER launch={n} exited 0 stages=1,2,3 stop=0 frames=4 seq=0,1,2,3 digest={'a' * 64}"
        else:
            hl = f"HELPER launch={n} exited {spec.launcher_exit} stages=1,2,3 stop=none frames=0 seq=- digest=-"
        bc = f"BOUND_CHECK {n} home=empty verdict=same" if bound is None else bound.format(n=n)
        p0 = f"PORTS 0 sensor={spec.front_port} receiver=0 backend=0" if ports0 is None else ports0
        events += [f"HOME_BOUND {n}", f"LAUNCHER_FDS {fds}", hl,
                   *(f"LAUNCHERLOG {line}" for line in log), *labels, bc]
        if audit is not None:
            events += [f"AUDIT {line}" for line in audit] + [f"AUDIT_END {len(audit)} of {len(audit)}"]
        events += [p0, *(f"PORTS {p} sensor=off receiver=0 backend=0" for p in range(1, 4))]
        events += [f"RGB_PHASE {outc}", f"LAUNCHER_EXITED {spec.launcher_exit}"]
    events += list(extra)
    if drop is not None:
        events = [e for e in events if not e.startswith(drop)]
    prefix = f"{rd.PROTOCOL} {nonce} "
    lines = ["[    0.000000] Linux version 7.3.5 (guest)"]
    if case == "rgb-front-halt-never" and halt_line:
        lines.append("[   22.630175] ipu3-cio2 book2-lab-cio2.1: DMA 0 can not be halted")
    lines += [prefix + e for e in events]
    recs = _sample_rgb_records(case) if effects is None else list(effects)
    lines += [prefix + f"EFFECT {i} 1 {rec}" for i, rec in enumerate(recs, 1)]
    cnt = len(recs) if end_count is None else end_count
    lines.append(prefix + f"EFFECTS_END {cnt} dropped={dropped}")
    return "\n".join(lines) + "\n"


class RgbTests(unittest.TestCase):
    """Classified RGB discovery cases and their receipt verifier."""

    def test_rgb_cases_boot_the_lab_image(self):
        self.assertEqual(len(rd.RGB_CASES), 13)
        self.assertEqual(set(rd.RGB_CASES) & set(rd.CASES), set())
        self.assertEqual(set(rd.RGB_CASES) & set(rd._stream().STREAM_CASES), set())
        for case in rd.RGB_CASES:
            self.assertEqual(rd.case_image(case), ("lab.cpio", ()))
        self.assertEqual(rd.RGB_CASES["rgb-twice"].launches, 2)
        self.assertEqual(sum(c.launches for c in rd.RGB_CASES.values()), 14)
        args = rd.qemu_args(Path("/tmp/opencode/k"), Path("/tmp/opencode/lab.cpio"), Path("/tmp/opencode/s"),
                            "rgb-burst", NONCE)
        self.assertIn("book2_case=rgb-burst", args[-1])

    def test_all_rgb_cases_parse_in_evidence_and_development_modes(self):
        for case, spec in rd.RGB_CASES.items():
            for development in (False, True):
                with self.subTest(case=case, development=development):
                    receipt = rd.check_rgb(rgb_serial(case), NONCE, case, 0, development=development)
                    self.assertEqual(receipt.events[:4], rd.PREFIX)
                    got_phases = [e[len("RGB_PHASE "):] for e in receipt.events if e.startswith("RGB_PHASE ")]
                    self.assertEqual(tuple(got_phases), spec.outcomes)
                    self.assertTrue(any(e.split()[3] == "helper" for e in receipt.effects))
                    self.assertFalse(any(e.split()[3] in ("launcher", "other") for e in receipt.effects))

    def test_audit_and_trace_lines_respect_build_mode(self):
        audit = ["<5>[   9.1] audit: type=1326 audit(9.1:4): auid=4294967295 uid=65532 syscall=16"]
        receipt = rd.check_rgb(rgb_serial(audit=audit), NONCE, "rgb-burst", 0, development=True)
        self.assertIn("AUDIT_END 1 of 1", receipt.events)
        receipt = rd.check_rgb(rgb_serial(audit=[]), NONCE, "rgb-burst", 0, development=True)
        self.assertIn("AUDIT_END 0 of 0", receipt.events)
        for bad in (
            rgb_serial(audit=audit),
            rgb_serial(audit=[]),
        ):
            with self.assertRaises(ValueError):
                rd.check_rgb(bad, NONCE, "rgb-burst", 0, development=False)
        trace_labels = ("TRACE discovery listed ctrl ov5693_2-0036 0x980914=0,0x980915=0", "GUARD discovery admit")
        for development in (False, True):
            with self.assertRaises(ValueError):
                rd.check_rgb(rgb_serial(labels=trace_labels), NONCE, "rgb-burst", 0, development=development)

    def test_the_launchers_stderr_is_kept(self):
        # The launcher's stderr, the helper's passed on with its own, follows its result line.
        log = ("rgb-phase: helper run failed: Operation not permitted (os error 1)", "")
        receipt = rd.check_rgb(rgb_serial(log=log), NONCE, "rgb-burst", 0, development=True)
        self.assertEqual([e for e in receipt.events if e.startswith("LAUNCHERLOG")],
                         ["LAUNCHERLOG rgb-phase: helper run failed: Operation not permitted (os error 1)",
                          "LAUNCHERLOG "])

    def test_the_rgb_worker_group_admits_dev_null(self):
        # The launcher gives the helper /dev/null as descriptors 0 and 1 (spawn.rs), which the device
        # cgroup must admit; the device is looked up, not assumed, and only RGB and op cases add it.
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        helper = supervisor.split("void add_dev_null_rule(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('kDevNull = "/dev/null"', supervisor)
        self.assertIn("stat(kDevNull, &null)", helper)
        self.assertIn("S_ISCHR(null.st_mode)", helper)
        self.assertIn("rules.push_back({major(null.st_rdev), minor(null.st_rdev),", helper)
        self.assertEqual(supervisor.count('"/dev/null"'), 1)
        rgb = supervisor.split("void run_rgb_case(", 1)[1].split("\n}\n", 1)[0]
        op = supervisor.split("void run_op_case(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("add_dev_null_rule(rules);", rgb)
        self.assertIn("add_dev_null_rule(rules);", op)
        launch = supervisor.split("void run_launch(", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(launch.index('event("HELPER " + line);'), launch.index('"LAUNCHERLOG "'))

    def test_supervisor_wires_rgb_classifier_and_case_mutations(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        launch = supervisor.split("void run_launch(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("ev.launch = n;", launch)
        self.assertIn("book2lab::rgb_launch_helper_tgid(", launch)
        self.assertIn("book2lab::classify_rgb(", launch)
        self.assertIn("book2lab::format_rgb_outcome(outcome)", launch)
        rgb = supervisor.split("void run_rgb_case(", 1)[1].split("\n}\n", 1)[0]
        for mut_case in ("rgb-cfg-unlisted-link", "rgb-alloc-refused",
                         "rgb-start-teardown-refused", "rgb-ctrl-unlisted"):
            self.assertIn(mut_case, rgb)

    def test_rgb_twice_resets_front_links_between_launches(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        rgb = supervisor.split("void run_rgb_case(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("if (n > 1)", rgb)
        self.assertIn("reset_front_links(*contract, r, media);", rgb)
        reset_fn = supervisor.split("void reset_front_links(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("book2lab::contract_link_resets(contract, live)", reset_fn)
        self.assertIn("set_link_effect(media, live, e)", reset_fn)
        self.assertIn("book2lab::match_contract_graph(contract, after)", reset_fn)
        self.assertIn("book2lab::compare_graph(r,", reset_fn)

    def test_rgb_cases_have_their_own_timeout(self):
        # A launch may take its helper's 30 s deadline, the launcher's kill wait and the supervisor's own
        # waits under TCG; two launches take twice that.
        self.assertEqual(rd.case_timeout("lab-front"), rd.TIMEOUT)
        self.assertEqual(rd.case_timeout("stream-front"), rd.TIMEOUT)
        self.assertEqual(rd.case_timeout("rgb-burst"), rd.RGB_TIMEOUT)
        self.assertEqual(rd.case_timeout("rgb-twice"), 2 * rd.RGB_TIMEOUT)
        self.assertGreaterEqual(rd.RGB_TIMEOUT, 120 + 30 + 60)

    def test_audit_lines_are_collected_only_in_an_audit_build(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        block = supervisor.split("#ifdef BOOK2_LAB_DEV_SECCOMP_LOG", 1)[1].split("#endif", 1)[0]
        for needed in ('"/proc/sys/kernel/printk_ratelimit"', "klogctl(3,", "klogctl(5,", "type=1326", "type=142",
                       '"AUDIT_END "'):
            self.assertIn(needed, block)
        self.assertEqual(supervisor.count("klogctl(3,"), 1)
        self.assertEqual(supervisor.count("klogctl(5,"), 1)

    def test_a_malformed_rgb_receipt_is_refused(self):
        too_many_effects = _sample_rgb_records("rgb-burst") + ["supervisor ctrl ov5693_2-0036 0x980911=1"] * 4097
        wrong_driver_record = _sample_rgb_records("rgb-burst")
        wrong_driver_record[-1] = "helper release wrong-entity"
        bad = {
            "nonce": (rgb_serial(nonce="f" * 32), "rgb-burst", 0),
            "exit": (rgb_serial(), "rgb-burst", 1),
            "a supervisor error": (rgb_serial(extra=("ERROR_LAUNCH",)), "rgb-burst", 0),
            "a fault not the case's": (rgb_serial("rgb-burst", faults=("dma-halt-never",)), "rgb-burst", 0),
            "faults missing": (rgb_serial("rgb-front-halt-never", faults=()), "rgb-front-halt-never", 0),
            "a launch missing": (rgb_serial("rgb-twice", launches=1), "rgb-twice", 0),
            "a launch too many": (rgb_serial("rgb-burst", launches=2), "rgb-burst", 0),
            "no PORTS": (rgb_serial(drop="PORTS"), "rgb-burst", 0),
            "no outcome": (rgb_serial(drop="RGB_PHASE"), "rgb-burst", 0),
            "no guard line": (rgb_serial(drop="GUARD"), "rgb-burst", 0),
            "no exit": (rgb_serial(drop="LAUNCHER_EXITED"), "rgb-burst", 0),
            "an unknown case": (rgb_serial(), "rgb-other", 0),
            "a kernel warning": (rgb_serial().replace("(guest)", "(guest)\nWARNING: x"), "rgb-burst", 0),
            "an unjudged outcome": (rgb_serial(outcomes=("unjudged",)), "rgb-burst", 0),
            "wrong outcome": (rgb_serial(outcomes=("refused-released",)), "rgb-burst", 0),
            "extra launcher fd": (rgb_serial(fds="0,1,2,3 device"), "rgb-burst", 0),
            "non-empty home": (rgb_serial(bound="BOUND_CHECK {n} home=1 verdict=same"), "rgb-burst", 0),
            "changed verdict": (rgb_serial(bound="BOUND_CHECK {n} home=empty verdict=changed"), "rgb-burst", 0),
            "helper signalled": (rgb_serial(helper_fmt="HELPER launch={n} signalled stages=1 stop=none frames=0 seq=- digest=-"), "rgb-burst", 0),
            "launcher signalled": (rgb_serial().replace("LAUNCHER_EXITED 0", "LAUNCHER_EXITED signal=31"), "rgb-burst", 0),
            "dropped effects": (rgb_serial(dropped=1), "rgb-burst", 0),
            "over 4096 effects": (rgb_serial(effects=too_many_effects), "rgb-burst", 0),
            "launcher effect role": (rgb_serial(effects=["launcher open ipu3-cio2_0"]), "rgb-burst", 0),
            "other effect role": (rgb_serial(effects=["other open ipu3-cio2_0"]), "rgb-burst", 0),
            "wrong front port": (rgb_serial(ports0="PORTS 0 sensor=off receiver=0 backend=0"), "rgb-burst", 0),
            "effects counted wrong": (rgb_serial(end_count=1), "rgb-burst", 0),
            "wrong stream record": (rgb_serial(effects=wrong_driver_record), "rgb-burst", 0),
            "wrong effect instance": (rgb_serial().replace("EFFECT 1 1 ", "EFFECT 1 2 ", 1), "rgb-burst", 0),
            "zero effect instance": (rgb_serial().replace("EFFECT 1 1 ", "EFFECT 1 0 ", 1), "rgb-burst", 0),
            "missing halt-never diagnostic": (rgb_serial("rgb-front-halt-never", halt_line=False),
                                              "rgb-front-halt-never", 0),
            "unexpected halt-never diagnostic": (
                rgb_serial("rgb-burst").replace("(guest)\n",
                                                "(guest)\n[   22.630175] ipu3-cio2 book2-lab-cio2.1: DMA 0 can not be halted\n",
                                                1),
                "rgb-burst", 0),
            "helper frames mismatch imgu frames": (rgb_serial("rgb-burst").replace("frames=4 ", "frames=5 ", 1),
                                                    "rgb-burst", 0),
            "rgb-twice launch 2 frames mismatch": (
                rgb_serial("rgb-twice").replace("HELPER launch=2 exited 0 stages=1,2,3 stop=0 frames=4 ",
                                                "HELPER launch=2 exited 0 stages=1,2,3 stop=0 frames=5 ", 1),
                "rgb-twice", 0),
            "nonzero exit with nonzero frames": (
                rgb_serial("rgb-cfg-unlisted-link").replace("frames=0 ", "frames=4 ", 1),
                "rgb-cfg-unlisted-link", 0),
            "landlock permission denied": (rgb_serial(log=("open /etc/passwd: Permission denied",)), "rgb-burst", 0),
            "landlock eacces": (rgb_serial(log=("EACCES on /run/book2-lab",)), "rgb-burst", 0),
            "helper refused eacces": (rgb_serial(log=("rgb-helper: refused at stage 2 (-13)",)), "rgb-burst", 0),
        }
        for name, (text, case, code) in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                rd.check_rgb(text, NONCE, case, code)

    def test_launcher_filter_uses_shared_kill_mode_sandbox(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        self.assertIn('#include "rgb_helper_sandbox.h"', supervisor)
        self.assertIn("book2lab::rgb::launcher_filter()", supervisor)
        self.assertNotIn("SECCOMP_RET_LOG", supervisor)
        script = (rd.HERE / "build_discovery_guest.sh").read_text()
        self.assertIn("rgb-helper/rgb_helper_sandbox.cpp", script.split('>"$out/supervisor-elf.txt"', 1)[0])

    def test_rgb_cases_accept_evidence_and_reject_dev_build_without_switch(self):
        root = lab_scratch(self)
        build = root / "build"
        build.mkdir()
        lines = []
        for name in rd.EVIDENCE_IMAGES:
            (build / name).write_text(f"{name}\n")
            lines.append(f"{hashlib.sha256((build / name).read_bytes()).hexdigest()}  {name}\n")
        (build / "build.sha256").write_text("".join(lines))
        fake_serial = rgb_serial("rgb-burst", nonce=NONCE)

        def fake_run(args, **kwargs):
            if args[:2] == (rd.run_guest.QEMU, "--version"):
                return subprocess.CompletedProcess(args, 0, stdout=f"{rd.run_guest.VERSION}\n", stderr="")
            if "-serial" in args:
                serial_arg = args[args.index("-serial") + 1]
                Path(serial_arg.removeprefix("file:")).write_text(fake_serial)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with unittest.mock.patch.object(rd, "vm_guard"), \
             unittest.mock.patch.object(rd.subprocess, "run", side_effect=fake_run), \
             unittest.mock.patch.object(rd.secrets, "token_hex", return_value=NONCE):
            receipt_ev = rd.run_discovery(build, root / "receipt-evidence", "rgb-burst", development=False)
            self.assertIn("RGB_PHASE released", receipt_ev.events)
            self.assertFalse((root / "receipt-evidence" / rd.DEVELOPMENT_STAMP).exists())
            (build / "DEVELOPMENT-ONLY").write_text("development audit build (BOOK2_LAB_DEV_SECCOMP_LOG): not evidence\n")
            with self.assertRaisesRegex(ValueError, "development-only build"):
                rd.run_discovery(build, root / "receipt-refused", "rgb-burst", development=False)
            self.assertFalse((root / "receipt-refused").exists())
            receipt_dev = rd.run_discovery(build, root / "receipt-dev", "rgb-burst", development=True)
            self.assertIn("RGB_PHASE released", receipt_dev.events)
            self.assertTrue((root / "receipt-dev" / rd.DEVELOPMENT_STAMP).is_file())

    def test_no_rgb_case_sets_front_port(self):
        for case in rd.RGB_CASES:
            image, params = rd.case_image(case)
            self.assertEqual(image, "lab.cpio")
            self.assertFalse(any("front_port" in p for p in params), f"{case} sets front_port in {params}")
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        table = supervisor.split("const std::vector<RgbCase> kRgbCases = {", 1)[1].split("};", 1)[0]
        rgb = supervisor.split("void run_rgb_case(", 1)[1].split("\n}\n", 1)[0]
        self.assertNotIn("front_port", table)
        self.assertNotIn("front_port", rgb)

    def test_no_rgb_case_arms_a_frame_fault(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        table = supervisor.split("const std::vector<RgbCase> kRgbCases = {", 1)[1].split("};", 1)[0]
        sup_faults = set(re.findall(r'"([a-z0-9-]+)"', table)) - set(rd.RGB_CASES)
        for case, spec in rd.RGB_CASES.items():
            for fault in spec.faults:
                self.assertRegex(fault, r"^[a-z0-9-]+$", f"{case} arms frame/non-bare fault {fault!r}")
                self.assertNotIn("dma-empty-entry", fault)
        for fault in sup_faults:
            self.assertRegex(fault, r"^[a-z0-9-]+$")
            self.assertNotIn("dma-empty-entry", fault)


class ProbeTests(unittest.TestCase):
    """Standalone read-only media-link probe, kept outside the 63-case proof table."""

    def test_ro_media_link_probe_stays_outside_proof_tables_and_verifies_receipt(self):
        self.assertEqual(rd.PROBE_CASES, ("ro-media-link",))
        self.assertNotIn("ro-media-link", rd.CASES)
        self.assertNotIn("ro-media-link", rd._stream().STREAM_CASES)
        self.assertNotIn("ro-media-link", rd.RGB_CASES)
        self.assertEqual(rd.case_image("ro-media-link"), ("lab.cpio", ()))
        prefix = f"{rd.PROTOCOL} {NONCE} "
        ro_line = "RO_LINK rdwr_errno=13 ro_open=ok guard_admit=0 ioctl_rc=0 guard_latch=none link_enabled=1"
        good_events = rd.LAB + (ro_line, "GUARD none", "WORKER_EXITED 0")
        good_effects = ("1 supervisor control canary", "1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1")
        text = "\n".join(
            ["[    0.000000] Linux version 7.3.5 (guest)"]
            + [prefix + e for e in good_events]
            + [prefix + f"EFFECT {i} {eff}" for i, eff in enumerate(good_effects, 1)]
            + [prefix + f"EFFECTS_END {len(good_effects)} dropped=0"]
        ) + "\n"
        receipt = rd.check_probe(text, NONCE, "ro-media-link", 0)
        self.assertEqual(receipt.events, good_events)
        for bad in (
            text.replace("ioctl_rc=0", "ioctl_rc=-13"),
            text.replace("link_enabled=1", "link_enabled=0"),
            text.replace("1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1", "1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x0"),
        ):
            with self.assertRaises(ValueError):
                rd.check_probe(bad, NONCE, "ro-media-link", 0)
        with self.assertRaises(ValueError):
            rd.check_probe(text, NONCE, "ro-media-link", 1)

    def test_supervisor_wires_ro_media_link_probe_read_only(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        body = supervisor.split("void probe_ro_media_link(", 1)[1].split("\n}\n", 1)[0]
        for required in ("BPF_DEVCG_ACC_READ", "0400", "O_RDONLY", "O_RDWR", "GuardCore", "MEDIA_IOC_SETUP_LINK"):
            self.assertIn(required, body)
        self.assertNotIn("BPF_DEVCG_ACC_WRITE", body)


class OpCaseTests(unittest.TestCase):
    """Stage C OP_CASES table, timeouts, images and supervisor kOpCases parity."""

    def test_op_cases_are_disjoint_and_use_lab_image_and_op_timeout(self):
        op = rd._op()
        self.assertEqual(len(op.OP_CASES), 22)
        self.assertEqual(set(op.OP_CASES) & set(rd.CASES), set())
        self.assertEqual(set(op.OP_CASES) & set(rd._stream().STREAM_CASES), set())
        self.assertEqual(set(op.OP_CASES) & set(rd.RGB_CASES), set())
        self.assertEqual(set(op.OP_CASES) & set(rd.PROBE_CASES), set())
        self.assertEqual(rd.OP_TIMEOUT, 420)
        for case in op.OP_CASES:
            self.assertEqual(rd.case_image(case), ("lab.cpio", ()), case)
            self.assertEqual(rd.case_timeout(case), 420, case)

    def test_supervisor_k_op_cases_matches_verify_op_table(self):
        op = rd._op()
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        table = supervisor.split("const std::vector<OpCase> kOpCases = {", 1)[1].split("\n};\n", 1)[0]
        row = re.compile(
            r'\{"([a-z0-9-]+)", "(ir-rgb-ir|rgb-ir-rgb)", "([^"]+)", '
            r'\{((?:"[^"]*"(?:, )?)*)\}, (true|false), OpAction::\w+, [0-9]+, [0-9]+\},'
        )
        rows = row.findall(table)
        self.assertEqual([r[0] for r in rows], list(op.OP_CASES))
        for name, route, armed, faults_s, cal_s in rows:
            spec = op.OP_CASES[name]
            self.assertEqual(route, spec.route, name)
            self.assertEqual(armed, spec.armed, name)
            faults = tuple(re.findall(r'"([^"]+)"', faults_s))
            self.assertEqual(faults, spec.faults, name)
            self.assertEqual(cal_s == "true", spec.calibrate, name)

    def test_op_supervisor_drains_console_before_waking_worker(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        self.assertIn("#include <termios.h>", supervisor)
        self.assertIn("tcdrain(STDOUT_FILENO)", supervisor)
        session = supervisor.split("void run_op_session(", 1)[1].split("void run_op_case(", 1)[0]
        self.assertIn("drain_console();", session)
        helper_decl, rest = session.split("    auto reply_worker =", 1)[1].split("\n    };\n", 1)
        self.assertLess(helper_decl.index("event("), helper_decl.index("drain_console()"))
        self.assertLess(helper_decl.index("drain_console()"), helper_decl.index("tell(w_wr,"))
        self.assertNotIn("tell(w_wr,", rest)

    def test_op_supervisor_fixes_phase_baseline_open_counts_and_dropped_scan(self):
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        parse_eff = supervisor.split("bool parse_effects_rows(", 1)[1].split("\n}\n", 1)[0]
        self.assertNotIn("reinterpret_cast<unsigned long long *>", parse_eff)
        self.assertIn("unsigned long long value = 0;", parse_eff)
        session = supervisor.split("void run_op_session(", 1)[1].split("void run_op_case(", 1)[0]
        self.assertIn("uint64_t phase_start_seq = snapshot_phase_baseline();", session)
        phase_begin = session.split('else if (line.rfind("phase-begin ", 0) == 0)', 1)[1].split(
            'else if (line.rfind("arm-request ", 0) == 0)', 1
        )[0]
        self.assertNotIn("phase_start_seq =", phase_begin)
        phase_end = session.split('else if (line.rfind("phase-end ", 0) == 0)', 1)[1].split(
            'else if (line == "graph-restored")', 1
        )[0]
        self.assertIn('ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1', phase_end)
        self.assertIn('"refused-at-clearance"', phase_end)
        self.assertIn('"refused-at-arm"', phase_end)
        self.assertIn('"refused-at-capture"', phase_end)
        self.assertIn('"refused-at-buffers"', phase_end)
        self.assertIn("hold open-handles", phase_end)
        self.assertEqual(phase_end.count("phase_start_seq = snapshot_phase_baseline();"), 2)


class VerifyRoundsTests(unittest.TestCase):
    """Stage A deferred item 58: strict two-round independence and distinct nonces."""

    def _write_stream_round(self, rdir: Path, cases_nonces: dict[str, str],
                            judges: str | None = None, stamp: bool = False) -> None:
        rdir.mkdir(parents=True, exist_ok=True)
        jline = rd.judged_by() if judges is None else judges
        for case, nonce in cases_nonces.items():
            cdir = rdir / case
            cdir.mkdir()
            if stamp:
                (cdir / rd.DEVELOPMENT_STAMP).write_text("development\n")
            serial_text = stream_ir(nonce=nonce)
            (cdir / "serial.log").write_text(serial_text)
            verified = rd._stream().check_stream(serial_text, nonce, case, 0)
            (cdir / "verified.txt").write_text(
                f"{nonce} {case}\n{jline}\n" + "\n".join(verified.events + verified.effects) + "\n"
            )

    def test_verify_rounds_accepts_independent_rounds_with_distinct_nonces(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            r1, r2 = root / "round1", root / "round2"
            n1 = "1" * 32
            n2 = "2" * 32
            self._write_stream_round(r1, {"stream-ir": n1})
            self._write_stream_round(r2, {"stream-ir": n2})
            got = rd.verify_rounds(r1, r2, expected_cases=("stream-ir",))
            self.assertEqual(got, {"stream-ir": (n1, n2)})
            # Refuses wrong judge list, duplicate nonces, aliased dirs, dev stamp, or tampered serial.
            self._write_stream_round(root / "dup", {"stream-ir": n1})
            with self.assertRaisesRegex(ValueError, "duplicate nonce"):
                rd.verify_rounds(r1, root / "dup", expected_cases=("stream-ir",))
            with self.assertRaisesRegex(ValueError, "distinct"):
                rd.verify_rounds(r1, r1, expected_cases=("stream-ir",))
            alias = root / "alias"
            alias.symlink_to(r1)
            with self.assertRaisesRegex(ValueError, "existing directory"):
                rd.verify_rounds(r1, alias, expected_cases=("stream-ir",))
            r2_case_alias = root / "r2_alias"
            r2_case_alias.mkdir()
            (r2_case_alias / "stream-ir").symlink_to(r1 / "stream-ir")
            with self.assertRaisesRegex(ValueError, "symlinked receipt"):
                rd.verify_rounds(r1, r2_case_alias, expected_cases=("stream-ir",))
            j_base = rd.judged_by()
            eq = j_base.index("=") + 1
            flipped = "1" if j_base[eq] == "0" else "0"
            stale_j = j_base[:eq] + flipped + j_base[eq + 1:]
            self._write_stream_round(root / "stale", {"stream-ir": "3" * 32}, judges=stale_j)
            with self.assertRaisesRegex(ValueError, "judged-by"):
                rd.verify_rounds(r1, root / "stale", expected_cases=("stream-ir",))
            self._write_stream_round(root / "stamped", {"stream-ir": "4" * 32}, stamp=True)
            with self.assertRaisesRegex(ValueError, "development stamp"):
                rd.verify_rounds(r1, root / "stamped", expected_cases=("stream-ir",))
            self._write_stream_round(root / "bad_serial", {"stream-ir": "5" * 32})
            (root / "bad_serial" / "stream-ir" / "serial.log").write_text("corrupt\n")
            with self.assertRaises(ValueError):
                rd.verify_rounds(r1, root / "bad_serial", expected_cases=("stream-ir",))
            self._write_stream_round(root / "truncated", {"stream-ir": "6" * 32})
            trunc_v = root / "truncated" / "stream-ir" / "verified.txt"
            trunc_v.write_text("\n".join(trunc_v.read_text().splitlines()[:2]) + "\n")
            with self.assertRaisesRegex(ValueError, "does not match re-verified serial log"):
                rd.verify_rounds(r1, root / "truncated", expected_cases=("stream-ir",))
            self._write_stream_round(root / "altered", {"stream-ir": "7" * 32})
            alt_v = root / "altered" / "stream-ir" / "verified.txt"
            alt_lines = alt_v.read_text().splitlines()
            alt_lines[-1] = "other altered-effect"
            alt_v.write_text("\n".join(alt_lines) + "\n")
            with self.assertRaisesRegex(ValueError, "does not match re-verified serial log"):
                rd.verify_rounds(r1, root / "altered", expected_cases=("stream-ir",))
            missing = root / "missing"
            missing.mkdir()
            with self.assertRaisesRegex(ValueError, "missing or symlinked receipt"):
                rd.verify_rounds(r1, missing, expected_cases=("stream-ir",))


if __name__ == "__main__":
    unittest.main()
