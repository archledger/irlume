#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Offline Debian LiteRT contract tests. --packages inspects archives, never installs."""

import argparse
import hashlib
import importlib.util
import io
import json
import math
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import yaml

DEBIAN = Path(__file__).resolve().parent
REPO = DEBIAN.parent.parent
RECEIPT = "usr/share/irlume/backend-activation-v1.json"
GUARD = "usr/libexec/irlume/check-legacy-downgrade"
ABI = "usr/share/irlume/litert-v1/payload-abi"
CAPABILITY = "irlume-backend-activation-v1-"
# Version and shared library digest from the signed 0.21.0 Debian donor.
ORT_VERSION = "1.32.0"
ORT_LIBRARY = f"opt/irlume/onnxruntime/lib/libonnxruntime.so.{ORT_VERSION}"
ORT_LIBRARY_SHA256 = "89ecab30e6e5ba196194fa39af54c436105e910746dd2ef483a19aef6c3254fc"
ASSETS = {
    "usr/lib/irlume/litert-v1/libtensorflowlite_c.so":
        "8fbdab61b184bd36979c2159dac0ea9569652e37962ca0b0985c72ddda92e034",
    **{
        f"usr/share/irlume/litert-v1/{name}.tflite": digest
        for name, digest in [
            ("face_detection_yunet_2023mar_float32", "58346c74a302f34dfcb8aa2d7db5301f71eaaa06f39d4201f794eef27968b225"),
            ("glintr100_float32", "dee3c724145eddcebe9593c0676a370f0621999dbc544373b18b02ec92946982"),
            ("face_landmarks_detector", "c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5"),
            ("blaze_face_short_range_float32", "ddaa0470bbacd3f73e5bce48d7fb6d1efe96b24c4c9f6a3bb56ef631db8f687d"),
            ("liveness_vit_float32", "3523cbd926c3070983e367810a9e82a7a2983d5ed196481165dba307967c51a1"),
            ("flir_float32", "12110a45fd323dad734667ce56702ea1b1fe3914c8c8ca01aa8ce0feb3ca4ecb"),
        ]
    },
}
DOCS = {
    f"usr/share/doc/irlume-litert-backend/{name}"
    for name in ("PREVIEW-NOTICES.md", "SOURCE-AND-VERIFICATION.md", "runtime-notices.tar.gz",
                 "runtime.spdx.json", "PROVENANCE", "SHA256SUMS")
}
PACKAGES = None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dpkg(*args):
    return subprocess.check_output(["dpkg-deb", *args], timeout=150)


def archive(path, names=(), *, control=False):
    entries, captured = {}, {}
    option = "--ctrl-tarfile" if control else "--fsys-tarfile"
    with subprocess.Popen(["dpkg-deb", option, path], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for member in tar:
                name = member.name.removeprefix("./").rstrip("/")
                if not name or name == ".":
                    continue
                if name.startswith("/") or ".." in name.split("/") or name in entries:
                    raise AssertionError(f"unexpected Debian archive member: {name}")
                entries[name] = member
                if name in names:
                    captured[name] = tar.extractfile(member).read()
        if proc.wait(timeout=150) != 0:
            raise AssertionError("could not read Debian archive")
    return entries, captured


def ar_member(name, body):
    header = f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n"
    return header.encode() + body + b"\n" * (len(body) % 2)


def fixture_tar(files, link_type=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for name, body in files:
            item = tarfile.TarInfo(name)
            item.size = len(body)
            item.mode = 0o755 if name == "./postinst" else 0o644
            tar.addfile(item, io.BytesIO(body))
        if link_type:
            directory = tarfile.TarInfo("./usr")
            directory.type = tarfile.DIRTYPE
            tar.addfile(directory)
            link = tarfile.TarInfo("./usr/link")
            link.type = link_type
            link.linkname = "./usr/0" if link_type == tarfile.LNKTYPE else "é" * 513
            tar.addfile(link)
    return buf.getvalue()


class InstalledSize(unittest.TestCase):
    def setUp(self):
        stage = tempfile.TemporaryDirectory()
        self.addCleanup(stage.cleanup)
        self.path = Path(stage.name) / "fixture.deb"

    def package(self, field, link_type=tarfile.SYMTYPE, duplicate=False):
        self.control = (b"Package: fixture\n" + field + b"\nDescription: test\n more").ljust(511) + b"\n"
        files = [("./control", self.control), ("./md5sums", b"checksums\n"), ("./postinst", b"hook\n")]
        if duplicate:
            files.append(files[0])
        sizes = (0, 1023, 1024, 1025, 1, 1, 1)
        self.data = ar_member("data.tar.gz", fixture_tar(
            [(f"./usr/{i}", bytes(n)) for i, n in enumerate(sizes)], link_type))
        return (b"!<arch>\n" + ar_member("debian-binary", b"2.0\n")
                + ar_member("control.tar.gz", fixture_tar(files)) + self.data)

    def finalize(self):
        return subprocess.run([sys.executable, "-B", DEBIAN / "fix-installed-size.py", self.path],
                              capture_output=True, timeout=10)

    def test_round_each_object_and_preserve_payload_and_hooks(self):
        for field in (b"Installed-Size: 9", b"Installed-Size: 999"):
            original = self.package(field)
            self.path.write_bytes(original)
            self.path.chmod(0o640)
            before = self.path.stat()
            result = self.finalize()
            self.assertEqual(result.returncode, 0, result.stderr)
            after = self.path.stat()
            self.assertNotEqual(before.st_ino, after.st_ino)
            self.assertEqual((before.st_uid, before.st_gid, before.st_mode),
                             (after.st_uid, after.st_gid, after.st_mode))
            fixed = self.path.read_bytes()
            self.assertTrue(fixed.endswith(self.data))
            size = int(fixed[120:130])
            with tarfile.open(fileobj=io.BytesIO(fixed[132:132 + size]), mode="r:gz") as tar:
                self.assertEqual(tar.getnames(), ["./control", "./md5sums", "./postinst"])
                self.assertEqual(tar.extractfile("./control").read(),
                                 self.control.replace(field, b"Installed-Size: 10"))
                self.assertEqual(tar.extractfile("./md5sums").read(), b"checksums\n")
                self.assertEqual(tar.extractfile("./postinst").read(), b"hook\n")
                self.assertEqual(tar.getmember("./postinst").mode, 0o755)
            self.path.write_bytes(original)
            self.assertEqual(self.finalize().returncode, 0)
            self.assertEqual(self.path.read_bytes(), fixed)

    def test_refuse_invalid_or_published_input_without_replacement(self):
        field = b"Installed-Size: 1"
        good = self.package(field)
        for content in (self.package(b"Other: 1"), self.package(field + b"\ninstalled-size: 2"),
                        self.package(field + b"\n 2"), self.package(field + b"x"),
                        self.package(field, duplicate=True), self.package(field, tarfile.LNKTYPE),
                        good[:120] + b"4194305   " + good[130:],  # Oversized control.tar.gz.
                        good[:-5], good + ar_member("_gpgorigin", b"signature"),
                        good.replace(b"data.tar.gz", b"data.tar.xz"),
                        good.replace(b"100644", b"badmod"), good[:-9] + bytes(9)):
            self.path.write_bytes(content)
            result = self.finalize()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"refusing", result.stderr)
            self.assertEqual(self.path.read_bytes(), content)
        self.path.write_bytes(good)
        published = self.path.with_name("published.deb")
        published.hardlink_to(self.path)
        self.assertNotEqual(self.finalize().returncode, 0)
        self.assertTrue(self.path.samefile(published))
        self.assertEqual(published.read_bytes(), good)

    def test_debian_builders_finalize_before_link_and_refuse_clobber(self):
        target = self.path.with_name("target.deb")
        for script, variable in (("build-deb.sh", "partial"), ("build-litert-backend.sh", "built")):
            source = (DEBIAN / script).read_text()
            self.assertIn("set -euo pipefail", source)
            start = source.index("python3 -B ", source.index("--packager deb"))
            end = source.index(f'ln -- "${variable}" "$target"', start)
            # Exercise the actual publication commands without building Rust or running a payload.
            commands = source[start:source.index("\n", start)] + "\n" + source[end:source.index("\n", end)]
            args = ["bash", "-eu", "-c", 'REPO=$1 here=$2 partial=$3 built=$3 target=$4 format=deb\n'
                    + commands, script, REPO, DEBIAN, self.path, target]
            self.path.write_bytes(b"broken")
            result = subprocess.run(args, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"refusing", result.stderr)
            self.assertFalse(target.exists())
            target.write_bytes(b"previous")
            self.path.write_bytes(self.package(b"Installed-Size: 1"))
            self.assertNotEqual(subprocess.run(args, capture_output=True, timeout=10).returncode, 0)
            self.assertEqual(target.read_bytes(), b"previous")
            target.unlink()
            subprocess.run(args, check=True, timeout=10)
            self.assertTrue(target.samefile(self.path))
            target.unlink()


class PackageContract(unittest.TestCase):
    def test_offline_donor_matches_online_runtime(self):
        fetcher = (REPO / "scripts/fetch-ort.sh").read_text().splitlines()
        self.assertIn(f"PINNED_VER={ORT_VERSION}", fetcher,
                      "recheck the Debian donor when updating ONNX Runtime")
        self.assertIn("PINNED_SHA256=44eacf0bc5636d1568a0b158d9e0e0807efc562df5caccd87fa9912bd9fd0b73",
                      fetcher, "recheck the Debian donor when rebuilding ONNX Runtime")

    def test_backend_package_coinstall_no_overwrite(self):
        manifest = DEBIAN / "nfpm-litert-backend.yaml"
        self.assertTrue(manifest.is_file(), "missing optional nFPM payload manifest")
        text = manifest.read_text()
        self.assertNotIn("\nscripts:", text)
        self.assertNotIn("\nreplaces:", text)
        self.assertNotIn("\nconflicts:", text)
        destinations = [line.split("dst: /", 1)[1] for line in text.splitlines() if "dst: /" in line]
        self.assertCountEqual(destinations, {*ASSETS, ABI, *DOCS})
        normal = (DEBIAN / "nfpm.yaml").read_text()
        self.assertNotIn(RECEIPT, normal)
        self.assertNotIn("/litert-v1/", normal)
        self.assertNotIn(CAPABILITY, normal)

    def test_base_nfpm_manifest_pins_umask_and_explicit_non_writable_modes(self):
        manifest = yaml.safe_load((DEBIAN / "nfpm.yaml").read_text())
        self.assertEqual(manifest.get("umask"), 0o022)
        executables = {
            "/usr/bin/irlumed",
            "/usr/bin/irlume",
            "/usr/libexec/irlume/irlume-kwallet-init",
            "/usr/libexec/irlume/irlume-gkr-unlock",
            "/usr/libexec/irlume-password-verify",
        }
        for entry in manifest["contents"]:
            dst = entry["dst"]
            if entry.get("type") == "tree" or dst.endswith("/"):
                continue
            info = entry.get("file_info") or {}
            mode = info.get("mode")
            self.assertIsInstance(mode, int, f"{dst} missing explicit file_info.mode")
            self.assertEqual(mode & 0o022, 0, f"{dst} has group/world writable mode {oct(mode)}")
            expected = 0o755 if dst in executables else 0o644
            self.assertEqual(mode, expected, f"{dst} expected mode {oct(expected)}, got {oct(mode)}")
            self.assertEqual(info.get("owner"), "root", dst)
            self.assertEqual(info.get("group"), "root", dst)

        addon = yaml.safe_load((DEBIAN / "nfpm-litert-backend.yaml").read_text())
        self.assertEqual(addon.get("umask"), 0o022)
        for entry in addon["contents"]:
            dst = entry["dst"]
            info = entry.get("file_info") or {}
            self.assertEqual(info.get("mode"), 0o644, dst)
            self.assertEqual(info.get("owner"), "root", dst)
            self.assertEqual(info.get("group"), "root", dst)

    def test_backend_legacy_downgrade_guard(self):
        guard = DEBIAN / "check-legacy-downgrade"
        self.assertTrue(guard.is_file(), "missing read-only legacy downgrade guard")
        run = subprocess.run(["sh", str(guard), "--unexpected"], text=True,
                             capture_output=True, timeout=5)
        self.assertEqual(run.returncode, 2, run)
        # The only double is the exact CLI observation. The guard sees real
        # files and kernel permissions in a root-mapped, device-free namespace.
        bwrap = ["bwrap", "--unshare-all", "--new-session", "--die-with-parent",
                 "--uid", "0", "--gid", "0", "--clearenv", "--ro-bind", "/usr", "/usr",
                 "--ro-bind", "/lib", "/lib", "--tmpfs", "/usr/bin",
                 "--tmpfs", "/etc", "--dir", "/etc/irlume",
                 "--tmpfs", "/var", "--dir", "/var/lib/irlume", "--dev", "/dev",
                 "--ro-bind", str(guard), "/guard", "--setenv", "PATH", "/usr/bin"]
        if Path("/lib64").exists():
            bwrap += ["--ro-bind", "/lib64", "/lib64"]
        for name in ("sh", "find", "id", "env", "sed", "cat", "chmod", "mkdir", "rm", "ln", "cmp"):
            bwrap += ["--ro-bind", shutil.which(name), "/usr/bin/" + name]
        run = subprocess.run([*bwrap, "/usr/bin/sh", "-eu", "-s"], text=True,
                             input="""\
mkdir /tmp-status
cat >/usr/bin/irlume <<'EOF'
#!/usr/bin/sh
[ "$*" = "auth backend status" ] || exit 3
cat /tmp-status/current
EOF
chmod 755 /usr/bin/irlume
cat >/tmp-status/current <<'EOF'
Active: Hybrid (ONNX Runtime and TFLite) (engine ready, not authentication qualification)
EOF
can() { /usr/bin/sh /guard; }
cannot() { if can; then exit 9; fi; }
can
mkdir -p /var/lib/irlume/litert-v1/cameras
chmod 700 /var/lib/irlume/litert-v1 /var/lib/irlume/litert-v1/cameras
marker=/var/lib/irlume/litert-v1/.ir-retag-space
printf 'raw\\n' >"$marker"
chmod 600 "$marker"
can
printf 'raw\\n' | cmp -s - "$marker"
chmod 666 "$marker"
cannot
chmod 600 "$marker"
printf 'bad\\n' >"$marker"
cannot
rm "$marker"
ln -s /missing "$marker"
cannot
rm "$marker"
printf 'raw\\n' >"$marker"
chmod 600 "$marker"
printf 'synthetic sentinel' >/var/lib/irlume/litert-v1/cameras/test.json
cannot
[ "$(cat /var/lib/irlume/litert-v1/cameras/test.json)" = 'synthetic sentinel' ]
rm /var/lib/irlume/litert-v1/cameras/test.json
printf 'pending' >/var/lib/irlume/.face-removal-fixture
cannot
[ "$(cat /var/lib/irlume/.face-removal-fixture)" = pending ]
rm /var/lib/irlume/.face-removal-fixture
ln -s /missing /etc/irlume/inference-backend-v1.json
cannot
rm /etc/irlume/inference-backend-v1.json
can
echo 'Active: unconfirmed' >/tmp-status/current
cannot
echo 'Active: LiteRT (engine ready, not authentication qualification)' >/tmp-status/current
cannot
cat >/tmp-status/current <<'EOF'
Active: Hybrid (ONNX Runtime and TFLite) (engine ready, not authentication qualification)
EOF
chmod 0777 /var/lib/irlume/litert-v1/cameras
cannot
""", capture_output=True, timeout=8)
        self.assertEqual(run.returncode, 0, run)

    def test_profile_evidence_validator_refuses_missing_litert_return(self):
        harness = REPO / "scripts/test-backend-round-trip.sh"
        self.assertTrue(harness.is_file(), "missing isolated round-trip harness")
        run = subprocess.run(["bash", str(harness), "--self-test"], text=True,
                             capture_output=True, timeout=8)
        self.assertEqual(run.returncode, 0, run)
        self.assertIn("missing LiteRT profile evidence refused", run.stdout)

    def test_matrix_validator_rejects_missing_or_reordered_observations(self):
        guest = REPO / "scripts/backend-round-trip-guest.py"
        spec = importlib.util.spec_from_file_location("backend_round_trip_guest", guest)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        records = [{"case": name} for name in module.MATRIX_CASES]
        module.validate_case_order(records)
        for name in ("standard-engine-ready", "selected-litert-startup-refused", "profile-return-litert"):
            index = next(i for i, record in enumerate(records) if record["case"] == name)
            with self.subTest(case=name), self.assertRaisesRegex(RuntimeError, "ordered"):
                module.validate_case_order(records[:index] + records[index+1:])
            swapped = records.copy()
            swapped[index-1], swapped[index] = swapped[index], swapped[index-1]
            with self.subTest(case=name), self.assertRaisesRegex(RuntimeError, "ordered"):
                module.validate_case_order(swapped)

    def test_narrow_backend_apparmor_paths(self):
        for profile in ("usr.bin.irlumed", "usr.local.bin.irlumed"):
            text = (REPO / "packaging/apparmor" / profile).read_text()
            for rule in ("/usr/share/irlume/backend-activation-v1.json r,",
                         "/usr/lib/irlume/litert-v1/libtensorflowlite_c.so r,",
                         "/run/irlume-backend-status-v1.sock rw,",
                         "/run/irlume-backend-status-v1.sock.[0-9]* rw,"):
                self.assertIn("  " + rule + "\n", text, profile)

    def test_guest_evidence_is_flushed_before_poweroff(self):
        guest = REPO / "scripts/backend-round-trip-guest.py"
        with subprocess.Popen([sys.executable, "-I", "-B", guest, "--filter"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                proc.stdin.write('unrelated serial output\nIRLUME_TASK6 {"case":"synthetic"}\n')
                proc.stdin.flush()
                readable, _, _ = select.select([proc.stdout], [], [], 3)
                self.assertTrue(readable, "guest evidence buffered until serial EOF")
                self.assertEqual(json.loads(proc.stdout.readline()), {"case": "synthetic"})
            finally:
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=5), 0)


class ActualPackages(unittest.TestCase):
    def setUp(self):
        if PACKAGES is None:
            self.skipTest("explicit --packages STANDARD CAPABLE ADDON required")

    def test_exact_capability_coinstall_and_payload(self):
        standard, capable, addon = PACKAGES
        fields = lambda path, field: dpkg("-f", path, field).decode().strip()
        version = fields(capable, "Version")
        for path, name in ((standard, "irlume"), (capable, "irlume"), (addon, "irlume-litert-backend")):
            self.assertEqual(fields(path, "Package"), name)
            self.assertEqual(fields(path, "Version"), version)
            self.assertEqual(fields(path, "Architecture"), "amd64")
        stock = {
            "daemon_sha256": "usr/bin/irlumed",
            "service_sha256": "usr/lib/systemd/system/irlumed.service",
            "socket_sha256": "usr/lib/systemd/system/irlumed.socket",
            "ort_drop_in_sha256": "usr/lib/systemd/system/irlumed.service.d/10-ort.conf",
        }
        base, base_bytes = archive(capable, [RECEIPT, ORT_LIBRARY, *stock.values()])
        receipt = base_bytes[RECEIPT]
        self.assertEqual(json.loads(receipt),
                         {"version": 1, **{key: sha(base_bytes[name]) for key, name in stock.items()}})
        self.assertEqual(base_bytes[stock["service_sha256"]],
                         (REPO / "packaging/systemd/irlumed.service").read_bytes())
        self.assertEqual(base_bytes[stock["socket_sha256"]],
                         (REPO / "packaging/systemd/irlumed.socket").read_bytes())
        self.assertEqual(base_bytes[stock["ort_drop_in_sha256"]],
                         b'[Service]\nEnvironment="ORT_DYLIB_PATH=/opt/irlume/onnxruntime/lib/libonnxruntime.so"\n')
        for path, mode in ((RECEIPT, 0o644), (GUARD, 0o755)):
            self.assertEqual((base[path].uid, base[path].gid, base[path].mode), (0, 0, mode))
        cap = CAPABILITY + sha(receipt)
        self.assertEqual(fields(capable, "Provides"), cap)
        self.assertEqual(fields(standard, "Provides"), "")
        self.assertEqual(fields(addon, "Depends"), f"irlume (= {version}), {cap}")
        for field in ("Conflicts", "Replaces", "Pre-Depends"):
            self.assertEqual(fields(addon, field), "")
        std, std_bytes = archive(standard, [ORT_LIBRARY, *stock.values()])
        for path, entries, contents in ((standard, std, std_bytes), (capable, base, base_bytes)):
            writable = [name for name, member in entries.items()
                        if member.isfile() and member.mode & 0o022]
            self.assertEqual(writable, [], f"{path} has group or world writable files: {writable}")
            self.assertEqual(sha(contents[ORT_LIBRARY]), ORT_LIBRARY_SHA256, path)
        self.assertNotEqual(sha(std_bytes[stock["daemon_sha256"]]), sha(base_bytes[stock["daemon_sha256"]]))
        self.assertEqual(set(std) - set(base), set())
        self.assertEqual({name for name in set(base) - set(std) if not base[name].isdir()},
                         {RECEIPT, GUARD})
        provenance = "usr/share/doc/irlume-litert-backend/PROVENANCE"
        data, payload = archive(addon, [ABI, *ASSETS, provenance])
        with open(capable, "rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        label = "Capable base package SHA-256:"
        self.assertEqual([s for s in payload[provenance].decode().splitlines() if s.startswith(label)],
                         [f"{label} {digest}"])
        for path, entries in ((standard, std), (capable, base), (addon, data)):
            expected = 0
            for member in entries.values():
                if member.isdir():
                    expected += 1
                elif member.isfile():
                    expected += math.ceil(member.size / 1024)
                else:
                    self.assertTrue(member.issym(), member.name)
                    expected += math.ceil(len(member.linkname.encode()) / 1024)
            self.assertEqual(fields(path, "Installed-Size"), str(expected), path)
        files = {name for name, member in data.items() if not member.isdir()}
        self.assertEqual(files, {*ASSETS, ABI, *DOCS})
        self.assertFalse((set(base) | set(std)) & files)
        for name, member in data.items():
            self.assertEqual((member.uid, member.gid), (0, 0), name)
            if name in files:
                self.assertTrue(member.isfile(), name)
                self.assertEqual(member.mode, 0o644, name)
            else:
                self.assertTrue(any(path.startswith(name + "/") for path in files), name)
                self.assertEqual(member.mode, 0o755, name)
        self.assertEqual(payload[ABI], f"irlume-litert-v1 {version}\n".encode())
        self.assertEqual({name: sha(payload[name]) for name in ASSETS}, ASSETS)
        control, _ = archive(addon, control=True)
        self.assertLessEqual(set(control), {"control", "md5sums"})


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--packages", nargs=3, metavar=("STANDARD", "CAPABLE", "ADDON"))
    args = cli.parse_args()
    PACKAGES = args.packages
    unittest.main(argv=[__file__], verbosity=2)
