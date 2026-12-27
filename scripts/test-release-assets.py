#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Release gate regressions using actual signatures and disposable packages."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from release_sbom import HISTORICAL_PRE_PAM_VIEW_CRATES, SHIPPED_CRATES

SCRIPT = Path(__file__).with_name("verify-release-assets.py")
CLEAN_PKGINFO = "pkgname = irlume\npkgver = 99.0.0-1\narch = x86_64\n"
CLEAN_KCM_PKGINFO = "pkgname = irlume-kcm\npkgver = 99.0.0-1\narch = x86_64\n"
CLEAN_BUILDINFO = (
    "format = 2\n"
    "pkgname = irlume\n"
    "pkgver = 99.0.0-1\n"
    "builddir = /build\n"
    "startdir = /startdir\n"
)
CLEAN_KCM_BUILDINFO = (
    "format = 2\n"
    "pkgname = irlume-kcm\n"
    "pkgver = 99.0.0-1\n"
    "builddir = /build\n"
    "startdir = /startdir\n"
)
CLEAN_ELF = b"\x7fELF\x02\x01\x01\x00/build/crates/irlume/src/main.rs\x00"


class ReleaseTests(unittest.TestCase):
    @staticmethod
    def build_deb(staging, output, files=None):
        (staging / "DEBIAN").mkdir(parents=True, exist_ok=True)
        (staging / "DEBIAN/control").write_text(
            "Package: irlume\nVersion: 99.0.0\nArchitecture: amd64\n"
            "Maintainer: Fixture <fixture@example.invalid>\n"
            "Description: Disposable release regression fixture\n"
        )
        for rel, content in (files or {}).items():
            dest = staging / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(staging), str(output)],
                       check=True, capture_output=True)

    @staticmethod
    def build_arch(staging, output, files=None, symlinks=None):
        staging.mkdir(parents=True, exist_ok=True)
        members = []
        for rel, content in (files or {}).items():
            dest = staging / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
            members.append(rel)
        for rel, target in (symlinks or {}).items():
            dest = staging / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(target)
            members.append(rel)
        subprocess.run(["tar", "--zstd", "-cf", str(output), "-C", str(staging), *members],
                       check=True, capture_output=True)

    @staticmethod
    def build_rpm(work, extra_install="", extra_files=""):
        spec = work / "fixture.spec"
        spec.write_text(f"""%global debug_package %{{nil}}
%global __strip /bin/true
AutoReqProv: no
Name: irlume-selinux
Version: 99.0.0
Release: 1
Summary: Disposable release regression fixture
License: MIT
BuildArch: noarch
%description
Disposable fixture; never installed.
%install
mkdir -p %{{buildroot}}/usr/share/irlume-fixture
printf fixture > %{{buildroot}}/usr/share/irlume-fixture/policy
{extra_install}
%files
/usr/share/irlume-fixture/policy
{extra_files}
""")
        topdir = work / "rpmbuild"
        subprocess.run(["rpmbuild", "--define", "_topdir " + str(topdir),
                        "-bb", str(spec)], check=True, capture_output=True)
        return next((topdir / "RPMS/noarch").glob("*.rpm"))

    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory(prefix="irlume-release-tests-")
        cls.root = Path(cls.scratch.name)
        cls.home = cls.root / "keys"
        cls.home.mkdir(mode=0o700)
        cls.gpg = ["gpg", "--homedir", str(cls.home), "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(cls.gpg + ["--quick-generate-key", "Irlume disposable fixture", "ed25519", "sign", "0"], check=True, capture_output=True)
        listing = subprocess.check_output(cls.gpg + ["--with-colons", "--list-keys"], text=True)
        cls.fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
        cls.key = cls.root / "public.asc"
        cls.key.write_bytes(subprocess.check_output(cls.gpg + ["--armor", "--export", cls.fingerprint]))
        cls.deb = cls.root / "fixture.deb"
        cls.build_deb(cls.root / "deb", cls.deb, files={"usr/bin/irlume": CLEAN_ELF})
        cls.arch = cls.root / "fixture.pkg.tar.zst"
        cls.build_arch(cls.root / "arch", cls.arch, files={
            ".PKGINFO": CLEAN_PKGINFO,
            ".BUILDINFO": CLEAN_BUILDINFO,
            "usr/bin/irlume": CLEAN_ELF,
        })
        cls.arch_kcm = cls.root / "fixture-kcm.pkg.tar.zst"
        cls.build_arch(cls.root / "arch-kcm", cls.arch_kcm, files={
            ".PKGINFO": CLEAN_KCM_PKGINFO,
            ".BUILDINFO": CLEAN_KCM_BUILDINFO,
            "usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_irlume.so": CLEAN_ELF,
        })
        cls.rpm = cls.build_rpm(cls.root)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--homedir", str(cls.home), "--kill", "gpg-agent"], check=True)
        cls.scratch.cleanup()

    def write_sbom(self, name, version="99.0.0"):
        (self.assets / name).write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.3",
            "components": [{"name": "fixture", "version": version}],
        }) + "\n")

    def write_vex(self, name):
        (self.assets / name).write_text(json.dumps({
            "@context": "https://openvex.dev/ns", "statements": [],
        }) + "\n")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=self.root, prefix="assets-")
        self.addCleanup(self.temp.cleanup)
        self.assets = Path(self.temp.name)
        self.deb_name = "irlume_99.0.0_amd64.deb"
        self.arch_name = "irlume-99.0.0-1-x86_64.pkg.tar.zst"
        self.arch_kcm_name = "irlume-kcm-99.0.0-1-x86_64.pkg.tar.zst"
        (self.assets / self.deb_name).write_bytes(self.deb.read_bytes())
        (self.assets / self.arch_name).write_bytes(self.arch.read_bytes())
        (self.assets / self.arch_kcm_name).write_bytes(self.arch_kcm.read_bytes())
        self.sbom_names = [f"irlume-99.0.0-sbom-{crate}.cdx.json" for crate in SHIPPED_CRATES]
        for sbom_name in self.sbom_names:
            self.write_sbom(sbom_name)
        self.sbom_name = "irlume-99.0.0-sbom-daemon.cdx.json"
        self.vex_name = "irlume-99.0.0-vex.json"
        self.write_vex(self.vex_name)
        self.all_assets = [self.deb_name, self.arch_name, self.arch_kcm_name, *self.sbom_names, self.vex_name]
        self.sign()

    def sign(self, manifest=None):
        if manifest is None:
            manifest = "".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n"
                               for p in sorted(self.assets.iterdir()) if p.suffix in {".deb", ".zst", ".rpm"} or p.name.endswith((".cdx.json", "vex.json")))
        (self.assets / "SHA256SUMS").write_text(manifest)
        subprocess.run(self.gpg + ["--yes", "--armor", "--detach-sign", str(self.assets / "SHA256SUMS")], check=True, capture_output=True)

    def verify(self, *extra):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.assets), "--key", str(self.key),
                               "--fingerprint", self.fingerprint, *extra], capture_output=True, text=True)

    def refuses(self, expected):
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertIn(expected, got.stderr)
        self.assertEqual(got.stdout, "")

    def test_complete_release_passes(self):
        got = self.verify()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn(f"{len(self.all_assets)} packages", got.stdout)

    def test_verifier_sbom_crates_match_generator(self):
        spec = importlib.util.spec_from_file_location("gen_sbom", Path(__file__).with_name("generate-release-sbom.py"))
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        self.assertEqual(tuple(gen.CRATES), tuple(SHIPPED_CRATES))

    def test_missing_each_required_component_is_refused(self):
        cases = [
            (self.deb_name, "required package formats missing"),
            (self.arch_name, "missing required Arch base package"),
            (self.arch_kcm_name, "missing required Arch KCM package"),
            (self.vex_name, "missing required OpenVEX asset"),
            *[(f"irlume-99.0.0-sbom-{crate}.cdx.json", f"irlume-99.0.0-sbom-{crate}.cdx.json")
              for crate in SHIPPED_CRATES],
        ]
        for missing, expected in cases:
            with self.subTest(missing=missing):
                saved = (self.assets / missing).read_bytes()
                (self.assets / missing).unlink()
                try:
                    self.sign()
                    self.refuses(expected)
                finally:
                    (self.assets / missing).write_bytes(saved)
                    self.sign()

    def test_deb_arm64_alone_does_not_satisfy_required_amd64_deb(self):
        (self.assets / self.deb_name).unlink()
        (self.assets / "irlume_99.0.0_arm64.deb").write_bytes(self.deb.read_bytes())
        self.sign()
        self.refuses("missing required Debian amd64 package")

    def test_mixed_versions_in_manifest_are_refused(self):
        (self.assets / self.vex_name).unlink()
        self.write_vex("irlume-0.19.1-vex.json")
        self.sign()
        self.refuses("mixed release versions in manifest")

    def test_current_release_rejects_retired_kcm_arch_sbom(self):
        self.write_sbom("irlume-99.0.0-sbom-kcm-arch.cdx.json")
        self.sign()
        self.refuses("unexpected SBOM crate(s)")

    def test_historical_release_inventories_are_preserved(self):
        # v0.13.0: deb + Arch base only (no KCM) + 6 pre-pam-view SBOMs + VEX.
        for p in list(self.assets.iterdir()):
            p.unlink()
        (self.assets / "irlume_0.13.0_amd64.deb").write_bytes(self.deb.read_bytes())
        (self.assets / "irlume-0.13.0-1-x86_64.pkg.tar.zst").write_bytes(self.arch.read_bytes())
        for crate in HISTORICAL_PRE_PAM_VIEW_CRATES:
            self.write_sbom(f"irlume-0.13.0-sbom-{crate}.cdx.json", version="0.13.0")
        self.write_vex("irlume-0.13.0-vex.json")
        self.sign()
        got_013 = self.verify()
        self.assertEqual(got_013.returncode, 0, got_013.stderr)

        # v0.16.0: deb + Arch base + Arch KCM + 6 pre-pam-view SBOMs + kcm-arch SBOM + VEX.
        for p in list(self.assets.iterdir()):
            p.unlink()
        (self.assets / "irlume_0.16.0_amd64.deb").write_bytes(self.deb.read_bytes())
        (self.assets / "irlume-0.16.0-1-x86_64.pkg.tar.zst").write_bytes(self.arch.read_bytes())
        (self.assets / "irlume-kcm-0.16.0-1-x86_64.pkg.tar.zst").write_bytes(self.arch_kcm.read_bytes())
        for crate in (*HISTORICAL_PRE_PAM_VIEW_CRATES, "kcm-arch"):
            self.write_sbom(f"irlume-0.16.0-sbom-{crate}.cdx.json", version="0.16.0")
        self.write_vex("irlume-0.16.0-vex.json")
        self.sign()
        got_016 = self.verify()
        self.assertEqual(got_016.returncode, 0, got_016.stderr)

    def test_metadata_missing_is_refused_for_current_releases(self):
        for name in (*self.sbom_names, self.vex_name):
            (self.assets / name).unlink()
        self.sign()
        self.refuses("no SBOM/VEX metadata assets")
        got = self.verify("--allow-no-metadata")
        self.assertEqual(got.returncode, 0, got.stderr)

    def test_metadata_non_object_json_is_refused(self):
        (self.assets / self.vex_name).write_text("[1, 2, 3]\n")
        self.sign()
        self.refuses("top-level list, expected object")

    def test_cdx_without_bomformat_is_refused(self):
        (self.assets / self.sbom_name).write_text(json.dumps({"specVersion": "1.3"}) + "\n")
        self.sign()
        self.refuses("missing CycloneDX bomFormat")

    def test_vex_without_openvex_context_is_refused(self):
        (self.assets / self.vex_name).write_text(json.dumps({"statements": []}) + "\n")
        self.sign()
        self.refuses("missing OpenVEX @context")

    def test_signed_sbom_duplicate_nested_identity_is_refused(self):
        (self.assets / self.sbom_name).write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.3",
            "metadata": {"component": {"bom-ref": "app", "components": [{"bom-ref": "app"}]}},
        }))
        self.sign()
        self.refuses("duplicate bom-ref")

    def test_signed_sbom_dangling_dependency_is_refused(self):
        (self.assets / self.sbom_name).write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.3",
            "components": [{"bom-ref": "app"}],
            "dependencies": [{"ref": "app", "dependsOn": ["missing"]}],
        }))
        self.sign()
        self.refuses("undefined dependsOn ref")

    def test_signed_sbom_local_package_url_is_refused(self):
        for qualifier in ("download_url=file%3A%2F%2Fprivate", "vcs_url=git%2Bfile%3A%2F%2Fprivate"):
            with self.subTest(qualifier=qualifier):
                (self.assets / self.sbom_name).write_text(json.dumps({
                    "bomFormat": "CycloneDX", "specVersion": "1.3",
                    "components": [{"bom-ref": "app", "purl": "pkg:cargo/app@1?" + qualifier}],
                }))
                self.sign()
                self.refuses("local filesystem reference")

    def test_subjects_cover_both_exact_package_digests(self):
        got = self.verify("--subjects")
        self.assertEqual(got.returncode, 0, got.stderr)
        rows = base64.b64decode(got.stdout.strip(), validate=True).decode().splitlines()
        expected = [hashlib.sha256((self.assets / n).read_bytes()).hexdigest() + "  " + n
                    for n in sorted(self.all_assets)]
        self.assertEqual(rows, expected)

    def assert_subjects(self, names):
        got = self.verify("--subjects")
        self.assertEqual(got.returncode, 0, got.stderr)
        expected = [hashlib.sha256((self.assets / n).read_bytes()).hexdigest() + "  " + n
                    for n in sorted(names)]
        self.assertEqual(base64.b64decode(got.stdout.strip(), validate=True).decode().splitlines(), expected)

    def test_optional_rpm_is_verified_and_attested(self):
        name = "irlume-selinux-99.0.0-1.noarch.rpm"
        (self.assets / name).write_bytes(self.rpm.read_bytes())
        self.sign()
        self.assert_subjects([*self.all_assets, name])

    def test_multiple_packages_of_one_format_are_attested(self):
        name = "irlume_99.0.0_arm64.deb"
        (self.assets / name).write_bytes(self.deb.read_bytes())
        self.sign()
        self.assert_subjects([*self.all_assets, name])

    def test_corrupt_but_signed_rpm_fails_structure_check(self):
        (self.assets / "irlume-selinux-99.0.0-1.noarch.rpm").write_bytes(b"not an rpm")
        self.sign()
        self.refuses("package structure check failed")

    def test_missing_manifest_fails(self):
        (self.assets / "SHA256SUMS").unlink()
        self.refuses("missing regular file: SHA256SUMS")

    def test_missing_signature_fails(self):
        (self.assets / "SHA256SUMS.asc").unlink()
        self.refuses("missing regular file: SHA256SUMS.asc")

    def test_empty_assets_fail(self):
        for p in self.assets.iterdir():
            p.unlink()
        self.refuses("missing regular file")

    def test_missing_signed_package_fails(self):
        (self.assets / self.arch_name).unlink()
        self.refuses("missing regular file: " + self.arch_name)

    def test_invalid_signature_fails(self):
        (self.assets / "SHA256SUMS.asc").write_text("invalid signature")
        self.refuses("signature verification failed")

    def test_wrong_signer_fails(self):
        got = self.verify("--fingerprint", "0" * 40)
        self.assertNotEqual(got.returncode, 0)
        self.assertIn("signature verification failed", got.stderr)

    def test_altered_signed_manifest_fails(self):
        with (self.assets / "SHA256SUMS").open("a") as f:
            f.write("tampered\n")
        self.refuses("signature verification failed")

    def test_checksum_mismatch_fails(self):
        (self.assets / self.deb_name).write_bytes(b"corrupt")
        self.refuses("checksum mismatch")

    def test_extra_unsigned_asset_fails(self):
        (self.assets / "extra.txt").write_text("unsigned")
        self.refuses("unsigned asset: extra.txt")

    def test_existing_provenance_is_not_a_package_subject(self):
        (self.assets / "multiple.intoto.jsonl").write_text(json.dumps({"fixture": True}) + "\n")
        self.test_subjects_cover_both_exact_package_digests()

    def test_duplicate_manifest_entry_fails(self):
        manifest = (self.assets / "SHA256SUMS").read_text()
        self.sign(manifest + manifest.splitlines()[0] + "\n")
        self.refuses("duplicate manifest entry")

    def test_path_traversal_manifest_fails(self):
        self.sign("0" * 64 + "  ../outside.deb\n")
        self.refuses("invalid manifest line")

    def test_symlink_package_fails(self):
        p = self.assets / self.deb_name
        p.unlink()
        p.symlink_to(self.deb)
        self.refuses("missing regular file")

    def test_signed_nonpackage_manifest_fails(self):
        self.sign("0" * 64 + "  random.txt\n")
        self.refuses("unsupported package")

    def test_empty_signed_manifest_fails(self):
        self.sign("")
        self.refuses("required package formats")

    def test_arch_cannot_silently_disappear_from_manifest(self):
        (self.assets / self.arch_name).unlink()
        (self.assets / self.arch_kcm_name).unlink()
        self.sign()
        self.refuses("required package formats")

    def test_corrupt_but_signed_deb_fails_structure_check(self):
        (self.assets / self.deb_name).write_bytes(b"not a deb")
        self.sign()
        self.refuses("package structure check failed")

    def test_corrupt_but_signed_arch_fails_structure_check(self):
        (self.assets / self.arch_name).write_bytes(b"not an archive")
        self.sign()
        self.refuses("package structure check failed")

    def stage_dir(self, prefix):
        temp = tempfile.TemporaryDirectory(dir=self.root, prefix=prefix)
        self.addCleanup(temp.cleanup)
        return Path(temp.name)

    def test_arch_elf_builder_path_is_refused(self):
        dirty_elf = CLEAN_ELF + b"/home/alice/work/src/main.rs\x00"
        self.build_arch(self.stage_dir("arch-elf-"), self.assets / self.arch_name, files={
            ".PKGINFO": CLEAN_PKGINFO,
            ".BUILDINFO": CLEAN_BUILDINFO,
            "usr/bin/irlume": dirty_elf,
        })
        self.sign()
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(got.stdout, "")
        self.assertIn(self.arch_name, got.stderr)
        self.assertIn("usr/bin/irlume (1 /home/ match)", got.stderr)
        self.assertNotIn("alice", got.stderr)
        allowed = self.verify("--allow-builder-paths")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_arch_elf_builder_path_across_chunk_boundary_is_refused(self):
        # Place b"/home/" across the 1 MiB streaming chunk boundary after the 4-byte ELF magic.
        dirty_elf = b"\x7fELF" + (b"\x00" * (1024 * 1024 - 3)) + b"/home/alice/x\x00"
        self.build_arch(self.stage_dir("arch-chunk-"), self.assets / self.arch_name, files={
            ".PKGINFO": CLEAN_PKGINFO,
            ".BUILDINFO": CLEAN_BUILDINFO,
            "usr/bin/irlume": dirty_elf,
        })
        self.sign()
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertIn("usr/bin/irlume (1 /home/ match)", got.stderr)
        self.assertNotIn("alice", got.stderr)

    def test_arch_buildinfo_home_paths_are_refused(self):
        cases = [
            ("builddir", "format = 2\nbuilddir = /home/alice/work\nstartdir = /build\n", ".BUILDINFO builddir"),
            ("startdir", "format = 2\nbuilddir = /build\nstartdir = /home/alice/work\n", ".BUILDINFO startdir"),
            ("exact_home", "format = 2\nbuilddir = /home\nstartdir = /build\n", ".BUILDINFO builddir"),
            ("other_field", "format = 2\nbuilddir = /build\nstartdir = /build\npackager = /home/alice\n", ".BUILDINFO packager"),
        ]
        for label, buildinfo, expected in cases:
            with self.subTest(case=label):
                self.build_arch(self.stage_dir(f"arch-bi-{label}-"), self.assets / self.arch_name, files={
                    ".PKGINFO": CLEAN_PKGINFO,
                    ".BUILDINFO": buildinfo,
                    "usr/bin/irlume": CLEAN_ELF,
                })
                self.sign()
                got = self.verify()
                self.assertNotEqual(got.returncode, 0)
                self.assertEqual(got.stdout, "")
                self.assertIn(self.arch_name, got.stderr)
                self.assertIn(expected, got.stderr)
                self.assertNotIn("alice", got.stderr)
                allowed = self.verify("--allow-builder-paths")
                self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_arch_missing_or_malformed_buildinfo_fails(self):
        cases = [
            ("missing", {".PKGINFO": CLEAN_PKGINFO}, None, "missing .BUILDINFO"),
            ("symlink", {".PKGINFO": CLEAN_PKGINFO}, {".BUILDINFO": ".PKGINFO"}, "missing .BUILDINFO"),
            ("no_builddir", {".PKGINFO": CLEAN_PKGINFO, ".BUILDINFO": "format = 2\nstartdir = /build\n"}, None, "missing builddir in .BUILDINFO"),
            ("no_startdir", {".PKGINFO": CLEAN_PKGINFO, ".BUILDINFO": "format = 2\nbuilddir = /build\n"}, None, "missing startdir in .BUILDINFO"),
            ("non_utf8", {".PKGINFO": CLEAN_PKGINFO, ".BUILDINFO": b"\xff\xfe"}, None, "non-UTF-8 .BUILDINFO"),
        ]
        for label, files, symlinks, expected in cases:
            with self.subTest(case=label):
                self.build_arch(self.stage_dir(f"arch-badbi-{label}-"), self.assets / self.arch_name,
                                files=files, symlinks=symlinks)
                self.sign()
                self.refuses(expected)
                still_refused = self.verify("--allow-builder-paths")
                self.assertNotEqual(still_refused.returncode, 0)
                self.assertIn(expected, still_refused.stderr)

    def test_deb_elf_builder_path_is_refused(self):
        dirty_elf = CLEAN_ELF + b"/home/alice/a.rs\x00/home/alice/b.rs\x00"
        self.build_deb(self.stage_dir("deb-elf-"), self.assets / self.deb_name, files={
            "usr/bin/irlume": dirty_elf,
        })
        self.sign()
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(got.stdout, "")
        self.assertIn(self.deb_name, got.stderr)
        self.assertIn("usr/bin/irlume (2 /home/ matches)", got.stderr)
        self.assertNotIn("alice", got.stderr)
        allowed = self.verify("--allow-builder-paths")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_rpm_elf_builder_path_is_refused(self):
        work = self.stage_dir("rpm-elf-")
        rpm_path = self.build_rpm(
            work,
            extra_install=(
                "mkdir -p %{buildroot}/usr/bin\n"
                "python3 -c 'import pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes("
                "b\"\\x7fELF\\x02/home/alice/src/helper.c\\x00\")' %{buildroot}/usr/bin/irlume-helper\n"
                "ln -s /usr/bin/irlume-helper %{buildroot}/usr/bin/irlume-helper-link\n"
            ),
            extra_files="/usr/bin/irlume-helper\n/usr/bin/irlume-helper-link",
        )
        rpm_name = "irlume-selinux-99.0.0-1.noarch.rpm"
        (self.assets / rpm_name).write_bytes(rpm_path.read_bytes())
        self.sign()
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(got.stdout, "")
        self.assertIn(rpm_name, got.stderr)
        self.assertIn("usr/bin/irlume-helper (1 /home/ match)", got.stderr)
        self.assertNotIn("alice", got.stderr)
        allowed = self.verify("--allow-builder-paths")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_non_elf_files_with_home_paths_pass(self):
        apparmor = b"deny /home/alice/** rwlkmx,\n"
        large_non_elf = b"ONNX" + (b"\x00" * (2 * 1024 * 1024)) + b"/home/alice/model\n"
        self.build_arch(self.stage_dir("arch-nonelf-"), self.assets / self.arch_name, files={
            ".PKGINFO": CLEAN_PKGINFO,
            ".BUILDINFO": CLEAN_BUILDINFO,
            "usr/bin/irlume": CLEAN_ELF,
            "etc/apparmor.d/usr.bin.irlumed": apparmor,
            "usr/share/irlume/models/fixture.onnx": large_non_elf,
        })
        self.build_deb(self.stage_dir("deb-nonelf-"), self.assets / self.deb_name, files={
            "usr/bin/irlume": CLEAN_ELF,
            "etc/apparmor.d/usr.bin.irlumed": apparmor,
            "usr/share/irlume/models/fixture.onnx": large_non_elf,
        })
        self.sign()
        got = self.verify()
        self.assertEqual(got.returncode, 0, got.stderr)

    def test_findings_reported_across_multiple_packages(self):
        dirty_elf = CLEAN_ELF + b"/home/alice/src/lib.rs\x00"
        self.build_arch(self.stage_dir("arch-multi-"), self.assets / self.arch_name, files={
            ".PKGINFO": CLEAN_PKGINFO,
            ".BUILDINFO": "format = 2\nbuilddir = /home/alice/arch\nstartdir = /build\n",
            "usr/bin/irlume": CLEAN_ELF,
        })
        self.build_deb(self.stage_dir("deb-multi-"), self.assets / self.deb_name, files={
            "usr/bin/irlume": dirty_elf,
        })
        self.sign()
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertIn(self.arch_name, got.stderr)
        self.assertIn(".BUILDINFO builddir", got.stderr)
        self.assertIn(self.deb_name, got.stderr)
        self.assertIn("usr/bin/irlume (1 /home/ match)", got.stderr)
        self.assertNotIn("alice", got.stderr)


    def test_arch_duplicate_normalized_buildinfo_is_checked(self):
        # Clean .BUILDINFO plus a ././.BUILDINFO alias carrying /home/ must both be inspected.
        import io, tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, content in (
                (".PKGINFO", CLEAN_PKGINFO.encode("utf-8")),
                (".BUILDINFO", CLEAN_BUILDINFO.encode("utf-8")),
                ("././.BUILDINFO", b"format = 2\nbuilddir = /home/alice/work\nstartdir = /build\n"),
                ("usr/bin/irlume", CLEAN_ELF),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
        compressed = subprocess.check_output(["zstd", "-q", "-c"], input=buf.getvalue())
        (self.assets / self.arch_name).write_bytes(compressed)
        self.sign()
        got = self.verify()
        self.assertNotEqual(got.returncode, 0)
        self.assertIn(".BUILDINFO builddir", got.stderr)
        self.assertNotIn("alice", got.stderr)

    def test_truncated_tar_without_end_blocks_is_refused(self):
        # A tar ending immediately after the last member (missing the two 512-byte zero blocks)
        # or carrying a hidden member after two zero blocks must fail structure verification.
        import io, tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, content in (
                (".PKGINFO", CLEAN_PKGINFO.encode("utf-8")),
                (".BUILDINFO", CLEAN_BUILDINFO.encode("utf-8")),
                ("usr/bin/irlume", CLEAN_ELF + b"\x00" * 1024),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
        full = buf.getvalue()
        # Strip all trailing zero blocks so archive ends right at the padded end of usr/bin/irlume.
        with tarfile.open(fileobj=io.BytesIO(full), mode="r:") as tf:
            last = tf.getmembers()[-1]
            last_end = last.offset_data + ((last.size + 511) // 512) * 512
        truncated = full[:last_end]
        smuggled = full[:last_end] + (b"\x00" * 1024) + full[:last_end]
        for label, raw in (("missing_eof_blocks", truncated), ("data_after_eof_blocks", smuggled)):
            with self.subTest(case=label):
                compressed = subprocess.check_output(["zstd", "-q", "-c"], input=raw)
                (self.assets / self.arch_name).write_bytes(compressed)
                self.sign()
                self.refuses("truncated or malformed tar end marker")
                still = self.verify("--allow-builder-paths")
                self.assertNotEqual(still.returncode, 0)
                self.assertIn("truncated or malformed tar end marker", still.stderr)

    def test_cpio_malformed_trailer_and_trailing_data_are_refused(self):
        import importlib.util, io
        spec = importlib.util.spec_from_file_location("verify_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        def newc_entry(name, data, mode=0o100644):
            raw_name = name.encode("utf-8") + b"\x00"
            hdr = (
                f"07070100000000{mode:08x}00000000000000000000000100000000"
                f"{len(data):08x}00000000000000000000000000000000"
                f"{len(raw_name):08x}00000000"
            ).encode("ascii")
            name_pad = b"\x00" * ((-(110 + len(raw_name))) % 4)
            data_pad = b"\x00" * ((-len(data)) % 4)
            return hdr + raw_name + name_pad + data + data_pad

        canonical_trailer = newc_entry("TRAILER!!!", b"", mode=0)
        dirty_member = newc_entry("usr/bin/hidden", CLEAN_ELF + b"/home/alice/x\x00")
        cases = [
            ("nonzero_mode_trailer", newc_entry("TRAILER!!!", b"", mode=0o100644) + dirty_member, "malformed CPIO trailer"),
            ("nonzero_size_trailer", newc_entry("TRAILER!!!", b"x", mode=0) + dirty_member, "malformed CPIO trailer"),
            ("data_after_trailer", newc_entry("usr/bin/ok", CLEAN_ELF) + canonical_trailer + dirty_member, "unexpected trailing data after CPIO trailer"),
        ]
        for label, payload, expected in cases:
            with self.subTest(case=label):
                fake_bin = self.stage_dir(f"cpio-{label}-")
                (fake_bin / "payload.cpio").write_bytes(payload)
                shim = fake_bin / "rpm2cpio"
                shim.write_text(f"#!/bin/sh\ncat '{fake_bin / 'payload.cpio'}'\n")
                shim.chmod(0o755)
                old_path = __import__("os").environ.get("PATH", "")
                try:
                    __import__("os").environ["PATH"] = f"{fake_bin}:{old_path}"
                    with self.assertRaises(ValueError) as ctx:
                        mod.inspect_rpm_stream("dummy.rpm", "package structure check failed: dummy.rpm")
                    self.assertIn(expected, str(ctx.exception))
                finally:
                    __import__("os").environ["PATH"] = old_path

if __name__ == "__main__":
    unittest.main()
