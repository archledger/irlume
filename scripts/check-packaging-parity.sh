#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Every systemd unit must be shipped by every packaging lane, every lane must
# agree on the version, and every ONNX Runtime download in CI, the lanes and the
# developer guide must check the same pinned sha256.
#
# This exists because the same bug has now shipped three times. 0.6.x installed
# irlume-reconcile.timer on Fedora but left it out of the rpm's %files, so the
# build broke. PR #98 existed solely to resync version fields that had drifted.
# And the 0.7.0 pre-release audit found the PPA lane installing the reconcile
# .path and .service but not the .timer, which is the one that catches a config
# regenerator replacing a file by rename: PPA users would have had self-heal
# that silently missed the exact failure it was built for.
#
# A unit that is added to three lanes and forgotten in the fourth is invisible
# until someone on that distro hits it. This makes it a build failure instead.
set -euo pipefail

cd "$(dirname "$0")/.."

LANES=(
  packaging/fedora/irlume.spec
  packaging/arch/PKGBUILD
  packaging/debian/nfpm.yaml
  packaging/ppa/debian/rules
)

fail=0

echo "== desktop launcher and icon in supported install paths =="
python3 scripts/test-desktop-integration.py || fail=1
python3 scripts/test-lightdm-packaging.py || fail=1
echo

echo "== pamlume consumed from the maintained GitHub repo only =="
# pamlume comes from archledger/pamlume at an exact commit (ADR-0012 amendment).
# Parse all manifests and lockfiles structurally with tomllib so misplaced
# sections, key reordering, member overrides, duplicate lock entries, or any
# re-introduced pamsm dependency fail closed.
python3 - <<'PY' || fail=1
from pathlib import Path
import re
import sys
import tomllib

PAMLUME_URL = "https://github.com/archledger/pamlume"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
errors = []

root_manifest = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))
ws_deps = root_manifest.get("workspace", {}).get("dependencies", {})
pamlume_spec = ws_deps.get("pamlume")
rev = None
if (
    isinstance(pamlume_spec, dict)
    and set(pamlume_spec.keys()) == {"git", "rev"}
    and pamlume_spec.get("git") == PAMLUME_URL
    and isinstance(pamlume_spec.get("rev"), str)
    and HEX40.fullmatch(pamlume_spec["rev"])
):
    rev = pamlume_spec["rev"]
    print(f"  ok    Cargo.toml [workspace.dependencies] pamlume pin {rev[:10]}")
else:
    print("  MISS  Cargo.toml [workspace.dependencies] pamlume exact 40-char rev (git+rev only)")
    errors.append("root-pamlume-pin")

def iter_dep_tables(doc):
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = doc.get(section)
        if isinstance(tbl, dict):
            yield section, tbl
    targets = doc.get("target")
    if isinstance(targets, dict):
        for target_name, target_doc in targets.items():
            if not isinstance(target_doc, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = target_doc.get(section)
                if isinstance(tbl, dict):
                    yield f"target.{target_name}.{section}", tbl

manifests = [Path("Cargo.toml"), *sorted(Path("crates").glob("*/Cargo.toml"))]
if Path("fuzz/Cargo.toml").exists():
    manifests.append(Path("fuzz/Cargo.toml"))

pamsm_hits = []
pamlume_member_errors = []
for manifest in manifests:
    doc = tomllib.loads(manifest.read_text(encoding="utf-8"))
    if "pamsm" in doc.get("workspace", {}).get("dependencies", {}):
        pamsm_hits.append(f"{manifest}:workspace.dependencies")
    patch = doc.get("patch")
    if isinstance(patch, dict):
        for source, entries in patch.items():
            if not isinstance(entries, dict):
                continue
            if "pamsm" in entries:
                pamsm_hits.append(f"{manifest}:patch.{source}")
            if "pamlume" in entries:
                pamlume_member_errors.append(f"{manifest}:patch.{source} must not patch pamlume")
    for sec, tbl in iter_dep_tables(doc):
        if "pamsm" in tbl:
            pamsm_hits.append(f"{manifest}:{sec}")
        if "pamlume" in tbl:
            entry = tbl["pamlume"]
            if manifest == Path("crates/irlume-pam/Cargo.toml") and sec == "dependencies":
                if not (isinstance(entry, dict) and entry == {"workspace": True}):
                    pamlume_member_errors.append(
                        f"{manifest}:{sec}.pamlume must be workspace = true only"
                    )
            else:
                if not (isinstance(entry, dict) and entry == {"workspace": True}):
                    pamlume_member_errors.append(
                        f"{manifest}:{sec}.pamlume must inherit workspace = true (no direct git/branch/tag/path/rev)"
                    )

pam_doc = tomllib.loads(Path("crates/irlume-pam/Cargo.toml").read_text(encoding="utf-8"))
if pam_doc.get("dependencies", {}).get("pamlume") == {"workspace": True}:
    print("  ok    crates/irlume-pam/Cargo.toml consumes pamlume via workspace = true")
else:
    print("  MISS  crates/irlume-pam/Cargo.toml must consume pamlume via workspace = true")
    errors.append("member-pamlume-workspace")

if pamlume_member_errors:
    for msg in pamlume_member_errors:
        print(f"  MISS  {msg}")
    errors.append("pamlume-member-policy")

lock_doc = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
lock_pkgs = lock_doc.get("package", [])
pamlume_pkgs = [p for p in lock_pkgs if p.get("name") == "pamlume"]
expected_source = f"git+{PAMLUME_URL}?rev={rev}#{rev}" if rev else None
if len(pamlume_pkgs) == 1 and expected_source and pamlume_pkgs[0].get("source") == expected_source:
    print("  ok    Cargo.lock resolves a single pamlume package at the same rev")
else:
    print("  MISS  Cargo.lock must contain exactly one pamlume package matching Cargo.toml rev")
    errors.append("lock-pamlume")

lock_pamsm = [p for p in lock_pkgs if p.get("name") == "pamsm"]
fuzz_lock_pamsm = []
if Path("fuzz/Cargo.lock").exists():
    fuzz_lock = tomllib.loads(Path("fuzz/Cargo.lock").read_text(encoding="utf-8"))
    fuzz_lock_pamsm = [p for p in fuzz_lock.get("package", []) if p.get("name") == "pamsm"]

if pamsm_hits or lock_pamsm or fuzz_lock_pamsm:
    print(
        f"  MISS  pamsm must be absent (manifests={pamsm_hits}, "
        f"Cargo.lock={len(lock_pamsm)}, fuzz/Cargo.lock={len(fuzz_lock_pamsm)})"
    )
    errors.append("pamsm-present")
else:
    print("  ok    pamsm absent from all manifests, Cargo.lock, and fuzz/Cargo.lock")

if errors:
    sys.exit(1)
PY
if [ -e third_party/pamsm-0.5.5 ]; then
  printf '  MISS  %s\n' 'third_party/pamsm-0.5.5 must be absent (pamlume replaces it)'
  fail=1
else
  printf '  ok    %s\n' 'third_party/pamsm-0.5.5 absent'
fi
if [ -f .gitattributes ] && grep -Eq 'pamsm|pamlume' .gitattributes; then
  printf '  MISS  %s\n' '.gitattributes still carries a pamsm/pamlume exception'
  fail=1
else
  printf '  ok    %s\n' '.gitattributes has no pamsm/pamlume exception'
fi
echo

# Installed programs that are not the two obvious bins. A helper added to
# three lanes and forgotten in the fourth is invisible until someone on that
# distro logs in and their wallet silently stays locked, which is the same
# class of miss the units check above exists for.
echo "== helper programs in every lane =="
HELPERS=(irlume-kwallet-init irlume-gkr-unlock)
for helper in "${HELPERS[@]}"; do
  for lane in "${LANES[@]}"; do
    if grep -q -- "$helper" "$lane"; then
      printf '  ok    %-30s %s\n' "$helper" "$lane"
    else
      printf '  MISS  %-30s %s\n' "$helper" "$lane"
      fail=1
    fi
  done
  # The Nix lane is not a package-manifest file, so it is checked separately.
  # Checked by DESTINATION, not by the name appearing somewhere: the first
  # version of this check passed while the Nix build installed the helper to a
  # store path that the compiled-in FHS path could never find.
  if grep -Fq "libexec/irlume/$helper" nix/package.nix \
     && grep -Fq "test -x \"\$out/bin/$helper\"" nix/package.nix \
     && grep -Fq -- "--replace-fail" nix/package.nix; then
    printf '  ok    %-30s %s\n' "$helper" nix/package.nix
  else
    printf '  MISS  %-30s %s\n' "$helper" nix/package.nix
    fail=1
  fi
done
echo

echo "== systemd units in every lane =="
units=(packaging/systemd/*)
if [ "${#units[@]}" -eq 0 ]; then
  echo "  ERROR: no units found; is the layout still packaging/systemd/?"
  exit 1
fi
for unit_path in "${units[@]}"; do
  unit="$(basename "$unit_path")"
  for lane in "${LANES[@]}"; do
    if grep -q -- "$unit" "$lane"; then
      printf '  ok    %-30s %s\n' "$unit" "$lane"
    else
      printf '  MISS  %-30s %s\n' "$unit" "$lane"
      fail=1
    fi
  done
done

# Every model the shipped unit NAMES must actually be INSTALLED by every lane.
#
# The units check above greps for a filename anywhere in the manifest, which is
# not the same question. The Arch PKGBUILD downloaded face_landmarks_detector
# .tflite, listed it in source=(), staged it in prepare(), installed the TFLite
# RUNTIME, and never installed the MODEL; the filename was present twice, so a
# name grep was satisfied while `IRLUME_MESH_MODEL` pointed at a file the
# package did not ship (#360). Being absent is silent: Engine::with_mesh treats
# a missing path as a no-op and returns Ok, so the daemon starts but BlazeFace
# rescue alignment stops working.
#
# So this looks for the filename next to the lane's INSTALL DESTINATION, within
# a two-line window because two lanes wrap the install across a continuation,
# and with comments stripped first: a checker that accepts a commented-out
# install is a checker that passes the exact state it exists to catch.
echo "== models named by the unit are installed by every lane =="
unit=packaging/systemd/irlumed.service
models=$(sed -n 's/.*IRLUME_[A-Z_]*MODEL=\([^"]*\).*/\1/p' "$unit" | xargs -r -n1 basename | sort -u)
if [ -z "$models" ]; then
  echo "  ERROR: no IRLUME_*_MODEL entries found in $unit; has the unit changed shape?"
  exit 1
fi

# Where each lane writes its payload. A filename that never appears beside one
# of these is named but not shipped.
#
# An unknown lane is a hard error, not a skip. The first version returned an
# empty marker for anything unlisted, and `grep -F ''` matches every line, so
# adding a lane here without adding its destination would have made every model
# pass vacuously: a guard that reports ok while checking nothing.
# These markers are literal text to search for, not variables to expand: the
# manifests contain the strings `$pkgdir` and `$out` verbatim.
# shellcheck disable=SC2016
dest_for() {
  case "$1" in
    packaging/fedora/irlume.spec)  echo '%{buildroot}' ;;
    packaging/arch/PKGBUILD)       echo '$pkgdir' ;;
    packaging/debian/nfpm.yaml)    echo 'dst:' ;;
    packaging/ppa/debian/rules)    echo 'debian/irlume' ;;
    *)
      echo "  ERROR: no install destination known for lane $1;" >&2
      echo "  add one to dest_for() in $0 rather than leaving it unchecked." >&2
      exit 1
      ;;
  esac
}

# All four manifests use '#' comments. Stripping them is what stops a
# commented-out install from reading as a live one.
uncommented() { sed 's/[[:space:]]*#.*$//' "$1"; }

for model in $models; do
  for lane in "${LANES[@]}"; do
    dest="$(dest_for "$lane")"
    if uncommented "$lane" | grep -F -A1 -- "$model" | grep -F -- "$dest" >/dev/null; then
      printf '  ok    %-34s %s\n' "$model" "$lane"
    else
      printf '  MISS  %-34s %s (named but not installed)\n' "$model" "$lane"
      fail=1
    fi
  done

  # Nix builds a models derivation and then installs from it by extension glob,
  # so ask both halves separately. Checking only the fetch would pass a model
  # that was downloaded and then never copied into the derivation output.
  ext="${model##*.}"
  # shellcheck disable=SC2016  # `$out` is literal text in the derivation
  if uncommented nix/package.nix | grep -F -- "$model" | grep -F -- '$out' >/dev/null \
    && uncommented nix/package.nix | grep -F -- "*.$ext" >/dev/null; then
    printf '  ok    %-34s %s\n' "$model" nix/package.nix
  else
    printf '  MISS  %-34s %s (named but not installed)\n' "$model" nix/package.nix
    fail=1
  fi
done

echo
# Recovery authorization must ship as a unit: helper, dedicated password-only
# PAM service, and polkit policies. Match an active install destination, not a
# source name or a commented-out install.
echo "== authorization and recovery payload in every lane =="
AUTH_PAYLOAD=(irlume-password-verify irlume-retry-reset org.irlume.enroll.policy org.irlume.recovery-manage.policy)
for artifact in "${AUTH_PAYLOAD[@]}"; do
  for lane in "${LANES[@]}"; do
    dest="$(dest_for "$lane")"
    if uncommented "$lane" | grep -F -A1 -- "$artifact" | grep -F -- "$dest" >/dev/null; then
      printf '  ok    %-34s %s\n' "$artifact" "$lane"
    else
      printf '  MISS  %-34s %s (not installed)\n' "$artifact" "$lane"
      fail=1
    fi
  done
  # Nix substitutes the compiled helper path and installs the PAM template to
  # its store; module.nix supplies the service under /etc/pam.d.
  case "$artifact" in
    irlume-password-verify) target="libexec/$artifact" ;;
    irlume-retry-reset) target="share/irlume/pam/$artifact" ;;
    *) target="share/polkit-1/actions/$artifact" ;;
  esac
  if uncommented nix/package.nix | grep -F -- "\$out/$target" | grep -F 'install -' >/dev/null; then
    printf '  ok    %-34s %s\n' "$artifact" nix/package.nix
  elif uncommented nix/package.nix | grep -F -B1 -- "\$out/$target" | grep -F 'install -' >/dev/null; then
    printf '  ok    %-34s %s\n' "$artifact" nix/package.nix
  else
    printf '  MISS  %-34s %s (not installed)\n' "$artifact" nix/package.nix
    fail=1
  fi
done
if ! uncommented nix/module.nix | grep -F 'irlume-retry-reset.text = lib.mkForce (builtins.readFile ../packaging/pam/irlume-retry-reset)' >/dev/null; then
  echo "  MISS  nix/module.nix dedicated password-only retry reset service"
  fail=1
fi
echo

echo "== version agreement =="
cargo_v="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
spec_v="$(sed -n 's/^Version: *\(.*\)/\1/p' packaging/fedora/irlume.spec | tr -d ' ' | head -1)"
arch_v="$(sed -n 's/^pkgver=\(.*\)/\1/p' packaging/arch/PKGBUILD | head -1)"
nfpm_v="$(sed -n 's/^version: *\(.*\)/\1/p' packaging/debian/nfpm.yaml | tr -d ' ' | head -1)"
printf '  Cargo.toml   %s\n  irlume.spec  %s\n  PKGBUILD     %s\n  nfpm.yaml    %s\n' \
  "$cargo_v" "$spec_v" "$arch_v" "$nfpm_v"
for v in "$spec_v" "$arch_v" "$nfpm_v"; do
  if [ "$v" != "$cargo_v" ]; then
    echo "  ERROR: version disagrees with Cargo.toml ($cargo_v)"
    fail=1
  fi
done
# Compare the embedded KDE KCM plugin metadata version (`KPlugin.Version`)
# against Cargo.toml structurally, and run embedded drift self-tests so a
# stale plugin version cannot slip past candidate preparation.
python3 - <<'PY' || fail=1
import json
from pathlib import Path
import sys
import tempfile
import tomllib


def cargo_package_version(manifest_path: Path) -> str:
    doc = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    ver = doc.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(ver, str) or not ver.strip():
        ver = doc.get("package", {}).get("version")
    if not isinstance(ver, str) or not ver.strip():
        raise ValueError(f"{manifest_path}: missing package version")
    return ver.strip()


def check_kcm_plugin_version(cargo_ver: str, metadata_path: Path) -> tuple[str | None, str | None]:
    try:
        raw = metadata_path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"{metadata_path}: unreadable ({exc})"
    try:
        meta = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"{metadata_path}: invalid JSON ({exc})"
    if not isinstance(meta, dict):
        return None, f"{metadata_path}: top-level JSON must be an object"
    kplugin = meta.get("KPlugin")
    if not isinstance(kplugin, dict):
        return None, f"{metadata_path}: missing KPlugin object"
    plugin_ver = kplugin.get("Version")
    if not isinstance(plugin_ver, str) or not plugin_ver.strip():
        return None, f"{metadata_path}: missing or non-string KPlugin.Version"
    if plugin_ver != cargo_ver:
        return (
            plugin_ver,
            f"{metadata_path}: KPlugin.Version ({plugin_ver!r}) disagrees with Cargo.toml ({cargo_ver!r})",
        )
    return plugin_ver, None


# Embedded drift tests: verify matching passes and drift/malformed metadata fail.
with tempfile.TemporaryDirectory(prefix="irlume-kcm-ver-parity-") as tmp:
    tmp_path = Path(tmp)
    ok_meta = tmp_path / "ok.json"
    ok_meta.write_text(json.dumps({"KPlugin": {"Version": "0.21.0"}}), encoding="utf-8")
    got_ver, got_err = check_kcm_plugin_version("0.21.0", ok_meta)
    assert got_ver == "0.21.0" and got_err is None, (got_ver, got_err)

    drift_meta = tmp_path / "drift.json"
    drift_meta.write_text(json.dumps({"KPlugin": {"Version": "0.20.0"}}), encoding="utf-8")
    got_ver, got_err = check_kcm_plugin_version("0.21.0", drift_meta)
    assert got_ver == "0.20.0" and got_err is not None and "disagrees" in got_err, (got_ver, got_err)

    padded_meta = tmp_path / "padded.json"
    padded_meta.write_text(json.dumps({"KPlugin": {"Version": " 0.21.0 "}}), encoding="utf-8")
    got_ver, got_err = check_kcm_plugin_version("0.21.0", padded_meta)
    assert got_ver == " 0.21.0 " and got_err is not None and "disagrees" in got_err, (got_ver, got_err)

    missing_meta = tmp_path / "missing.json"
    missing_meta.write_text(json.dumps({"KPlugin": {"Name": "irlume"}}), encoding="utf-8")
    _, got_err = check_kcm_plugin_version("0.21.0", missing_meta)
    assert got_err is not None and "KPlugin.Version" in got_err, got_err

    bad_type_meta = tmp_path / "bad_type.json"
    bad_type_meta.write_text(json.dumps({"KPlugin": {"Version": 21}}), encoding="utf-8")
    _, got_err = check_kcm_plugin_version("0.21.0", bad_type_meta)
    assert got_err is not None and "KPlugin.Version" in got_err, got_err

    malformed_meta = tmp_path / "malformed.json"
    malformed_meta.write_text("{not json", encoding="utf-8")
    _, got_err = check_kcm_plugin_version("0.21.0", malformed_meta)
    assert got_err is not None and "invalid JSON" in got_err, got_err

cargo_ver = cargo_package_version(Path("Cargo.toml"))
kcm_ver, kcm_err = check_kcm_plugin_version(cargo_ver, Path("kcm/src/kcm_irlume.json"))
print(f"  kcm_irlume.json {kcm_ver or '<invalid>'}")
if kcm_err is not None:
    print(f"  ERROR: {kcm_err}")
    sys.exit(1)
PY
# Packit otherwise uses the latest release tag and silently relabels a newer
# candidate as that old version. Require the documented spec-version action;
# the spec/Cargo comparison above then covers the value Packit consumes.
if ! grep -Fq "    - grep -oP '^Version:\\s+\\K\\S+' packaging/fedora/irlume.spec" .packit.yaml; then
  echo "  ERROR: Packit must obtain its candidate version from the specfile"
  fail=1
fi
# The PPA and Nix derive their version from Cargo.toml rather than repeating it,
# which is why they are not compared here. Assert that, so a future edit that
# hardcodes one starts being checked instead of silently drifting.
for derived in packaging/ppa/build-ppa-container.sh nix/package.nix; do
  if ! grep -q "Cargo.toml" "$derived"; then
    echo "  ERROR: $derived no longer derives the version from Cargo.toml"
    fail=1
  fi
done

echo
echo "== every lane pins the same ONNX Runtime =="
# irlume builds `ort` with `load-dynamic`, so libonnxruntime.so is whatever the
# host supplies at runtime and the version each lane bundles IS the version its
# users run. Eight files name it and nothing made them agree (#411): a lane
# bumped on its own ships a runtime no CI job ever executed, and the embedding
# gate in irlume-vision (#407) would stay green while the numbers it pins moved
# under the shipped package.
#
# Each lane spells the pin its own way, so extraction is per file and an
# unlisted file is a hard error rather than a skip. Same reason as dest_for()
# above: a pattern that silently matches nothing yields an empty string, and two
# empty strings compare equal, which is a guard reporting ok while checking
# nothing.
ort_pin_of() {
  case "$1" in
    .github/workflows/ci.yml|.github/workflows/asan.yml|.github/workflows/coverage.yml|.github/workflows/install-matrix.yml)
      sed -n 's/^[[:space:]]*ver=\([0-9][0-9.]*\)[[:space:]]*$/\1/p' "$1" ;;
    nix/onnxruntime.nix)
      # Only the `ortVersion` binding. The canonical Nix derivation interpolates
      # it into the derivation version and the fetch URL, so reading the binding
      # reads what is actually downloaded. Matching a bare `version =` instead
      # would read a label that a bump could move while the URL kept fetching
      # the old archive.
      sed -n 's/.*[oO]rt[Vv]ersion = "\([0-9][0-9.]*\)".*/\1/p' "$1" ;;
    packaging/fedora/irlume.spec)
      sed -n 's/^%global ort_ver \([0-9][0-9.]*\).*/\1/p' "$1" ;;
    packaging/debian/build-deb.sh|scripts/build-ppa-source.sh)
      # Both the default and the condition that selects the dependency mirror
      # must move together; moving only the default fetches upstream's release.
      # shellcheck disable=SC2016  # ${ORT_VER:-...} and $ORT_VER are literal text
      sed -n \
        -e 's/^ORT_VER="${ORT_VER:-\([0-9][0-9.]*\)}".*/\1/p' \
        -e 's/^if \[ "\$ORT_VER" = \([0-9][0-9.]*\) \]; then$/\1/p' "$1" ;;
    scripts/fetch-ort.sh)
      sed -n 's/^PINNED_VER=\([0-9][0-9.]*\)$/\1/p' "$1" ;;
    *)
      echo "  ERROR: no ONNX Runtime pin pattern known for $1;" >&2
      echo "  add one to ort_pin_of() in $0 rather than leaving it unchecked." >&2
      exit 1
      ;;
  esac
}

ORT_PINNED_BY=(
  .github/workflows/ci.yml
  .github/workflows/asan.yml
  .github/workflows/coverage.yml
  .github/workflows/install-matrix.yml
  nix/onnxruntime.nix
  packaging/fedora/irlume.spec
  packaging/debian/build-deb.sh
  scripts/build-ppa-source.sh
  scripts/fetch-ort.sh
)

# How many times each file is expected to name it. Counting DISTINCT values is
# not enough: ci.yml fetches the runtime in five separate jobs (the four MSRV
# jobs under `check` plus `stable`), and coverage.yml fetches it in each of
# its three sharded jobs. Deleting one of those steps still leaves one distinct
# version, so a uniqueness check would report ok for a workflow that had
# silently stopped pinning a lane.
declare -A ORT_PIN_COUNT=(
  [.github/workflows/ci.yml]=5
  [.github/workflows/asan.yml]=1
  [.github/workflows/coverage.yml]=3
  [.github/workflows/install-matrix.yml]=1
  [nix/onnxruntime.nix]=1
  [packaging/fedora/irlume.spec]=1
  [packaging/debian/build-deb.sh]=2
  [scripts/build-ppa-source.sh]=2
  [scripts/fetch-ort.sh]=1
)

ORT_ASSET_REPO='archledger/irlume-ci-assets/releases/download'
ORT_ASSET_BASE="https://github.com/$ORT_ASSET_REPO"
ort_ref=""
for f in "${ORT_PINNED_BY[@]}"; do
  want="${ORT_PIN_COUNT[$f]:-}"
  if [ -z "$want" ]; then
    echo "  ERROR: no expected pin count for $f; add one to ORT_PIN_COUNT in $0" >&2
    exit 1
  fi
  if [ ! -f "$f" ]; then
    printf '  MISS  %-42s file not found\n' "$f"
    fail=1
    continue
  fi
  all="$(ort_pin_of "$f")"
  n="$(printf '%s' "$all" | grep -c . || true)"
  if [ "$n" -ne "$want" ]; then
    printf '  MISS  %-42s expected %s pin(s), found %s\n' "$f" "$want" "$n"
    fail=1
    continue
  fi
  found="$(printf '%s\n' "$all" | sort -u)"
  u="$(printf '%s' "$found" | grep -c . || true)"
  if [ "$u" -ne 1 ]; then
    printf '  MISS  %-42s names %s different versions\n' "$f" "$u"
    fail=1
    continue
  fi
  printf '  ok    %-42s %s\n' "$f" "$found"
  if [ -z "$ort_ref" ]; then
    ort_ref="$found"
  elif [ "$found" != "$ort_ref" ]; then
    printf '  ERROR %-42s pins %s, but %s pins %s\n' \
      "$f" "$found" "${ORT_PINNED_BY[0]}" "$ort_ref"
    fail=1
  fi
done

# The developer guide hands out copy-paste setup commands carrying the version,
# so a contributor who follows it after a bump installs a runtime no lane ships.
# The dated survey under docs/cross-distro/ is deliberately NOT checked: it
# records what was true on its date and is not instructions.
if [ -z "$ort_ref" ]; then
  echo "  ERROR: no ONNX Runtime version could be read from any lane"
  fail=1
else
  # EVERY place the recipe names it, not just one. The version appears in the
  # download URL, the tarball, the tar command, the exported library path, the
  # dependency table and the .deb soname example. Checking one of them passes a
  # document that downloads one version and puts a different one on
  # ORT_DYLIB_PATH, which is a working command sequence that loads the wrong
  # library.
  doc_needs=(
    "onnxruntime **$ort_ref** (\`ORT_DYLIB_PATH\`)"
    "$ORT_ASSET_BASE/onnxruntime-$ort_ref-linux-x64/onnxruntime-linux-x64-$ort_ref.tgz"
    "tar xzf onnxruntime-linux-x64-$ort_ref.tgz"
    "ORT_DYLIB_PATH=\"\$PWD/onnxruntime-linux-x64-$ort_ref/lib/libonnxruntime.so\""
    "libonnxruntime.so.$ort_ref"
  )
  for need in "${doc_needs[@]}"; do
    if grep -Fq -- "$need" docs/architecture/DEVELOPMENT.md; then
      printf '  ok    %-42s %s\n' docs/architecture/DEVELOPMENT.md "$need"
    else
      printf '  MISS  %-42s %s\n' docs/architecture/DEVELOPMENT.md "$need"
      fail=1
    fi
  done
fi

echo
echo "== ONNX Runtime downloads in CI, the lanes and the dev guide check one sha256 =="
# The version names a release; only a digest fixes its bytes. CI loads the
# runtime into every test process and the lanes ship it beside the daemon, so
# every file that pins the version above also checks the tarball against one
# sha256, as many times as it pins the version. Workflows carry no digest of
# their own: each fetch calls scripts/fetch-ort.sh, which holds it. The lanes
# keep their own copy (hex, or SRI base64 in the Nix files), and so does the
# developer guide's recipe.
ORT_FETCHER=scripts/fetch-ort.sh
ORT_WORKFLOWS=(
  .github/workflows/ci.yml
  .github/workflows/asan.yml
  .github/workflows/coverage.yml
  .github/workflows/install-matrix.yml
)
# shellcheck disable=SC2016  # "$ver" is literal text in the workflows
ORT_FETCH_RE='^[[:space:]]*bash[[:space:]]+([^[:space:]]*/)?scripts/fetch-ort\.sh[[:space:]]+"\$ver"[[:space:]]*$'
# shellcheck disable=SC2016  # ${ver} is literal text in the workflows
ORT_GATE_RE='^[[:space:]]*bash[[:space:]]+([^[:space:]]*/)?scripts/check-ort-runtime\.sh[[:space:]]+"[^"]*onnxruntime-linux-x64-\$\{ver\}\.tgz"[[:space:]]*$'
ort_sha_of() {
  local calls i
  case "$1" in
    "$ORT_FETCHER")
      sed -n 's/^PINNED_SHA256=\([0-9a-f]\{64\}\)$/\1/p' "$1" ;;
    .github/workflows/ci.yml|.github/workflows/asan.yml|.github/workflows/coverage.yml|.github/workflows/install-matrix.yml)
      # One fetcher digest per call that passes the step's pinned `ver`. Only
      # a line that is the whole call counts: a commented-out call checks
      # nothing, and one followed by `|| true` does not stop the step when
      # the digest differs.
      calls="$(grep -cE -- "$ORT_FETCH_RE" "$1" || true)"
      for ((i = 0; i < calls; i++)); do
        if [ -f "$ORT_FETCHER" ]; then ort_sha_of "$ORT_FETCHER"; fi
      done ;;
    nix/onnxruntime.nix)
      # The fetchurl `hash` on the line after the tarball URL, SRI to hex.
      # shellcheck disable=SC2016  # ${ortVersion} is literal text in the Nix file
      awk 'index($0, "onnxruntime-linux-x64-${ortVersion}.tgz") { if ((getline nxt) > 0) print nxt }' "$1" \
        | sed -n 's|^[[:space:]]*hash = "sha256-\([A-Za-z0-9+/]\{43\}=\)";$|\1|p' \
        | while IFS= read -r sri; do
            printf '%s' "$sri" | base64 -d | od -An -tx1 -v | tr -d ' \n'
            echo
          done ;;
    packaging/fedora/irlume.spec)
      # Source1 is the runtime tarball; %prep checks it before unpacking.
      sed -n "s/^echo '\([0-9a-f]\{64\}\)  %{SOURCE1}' | sha256sum -c -\$/\1/p" "$1" ;;
    packaging/debian/build-deb.sh|scripts/build-ppa-source.sh)
      # shellcheck disable=SC2016  # ${ORT_SHA256:-...} is literal text in those files
      sed -n 's/^ORT_SHA256="${ORT_SHA256:-\([0-9a-f]\{64\}\)}"$/\1/p' "$1" ;;
    *)
      echo "  ERROR: no ONNX Runtime sha256 pattern known for $1;" >&2
      echo "  add one to ort_sha_of() in $0 rather than leaving it unchecked." >&2
      exit 1
      ;;
  esac
}

# build-deb.sh and build-ppa-source.sh pin the version twice (default and
# mirror condition) against one sha256 pin; every other site checks one
# digest per version pin.
declare -A ORT_SHA_COUNT=(
  [packaging/debian/build-deb.sh]=1
  [scripts/build-ppa-source.sh]=1
)

# The fetcher first, so a drifted lane is reported against the fetcher's digest.
ORT_SHA_SITES=("$ORT_FETCHER")
for f in "${ORT_PINNED_BY[@]}"; do
  if [ "$f" != "$ORT_FETCHER" ]; then ORT_SHA_SITES+=("$f"); fi
done
ort_sha_ref=""
ort_sha_ref_file=""
for f in "${ORT_SHA_SITES[@]}"; do
  want="${ORT_SHA_COUNT[$f]:-${ORT_PIN_COUNT[$f]}}"
  if [ ! -f "$f" ]; then
    printf '  MISS  %-42s file not found\n' "$f"
    fail=1
    continue
  fi
  all="$(ort_sha_of "$f")"
  n="$(printf '%s' "$all" | grep -c . || true)"
  if [ "$n" -ne "$want" ]; then
    printf '  MISS  %-42s expected %s sha256 check(s), found %s\n' "$f" "$want" "$n"
    fail=1
    continue
  fi
  found="$(printf '%s\n' "$all" | sort -u)"
  u="$(printf '%s' "$found" | grep -c . || true)"
  if [ "$u" -ne 1 ]; then
    printf '  MISS  %-42s names %s different digests\n' "$f" "$u"
    fail=1
    continue
  fi
  printf '  ok    %-42s %s\n' "$f" "$found"
  if [ -z "$ort_sha_ref" ]; then
    ort_sha_ref="$found"
    ort_sha_ref_file="$f"
  elif [ "$found" != "$ort_sha_ref" ]; then
    printf '  ERROR %-42s checks %s, but %s checks %s\n' \
      "$f" "$found" "$ort_sha_ref_file" "$ort_sha_ref"
    fail=1
  fi
done

# The developer guide's copy-paste recipe checks the same digest and unpacks
# only when that check passes: the tar command the version check above pins
# must follow the check on the next line.
ORT_DEV_GUIDE=docs/architecture/DEVELOPMENT.md
if [ -z "$ort_sha_ref" ] || [ -z "$ort_ref" ]; then
  printf '  ERROR %-42s no version and digest to check it against\n' "$ORT_DEV_GUIDE"
  fail=1
else
  doc_check="echo '$ort_sha_ref  onnxruntime-linux-x64-$ort_ref.tgz' | sha256sum -c - &&"
  if grep -F -A1 -- "$doc_check" "$ORT_DEV_GUIDE" \
      | grep -F -- "tar xzf onnxruntime-linux-x64-$ort_ref.tgz" >/dev/null; then
    printf '  ok    %-42s %s\n' "$ORT_DEV_GUIDE" "$doc_check"
  else
    printf '  MISS  %-42s %s, then the tar command\n' "$ORT_DEV_GUIDE" "$doc_check"
    fail=1
  fi
fi

# Under .github, scripts, packaging and nix, and in flake.nix and the developer
# guide, only a file that checks the digest itself may name the tarball or its
# download URL. A workflow step or script that fetches the tarball any other
# way (curl, a mirror, `gh release download`) fails here until it calls
# scripts/fetch-ort.sh. This script and the fetcher's test name the tarball but
# download nothing.
ORT_UPSTREAM='microsoft/onnxruntime/releases/download'
ORT_DOWNLOADERS=(
  "$ORT_FETCHER"
  nix/onnxruntime.nix
  packaging/fedora/irlume.spec
  packaging/debian/build-deb.sh
  scripts/build-ppa-source.sh
  "$ORT_DEV_GUIDE"
)
for f in "${ORT_DOWNLOADERS[@]}"; do
  if ! grep -Fq -- "$ORT_ASSET_BASE/onnxruntime-" "$f"; then
    printf '  MISS  %-42s must download from the pinned CI dependency mirror\n' "$f"
    fail=1
  fi
  case "$f" in
    # These two builders keep the upstream lookup for explicit version overrides.
    packaging/debian/build-deb.sh|scripts/build-ppa-source.sh) ;;
    *)
      if grep -Fq -- "$ORT_UPSTREAM" "$f"; then
        printf '  MISS  %-42s still names the unavailable upstream download\n' "$f"
        fail=1
      fi
      ;;
  esac
done
# The runtime's build, gate and tests name the tarball, and download nothing:
# the build makes it, the tests make fixture archives under that name, and
# the gated workflows pass the fetched archive to the gate.
while IFS= read -r f; do
  case "$f" in
    scripts/check-packaging-parity.sh|scripts/test-fetch-ort.sh) continue ;;
    scripts/check-ort-runtime.sh|scripts/test-check-ort-runtime.sh|scripts/build-ort-runtime.sh|scripts/build-ort-runtime-container.sh) continue ;;
  esac
  allowed=0
  for d in "${ORT_DOWNLOADERS[@]}"; do
    if [ "$f" = "$d" ]; then allowed=1; fi
  done
  if [ "$allowed" -eq 1 ]; then
    printf '  ok    %-42s names the tarball and checks its sha256\n' "$f"
    continue
  fi
  in_wf=0
  for wf in "${ORT_WORKFLOWS[@]}"; do
    if [ "$f" = "$wf" ]; then in_wf=1; fi
  done
  if [ "$in_wf" -eq 1 ]; then
    non_gate="$(grep -vE -- "$ORT_GATE_RE" "$f")"
    if ! grep -qE -- "$ORT_UPSTREAM|$ORT_ASSET_REPO|onnxruntime-linux-x64-[^/[:space:]]*\\.tgz" <<< "$non_gate"; then
      printf '  ok    %-42s gates the fetched tarball\n' "$f"
      continue
    fi
  fi
  printf '  MISS  %-42s names the onnxruntime tarball without a sha256 check; call %s\n' \
    "$f" "$ORT_FETCHER"
  fail=1
done < <(grep -rlE -- "$ORT_UPSTREAM|$ORT_ASSET_REPO|onnxruntime-linux-x64-[^/[:space:]]*\\.tgz" \
  .github scripts packaging nix flake.nix "$ORT_DEV_GUIDE" | sort)

echo
echo "== every workflow ONNX Runtime fetch is gated =="
# Each workflow fetch passes the downloaded archive through
# scripts/check-ort-runtime.sh, proving the file contains no telemetry provider
# and matches the committed symbol lists before any job loads it (ADR-0044).
# A fetch is gated only when the next line after it that is neither blank nor
# a comment is a gate call. Equal numbers of fetches and gates are not enough:
# they passed a workflow that gates one fetch twice and another not at all.
for wf in "${ORT_WORKFLOWS[@]}"; do
  mapfile -t lines < "$wf"
  fetches=0
  gated=0
  for i in "${!lines[@]}"; do
    [[ "${lines[i]}" =~ $ORT_FETCH_RE ]] || continue
    fetches=$((fetches + 1))
    j=$((i + 1))
    while [ "$j" -lt "${#lines[@]}" ] \
      && { [ -z "${lines[j]//[[:space:]]/}" ] || [[ "${lines[j]}" =~ ^[[:space:]]*# ]]; }; do
      j=$((j + 1))
    done
    if [ "$j" -lt "${#lines[@]}" ] && [[ "${lines[j]}" =~ $ORT_GATE_RE ]]; then
      gated=$((gated + 1))
    fi
  done
  if [ "$fetches" -gt 0 ] && [ "$gated" -eq "$fetches" ]; then
    printf '  ok    %-42s %s fetch(es), %s gated right after\n' "$wf" "$fetches" "$gated"
  else
    printf '  MISS  %-42s %s fetch(es), %s gated right after\n' "$wf" "$fetches" "$gated"
    fail=1
  fi
done

echo
echo "== every lane that bundles ONNX Runtime gates it =="
ORT_GATED_LANES=(
  packaging/debian/build-deb.sh
  scripts/build-ppa-source.sh
  packaging/ppa/debian/rules
  packaging/fedora/irlume.spec
  nix/onnxruntime.nix
)
for lane in "${ORT_GATED_LANES[@]}"; do
  # The call itself, `bash <path>/check-ort-runtime.sh <argument>`, and not a
  # line that names the script: the Nix derivation also copies it beside its
  # lists, and that line alone passed this rule with no call in the file.
  if grep -E -q -- '^[[:space:]]*bash[[:space:]]+"?([^"[:space:]]*/)?check-ort-runtime\.sh"?[[:space:]]+"?[^"[:space:]]+"?' \
    < <(uncommented "$lane"); then
    printf '  ok    %-42s runs scripts/check-ort-runtime.sh on what it unpacks\n' "$lane"
  else
    printf '  MISS  %-42s must call scripts/check-ort-runtime.sh\n' "$lane"
    fail=1
  fi
done
# Both flake.nix and nix/module.nix must consume the single gated Nix ORT
# derivation rather than inlining or substituting an ungated runtime.
for nix_consumer in "flake.nix|pkgs.callPackage ./nix/onnxruntime.nix" "nix/module.nix|pkgs.callPackage ./onnxruntime.nix"; do
  nix_file="${nix_consumer%%|*}"
  nix_call="${nix_consumer#*|}"
  if grep -Fq -- "$nix_call" < <(uncommented "$nix_file"); then
    printf '  ok    %-42s delegates ONNX Runtime to nix/onnxruntime.nix\n' "$nix_file"
  else
    printf '  MISS  %-42s must delegate ONNX Runtime via %s\n' "$nix_file" "$nix_call"
    fail=1
  fi
done

echo
echo
echo "== AppArmor runtime rules in both executable-path variants =="
APPARMOR_PROFILES=(
  packaging/apparmor/usr.bin.irlumed
  packaging/apparmor/usr.local.bin.irlumed
)
APPARMOR_RUNTIME_RULES=(
  "signal (send, receive) set=(kill, chld) peer=irlumed,"
  "/usr/{bin,local/bin}/irlume mrix,"
  "/run/irlume/pam.lock rwk,"
  "/run/lock/irlume-pam.lock rwk,"
  "/run/lock/.irlume-pam.lock.* rwk,"
  "capability fowner,"
  "/proc/locks r,"
  # The node-access gate reads the camera node's udev database record (#1069).
  "/run/udev/data/ r,"
  "/run/udev/data/* r,"
  "/etc/pam.d/** r,"
  "/usr/lib/pam.d/** r,"
  "/usr/bin/{systemctl,dpkg-query,md5sum} mrix,"
  "/var/lib/dpkg/** r,"
  "/usr/share/irlume/tflite/libtensorflowlite_c.so mr,"
  "/usr/lib/ r,"
  "/usr/lib/os-release r,"
  "/usr/lib/irlume/ r,"
  "/usr/lib/irlume/litert-v1/ r,"
  "/usr/lib/irlume/litert-v1/libtensorflowlite_c.so r,"
  "/usr/share/ r,"
  "/usr/share/irlume/ r,"
  "/usr/share/irlume/backend-activation-v1.json r,"
  "/usr/share/irlume/litert-v1/ r,"
  "/usr/share/irlume/litert-v1/{payload-abi,blaze_face_short_range_float32.tflite,face_detection_yunet_2023mar_float32.tflite,face_landmarks_detector.tflite,flir_float32.tflite,glintr100_float32.tflite,liveness_vit_float32.tflite} r,"
  # Shipped per-camera profiles (ADR-0023): read-only directory scan and flat
  # *.toml reads; without these irlumed hits EACCES under enforce mode.
  "/usr/share/irlume/cameras.d/ r,"
  "/usr/share/irlume/cameras.d/*.toml r,"
  "/run/ r,"
  "/run/irlume-backend-status-v1.sock rw,"
  "/run/irlume-backend-status-v1.sock.[0-9]* rw,"
  "/var/lib/systemd/pcrlock.json r,"
  "deny capability sys_ptrace,"
  "deny /etc/shadow r,"
  "/dev/ r,"
  # Camera classification reads the media graph to tell a node's role
  # without opening it (#428); without the rule it falls back to opening.
  "/dev/media[0-9]* r,"
  # Passive Lenovo SMBIOS Type 11 camera privacy shutter hint (read-only).
  "/sys/firmware/dmi/entries/11-0/raw r,"
  "/ r,"
  "/var/ r,"
  "/var/lib/ r,"
  "/run/lock/irlume/ rw,"
  "/run/lock/irlume/irlume-emitter-*.lock rwk,"
  "/var/lib/irlume/ir-emitter-stream/*.lock rwk,"
  "/var/lib/irlume/ir-emitter-stream/selectors/*.lock rwk,"
  "/var/lib/irlume/ir-roi/*.lock rwk,"
  "/etc/irlume/*.lock rwk,"
  "/var/lib/irlume/capture-qualifications/*.lock rwk,"
  "/var/lib/irlume/template-keys/.locks/*.lock rwk,"
  "/var/lib/irlume/template-keys/.locks/ rw,"
  "/var/lib/irlume/retry/ rwk,"
  "/var/lib/irlume/retry/*.operation rwk,"
  "/var/lib/irlume/.tpm-storage-key.lock rwk,"
  # ADR-0026: the raw TPM device is the primary transport (the manager is the
  # fallback), and the crash-recovery marker lives in the tmpfs lock dir. A
  # profile missing the device rule silently costs ~1.4 s per unseal on AMD
  # fTPMs; one missing the marker rule silently turns crash recovery off.
  "/dev/tpmrm[0-9] rw,"
  "/dev/tpm[0-9] rw,"
  "/run/lock/irlume/tpm-raw-conversation rw,"
  "/run/lock/irlume/.tpm-raw-conversation.tmp-[0-9]*-[0-9]* rw,"
  # The camera gate for a non-root account reads logind's seat state; a
  # profile without these refuses every non-root capture.
  "/run/systemd/seats/ r,"
  "/run/systemd/seats/* r,"
  # Sealed-storage diagnostics read mount topology and enumerate every btrfs
  # member so a partially encrypted filesystem is never reported encrypted,
  # and stat /usr and /etc for the installed system (/ is listed above).
  "/usr/ r,"
  "/etc/ r,"
  "/proc/[0-9]*/mountinfo r,"
  "/sys/fs/btrfs/ r,"
  "/sys/fs/btrfs/*/devices/ r,"
  "/sys/fs/btrfs/*/devices/* r,"
  # The heavy ONNX pools stay within the unit's CPU quota (#1173).
  "/sys/fs/cgroup/{,**/}cgroup.controllers r,"
  "/sys/fs/cgroup/{,**/}cpu.max r,"
  # ONNX Runtime falls back to PCI enumeration during hardware discovery.
  "/sys/bus/pci/devices/ r,"
  "/proc/sys/kernel/random/boot_id r,"
  # Host-local prepacked ONNX model cache (ADR-0047): read-only mmap needs r,
  # staging and flock need rw/k, and no m permission is granted.
  "/var/cache/ r,"
  "/var/cache/irlume/ rw,"
  "/var/cache/irlume/** rwk,"
  # Inspect open descriptor flags/metadata on the daemon's own descriptors.
  "owner @{PROC}/@{pid}/fdinfo/[0-9]* r,"
  # Detect single-UID unprivileged user namespaces when checking file ownership.
  "owner @{PROC}/@{pid}/uid_map r,"
  # NETLINK_SOCK_DIAG listener verification at socket-activated startup.
  "network netlink raw,"
  # Verified O_PATH/fstat GNOME keyring backend detection (kwallet.rs):
  # strictly read-only directory walk and leaf stat on the three fixed markers.
  "/home/ r,"
  "/home/*/ r,"
  "/home/*/.local/ r,"
  "/home/*/.local/share/ r,"
  "/home/*/.local/share/keyrings/ r,"
  "/home/*/.local/share/keyrings/login.keyring r,"
  "/home/*/.local/share/keyrings/login.keyring.migrated r,"
  "/home/*/.local/share/keyrings/v1/ r,"
)
APPARMOR_DBUS_RULES=(
  "dbus (send) bus=system path=/org/freedesktop/login1 interface=org.freedesktop.DBus.Properties member=Get peer=(name=org.freedesktop.login1),"
)
for profile in "${APPARMOR_PROFILES[@]}"; do
  executable="${profile##*/}"
  executable="/${executable//./\/}"
  if ! grep -Fqx "  $executable mrix," "$profile"; then
    printf '  MISS  self-exec NSS confinement %s\n' "$profile"
    fail=1
  fi
  for rule in "${APPARMOR_RUNTIME_RULES[@]}"; do
    if grep -Fqx "  $rule" "$profile"; then
      printf '  ok    %-48s %s\n' "$rule" "$profile"
    else
      printf '  MISS  %-48s %s\n' "$rule" "$profile"
      fail=1
    fi
  done
  normalized="$(uncommented "$profile" | tr -s '[:space:]' ' ')"
  for dbus_rule in "${APPARMOR_DBUS_RULES[@]}"; do
    if printf '%s' "$normalized" | grep -F -- "$dbus_rule" >/dev/null; then
      printf '  ok    %-48s %s\n' "dbus login1 Properties.Get" "$profile"
    else
      printf '  MISS  %-48s %s\n' "$dbus_rule" "$profile"
      fail=1
    fi
  done
done

echo
echo "== tmpfiles.d setgid lock dir shipped and applied in every lane (#542) =="
# The setgid lock directory must exist BEFORE the daemon creates its first
# lock. Every lane needs BOTH halves: the file shipped to
# /usr/lib/tmpfiles.d, and a scriptlet that applies it ahead of any daemon
# start (a fresh install has had no boot to apply it). The NixOS module has
# no package scriptlets; its equivalent is the tmpfiles rule inline.
TMPFILES_SHIP_MARKERS=(
  "packaging/fedora/irlume.spec|%{_tmpfilesdir}/irlume.conf"
  "packaging/arch/PKGBUILD|usr/lib/tmpfiles.d/irlume.conf"
  "packaging/debian/nfpm.yaml|/usr/lib/tmpfiles.d/irlume.conf"
  "packaging/ppa/debian/rules|usr/lib/tmpfiles.d/irlume.conf"
)
for marker in "${TMPFILES_SHIP_MARKERS[@]}"; do
  lane="${marker%%|*}"
  needle="${marker#*|}"
  if uncommented "$lane" | grep -F -- "$needle" >/dev/null; then
    printf '  ok    %-34s %s\n' "tmpfiles.d/irlume.conf" "$lane"
  else
    printf '  MISS  %-34s %s\n' "tmpfiles.d/irlume.conf" "$lane"
    fail=1
  fi
done
TMPFILES_APPLY_MARKERS=(
  "packaging/fedora/irlume.spec|systemd-tmpfiles --create irlume.conf"
  "packaging/arch/irlume.install|systemd-tmpfiles --create irlume.conf"
  "packaging/debian/postinstall.sh|systemd-tmpfiles --create irlume.conf"
  "packaging/ppa/debian/postinst|systemd-tmpfiles --create irlume.conf"
  "nix/module.nix|d /run/lock/irlume 2751 root video -"
)
for marker in "${TMPFILES_APPLY_MARKERS[@]}"; do
  lane="${marker%%|*}"
  needle="${marker#*|}"
  if uncommented "$lane" | grep -F -- "$needle" >/dev/null; then
    printf '  ok    %-34s %s\n' "apply before daemon start" "$lane"
  else
    printf '  MISS  %-34s %s\n' "apply before daemon start" "$lane"
    fail=1
  fi
done

echo
echo "== udev IR-node hardening rule shipped in every lane, keyed to NO_RECORDS_YUYV_IR (#1069) =="
# The rule removes the seat-user uaccess tag from descriptor-attested YUYV IR
# nodes without illumination records, so irlumed's emitter reads around a burst
# are the whole story (ADR-0031 section 4, amendment 2026-10-17). It must sort
# after 70-uaccess.rules (which adds the tag) and before 73-seat-late.rules
# (which applies it), and its USB identities must equal the camera crate's
# NO_RECORDS_YUYV_IR table exactly.
UDEV_RULE=packaging/udev/72-irlume-ir-nodes.rules
if [ -f "$UDEV_RULE" ]; then
  printf '  ok    %-34s %s\n' "$UDEV_RULE" "present"
else
  printf '  MISS  %-34s %s\n' "$UDEV_RULE" "missing"
  fail=1
fi
# Filename ordering against systemd's rules, lexicographically as udev sorts.
for neighbour in 70-uaccess.rules 73-seat-late.rules; do
  if [ "$neighbour" = "70-uaccess.rules" ]; then
    [ "72-irlume-ir-nodes.rules" \> "$neighbour" ] && order=ok || { order=MISS; fail=1; }
  else
    [ "72-irlume-ir-nodes.rules" \< "$neighbour" ] && order=ok || { order=MISS; fail=1; }
  fi
  printf '  %-5s %-34s %s\n' "$order" "sorts vs $neighbour" "$UDEV_RULE"
done
UDEV_SHIP_MARKERS=(
  "packaging/fedora/irlume.spec|%{_udevrulesdir}/72-irlume-ir-nodes.rules"
  "packaging/arch/PKGBUILD|usr/lib/udev/rules.d/72-irlume-ir-nodes.rules"
  "packaging/debian/nfpm.yaml|/usr/lib/udev/rules.d/72-irlume-ir-nodes.rules"
  "packaging/ppa/debian/rules|usr/lib/udev/rules.d/72-irlume-ir-nodes.rules"
  "nix/module.nix|72-irlume-ir-nodes.rules"
  "scripts/install-host.sh|/etc/udev/rules.d/72-irlume-ir-nodes.rules"
  "crates/irlume-cli/src/uninstall.rs|72-irlume-ir-nodes.rules"
)
for marker in "${UDEV_SHIP_MARKERS[@]}"; do
  lane="${marker%%|*}"
  needle="${marker#*|}"
  if uncommented "$lane" | grep -F -- "$needle" >/dev/null; then
    printf '  ok    %-34s %s\n' "udev 72-irlume-ir-nodes.rules" "$lane"
  else
    printf '  MISS  %-34s %s\n' "udev 72-irlume-ir-nodes.rules" "$lane"
    fail=1
  fi
done
# The rule's identity set must be exactly the camera crate's table: an entry
# without a fixture-proven class membership would harden the wrong node, and a
# proven class member missing from the rule silently keeps the confinement.
rule_ids="$(uncommented "$UDEV_RULE" | \
  sed -nE 's/.*ID_USB_VENDOR_ID\}=="([0-9a-f]+)".*ID_USB_MODEL_ID\}=="([0-9a-f]+)".*/\1:\2/p' | \
  sort | paste -sd' ' -)"
code_ids="$(sed -n '/NO_RECORDS_YUYV_IR: &/p' crates/irlume-camera/src/uvc_descriptor.rs | \
  grep -oE '0x[0-9a-f]+, 0x[0-9a-f]+' | sed 's/0x//g; s/, /:/' | sort | paste -sd' ' -)"
if [ -n "$rule_ids" ] && [ "$rule_ids" = "$code_ids" ]; then
  printf '  ok    %-34s %s\n' "rule ids == table ($code_ids)" "uvc_descriptor.rs"
else
  printf '  MISS  rule ids (%s) != table (%s)\n' "$rule_ids" "$code_ids"
  fail=1
fi

echo
echo "== private state root in every packaging lane =="
STATE_TMPFILES_RULE="d /var/lib/irlume ~0700 root root -"
for lane in packaging/tmpfiles.d/irlume.conf nix/module.nix; do
  if uncommented "$lane" | grep -F -- "$STATE_TMPFILES_RULE" >/dev/null; then
    printf '  ok    %-34s %s\n' "private state tmpfiles rule" "$lane"
  else
    printf '  MISS  %-34s %s\n' "private state tmpfiles rule" "$lane"
    fail=1
  fi
done
CACHE_TMPFILES_RULE="d /var/cache/irlume ~0700 root root -"
for lane in packaging/tmpfiles.d/irlume.conf nix/module.nix; do
  if uncommented "$lane" | grep -F -- "$CACHE_TMPFILES_RULE" >/dev/null; then
    printf '  ok    %-34s %s\n' "private cache tmpfiles rule" "$lane"
  else
    printf '  MISS  %-34s %s\n' "private cache tmpfiles rule" "$lane"
    fail=1
  fi
done
PAM_LOCK_TMPFILES_RULE="f /run/lock/irlume-pam.lock 0600 root root -"
for lane in packaging/tmpfiles.d/irlume.conf nix/module.nix; do
  if uncommented "$lane" | grep -F -- "$PAM_LOCK_TMPFILES_RULE" >/dev/null; then
    printf '  ok    %-34s %s\n' "PAM lock tmpfiles rule" "$lane"
  else
    printf '  MISS  %-34s %s\n' "PAM lock tmpfiles rule" "$lane"
    fail=1
  fi
done
if uncommented packaging/systemd/irlumed.service | grep -Fx "RestartPreventExitStatus=75" >/dev/null; then
  printf '  ok    %-34s %s\n' "stale-socket restart guard" "packaging/systemd/irlumed.service"
else
  printf '  MISS  %-34s %s\n' "stale-socket restart guard" "packaging/systemd/irlumed.service"
  fail=1
fi
if uncommented nix/module.nix | grep -F "RestartPreventExitStatus = 75;" >/dev/null; then
  printf '  ok    %-34s %s\n' "stale-socket restart guard" "nix/module.nix"
else
  printf '  MISS  %-34s %s\n' "stale-socket restart guard" "nix/module.nix"
  fail=1
fi
if grep -Fq -- 'Sockets = "irlumed.socket";' < <(uncommented nix/module.nix); then
  printf '  ok    %-34s %s\n' "explicit socket activation" "nix/module.nix"
else
  printf '  MISS  %-34s %s\n' "explicit socket activation" "nix/module.nix"
  fail=1
fi
if python3 -c '
import re, sys
text = sys.stdin.read()
sys.exit(0 if re.search(r"\bafter\s*=\s*\[[^\]]*\"multi-user\.target\"[^\]]*\];", text, re.S) else 1)
' < <(uncommented nix/module.nix); then
  printf '  MISS  %-34s %s\n' "no multi-user.target boot cycle" "nix/module.nix"
  fail=1
else
  printf '  ok    %-34s %s\n' "no multi-user.target boot cycle" "nix/module.nix"
fi
CACHE_CLEANUP_MARKERS=(
  "packaging/debian/postremove.sh|/var/cache/irlume"
  "packaging/ppa/debian/postrm|/var/cache/irlume"
  "packaging/arch/irlume.install|/var/cache/irlume"
  "packaging/arch-git/irlume.install|/var/cache/irlume"
  "packaging/fedora/irlume.spec|/var/cache/irlume"
)
for marker in "${CACHE_CLEANUP_MARKERS[@]}"; do
  lane="${marker%%|*}"
  needle="${marker#*|}"
  if uncommented "$lane" | grep -F -- "$needle" >/dev/null; then
    printf '  ok    %-34s %s\n' "cache uninstall cleanup" "$lane"
  else
    printf '  MISS  %-34s %s\n' "cache uninstall cleanup" "$lane"
    fail=1
  fi
done
PRIVATE_STATE_MKDIR_MARKERS=(
  "packaging/arch/irlume.install|mkdir -p -m 0700 /var/lib/irlume"
  "packaging/debian/postinstall.sh|mkdir -p -m 0700 /var/lib/irlume"
  "packaging/fedora/irlume.spec|mkdir -p -m 0700 /var/lib/irlume"
)
for marker in "${PRIVATE_STATE_MKDIR_MARKERS[@]}"; do
  lane="${marker%%|*}"
  needle="${marker#*|}"
  if uncommented "$lane" | grep -F -- "$needle" >/dev/null; then
    printf '  ok    %-34s %s\n' "private marker mkdir" "$lane"
  else
    printf '  MISS  %-34s %s\n' "private marker mkdir" "$lane"
    fail=1
  fi
done

echo
echo "== cameras.d profile directory and *.toml wiring in every lane (ADR-0023) =="
python3 - <<'PY' || fail=1
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import yaml

ROOT = Path.cwd()
HOST_PATH = os.environ.get("PATH", "/usr/bin:/bin")
errors = []


def ok(label, detail):
    print(f"  ok    {label:<34} {detail}")


def miss(label, detail):
    print(f"  MISS  {label:<34} {detail}")
    errors.append(f"{label}: {detail}")


readme = ROOT / "cameras.d/README.md"
if readme.is_file() and not readme.is_symlink():
    ok("cameras.d/README.md", "present")
else:
    miss("cameras.d/README.md", "missing or symlink")

# Enforce least-privilege AppArmor rules: only read-only dir + *.toml and no
# overly broad /usr/share/irlume/** or /usr/share/irlume/* wildcard grants.
expected_aa = {
    "/usr/share/irlume/cameras.d/ r,",
    "/usr/share/irlume/cameras.d/*.toml r,",
}
for rel in (
    "packaging/apparmor/usr.bin.irlumed",
    "packaging/apparmor/usr.local.bin.irlumed",
):
    active_lines = [
        line.split("#", 1)[0].strip()
        for line in (ROOT / rel).read_text(encoding="utf-8").splitlines()
        if line.split("#", 1)[0].strip()
    ]
    broad = [
        line for line in active_lines
        if (tok := line.split(None, 1)[0]) in (
            "/usr/share/irlume/**",
            "/usr/share/irlume/*",
            "/usr/share/irlume/**/",
            "/usr/share/irlume/*/",
        )
        or tok.startswith("/usr/share/irlume/**/")
        or tok.startswith("/usr/share/irlume/*/")
    ]
    cameras_rules = [line for line in active_lines if "cameras.d" in line]
    if set(cameras_rules) == expected_aa and len(cameras_rules) == 2 and not broad:
        ok("AppArmor cameras.d read-only", rel)
    else:
        miss("AppArmor cameras.d read-only", f"{rel}: cameras={cameras_rules!r} broad={broad!r}")

# Debian nFPM manifest structure check.
nfpm = yaml.safe_load((ROOT / "packaging/debian/nfpm.yaml").read_text(encoding="utf-8"))
cameras_entries = [
    entry for entry in nfpm.get("contents", [])
    if entry.get("dst") == "/usr/share/irlume/cameras.d"
]
if (
    len(cameras_entries) == 1
    and cameras_entries[0].get("src") == "../../.deb-staging/cameras.d"
    and cameras_entries[0].get("type") == "tree"
    and cameras_entries[0].get("file_info") == {"owner": "root", "group": "root"}
):
    ok("cameras.d tree entry", "packaging/debian/nfpm.yaml")
else:
    miss("cameras.d tree entry", f"packaging/debian/nfpm.yaml: {cameras_entries!r}")

# Fedora %files ownership (must own cameras.d without failing on 0 *.toml files).
spec_text = (ROOT / "packaging/fedora/irlume.spec").read_text(encoding="utf-8")
spec_files = [
    line.split("#", 1)[0].strip()
    for line in spec_text.split("\n%files\n", 1)[1].split("\n%files ", 1)[0].splitlines()
]
if "%{_datadir}/%{name}/cameras.d" in spec_files and not any(
    "cameras.d/*" in line for line in spec_files
):
    ok("cameras.d %files ownership", "packaging/fedora/irlume.spec")
else:
    miss("cameras.d %files ownership", "packaging/fedora/irlume.spec")

# Nix preBuild path substitution for DEFAULT_PROFILES_DIR (comments stripped,
# requiring --replace-fail on the exact string replacement).
nix_text = (ROOT / "nix/package.nix").read_text(encoding="utf-8")
nix_uncommented = "\n".join(line.split("#", 1)[0] for line in nix_text.splitlines())
nix_joined = re.sub(r"\\\n", " ", nix_uncommented)
nix_norm = " ".join(nix_joined.split())
expected_nix_sub = (
    "substituteInPlace crates/irlume-camera/src/profiles.rs "
    "--replace-fail '\"/usr/share/irlume/cameras.d\"' "
    '"\\"$out/share/irlume/cameras.d\\""'
)
if expected_nix_sub in nix_norm:
    ok("cameras.d store path substitution", "nix/package.nix")
else:
    miss("cameras.d store path substitution", "nix/package.nix")


def extract_block(rel):
    lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
    if rel == "scripts/install-host.sh":
        marker = None
        for idx, line in enumerate(lines):
            if "# Shipped per-camera profiles (ADR-0023):" in line:
                marker = idx
                break
        if marker is None:
            return None
        start = marker + 1
        while start < len(lines) and lines[start].lstrip().startswith("#"):
            start += 1
        block = []
        for line in lines[start:]:
            if not line.strip():
                break
            block.append(line)
        snippet = "\n".join(block)
        required = (
            "refusing non-regular",
            "refusing symlink",
            "chmod 0755",
            "chown root:root",
            "rm -f",
            "install -m0644",
        )
        if not all(token in snippet for token in required):
            return None
        return snippet
    if rel == "packaging/debian/build-deb.sh":
        start = None
        for idx, line in enumerate(lines):
            if "install -d -m 0755" in line and "$STAGE/cameras.d" in line and not line.lstrip().startswith("#"):
                start = idx
                break
        if start is None:
            return None
        block = []
        for line in lines[start:]:
            if "check-ort-runtime.sh" in line:
                break
            block.append(line)
        snippet = "\n".join(block).strip()
        if "install -p -m 0644" not in snippet or "SOURCE_DATE_EPOCH" not in snippet:
            return None
        return snippet
    start = None
    for idx, line in enumerate(lines):
        if "install -d -m" in line and "cameras.d" in line and not line.lstrip().startswith("#"):
            start = idx
            break
    if start is None:
        return None
    block = []
    for line in lines[start:]:
        block.append(line)
        if re.match(r"^\s*done\s*$", line):
            return "\n".join(block)
    return None


def stage_snippet(rel, snippet, src_root, dest_dir, extra_env=None):
    env = {"PATH": HOST_PATH}
    if extra_env:
        env.update(extra_env)
    if rel == "packaging/ppa/debian/rules":
        raw_lines = snippet.splitlines()
        if not raw_lines or not all(line.startswith("\t") for line in raw_lines):
            return subprocess.CompletedProcess(
                [], 1, "", "PPA rules cameras.d recipe lines must start with a tab"
            )
        if "$" in re.sub(r"\$\$", "", snippet):
            return subprocess.CompletedProcess(
                [], 1, "", "PPA rules cameras.d recipe contains unescaped $"
            )
        logical = []
        buf = []
        for line in raw_lines:
            stripped = line[1:]
            if stripped.endswith("\\"):
                buf.append(stripped[:-1])
            else:
                buf.append(stripped)
                logical.append(" ".join(part.strip() for part in buf))
                buf = []
        if buf:
            return subprocess.CompletedProcess(
                [], 1, "", "PPA rules cameras.d recipe has dangling continuation"
            )
        res = subprocess.CompletedProcess([], 0, "", "")
        for recipe_line in logical:
            cmd = recipe_line.replace("$$", "$").replace(
                "debian/irlume/usr/share/irlume/cameras.d", str(dest_dir)
            )
            res = subprocess.run(
                ["/bin/sh", "-c", cmd],
                cwd=src_root,
                env=env,
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                return res
        return res
    if rel == "packaging/fedora/irlume.spec":
        cmd = snippet.replace("%{buildroot}%{_datadir}/%{name}/cameras.d", str(dest_dir))
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", cmd],
            cwd=src_root,
            env=env,
            capture_output=True,
            text=True,
        )
    if rel in ("packaging/arch/PKGBUILD", "packaging/arch-git/PKGBUILD"):
        wrapped = f"run_stage() {{\n{snippet}\n}}\nrun_stage\n"
        pkgdir = dest_dir.parents[3]
        env["pkgdir"] = str(pkgdir)
        return subprocess.run(
            ["bash", "-eu", "-c", wrapped],
            cwd=src_root,
            env=env,
            capture_output=True,
            text=True,
        )
    if rel == "packaging/debian/build-deb.sh":
        stage = dest_dir.parent
        env["REPO"] = str(src_root)
        env["STAGE"] = str(stage)
        return subprocess.run(
            ["bash", "-eu", "-c", snippet],
            cwd=src_root,
            env=env,
            capture_output=True,
            text=True,
        )
    if rel == "nix/package.nix":
        out = dest_dir.parents[2]
        env["out"] = str(out)
        return subprocess.run(
            ["bash", "-eu", "-c", snippet],
            cwd=src_root,
            env=env,
            capture_output=True,
            text=True,
        )
    if rel == "scripts/install-host.sh":
        cmd = snippet.replace("/usr/share/irlume", str(dest_dir.parent))
        env["REPO"] = str(src_root)
        return subprocess.run(
            ["bash", "-eu", "-c", cmd],
            cwd=src_root,
            env=env,
            capture_output=True,
            text=True,
        )
    raise AssertionError(f"unhandled lane {rel}")


STAGE_LANES = (
    ("packaging/fedora/irlume.spec", "usr/share/irlume/cameras.d"),
    ("packaging/arch/PKGBUILD", "usr/share/irlume/cameras.d"),
    ("packaging/arch-git/PKGBUILD", "usr/share/irlume/cameras.d"),
    ("packaging/debian/build-deb.sh", "cameras.d"),
    ("packaging/ppa/debian/rules", "usr/share/irlume/cameras.d"),
    ("nix/package.nix", "share/irlume/cameras.d"),
    ("scripts/install-host.sh", "usr/share/irlume/cameras.d"),
)

for rel, dest_rel in STAGE_LANES:
    snippet = extract_block(rel)
    if snippet is None:
        miss("cameras.d install block", rel)
        continue
    with tempfile.TemporaryDirectory(prefix="irlume-cameras-d-parity-") as tmp:
        tmp_path = Path(tmp)
        # 1. Empty cameras.d (README.md only): must create 0755 dir and copy nothing.
        src_empty = tmp_path / "src-empty"
        (src_empty / "cameras.d").mkdir(parents=True)
        (src_empty / "cameras.d/README.md").write_text("docs\n", encoding="utf-8")
        dest_empty = tmp_path / "out-empty" / dest_rel
        res_empty = stage_snippet(rel, snippet, src_empty, dest_empty)
        if (
            res_empty.returncode != 0
            or not dest_empty.is_dir()
            or dest_empty.is_symlink()
            or stat.S_IMODE(dest_empty.stat().st_mode) != 0o755
            or list(dest_empty.iterdir()) != []
        ):
            miss("cameras.d empty staging", f"{rel}: rc={res_empty.returncode} err={res_empty.stderr!r}")
            continue

        # 2. Populated cameras.d (README.md + *.toml): installs only *.toml at 0644.
        src_pop = tmp_path / "src-pop"
        (src_pop / "cameras.d").mkdir(parents=True)
        (src_pop / "cameras.d/README.md").write_text("docs\n", encoding="utf-8")
        sample = b"schema_version = 1\n"
        (src_pop / "cameras.d/04f2-b6bf.toml").write_bytes(sample)
        dest_pop = tmp_path / "out-pop" / dest_rel
        extra_env = {"SOURCE_DATE_EPOCH": "1700000000"} if rel == "packaging/debian/build-deb.sh" else None
        res_pop = stage_snippet(rel, snippet, src_pop, dest_pop, extra_env=extra_env)
        installed = dest_pop / "04f2-b6bf.toml"
        if (
            res_pop.returncode != 0
            or not installed.is_file()
            or installed.is_symlink()
            or installed.read_bytes() != sample
            or stat.S_IMODE(installed.stat().st_mode) != 0o644
            or (dest_pop / "README.md").exists()
        ):
            miss("cameras.d populated staging", f"{rel}: rc={res_pop.returncode} err={res_pop.stderr!r}")
            continue
        if rel == "packaging/debian/build-deb.sh":
            if int(dest_pop.stat().st_mtime) != 1700000000 or int(installed.stat().st_mtime) != 1700000000:
                miss("cameras.d reproducible mtime", rel)
                continue

        # 3. Live symlink, dangling symlink, and directory named *.toml must be refused.
        refusal_failed = False
        for case_name, setup_fn in (
            ("live-symlink", lambda p: p.symlink_to("/etc/passwd")),
            ("dangling-symlink", lambda p: p.symlink_to("nonexistent-target.toml")),
            ("dir-as-toml", lambda p: p.mkdir()),
        ):
            src_bad = tmp_path / f"src-{case_name}"
            (src_bad / "cameras.d").mkdir(parents=True)
            setup_fn(src_bad / "cameras.d/04f2-b6bf.toml")
            dest_bad = tmp_path / f"out-{case_name}" / dest_rel
            res_bad = stage_snippet(rel, snippet, src_bad, dest_bad)
            bad_target = dest_bad / "04f2-b6bf.toml"
            if res_bad.returncode == 0 or bad_target.exists() or bad_target.is_symlink():
                miss(f"cameras.d {case_name} refusal", f"{rel}: rc={res_bad.returncode}")
                refusal_failed = True
                break
        if refusal_failed:
            continue

        # 4. Live-host hardening for scripts/install-host.sh: stale cleanup,
        # pre-validation atomicity, mode tightening, and destination symlink refusal.
        if rel == "scripts/install-host.sh":
            # Stale regular + dangling symlink removed; loose 0777 dir tightened to 0755.
            dest_stale = tmp_path / "out-stale" / dest_rel
            dest_stale.mkdir(parents=True)
            os.chmod(dest_stale, 0o777)
            (dest_stale / "old-0001.toml").write_bytes(b"stale\n")
            (dest_stale / "old-link.toml").symlink_to("nonexistent-stale.toml")
            res_stale = stage_snippet(rel, snippet, src_pop, dest_stale)
            if (
                res_stale.returncode != 0
                or stat.S_IMODE(dest_stale.stat().st_mode) != 0o755
                or (dest_stale / "old-0001.toml").exists()
                or (dest_stale / "old-link.toml").is_symlink()
                or not (dest_stale / "04f2-b6bf.toml").is_file()
            ):
                miss("cameras.d stale cleanup", f"{rel}: rc={res_stale.returncode} err={res_stale.stderr!r}")
                continue

            # Bad source must fail before touching existing destination profiles.
            dest_atomic = tmp_path / "out-atomic" / dest_rel
            dest_atomic.mkdir(parents=True)
            (dest_atomic / "keep-0001.toml").write_bytes(b"keep\n")
            src_bad_atom = tmp_path / "src-bad-atomic"
            (src_bad_atom / "cameras.d").mkdir(parents=True)
            (src_bad_atom / "cameras.d/04f2-b6bf.toml").symlink_to("nonexistent-target.toml")
            res_atom = stage_snippet(rel, snippet, src_bad_atom, dest_atomic)
            if res_atom.returncode == 0 or (dest_atomic / "keep-0001.toml").read_bytes() != b"keep\n":
                miss("cameras.d pre-validation", f"{rel}: rc={res_atom.returncode}")
                continue

            # Refuse destination symlinks (/usr/share/irlume and cameras.d),
            # non-directory cameras.d, and unexpected *.toml subdirectory inside cameras.d.
            dest_guard_failed = False
            for guard_name, make_dest in (
                ("parent-symlink", lambda d: (d.parent.parent.mkdir(parents=True), d.parent.symlink_to(tmp_path))),
                ("dir-symlink", lambda d: (d.parent.mkdir(parents=True), d.symlink_to(tmp_path))),
                ("file-as-dir", lambda d: (d.parent.mkdir(parents=True), d.write_bytes(b"not a dir"))),
                ("unexpected-subdir", lambda d: (d.mkdir(parents=True), (d / "sub.toml").mkdir())),
            ):
                dest_g = tmp_path / f"out-{guard_name}" / dest_rel
                make_dest(dest_g)
                res_g = stage_snippet(rel, snippet, src_pop, dest_g)
                if res_g.returncode == 0:
                    miss(f"cameras.d {guard_name} refusal", rel)
                    dest_guard_failed = True
                    break
            if dest_guard_failed:
                continue

        ok("cameras.d staging & refusal", rel)

if errors:
    sys.exit(1)
PY

echo
echo "== packaging license metadata consistency =="
python3 - <<'PY' || fail=1
from pathlib import Path
import re
import sys

errors = 0

def ok(label, detail):
    print(f"  ok    {label:38s} {detail}")

def miss(label, detail):
    global errors
    print(f"  MISS  {label:38s} {detail}")
    errors = 1

def read_text_checked(rel):
    try:
        return Path(rel).read_text(encoding="utf-8")
    except OSError as exc:
        miss("read manifest", f"{rel}: {exc}")
        return None

def strip_nix_comments(text):
    """Strip Nix `#` and `/* ... */` comments outside double-quoted and `''...''` strings."""
    out = []
    i = 0
    n = len(text)
    in_dq = False
    in_indented = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_dq:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_indented:
            if ch == "'" and nxt == "'":
                third = text[i + 2] if i + 2 < n else ""
                if third in ("'", "$"):
                    out.append(text[i : i + 3])
                    i += 3
                    continue
                if third == "\\" and i + 3 < n:
                    out.append(text[i : i + 4])
                    i += 4
                    continue
                out.append("''")
                in_indented = False
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
        elif ch == "'" and nxt == "'":
            in_indented = True
            out.append("''")
            i += 2
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)

# Self-check: globs like `${models}/*.onnx` inside Nix indented/quoted strings
# must not trigger block-comment stripping when a real `/* ... */` appears later.
assert "license = lib.licenses.gpl3Plus;" in strip_nix_comments(
    "installPhase = ''\n  cp ${models}/*.onnx $out/\n  # not a comment\n'';\n"
    "/* real comment */\n"
    "meta = { license = lib.licenses.gpl3Plus; };\n"
)
assert "lib.licenses.gpl3Only" not in strip_nix_comments(
    "/* license = lib.licenses.gpl3Only; */\n"
    "# license = lib.licenses.gpl3Only;\n"
    's = "/* not comment */";\n'
    "meta = { license = lib.licenses.gpl3Plus; };\n"
)

for nix_rel in ("nix/package.nix", "nix/package-kcm.nix"):
    raw_nix = read_text_checked(nix_rel)
    if raw_nix is None:
        continue
    clean_nix = strip_nix_comments(raw_nix)
    matches = re.findall(r"(?m)^\s*license\s*=\s*([^;]+);", clean_nix)
    if (
        len(matches) == 1
        and matches[0].strip() == "lib.licenses.gpl3Plus"
        and "lib.licenses.gpl3Only" not in clean_nix
    ):
        ok("nix license gpl3Plus", nix_rel)
    else:
        miss(
            "nix license gpl3Plus",
            f"{nix_rel}: expected single active license = lib.licenses.gpl3Plus (got {matches!r})",
        )

spec_rel = "packaging/fedora/irlume.spec"
spec_text = read_text_checked(spec_rel)
if spec_text is not None:
    section_re = (
        r"^%(?:package|description|prep|build|install|check|files|"
        r"pre|post|preun|postun|trigger\w*|changelog)\b"
    )
    preamble_m = re.search(rf"(?m){section_re}", spec_text)
    preamble = spec_text[: preamble_m.start()] if preamble_m else spec_text
    main_lics = re.findall(r"(?m)^License:[ \t]*([^\n]*)$", preamble)
    required_spdx = (
        "GPL-3.0-or-later",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "ISC",
        "LicenseRef-Fedora-UltraPermissive",
        "MIT",
        "MPL-2.0",
        "Zlib",
    )
    spdx_token_re = re.compile(r"^[A-Za-z0-9.-]+$")
    if len(main_lics) != 1 or not main_lics[0].strip():
        miss("fedora main SPDX conjunction", f"{spec_rel}: expected 1 non-empty preamble License tag, got {main_lics!r}")
    else:
        tokens = re.split(r"[ \t]+AND[ \t]+", main_lics[0].strip())
        bad_tokens = [t for t in tokens if not spdx_token_re.fullmatch(t)]
        has_dups = len(tokens) != len(set(tokens))
        missing_spdx = [t for t in required_spdx if t not in tokens]
        if bad_tokens or has_dups or missing_spdx:
            miss(
                "fedora main SPDX conjunction",
                f"{spec_rel}: bad={bad_tokens} dups={has_dups} missing={missing_spdx}",
            )
        else:
            ok("fedora main SPDX conjunction", spec_rel)

    for subpkg in ("selinux", "kcm", "bitwarden-polkit"):
        block_m = re.search(
            rf"(?ms)^%package[ \t]+{re.escape(subpkg)}[ \t]*\n(.*?)(?={section_re}|\Z)",
            spec_text,
        )
        if not block_m:
            miss(f"fedora {subpkg} subpackage license", f"{spec_rel}: %package {subpkg} not found")
            continue
        sub_lics = [v.strip() for v in re.findall(r"(?m)^License:[ \t]*([^\n]*)$", block_m.group(1))]
        if sub_lics == ["GPL-3.0-or-later"]:
            ok(f"fedora {subpkg} subpackage license", spec_rel)
        else:
            miss(
                f"fedora {subpkg} subpackage license",
                f"{spec_rel}: expected ['GPL-3.0-or-later'], got {sub_lics!r}",
            )

    main_files_m = re.search(rf"(?ms)^%files[ \t]*\n(.*?)(?={section_re}|\Z)", spec_text)
    if not main_files_m:
        miss("fedora main %files section", f"{spec_rel}: %files not found")
    else:
        main_files = main_files_m.group(1)
        for notice_path in (
            "LICENSE",
            "%{_datadir}/%{name}/tflite/LICENSE.tensorflow",
            "%{_datadir}/%{name}/tflite/THIRD-PARTY-NOTICES",
            "%{_datadir}/%{name}/onnxruntime/LICENSE",
            "%{_datadir}/%{name}/onnxruntime/ThirdPartyNotices.txt",
        ):
            if re.search(rf"(?m)^%license[ \t]+{re.escape(notice_path)}[ \t]*$", main_files):
                ok(f"fedora %license {notice_path.split('/')[-1]}", spec_rel)
            else:
                miss(
                    f"fedora %license {notice_path.split('/')[-1]}",
                    f"{spec_rel}: missing active '%license {notice_path}' in main %files",
                )

if errors:
    sys.exit(1)
PY

echo
echo "== optional irlume-bitwarden-polkit Fedora subpackage parity =="
python3 - <<'PY' || fail=1
from pathlib import Path
import re
import sys

errors = 0


def ok(label, detail):
    print(f"  ok    {label:38s} {detail}")


def miss(label, detail):
    global errors
    print(f"  MISS  {label:38s} {detail}")
    errors = 1


policy_rel = "crates/irlume-cli/resources/com.bitwarden.Bitwarden.policy"
policy_path = Path(policy_rel)
if policy_path.is_file() and not policy_path.is_symlink():
    policy_text = policy_path.read_text(encoding="utf-8")
    if (
        '<action id="com.bitwarden.Bitwarden.unlock">' in policy_text
        and "<allow_active>auth_self</allow_active>" in policy_text
        and "<allow_any>no</allow_any>" in policy_text
    ):
        ok("embedded Bitwarden polkit resource", policy_rel)
    else:
        miss("embedded Bitwarden polkit resource", f"{policy_rel}: unexpected action/defaults")
else:
    miss("embedded Bitwarden polkit resource", f"{policy_rel}: missing or symlink")

spec_rel = "packaging/fedora/irlume.spec"
spec_text = Path(spec_rel).read_text(encoding="utf-8")
section_re = (
    r"^%(?:package|description|prep|build|install|check|files|"
    r"pre|post|preun|postun|trigger\w*|changelog)\b"
)

pkg_m = re.search(
    rf"(?ms)^%package[ \t]+bitwarden-polkit[ \t]*\n(.*?)(?={section_re}|\Z)",
    spec_text,
)
if not pkg_m:
    miss("fedora bitwarden-polkit %package", f"{spec_rel}: %package bitwarden-polkit not found")
else:
    pkg_body = pkg_m.group(1)
    if re.search(r"(?m)^BuildArch:[ \t]*noarch[ \t]*$", pkg_body):
        ok("bitwarden-polkit BuildArch noarch", spec_rel)
    else:
        miss("bitwarden-polkit BuildArch noarch", f"{spec_rel}: missing BuildArch: noarch")
    if re.search(r"(?m)^Requires:[ \t]*polkit[ \t]*$", pkg_body):
        ok("bitwarden-polkit Requires polkit", spec_rel)
    else:
        miss("bitwarden-polkit Requires polkit", f"{spec_rel}: missing Requires: polkit")

install_m = re.search(rf"(?ms)^%install[ \t]*\n(.*?)(?={section_re}|\Z)", spec_text)
if not install_m:
    miss("fedora %install section", f"{spec_rel}: %install not found")
else:
    install_lines = [
        line.split("#", 1)[0].strip()
        for line in install_m.group(1).splitlines()
        if line.split("#", 1)[0].strip()
    ]
    expected_install = (
        "install -Dm0644 crates/irlume-cli/resources/com.bitwarden.Bitwarden.policy "
        "%{buildroot}%{_datadir}/polkit-1/actions/com.bitwarden.Bitwarden.policy"
    )
    if expected_install in install_lines:
        ok("bitwarden-polkit %install resource", spec_rel)
    else:
        miss(
            "bitwarden-polkit %install resource",
            f"{spec_rel}: missing exact install of {policy_rel} with 0644",
        )

sub_files_m = re.search(
    rf"(?ms)^%files[ \t]+bitwarden-polkit[ \t]*\n(.*?)(?={section_re}|\Z)",
    spec_text,
)
if not sub_files_m:
    miss("bitwarden-polkit %files section", f"{spec_rel}: %files bitwarden-polkit not found")
else:
    sub_files = [
        line.split("#", 1)[0].strip()
        for line in sub_files_m.group(1).splitlines()
        if line.split("#", 1)[0].strip()
    ]
    if "%{_datadir}/polkit-1/actions/com.bitwarden.Bitwarden.policy" in sub_files:
        ok("bitwarden-polkit %files ownership", spec_rel)
    else:
        miss("bitwarden-polkit %files ownership", f"{spec_rel}: missing polkit policy path")

main_files_m = re.search(rf"(?ms)^%files[ \t]*\n(.*?)(?={section_re}|\Z)", spec_text)
if main_files_m and "com.bitwarden.Bitwarden.policy" in main_files_m.group(1):
    miss("bitwarden-polkit opt-in only", f"{spec_rel}: main %files must not own Bitwarden policy")
else:
    ok("bitwarden-polkit opt-in only", spec_rel)

if errors:
    sys.exit(1)
PY

# The hardware matrix is GENERATED (survey action item: Howdy's and visage's
# hand-maintained compat pages both rotted). The committed HARDWARE.md must
# match what its evidence inputs would render, the same contract as
# cargo fmt --check.
echo
echo "== hardware matrix regenerated (docs/reference/HARDWARE.md) =="
if python3 scripts/generate-hardware-matrix.py --check; then
  :
else
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "packaging parity: FAILED"
  exit 1
fi
echo "packaging parity: OK"
