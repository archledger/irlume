#!/usr/bin/env bash
# Build the disposable Book 2 discovery guest (B03) from verified inputs.

# --kernel-only builds the kernel and sim.cpio alone. BOOK2_LAB_INCREMENTAL=1 reuses
# linux-b03 and kbuild-b03 beside the build directory. --dev-trace compiles the lab guard's
# record-all trace (BOOK2_LAB_DEV_RECORD_ALL); --dev-audit compiles the sandboxes in log mode
# (BOOK2_LAB_DEV_SECCOMP_LOG). The last three mark the build DEVELOPMENT-ONLY, which the runner
# refuses. All four are for development; evidence is a full build into a new scratch
# directory with none of them, compiled with BOOK2_LAB_EVIDENCE.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
usage="usage: build_discovery_guest.sh [--kernel-only] [--dev-trace] [--dev-audit] CLEAN_LINUX CLEAN_LIBCAMERA NEW_PRIVATE_BUILD_DIR"
kernel_only=0 dev_trace=0 dev_audit=0
while [[ ${1:-} == --* ]]; do
    case $1 in
    --kernel-only) (( ! kernel_only )) || die "$usage"; kernel_only=1 ;;
    --dev-trace) (( ! dev_trace )) || die "$usage"; dev_trace=1 ;;
    --dev-audit) (( ! dev_audit )) || die "$usage"; dev_audit=1 ;;
    *) die "$usage" ;;
    esac
    shift
done
[[ $# == 3 ]] || die "$usage"
(( EUID != 0 )) || die "build as an ordinary host user"
case ${BOOK2_LAB_INCREMENTAL:-0} in
0) incremental=0 ;;
1) incremental=1 ;;
*) die "BOOK2_LAB_INCREMENTAL must be 0 or 1" ;;
esac
# The build mode comes from the switches above alone. A development macro named anywhere
# in the environment is refused, and no compiler flag is taken from it.
if env | grep -c 'BOOK2_LAB_DEV_' >/dev/null; then
    die "the environment names a BOOK2_LAB_DEV_ macro: the development switches are --dev-trace and --dev-audit"
fi
unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS
mode_defines=()
(( ! dev_trace )) || mode_defines+=(-DBOOK2_LAB_DEV_RECORD_ALL)
(( ! dev_audit )) || mode_defines+=(-DBOOK2_LAB_DEV_SECCOMP_LOG)
# An incremental build defines neither mode: it is refused by its stamp, not by its code.
(( dev_trace || dev_audit || incremental )) || mode_defines+=(-DBOOK2_LAB_EVIDENCE)

# Nothing is built while a virtual machine of any account runs here. The kernel truncates
# process names to 15 characters, so the full command line is matched.
vm_guard() {
    local pids rc=0
    pids=$(pgrep -f '(^|/)qemu-system-x86_64( |$)') || rc=$?
    if (( rc == 0 )); then
        die "another virtual machine runs on this host (process ${pids//$'\n'/ }): build later"
    elif (( rc != 1 )); then
        die "could not check for another virtual machine (pgrep status $rc)"
    fi
}
vm_guard
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
boot=$(cd -- "$here/../1379-lab-boot" && pwd -P)
capture=$(cd -- "$here/../1379-lab-capture" && pwd -P)
linux=$(realpath -e -- "$1")
libcamera=$(realpath -e -- "$2")
out=$(realpath -m -- "$3")
scratch=$(dirname -- "$out")
[[ $scratch == /tmp/opencode/* && $out =~ ^/[A-Za-z0-9._/-]+$ ]] ||
    die "use a new build directory within private /tmp/opencode scratch"
readonly linux_pin=988117cc1bb17338c586a4e21ade88b5397eac33
readonly libcamera_pin=df8e348d64b4932a0676256ed24f0da3ee9438bc

clean_at() {
    local repo=$1 pin=$2 status
    [[ $(git -C "$repo" rev-parse HEAD) == "$pin" ]] || die "wrong source pin in $repo"
    status=$(git -C "$repo" status --porcelain) || die "could not verify $repo cleanliness"
    [[ -z $status ]] || die "$repo checkout is not clean"
}
clean_at "$linux" "$linux_pin"
clean_at "$libcamera" "$libcamera_pin"
[[ $(git -C "$libcamera" describe --exact-match HEAD) == v0.8.0 ]] || die "libcamera is not the real v0.8.0 tag"
command -v bc >/dev/null || die "provide a verified private bc on PATH"

# Paths this script deletes or rewrites. Neither pinned checkout may be one
# of them, lie inside one or contain one.
src="$scratch/linux-b03"
kbuild="$scratch/kbuild-b03"
uapi="$scratch/uapi-b03"
pkgview="$scratch/pkgconfig-view"
native="$scratch/meson-native.ini"
lc_stock="$scratch/libcamera-stock"
lc_lab="$scratch/libcamera-lab"
for input in "$linux" "$libcamera"; do
    for path in "$out" "$src" "$scratch/linux-b03.index" "$kbuild" "$uapi" "$pkgview" "$native" "$lc_stock" \
        "$lc_lab" "$scratch"/lc-{stock,lab}-{build,stage}; do
        for w in "$path" "$(realpath -m -- "$path")"; do
            [[ $input != "$w" && $input != "$w"/* && $w != "$input"/* ]] ||
                die "input $input overlaps build workspace $path"
        done
    done
done
mkdir -- "$out"
if (( incremental )); then
    printf '%s\n' "incremental build: reuses $src and $kbuild; not evidence" >>"$out/DEVELOPMENT-ONLY"
fi
if (( dev_trace )); then
    printf '%s\n' "development trace build (BOOK2_LAB_DEV_RECORD_ALL): not evidence" >>"$out/DEVELOPMENT-ONLY"
fi
if (( dev_audit )); then
    printf '%s\n' "development audit build (BOOK2_LAB_DEV_SECCOMP_LOG): not evidence" >>"$out/DEVELOPMENT-ONLY"
fi
printf '%s\n' "${mode_defines[@]}" >"$out/build-mode.txt"
export LC_ALL=C
unset KCONFIG_CONFIG KBUILD_OUTPUT CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH KCFLAGS KCPPFLAGS

# Build only from a private snapshot of the inputs, so inputs.sha256 names
# the bytes the build used. From here on $here, $boot and $capture name the snapshot.
snap="$out/inputs"
mkdir -- "$snap" "$snap/1379-lab-discovery" "$snap/1379-lab-boot" "$snap/1379-lab-capture"
(cd -- "$here" && cp --parents -- kernel-discovery.config build_discovery_guest.sh lab_cio2.py verify_stream.py verify_op.py \
    kernel/book2-lab-sim/* guest/* lab/* libcamera/* contract/* rgb-helper/* "$snap/1379-lab-discovery/")
(cd -- "$boot" && cp --parents -- guest/cgroup_device.c guest/lab.h "$snap/1379-lab-boot/")
# The capture crate's manifest, lockfile and sources, never a build directory it may hold.
mapfile -d '' crate_files < <(cd -- "$capture" && find src examples fixtures -type f -print0 | LC_ALL=C sort -z)
(cd -- "$capture" && cp --parents -- Cargo.lock Cargo.toml "${crate_files[@]}" "$snap/1379-lab-capture/")
here="$snap/1379-lab-discovery"
boot="$snap/1379-lab-boot"
capture="$snap/1379-lab-capture"
(cd -- "$here" && sha256sum kernel-discovery.config build_discovery_guest.sh lab_cio2.py verify_stream.py verify_op.py \
    kernel/book2-lab-sim/* guest/* lab/* libcamera/* contract/* rgb-helper/* >"$out/inputs.sha256")
(cd -- "$boot" && sha256sum guest/cgroup_device.c guest/lab.h >>"$out/inputs.sha256")
(cd -- "$capture" && sha256sum Cargo.lock Cargo.toml "${crate_files[@]}" >>"$out/inputs.sha256")
# A mode macro defined or undefined in a source would bypass the switches and the header's check.
scan=0
grep -rnE '#[[:space:]]*(define|undef)[[:space:]]+BOOK2_LAB_(EVIDENCE|DEV_)' \
    "$here/guest" "$here/lab" "$here/libcamera" "$here/rgb-helper" "$boot/guest" >"$out/mode-macros.txt" || scan=$?
if (( scan == 0 )); then
    cat -- "$out/mode-macros.txt" >&2
    die "an input sets a build-mode macro in source: only this script's switches may"
fi
(( scan == 1 )) || die "could not scan the inputs for build-mode macros (grep status $scan)"
rm -- "$out/mode-macros.txt"

# Hardlinked copy of the pinned tree plus the guest-only driver. Changed
# files are replaced by rename so the pinned checkout's inodes never change.
tdir="$src/drivers/media/test-drivers"
if (( incremental )) && [[ -d $src ]]; then
    rm -rf -- "$tdir/book2-lab-sim"
    for name in Kconfig Makefile; do
        cp -- "$linux/drivers/media/test-drivers/$name" "$tdir/$name.new"
        mv -- "$tdir/$name.new" "$tdir/$name"
    done
else
    rm -rf -- "$src" "$kbuild"
    cp -al -- "$linux" "$src"
    rm -rf -- "$src/.git"
fi
mkdir -- "$tdir/book2-lab-sim"
cp -- "$here"/kernel/book2-lab-sim/* "$tdir/book2-lab-sim/"
awk '{ print } /^source "drivers\/media\/test-drivers\/visl\/Kconfig"$/ {
    print "source \"drivers/media/test-drivers/book2-lab-sim/Kconfig\"" }' \
    "$tdir/Kconfig" >"$tdir/Kconfig.new"
mv -- "$tdir/Kconfig.new" "$tdir/Kconfig"
# shellcheck disable=SC2016 # literal Makefile text
{ cat -- "$tdir/Makefile"; echo 'obj-$(CONFIG_VIDEO_BOOK2_LAB_SIM) += book2-lab-sim/'; } >"$tdir/Makefile.new"
mv -- "$tdir/Makefile.new" "$tdir/Makefile"

# The lab CIO2 driver: the pinned ipu3-cio2 files and the two patches, never edited by hand.
# check reads the patch text; check-pristine needs the instrumentation to apply to the pinned
# files; materialize proves the port boundary on the files it produces before installing them.
python3 -B -I "$here/lab_cio2.py" check >"$out/lab-cio2.log" 2>&1 ||
    { cat -- "$out/lab-cio2.log" >&2; die "lab_cio2.py check refused the patches"; }
python3 -B -I "$here/lab_cio2.py" check-pristine "$src" "$out/lab-cio2-pristine" >>"$out/lab-cio2.log" 2>&1 ||
    { cat -- "$out/lab-cio2.log" >&2; die "lab_cio2.py check-pristine refused the pinned driver"; }
rm -rf -- "$out/lab-cio2-pristine"
python3 -B -I "$here/lab_cio2.py" materialize "$src" "$tdir/book2-lab-sim" >>"$out/lab-cio2.log" 2>&1 ||
    { cat -- "$out/lab-cio2.log" >&2; die "lab_cio2.py materialize refused the lab driver"; }
(cd -- "$src" && sha256sum drivers/media/test-drivers/book2-lab-sim/ipu3-cio2.c \
    drivers/media/test-drivers/book2-lab-sim/ipu3-cio2.h >"$out/lab-cio2.sha256")

# The tree may differ from the pinned checkout only by the two edited files, every
# snapshot file of kernel/book2-lab-sim/ and the two materialized ones. Ignored files
# are listed too and count as untracked: the kernel's .gitignore covers *.patch.
expected=$' M drivers/media/test-drivers/Kconfig\n M drivers/media/test-drivers/Makefile'
while IFS= read -r name; do
    expected+=$'\n'"?? drivers/media/test-drivers/book2-lab-sim/$name"
done < <(cd -- "$here/kernel/book2-lab-sim" && printf '%s\n' * ipu3-cio2.c ipu3-cio2.h | sort)
cp -- "$linux/.git/index" "$scratch/linux-b03.index"
status=$(GIT_INDEX_FILE="$scratch/linux-b03.index" git --git-dir="$linux/.git" --work-tree="$src" \
    status --porcelain --untracked-files=all --ignored=traditional)
# shellcheck disable=SC2001 # an anchored per-line rewrite
[[ $(sed 's/^!! /?? /' <<<"$status" | sort) == "$expected" ]] || die "unexpected guest kernel tree changes: $status"
printf '%s\n' "$status" >"$out/kernel-tree.status"

vm_guard
mkdir -p -- "$kbuild"
make_args=(-C "$src" ARCH=x86 O="$kbuild")
started=$SECONDS
make "${make_args[@]}" x86_64_defconfig >"$out/config.log" 2>&1
bash "$src/scripts/kconfig/merge_config.sh" -m -O "$kbuild" "$kbuild/.config" \
    "$here/kernel-discovery.config" >>"$out/config.log" 2>&1
make "${make_args[@]}" olddefconfig >>"$out/config.log" 2>&1
while IFS= read -r setting; do
    if [[ $setting == '# CONFIG_'* ]]; then
        symbol=${setting#\# }
        symbol=${symbol% is not set}
        if grep -q "^${symbol}=" "$kbuild/.config"; then die "required disabled symbol changed: $symbol"; fi
    elif ! grep -Fxq -- "$setting" "$kbuild/.config"; then
        die "missing requested guest setting: $setting"
    fi
done <"$here/kernel-discovery.config"
jobs=$(nproc)
make "${make_args[@]}" -j"$jobs" bzImage >"$out/kernel.log" 2>&1 || { tail -40 "$out/kernel.log" >&2; exit 1; }
printf 'kernel %s s\n' "$((SECONDS - started))" >"$out/durations.txt"
make "${make_args[@]}" INSTALL_HDR_PATH="$uapi" -j"$jobs" headers_install >"$out/uapi.log" 2>&1 ||
    { tail -25 "$out/uapi.log" >&2; exit 1; }
status=$(git -C "$linux" status --porcelain) || die "could not recheck the pinned Linux checkout"
[[ -z $status ]] || die "pinned Linux checkout changed during the build"

strict_c=(gcc -std=c17 -D_GNU_SOURCE "${mode_defines[@]}" -Wall -Wextra -Werror -O2 -isystem "$uapi/include")
strict_cxx=(g++ -std=c++20 -D_GNU_SOURCE "${mode_defines[@]}" -Wall -Wextra -Werror -O2 -isystem "$uapi/include")
# dev_symbol_gate FILE: the record-all trace is in a trace build's objects and in no other's.
dev_symbol_gate() {
    local symbols present=0
    [[ -f $1 ]] || die "missing object for the development symbol gate: $1"
    symbols=$(nm -- "$1") || die "nm failed on $1"
    [[ -n $symbols ]] || die "no symbols to check in $1"
    if grep -q 'book2lab_dev_' <<<"$symbols"; then present=1; fi
    (( present == dev_trace )) || die "development trace symbols in $1 do not match the build mode"
}
"${strict_c[@]}" -c "$boot/guest/cgroup_device.c" -o "$out/cgroup_device.o"
"${strict_cxx[@]}" -static -I "$boot/guest" -I "$here/lab" -I "$here/rgb-helper" "$here/guest/discovery_supervisor.cpp" \
    "$here/lab/lab_contract.cpp" "$here/rgb-helper/rgb_helper_sandbox.cpp" "$here/rgb-helper/rgb_helper_output.cpp" \
    "$out/cgroup_device.o" -o "$out/supervisor"
dev_symbol_gate "$out/supervisor"
readelf -l -d "$out/supervisor" >"$out/supervisor-elf.txt"
"${strict_c[@]}" -static "$here/guest/ir_stub.c" -o "$out/ir-stub"
if grep -Eq 'INTERP|NEEDED' "$out/supervisor-elf.txt"; then die "supervisor is not static"; fi
"${strict_cxx[@]}" -static -I "$here/lab" "$here/guest/stream_worker.cpp" -o "$out/stream-worker"
readelf -l -d "$out/stream-worker" >"$out/stream-worker-elf.txt"
if grep -Eq 'INTERP|NEEDED' "$out/stream-worker-elf.txt"; then die "stream worker is not static"; fi

if (( ! kernel_only )); then
    # libcamera sees only gnutls, yaml-0.1 and the .pc files they require.
    : "${MESON:?set MESON to the verified Meson 1.9.1 binary}"
    [[ $("$MESON" --version) == 1.9.1 ]] || die "Meson 1.9.1 required"
    for tool in ninja nm openssl readelf pkg-config; do
        command -v "$tool" >/dev/null || die "missing build tool: $tool"
    done
    command -v pacman >/dev/null || command -v dpkg-query >/dev/null ||
        die "missing package database tool: pacman or dpkg-query"
    rm -rf -- "$pkgview"
    mkdir -- "$pkgview"
    declare -A seen=()
    queue=(gnutls yaml-0.1)
    while ((${#queue[@]})); do
        module=${queue[0]}
        queue=("${queue[@]:1}")
        [[ -z ${seen[$module]:-} ]] || continue
        seen[$module]=1
        pcdir=$(pkg-config --variable=pcfiledir "$module") || die "missing pkg-config module $module"
        ln -s -- "$pcdir/$module.pc" "$pkgview/$module.pc"
        while read -r dep _; do
            [[ -z $dep ]] || queue+=("$dep")
        done < <(pkg-config --print-requires --print-requires-private "$module")
    done
    ls "$pkgview" >"$out/pkgconfig-view.txt"
fi
# No CMake lookups and no libyuv probe, so no host library outside the view is found.
printf '%s\n' '[binaries]' "cmake = 'false'" >"$native"
needed_allow=(ld-linux-x86-64.so.2 libc.so.6 libcamera-base.so.0.8 libcamera.so.0.8 libgcc_s.so.1 libgnutls.so.30
    libm.so.6 libstdc++.so.6 libyaml-0.so.2)

# needed_gate STAGE RECORD ALLOWED...: record the dynamic section of every ELF
# file in STAGE under its name and fail unless every NEEDED library is ALLOWED.
# Any readelf error fails the gate, even one readelf reports with status 0.
needed_gate() {
    python3 - "$@" <<'PY'
import os, re, subprocess, sys
stage, record, allowed = sys.argv[1], sys.argv[2], set(sys.argv[3:])
needed = set()
with open(record, "w") as out:
    for top, dirs, files in os.walk(stage):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(top, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as f:
                if f.read(4) != b"\x7fELF":
                    continue
            r = subprocess.run(("readelf", "-dW", path), capture_output=True, text=True)
            if r.returncode or r.stderr:
                sys.exit(f"readelf failed on {path}: {r.stderr.strip()}")
            out.write(f"File: {path}\n{r.stdout}")
            needed.update(re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", r.stdout))
if not needed:
    sys.exit("dynamic sections not recorded")
if needed - allowed:
    sys.exit("links outside the allowlist: " + " ".join(sorted(needed - allowed)))
PY
}

build_libcamera() {
    local name=$1 source=$2
    local bdir="$scratch/lc-$name-build" stage="$scratch/lc-$name-stage" lib started=$SECONDS
    local -a mode=()
    # Only the lab tree holds lab code: the stock build is the pinned release as it is.
    if [[ $name == lab ]]; then mode=(-Dcpp_args="${mode_defines[*]}"); fi
    rm -rf -- "$bdir" "$stage"
    PATH="$(dirname -- "$MESON"):$PATH" PKG_CONFIG_LIBDIR="$pkgview" PKG_CONFIG_PATH='' \
        "$MESON" setup "$bdir" "$source" "${mode[@]}" --prefix=/usr --libdir=lib --libexecdir=libexec --buildtype=debugoptimized --wrap-mode=nodownload \
        --native-file "$native" -Dforce_fallback_for=libyuv -Dpipelines=ipu3 -Dipas=ipu3 -Dudev=disabled -Dlibdw=disabled -Dlibunwind=disabled \
        -Dtracing=disabled -Dcam=disabled -Dqcam=disabled -Dgstreamer=disabled -Dv4l2=disabled \
        -Dpycamera=disabled -Dlc-compliance=disabled -Ddocumentation=disabled -Dtest=false \
        -Dandroid=disabled >"$out/lc-$name-setup.log" 2>&1 || { tail -30 "$out/lc-$name-setup.log" >&2; exit 1; }
    grep -Eq 'IPA modules signed with[[:space:]]*:[[:space:]]*gnutls' "$out/lc-$name-setup.log" ||
        die "$name libcamera does not sign IPA modules with gnutls"
    if grep -Eq 'Found CMake: [^N]|dependency libyuv|Library yuv|libyuv[.]h' "$out/lc-$name-setup.log"; then
        die "$name libcamera setup looked up host CMake packages or libyuv"
    fi
    PATH="$(dirname -- "$MESON"):$PATH" "$MESON" compile -C "$bdir" >"$out/lc-$name-compile.log" 2>&1 ||
        { tail -30 "$out/lc-$name-compile.log" >&2; exit 1; }
    # Checked on the build tree's library: the staged one is stripped.
    if [[ $name == lab ]]; then dev_symbol_gate "$bdir/src/libcamera/libcamera.so.0.8.0"; fi
    PATH="$(dirname -- "$MESON"):$PATH" DESTDIR="$stage" "$MESON" install -C "$bdir" --strip \
        >"$out/lc-$name-install.log" 2>&1 || { tail -30 "$out/lc-$name-install.log" >&2; exit 1; }
    lib="$stage/usr/lib/libcamera.so.0.8"
    [[ -f $lib && -f $stage/usr/lib/libcamera/ipa/ipa_ipu3.so.sign ]] || die "$name libcamera install incomplete"
    if readelf -dW "$lib" | grep -Eq '\((RUNPATH|RPATH)\)'; then die "$name libcamera keeps a build rpath"; fi
    needed_gate "$stage" "$out/lc-$name-dynamic.txt" "${needed_allow[@]}" || die "$name libcamera NEEDED gate refused"
    printf 'libcamera-%s %s s\n' "$name" "$((SECONDS - started))" >>"$out/durations.txt"
    "${strict_cxx[@]}" -I "$stage/usr/include/libcamera" "$here/guest/discovery_worker.cpp" \
        -L "$stage/usr/lib" -lcamera -lcamera-base -o "$out/worker-$name"
}

if (( ! kernel_only )); then
    vm_guard
    rm -rf -- "$lc_stock"
    git clone -q --shared --no-checkout -- "$libcamera" "$lc_stock"
    git -C "$lc_stock" checkout -q --detach "$libcamera_pin"
    [[ $(git -C "$lc_stock" describe --exact-match HEAD) == v0.8.0 ]] || die "stock clone lost the v0.8.0 tag"
    build_libcamera stock "$lc_stock"

    # Lab libcamera: the pinned tree plus the lab files and one reviewed patch.
    rm -rf -- "$lc_lab"
    git clone -q --shared --no-checkout -- "$libcamera" "$lc_lab"
    git -C "$lc_lab" checkout -q --detach "$libcamera_pin"
    mkdir -- "$lc_lab/src/libcamera/lab"
    cp -- "$here"/lab/{lab_contract.h,lab_contract.cpp,discovery_requests.h} "$here"/libcamera/{lab_guard.h,lab_guard.cpp} \
        "$lc_lab/src/libcamera/lab/"
    git -C "$lc_lab" apply -- "$here/libcamera/book2-lab.patch"
    status=$(git -C "$lc_lab" status --porcelain --untracked-files=all)
    expected=$' M include/libcamera/internal/ipa_manager.h\n M include/libcamera/internal/media_device.h\n M include/libcamera/internal/v4l2_device.h\n M src/libcamera/ipa_manager.cpp\n M src/libcamera/media_device.cpp\n M src/libcamera/media_object.cpp\n M src/libcamera/meson.build\n M src/libcamera/pipeline/ipu3/ipu3.cpp\n M src/libcamera/v4l2_device.cpp\n?? src/libcamera/lab/discovery_requests.h\n?? src/libcamera/lab/lab_contract.cpp\n?? src/libcamera/lab/lab_contract.h\n?? src/libcamera/lab/lab_guard.cpp\n?? src/libcamera/lab/lab_guard.h'
    [[ $status == "$expected" ]] || die "unexpected lab libcamera tree changes: $status"
    printf '%s\n' "$status" >"$out/libcamera-lab-tree.status"
    build_libcamera lab "$lc_lab"
    # The lab factory constructs only the threaded proxy; the isolated proxy binary is not shipped.
    rm -f -- "$scratch/lc-lab-stage/usr/libexec/libcamera/ipu3_ipa_proxy"

    # The RGB helper, linked to the lab libcamera alone. Its own lab code is compiled with hidden
    # visibility: the lab libcamera holds a copy of lab_contract.cpp, which the helper's must not interpose.
    helper="$out/rgb-helper.d"
    mkdir -- "$helper" "$out/rgb-helper-objects"
    for unit in lab/lab_contract.cpp rgb-helper/rgb_helper_output.cpp rgb-helper/rgb_helper_sandbox.cpp; do
        "${strict_cxx[@]}" -fvisibility=hidden -I "$here/lab" -c "$here/$unit" \
            -o "$out/rgb-helper-objects/$(basename -- "$unit").o"
    done
    "${strict_cxx[@]}" -I "$scratch/lc-lab-stage/usr/include/libcamera" -I "$here/lab" \
        -c "$here/rgb-helper/rgb_helper.cpp" -o "$out/rgb-helper-objects/rgb_helper.cpp.o"
    "${strict_cxx[@]}" "$out"/rgb-helper-objects/*.o \
        -L "$scratch/lc-lab-stage/usr/lib" -lcamera -lcamera-base -o "$helper/rgb-helper"
    dev_symbol_gate "$helper/rgb-helper"
    # Nothing the lab image does not already hold for the worker and the lab libcamera.
    needed_gate "$helper" "$out/rgb-helper-dynamic.txt" libc.so.6 libcamera-base.so.0.8 libcamera.so.0.8 libgcc_s.so.1 libm.so.6 libstdc++.so.6 ||
        die "RGB helper NEEDED gate refused"
    if readelf -dW "$helper/rgb-helper" | grep -Eq '\((RUNPATH|RPATH)\)'; then die "RGB helper keeps a build rpath"; fi
    # Weak template instantiations aside, no lab symbol leaves the helper.
    exported=$(nm -D --defined-only -- "$helper/rgb-helper") || die "nm failed on the RGB helper"
    if grep -E ' [A-VX-Z] ' <<<"$exported" | grep -q 'book2lab'; then die "RGB helper exports lab symbols"; fi

    # The RGB phase launcher: the capture crate's example, from the snapshot, offline, with the
    # pinned toolchain and the crate's own lockfile.
    [[ $(cargo +1.88.0 --version) == "cargo 1.88.0 "* ]] || die "Rust 1.88.0 cargo required"
    (cd -- "$capture" && env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS -u RUSTC_WRAPPER CARGO_TARGET_DIR="$out/cargo-target" cargo +1.88.0 build --locked --offline --release --manifest-path "$capture/Cargo.toml" --example rgb_phase) \
        >"$out/rgb-phase-build.log" 2>&1 || { tail -30 "$out/rgb-phase-build.log" >&2; exit 1; }
    launcher="$out/rgb-phase.d"
    mkdir -- "$launcher"
    cp -- "$out/cargo-target/release/examples/rgb_phase" "$launcher/rgb-phase"
    needed_gate "$launcher" "$out/rgb-phase-dynamic.txt" ld-linux-x86-64.so.2 libc.so.6 libgcc_s.so.1 ||
        die "RGB phase launcher NEEDED gate refused"
    if readelf -dW "$launcher/rgb-phase" | grep -Eq '\((RUNPATH|RPATH)\)'; then die "RGB phase launcher keeps a build rpath"; fi

    # The full-operation capture worker: the capture crate's example, offline.
    (cd -- "$capture" && env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS -u RUSTC_WRAPPER CARGO_TARGET_DIR="$out/cargo-target" cargo +1.88.0 build --locked --offline --release --manifest-path "$capture/Cargo.toml" --example capture_worker) \
        >"$out/capture-worker-build.log" 2>&1 || { tail -30 "$out/capture-worker-build.log" >&2; exit 1; }
    op_worker="$out/capture-worker.d"
    mkdir -- "$op_worker"
    cp -- "$out/cargo-target/release/examples/capture_worker" "$op_worker/capture-worker"
    needed_gate "$op_worker" "$out/capture-worker-dynamic.txt" ld-linux-x86-64.so.2 libc.so.6 libgcc_s.so.1 ||
        die "Capture worker NEEDED gate refused"
    if readelf -dW "$op_worker/capture-worker" | grep -Eq '\((RUNPATH|RPATH)\)'; then die "Capture worker keeps a build rpath"; fi
fi

# Runtime closure from NEEDED entries, resolved in /usr/lib without running anything.
closure() {
    python3 - "$1" "$2" <<'PY'
import os, re, subprocess, sys
stage, worker = sys.argv[1:3]
def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout
names, elfs = set(), [worker]
for top, _, files in os.walk(os.path.join(stage, "usr")):
    for f in files:
        path = os.path.join(top, f)
        names.add(f)
        if not os.path.islink(path):
            with open(path, "rb") as h:
                if h.read(4) == b"\x7fELF":
                    elfs.append(path)
host, todo = {}, list(elfs)
while todo:
    for name in re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", run("readelf", "-dW", todo.pop())):
        if name in names or name in host:
            continue
        src = None
        for libdir in ("/usr/lib", "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"):
            cand = os.path.join(libdir, name)
            if os.path.isfile(cand):
                src = cand
                break
        if src is None:
            sys.exit(f"unresolved shared library {name}")
        host[name] = os.path.realpath(src)
        todo.append(host[name])
interp = re.search(r"interpreter: ([^\]]+)\]", run("readelf", "-lW", worker)).group(1)
print(f"interp {interp} {os.path.realpath(interp)}")
for name, real in sorted(host.items()):
    print(f"lib {name} {real}")
PY
}

# gen_init_cpio list: base layout, supervisor as /init, then optional worker,
# staged libcamera (no headers or pkg-config) and the host closure.
image_list() {
    python3 - "$@" <<'PY'
import os, sys
supervisor, worker, stage, closure = sys.argv[1:5]
out = ["dir /dev 755 0 0", "dir /proc 755 0 0", "dir /sys 755 0 0", "dir /run 755 0 0",
       "dir /tmp 700 0 0", "dir /etc 755 0 0", "nod /dev/console 600 0 0 c 5 1",
       f"file /init {supervisor} 755 0 0"]
if worker != "-":
    out += ["dir /lab 755 0 0", f"file /lab/discovery-worker {worker} 755 0 0"]
staged = set()
if stage != "-":
    root = os.path.join(stage, "usr")
    for top, dirs, files in os.walk(root):
        rel = os.path.relpath(top, stage)
        dirs[:] = sorted(d for d in dirs if os.path.join(rel, d) not in ("usr/include", "usr/lib/pkgconfig"))
        out.append(f"dir /{rel} 755 0 0")
        for f in sorted(files):
            path = os.path.join(top, f)
            staged.add(f"/{rel}/{f}")
            if os.path.islink(path):
                out.append(f"slink /{rel}/{f} {os.readlink(path)} 777 0 0")
            else:
                mode = "755" if os.access(path, os.X_OK) else "644"
                out.append(f"file /{rel}/{f} {path} {mode} 0 0")
if closure != "-":
    for line in open(closure):
        kind, name, real = line.split()
        if kind == "interp":
            out += ["dir /lib64 755 0 0", f"slink {name} /usr/lib/{os.path.basename(real)} 777 0 0"]
            name = os.path.basename(real)
        if f"/usr/lib/{name}" not in staged:
            staged.add(f"/usr/lib/{name}")
            out.append(f"file /usr/lib/{name} {real} 755 0 0")
print("\n".join(out))
PY
}

record_host_libs() {
    local list=$1 kind name real pkg pkg_ver query
    while read -r kind name real; do
        if command -v pacman >/dev/null; then
            pkg=$(pacman -Qoq -- "$real") || die "host library $real is not owned by a package"
            pkg_ver=$(pacman -Q -- "$pkg") || die "could not query package version for $pkg"
        else
            pkg=""
            for query in "$real" "${real#/usr}"; do
                [[ $query == /* ]] || continue
                pkg=$(dpkg-query -S -- "$query" 2>/dev/null |
                    awk -F': ' -v p="$query" '$2 == p { print $1; exit }') || pkg=""
                [[ -z $pkg ]] || break
            done
            [[ -n $pkg ]] || die "host library $real is not owned by a package"
            pkg_ver=$(dpkg-query -W -f='${Package} ${Version}\n' -- "$pkg") ||
                die "could not query package version for $pkg"
        fi
        printf '%s %s %s %s\n' "$(sha256sum -- "$real" | cut -d' ' -f1)" "$pkg_ver" "$kind" "$real"
    done <"$list"
}

if (( ! kernel_only )); then
    for name in stock lab; do
        closure "$scratch/lc-$name-stage" "$out/worker-$name" >"$out/closure-$name.txt"
        record_host_libs "$out/closure-$name.txt" >"$out/host-libs-$name.txt"
    done
    sha256sum -- "$scratch/lc-lab-stage/usr/lib/libcamera/ipa/ipa_ipu3.so" | cut -d' ' -f1 >"$out/ipa_ipu3.sha256"
fi

gcc -O2 "$linux/usr/gen_init_cpio.c" -o "$out/gen_init_cpio"
# The stream image: the supervisor as /init and the stream worker, no libcamera.
image_list "$out/supervisor" - - - >"$out/sim.list"
printf '%s\n' "dir /lab 755 0 0" "file /lab/stream-worker $out/stream-worker 755 0 0" >>"$out/sim.list"
"$out/gen_init_cpio" "$out/sim.list" >"$out/sim.cpio"
images=(bzImage sim.cpio)
if (( ! kernel_only )); then
    image_list "$out/supervisor" "$out/worker-lab" "$scratch/lc-lab-stage" "$out/closure-lab.txt" >"$out/lab.list"
    printf '%s\n' "file /lab/front.contract $here/contract/front.contract 644 0 0" \
        "file /lab/ipa_ipu3.sha256 $out/ipa_ipu3.sha256 644 0 0" "file /lab/ir-stub $out/ir-stub 755 0 0" \
        "file /lab/rgb-helper $out/rgb-helper.d/rgb-helper 755 0 0" \
        "file /lab/rgb-phase $out/rgb-phase.d/rgb-phase 755 0 0" \
        "file /lab/capture-worker $out/capture-worker.d/capture-worker 755 0 0" \
        >>"$out/lab.list"
    if grep -q ipa_proxy "$out/lab.list"; then die "lab image ships an isolated IPA proxy"; fi
    "$out/gen_init_cpio" "$out/lab.list" >"$out/lab.cpio"
    image_list "$out/supervisor" "$out/worker-stock" "$scratch/lc-stock-stage" "$out/closure-stock.txt" \
        >"$out/stock.list"
    "$out/gen_init_cpio" "$out/stock.list" >"$out/stock.cpio"
    images+=(lab.cpio stock.cpio)
fi
cp -- "$kbuild/arch/x86/boot/bzImage" "$out/bzImage"
cp -- "$kbuild/.config" "$out/guest.config"
(cd -- "$out" && sha256sum -- "${images[@]}" >build.sha256)
cat "$out/build.sha256"
