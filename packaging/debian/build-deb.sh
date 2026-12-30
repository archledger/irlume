#!/usr/bin/env bash
# Build the irlume .deb: cargo build, fetch models-v2 weights, stage the bundled
# onnxruntime (>=1.24; Ubuntu's archive first gained onnxruntime in 26.04 at
# 1.23.2, below irlume's floor, and older LTSs have none), then nfpm pkg.
#   bash packaging/debian/build-deb.sh
set -euo pipefail

ORT_VER="${ORT_VER:-1.32.0}"
# sha256 of onnxruntime-linux-x64-${ORT_VER}.tgz (bundled .so runs in the
# privileged daemon); verify rather than trusting HTTPS. Update with ORT_VER.
ORT_SHA256="${ORT_SHA256:-44eacf0bc5636d1568a0b158d9e0e0807efc562df5caccd87fa9912bd9fd0b73}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
STAGE="$REPO/.deb-staging"
cd "$REPO"
# Staging paths this run created; never the published package.
cleanup=()
trap 'rm -rf -- "${cleanup[@]}"' EXIT

command -v nfpm >/dev/null || { echo "need nfpm (https://nfpm.goreleaser.com)"; exit 1; }

mode=standard
donor=
case $# in
    0) ;;
    2)
        case "$1" in
            --offline) donor=$(realpath -e -- "$2") ;;
            --litert-capable) mode=capable; donor=$(realpath -e -- "$2") ;;
            *) exit 2 ;;
        esac ;;
    *) echo "usage: $0 [--offline|--litert-capable VERIFIED-STABLE.deb]" >&2; exit 2 ;;
esac

# Name the artifact after the irlume version (from nfpm.yaml), NOT the bundled
# onnxruntime version; irlume_1.28.1.deb read like irlume itself was 1.28.1.
PKG_VER="$(sed -n 's/^version:[[:space:]]*v\{0,1\}\([0-9][^[:space:]]*\).*/\1/p' packaging/debian/nfpm.yaml)"
target="$REPO/irlume_${PKG_VER}_amd64.deb"
# Refuse an existing package before building anything; ln below still decides.
if [[ -z "$PKG_VER" ]]; then
    echo "refusing: no package version readable from packaging/debian/nfpm.yaml; fix its version: line first" >&2
    exit 1
fi
if [[ -e "$target" || -L "$target" ]]; then
    echo "refusing: $target exists; remove or move it first" >&2
    exit 1
fi

readonly CARGO_TARGET="x86_64-unknown-linux-gnu"
CARGO_RELEASE_DIR="$REPO/target/$CARGO_TARGET/release"
if [[ -n "${CARGO_BUILD_TARGET:-}" && "$CARGO_BUILD_TARGET" != "$CARGO_TARGET" ]]; then
    echo "refusing: unsupported CARGO_BUILD_TARGET=$CARGO_BUILD_TARGET (expected $CARGO_TARGET)" >&2
    exit 1
fi

if [[ -n "$donor" ]]; then
    # Only the Hybrid runtime files and models-v2 weights come from the signed
    # 0.21.0 release. Keep the donor path out of the checksum manifest.
    readonly DONOR_SHA256=78de47a17a419e90ab8d92f7f33247e94e7bf682b49fc9a798ea0ad08f0372bb
    if ! sha256sum --strict -c <(printf '%s  -\n' "$DONOR_SHA256") < "$donor"; then
        echo "refusing: expected Debian donor SHA-256 $DONOR_SHA256" >&2
        exit 1
    fi
    grep -Fxq ID=debian /usr/lib/os-release
    grep -Fxq 'VERSION_ID="12"' /usr/lib/os-release
    [[ $(dpkg --print-architecture) == amd64 && $(rustc --version) == 'rustc 1.88.0 '* ]]
    # Private build output, never a pre-existing staging tree.
    mkdir -m 0700 "$STAGE"
    cleanup+=("$STAGE")
    dpkg-deb -x "$donor" "$STAGE/donor"
    while read -r _ model; do
        input="$STAGE/donor/usr/share/irlume/models/$model"
        if [[ -e "models/$model" || -L "models/$model" ]]; then
            [[ -f "models/$model" && ! -L "models/$model" ]]
        else
            install -m 0644 "$input" "models/$model"
        fi
    done < models/SHA256SUMS
    (cd models && sha256sum --strict -c SHA256SUMS)
    features=()
    if [[ "$mode" == capable ]]; then
        features=(--features irlume-daemon/litert-backend)
    fi
    # Bind Cargo's target directory and triple explicitly so neither
    # CARGO_TARGET_DIR nor CARGO_BUILD_TARGET / build.target can leave
    # nfpm.yaml packaging stale flat target/release/ binaries.
    CARGO_TARGET_DIR="$REPO/target" cargo build --offline --release --locked --target "$CARGO_TARGET" "${features[@]}"
else
    # Real model weights (from the models-v2 release, not Git LFS).
    bash "$REPO/scripts/fetch-models.sh"
    # Bind Cargo's target directory and triple explicitly so neither
    # CARGO_TARGET_DIR nor CARGO_BUILD_TARGET / build.target can redirect
    # compilation while nfpm.yaml collects stale binaries from target/.
    CARGO_TARGET_DIR="$REPO/target" cargo build --release --locked --target "$CARGO_TARGET"
fi

# The libc6 floor declared in nfpm.yaml must cover what every shipped Rust
# artifact really requires. Building on a newer base silently raises the
# requirement (the .deb then installs fine and a binary dies with "GLIBC_x.y
# not found"), so fail the build instead of shipping that.
declared="$(sed -n 's/^  - libc6 (>= \(.*\))$/\1/p' "$REPO/packaging/debian/nfpm.yaml")"
[ -n "$declared" ] || { echo "nfpm.yaml no longer declares a libc6 floor"; exit 1; }
RUST_ARTIFACTS=(
  irlume
  irlumed
  libpam_irlume.so
  libpam_irlume_view.so
  irlume-kwallet-init
  irlume-gkr-unlock
  irlume-password-verify
)
nfpm_artifacts="$(sed -n "s|^[[:space:]]*-[[:space:]]*src:[[:space:]]*\\.\\./\\.\\./target/${CARGO_TARGET}/release/\\([^[:space:]]*\\)\$|\\1|p" "$REPO/packaging/debian/nfpm.yaml" | sort -u)"
checked_artifacts="$(printf '%s\n' "${RUST_ARTIFACTS[@]}" | sort -u)"
if [ "$nfpm_artifacts" != "$checked_artifacts" ]; then
  echo "glibc floor check inventory disagrees with packaging/debian/nfpm.yaml" >&2
  exit 1
fi
objdump_paths=()
for artifact in "${RUST_ARTIFACTS[@]}"; do
  objdump_paths+=("$CARGO_RELEASE_DIR/$artifact")
done
actual="$(objdump -T "${objdump_paths[@]}" \
  | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -n1)"
if [ "$(printf '%s\n%s\n' "$actual" "$declared" | sort -V | tail -n1)" != "$declared" ]; then
  echo "binaries need glibc $actual but nfpm.yaml declares libc6 (>= $declared);"
  echo "either build on an older base or raise the declared floor."
  exit 1
fi
echo "glibc floor ok: binaries need $actual, package declares >= $declared"

if [[ -n "$donor" ]]; then
    mv "$STAGE/donor/opt/irlume/onnxruntime" "$STAGE/onnxruntime"
    mkdir -p "$STAGE/tflite/lib"
    mv "$STAGE/donor/usr/share/irlume/tflite/libtensorflowlite_c.so" "$STAGE/tflite/lib/"
    mv "$STAGE/donor/usr/share/irlume/tflite/"{LICENSE.tensorflow,PROVENANCE} "$STAGE/tflite/"
else
rm -rf -- "$STAGE"
mkdir -m 0700 "$STAGE"
cleanup+=("$STAGE")
# Bundle onnxruntime.
if [ "$ORT_VER" = 1.32.0 ]; then
  ort_url="https://github.com/archledger/irlume-ci-assets/releases/download/onnxruntime-${ORT_VER}-linux-x64/onnxruntime-linux-x64-${ORT_VER}.tgz"
else
  # Other versions selected with ORT_VER/ORT_SHA256 are not mirrored.
  ort_url="https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VER}/onnxruntime-linux-x64-${ORT_VER}.tgz"
fi
curl -fsSL -o "$STAGE/ort.tgz" "$ort_url"
echo "${ORT_SHA256}  $STAGE/ort.tgz" | sha256sum -c - \
  || { echo "onnxruntime tarball failed sha256 check; refusing to bundle."; exit 1; }
mkdir -p "$STAGE/onnxruntime"
tar -xzf "$STAGE/ort.tgz" -C "$STAGE/onnxruntime" --strip-components=1

# Bundle the TFLite C runtime (#295): irlume's own pinned build, because
# Google publishes no prebuilt Linux C-API artifact at stable URLs.
TFLITE_VER="v2.19.0"
TFLITE_SHA256="dd3abcdbc0f35a9466a682358955ac3826a9a81590cd6b8abcf98548e17bd311"
curl -fsSL -o "$STAGE/tflite.tgz" \
  "https://github.com/archledger/irlume/releases/download/tflite-runtime-${TFLITE_VER}/libtensorflowlite_c-${TFLITE_VER}-linux-x64.tar.gz"
echo "$TFLITE_SHA256  $STAGE/tflite.tgz" | sha256sum -c - \
  || { echo "tflite runtime tarball failed sha256 check; refusing to bundle."; exit 1; }
mkdir -p "$STAGE/tflite"
tar -xzf "$STAGE/tflite.tgz" -C "$STAGE/tflite" --strip-components=1
fi
# Stage shipped per-camera profiles (ADR-0023): 0755 directory plus any
# regular cameras.d/*.toml files at 0644 (never README.md).
install -d -m 0755 "$STAGE/cameras.d"
for profile in "$REPO"/cameras.d/*.toml; do
    [[ -e "$profile" || -L "$profile" ]] || continue
    if [[ -L "$profile" || ! -f "$profile" ]]; then
        echo "refusing: non-regular cameras.d profile: $profile" >&2
        exit 1
    fi
    install -p -m 0644 "$profile" "$STAGE/cameras.d/"
done
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    touch -h -d "@${SOURCE_DATE_EPOCH}" "$STAGE/cameras.d"
    for staged in "$STAGE"/cameras.d/*.toml; do
        [[ -e "$staged" ]] || continue
        touch -h -d "@${SOURCE_DATE_EPOCH}" "$staged"
    done
fi
bash "$REPO/scripts/check-ort-runtime.sh" "$STAGE/onnxruntime"
# The bundled runtime must respect the package's own declared floor: the
# first published build (made on a current Fedora) needed GLIBC_2.43 and
# could not load on the very systems this package declares (#297 review).
TFLITE_SO="$STAGE/tflite/lib/libtensorflowlite_c.so"
tflite_glibc=$(objdump -T "$TFLITE_SO" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -n1)
tflite_glibcxx=$(objdump -T "$TFLITE_SO" | grep -o 'GLIBCXX_[0-9.]*' | sed 's/GLIBCXX_//' | sort -Vu | tail -n1)
[ "$(printf '%s\n%s\n' "$tflite_glibc" "2.35" | sort -V | tail -n1)" = "2.35" ] \
  || { echo "tflite runtime needs GLIBC_$tflite_glibc > declared 2.35 floor; refusing."; exit 1; }
[ "$(printf '%s\n%s\n' "$tflite_glibcxx" "3.4.30" | sort -V | tail -n1)" = "3.4.30" ] \
  || { echo "tflite runtime needs GLIBCXX_$tflite_glibcxx > GCC-12-era floor; refusing."; exit 1; }

cd "$REPO/packaging/debian"
# nFPM writes its target in place: publish only a complete package, never
# over an existing one.
partial="$STAGE/irlume.deb"
cleanup+=("$partial")
if [[ "$mode" == capable ]]; then
    # Strip only the copy that nFPM will package; leave the Cargo output alone.
    install -m 0755 "$CARGO_RELEASE_DIR/irlumed" "$STAGE/irlumed"
    strip --strip-unneeded "$STAGE/irlumed"
    hash() { sha256sum < "$1" | cut -d ' ' -f1; }
    receipt="$STAGE/backend-activation-v1.json"
    cat > "$receipt" <<EOF
{"version":1,"daemon_sha256":"$(hash "$STAGE/irlumed")","service_sha256":"$(hash ../systemd/irlumed.service)","socket_sha256":"$(hash ../systemd/irlumed.socket)","ort_drop_in_sha256":"$(hash 10-ort.conf)"}
EOF
    capability="irlume-backend-activation-v1-$(hash "$receipt")"
    sed -e "/^contents:\$/i provides:\\n  - $capability\\n" \
        -e '/^contents:$/r capable-base-contents.yaml' \
        -e "s@src: ../../target/${CARGO_TARGET}/release/irlumed\$@src: ../../.deb-staging/irlumed@" \
        nfpm.yaml > "$STAGE/nfpm-capable.yaml"
    (umask 022; nfpm package --config "$STAGE/nfpm-capable.yaml" --packager deb --target "$partial")
else
    (umask 022; nfpm package --packager deb --target "$partial")
fi
python3 -B "$REPO/packaging/debian/fix-installed-size.py" "$partial"
ln -- "$partial" "$target"
echo "built $target"
