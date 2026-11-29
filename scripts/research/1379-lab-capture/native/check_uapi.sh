#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# check_uapi.sh UAPI OUT: compile uapi_witness.c against the exported headers
# under UAPI/include only, prove the include trace stays there, run it to
# OUT/uapi.txt and prove a failing static assertion stops the build.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }

[[ $# == 2 ]] || die "usage: check_uapi.sh UAPI OUT"
[[ $(id -u) != 0 ]] || die "refusing to run as root"
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
headers=$(cd -- "$here/../../1379-stage-a/native" && pwd -P)/check_headers.py
uapi=$(realpath -e -- "$1")
out=$(realpath -m -- "$2")
export LC_ALL=C
unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH

# The witness binary is compiled into OUT, which must stay out of the tree.
[[ $out == /tmp/opencode/* ]] || die "output must be under /tmp/opencode"
mkdir -p -- "$out"
[[ -z $(find "$out" -mindepth 1 -print -quit) ]] || die "output directory must be empty"
# check_headers.py requires only media.h and videodev2.h; the witness needs all five.
for header in media.h videodev2.h v4l2-subdev.h v4l2-mediabus.h v4l2-controls.h; do
    [[ -f $uapi/include/linux/$header ]] || die "missing exported Linux $header"
done

c_args=(-std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -isystem "$uapi/include")

gcc "${c_args[@]}" -H "$here/uapi_witness.c" -o "$out/uapi_witness" 2>"$out/uapi-headers.log" ||
    { cat "$out/uapi-headers.log" >&2; exit 1; }
python3 -B "$headers" uapi "$uapi/include" "$out/uapi-headers.log"
"$out/uapi_witness" >"$out/uapi.txt"

if gcc "${c_args[@]}" -DCHECK_NEGATIVE -fsyntax-only "$here/uapi_witness.c" \
        >"$out/negative.log" 2>&1; then
    die "negative case: the failing static assertion compiled"
fi
grep -qF -- 'static assertion failed' "$out/negative.log" ||
    die "negative case failed for another reason: see $out/negative.log"
