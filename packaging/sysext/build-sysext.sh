#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Reproducible systemd-sysext image builder for irlume.
#
# Packages a staged FHS root (/usr and optional /opt) into a systemd-sysext
# extension directory or read-only image (.raw, squashfs or erofs) carrying
# /usr/lib/extension-release.d/extension-release.<NAME> and an accompanying
# SHA256SUMS file. Strictly excludes /etc, /var, /usr/lib/os-release, and
# /usr/lib/initrd-release per systemd-sysext(8), and rejects symlink or
# path-traversal escapes from the extension tree.
set -eu

usage() {
  cat >&2 <<'EOF'
usage: build-sysext.sh --staging-dir DIR --output PATH [options]

Options:
  --staging-dir DIR       Staged FHS root containing usr/ (and optionally opt/).
  --output PATH           Output .raw image path (or directory with --dir-only).
  --name NAME             Extension name for extension-release.<NAME> (defaults
                          to output basename without .raw; when set, output stem
                          must equal NAME or start with NAME_).
  --os-id ID              Target os-release ID (default: _any). Non-_any IDs
                          require --os-version-id or --sysext-level.
  --os-version-id VER     Target host os-release VERSION_ID (only when --os-id != _any).
  --sysext-level LEVEL    Target host SYSEXT_LEVEL (only when --os-id != _any).
  --version VER           Extension IMAGE_VERSION metadata (optional, e.g. 0.22.0).
  --format squashfs|erofs Image filesystem format (default: squashfs).
  --selinux-file-contexts PATH
                          SELinux file_contexts file for erofs labeling
                          (requires --format erofs; required for
                          SELinux-enforcing --os-id targets unless
                          --allow-unlabeled-selinux is passed).
  --allow-unlabeled-selinux
                          Allow building an unlabeled image for a known
                          SELinux-enforcing --os-id (non-enforcing hosts only).
  --dir-only              Write validated extension tree directory instead of .raw.
  --strip-host-state      Exclude top-level etc/ and var/ instead of failing closed.
  --checksum-file PATH    Path for SHA256SUMS output (default: <output-dir>/SHA256SUMS).
  -h, --help              Show this help and exit.

Environment:
  SOURCE_DATE_EPOCH       Unix epoch timestamp for reproducible image builds (default: 0).
EOF
}

say()  { printf '[build-sysext] %s\n' "$1" >&2; }
warn() { printf '[build-sysext] WARNING: %s\n' "$1" >&2; }
die()  { printf '[build-sysext] ERROR: %s\n' "$1" >&2; exit 1; }
usage_die() { printf '[build-sysext] ERROR: %s\n' "$1" >&2; usage; exit 2; }

# Validate an extension name: ^[A-Za-z0-9][A-Za-z0-9._-]*$
valid_ext_name() {
  case "$1" in
    ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) return 1 ;;
    *) return 0 ;;
  esac
}

# Validate an os-release ID token: either _any or lowercase ASCII [a-z0-9._-].
valid_os_id() {
  case "$1" in
    _any) return 0 ;;
    ''|*[!a-z0-9._-]*|[._-]*) return 1 ;;
    *) return 0 ;;
  esac
}

# Validate a version token for VERSION_ID / IMAGE_VERSION.
valid_version_token() {
  case "$1" in
    ''|*[!A-Za-z0-9._+-]*) return 1 ;;
    *) return 0 ;;
  esac
}

# Known SELinux-enforcing os-release IDs where merging an unlabeled sysext
# turns /usr/bin and /usr/lib64 into unlabeled_t and breaks sudo/confined units.
is_selinux_enforcing_os_id() {
  case "$1" in
    fedora|fedora-coreos|rhel|centos|almalinux|rocky|bazzite|bluefin|aurora) return 0 ;;
    *) return 1 ;;
  esac
}

# Validate a symlink target lexically against the sysext root without
# following any host paths. Passes strings via ENVIRON rather than awk -v so
# backslashes in symlink targets are never unescaped.
validate_symlink_target() {
  SYSEXT_REL="$1" SYSEXT_TGT="$2" SYSEXT_HAS_OPT="$3" awk '
    function push_components(path,    n, parts, idx, seg) {
      n = split(path, parts, "/")
      for (idx = 1; idx <= n; idx++) {
        seg = parts[idx]
        if (seg == "" || seg == ".") continue
        if (seg == "..") {
          if (depth <= 0) return 0
          depth--
        } else {
          depth++
          stack[depth] = seg
        }
      }
      return 1
    }
    BEGIN {
      rel = ENVIRON["SYSEXT_REL"]
      tgt = ENVIRON["SYSEXT_TGT"]
      has_opt = ENVIRON["SYSEXT_HAS_OPT"]
      if (tgt == "") exit 1
      depth = 0
      if (substr(tgt, 1, 1) == "/") {
        if (!push_components(tgt)) exit 1
      } else {
        parent = rel
        sub(/\/[^\/]*$/, "", parent)
        if (parent == rel) parent = ""
        if (!push_components(parent)) exit 1
        if (!push_components(tgt)) exit 1
      }
      if (depth < 1) exit 1
      top = stack[1]
      if (top == "usr") exit 0
      if (top == "opt" && has_opt == "1") exit 0
      exit 1
    }
  '
}

# Validate every entry under $1/$2 (where $2 is usr or opt): refuse device
# nodes, FIFOs, sockets, newline-containing names, and escaping symlinks.
validate_subtree() {
  root="$1"
  sub="$2"
  opt_present="$3"
  nl='
'
  if [ -n "$(find "${root}/${sub}" -name "*${nl}*" 2>/dev/null)" ]; then
    die "refusing staging tree with newline character in filename under ${sub}/."
  fi
  list_file="${work_dir}/entries-${sub}.list"
  find "${root}/${sub}" -mindepth 1 > "$list_file"
  while IFS= read -r entry; do
    if [ -L "$entry" ]; then
      rel="${entry#"${root}"/}"
      # Append a sentinel byte inside command substitution so trailing newlines
      # in the symlink target are preserved and rejected.
      tgt_raw="$(readlink -- "$entry" && printf 'x')" \
        || die "could not read symlink target for ${rel}."
      tgt="${tgt_raw%x}"
      tgt="${tgt%"$nl"}"
      case "$tgt" in
        *"$nl"*) die "refusing symlink with newline in target: ${rel}" ;;
      esac
      if ! validate_symlink_target "$rel" "$tgt" "$opt_present"; then
        die "refusing escaping or out-of-scope symlink: ${rel} -> ${tgt}"
      fi
    elif [ -b "$entry" ] || [ -c "$entry" ] || [ -p "$entry" ] || [ -S "$entry" ]; then
      rel="${entry#"${root}"/}"
      die "refusing special file (device/FIFO/socket) in staging tree: ${rel}"
    elif [ ! -f "$entry" ] && [ ! -d "$entry" ]; then
      rel="${entry#"${root}"/}"
      die "refusing unsupported file type in staging tree: ${rel}"
    fi
  done < "$list_file"
}

main() {
  staging_dir=""
  output=""
  ext_name=""
  os_id="_any"
  os_version_id=""
  sysext_level=""
  ext_version=""
  format="squashfs"
  selinux_file_contexts=""
  selinux_file_contexts_set=0
  allow_unlabeled_selinux=0
  dir_only=0
  strip_host_state=0
  checksum_file=""

  while [ $# -gt 0 ]; do
    case "$1" in
      --staging-dir)
        [ $# -ge 2 ] || usage_die "--staging-dir requires an argument."
        staging_dir="$2"
        shift 2
        ;;
      --output)
        [ $# -ge 2 ] || usage_die "--output requires an argument."
        output="$2"
        shift 2
        ;;
      --name)
        [ $# -ge 2 ] || usage_die "--name requires an argument."
        ext_name="$2"
        shift 2
        ;;
      --os-id)
        [ $# -ge 2 ] || usage_die "--os-id requires an argument."
        os_id="$2"
        shift 2
        ;;
      --os-version-id)
        [ $# -ge 2 ] || usage_die "--os-version-id requires an argument."
        os_version_id="$2"
        shift 2
        ;;
      --sysext-level)
        [ $# -ge 2 ] || usage_die "--sysext-level requires an argument."
        sysext_level="$2"
        shift 2
        ;;
      --version)
        [ $# -ge 2 ] || usage_die "--version requires an argument."
        ext_version="$2"
        shift 2
        ;;
      --format)
        [ $# -ge 2 ] || usage_die "--format requires an argument."
        format="$2"
        shift 2
        ;;
      --selinux-file-contexts)
        [ $# -ge 2 ] || usage_die "--selinux-file-contexts requires an argument."
        selinux_file_contexts="$2"
        selinux_file_contexts_set=1
        shift 2
        ;;
      --allow-unlabeled-selinux)
        allow_unlabeled_selinux=1
        shift
        ;;
      --dir-only)
        dir_only=1
        shift
        ;;
      --strip-host-state)
        strip_host_state=1
        shift
        ;;
      --checksum-file)
        [ $# -ge 2 ] || usage_die "--checksum-file requires an argument."
        checksum_file="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        usage_die "unknown option: $1"
        ;;
    esac
  done

  [ -n "$staging_dir" ] || usage_die "--staging-dir is required."
  [ -n "$output" ] || usage_die "--output is required."
  valid_os_id "$os_id" || usage_die "invalid --os-id '${os_id}' (expected _any or lowercase os-release ID)."
  if [ -n "$os_version_id" ]; then
    [ "$os_id" != "_any" ] \
      || usage_die "--os-version-id cannot be combined with --os-id _any (systemd-sysext ignores VERSION_ID when ID=_any)."
    valid_version_token "$os_version_id" || usage_die "invalid --os-version-id '${os_version_id}'."
  fi
  if [ -n "$sysext_level" ]; then
    [ "$os_id" != "_any" ] \
      || usage_die "--sysext-level cannot be combined with --os-id _any (systemd-sysext ignores SYSEXT_LEVEL when ID=_any)."
    valid_version_token "$sysext_level" || usage_die "invalid --sysext-level '${sysext_level}'."
  fi
  if [ "$os_id" != "_any" ] && [ -z "$os_version_id" ] && [ -z "$sysext_level" ]; then
    usage_die "--os-id '${os_id}' requires --os-version-id or --sysext-level (systemd-sysext(8) requires VERSION_ID or SYSEXT_LEVEL for non-_any targets; or use --os-id _any)."
  fi
  if [ -n "$ext_version" ]; then
    valid_version_token "$ext_version" || usage_die "invalid --version '${ext_version}'."
  fi
  case "$format" in
    squashfs|erofs) ;;
    *) usage_die "unsupported --format '${format}' (expected squashfs or erofs)." ;;
  esac

  if [ "$selinux_file_contexts_set" -eq 1 ]; then
    if [ "$dir_only" -eq 1 ]; then
      usage_die "--selinux-file-contexts cannot be combined with --dir-only (use --format erofs --selinux-file-contexts <PATH> to label an image)."
    fi
    if [ "$format" != "erofs" ]; then
      usage_die "--selinux-file-contexts cannot be used with --format ${format} (mksquashfs -no-xattrs strips xattrs; use --format erofs --selinux-file-contexts <PATH> for SELinux-enforcing hosts)."
    fi
    fc_nl='
'
    case "$selinux_file_contexts" in
      ''|*"$fc_nl"*)
        usage_die "--selinux-file-contexts '${selinux_file_contexts}' must be an existing readable regular file."
        ;;
    esac
    [ -f "$selinux_file_contexts" ] && [ -r "$selinux_file_contexts" ] \
      || usage_die "--selinux-file-contexts '${selinux_file_contexts}' must be an existing readable regular file."
    fc_dir="$(dirname -- "$selinux_file_contexts")"
    fc_base="$(basename -- "$selinux_file_contexts")"
    case "$fc_base" in
      ''|.|..) usage_die "invalid --selinux-file-contexts filename '${fc_base}'." ;;
    esac
    fc_dir="$(cd -- "$fc_dir" && pwd -P)" \
      || usage_die "could not resolve parent directory for --selinux-file-contexts '${selinux_file_contexts}'."
    selinux_file_contexts="${fc_dir}/${fc_base}"
    [ -f "$selinux_file_contexts" ] && [ -r "$selinux_file_contexts" ] \
      || usage_die "--selinux-file-contexts '${selinux_file_contexts}' must be an existing readable regular file."
  fi

  if is_selinux_enforcing_os_id "$os_id" && [ -z "$selinux_file_contexts" ] && [ "$allow_unlabeled_selinux" -ne 1 ]; then
    if [ "$dir_only" -eq 1 ]; then
      usage_die "refusing to build an unlabeled sysext directory for SELinux-enforcing target --os-id '${os_id}': merging an unlabeled directory turns /usr/bin and /usr/lib64 into unlabeled_t and breaks sudo and confined services. Use --format erofs --selinux-file-contexts /etc/selinux/targeted/contexts/files/file_contexts for a labeled image (or pass --allow-unlabeled-selinux if you will label the directory on the target host or are on a non-enforcing system)."
    else
      usage_die "refusing to build an unlabeled sysext image for SELinux-enforcing target --os-id '${os_id}': merging an unlabeled image turns /usr/bin and /usr/lib64 into unlabeled_t and breaks sudo and confined services. Use --format erofs --selinux-file-contexts /etc/selinux/targeted/contexts/files/file_contexts (or pass --allow-unlabeled-selinux for non-enforcing systems)."
    fi
  fi
  if [ "$os_id" = "_any" ] && [ -z "$selinux_file_contexts" ]; then
    warn "building an unlabeled sysext image (--os-id _any without --selinux-file-contexts); do not merge unlabeled images on SELinux-enforcing hosts (use --format erofs --selinux-file-contexts <PATH>)."
  fi

  epoch="${SOURCE_DATE_EPOCH:-0}"
  case "$epoch" in
    ''|*[!0-9]*) die "SOURCE_DATE_EPOCH must be a non-negative integer (got '${epoch}')." ;;
  esac

  # Reject staging path traversal or symlink root.
  [ -d "$staging_dir" ] && [ ! -L "$staging_dir" ] \
    || die "--staging-dir '${staging_dir}' must be an existing directory (not a symlink)."
  staging_dir="$(cd -- "$staging_dir" && pwd -P)"

  [ -d "${staging_dir}/usr" ] && [ ! -L "${staging_dir}/usr" ] \
    || die "--staging-dir '${staging_dir}' must contain a real usr/ directory."

  # Refuse pre-existing output path or symlink so we never clobber files.
  if [ -e "$output" ] || [ -L "$output" ]; then
    die "--output '${output}' already exists; remove or choose a new path."
  fi
  out_dir="$(dirname -- "$output")"
  out_base="$(basename -- "$output")"
  case "$out_base" in
    ''|.|..) usage_die "invalid --output filename '${out_base}'." ;;
  esac

  # Enforce systemd-sysext(8) naming rules:
  #   - image mode requires a .raw filename;
  #   - extension-release.<NAME> must match the stem (or NAME_<version>).
  if [ "$dir_only" -eq 0 ]; then
    case "$out_base" in
      *.raw) out_stem="${out_base%.raw}" ;;
      *) usage_die "--output in image mode must end with .raw (got '${out_base}')." ;;
    esac
  else
    out_stem="$out_base"
  fi
  if [ -z "$ext_name" ]; then
    ext_name="$out_stem"
    valid_ext_name "$ext_name" \
      || usage_die "derived extension name '${ext_name}' from '${out_base}' is invalid (expected ^[A-Za-z0-9][A-Za-z0-9._-]*$)."
  else
    valid_ext_name "$ext_name" \
      || usage_die "invalid --name '${ext_name}' (expected ^[A-Za-z0-9][A-Za-z0-9._-]*$)."
    case "$out_stem" in
      "$ext_name"|"$ext_name"_?*) ;;
      *)
        usage_die "--output stem '${out_stem}' does not match --name '${ext_name}' (systemd-sysext requires '${ext_name}' or '${ext_name}_<version>')."
        ;;
    esac
  fi

  if [ -L "$out_dir" ]; then
    die "output parent directory '${out_dir}' is a symlink; refusing."
  fi
  mkdir -p -- "$out_dir"
  out_dir="$(cd -- "$out_dir" && pwd -P)"
  output="${out_dir}/${out_base}"

  if [ "$dir_only" -eq 0 ]; then
    if [ -z "$checksum_file" ]; then
      checksum_file="${out_dir}/SHA256SUMS"
    fi
    if [ -L "$checksum_file" ] || [ -d "$checksum_file" ]; then
      die "checksum path '${checksum_file}' is a symlink or directory; refusing."
    fi
    cs_dir="$(dirname -- "$checksum_file")"
    cs_base="$(basename -- "$checksum_file")"
    case "$cs_base" in
      ''|.|..) usage_die "invalid --checksum-file filename '${cs_base}'." ;;
    esac
    if [ -L "$cs_dir" ]; then
      die "checksum parent directory '${cs_dir}' is a symlink; refusing."
    fi
    mkdir -p -- "$cs_dir"
    cs_dir="$(cd -- "$cs_dir" && pwd -P)"
    checksum_file="${cs_dir}/${cs_base}"
    if [ -L "$checksum_file" ] || [ -d "$checksum_file" ]; then
      die "checksum path '${checksum_file}' is a symlink or directory; refusing."
    fi
    if [ "$checksum_file" = "$output" ]; then
      usage_die "--checksum-file '${checksum_file}' resolves to the same path as --output '${output}'; refusing to overwrite the image."
    fi
  fi

  # Inspect top-level entries strictly per systemd-sysext(8) (/usr and optional /opt only).
  has_opt=0
  saw_etc=0
  saw_var=0
  saw_retry_pam=0
  forbidden_host=""
  forbidden_other=""
  for entry in "$staging_dir"/* "$staging_dir"/.[!.]* "$staging_dir"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    base="$(basename -- "$entry")"
    case "$base" in
      usr)
        [ -d "$entry" ] && [ ! -L "$entry" ] || die "top-level usr must be a real directory."
        ;;
      opt)
        [ -d "$entry" ] && [ ! -L "$entry" ] || die "top-level opt must be a real directory."
        has_opt=1
        ;;
      etc)
        saw_etc=1
        forbidden_host="${forbidden_host} etc"
        if [ -e "${staging_dir}/etc/pam.d/irlume-retry-reset" ]; then
          saw_retry_pam=1
        fi
        ;;
      var)
        saw_var=1
        forbidden_host="${forbidden_host} var"
        ;;
      *)
        forbidden_other="${forbidden_other} ${base}"
        ;;
    esac
  done

  if [ -n "$forbidden_other" ]; then
    die "refusing unexpected top-level entries in staging tree:${forbidden_other} (systemd-sysext images may contain only /usr and optional /opt)."
  fi
  if [ -n "$forbidden_host" ]; then
    if [ "$strip_host_state" -ne 1 ]; then
      warn "systemd-sysext images cannot carry /etc or /var (found:${forbidden_host})."
      warn "Install host companion files separately (for example:"
      warn "  sudo install -Dm0644 packaging/pam/irlume-retry-reset /etc/pam.d/irlume-retry-reset)"
      die "refusing staging tree containing${forbidden_host}; remove them or pass --strip-host-state to exclude them."
    fi
    warn "excluding host-state directories from sysext image:${forbidden_host}"
    if [ "$saw_retry_pam" -eq 1 ] || [ "$saw_etc" -eq 1 ]; then
      warn "companion host file required: install /etc/pam.d/irlume-retry-reset separately on the host"
      warn "  sudo install -Dm0644 packaging/pam/irlume-retry-reset /etc/pam.d/irlume-retry-reset"
    fi
    if [ "$saw_var" -eq 1 ]; then
      warn "runtime state under /var (such as /var/lib/irlume) is created by tmpfiles.d/irlumed on the host."
    fi
  fi

  # Refuse host OS-identity files inside usr/lib so a sysext image can never
  # override /usr/lib/os-release or /usr/lib/initrd-release.
  for os_rel_forbid in \
    "${staging_dir}/usr/lib/os-release" \
    "${staging_dir}/usr/lib/initrd-release"; do
    if [ -e "$os_rel_forbid" ] || [ -L "$os_rel_forbid" ]; then
      die "refusing staging tree containing ${os_rel_forbid#"${staging_dir}"/} (a systemd-sysext image must not override host OS identity)."
    fi
  done

  # Refuse symlinked metadata parent or file paths inside usr/.
  for meta_check in \
    "${staging_dir}/usr/lib" \
    "${staging_dir}/usr/lib/extension-release.d" \
    "${staging_dir}/usr/lib/extension-release.d/extension-release.${ext_name}"; do
    if [ -L "$meta_check" ]; then
      die "refusing symlink at metadata path: ${meta_check#"${staging_dir}"/}"
    fi
  done

  work_dir="$(mktemp -d)"
  trap 'rm -rf -- "$work_dir"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  validate_subtree "$staging_dir" usr "$has_opt"
  if [ "$has_opt" -eq 1 ]; then
    validate_subtree "$staging_dir" opt "$has_opt"
  fi

  build_root="${work_dir}/root"
  mkdir -m 0755 "$build_root"
  cp -a "${staging_dir}/usr" "${build_root}/usr"
  if [ "$has_opt" -eq 1 ]; then
    cp -a "${staging_dir}/opt" "${build_root}/opt"
  fi

  # Final belt-and-suspenders check: /etc, /var, and host OS-identity files
  # must never exist in build_root.
  for forbidden_post in \
    "${build_root}/etc" \
    "${build_root}/var" \
    "${build_root}/usr/lib/os-release" \
    "${build_root}/usr/lib/initrd-release"; do
    if [ -e "$forbidden_post" ] || [ -L "$forbidden_post" ]; then
      die "internal error: forbidden path present in sysext build root: ${forbidden_post#"${build_root}"/}"
    fi
  done

  meta_dir="${build_root}/usr/lib/extension-release.d"
  meta_file="${meta_dir}/extension-release.${ext_name}"
  install -d -m 0755 "$meta_dir"
  {
    printf 'ID=%s\n' "$os_id"
    if [ -n "$os_version_id" ]; then
      printf 'VERSION_ID=%s\n' "$os_version_id"
    fi
    if [ -n "$sysext_level" ]; then
      printf 'SYSEXT_LEVEL=%s\n' "$sysext_level"
    fi
    printf 'ARCHITECTURE=x86-64\n'
    printf 'EXTENSION_RELOAD_MANAGER=1\n'
    printf 'SYSEXT_SCOPE=system\n'
    if [ -n "$ext_version" ]; then
      printf 'IMAGE_VERSION=%s\n' "$ext_version"
    fi
  } > "$meta_file"
  chmod 0644 "$meta_file"

  # Normalize mtimes for reproducible directory and filesystem outputs.
  find "$build_root" -exec touch -h -d "@${epoch}" -- {} + 2>/dev/null || true

  if [ "$dir_only" -eq 1 ]; then
    mv -- "$build_root" "$output"
    say "wrote sysext directory: ${output} (extension-release.${ext_name})"
    return 0
  fi

  tmp_img="${work_dir}/${out_base}"
  case "$format" in
    squashfs)
      command -v mksquashfs >/dev/null 2>&1 \
        || die "mksquashfs is required for --format squashfs (install squashfs-tools, or use --dir-only)."
      # Unset SOURCE_DATE_EPOCH in the child env because squashfs-tools 4.6.1+
      # errors when SOURCE_DATE_EPOCH is set alongside explicit -mkfs-time/-all-time.
      env -u SOURCE_DATE_EPOCH mksquashfs "$build_root" "$tmp_img" \
        -noappend -all-root -no-xattrs -comp zstd \
        -mkfs-time "$epoch" -all-time "$epoch" -processors 1 >/dev/null
      ;;
    erofs)
      command -v mkfs.erofs >/dev/null 2>&1 \
        || die "mkfs.erofs is required for --format erofs (install erofs-utils, or use --dir-only)."
      if [ -n "$selinux_file_contexts" ]; then
        env -u SOURCE_DATE_EPOCH mkfs.erofs -T "$epoch" --all-time --force-uid=0 --force-gid=0 \
          -U 00000000-0000-0000-0000-000000000000 \
          --file-contexts="$selinux_file_contexts" \
          "$tmp_img" "$build_root" >/dev/null
      else
        env -u SOURCE_DATE_EPOCH mkfs.erofs -T "$epoch" --all-time --force-uid=0 --force-gid=0 \
          -U 00000000-0000-0000-0000-000000000000 "$tmp_img" "$build_root" >/dev/null
      fi
      ;;
  esac

  chmod 0644 "$tmp_img"
  mv -- "$tmp_img" "$output"

  tmp_sums="${work_dir}/SHA256SUMS"
  ( cd -- "$out_dir" && sha256sum -- "$out_base" ) > "$tmp_sums"
  chmod 0644 "$tmp_sums"
  mv -f -- "$tmp_sums" "$checksum_file"

  say "wrote sysext image: ${output} (format=${format}, extension-release.${ext_name})"
  say "wrote checksums: ${checksum_file}"
}

main "$@"
