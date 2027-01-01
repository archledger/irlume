// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Touching the filesystem safely: reading a stack, recording what a surface
//! looked like and restoring it.
//!
//! An auth stack is the one file on the machine a user cannot afford to have
//! half-written, so the write path stages to a scratch file and renames, and
//! every mutation runs under `lock_pam` (`super::lock`). Kept apart from the rewriting logic so
//! that "what do we write" and "how do we write it without losing the file" can
//! be reviewed and tested separately.

use super::grammar::*;
use super::stanzas::*;
use super::{vendor_gone_service, Svc, ALL_LOCK_SURFACES, FP_GREETERS, GREETERS, POLKIT, SUDO};
use std::path::{Path, PathBuf};

pub(super) fn read(p: &str) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))
}

/// A file's text, or `None` when it does not exist. Any other failure is an
/// error: a file that cannot be read is not an absent one.
pub(super) fn read_optional(p: &Path) -> Result<Option<String>, String> {
    match read_pam_bytes_bounded(p) {
        Ok(Some(bytes)) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| format!("read {}: {e}", p.display())),
        Ok(None) => Ok(None),
        Err(e) => Err(format!("read {}: {e}", p.display())),
    }
}

/// Maximum PAM stack file size accepted by bounded raw-byte scans, matching
/// [`super::SESSION_STACK_MAX_BYTES`] (64 KiB).
pub(super) const PAM_STACK_MAX_BYTES: usize = super::SESSION_STACK_MAX_BYTES;

/// Bounded raw-byte reader for PAM stack files.
///
/// 1. `lstat` first so genuinely absent files return `Ok(None)` while dangling
///    symlinks return `Err` (failing closed rather than appearing absent).
/// 2. Pin the resolved target with `O_PATH | O_CLOEXEC`, verify it is a regular
///    file of at most 64 KiB (never opening a FIFO or device node).
/// 3. Reopen `/proc/self/fd/<fd>` with `O_NONBLOCK | O_CLOEXEC`, confirm
///    `(dev, ino)` identity matches, and read at most `PAM_STACK_MAX_BYTES + 1`
///    bytes, refusing oversized files.
pub(super) fn read_pam_bytes_bounded(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    read_pam_bytes_bounded_inner(path, false)
}

/// Bounded raw-byte reader matching libpam's `include`/`substack` search-path
/// lookup (`_pam_open_config_file` / `fopen`): treats a dangling symlink as
/// `Ok(None)` (absent, so lookup continues to the next PAM directory) while
/// still rejecting directories, FIFOs, device nodes, oversized files, and
/// unreadable entries with `Err` without ever blocking on a writerless FIFO.
pub(super) fn read_pam_bytes_follow_bounded(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    read_pam_bytes_bounded_inner(path, true)
}

fn read_pam_bytes_bounded_inner(
    path: &Path,
    dangling_is_absent: bool,
) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Error, ErrorKind, Read};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if !dangling_is_absent {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    let pinned = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound && dangling_is_absent => return Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("dangling or vanished PAM stack: {e}"),
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = pinned.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PAM stack is not a regular file",
        ));
    }
    if meta.len() > PAM_STACK_MAX_BYTES as u64 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PAM stack exceeds 64 KiB",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    let opened = file.metadata()?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PAM stack identity changed",
        ));
    }
    let mut bytes = Vec::new();
    file.take(PAM_STACK_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > PAM_STACK_MAX_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PAM stack exceeds 64 KiB",
        ));
    }
    Ok(Some(bytes))
}

/// Join Linux-PAM backslash line continuations matching upstream
/// `libpam_internal/pam_line.c` (`_pam_str_unescnl`, `_pam_str_prepare`,
/// `_pam_line_assemble`) as called by `libpam/pam_handlers.c` with
/// `repl = ' '`:
///
/// - Scanning back from the end of a physical line skips only `' '`, `'\t'`,
///   and `'\n'` (never `'\r'`, so `\\\r\n` does NOT continue).
/// - A trailing `\` without an earlier `#` before the first NUL byte is
///   replaced by a single `' '` separator (not empty concatenation), and the
///   line continues onto the next physical line.
/// - Leading `' '` and `'\t'` are trimmed on each physical fragment, comments
///   starting at `#` truncate the fragment and end continuation, and an
///   embedded NUL terminates the assembled C string.
fn join_pam_continuations(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut logical = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for raw in bytes.split_inclusive(|&b| b == b'\n') {
        let mut end = raw.len();
        while end > 0 && matches!(raw[end - 1], b' ' | b'\t' | b'\n') {
            end -= 1;
        }
        let has_bs = end > 0 && raw[end - 1] == b'\\';
        let (continues, fragment) = if has_bs {
            let bs_idx = end - 1;
            let before_nul = raw[..bs_idx]
                .split(|&b| b == 0)
                .next()
                .unwrap_or(&raw[..bs_idx]);
            if before_nul.contains(&b'#') {
                // Comment ends the logical line even when a `\` sits at EOL.
                let stripped = raw.strip_suffix(b"\n").unwrap_or(raw);
                (false, pam_str_trim(stripped))
            } else {
                (true, pam_str_trim(&raw[..bs_idx]))
            }
        } else {
            let stripped = raw.strip_suffix(b"\n").unwrap_or(raw);
            (false, pam_str_trim(stripped))
        };
        if continues {
            current.extend_from_slice(fragment);
            current.push(b' ');
        } else if !current.is_empty() || !fragment.is_empty() {
            current.extend_from_slice(fragment);
            if let Some(nul) = current.iter().position(|&b| b == 0) {
                current.truncate(nul);
            }
            if !current.is_empty() {
                logical.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if !current.is_empty() {
        if let Some(nul) = current.iter().position(|&b| b == 0) {
            current.truncate(nul);
        }
        if !current.is_empty() {
            logical.push(current);
        }
    }
    logical
}

/// Mirror libpam's `_pam_str_trim`: skip leading `' '` and `'\t'` (never `'\r'`)
/// and truncate at the first `'#'` before any embedded NUL byte.
fn pam_str_trim(s: &[u8]) -> &[u8] {
    let trimmed = trim_pam_start(s);
    let before_nul = trimmed.split(|&b| b == 0).next().unwrap_or(trimmed);
    match before_nul.iter().position(|&b| b == b'#') {
        Some(pos) => &trimmed[..pos],
        None => trimmed,
    }
}

fn trim_pam_start(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if matches!(b, b' ' | b'\t') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Field delimiters in libpam's `_pam_tokenize`: `' '`, `'\t'`, `'\n'` only
/// (never `'\r'`, which libpam keeps as part of a token).
fn is_pam_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n')
}

/// Skip the body of a `[...]` bracketed PAM field, honoring `\]` escapes as
/// libpam's `_pam_tokenize` does. Returns the index of the closing `]` relative
/// to `inner` (the slice after `[`), or `None` if unclosed.
fn find_bracket_close(inner: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == b']' {
            return Some(i);
        }
        if inner[i] == b'\\' && inner.get(i + 1) == Some(&b']') {
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

/// Extract the 3rd PAM field (`module-path`) from a logical non-comment line
/// when the type and control (word or `[...]`) tokenize cleanly. Returns `None`
/// for malformed/unclosed bracket lines so callers can apply a bounded fallback.
fn extract_raw_module_path(code: &[u8]) -> Option<&[u8]> {
    let s = trim_pam_start(code);
    if s.is_empty() || s[0] == b'@' {
        return Some(b"");
    }
    // Field 1: type (e.g. `auth`, `-session`, or bracketed `[auth]`).
    let after_type = if s[0] == b'[' {
        let close = find_bracket_close(&s[1..])?;
        trim_pam_start(&s[close + 2..])
    } else {
        let type_end = s.iter().position(|&b| is_pam_ws(b))?;
        trim_pam_start(&s[type_end..])
    };
    if after_type.is_empty() {
        return Some(b"");
    }
    // Field 2: control (either `[...]` or a single token).
    let after_control = if after_type[0] == b'[' {
        let close = find_bracket_close(&after_type[1..])?;
        trim_pam_start(&after_type[close + 2..])
    } else {
        let ctrl_end = after_type.iter().position(|&b| is_pam_ws(b))?;
        trim_pam_start(&after_type[ctrl_end..])
    };
    if after_control.is_empty() {
        return Some(b"");
    }
    // Field 3: module-path (libpam also accepts bracketed module paths).
    if after_control[0] == b'[' {
        let close = find_bracket_close(&after_control[1..])?;
        return Some(&after_control[1..close + 1]);
    }
    let mod_end = after_control
        .iter()
        .position(|&b| is_pam_ws(b))
        .unwrap_or(after_control.len());
    Some(&after_control[..mod_end])
}

/// Boundary-checked fallback for malformed/unparseable raw lines: matches
/// `module_name` only when preceded by start-of-slice, PAM whitespace, or `/`
/// and followed by end-of-slice, PAM whitespace, NUL, or `#`.
fn bytes_contain_module_boundary(code: &[u8], module_name: &[u8]) -> bool {
    let len = module_name.len();
    if len == 0 || code.len() < len {
        return false;
    }
    for i in 0..=code.len() - len {
        if &code[i..i + len] != module_name {
            continue;
        }
        let left_ok = i == 0 || is_pam_ws(code[i - 1]) || matches!(code[i - 1], b'/' | b'[');
        let right_ok = i + len == code.len()
            || is_pam_ws(code[i + len])
            || matches!(code[i + len], 0 | b'#' | b']');
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// Inspect a single logical non-comment PAM rule slice (`type control
/// module-path [args]`, without leading whitespace or trailing `#` comment)
/// for an active `pam_irlume.so` module reference.
fn logical_rule_has_module(code: &[u8]) -> bool {
    if let Ok(code_str) = std::str::from_utf8(code) {
        if unreadable_line(code_str).is_none() {
            return super::grammar::irlume_rule(code_str).is_some();
        }
    }
    match extract_raw_module_path(code) {
        Some(module_path) => {
            let basename = module_path
                .rsplit(|&b| b == b'/')
                .next()
                .unwrap_or(module_path);
            basename == MODULE.as_bytes()
        }
        None => bytes_contain_module_boundary(code, MODULE.as_bytes()),
    }
}

/// Inspect raw bytes of a `/etc/pam.d/*` stack for any active reference to
/// `pam_irlume.so`.
///
/// For valid UTF-8 without line continuations or unparseable lines, delegates
/// directly to [`content_has_module`]. For non-UTF-8 stacks (such as Latin-1
/// comments) or backslash-continued lines, joins PAM continuations in raw bytes
/// matching upstream Linux-PAM `_pam_line_assemble(..., ' ')` and matches exact
/// `pam_irlume.so` module filename boundaries so malformed UTF-8 or continued
/// lines never mask a live rule, while unrelated modules (`pam_irlume_view.so`,
/// `pam_irlume.so.disabled`) and arguments
/// (`pam_exec.so /usr/local/bin/audit-pam_irlume`) never false-positive.
pub(super) fn bytes_have_module(bytes: &[u8]) -> bool {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if !has_line_continuation(text) && unreadable_line(text).is_none() {
            return content_has_module(text);
        }
    }
    join_pam_continuations(bytes).iter().any(|logical| {
        let trimmed = trim_pam_start(logical);
        if trimmed.is_empty() || trimmed[0] == b'#' {
            return false;
        }
        let code = match trimmed.iter().position(|&b| b == b'#') {
            Some(pos) => &trimmed[..pos],
            None => trimmed,
        };
        logical_rule_has_module(code)
    })
}

/// Inspect raw bytes of legacy `/etc/pam.conf` (4-field syntax:
/// `service-name type control module-path [args]`) for any active reference to
/// `pam_irlume.so`. Ignores unrelated modules such as `pam_irlume_view.so` and
/// fails closed on malformed lines via boundary matching.
pub(super) fn bytes_have_module_pam_conf(bytes: &[u8]) -> bool {
    join_pam_continuations(bytes).iter().any(|logical| {
        let trimmed = trim_pam_start(logical);
        if trimmed.is_empty() || trimmed[0] == b'#' {
            return false;
        }
        let code = match trimmed.iter().position(|&b| b == b'#') {
            Some(pos) => &trimmed[..pos],
            None => trimmed,
        };
        let s = trim_pam_start(code);
        if s.is_empty() || s[0] == b'@' {
            return false;
        }
        // Strip field 1 (`service-name`) so the remaining rule matches the
        // standard `type control module-path [args]` format.
        let after_service = if s[0] == b'[' {
            let Some(close) = find_bracket_close(&s[1..]) else {
                return bytes_contain_module_boundary(code, MODULE.as_bytes());
            };
            trim_pam_start(&s[close + 2..])
        } else {
            let Some(svc_end) = s.iter().position(|&b| is_pam_ws(b)) else {
                return bytes_contain_module_boundary(code, MODULE.as_bytes());
            };
            trim_pam_start(&s[svc_end..])
        };
        if after_service.is_empty() {
            return false;
        }
        logical_rule_has_module(after_service)
    })
}

/// Result of scanning a single raw PAM configuration file (either `/etc/pam.d/*`
/// or `/etc/pam.conf`) for active `pam_irlume.so` references and
/// `include` / `substack` / `@include` targets.
pub(super) struct RawPamScan {
    pub(super) has_module: bool,
    pub(super) malformed_include: bool,
    pub(super) includes: Vec<PathBuf>,
}

/// Extract the target path/service from an `@include <target>` or
/// `<type> include|substack <target>` rule (after continuation joining and
/// `#` comment stripping). Returns `Err(())` for a syntactically malformed
/// include directive so fail-closed callers treat the file as unverifiable.
fn extract_pam_include(code: &[u8]) -> Result<Option<PathBuf>, ()> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let s = trim_pam_start(code);
    if s.is_empty() {
        return Ok(None);
    }
    if s[0] == b'@' {
        let Some(rest) = s.strip_prefix(b"@include") else {
            return Ok(None);
        };
        if rest.first().is_none_or(|&b| !is_pam_ws(b)) {
            return Ok(None);
        }
        let target_slice = trim_pam_start(rest);
        if target_slice.is_empty() {
            return Err(());
        }
        let target = if target_slice[0] == b'[' {
            let close = find_bracket_close(&target_slice[1..]).ok_or(())?;
            &target_slice[1..close + 1]
        } else {
            let end = target_slice
                .iter()
                .position(|&b| is_pam_ws(b))
                .unwrap_or(target_slice.len());
            &target_slice[..end]
        };
        if target.is_empty() {
            return Err(());
        }
        return Ok(Some(PathBuf::from(OsStr::from_bytes(target))));
    }

    // Field 1: type (e.g. `auth`, `-session`, or bracketed `[auth]`).
    let after_type = if s[0] == b'[' {
        let close = find_bracket_close(&s[1..]).ok_or(())?;
        trim_pam_start(&s[close + 2..])
    } else {
        let Some(type_end) = s.iter().position(|&b| is_pam_ws(b)) else {
            return Ok(None);
        };
        trim_pam_start(&s[type_end..])
    };
    if after_type.is_empty() || after_type[0] == b'[' {
        return Ok(None);
    }

    // Field 2: control (`include` or `substack`).
    let Some(ctrl_end) = after_type.iter().position(|&b| is_pam_ws(b)) else {
        return Ok(None);
    };
    let ctrl = &after_type[..ctrl_end];
    if !ctrl.eq_ignore_ascii_case(b"include") && !ctrl.eq_ignore_ascii_case(b"substack") {
        return Ok(None);
    }
    let after_ctrl = trim_pam_start(&after_type[ctrl_end..]);
    if after_ctrl.is_empty() {
        return Err(());
    }

    // Field 3: target service name or path.
    let target = if after_ctrl[0] == b'[' {
        let close = find_bracket_close(&after_ctrl[1..]).ok_or(())?;
        &after_ctrl[1..close + 1]
    } else {
        let end = after_ctrl
            .iter()
            .position(|&b| is_pam_ws(b))
            .unwrap_or(after_ctrl.len());
        &after_ctrl[..end]
    };
    if target.is_empty() {
        return Err(());
    }
    Ok(Some(PathBuf::from(OsStr::from_bytes(target))))
}

/// Scan raw PAM configuration bytes for both direct `pam_irlume.so` rules and
/// `include` / `substack` / `@include` targets.
pub(super) fn scan_pam_bytes(bytes: &[u8], is_pam_conf: bool) -> RawPamScan {
    let has_module = if is_pam_conf {
        bytes_have_module_pam_conf(bytes)
    } else {
        bytes_have_module(bytes)
    };
    let mut includes = Vec::new();
    let mut malformed_include = false;

    for logical in join_pam_continuations(bytes) {
        let trimmed = trim_pam_start(&logical);
        if trimmed.is_empty() || trimmed[0] == b'#' {
            continue;
        }
        let code = match trimmed.iter().position(|&b| b == b'#') {
            Some(pos) => &trimmed[..pos],
            None => trimmed,
        };
        let rule_slice = if is_pam_conf {
            let s = trim_pam_start(code);
            if s.starts_with(b"@include") {
                s
            } else if s.first() == Some(&b'[') {
                match find_bracket_close(&s[1..]) {
                    Some(close) => trim_pam_start(&s[close + 2..]),
                    None => continue,
                }
            } else {
                match s.iter().position(|&b| is_pam_ws(b)) {
                    Some(svc_end) => trim_pam_start(&s[svc_end..]),
                    None => continue,
                }
            }
        } else {
            code
        };
        match extract_pam_include(rule_slice) {
            Ok(Some(target)) => includes.push(target),
            Ok(None) => {}
            Err(()) => malformed_include = true,
        }
    }

    RawPamScan {
        has_module,
        malformed_include,
        includes,
    }
}

/// Check whether `p` references `pam_irlume.so`, using bounded `O_PATH` /
/// `O_NONBLOCK` raw-byte reads so non-UTF-8 PAM comments never mask a wired
/// rule and FIFOs / oversized files never hang or exhaust memory. Returns
/// `Ok(false)` only when the path is genuinely absent; dangling symlinks and
/// other I/O errors are returned as `Err` so fail-closed callers
/// (`any_stack_wired`) never treat an unreadable stack as unwired.
pub(super) fn file_has_module_checked(p: &Path) -> std::io::Result<bool> {
    match read_pam_bytes_bounded(p)? {
        Some(bytes) => Ok(bytes_have_module(&bytes)),
        None => Ok(false),
    }
}

pub(super) fn file_has_module(p: &Path) -> bool {
    file_has_module_checked(p).unwrap_or(false)
}

pub(super) fn file_is_created_override(p: &Path) -> bool {
    read_pam_bytes_bounded(p)
        .ok()
        .flatten()
        .is_some_and(|bytes| bytes.starts_with(CREATED_PREFIX.as_bytes()))
}

/// A surface's current content digest, or `ABSENT`, or `unreadable`.
///
/// Three distinct answers on purpose. Folding "cannot read" into either of the
/// others would let a plan id stay stable across a state it could not actually
/// observe.
pub(crate) fn surface_state(path: &Path) -> String {
    // The backup as well as the live file. The backup decides what a disable
    // does (restore it, or strip in place), so a backup that changed between
    // the plan and the apply changes the outcome while the live file, and
    // therefore the plan id, stayed identical. The consumer would be shown one
    // result and the machine would get another.
    let bak = PathBuf::from(format!("{}{BACKUP}", path.display()));
    format!("{} {}", surface_digest(path), surface_digest(&bak))
}

/// [`surface_state`] plus, for a service with a vendor path, the vendor file's
/// digest. The vendor file decides what happens to an override (and whether
/// one is created at all), so a vendor update between `plan` and `apply` is a
/// change to the machine the plan did not show. Covered for every surface with
/// a vendor path, override or not: when `/etc` is absent the vendor file alone
/// decides, and a uniform rule cannot miss a switch between the two.
pub(super) fn surface_state_for(svc: &Svc) -> String {
    let state = surface_state(Path::new(svc.etc));
    match svc.vendor {
        Some(vendor) => {
            let resolved = super::resolve_vendor_path(vendor);
            format!("{state} {}", surface_digest(Path::new(&resolved)))
        }
        None => state,
    }
}

pub(crate) fn surface_digest(path: &Path) -> String {
    match read_pam_bytes_bounded(path) {
        Ok(Some(bytes)) => crate::logintx::sha256_hex(&bytes),
        Ok(None) => crate::logintx::ABSENT.to_string(),
        Err(_) => UNREADABLE.to_string(),
    }
}

/// What [`surface_digest`] says about a file that exists but cannot be read.
pub(crate) const UNREADABLE: &str = "unreadable";

/// Whether irlume manages this path at all.
///
/// A transaction record names the paths a rollback will write, and nothing
/// previously checked that those were paths irlume had any business touching. A
/// record naming /etc/shadow with a correct digest rewrote it: verified, not
/// theorised. Only root can plant a record, and root can already write that
/// file, so it was not an escalation, but it made `login rollback` a
/// general-purpose write-anywhere-as-root primitive whose only gate was a
/// directory mode. Any future way to plant a record would then be total.
///
/// So the paths are checked against the surfaces irlume wires, plus their
/// `.pre-irlume` sidecars, and nothing else is restorable.
pub(crate) fn is_managed_path(path: &str) -> bool {
    is_managed_path_for(
        irlume_common::platform::omarchy_present(),
        std::path::Path::new("/etc/pam.d/cinnamon-screensaver").exists(),
        path,
    )
}

/// Testable core of [`is_managed_path`]. Includes every supported lock surface
/// (KDE, Cinnamon, Omarchy) so a disable or rollback across a desktop
/// transition can always manage and restore any previously wired lock stack.
pub(crate) fn is_managed_path_for(_omarchy: bool, _cinnamon: bool, path: &str) -> bool {
    let bare = path.strip_suffix(BACKUP).unwrap_or(path);
    // Built from the same lists the wiring uses, so a surface added there is
    // restorable without anyone remembering to update a second list.
    GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .chain(ALL_LOCK_SURFACES.iter().map(|(svc, _)| *svc))
        .map(|s| s.etc)
        .chain([POLKIT.etc, SUDO.etc])
        .any(|managed| managed == bare)
}

/// Put one surface back to the content recorded before a transaction.
///
/// Reuses the same atomic write the wiring path uses, so a restore lands the
/// way every other PAM write here does. The caller must have checked
/// `unchanged_since_apply` first; this does the write, not the decision. A
/// file that already holds the recorded content is not written at all.
///
/// `None` content means the file did not exist before, so it is removed rather
/// than written empty: an empty PAM file is not the same as an absent one, and
/// leaving one behind would shadow a vendor copy.
pub(crate) fn restore_surface(
    path: &Path,
    before: Option<&str>,
    metadata: Option<(u32, u32, u32)>,
    after: Option<&str>,
) -> Result<(), String> {
    restore_surface_with(path, before, metadata, after, &vendor_gone_service)
}

/// [`restore_surface`] with the test for "this path's vendor copy is gone"
/// (see [`super::vendor_gone_service`]) given, so a test can name surfaces
/// under a temporary root.
///
/// `after` is the digest the transaction recorded for the file it left (or
/// `ABSENT`): the file is replaced or removed only while it is still that
/// file, checked in the same step as the change. The rollback checked it
/// before starting, but a package or an editor can replace the file in
/// between. `None`, for a record written before a backup's digest was kept,
/// changes whatever is there.
pub(crate) fn restore_surface_with(
    path: &Path,
    before: Option<&str>,
    metadata: Option<(u32, u32, u32)>,
    after: Option<&str>,
    vendor_gone: &dyn Fn(&Path) -> bool,
) -> Result<(), String> {
    let changed = || {
        format!(
            "{} changed since the transaction; not touched",
            path.display()
        )
    };
    match before {
        // A file that already holds the recorded bytes is left as it is, read
        // through the path as the digest a rollback checks is. That is every
        // surface the transaction did not write: one it refused (a symlink,
        // or one of several names for a file) and one it left alone because
        // it changed after the plan. Writing it anyway replaced the file with
        // a new one: on a link that is the replacement irlume refuses, so the
        // rollback stopped there and never reached the surfaces after it, and
        // on a regular file it put the recorded mode back over one set since
        // and dropped anything else attached to the old inode.
        Some(content) if std::fs::read(path).is_ok_and(|now| now == content.as_bytes()) => Ok(()),
        Some(content) => {
            // The recorded mode and owner go on before the rename, not after.
            // Applying them afterwards published a PAM stack that was briefly
            // whatever the root umask produced, and on this path in particular
            // the file may have been REMOVED by apply, so there was nothing to
            // copy attributes from and the default was all it ever got.
            //
            // `None` keeps the old behaviour for records written before those
            // fields existed: the replacing file inherits the current one's
            // attributes rather than a guess.
            let attrs = metadata.map_or(Attrs::Carried, Attrs::Given);
            let expect = match after {
                None => Expect::Any,
                Some(crate::logintx::ABSENT) => Expect::Absent,
                Some(digest) => Expect::Digest(digest),
            };
            write_atomic_inner(path, content, attrs, expect, &|| Ok(())).map_err(String::from)
        }
        None => {
            // The same refusal the replacing branch gets. Removing was a direct
            // `remove_file`, so a path recorded as previously absent that is now
            // a symlink was unlinked despite the claim that every write path
            // refuses one, and a multiply-linked file lost a name irlume cannot
            // put back.
            if inspect_target(path)?.is_none() {
                return Ok(());
            }
            // A file apply created from a vendor copy that has since gone is
            // now the service's only configuration; removing it would leave PAM
            // with nothing for the service but the denying `other` stack.
            let orphaned = || {
                format!(
                    "{} is now its service's only PAM configuration (the vendor copy it was \
                     made from is gone); not removed",
                    path.display()
                )
            };
            if vendor_gone(path) {
                return Err(orphaned());
            }
            // Removed as a disable removes an override: the file checked is
            // the file removed, and the vendor copy is checked again once the
            // file is out of the way, since a package can remove it at any
            // moment and the PAM lock does not stop it. A vendor copy gone by
            // then puts the file back. The removal is made durable (the
            // directory is synced), so a resume never skips a file that a power
            // cut brought back.
            let bytes = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(format!("read {}: {error}", path.display())),
            };
            // The bytes removed are the file the transaction left, not
            // whatever replaced it since the rollback's own check.
            if after.is_some_and(|want| crate::logintx::sha256_hex(&bytes) != want) {
                return Err(changed());
            }
            let still = || {
                if vendor_gone(path) {
                    Err(orphaned())
                } else {
                    Ok(())
                }
            };
            remove_checked_if(path, Some(&bytes), &still).map_err(String::from)
        }
    }
}

/// Remove scratch files a killed irlume left in `/etc/pam.d`.
///
/// A `SIGKILL` between creating the scratch file and renaming it skips every
/// cleanup path, so real hardware runs that interrupt an apply leave
/// `.sudo.irlume-new.1234.0.tmp` behind. PAM selects a stack by exact filename,
/// so a dotfile is never read as a service and this is litter rather than a
/// hazard, but it is irlume's litter, and it accumulates.
///
/// Done while holding the lock, which is what makes it safe: the name is one
/// only this module produces, and no other irlume can be mid-write. Nothing
/// outside that pattern is ever considered, because a cleanup that reasons about
/// what "looks unexpected" is how a harness in this project deleted a real
/// conffile.
///
/// A scratch name only ever holds irlume's own unfinished file. The file a
/// replacement takes out of the live path comes out under a private name
/// (see [`install`]), so a run killed after the exchange leaves that file,
/// which may be another writer's, where the sweep does not take it.
pub(super) fn sweep_abandoned_scratch() {
    sweep_abandoned_scratch_in(Path::new("/etc/pam.d"));
}

/// [`sweep_abandoned_scratch`] in `dir`.
pub(super) fn sweep_abandoned_scratch_in(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if is_abandoned_scratch(name) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Whether [`sweep_abandoned_scratch`] removes a file of this name: exactly
/// a name [`scratch_path`] makes, `.{service}.irlume-{kind}.{pid}.{seq}.tmp`
/// with a kind from [`SCRATCH_KINDS`]. A name that only looks like one, such
/// as `.sudo.irlume-review.tmp`, is somebody else's file and stays.
pub(super) fn is_abandoned_scratch(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.').and_then(|r| r.strip_suffix(".tmp")) else {
        return false;
    };
    let mut fields = rest.rsplitn(3, '.');
    let (Some(seq), Some(pid), Some(head)) = (fields.next(), fields.next(), fields.next()) else {
        return false;
    };
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let service = SCRATCH_KINDS
        .iter()
        .find_map(|kind| head.strip_suffix(&format!(".irlume-{kind}")));
    number(seq) && number(pid) && service.is_some_and(|s| !s.is_empty())
}

// ---- file ops ----------------------------------------------------------------

pub(super) fn service_present(s: &Svc) -> Option<PathBuf> {
    if Path::new(s.etc).exists() {
        return Some(PathBuf::from(s.etc));
    }
    s.vendor
        .filter(|v| Path::new(&super::resolve_vendor_path(v)).exists())
        .map(|_| PathBuf::from(s.etc))
}

/// Test-only: the paths a hook below acts on, each once. A set rather than
/// one slot, so tests running on parallel threads, each arming a hook for
/// its own path, do not disarm each other's.
#[cfg(test)]
pub(super) type TestHook = std::sync::Mutex<Vec<PathBuf>>;

/// Test-only: make `hook` act once on `path`.
#[cfg(test)]
pub(super) fn arm(hook: &TestHook, path: &Path) {
    hook.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(path.to_path_buf());
}

/// Test-only: take `path` off `hook` if it has not acted.
#[cfg(test)]
pub(super) fn disarm(hook: &TestHook, path: &Path) {
    hook.lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|armed| armed != path);
}

/// Test-only: whether `hook` is armed for `path`, disarming it.
#[cfg(test)]
fn fires(hook: &TestHook, path: &Path) -> bool {
    let mut armed = hook.lock().unwrap_or_else(|e| e.into_inner());
    let at = armed.iter().position(|armed| armed == path);
    at.map(|at| armed.remove(at)).is_some()
}

/// Test-only: replace a target during the window between the first look and the
/// rename, so the recheck has something to catch.
///
/// The window cannot be reached from outside (it is entirely inside one
/// function call), so a test that only sets up a symlink beforehand proves the
/// FIRST check, never the second. Without this, removing the pre-rename recheck
/// left every test green.
#[cfg(test)]
pub(super) fn swap_target_for_test(path: &Path) {
    if !fires(&SWAP_DURING_WRITE, path) {
        return;
    }
    // A different inode under the same name: what an administrator, a package
    // or another writer does in that window.
    //
    // Written elsewhere and renamed over, NOT removed and recreated. Removing
    // frees the inode number, and a filesystem is free to hand the same one
    // straight back: this test passed locally and failed in CI for exactly that
    // reason. Both files exist at once here, so the numbers cannot coincide.
    let replacement = path.with_extension("irlume-swap-source");
    let _ = std::fs::write(&replacement, "SOMEONE ELSE'S FILE\n");
    let _ = std::fs::rename(&replacement, path);
}

#[cfg(test)]
pub(super) static SWAP_DURING_WRITE: TestHook = TestHook::new(Vec::new());

/// Test-only: rewrite a target IN PLACE (same file, new bytes) in the window
/// between [`remove_checked_if`]'s check and its removal, as an editor that
/// saves in place does.
#[cfg(test)]
pub(super) fn edit_target_for_test(path: &Path) {
    if !fires(&EDIT_DURING_REMOVE, path) {
        return;
    }
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"EDITED IN PLACE\n"));
}

#[cfg(test)]
pub(super) static EDIT_DURING_REMOVE: TestHook = TestHook::new(Vec::new());

/// Test-only: create a new file at a target [`remove_checked_if`] has just
/// renamed aside, as a writer arriving in that moment would.
#[cfg(test)]
pub(super) fn occupy_target_for_test(path: &Path) {
    if !fires(&OCCUPY_AFTER_ASIDE, path) {
        return;
    }
    let _ = std::fs::write(path, "A NEWER FILE\n");
}

#[cfg(test)]
pub(super) static OCCUPY_AFTER_ASIDE: TestHook = TestHook::new(Vec::new());

/// Test-only: delete a vendor file at the moment a removal's last check
/// reads it, as a package removing it in that window would.
#[cfg(test)]
pub(super) fn remove_vendor_for_test(vendor: &Path) {
    if fires(&VENDOR_GONE_DURING_REMOVE, vendor) {
        let _ = std::fs::remove_file(vendor);
    }
}

#[cfg(test)]
pub(super) static VENDOR_GONE_DURING_REMOVE: TestHook = TestHook::new(Vec::new());

/// Test-only: replace a vendor file at the moment a write's last check reads
/// it, as a package updating it in that window would.
#[cfg(test)]
pub(super) fn change_vendor_for_test(vendor: &Path) {
    if fires(&VENDOR_CHANGES_DURING_WRITE, vendor) {
        let _ = std::fs::write(vendor, "auth       include      system-auth   # newer\n");
    }
}

#[cfg(test)]
pub(super) static VENDOR_CHANGES_DURING_WRITE: TestHook = TestHook::new(Vec::new());

/// Test-only: create a higher-precedence primary vendor file (e.g.
/// `/usr/lib/pam.d/<svc>` above `/usr/etc/pam.d/<svc>`) at publication time
/// while leaving the fallback vendor file untouched, verifying that
/// publication checks re-evaluate `resolve_vendor_path`.
#[cfg(test)]
pub(super) fn appear_primary_vendor_for_test(configured_vendor: &Path) {
    if fires(&PRIMARY_VENDOR_APPEARS, configured_vendor) {
        if let Some(parent) = configured_vendor.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(
            configured_vendor,
            "#%PAM-1.0\nauth     include        common-auth   # higher-precedence\n",
        );
    }
}

#[cfg(test)]
pub(super) static PRIMARY_VENDOR_APPEARS: TestHook = TestHook::new(Vec::new());

/// Test-only: another writer's file arrives at a write's target after the
/// write's last check and before its file is installed: renamed over an
/// existing target, or created where there was none.
#[cfg(test)]
pub(super) fn interlope_for_test(path: &Path) {
    if !fires(&INTERLOPE_BEFORE_INSTALL, path) {
        return;
    }
    let replacement = path.with_extension("irlume-interloper");
    let _ = std::fs::write(&replacement, "SOMEONE ELSE'S FILE\n");
    let _ = std::fs::rename(&replacement, path);
}

#[cfg(test)]
pub(super) static INTERLOPE_BEFORE_INSTALL: TestHook = TestHook::new(Vec::new());

/// Test-only: a second writer replaces the path after a write swapped its
/// file in and found a first writer's file in its way, before the write
/// swaps that one back.
#[cfg(test)]
fn second_interloper_for_test(path: &Path) {
    if fires(&SECOND_INTERLOPER, path) {
        let replacement = path.with_extension("irlume-second");
        let _ = std::fs::write(&replacement, "A NEWER FILE\n");
        let _ = std::fs::rename(&replacement, path);
    }
}

#[cfg(test)]
pub(super) static SECOND_INTERLOPER: TestHook = TestHook::new(Vec::new());

/// Test-only: another writer's backup appears after [`backup`] or
/// [`keep_copy`] found none, before its link publishes irlume's
/// ([`BACKUP_APPEARS`]), or a second name of the file being copied does
/// ([`BACKUP_LINK_APPEARS`]).
#[cfg(test)]
fn backup_appears_for_test(path: &Path, bak: &Path) {
    if fires(&BACKUP_APPEARS, bak) {
        let _ = std::fs::write(bak, "SOMEONE ELSE'S BACKUP\n");
    }
    if fires(&BACKUP_LINK_APPEARS, bak) {
        let _ = std::fs::hard_link(path, bak);
    }
}

#[cfg(test)]
pub(super) static BACKUP_APPEARS: TestHook = TestHook::new(Vec::new());

#[cfg(test)]
pub(super) static BACKUP_LINK_APPEARS: TestHook = TestHook::new(Vec::new());

/// Test-only: another file, with other bytes and another mode, is renamed
/// over the path [`read_with_metadata`] has just opened, as a package
/// replacing it at that moment would.
#[cfg(test)]
fn source_replaced_for_test(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    if fires(&SOURCE_REPLACED, path) {
        let replacement = path.with_extension("irlume-replacement");
        let _ = std::fs::write(&replacement, "A NEWER FILE\n");
        let _ = std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o640));
        let _ = std::fs::rename(&replacement, path);
    }
}

#[cfg(test)]
pub(super) static SOURCE_REPLACED: TestHook = TestHook::new(Vec::new());

/// Test-only: the mode of a scratch file once it holds its bytes and before
/// any mode and owner it is published with are set, recorded by the path it
/// is published at. That moment is inside one call to [`backup`],
/// [`keep_copy`] or a write, so a test cannot look at it from outside.
#[cfg(test)]
fn scratch_filled_for_test(file: &std::fs::File, at: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    if fires(&SCRATCH_FILLED, at) {
        let mode = file.metadata().map(|meta| meta.mode() & 0o7777).ok();
        SCRATCH_FILLED_MODES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((at.to_path_buf(), mode));
    }
}

#[cfg(test)]
pub(super) static SCRATCH_FILLED: TestHook = TestHook::new(Vec::new());

/// Test-only: what [`scratch_filled_for_test`] saw, by the path the scratch
/// file is published at.
#[cfg(test)]
pub(super) static SCRATCH_FILLED_MODES: std::sync::Mutex<Vec<(PathBuf, Option<u32>)>> =
    std::sync::Mutex::new(Vec::new());

/// Test-only: the mode of a target changes (same file, same bytes) after a
/// write's last check and before its file is installed, as a `chmod` by an
/// administrator or a package would.
#[cfg(test)]
fn chmod_for_test(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    if fires(&CHMOD_BEFORE_INSTALL, path) {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(test)]
pub(super) static CHMOD_BEFORE_INSTALL: TestHook = TestHook::new(Vec::new());

/// Test-only: stop a replacement right after its exchange, before it looks
/// at the file that came out, as a kill or power loss there would. The
/// write's own cleanup still runs, which removes only a file that is
/// irlume's.
#[cfg(test)]
pub(super) static STOP_AFTER_EXCHANGE: TestHook = TestHook::new(Vec::new());

/// Test-only: renames to or from these paths behave as on a filesystem
/// without `RENAME_NOREPLACE` and `RENAME_EXCHANGE` (EINVAL). Stays armed
/// until disarmed.
#[cfg(test)]
pub(super) static NO_RENAME_FLAGS: TestHook = TestHook::new(Vec::new());

#[cfg(test)]
fn armed(hook: &TestHook, path: &Path) -> bool {
    hook.lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|armed| armed == path)
}

/// Test-only: fail the directory sync that follows the rename or unlink of
/// this path, as an I/O error there would, so a failure after the change is
/// reachable.
#[cfg(test)]
pub(super) static FAIL_SYNC_AFTER_CHANGE: TestHook = TestHook::new(Vec::new());

/// Test-only: fail the directory sync that makes the move of irlume's file
/// to its exchange name durable, before the exchange.
#[cfg(test)]
pub(super) static FAIL_SYNC_BEFORE_EXCHANGE: TestHook = TestHook::new(Vec::new());

/// Make the move of irlume's file to its exchange name durable before the
/// exchange (see [`install`]). Without it, a power loss after the exchange
/// could bring the directory back with the exchange but not the move, and
/// the file taken out of the live path would then be under the scratch name
/// the next run's sweep deletes. Nothing has reached the live path yet, so
/// a failure is one before the change.
fn sync_before_exchange(path: &Path) -> Result<(), WriteError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(test)]
    if fires(&FAIL_SYNC_BEFORE_EXCHANGE, path) {
        return Err(format!("fsync {}: failed for the test", dir.display()).into());
    }
    fsync_dir(dir).map_err(WriteError::from)
}

/// Make the change to `path` durable. A failure here comes after the change,
/// so it is reported as one that landed.
pub(super) fn sync_after_change(path: &Path) -> Result<(), WriteError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(test)]
    if fires(&FAIL_SYNC_AFTER_CHANGE, path) {
        return Err(WriteError::landed(format!(
            "fsync {}: failed for the test",
            dir.display()
        )));
    }
    fsync_dir(dir).map_err(WriteError::landed)
}

/// What a PAM path is, for deciding whether irlume may replace it.
///
/// `None` means it does not exist, which is a legitimate state: apply removes an
/// override it created, and rollback recreates a file that was absent.
pub(crate) type TargetState = Option<(u64, u64)>;

/// Establish that a PAM path is something irlume may replace, and identify it.
///
/// Two things are refused, and previously each was refused in one place or in
/// none:
///
/// - **A symlink.** Renaming over it REPLACES the link with a regular file, and
///   a rollback restores content rather than the link, so the conversion is
///   silent and permanent. Writing through it instead is no better: on Fedora
///   these point into `/etc/authselect` and on Debian into `/etc/alternatives`,
///   shared targets other tooling owns. `apply` checked this; human
///   enable/disable, reconcile and rollback did not, so one command refused a
///   file another would quietly convert.
/// - **More than one link to the inode.** A rename replaces one directory entry;
///   every other name for that inode keeps referring to the OLD content. PAM
///   then reads one inode while package tooling updates another. The link
///   topology is recorded nowhere, so irlume could not put it back, which makes
///   breaking it silently the wrong default.
///
/// The identity returned is the device and inode, which is what the caller
/// compares to decide the name still refers to the same file. That is the usual
/// answer and not a perfect one: a filesystem may hand the same inode number
/// back for a file created right after the old one was unlinked, so a
/// replacement can in principle wear the identity of what it replaced. irlume's
/// own paths cannot collide here because they hold the PAM lock; against an
/// external writer this narrows the window rather than closing it.
pub(crate) fn inspect_target(path: &Path) -> Result<TargetState, String> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(target_metadata(path)?.map(|meta| (meta.dev(), meta.ino())))
}

/// [`inspect_target`], returning the metadata it read.
fn target_metadata(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} is a symlink; irlume will not replace it with a regular file, because that \
             conversion cannot be undone and the target belongs to another tool \
             (authselect, alternatives)",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.nlink() > 1 {
        return Err(format!(
            "{} has {} hard links; replacing it would leave the other names referring to the \
             old content, and irlume does not record the link topology so it could not put \
             it back",
            path.display(),
            meta.nlink()
        ));
    }
    Ok(Some(meta))
}

/// A scratch path in the same directory as `path`, unique to this call.
///
/// Every write here used to share one name per service, `.{service}.irlume.tmp`.
/// Two irlume processes writing the same PAM file would open that one inode and
/// interleave their bodies, and whichever renamed first published whatever was
/// in it: an atomic rename makes the NAME change indivisible, it does not make
/// concurrent production of the source safe. The PAM lock now keeps irlume's own
/// paths apart, and a unique name means a leftover from a killed run is never
/// adopted either.
pub(super) fn scratch_path(path: &Path, kind: &str) -> PathBuf {
    debug_assert!(SCRATCH_KINDS.contains(&kind), "{kind}");
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("pam");
    dir.join(format!(
        ".{fname}.irlume-{kind}.{}.{seq}.tmp",
        std::process::id()
    ))
}

/// The kinds of scratch file [`scratch_path`] makes: `new` for a write, `bak`
/// for a backup. The sweep of abandoned scratch files matches these and no
/// other.
const SCRATCH_KINDS: [&str; 2] = ["new", "bak"];

/// Create the scratch file, never adopting one that is already there.
pub(super) fn create_scratch(tmp: &Path) -> Result<std::fs::File, String> {
    // 0o666 is the mode `OpenOptions` creates with when none is given, so the
    // umask decides this file's mode at creation.
    create_scratch_mode(tmp, 0o666)
}

/// [`create_scratch`] with `mode` set at creation: the umask can only clear
/// bits of it, so the file is never more widely readable than `mode`.
pub(super) fn create_scratch_mode(tmp: &Path, mode: u32) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let open = || {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(tmp)
    };
    match open() {
        // Same pid and counter as a crashed earlier run. Drop it rather than
        // write into a file whose contents are somebody else's.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(tmp).map_err(|e| format!("remove {}: {e}", tmp.display()))?;
            open().map_err(|e| format!("create {}: {e}", tmp.display()))
        }
        other => other.map_err(|e| format!("create {}: {e}", tmp.display())),
    }
}

/// Make a directory durable, so an entry created in it survives a power loss.
pub(super) fn fsync_dir(dir: &Path) -> Result<(), String> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("fsync {}: {e}", dir.display()))
}

/// The `.pre-irlume` files this process published, each by path and identity
/// (see [`published_here`]).
static PUBLISHED: std::sync::Mutex<Vec<(PathBuf, (u64, u64))>> = std::sync::Mutex::new(Vec::new());

/// Note that `identity` is the file this process linked at `bak`.
fn note_published(bak: &Path, identity: (u64, u64)) {
    PUBLISHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((bak.to_path_buf(), identity));
}

/// Whether the file at `bak` is one [`backup`] or [`keep_copy`] linked there
/// in this process.
///
/// A transaction records a backup that was absent when it looked and is
/// there after its write as one it created, and a rollback then deletes it.
/// That is right only for irlume's own: another writer can put a file there
/// in between, and the publishing link then fails with `EEXIST`, which
/// [`backup`] takes, once [`backup_already_there`] accepts what is there, as
/// a complete backup already in place. The identity has the limit
/// [`inspect_target`] describes.
pub(super) fn published_here(bak: &Path) -> bool {
    let Ok(Some(identity)) = inspect_target(bak) else {
        return false;
    };
    PUBLISHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|(path, published)| path == bak && *published == identity)
}

/// The identity of an open scratch file, to note once it is published.
fn identity_of(file: &std::fs::File, tmp: &Path) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", tmp.display()))?;
    Ok((meta.dev(), meta.ino()))
}

/// Copy `path` to its `.pre-irlume` backup, atomically, if there is not one yet.
///
/// The copy used to go straight to the final name. A kill or an ENOSPC part way
/// through left a TRUNCATED file at `.pre-irlume`, and the next enable then
/// treated an existing backup as the pristine origin to rebuild from, so a half-copied
/// stack became the authority for what the machine's PAM should contain. A
/// backup that only ever appears complete cannot be believed part way.
///
/// The destination is published with `hard_link`, which fails if the name
/// already exists rather than replacing it. An `exists()` test followed by a
/// rename would be the same check-then-act split this file has been bitten by
/// before, and would let a retry overwrite a good backup with the already-wired
/// content.
///
/// The scratch copy is created readable and writable by its owner only (a
/// umask can only narrow that), and once it holds the bytes it takes the
/// owner and then the mode of the file it copies, both through the open
/// scratch file and both read from the same open file as the bytes (see
/// [`read_with_metadata`]). So the copy is never more widely readable than
/// that file, and its mode and owner are those of the file its bytes came
/// from. `irlume fingerprint` keeps its copies of sudo and polkit-1 through
/// here too: they have the same names, and a disable moves a matching one
/// back over the file.
pub(crate) fn backup(path: &Path) -> Result<(), String> {
    let bak = PathBuf::from(format!("{}{BACKUP}", path.display()));
    // The backup is held to the same standard as the stack it came from, and it
    // was not. `exists()` follows a symlink, so a `.pre-irlume` pointing
    // somewhere else was accepted and then used as the pristine origin a later
    // enable rebuilt from. A DANGLING one was worse: `exists()` said no, and the
    // publishing link then failed with EEXIST against the symlink's own name,
    // which read as "a backup is already there" when there was none at all.
    // A complete backup already there is left alone; it must not be replaced
    // with the now-wired content.
    if inspect_target(&bak)?.is_some() {
        return Ok(());
    }
    let (contents, meta) = read_with_metadata(path)?;
    let tmp = scratch_path(path, "bak");
    let written = (|| -> Result<(), String> {
        use std::io::Write as _;
        let mut file = create_scratch_mode(&tmp, 0o600)?;
        let ours = identity_of(&file, &tmp)?;
        file.write_all(&contents)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        #[cfg(test)]
        scratch_filled_for_test(&file, &bak);
        apply_metadata(&file, &tmp, &meta)?;
        // Before the link, so the name never points at bytes that are not there.
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        #[cfg(test)]
        backup_appears_for_test(path, &bak);
        // Fails with EEXIST if another run got there first. What is there then
        // is held to the same standard as at the check above.
        match std::fs::hard_link(&tmp, &bak) {
            Ok(()) => note_published(&bak, ours),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return backup_already_there(&bak)
            }
            Err(e) => return Err(format!("backup {}: {e}", path.display())),
        }
        fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")))
    })();
    let _ = std::fs::remove_file(&tmp);
    written
}

/// After [`backup`]'s link found its name taken: a complete backup there,
/// one [`inspect_target`] accepts, is kept and this copy is redundant.
/// Anything else, or nothing there any more, refuses the backup, so a
/// caller does not go on to edit a file whose backup was not kept.
pub(super) fn backup_already_there(bak: &Path) -> Result<(), String> {
    match inspect_target(bak)? {
        Some(_) => Ok(()),
        None => Err(format!(
            "{} changed while the backup was made; run again",
            bak.display()
        )),
    }
}

/// Keep the current file as `<path>.pre-irlume` before `login enable --force`
/// rebuilds it, so the lines it drops are still on disk.
///
/// Published like [`backup`], through a scratch file and a hard link that
/// refuses to replace anything. Unlike `backup`, an existing copy is accepted
/// only when it holds exactly these bytes: a different one (a stale backup
/// from in-place wiring, left by a distribution upgrade) would otherwise be
/// kept while the caller reported the new copy. Its mode and owner are set as
/// [`backup`] sets them.
pub(super) fn keep_copy(path: &Path) -> Result<(), String> {
    let bak = PathBuf::from(format!("{}{BACKUP}", path.display()));
    let (contents, meta) = read_with_metadata(path)?;
    let same_as_existing = || -> Result<(), String> {
        let existing = std::fs::read(&bak).map_err(|e| format!("read {}: {e}", bak.display()))?;
        if existing == contents {
            Ok(())
        } else {
            Err(format!(
                "{} already holds a different file; move it away and run again",
                bak.display()
            ))
        }
    };
    if inspect_target(&bak)?.is_some() {
        return same_as_existing();
    }
    let tmp = scratch_path(path, "bak");
    let written = (|| -> Result<(), String> {
        use std::io::Write as _;
        let mut file = create_scratch_mode(&tmp, 0o600)?;
        let ours = identity_of(&file, &tmp)?;
        file.write_all(&contents)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        #[cfg(test)]
        scratch_filled_for_test(&file, &bak);
        apply_metadata(&file, &tmp, &meta)?;
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        #[cfg(test)]
        backup_appears_for_test(path, &bak);
        match std::fs::hard_link(&tmp, &bak) {
            Ok(()) => note_published(&bak, ours),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return same_as_existing(),
            Err(e) => return Err(format!("keep {}: {e}", bak.display())),
        }
        fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")))
    })();
    let _ = std::fs::remove_file(&tmp);
    written
}

/// Give a scratch copy, through its open file, the owner and then the mode
/// (permission, set-ID and sticky bits) `meta` records. The owner goes
/// first: setting the owner, even to the same one, clears a set-user-ID bit
/// and can clear a set-group-ID bit, so the mode, set last with fchmod(2),
/// which the umask does not affect, comes out as recorded. Until then the
/// copy keeps the owner-only mode it was created with. `path` names the
/// file in messages.
pub(super) fn apply_metadata(
    file: &std::fs::File,
    path: &Path,
    meta: &std::fs::Metadata,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    std::os::unix::fs::fchown(file, Some(meta.uid()), Some(meta.gid()))
        .map_err(|e| format!("chown {}: {e}", path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

/// The bytes of the file at `path` and its mode and owner, from one open
/// file, so the two describe the same file. Through a symlink that is the
/// file the link names, the one PAM reads. Only a regular file is read:
/// anything else has no fixed bytes to keep.
fn read_with_metadata(path: &Path) -> Result<(Vec<u8>, std::fs::Metadata), String> {
    use std::io::Read as _;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    #[cfg(test)]
    source_replaced_for_test(path);
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok((contents, meta))
}

/// A PAM write or removal that did not complete.
#[derive(Debug)]
pub(crate) struct WriteError {
    pub(super) message: String,
    /// The file had already been replaced or removed when this failed: only
    /// making that durable was left, so the change is irlume's. Otherwise
    /// irlume changed nothing at the path, and what is there is the file it
    /// found, or one another writer put there meanwhile, which a refusal
    /// keeps.
    pub(super) landed: bool,
}

impl WriteError {
    /// A failure after the file at the path was replaced or removed.
    fn landed(message: String) -> Self {
        Self {
            message,
            landed: true,
        }
    }
}

impl From<String> for WriteError {
    fn from(message: String) -> Self {
        Self {
            message,
            landed: false,
        }
    }
}

impl From<WriteError> for String {
    fn from(error: WriteError) -> Self {
        error.message
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[cfg(test)]
pub(crate) fn write_atomic(path: &Path, contents: &str) -> Result<(), WriteError> {
    write_atomic_inner(path, contents, Attrs::Carried, Expect::Any, &|| Ok(()))
}

/// Publish a private generated PAM view without a world-readable interval,
/// asserting target owner `(uid, gid)` (`(0, 0)` in production; explicit owner
/// in unprivileged unit tests).
pub(super) fn write_private_checked_as(
    path: &Path,
    contents: &str,
    expected: Option<&str>,
    label: Option<&[u8]>,
    uid: u32,
    gid: u32,
) -> Result<(), WriteError> {
    write_private_bytes_checked_as(
        path,
        contents.as_bytes(),
        expected.map(str::as_bytes),
        label,
        uid,
        gid,
    )
}

/// The same checked, private publication for the retained session module.
pub(super) fn write_private_bytes_checked(
    path: &Path,
    contents: &[u8],
    expected: Option<&[u8]>,
    label: Option<&[u8]>,
) -> Result<(), WriteError> {
    write_private_bytes_checked_as(path, contents, expected, label, 0, 0)
}

fn write_private_bytes_checked_as(
    path: &Path,
    contents: &[u8],
    expected: Option<&[u8]>,
    label: Option<&[u8]>,
    uid: u32,
    gid: u32,
) -> Result<(), WriteError> {
    let expect = expected.map_or(Expect::Absent, Expect::Bytes);
    write_atomic_prepared(
        path,
        contents,
        Attrs::Given((0o600, uid, gid)),
        expect,
        &|| Ok(()),
        &|file| {
            use std::os::fd::AsRawFd as _;
            if let Some(label) = label {
                // SAFETY: file is live, the name is NUL-terminated, and label has
                // exactly the length passed. Set the label before publication.
                if unsafe {
                    libc::fsetxattr(
                        file.as_raw_fd(),
                        c"security.selinux".as_ptr(),
                        label.as_ptr().cast(),
                        label.len(),
                        0,
                    )
                } != 0
                {
                    return Err(format!(
                        "preserve PAM SELinux label: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
            Ok(())
        },
    )
}

/// Expected owner uid for reading a `.pre-irlume` backup given the caller's
/// effective uid and the backup's parent directory owner uid.
///
/// Root (`euid == 0`) always requires root-owned (`0`) backups. An
/// unprivileged caller planning against a root-owned PAM directory such as
/// `/etc/pam.d` also expects root-owned (`0`) backups so non-root `login plan`
/// matches root `login apply`; inside a caller-owned directory (unit tests),
/// the caller's own uid is expected. Any other non-root directory owner fails
/// closed.
pub(super) fn expected_backup_owner_uid_for(euid: u32, parent_uid: u32) -> Result<u32, String> {
    if euid == 0 || parent_uid == 0 {
        Ok(0)
    } else if parent_uid == euid {
        Ok(euid)
    } else {
        Err(format!(
            "parent directory is owned by uid {parent_uid}, not root or uid {euid}"
        ))
    }
}

fn expected_backup_owner_uid(bak: &Path, euid: u32) -> Result<u32, String> {
    use std::os::unix::fs::MetadataExt as _;
    if euid == 0 {
        return Ok(0);
    }
    let parent = bak
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta =
        std::fs::symlink_metadata(parent).map_err(|e| format!("stat {}: {e}", parent.display()))?;
    let parent_uid = if parent_meta.uid() == 0 && parent_meta.file_type().is_symlink() {
        // Follow a root-owned directory symlink (e.g. NixOS `/etc/pam.d`) only
        // when its resolved target directory is also root-owned.
        let target_meta =
            std::fs::metadata(parent).map_err(|e| format!("stat {}: {e}", parent.display()))?;
        if !target_meta.is_dir() {
            return Err(format!("{} is not a directory", parent.display()));
        }
        target_meta.uid()
    } else {
        parent_meta.uid()
    };
    expected_backup_owner_uid_for(euid, parent_uid)
        .map_err(|reason| format!("{}: {reason}", bak.display()))
}

/// Read a `.pre-irlume` backup file safely without following symlinks,
/// verifying that it is a single-linked regular file owned by the trusted
/// installation owner (uid `0` when running as root or inspecting a root-owned
/// PAM directory such as `/etc/pam.d`, or the effective uid inside an
/// unprivileged caller-owned directory). Returns `Ok(None)` when the backup
/// does not exist.
pub(super) fn read_checked_backup(bak: &Path) -> Result<Option<String>, String> {
    read_checked_backup_with_euid(bak, super::effective_uid())
}

pub(super) fn read_checked_backup_with_euid(
    bak: &Path,
    euid: u32,
) -> Result<Option<String>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let Some(identity) = inspect_target(bak)? else {
        return Ok(None);
    };
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(bak)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "{} is a symlink; refusing to read or restore a linked backup",
                bak.display()
            ));
        }
        Err(e) => return Err(format!("read {}: {e}", bak.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", bak.display()))?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || (meta.dev(), meta.ino()) != identity {
        return Err(format!(
            "{} changed while irlume was validating the backup",
            bak.display()
        ));
    }
    let expected_uid = expected_backup_owner_uid(bak, euid)?;
    if meta.uid() != expected_uid {
        return Err(format!(
            "{} is owned by uid {}, not uid {expected_uid}; refusing to restore it",
            bak.display(),
            meta.uid()
        ));
    }
    let mut bytes = Vec::new();
    file.take(PAM_STACK_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", bak.display()))?;
    if bytes.len() > PAM_STACK_MAX_BYTES {
        return Err(format!(
            "{} exceeds {PAM_STACK_MAX_BYTES} bytes",
            bak.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("read {}: {e}", bak.display()))
}

/// Restore `live` from `bak` and remove `bak`, validating both paths via
/// `O_NOFOLLOW`, single-link regular-file checks, owner checks on `bak`, exact
/// expected bytes on both `bak` and `live`, and parent-directory fsyncs.
///
/// Unlike a bare `rename(&bak, live)`, this can never promote a symlinked or
/// multiply-linked backup into the live PAM stack, cannot overwrite a
/// concurrent edit to `live`, and makes both the live restore and backup
/// removal durable (reporting durability failures after live replacement as
/// `WriteError::landed`).
pub(super) fn restore_checked_backup(
    bak: &Path,
    live: &Path,
    expected_live: &str,
    expected_bak: &str,
) -> Result<(), WriteError> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let Some(bak_identity) = inspect_target(bak)? else {
        return Err(format!(
            "{} disappeared before restore could run; {} left alone",
            bak.display(),
            live.display()
        )
        .into());
    };
    let bak_file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(bak)
    {
        Ok(file) => file,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "{} is a symlink; refusing to restore a linked backup into {}",
                bak.display(),
                live.display()
            )
            .into());
        }
        Err(e) => return Err(format!("read {}: {e}", bak.display()).into()),
    };
    let bak_meta = bak_file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", bak.display()))?;
    if !bak_meta.file_type().is_file()
        || bak_meta.nlink() != 1
        || (bak_meta.dev(), bak_meta.ino()) != bak_identity
    {
        return Err(format!(
            "{} changed while irlume was validating the backup; {} left alone",
            bak.display(),
            live.display()
        )
        .into());
    }
    let expected_uid = super::effective_uid();
    if bak_meta.uid() != expected_uid {
        return Err(format!(
            "{} is owned by uid {}, not uid {expected_uid}; refusing to restore it",
            bak.display(),
            bak_meta.uid()
        )
        .into());
    }
    let mut bak_bytes = Vec::new();
    bak_file
        .take(PAM_STACK_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bak_bytes)
        .map_err(|e| format!("read {}: {e}", bak.display()))?;
    if bak_bytes != expected_bak.as_bytes() {
        return Err(format!(
            "{} changed before restore could run; {} left alone",
            bak.display(),
            live.display()
        )
        .into());
    }
    let bak_attrs = mode_uid_gid(&bak_meta);
    // Replace `live` atomically only while it still holds `expected_live`,
    // giving it the backup's verified mode/owner and fsyncing the directory.
    write_atomic_inner(
        live,
        expected_bak,
        Attrs::Given(bak_attrs),
        Expect::Bytes(expected_live.as_bytes()),
        &|| Ok(()),
    )?;
    // Consume the backup only while it still holds `expected_bak` as the same
    // regular file; `live` has already landed, so any failure here is landed.
    remove_checked_if(bak, Some(expected_bak.as_bytes()), &|| Ok(()))
        .map_err(|e| WriteError::landed(e.message))
}

/// [`write_atomic_checked_if`] with no further condition.
pub(crate) fn write_atomic_checked(
    path: &Path,
    contents: &str,
    expected: Option<&str>,
) -> Result<(), WriteError> {
    write_atomic_checked_if(path, contents, expected, &|| Ok(()))
}

/// Atomically replace or create `path`, refusing when the file no longer holds
/// `expected` at the moment of the rename. The identity check alone misses an
/// editor that saves in place (same inode), and a write decided on the old
/// bytes would then replace the new ones.
///
/// `None` expects no file: the caller read none and decided to create one.
/// A file that is there by the time of the first look here, or that appears
/// before the rename, is another writer's (a package's, an administrator's)
/// and is kept; the write is refused. Taking it as the file to replace would
/// swap irlume's file in over a stack nobody decided on.
///
/// `still` is asked last, once irlume's file is in place and before the file
/// it replaced is removed: a refusal puts that file back (or removes the one
/// created) and is returned, not landed. It lets an override made from a
/// vendor copy go in only while that copy is still the one it was made from:
/// a package that replaced or removed it meanwhile would otherwise find a
/// file made from its old copy shadowing its new one.
pub(super) fn write_atomic_checked_if(
    path: &Path,
    contents: &str,
    expected: Option<&str>,
    still: &dyn Fn() -> Result<(), String>,
) -> Result<(), WriteError> {
    let expect = expected.map_or(Expect::Absent, |bytes| Expect::Bytes(bytes.as_bytes()));
    write_atomic_inner(path, contents, Attrs::Carried, expect, still)
}

/// [`remove_checked_if`] with no further condition.
pub(crate) fn remove_checked(path: &Path, expected: Option<&str>) -> Result<(), WriteError> {
    remove_checked_if(path, expected.map(str::as_bytes), &|| Ok(()))
}

/// Delete `path` only while it holds exactly `expected`, with the checks every
/// write here makes: never through a symlink or one of several names. A
/// package manager or an editor that replaced the file after irlume read it
/// keeps its file, and an editor that saved in place keeps its save when the
/// save lands before the second check below.
///
/// The check and the removal act on one file. Checking the bytes at the path
/// and then unlinking the path are two moments, and the PAM lock does not
/// exclude other writers: a file renamed over the path between them was
/// deleted unseen. So the file is opened and checked through that open file,
/// then renamed to a private name in the same directory, and only that name
/// is unlinked, once it is known to be the same file still holding the same
/// bytes. A file that replaced it meanwhile is moved back, never over a newer
/// one, and the removal is refused.
///
/// What this cannot see: a writer that already had the file open when it was
/// renamed aside, and writes to it after the second check, writes into the
/// removed file. No removal built on unlinking a name can see that write; the
/// window is the one between the second check and the unlink.
///
/// `None` expects the file to be absent: nothing is removed, and a file that
/// appeared is left alone.
///
/// `still` is asked last, once the file is out of the way and checked again,
/// right before the removal; a refusal from it puts the file back and is
/// returned. It lets an override be deleted only while the vendor copy it
/// hands the service back to is still there: a package that removed that copy
/// meanwhile would otherwise leave the service with no configuration at all.
pub(super) fn remove_checked_if(
    path: &Path,
    expected: Option<&[u8]>,
    still: &dyn Fn() -> Result<(), String>,
) -> Result<(), WriteError> {
    use std::io::{Read as _, Seek as _};
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let changed = || {
        format!(
            "{} changed while irlume was reading it; not touched",
            path.display()
        )
    };
    // The refusals every write makes, with their own reasons.
    let Some(identity) = inspect_target(path)? else {
        return expected.map_or(Ok(()), |_| Err(changed().into()));
    };
    let Some(expected) = expected else {
        return Err(changed().into());
    };
    // No symlink is followed from here on: a path that became one since
    // fails to open.
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(changed().into()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(changed().into()),
        Err(e) => return Err(format!("open {}: {e}", path.display()).into()),
    };
    let holds_expected = |file: &mut std::fs::File| -> Result<bool, String> {
        let meta = file
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.rewind()
            .and_then(|()| file.read_to_end(&mut bytes))
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        Ok(meta.file_type().is_file()
            && meta.nlink() == 1
            && (meta.dev(), meta.ino()) == identity
            && bytes == expected)
    };
    if !holds_expected(&mut file)? {
        return Err(changed().into());
    }
    #[cfg(test)]
    swap_target_for_test(path);
    #[cfg(test)]
    edit_target_for_test(path);
    let aside = move_aside(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => changed(),
        _ => format!("rename {} aside: {e}", path.display()),
    })?;
    #[cfg(test)]
    occupy_target_for_test(path);
    // What was renamed is whatever held the name at that instant. Only the
    // file checked above, still holding the checked bytes, is removed: a
    // file renamed over the path since the check, or this one edited in
    // place before this second look, goes back where it was.
    let same_file =
        std::fs::symlink_metadata(&aside).is_ok_and(|meta| (meta.dev(), meta.ino()) == identity);
    let verdict = if same_file {
        holds_expected(&mut file).and_then(|holds| {
            if holds {
                still().map(|()| true)
            } else {
                Ok(false)
            }
        })
    } else {
        Ok(false)
    };
    if verdict != Ok(true) {
        let why = verdict.err().unwrap_or_else(changed);
        return match put_back(&aside, path) {
            Ok(()) => Err(why.into()),
            Err(e) => Err(format!(
                "{} changed while irlume was removing it, and could not be put back ({e}); \
                 the file that was there is at {}",
                path.display(),
                aside.display()
            )
            .into()),
        };
    }
    // The checked file no longer has its name from here on, so a failure
    // now is one after the change.
    std::fs::remove_file(&aside)
        .map_err(|e| WriteError::landed(format!("rm {}: {e}", aside.display())))?;
    sync_after_change(path)
}

/// Rename `path` to a private name in its directory, hidden, unique to this
/// call and never an existing file's, and return that name. Not a scratch
/// name: the sweep of abandoned scratch files must never delete a file that
/// [`remove_checked_if`] could not put back.
fn move_aside(path: &Path) -> std::io::Result<PathBuf> {
    move_aside_as(path, path, "removing")
}

/// Rename `from` to a private name in the directory of `named_for`,
/// `.{name}.irlume-{kind}.{pid}.{seq}`, never an existing file's, and return
/// that name. `kind` is never a scratch kind, so the sweep of abandoned
/// scratch files never takes the file.
fn move_aside_as(from: &Path, named_for: &Path, kind: &str) -> std::io::Result<PathBuf> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    debug_assert!(!SCRATCH_KINDS.contains(&kind), "{kind}");
    let dir = named_for.parent().unwrap_or_else(|| Path::new("."));
    let fname = named_for
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pam");
    let mut attempts = 0;
    loop {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let aside = dir.join(format!(
            ".{fname}.irlume-{kind}.{}.{seq}",
            std::process::id()
        ));
        let moved = match renameat2_noreplace(from, &aside) {
            // No RENAME_NOREPLACE on this filesystem. The name is this call's
            // own, so a plain rename replaces nothing unless a file left by an
            // earlier run has it, which is checked first.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                match std::fs::symlink_metadata(&aside) {
                    Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
                    Err(_) => std::fs::rename(from, &aside),
                }
            }
            other => other,
        };
        match moved {
            Ok(()) => return Ok(aside),
            // A leftover from an earlier run with the same process id.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => {
                attempts += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Rename `aside` back to `path`, failing rather than replacing a file that
/// took the name meanwhile. Without `RENAME_NOREPLACE` a hard link gives the
/// same refusal.
fn put_back(aside: &Path, path: &Path) -> std::io::Result<()> {
    match renameat2_noreplace(aside, path) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
            std::fs::hard_link(aside, path)?;
            std::fs::remove_file(aside)
        }
        other => other,
    }
}

/// `renameat2(2)` with `RENAME_NOREPLACE`: `EEXIST` when `to` exists.
pub(crate) fn renameat2_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    renameat2(from, to, libc::RENAME_NOREPLACE)
}

/// Swap the two names in one step: each then refers to the file the other
/// did.
pub(super) fn renameat2_exchange(from: &Path, to: &Path) -> std::io::Result<()> {
    renameat2(from, to, libc::RENAME_EXCHANGE)
}

fn renameat2(from: &Path, to: &Path, flags: libc::c_uint) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    #[cfg(test)]
    if armed(&NO_RENAME_FLAGS, to) || armed(&NO_RENAME_FLAGS, from) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let c = |p: &Path| {
        std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
    };
    let (from_c, to_c) = (c(from)?, c(to)?);
    // SAFETY: both pointers come from CStrings that live until the call
    // returns, and AT_FDCWD resolves them as rename(2) would.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            flags,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(super) fn mode_uid_gid(meta: &std::fs::Metadata) -> (u32, u32, u32) {
    use std::os::unix::fs::MetadataExt as _;
    (meta.mode() & 0o7777, meta.uid(), meta.gid())
}

/// What a write requires of the file it replaces, checked at its first look
/// and again as the file is swapped in.
#[derive(Clone, Copy)]
enum Expect<'a> {
    /// Whatever is there, or nothing.
    Any,
    /// Nothing: the write creates the file.
    Absent,
    /// A file holding exactly these bytes.
    Bytes(&'a [u8]),
    /// A file whose bytes have this SHA-256 (hex).
    Digest(&'a str),
}

impl Expect<'_> {
    /// Whether a file with these bytes (`None`: unreadable or absent) is
    /// what a checked write requires.
    fn held_by(self, bytes: Option<&[u8]>) -> bool {
        match self {
            Expect::Bytes(want) => bytes == Some(want),
            Expect::Digest(want) => bytes.is_some_and(|b| crate::logintx::sha256_hex(b) == want),
            Expect::Any | Expect::Absent => true,
        }
    }
}

/// Where a written file's mode and owner come from.
#[derive(Clone, Copy)]
enum Attrs {
    /// The file it replaces, read in the same look that identifies that file
    /// and required again of the file the swap takes out, so a `chmod` or
    /// `chown` made in between is never reverted. A new file gets the
    /// defaults.
    Carried,
    /// These, whatever the file has now: a rollback puts back recorded ones.
    Given((u32, u32, u32)),
}

/// Replace `path` with `contents`, durably, with the mode and owner `attrs`
/// names, only while the file there is what `expect` requires, and only when
/// `still` agrees once the new file is in place (see [`install`]).
///
/// Attributes are set on the scratch file BEFORE the rename, so the name never
/// resolves to a PAM file with the wrong mode or owner. Setting them afterwards
/// leaves a window in which the live stack is whatever the root process's umask
/// produced, and on the restore path the file did not exist to copy from at all.
///
/// `sync_all` before the rename and an fsync of `/etc/pam.d` after it: without
/// them a successful `close` says nothing about what survives a power loss, and
/// a PAM stack that comes back as a mixture of two versions is the failure this
/// whole module exists to avoid.
fn write_atomic_inner(
    path: &Path,
    contents: &str,
    attrs: Attrs,
    expect: Expect<'_>,
    still: &dyn Fn() -> Result<(), String>,
) -> Result<(), WriteError> {
    write_atomic_prepared(path, contents.as_bytes(), attrs, expect, still, &|_| Ok(()))
}

fn write_atomic_prepared(
    path: &Path,
    contents: &[u8],
    attrs: Attrs,
    expect: Expect<'_>,
    still: &dyn Fn() -> Result<(), String>,
    prepare: &dyn Fn(&std::fs::File) -> Result<(), String>,
) -> Result<(), WriteError> {
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    // What the target is right now. A rename REPLACES whatever the name refers
    // to, so this has to be settled before anything is written, and confirmed
    // again before the name is taken over.
    let found = target_metadata(path)?;
    let before: TargetState = found.as_ref().map(|meta| (meta.dev(), meta.ino()));
    if matches!(expect, Expect::Absent) && before.is_some() {
        return Err(changed_while_writing(path).into());
    }
    let expected = match expect {
        Expect::Bytes(_) | Expect::Digest(_) => Some(expect),
        Expect::Any | Expect::Absent => None,
    };
    // The attributes the new file gets, and those the file it replaces must
    // still have when it is swapped out (carried ones only).
    let (attrs, carried) = match attrs {
        Attrs::Carried => {
            let found = found.as_ref().map(mode_uid_gid);
            (found, found)
        }
        Attrs::Given(given) => (Some(given), None),
    };
    // The name irlume's file has: its scratch name, then the private name
    // [`install`] moves it to before an exchange.
    let mut tmp = scratch_path(path, "new");
    // The scratch file's identity, so cleanup removes that name only while it
    // still refers to this file and never to one swapped out of the path.
    let mut ours: Option<(u64, u64)> = None;
    let result = (|| -> Result<(), WriteError> {
        // When the mode and owner the file is to get are known here, it is
        // created owner-only and takes them once it holds its bytes. A new
        // file with no attributes to carry is created with the default mode,
        // which the umask narrows.
        let mut file = match attrs {
            Some(_) => create_scratch_mode(&tmp, 0o600)?,
            None => create_scratch(&tmp)?,
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("stat {}: {e}", tmp.display()))?;
        ours = Some((meta.dev(), meta.ino()));
        file.write_all(contents)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        #[cfg(test)]
        scratch_filled_for_test(&file, path);
        if let Some((mode, uid, gid)) = attrs {
            // Ownership goes first on the open descriptor, matching
            // [`apply_metadata`]: fchown(2) can clear set-ID bits, and
            // fchmod(2) via `File::set_permissions` operates on the same fd
            // without pathname TOCTOU. Ownership needs privilege, which every
            // caller that writes PAM has, but an unusual filesystem can still
            // refuse; a PAM file with the wrong group is a real access change,
            // so it is reported.
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
                .map_err(|e| format!("chown {}: {e}", tmp.display()))?;
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))
                .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        }
        prepare(&file)?;
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        drop(file);
        #[cfg(test)]
        swap_target_for_test(path);
        // Immediately before the name is taken over, not once at the start. The
        // first look and the rename are two moments, and what matters is what
        // the name refers to at the instant it is replaced.
        if inspect_target(path)? != before
            || expected.is_some_and(|want| !want.held_by(std::fs::read(path).ok().as_deref()))
            || carried.is_some_and(|want| {
                std::fs::symlink_metadata(path)
                    .ok()
                    .map(|meta| mode_uid_gid(&meta))
                    != Some(want)
            })
        {
            return Err(changed_while_writing(path).into());
        }
        #[cfg(test)]
        interlope_for_test(path);
        #[cfg(test)]
        chmod_for_test(path);
        install(&mut tmp, path, before, expected, carried, ours, still)?;
        sync_after_change(path)
    })();
    if result.is_err() {
        let still_ours = std::fs::symlink_metadata(&tmp).is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt as _;
            Some((m.dev(), m.ino())) == ours
        });
        if still_ours {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    result
}

fn changed_while_writing(path: &Path) -> String {
    format!(
        "{} changed while irlume was writing it, so it was left alone",
        path.display()
    )
}

/// Put the finished scratch file `tmp` at `path`, as one step with the check
/// that decided it, so a file another writer put there after that check is
/// never replaced. The PAM lock does not exclude package managers or editors.
///
/// - `before` absent (a creation): the name is taken only while nothing has
///   it (`RENAME_NOREPLACE`, or a hard link where the filesystem lacks it).
/// - `before` a file (a replacement): the two names are exchanged in one
///   step, and the file that comes out of the path must be the one checked
///   (same inode, one link, `expected`'s bytes and the `carried` mode and
///   owner when given). Any other is exchanged back and the write is refused.
///
/// Before the exchange irlume's file moves from its scratch name to a
/// private one, `.{name}.irlume-exchange.{pid}.{seq}`, and `tmp` is updated
/// to it. The file that comes out of the path takes that name, and a run
/// killed before it looks at that file leaves it there: the next run's
/// sweep of abandoned scratch files never takes a private name, so another
/// writer's file that replaced the checked one is kept, not deleted. A kill
/// between the move and the exchange leaves irlume's own unfinished file
/// under that name instead, a leftover rather than a loss. The move is
/// synced before the exchange ([`sync_before_exchange`]), so a power loss
/// cannot keep the exchange and drop the move.
///
/// On a filesystem without `RENAME_EXCHANGE` a replacement falls back to a
/// plain rename right after the check, as irlume wrote before; the window
/// between the two remains there.
fn install(
    tmp: &mut PathBuf,
    path: &Path,
    before: TargetState,
    expected: Option<Expect<'_>>,
    carried: Option<(u32, u32, u32)>,
    ours: Option<(u64, u64)>,
    still: &dyn Fn() -> Result<(), String>,
) -> Result<(), WriteError> {
    use std::os::unix::fs::MetadataExt as _;
    let unsupported =
        |e: &std::io::Error| matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS));
    let Some(identity) = before else {
        let tmp: &Path = tmp;
        match renameat2_noreplace(tmp, path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(changed_while_writing(path).into());
            }
            Err(e) if unsupported(&e) => match std::fs::hard_link(tmp, path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(tmp);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(changed_while_writing(path).into());
                }
                Err(e) => return Err(format!("link into {}: {e}", path.display()).into()),
            },
            Err(e) => return Err(format!("rename into {}: {e}", path.display()).into()),
        }
        // Asked with irlume's file in place, so nothing the condition depends
        // on can change between the answer and the file appearing. A refusal
        // takes the new file away again.
        return match still() {
            Ok(()) => Ok(()),
            Err(why) => {
                take_back_created(path, ours)?;
                Err(why.into())
            }
        };
    };
    *tmp = move_aside_as(tmp, path, "exchange")
        .map_err(|e| format!("rename {} before the exchange: {e}", tmp.display()))?;
    sync_before_exchange(path)?;
    let tmp: &Path = tmp;
    match renameat2_exchange(tmp, path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(changed_while_writing(path).into());
        }
        // A checked replacement is one step with its check or not made at
        // all: a plain rename after the check replaces whatever another
        // writer put there in between. A write that expects nothing in
        // particular falls back to one, as irlume wrote before.
        Err(e) if unsupported(&e) && expected.is_some() => {
            return Err(format!(
                "{} is on a filesystem that cannot swap two files in one step \
                 (RENAME_EXCHANGE), so irlume cannot replace it without the chance of \
                 overwriting a change made at the same moment; not changed",
                path.display()
            )
            .into());
        }
        Err(e) if unsupported(&e) => {
            return std::fs::rename(tmp, path)
                .map_err(|e| format!("rename into {}: {e}", path.display()).into());
        }
        Err(e) => return Err(format!("rename into {}: {e}", path.display()).into()),
    }
    #[cfg(test)]
    if fires(&STOP_AFTER_EXCHANGE, path) {
        return Err("stopped after the exchange for the test".to_string().into());
    }
    // `tmp` now names what the path held at the instant of the exchange.
    let replaced_the_checked_file = std::fs::symlink_metadata(tmp).is_ok_and(|m| {
        m.file_type().is_file()
            && m.nlink() == 1
            && (m.dev(), m.ino()) == identity
            && carried.is_none_or(|want| mode_uid_gid(&m) == want)
    }) && expected
        .is_none_or(|want| want.held_by(std::fs::read(tmp).ok().as_deref()));
    if !replaced_the_checked_file {
        // Another writer's file came out: give it its name back.
        swap_back(tmp, path, ours)?;
        return Err(changed_while_writing(path).into());
    }
    // Asked with irlume's file in place, as for a creation. A refusal puts
    // the checked file, the same inode with its mode and owner, back.
    if let Err(why) = still() {
        swap_back(tmp, path, ours)?;
        return Err(why.into());
    }
    std::fs::remove_file(tmp).map_err(|e| WriteError::landed(format!("rm {}: {e}", tmp.display())))
}

/// Exchange the file at `tmp` (the one irlume's replaced, or another
/// writer's) back into `path` for irlume's own, which the caller's cleanup
/// then removes from `tmp`. `Ok` when that is what happened.
///
/// A second writer can replace irlume's file at `path` before this exchange.
/// It then puts the older file back and takes out the second writer's, the
/// newer, which goes back once more; the file that comes out is kept under a
/// private name of its own (see [`kept_aside`]).
fn swap_back(tmp: &Path, path: &Path, ours: Option<(u64, u64)>) -> Result<(), WriteError> {
    use std::os::unix::fs::MetadataExt as _;
    #[cfg(test)]
    second_interloper_for_test(path);
    if let Err(e) = renameat2_exchange(tmp, path) {
        return Err(WriteError::landed(format!(
            "{} changed while irlume was writing it, and the file that was there could not \
             be put back ({e}); it is at {}",
            path.display(),
            kept_aside(tmp, path).display()
        )));
    }
    let came_out = std::fs::symlink_metadata(tmp).ok();
    if came_out.is_none_or(|m| Some((m.dev(), m.ino())) == ours) {
        let _ = fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")));
        return Ok(());
    }
    let _ = renameat2_exchange(tmp, path);
    Err(format!(
        "{} changed twice while irlume was writing it, so it was left alone; a file another \
         writer put there meanwhile is at {}",
        path.display(),
        kept_aside(tmp, path).display()
    )
    .into())
}

/// Remove the file irlume has just created at `path`, only while it is
/// irlume's (`ours`): it is moved aside and identified first, and a file
/// another writer put there instead goes back.
fn take_back_created(path: &Path, ours: Option<(u64, u64)>) -> Result<(), WriteError> {
    use std::os::unix::fs::MetadataExt as _;
    let aside = match move_aside(path) {
        Ok(aside) => aside,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(WriteError::landed(format!(
                "rename {} aside to take it back: {e}",
                path.display()
            )))
        }
    };
    if std::fs::symlink_metadata(&aside).is_ok_and(|m| Some((m.dev(), m.ino())) == ours) {
        std::fs::remove_file(&aside)
            .map_err(|e| WriteError::landed(format!("rm {}: {e}", aside.display())))?;
        let _ = fsync_dir(path.parent().unwrap_or_else(|| Path::new(".")));
        return Ok(());
    }
    match put_back(&aside, path) {
        Ok(()) => Err(changed_while_writing(path).into()),
        Err(e) => Err(format!(
            "{} changed while irlume was writing it, and could not be put back ({e}); the file \
             that was there is at {}",
            path.display(),
            aside.display()
        )
        .into()),
    }
}

/// Another writer's file, found under the exchange name `tmp` after a write
/// was refused, moved to a private name of its own next to `path`, which the
/// sweep of abandoned scratch files never takes either. Where it is now:
/// that name, or `tmp` if it could not be moved.
fn kept_aside(tmp: &Path, path: &Path) -> PathBuf {
    move_aside_as(tmp, path, "kept").unwrap_or_else(|_| tmp.to_path_buf())
}

// ---- SELinux (Fedora) --------------------------------------------------------
