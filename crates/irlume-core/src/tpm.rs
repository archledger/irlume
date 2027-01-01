// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! TPM 2.0 sealing of the unlock secret (not the template).
//!
//! We seal a secret (the user's login password, used to unlock the
//! GNOME-keyring / KWallet after a face login) into the TPM under a
//! measured-boot policy. The TPM releases it only while the machine boots in a
//! state the policy accepts; `irlumed` then asks for it only after a
//! successful live+match. This mirrors Windows Hello's TPM-bound credential
//! model and gives revocability: re-seal under a fresh secret to revoke.
//!
//! [`seal`] picks the strongest policy the machine supports (the tier ladder):
//! `PolicyAuthorizeNV` against a provisioned systemd-pcrlock NV index (Tier 2,
//! survives firmware / Secure Boot updates once the admin re-runs
//! `make-policy`), else a literal `PolicyPCR` over PCR 7 (Tier 3, the
//! universal fallback; a Secure Boot config change requires a re-arm, and the
//! daemon falls back to the typed password until then). A signed
//! `PolicyAuthorize` over systemd's PCR 11 signature (Tier 1) is no longer
//! sealed: PCR 11 is measured by the operating system itself, so it binds
//! less of the platform than PCR 7 or pcrlock. Tier 1 envelopes written by
//! earlier releases still unseal and move to a bound tier on their next
//! verified reseal.
//!
//! Every transient handle (SRK, loaded sealed object, trial/policy session) is
//! flushed on both success and error paths via the scope helpers below. TPMs
//! expose only a handful of session/transient-object slots, so leaking them
//! bricks the daemon after a few operations.

use crate::envelope::{ParentKey, PcrValue, PolicyKind, SealedEnvelope};
use crate::storage_key;
use irlume_common::{Error, Result};
use sha2::{Digest as _, Sha256};
use std::convert::TryFrom;
use std::str::FromStr;
use zeroize::Zeroizing;

use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::tss::{
    TPM2_HR_HMAC_SESSION, TPM2_HR_POLICY_SESSION, TPM2_HR_TRANSIENT, TPM2_PERSISTENT_FIRST,
    TPM2_PERSISTENT_LAST,
};
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType};
use tss_esapi::handles::{
    KeyHandle, NvIndexHandle, NvIndexTpmHandle, ObjectHandle, PersistentTpmHandle, SessionHandle,
    TpmHandle,
};
use tss_esapi::interface_types::algorithm::{
    HashingAlgorithm, PublicAlgorithm, RsaSchemeAlgorithm,
};
use tss_esapi::interface_types::dynamic_handles::Persistent;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth, Provision};
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Auth, CapabilityData, Digest, DigestList, HandleList, KeyedHashScheme, Nonce, PcrSelectionList,
    PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder, PublicKeyRsa,
    PublicKeyedHashParameters, PublicRsaParameters, RsaExponent, RsaScheme, RsaSignature,
    SensitiveData, Signature, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::tss2_esys::ESYS_TR;
use tss_esapi::{Context, TctiNameConf};

/// The raw TPM character device, tried first. The kernel resource manager
/// (`/dev/tpmrm0`) saves and flushes every session and transient object after
/// EVERY command so that spaces can share the chip; on AMD firmware TPMs each
/// of those context round trips costs 40–90 ms, which turned a Tier-1 unseal
/// of ~80 ms of TPM work into ~1.5 s (#797, ADR-0026). The raw device runs the
/// same commands with no juggling. It is exclusive-open, so anything else on
/// it (a userspace resource manager, another irlume process mid-unseal) makes
/// the open fail with EBUSY, and we fall back to the manager for that call.
const TCTI_RAW_DEVICE: &str = "device:/dev/tpm0";
/// The kernel resource manager: the fallback, and what `IRLUME_TCTI` should
/// name to pin the previous behaviour.
const TCTI_RESOURCE_MANAGER: &str = "device:/dev/tpmrm0";

/// TPM2_PolicyAuthorize command code (big-endian), folded into the authorized
/// policy digest per the TPM2 spec.
#[cfg(test)]
const TPM_CC_POLICY_AUTHORIZE: [u8; 4] = [0x00, 0x00, 0x01, 0x6A];

/// PCRs the secret is bound to by default: PCR 7 = UEFI Secure Boot policy.
/// Stable across kernel updates; moves only on Secure Boot key / dbx changes.
/// Override with `IRLUME_PCRS` (comma-separated, e.g. "7" or "0,7").
const DEFAULT_PCRS: &[u32] = &[7];

/// Owner-hierarchy persistent handle where irlume caches its SRK. In the owner
/// persistent range (0x81000000–0x817FFFFF), deliberately distinct from the
/// conventional 0x81000001 SRK and from linhello's 0x81010001, so we never
/// collide with another stack's storage key. Override with `IRLUME_SRK_HANDLE`
/// (hex) if needed.
const PERSISTENT_SRK_HANDLE: u32 = 0x8101_0002;

/// The persistent handles Owner Authorization may assign (Part 1 34.3);
/// 0x81800000 to 0x81FFFFFF need Platform Authorization.
pub(crate) const OWNER_PERSISTENT: std::ops::RangeInclusive<u32> = 0x8100_0000..=0x817F_FFFF;

/// The start of the `unique` of irlume's DA-exempt storage key template
/// ([`da_exempt_srk_template`]), zero-padded to [`RSA_2048_MODULUS_BYTES`].
/// Never change it: it decides which key the template derives.
const DA_EXEMPT_SRK_LABEL: &[u8] = b"irlume ADR-0034 storage key";

/// The size of an RSA-2048 modulus, which the TPM writes into `unique`.
const RSA_2048_MODULUS_BYTES: usize = 256;

/// Handles asked for per GetCapability page: as many as one capability
/// buffer of the TSS's size holds. A TPM may return fewer and set moreData.
const HANDLES_PER_PAGE: u32 = HandleList::MAX_SIZE as u32;

fn tpm_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Tpm(e.to_string())
}

/// One TPM conversation's context. Derefs to the ESAPI [`Context`]; on the raw
/// device it also carries the conversation marker (see [`RawConversation`]),
/// which is removed when the context is dropped on any normal exit.
pub(crate) struct TpmContext {
    // Declared BEFORE `ctx` so Rust's field drop order unlinks the crash
    // marker while `/dev/tpm0` is still held open exclusively, preventing a
    // concurrent opener from racing on the marker file.
    _conversation: Option<RawConversation>,
    ctx: Context,
    // Counts this context in `OPEN_CONTEXTS` while it lives (#1320). Last, so
    // the count falls after the marker and transport are gone.
    #[cfg(test)]
    _counted: CountedContext,
}

impl std::ops::Deref for TpmContext {
    type Target = Context;
    fn deref(&self) -> &Context {
        &self.ctx
    }
}

impl std::ops::DerefMut for TpmContext {
    fn deref_mut(&mut self) -> &mut Context {
        &mut self.ctx
    }
}

#[cfg(test)]
thread_local! {
    /// `(live, peak, total)`: the TPM contexts this thread holds now, the most
    /// it held at once, and the total opened since a test last reset it. An
    /// unseal whose diagnosis opened a second context beside its own (#1320)
    /// peaks at two. Per thread, and only contexts built by `open_context_from`:
    /// one opened on another thread, or with `Context::new` directly, is not
    /// counted.
    static OPEN_CONTEXTS: std::cell::Cell<(usize, usize, usize)> =
        const { std::cell::Cell::new((0, 0, 0)) };
}

/// One live `TpmContext`, counted in `OPEN_CONTEXTS`.
#[cfg(test)]
struct CountedContext;

#[cfg(test)]
impl CountedContext {
    fn new() -> Self {
        let _ = OPEN_CONTEXTS.try_with(|open| {
            let (live, peak, total) = open.get();
            open.set((live + 1, peak.max(live + 1), total + 1));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for CountedContext {
    fn drop(&mut self) {
        let _ = OPEN_CONTEXTS.try_with(|open| {
            let (live, peak, total) = open.get();
            open.set((live.saturating_sub(1), peak, total));
        });
    }
}

pub(crate) fn open_context() -> Result<TpmContext> {
    open_context_through(std::env::var("IRLUME_TCTI").ok().as_deref())
}

/// [`open_context`] through `tcti`, a value `IRLUME_TCTI` could hold, or the
/// default transports for `None`. An explicit transport that cannot be
/// opened (unreachable, or a name the TSS rejects) fails with an error that
/// names the variable, so the cause is plain, and never its value (#1458).
fn open_context_through(tcti: Option<&str>) -> Result<TpmContext> {
    let opened = open_context_from(tcti, |tcti| {
        let conf = TctiNameConf::from_str(tcti).map_err(tpm_err)?;
        Context::new(conf).map_err(tpm_err)
    });
    match (opened, tcti) {
        (Err(error), Some(_)) => Err(explicit_transport_error(&error)),
        (opened, _) => opened,
    }
}

/// The error for an explicit transport that could not be opened: names the
/// variable and the TSS's own reason, not the transport it holds.
fn explicit_transport_error(error: &Error) -> Error {
    let reason = match error {
        Error::Tpm(reason) => reason.clone(),
        other => other.to_string(),
    };
    Error::Tpm(format!(
        "the TPM could not be opened through the explicit transport IRLUME_TCTI: {reason}"
    ))
}

/// Transport order for one TPM conversation. An explicit `IRLUME_TCTI` is
/// obeyed alone (tests, swtpm, a pinned manager); otherwise the raw device is
/// tried and the resource manager is the fallback.
fn tcti_candidates(explicit: Option<&str>) -> Vec<&str> {
    match explicit {
        Some(tcti) => vec![tcti],
        None => vec![TCTI_RAW_DEVICE, TCTI_RESOURCE_MANAGER],
    }
}

/// Open the first transport in [`tcti_candidates`] that works. On the raw
/// device the conversation marker is consulted first: a marker left by a
/// predecessor that died mid-conversation triggers a sweep of that
/// predecessor's leaked handles (see [`RawConversation::begin`]); if the sweep
/// fails the context is dropped and the next transport is tried, so a raw
/// device that opens but misbehaves never strands a request.
fn open_context_from(
    explicit: Option<&str>,
    open: impl Fn(&str) -> Result<Context>,
) -> Result<TpmContext> {
    let candidates = tcti_candidates(explicit);
    let mut last = None;
    for (index, tcti) in candidates.iter().enumerate() {
        let attempt = open(tcti).and_then(|mut ctx| {
            let conversation = if *tcti == TCTI_RAW_DEVICE {
                RawConversation::begin(&mut ctx)?
            } else {
                None
            };
            Ok(TpmContext {
                _conversation: conversation,
                ctx,
                #[cfg(test)]
                _counted: CountedContext::new(),
            })
        });
        match attempt {
            Ok(ctx) => return Ok(ctx),
            Err(e) => {
                if index + 1 < candidates.len() {
                    note_fallback_once(tcti, &e);
                }
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| Error::Tpm("no TPM transport configured".into())))
}

/// Say once per process that the raw device was unavailable. EBUSY from a
/// concurrent opener is ordinary; a permanent denial is worth a line in the
/// journal because every later unseal then pays the manager's cost.
fn note_fallback_once(tcti: &str, error: &Error) {
    static NOTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    NOTED.get_or_init(|| {
        irlume_common::dlog!(
            "irlume: TPM transport {tcti} unavailable ({error}); using {TCTI_RESOURCE_MANAGER} \
             (slower on some firmware TPMs; set IRLUME_TCTI to pin a transport)"
        );
    });
}

/// The handle ranges a raw-device sweep looks at. The chip answers a
/// loaded-session query from the HMAC range with EVERY loaded session, policy
/// sessions included (observed on the AMD fTPM and the Intel PTTs); the
/// policy range is still asked so a chip that separates them is covered.
const SWEEP_RANGES: [u32; 3] = [
    TPM2_HR_TRANSIENT,
    TPM2_HR_HMAC_SESSION,
    TPM2_HR_POLICY_SESSION,
];

/// Every loaded handle in `range` as the chip reports it.
fn loaded_handles(ctx: &mut Context, range: u32) -> Result<Vec<TpmHandle>> {
    let (data, _more) = ctx
        .get_capability(CapabilityType::Handles, range, 0xff)
        .map_err(tpm_err)?;
    let CapabilityData::Handles(list) = data else {
        return Err(Error::Tpm(
            "TPM returned a non-handle capability for a handle query".into(),
        ));
    };
    Ok(list.into_inner())
}

/// Every loaded handle across [`SWEEP_RANGES`], as raw handle numbers, sorted
/// and deduplicated (the HMAC and policy queries can list the same session).
fn loaded_handle_numbers(ctx: &mut Context) -> Result<Vec<u32>> {
    let mut numbers = Vec::new();
    for range in SWEEP_RANGES {
        numbers.extend(loaded_handles(ctx, range)?.into_iter().map(u32::from));
    }
    numbers.sort_unstable();
    numbers.dedup();
    Ok(numbers)
}

const MARKER_FILENAME: &str = "tpm-raw-conversation";
const MARKER_FILENAME_C: &std::ffi::CStr = c"tpm-raw-conversation";
const MARKER_MAX_BYTES: usize = 64 * 1024;
static MARKER_TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The marker of one raw-device conversation. Handles loaded through
/// `/dev/tpm0` belong to the chip, not to a process: nothing frees them if the
/// loading process dies mid-conversation (the kernel reclaims only
/// resource-manager spaces), and a chip whose handful of slots is full refuses
/// every later `Load`. Nor do they carry an owner, so "flush whatever is
/// loaded" would also destroy the state of another raw client that keeps a
/// handle loaded between its own opens. The marker separates the two: at the
/// start of a conversation it records the handles ALREADY loaded (someone
/// else's, to be preserved) and is removed on any normal exit. A marker still
/// present at the next open means irlume died mid-conversation, and only the
/// handles that appeared after that record are irlume's leaks and get flushed.
///
/// The marker lives on tmpfs under the daemon's lock directory, so a reboot
/// (which also resets the chip) clears it. Where the directory is missing,
/// untrusted, or not writable the conversation runs without a marker and
/// without a sweep; the raw device is still used, and only the crash recovery
/// is lost.
struct RawConversation {
    dir_fd: std::os::fd::OwnedFd,
    marker_id: (libc::dev_t, libc::ino_t),
}

impl RawConversation {
    /// Recover from a predecessor's crash if its marker is present, then
    /// record this conversation's starting state. `None` when no verified
    /// marker directory is available: the raw device is used without recovery.
    fn begin(ctx: &mut Context) -> Result<Option<Self>> {
        let dir = marker_dir_path();
        let display_path = dir.join(MARKER_FILENAME);
        let dir_fd = match open_verified_marker_dir(&dir) {
            Ok(fd) => fd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                note_marker_unavailable_once(&display_path);
                return Ok(None);
            }
        };
        match read_verified_marker(&dir_fd) {
            Ok(Some(text)) => sweep_after_crash(ctx, &parse_marker(&text))?,
            Ok(None) => {}
            Err(_) => {
                note_marker_unavailable_once(&display_path);
                return Ok(None);
            }
        }
        let loaded = loaded_handle_numbers(ctx)?;
        let Ok(marker_id) = write_verified_marker(&dir_fd, format_marker(&loaded).as_bytes())
        else {
            note_marker_unavailable_once(&display_path);
            return Ok(None);
        };
        Ok(Some(Self { dir_fd, marker_id }))
    }
}

impl Drop for RawConversation {
    fn drop(&mut self) {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        // Every load in this module is paired with a flush on success and
        // error paths, so on a normal exit nothing of ours is left loaded and
        // the marker has served its purpose. A crash skips this, on purpose.
        // Verify `(st_dev, st_ino)` matches the marker we published before
        // unlinking so we never remove a replacement marker written later.
        // SAFETY: `self.dir_fd` is a verified open directory fd and
        // `MARKER_FILENAME_C` is a static NUL-terminated single filename.
        let raw = unsafe {
            libc::openat(
                self.dir_fd.as_raw_fd(),
                MARKER_FILENAME_C.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return;
        }
        // SAFETY: `raw` is a newly created descriptor owned exclusively here.
        let entry_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let Ok(st) = marker_fstat(entry_fd.as_raw_fd()) else {
            return;
        };
        drop(entry_fd);
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || (st.st_dev, st.st_ino) != self.marker_id
        {
            return;
        }
        // SAFETY: `self.dir_fd` is a verified open directory fd and
        // `MARKER_FILENAME_C` is a valid NUL-terminated single path component.
        unsafe {
            libc::unlinkat(self.dir_fd.as_raw_fd(), MARKER_FILENAME_C.as_ptr(), 0);
        }
    }
}

fn marker_fstat(fd: libc::c_int) -> std::io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` provides writable storage for `fstat` and is assumed
    // initialized only when `fstat` returns 0.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstat` returned 0 and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

fn marker_owner_trusted(st_uid: libc::uid_t, euid: libc::uid_t) -> bool {
    if euid == 0 {
        st_uid == 0
    } else {
        st_uid == 0 || st_uid == euid
    }
}

fn open_verified_marker_dir(dir: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Component;

    if !dir.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TPM marker directory path must be absolute",
        ));
    }
    let mut parts = Vec::new();
    for component in dir.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => parts.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TPM marker directory path must not contain parent traversals",
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TPM marker directory path must not be root",
        ));
    }

    // SAFETY: `geteuid` reads this process's own credentials and cannot fail.
    let euid = unsafe { libc::geteuid() };

    // SAFETY: `c"/"` is a static NUL-terminated path and `O_PATH` takes no mode.
    let raw_root = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_root < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_root` is a newly created descriptor owned exclusively here.
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };
    let root_st = marker_fstat(cur_fd.as_raw_fd())?;
    if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || root_st.st_uid != 0
        || (root_st.st_mode & 0o022) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "TPM marker root directory failed trust verification",
        ));
    }

    let last_idx = parts.len() - 1;
    for (idx, part) in parts.into_iter().enumerate() {
        let comp_c = CString::new(part.as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TPM marker directory path component contains a NUL byte",
            )
        })?;
        // SAFETY: `cur_fd` is an open directory fd and `comp_c` is a valid
        // NUL-terminated single path component (no slashes or `..`).
        let raw_next = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                comp_c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_next < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw_next` is a newly created descriptor owned exclusively here.
        let next_fd = unsafe { OwnedFd::from_raw_fd(raw_next) };
        let st = marker_fstat(next_fd.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "TPM marker path component is not a directory",
            ));
        }
        if !marker_owner_trusted(st.st_uid, euid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "TPM marker directory ancestry has an untrusted owner",
            ));
        }
        let writable = (st.st_mode & 0o022) != 0;
        let sticky = (st.st_mode & libc::S_ISVTX) != 0;
        if idx == last_idx {
            if writable {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "TPM marker directory is group- or world-writable",
                ));
            }
        } else if writable && !sticky {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "TPM marker ancestor directory is non-sticky group- or world-writable",
            ));
        }
        cur_fd = next_fd;
    }

    Ok(cur_fd)
}

fn read_verified_marker(dir_fd: &std::os::fd::OwnedFd) -> std::io::Result<Option<String>> {
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    // SAFETY: `dir_fd` is a verified open directory fd and `MARKER_FILENAME_C`
    // is a static NUL-terminated single filename.
    let raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            MARKER_FILENAME_C.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `raw` is a newly created descriptor owned exclusively here.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let st = marker_fstat(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TPM marker is not a regular file",
        ));
    }
    // SAFETY: `geteuid` reads this process's own credentials and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if !marker_owner_trusted(st.st_uid, euid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "TPM marker has an untrusted owner",
        ));
    }
    let mut bytes = Vec::new();
    file.take((MARKER_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MARKER_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TPM marker exceeds maximum allowed size",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 TPM marker")
    })?;
    Ok(Some(text))
}

fn write_verified_marker(
    dir_fd: &std::os::fd::OwnedFd,
    content: &[u8],
) -> std::io::Result<(libc::dev_t, libc::ino_t)> {
    use std::ffi::CString;
    use std::io::Write as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    const MAX_TEMP_ATTEMPTS: usize = 32;
    let mut opened = None;
    let mut last_err = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let seq = MARKER_TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_name = format!(".{MARKER_FILENAME}.tmp-{}-{seq}", std::process::id());
        let tmp_c = CString::new(tmp_name).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "temporary TPM marker filename contains NUL",
            )
        })?;
        // SAFETY: `dir_fd` is a verified open directory fd, `tmp_c` is a valid
        // NUL-terminated single filename, and `0o600` is passed as `mode_t`.
        let raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };
        if raw >= 0 {
            // SAFETY: `raw` is a newly created descriptor owned exclusively here.
            opened = Some((
                tmp_c,
                std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) }),
            ));
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            last_err = Some(err);
            continue;
        }
        return Err(err);
    }
    let (tmp_c, mut file) = match opened {
        Some(pair) => pair,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "exhausted temporary TPM marker filenames",
                )
            }));
        }
    };
    let unlink_temp = || {
        // SAFETY: `dir_fd` is open and `tmp_c` is a valid single filename.
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
    };
    // SAFETY: `file` holds a valid open file descriptor.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        let err = std::io::Error::last_os_error();
        drop(file);
        unlink_temp();
        return Err(err);
    }
    if let Err(err) = file.write_all(content) {
        drop(file);
        unlink_temp();
        return Err(err);
    }
    let st = match marker_fstat(file.as_raw_fd()) {
        Ok(st) => st,
        Err(err) => {
            drop(file);
            unlink_temp();
            return Err(err);
        }
    };
    drop(file);
    // SAFETY: `dir_fd` is open and both `tmp_c` and `MARKER_FILENAME_C` are
    // valid NUL-terminated single filenames inside it.
    if unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            tmp_c.as_ptr(),
            dir_fd.as_raw_fd(),
            MARKER_FILENAME_C.as_ptr(),
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        unlink_temp();
        return Err(err);
    }
    Ok((st.st_dev, st.st_ino))
}

/// Flush the handles a crashed predecessor left loaded: those loaded now that
/// were NOT already loaded when it began (`prior`). Individual flush results
/// are not decisive: ESYS reports "invalid handle state" for a reconstructed
/// policy session AFTER the chip has flushed it (observed on the AMD fTPM).
/// What decides is the chip's view afterwards: the sweep fails only if one of
/// the predecessor's handles is still loaded, and then this context is
/// abandoned for the fallback transport.
fn sweep_after_crash(ctx: &mut Context, prior: &[u32]) -> Result<()> {
    for range in SWEEP_RANGES {
        for handle in loaded_handles(ctx, range)? {
            if !handles_to_flush(&[u32::from(handle)], prior).is_empty() {
                // The same route `tpm2_flushcontext --transient/--loaded-session`
                // takes: resolve the chip handle to an ESYS resource, then flush.
                if let Ok(object) = ctx.tr_from_tpm_public(handle) {
                    let _ = ctx.flush_context(object);
                }
            }
        }
    }
    let remaining = handles_to_flush(&loaded_handle_numbers(ctx)?, prior);
    if remaining.is_empty() {
        Ok(())
    } else {
        Err(Error::Tpm(format!(
            "{} stale TPM handle(s) from an interrupted conversation could not be flushed",
            remaining.len()
        )))
    }
}

/// The handles a sweep may touch: loaded now and not in the recorded prior
/// set. Pure; the ownership rule of [`RawConversation`] in one place.
fn handles_to_flush(loaded: &[u32], prior: &[u32]) -> Vec<u32> {
    loaded
        .iter()
        .copied()
        .filter(|h| !prior.contains(h))
        .collect()
}

fn marker_dir_path() -> std::path::PathBuf {
    std::env::var_os("IRLUME_TPM_MARKER_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/run/lock/irlume"))
}

/// Marker file location: `IRLUME_TPM_MARKER_DIR` (tests, containers) or the
/// daemon's tmpfs lock directory. `None` when the directory does not exist or
/// fails ownership/mode verification.
#[cfg(test)]
fn marker_path() -> Option<std::path::PathBuf> {
    let dir = marker_dir_path();
    open_verified_marker_dir(&dir)
        .ok()
        .map(|_| dir.join(MARKER_FILENAME))
}

fn format_marker(handles: &[u32]) -> String {
    handles.iter().map(|h| format!("{h:#010x}\n")).collect()
}

/// Lenient: a line that is not a hex handle is ignored rather than aborting
/// recovery, since an unreadable marker must not strand the raw device.
fn parse_marker(text: &str) -> Vec<u32> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let hex = line.strip_prefix("0x").unwrap_or(line);
            u32::from_str_radix(hex, 16).ok()
        })
        .collect()
}

fn note_marker_unavailable_once(path: &std::path::Path) {
    static NOTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    NOTED.get_or_init(|| {
        irlume_common::dlog!(
            "irlume: cannot write the TPM conversation marker {}; raw-device crash recovery is off for this process",
            path.display()
        );
    });
}

pub use irlume_common::tpm_readiness::{
    roca_fingerprint, DerivedKey, FirmwareAdvisory, PcrBankReadiness, StorageKeyCheck, TpmIdentity,
    TpmLockout,
};

mod endorsement;
pub use endorsement::endorsement_report;

/// The ASCII text of TPM property words: printable characters only, runs of
/// padding spaces read as one.
fn property_text(words: &[u32]) -> String {
    words
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .filter(|b| b.is_ascii_graphic() || *b == b' ')
        .map(char::from)
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// All sections of a daemon `TpmReadiness` response, collected on one TPM
/// context and one envelope-directory scan.
pub struct ReadinessSnapshot {
    pub identity: Result<TpmIdentity>,
    pub pcr_bank: Result<PcrBankReadiness>,
    pub storage_key: Result<StorageKeyCheck>,
    pub lockout: Result<TpmLockout>,
    pub da_exempt_key: Result<irlume_common::tpm_readiness::DaExemptKey>,
    pub storage_keys: Result<Vec<irlume_common::tpm_readiness::StorageKeyEntry>>,
}

/// Read all TPM readiness sections for `irlume doctor` using a single TPM
/// context and a single envelope-directory scan.
pub fn readiness_snapshot() -> ReadinessSnapshot {
    let envelopes = storage_key::EnvelopeInventory::scan();
    let clone_err = |e: &Error| match e {
        Error::Tpm(msg) => Error::Tpm(msg.clone()),
        Error::Io(msg) => Error::Io(msg.clone()),
        Error::Policy(msg) => Error::Policy(msg.clone()),
        Error::Protocol(msg) => Error::Protocol(msg.clone()),
        other => Error::Tpm(other.to_string()),
    };
    let mut ctx = match open_context() {
        Ok(ctx) => ctx,
        Err(open_err) => {
            let (da_exempt_key, storage_keys) = match &envelopes {
                Ok(inv) => (
                    storage_key::report_on(Err(&open_err), inv),
                    storage_key::storage_keys_on(Err(&open_err), None, inv),
                ),
                Err(io_err) => (Err(clone_err(io_err)), Err(clone_err(io_err))),
            };
            return ReadinessSnapshot {
                identity: Err(clone_err(&open_err)),
                pcr_bank: Err(clone_err(&open_err)),
                storage_key: Err(clone_err(&open_err)),
                lockout: Err(clone_err(&open_err)),
                da_exempt_key,
                storage_keys,
            };
        }
    };
    let storage_key = storage_key_check_on(&mut ctx);
    let identity = tpm_identity_on(&mut ctx);
    let pcr_bank = pcr_bank_readiness_on(&mut ctx);
    let lockout = lockout_state_on(&mut ctx, envelopes.as_ref().ok());
    let (da_exempt_key, storage_keys) = match &envelopes {
        Ok(inv) => (
            storage_key::report_on(Ok(&mut ctx), inv),
            storage_key::storage_keys_on(Ok(&mut ctx), storage_key.as_ref().ok().cloned(), inv),
        ),
        Err(io_err) => (Err(clone_err(io_err)), Err(clone_err(io_err))),
    };
    ReadinessSnapshot {
        identity,
        pcr_bank,
        storage_key,
        lockout,
        da_exempt_key,
        storage_keys,
    }
}

fn tpm_identity_on(ctx: &mut Context) -> Result<TpmIdentity> {
    let mut property = |tag| ctx.get_tpm_property(tag).map_err(tpm_err);
    identity_from(
        property(PropertyTag::Manufacturer)?,
        [
            property(PropertyTag::VendorString1)?,
            property(PropertyTag::VendorString2)?,
            property(PropertyTag::VendorString3)?,
            property(PropertyTag::VendorString4)?,
        ],
        property(PropertyTag::FirmwareVersion1)?,
    )
}

/// Read this TPM's dictionary-attack lockout state (ADR-0034 §4):
/// `TPM_PT_PERMANENT` and the four lockout properties, in one `GetCapability`
/// command, which needs no authorization. Creates and changes nothing, and
/// works while the TPM is in lockout.
///
/// # Errors
///
/// [`Error::Tpm`] when the TPM cannot be opened or read, or leaves out one of
/// the properties, which every TPM 2.0 reports.
#[cfg(test)]
pub(crate) fn lockout_state() -> Result<TpmLockout> {
    let mut ctx = open_context()?;
    let envelopes = storage_key::EnvelopeInventory::scan().ok();
    lockout_state_on(&mut ctx, envelopes.as_ref())
}

fn lockout_state_on(
    ctx: &mut Context,
    envelopes: Option<&storage_key::EnvelopeInventory>,
) -> Result<TpmLockout> {
    // One command from TPM_PT_PERMANENT (0x200) through
    // TPM_PT_LOCKOUT_RECOVERY (0x211), so the lockout bit and the counter
    // are one reading: separate reads (tss-esapi's `get_tpm_property` asks
    // for four properties at a time) could straddle a failure or a recovery
    // and disagree. Calling `get_capability` directly also bypasses
    // `get_tpm_property`'s per-context cache.
    let first = u32::from(PropertyTag::Permanent);
    let last = u32::from(PropertyTag::LockoutRecovery);
    let (data, _more) = ctx
        .get_capability(CapabilityType::TpmProperties, first, last - first + 1)
        .map_err(tpm_err)?;
    let CapabilityData::TpmProperties(list) = data else {
        return Err(Error::Tpm(
            "TPM returned a non-property capability for a property query".into(),
        ));
    };
    let value = |tag| list.find(tag).map(|property| property.value());
    lockout_from(
        [
            value(PropertyTag::Permanent),
            value(PropertyTag::LockoutCounter),
            value(PropertyTag::MaxAuthFail),
            value(PropertyTag::LockoutInterval),
            value(PropertyTag::LockoutRecovery),
        ],
        lockout_spares_irlume(ctx, envelopes),
    )
}

/// Whether a TPM lockout blocks none of irlume's envelopes: the DA-exempt key
/// irlumed recorded is at its handle with its name and shape, and every
/// envelope records it as its parent, or the weak DA-exempt key it
/// superseded while that key is still at its handle with its name and shape
/// (it is DA-exempt too), so new seals and every unseal go through a key a
/// lockout does not block. An envelope store that cannot be read, or a TPM
/// read that fails, answers no, which keeps doctor's lockout warning.
fn lockout_spares_irlume(
    ctx: &mut Context,
    envelopes: Option<&storage_key::EnvelopeInventory>,
) -> bool {
    let Some(envelopes) = envelopes else {
        return false;
    };
    let Some((handle, name)) = storage_key::recorded_key() else {
        return false;
    };
    if !da_exempt_key_at(ctx, handle, &name, true).is_ok_and(|key| key.is_some()) {
        return false;
    }
    let mut names = vec![storage_key::hex(&name)];
    for (superseded, superseded_name) in storage_key::superseded_keys() {
        let present = irlume_common::decode_hex(&superseded_name).is_some_and(|raw| {
            da_exempt_key_at(ctx, superseded, &raw, true).is_ok_and(|key| key.is_some())
        });
        if present {
            names.push(superseded_name);
        }
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    envelopes.every_envelope_on(&names)
}

/// A [`TpmLockout`] from the properties `GetCapability` returned, in the
/// order `TPM_PT_PERMANENT`, `TPM_PT_LOCKOUT_COUNTER`, `TPM_PT_MAX_AUTH_FAIL`,
/// `TPM_PT_LOCKOUT_INTERVAL`, `TPM_PT_LOCKOUT_RECOVERY`. Every one is
/// required. `storage_key_no_da` is whether a lockout blocks none of
/// irlume's envelopes ([`lockout_spares_irlume`]).
fn lockout_from(properties: [Option<u32>; 5], storage_key_no_da: bool) -> Result<TpmLockout> {
    const NAMES: [&str; 5] = [
        "permanent attributes",
        "lockout counter",
        "maximum authorization failures",
        "lockout interval",
        "lockout recovery time",
    ];
    let mut values = [0u32; 5];
    for (slot, (value, name)) in values.iter_mut().zip(properties.into_iter().zip(NAMES)) {
        *slot = value.ok_or_else(|| Error::Tpm(format!("the TPM did not report its {name}")))?;
    }
    let [permanent, failed_tries, max_tries, recovery_time, lockout_recovery] = values;
    Ok(TpmLockout::from_properties(
        permanent,
        failed_tries,
        max_tries,
        recovery_time,
        lockout_recovery,
        storage_key_no_da,
    ))
}

/// A [`TpmIdentity`] from the properties `GetCapability` returned. The
/// manufacturer and firmware version are required; a TPM that leaves one out
/// (failure mode, a nonconforming part) is not identified. The vendor string
/// words are optional.
fn identity_from(
    manufacturer: Option<u32>,
    vendor: [Option<u32>; 4],
    version: Option<u32>,
) -> Result<TpmIdentity> {
    let required = |value: Option<u32>, what: &str| {
        value.ok_or_else(|| Error::Tpm(format!("the TPM did not report its {what}")))
    };
    let manufacturer = property_text(&[required(manufacturer, "manufacturer")?]);
    let version = required(version, "firmware version")?;
    Ok(TpmIdentity {
        manufacturer,
        vendor: property_text(&vendor.map(Option::unwrap_or_default)),
        firmware: ((version >> 16) as u16, version as u16),
    })
}

/// The readiness of `values`, the SHA-256 reading of the policy PCRs.
fn classify_pcr_bank(values: &[PcrValue]) -> PcrBankReadiness {
    let missing: Vec<u32> = values
        .iter()
        .filter(|v| v.value.len() != 32)
        .map(|v| v.pcr)
        .collect();
    if !missing.is_empty() {
        return PcrBankReadiness::Missing(missing);
    }
    let unextended: Vec<u32> = values
        .iter()
        .filter(|v| {
            crate::envelope::binds_firmware_state(&[v.pcr]) && v.value.iter().all(|&b| b == 0)
        })
        .map(|v| v.pcr)
        .collect();
    if unextended.is_empty() {
        PcrBankReadiness::Ready(values.iter().map(|v| v.pcr).collect())
    } else {
        PcrBankReadiness::Unextended(unextended)
    }
}

/// Check irlume's persistent storage key for the ROCA fingerprint. Reads the
/// public area of the key at irlume's handle and creates or changes nothing. A
/// handle that is empty, or holds another stack's key, is
/// [`StorageKeyCheck::Absent`]: irlume then derives a transient key each time,
/// from the same template, so the firmware version decides.
#[cfg(test)]
pub(crate) fn storage_key_check() -> Result<StorageKeyCheck> {
    let mut ctx = open_context()?;
    storage_key_check_on(&mut ctx)
}

fn storage_key_check_on(ctx: &mut Context) -> Result<StorageKeyCheck> {
    let handle = persistent_srk_raw();
    let Some((_, public, _)) = read_persistent_public(ctx, handle)? else {
        return Ok(StorageKeyCheck::Absent);
    };
    if !is_irlume_srk(&public)? {
        return Ok(StorageKeyCheck::Absent);
    }
    let roca = matches!(&public, Public::Rsa { unique, .. } if roca_fingerprint(unique.value()));
    roca_verdict(roca, handle, || derived_srk(ctx, &public))
}

/// The ROCA check of a DA-exempt key at `handle` whose TPM name the record
/// keeps as `name` (ADR-0034, Phase 3 amendment, #1073 item 2): the recorded
/// key, or one it superseded. [`StorageKeyCheck::Absent`] when the handle is
/// free or holds another key. Nothing is derived, so doctor's request stays
/// within its client's budget on a slow TPM: whether today's derivation is
/// weak too is irlumed's start's to find, and its record says so. A weak key
/// reports no comparison (`derived: None`).
pub(crate) fn da_exempt_key_check_on(
    ctx: &mut Context,
    handle: u32,
    name: &[u8],
) -> Result<StorageKeyCheck> {
    if !OWNER_PERSISTENT.contains(&handle) {
        return Ok(StorageKeyCheck::Absent);
    }
    let Some((_, public, found)) = read_persistent_public(ctx, handle)? else {
        return Ok(StorageKeyCheck::Absent);
    };
    if found.as_slice() != name {
        return Ok(StorageKeyCheck::Absent);
    }
    if !weak_key(&public, name) {
        return Ok(StorageKeyCheck::Clean);
    }
    Ok(StorageKeyCheck::RocaFingerprint {
        handle,
        derived: None,
    })
}

/// The storage-key verdict. Only a key with the ROCA fingerprint, which doctor
/// then advises evicting, is compared with the key irlume's template derives,
/// since deriving it takes seconds on slow TPMs. A comparison that fails (an
/// owner-hierarchy password, say) leaves the fingerprint reported, with
/// `derived` unknown.
fn roca_verdict(
    roca: bool,
    handle: u32,
    derived: impl FnOnce() -> Result<DerivedKey>,
) -> Result<StorageKeyCheck> {
    if !roca {
        return Ok(StorageKeyCheck::Clean);
    }
    Ok(StorageKeyCheck::RocaFingerprint {
        handle,
        derived: derived().ok(),
    })
}

/// Compare `persisted` with the key irlume's [`srk_template`] derives under
/// the owner hierarchy today. The same template, seed and firmware always give
/// the same modulus, so a key with irlume's template and another modulus was
/// placed by another tool or derived before a firmware update changed the key
/// generation. Derives a transient primary to compare and flushes it.
fn derived_srk(ctx: &mut Context, persisted: &Public) -> Result<DerivedKey> {
    let derived = derive_public(ctx, srk_template()?)?;
    Ok(compare_moduli(persisted, &derived))
}

/// The public area of the key `template` derives under the owner hierarchy
/// today. Derives a transient primary, keeps the returned public area, and
/// flushes the handle without an extra `TPM2_ReadPublic`.
fn derive_public(ctx: &mut Context, template: Public) -> Result<Public> {
    let (transient, public) = create_storage_key(ctx, template)?;
    let _ = ctx.flush_context(transient.into());
    Ok(public)
}

/// [`DerivedKey::compare`] of two keys' moduli; a non-RSA key is
/// [`DerivedKey::Other`].
fn compare_moduli(persisted: &Public, derived: &Public) -> DerivedKey {
    match (rsa_modulus(persisted), rsa_modulus(derived)) {
        (Some(persisted), Some(derived)) => DerivedKey::compare(persisted, derived),
        _ => DerivedKey::Other,
    }
}

/// Whether `persisted` is the key irlume's [`srk_template`] derives today
/// ([`derived_srk`]).
fn derives_from_srk_template(ctx: &mut Context, persisted: &Public) -> Result<bool> {
    Ok(derived_srk(ctx, persisted)? == DerivedKey::Same)
}

/// Read the policy PCRs ([`policy_pcrs`]) from the SHA-256 bank and say
/// whether a literal seal over them can bind the boot state.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn pcr_bank_readiness() -> Result<PcrBankReadiness> {
    let mut ctx = open_context()?;
    pcr_bank_readiness_on(&mut ctx)
}

fn pcr_bank_readiness_on(ctx: &mut Context) -> Result<PcrBankReadiness> {
    Ok(classify_pcr_bank(&read_pcr_values(ctx, &policy_pcrs())?))
}

/// The PCRs to bind to: `IRLUME_PCRS` (comma-separated) or `DEFAULT_PCRS`.
pub fn policy_pcrs() -> Vec<u32> {
    std::env::var("IRLUME_PCRS")
        .ok()
        .map(|s| parse_pcrs(&s))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_PCRS.to_vec())
}

/// The PCRs a comma-separated list names, each once, in the order first
/// given: a PCR named twice binds nothing more, and every copy would be
/// stored in the envelope.
fn parse_pcrs(list: &str) -> Vec<u32> {
    let mut pcrs = Vec::new();
    for pcr in list.split(',').filter_map(|p| p.trim().parse::<u32>().ok()) {
        if !pcrs.contains(&pcr) {
            pcrs.push(pcr);
        }
    }
    pcrs
}

fn pcr_selection(pcrs: &[u32]) -> Result<PcrSelectionList> {
    let slots: Vec<PcrSlot> = pcrs.iter().map(|&p| pcr_slot(p)).collect::<Result<_>>()?;
    PcrSelectionListBuilder::new()
        .with_selection(HashingAlgorithm::Sha256, &slots)
        .build()
        .map_err(tpm_err)
}

// PCRs 17-22 (DRTM / locality-restricted PCRs) are intentionally unsupported
// for sealing policies: nothing in the boot chains irlume binds to extends
// them, so a seal over them would add no protection.
fn pcr_slot(index: u32) -> Result<PcrSlot> {
    Ok(match index {
        0 => PcrSlot::Slot0,
        1 => PcrSlot::Slot1,
        2 => PcrSlot::Slot2,
        3 => PcrSlot::Slot3,
        4 => PcrSlot::Slot4,
        5 => PcrSlot::Slot5,
        6 => PcrSlot::Slot6,
        7 => PcrSlot::Slot7,
        8 => PcrSlot::Slot8,
        9 => PcrSlot::Slot9,
        10 => PcrSlot::Slot10,
        11 => PcrSlot::Slot11,
        12 => PcrSlot::Slot12,
        13 => PcrSlot::Slot13,
        14 => PcrSlot::Slot14,
        15 => PcrSlot::Slot15,
        16 => PcrSlot::Slot16,
        23 => PcrSlot::Slot23,
        other => return Err(Error::Tpm(format!("unsupported PCR {other}"))),
    })
}

/// The template of the storage key every irlume envelope so far is sealed
/// under. It lacks noDA, so a TPM in dictionary-attack lockout refuses to
/// load children under it (ADR-0034, "A gap found while checking").
fn srk_template() -> Result<Public> {
    storage_key_template(false, PublicKeyRsa::default())
}

/// The DA-exempt storage key template of ADR-0034 §3.1: [`srk_template`] with
/// noDA set and [`da_exempt_srk_unique`] in `unique`. Without the label it
/// would be the TCG shared storage key template (Provisioning Guidance
/// 7.5.1) that systemd and other stacks derive and persist, and CreatePrimary
/// derives the same key from the same template, so a key matching it would
/// not have to be irlume's (the section's 2026-10-15 amendment).
fn da_exempt_srk_template() -> Result<Public> {
    storage_key_template(true, da_exempt_srk_unique()?)
}

/// [`DA_EXEMPT_SRK_LABEL`] followed by zero bytes to the size of an RSA-2048
/// modulus, as the EK Credential Profile pads its nonce for template L-1.
/// Part 1 24.2.7 lets a caller place any value in `unique` that is structured
/// like the one the TPM writes there.
fn da_exempt_srk_unique() -> Result<PublicKeyRsa> {
    let mut unique = vec![0u8; RSA_2048_MODULUS_BYTES];
    unique[..DA_EXEMPT_SRK_LABEL.len()].copy_from_slice(DA_EXEMPT_SRK_LABEL);
    PublicKeyRsa::try_from(unique).map_err(tpm_err)
}

/// An RSA-2048 storage key template with the TCG storage key attributes,
/// noDA as `no_da` says, and `unique`, which CreatePrimary hashes into the
/// key's derivation with the rest of the template.
fn storage_key_template(no_da: bool, unique: PublicKeyRsa) -> Result<Public> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(no_da)
        .with_restricted(true)
        .with_decrypt(true)
        .build()
        .map_err(tpm_err)?;

    let params = PublicRsaParameters::new(
        SymmetricDefinitionObject::AES_128_CFB,
        RsaScheme::create(RsaSchemeAlgorithm::Null, None).map_err(tpm_err)?,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    );

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_rsa_parameters(params)
        .with_rsa_unique_identifier(unique)
        .build()
        .map_err(tpm_err)
}

/// How many times [`read_pcr_values`] starts over when a PCR moved between the
/// `PCR_Read`s of one snapshot.
const PCR_SNAPSHOT_ATTEMPTS: usize = 3;

/// Read the SHA-256 values for `pcrs` as one snapshot and return them in the
/// same order, stashed in the envelope so an unseal failure can point at the
/// PCR that shifted. A literal seal's policy commits to them together, so a
/// mixture of values the TPM never held at once would never unseal.
///
/// One `PCR_Read` answers up to eight PCRs atomically, which covers every
/// selection irlume seals to by default. A TPM that answers part of the
/// selection is asked for the rest, and the answers count as one snapshot only
/// while its PCR update counter stays the same; otherwise the read starts
/// over. A PCR the TPM returns no value for (an unallocated bank) gets an
/// empty value, which [`literal_auth_policy`] refuses.
fn read_pcr_values(ctx: &mut Context, pcrs: &[u32]) -> Result<Vec<PcrValue>> {
    if pcrs.is_empty() {
        return Ok(Vec::new());
    }
    let wanted = pcr_selection(pcrs)?;
    for _ in 0..PCR_SNAPSHOT_ATTEMPTS {
        if let Some(read) = read_pcr_snapshot(ctx, wanted.clone())? {
            return Ok(pcrs
                .iter()
                .map(|&pcr| PcrValue {
                    pcr,
                    value: read
                        .iter()
                        .find(|v| v.pcr == pcr)
                        .map(|v| v.value.clone())
                        .unwrap_or_default(),
                })
                .collect());
        }
    }
    Err(Error::Tpm(format!(
        "PCRs {pcrs:?} kept changing while they were read; try again"
    )))
}

/// One snapshot of `remaining`, or `None` when the PCR update counter moved
/// between two of its `PCR_Read`s.
fn read_pcr_snapshot(
    ctx: &mut Context,
    mut remaining: PcrSelectionList,
) -> Result<Option<Vec<PcrValue>>> {
    let mut read = Vec::new();
    let mut counter = None;
    while !remaining.is_empty() {
        let (update_counter, answered, digests) =
            ctx.pcr_read(remaining.clone()).map_err(tpm_err)?;
        if counter.is_some_and(|c| c != update_counter) {
            return Ok(None);
        }
        counter = Some(update_counter);
        let slots: Vec<u32> = answered
            .get_selections()
            .iter()
            .filter(|s| s.hashing_algorithm() == HashingAlgorithm::Sha256)
            .flat_map(|s| s.selected())
            .map(|slot| u32::from(slot).trailing_zeros())
            .collect();
        if slots.is_empty() {
            // Nothing more comes back for the rest of the selection.
            break;
        }
        if slots.len() != digests.value().len() {
            return Err(Error::Tpm(format!(
                "PCR_Read answered {} PCRs with {} digests",
                slots.len(),
                digests.value().len()
            )));
        }
        read.extend(
            slots
                .into_iter()
                .zip(digests.value())
                .map(|(pcr, digest)| PcrValue {
                    pcr,
                    value: digest.value().to_vec(),
                }),
        );
        remaining.subtract(&answered).map_err(tpm_err)?;
    }
    Ok(Some(read))
}

/// Run `body` with an auth session of `kind`; flush the session on the way out
/// regardless of whether `body` succeeded.
fn with_session<T>(
    ctx: &mut Context,
    salt: Option<KeyHandle>,
    kind: SessionType,
    body: impl FnOnce(&mut Context, AuthSession) -> Result<T>,
) -> Result<T> {
    // `salt` is load-bearing, not decoration. ESYS parameter encryption derives
    // its key from the session key, and an UNSALTED, UNBOUND session has an
    // EMPTY session key: the TPM then returns the response parameter in the
    // clear while ESYS still "decrypts" it, so `unseal` hands back plausible
    // garbage instead of the sealed secret. The sealed object is fine; only the
    // response is mangled, which is why a tpm2-tools unseal of the very same
    // object succeeds. Salting against the SRK gives both sides the same key,
    // so the secret is genuinely protected on the bus AND comes back intact.
    // Trial sessions pass `None`: they carry no secret, and turning encryption
    // off there keeps them correct without a salt.
    let session = ctx
        .start_auth_session(
            salt,
            None,
            None,
            kind,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(tpm_err)?
        .ok_or_else(|| Error::Tpm("start_auth_session returned None".into()))?;
    let encrypted = salt.is_some();
    let (attrs, mask) = SessionAttributesBuilder::new()
        .with_decrypt(encrypted)
        .with_encrypt(encrypted)
        .build();
    if let Err(e) = ctx.tr_sess_set_attributes(session, attrs, mask) {
        let _ = ctx.flush_context(SessionHandle::from(session).into());
        return Err(tpm_err(e));
    }
    let result = body(ctx, session);
    ctx.clear_sessions();
    let _ = ctx.flush_context(SessionHandle::from(session).into());
    result
}

/// The `authPolicy` a literal `PolicyPCR` seal commits to, computed from
/// `values`, the PCR values just read from this TPM.
///
/// Not a trial session: TCG Part 3 §23.7 lets a trial `PolicyPCR` with an
/// empty `pcrDigest` use the current PCRs (preferred) or refuse, and the
/// STMicroelectronics TPM in a ThinkPad T480 does neither: it hashes the empty
/// digest in, giving a policy no unseal session can satisfy (#1067). systemd
/// computes this value the same way, and the pcrlock tier already did (#248).
/// The composite is over the values in ascending PCR order, each PCR once, as
/// the TPM computes it. A PCR without a SHA-256 value refuses the seal, since
/// the TPM would drop it from the policy and the seal would not bind it.
fn literal_auth_policy(values: &[PcrValue]) -> Result<Digest> {
    let mut ordered = values
        .iter()
        .map(|v| {
            <[u8; 32]>::try_from(v.value.as_slice())
                .map(|value| (v.pcr, value))
                .map_err(|_| {
                    Error::Tpm(format!(
                        "PCR {} has no SHA-256 value on this TPM; refusing to seal to it",
                        v.pcr
                    ))
                })
        })
        .collect::<Result<Vec<_>>>()?;
    let zero = Digest::try_from(vec![0u8; 32]).map_err(tpm_err)?;
    if ordered.is_empty() {
        return Ok(zero);
    }
    ordered.sort_unstable_by_key(|&(pcr, _)| pcr);
    ordered.dedup_by_key(|&mut (pcr, _)| pcr);
    let pcrs: Vec<u32> = ordered.iter().map(|&(pcr, _)| pcr).collect();
    let values: Vec<[u8; 32]> = ordered.iter().map(|&(_, value)| value).collect();
    policy_pcr_digest(&zero, &pcrs, &pcr_composite_digest(&values)?)
}

fn sealed_template(policy_digest: Digest) -> Result<Public> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_no_da(true)
        .build()
        .map_err(tpm_err)?;

    let params = PublicKeyedHashParameters::new(KeyedHashScheme::Null);

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_auth_policy(policy_digest)
        .with_keyed_hash_parameters(params)
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(tpm_err)
}

fn create_srk(ctx: &mut Context) -> Result<KeyHandle> {
    #[cfg(test)]
    ORIGINAL_DERIVATIONS.with(|count| count.set(count.get() + 1));
    create_storage_key(ctx, srk_template()?).map(|(handle, _)| handle)
}

#[cfg(test)]
thread_local! {
    /// How many times this thread derived the original storage key, so a
    /// test can tell a call that derives it from one that does not.
    static ORIGINAL_DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Derive the primary key `template` describes under the owner hierarchy, as
/// a transient object, with an empty owner authorization, returning both its
/// handle and the public area `TPM2_CreatePrimary` already sent back.
fn create_storage_key(ctx: &mut Context, template: Public) -> Result<(KeyHandle, Public)> {
    let primary = ctx
        .execute_with_nullauth_session(|ctx| {
            ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
        })
        .map_err(tpm_err)?;
    Ok((primary.key_handle, primary.out_public))
}

/// irlume's persistent SRK handle: `IRLUME_SRK_HANDLE` (hex) or
/// [`PERSISTENT_SRK_HANDLE`].
pub(crate) fn persistent_srk_raw() -> u32 {
    srk_handle_for(std::env::var("IRLUME_SRK_HANDLE").ok().as_deref())
}

/// The original storage key's handle for an `IRLUME_SRK_HANDLE` value, read
/// as irlumed reads its own: hex, with or without `0x`, and
/// 0x81010002 for no value or one that does not parse.
#[must_use]
pub fn srk_handle_for(value: Option<&str>) -> u32 {
    value
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(PERSISTENT_SRK_HANDLE)
}

fn persistent_srk_handle() -> Result<PersistentTpmHandle> {
    PersistentTpmHandle::new(persistent_srk_raw()).map_err(tpm_err)
}

/// Where irlume's DA-exempt storage key goes (ADR-0034 §3.2), from
/// `IRLUME_SRK_HANDLE`.
pub(crate) fn da_exempt_key_plan() -> std::result::Result<storage_key::Plan, String> {
    da_exempt_key_plan_for(std::env::var("IRLUME_SRK_HANDLE").ok().as_deref())
}

/// [`da_exempt_key_plan`] for an override value. The preferred handle is the
/// one after the original key's, or the one before for 0x817FFFFF, the top of
/// the owner range. The value is read as [`persistent_srk_raw`] reads it, so
/// both keys agree on the original handle; one that does not parse, which the
/// original key replaces with [`PERSISTENT_SRK_HANDLE`], or one outside the
/// owner persistent range is refused, and no new key is persisted.
pub(crate) fn da_exempt_key_plan_for(
    value: Option<&str>,
) -> std::result::Result<storage_key::Plan, String> {
    let original = match value {
        None => PERSISTENT_SRK_HANDLE,
        Some(text) => u32::from_str_radix(text.trim().trim_start_matches("0x"), 16)
            .map_err(|_| format!("IRLUME_SRK_HANDLE={text:?} does not parse as a hex handle"))?,
    };
    if !OWNER_PERSISTENT.contains(&original) {
        return Err(format!(
            "IRLUME_SRK_HANDLE={original:#010x} is outside the owner persistent range \
             0x81000000 to 0x817fffff"
        ));
    }
    let preferred = if original == *OWNER_PERSISTENT.end() {
        original - 1
    } else {
        original + 1
    };
    Ok(storage_key::Plan {
        preferred,
        original,
    })
}

enum KeyContext<'a> {
    Owned(TpmContext),
    Borrowed(&'a mut Context),
}

impl std::ops::Deref for KeyContext<'_> {
    type Target = Context;
    fn deref(&self) -> &Context {
        match self {
            Self::Owned(ctx) => ctx,
            Self::Borrowed(ctx) => ctx,
        }
    }
}

impl std::ops::DerefMut for KeyContext<'_> {
    fn deref_mut(&mut self) -> &mut Context {
        match self {
            Self::Owned(ctx) => ctx,
            Self::Borrowed(ctx) => ctx,
        }
    }
}

/// [`storage_key::KeyTpm`] over one TPM context (owned or borrowed). Dropping
/// it flushes any derived transient key, which persists only as the copy
/// `persist` made.
pub(crate) struct DaExemptKeyTpm<'a> {
    ctx: KeyContext<'a>,
    derived: Option<(KeyHandle, Public, Vec<u8>)>,
}

impl DaExemptKeyTpm<'static> {
    pub(crate) fn open() -> Result<Self> {
        Ok(Self {
            ctx: KeyContext::Owned(open_context()?),
            derived: None,
        })
    }

    /// [`Self::open`] through `tcti`, as [`evict_persistent_srk_through`]
    /// takes it.
    pub(crate) fn open_through(tcti: Option<&str>) -> Result<Self> {
        Ok(Self {
            ctx: KeyContext::Owned(open_context_through(tcti)?),
            derived: None,
        })
    }
}

impl<'a> DaExemptKeyTpm<'a> {
    pub(crate) fn borrowed(ctx: &'a mut Context) -> Self {
        Self {
            ctx: KeyContext::Borrowed(ctx),
            derived: None,
        }
    }
}

impl Drop for DaExemptKeyTpm<'_> {
    fn drop(&mut self) {
        if let Some((derived, _, _)) = self.derived.take() {
            let _ = self.ctx.flush_context(derived.into());
        }
    }
}

impl storage_key::KeyTpm for DaExemptKeyTpm<'_> {
    fn name_at(&mut self, handle: u32) -> Result<Option<Vec<u8>>> {
        Ok(persistent_name(&mut self.ctx, handle)?.map(|(_, name)| name))
    }

    fn persistent_avail(&mut self) -> Result<u32> {
        let tag = PropertyTag::HrPersistentAvail;
        let (data, _more) = self
            .ctx
            .get_capability(CapabilityType::TpmProperties, u32::from(tag), 1)
            .map_err(tpm_err)?;
        let CapabilityData::TpmProperties(list) = data else {
            return Err(Error::Tpm(
                "TPM returned a non-property capability for a property query".into(),
            ));
        };
        list.find(tag)
            .map(|property| property.value())
            .ok_or_else(|| Error::Tpm("the TPM did not report TPM_PT_HR_PERSISTENT_AVAIL".into()))
    }

    fn derive(&mut self) -> std::result::Result<Vec<u8>, storage_key::Failure> {
        let template = da_exempt_srk_template().map_err(other_failure)?;
        let primary = self
            .ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
            })
            .map_err(classify_failure)?;
        let name = match self.ctx.tr_get_name(primary.key_handle.into()) {
            Ok(name) => name.value().to_vec(),
            Err(error) => {
                let _ = self.ctx.flush_context(primary.key_handle.into());
                return Err(classify_failure(error));
            }
        };
        if let Some((earlier, _, _)) =
            self.derived
                .replace((primary.key_handle, primary.out_public, name.clone()))
        {
            let _ = self.ctx.flush_context(earlier.into());
        }
        Ok(name)
    }

    fn derives_original(&mut self, handle: u32) -> Result<Option<bool>> {
        let Some((_, public, _)) = read_persistent_public(&mut self.ctx, handle)? else {
            return Ok(None);
        };
        if !is_irlume_srk(&public)? {
            return Ok(None);
        }
        derives_from_srk_template(&mut self.ctx, &public).map(Some)
    }

    fn owner_names(&mut self) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut names = Vec::new();
        for handle in persistent_handles(&mut self.ctx)? {
            if !OWNER_PERSISTENT.contains(&handle) {
                continue;
            }
            if let Some(name) = self.name_at(handle)? {
                names.push((handle, name));
            }
        }
        Ok(names)
    }

    fn evict(&mut self, handle: u32, name: &[u8]) -> Result<bool> {
        let Some((object, found)) = persistent_name(&mut self.ctx, handle)? else {
            return Ok(false);
        };
        // The name is checked again just before the eviction, so a key another
        // stack put at the handle since the proof is never evicted.
        if found.as_slice() != name {
            return Ok(false);
        }
        let persistent = PersistentTpmHandle::new(handle).map_err(tpm_err)?;
        self.ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.evict_control(Provision::Owner, object, Persistent::Persistent(persistent))
            })
            .map_err(tpm_err)?;
        Ok(true)
    }

    fn is_weak(&mut self, handle: u32) -> Result<bool> {
        let Some((_, public, name)) = read_persistent_public(&mut self.ctx, handle)? else {
            return Ok(false);
        };
        Ok(weak_key(&public, &name))
    }

    fn derived_is_weak(&mut self) -> Result<bool> {
        let Some((_, public, name)) = &self.derived else {
            return Err(Error::Tpm("no derived key to check".into()));
        };
        Ok(weak_key(public, name))
    }

    fn firmware(&mut self) -> Result<[u32; 2]> {
        let first = self
            .ctx
            .get_tpm_property(PropertyTag::FirmwareVersion1)
            .map_err(tpm_err)?;
        let second = self
            .ctx
            .get_tpm_property(PropertyTag::FirmwareVersion2)
            .map_err(tpm_err)?;
        Ok([first.unwrap_or(0), second.unwrap_or(0)])
    }

    fn has_da_exempt_shape(&mut self, handle: u32, name: &[u8]) -> Result<bool> {
        Ok(da_exempt_key_at(&mut self.ctx, handle, name, true)?.is_some())
    }

    fn holds_da_exempt_key(&mut self, handle: u32, name: &[u8]) -> Result<bool> {
        let Some(key) = da_exempt_key_at(&mut self.ctx, handle, name, true)? else {
            return Ok(false);
        };
        // The name covers the public area only, so a key from the same
        // template persisted with another authorization value has the same
        // name and shape. Creating a child under it with irlume's empty
        // authorization shows irlume can seal under it; the child is
        // discarded. The key's noDA attribute, part of the shape checked
        // above, keeps a refused authorization from counting toward a
        // lockout.
        let template = sealed_template(Digest::default())?;
        let sensitive =
            SensitiveData::try_from(b"irlume: can seal here".to_vec()).map_err(tpm_err)?;
        match self.ctx.execute_with_nullauth_session(|ctx| {
            ctx.create(key, template, None, Some(sensitive), None, None)
        }) {
            Ok(_) => Ok(true),
            Err(error) if is_auth_failure(&error) => Ok(false),
            Err(error) => Err(tpm_err(error)),
        }
    }

    fn persist(&mut self, handle: u32) -> std::result::Result<(), storage_key::Failure> {
        let Some((derived, _, _)) = self.derived else {
            return Err(other_failure("no derived key to persist"));
        };
        let persistent = PersistentTpmHandle::new(handle).map_err(other_failure)?;
        self.ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.evict_control(
                    Provision::Owner,
                    derived.into(),
                    Persistent::Persistent(persistent),
                )
            })
            .map_err(classify_failure)?;
        Ok(())
    }
}

/// Classify a refused command for the record (#1083). `Tss2ResponseCode::kind`
/// does not look at the TSS layer, but no other layer's code can read as one
/// of these: the TSS base codes run to 54 (`tss2_common.h`), so as format-zero
/// codes they never reach `TPM_RC_NV_SPACE` (0x14B) or `TPM_RC_NV_DEFINED`
/// (0x14C), and they never set the format-one bit (0x80) of `TPM_RC_BAD_AUTH`
/// and `TPM_RC_AUTH_FAIL`. The owner hierarchy is DA-exempt (Part 1 16.8;
/// `IsDAExempted` in the reference code), so its wrong authorization is
/// `TPM_RC_BAD_AUTH` and counts toward no lockout.
fn classify_failure(error: tss_esapi::Error) -> storage_key::Failure {
    use storage_key::FailureClass;
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Kind;
    let class = match error {
        tss_esapi::Error::Tss2Error(code) => match code.kind() {
            Some(Kind::NvSpace) => FailureClass::NoSpace,
            Some(Kind::NvDefined) => FailureClass::Taken,
            Some(Kind::BadAuth | Kind::AuthFail) => FailureClass::OwnerAuthorization,
            _ => FailureClass::Other,
        },
        tss_esapi::Error::WrapperError(_) => FailureClass::Other,
    };
    storage_key::Failure {
        class,
        detail: error.to_string(),
    }
}

/// Whether the key with `public` and TPM name `name` carries the ROCA
/// fingerprint. No TPM a test reaches generates such a key, so a test can
/// name keys to count as weak (`tests::WEAK_NAMES`).
fn weak_key(public: &Public, name: &[u8]) -> bool {
    #[cfg(test)]
    if tests::WEAK_NAMES.with(|weak| weak.borrow().iter().any(|weak| weak == name)) {
        return true;
    }
    let _ = name;
    matches!(public, Public::Rsa { unique, .. } if roca_fingerprint(unique.value()))
}

/// Whether `error` is the TPM refusing an authorization (`TPM_RC_BAD_AUTH`
/// or `TPM_RC_AUTH_FAIL`), as [`classify_failure`] reads it.
fn is_auth_failure(error: &tss_esapi::Error) -> bool {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Kind;
    matches!(
        error,
        tss_esapi::Error::Tss2Error(code) if matches!(code.kind(), Some(Kind::BadAuth | Kind::AuthFail))
    )
}

fn other_failure(detail: impl std::fmt::Display) -> storage_key::Failure {
    storage_key::Failure {
        class: storage_key::FailureClass::Other,
        detail: detail.to_string(),
    }
}

/// Whether `wanted` (a persistent handle or NV index) exists on this TPM.
/// `GetCapability(Handles, u32::from(wanted), 1)` starts at `wanted`, so a
/// single-handle query answers without pagination or ESYS missing-handle
/// error logs (#601).
fn handle_present(ctx: &mut Context, wanted: TpmHandle) -> Result<bool> {
    let raw = u32::from(wanted);
    let (data, _more) = ctx
        .get_capability(CapabilityType::Handles, raw, 1)
        .map_err(tpm_err)?;
    let CapabilityData::Handles(list) = data else {
        return Err(Error::Tpm(
            "TPM returned a non-handle capability for a handle query".into(),
        ));
    };
    Ok(list.into_inner().contains(&wanted))
}

/// Whether a persistent object is at `handle`. Returns `false` for handles
/// outside the persistent range without logging an ESYS error.
fn persistent_handle_present(ctx: &mut Context, handle: u32) -> Result<bool> {
    let Ok(persistent) = PersistentTpmHandle::new(handle) else {
        return Ok(false);
    };
    handle_present(ctx, TpmHandle::Persistent(persistent))
}

/// Resolve a persistent handle and return its local ESYS object handle and
/// cached TPM Name via `tr_get_name`, avoiding an extra `TPM2_ReadPublic`.
/// Probes with [`handle_present`] first so a free handle logs no ESYS error
/// (#601).
fn persistent_name(ctx: &mut Context, handle: u32) -> Result<Option<(ObjectHandle, Vec<u8>)>> {
    let Ok(persistent) = PersistentTpmHandle::new(handle) else {
        return Ok(None);
    };
    let wanted = TpmHandle::Persistent(persistent);
    if !handle_present(ctx, wanted)? {
        return Ok(None);
    }
    let object = ctx.tr_from_tpm_public(wanted).map_err(tpm_err)?;
    let name = ctx.tr_get_name(object).map_err(tpm_err)?;
    Ok(Some((object, name.value().to_vec())))
}

/// Resolve a persistent handle and read its public area and TPM Name.
/// Probes with [`handle_present`] first so a free handle logs no ESYS error
/// (#601).
fn read_persistent_public(
    ctx: &mut Context,
    handle: u32,
) -> Result<Option<(KeyHandle, Public, Vec<u8>)>> {
    let Ok(persistent) = PersistentTpmHandle::new(handle) else {
        return Ok(None);
    };
    let wanted = TpmHandle::Persistent(persistent);
    if !handle_present(ctx, wanted)? {
        return Ok(None);
    }
    let object = ctx.tr_from_tpm_public(wanted).map_err(tpm_err)?;
    let key = KeyHandle::from(ESYS_TR::from(object));
    let (public, name, _) = ctx.read_public(key).map_err(tpm_err)?;
    Ok(Some((key, public, name.value().to_vec())))
}

/// Outcome of an uninstall-time attempt to evict the persisted SRK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrkEviction {
    /// Nothing occupies our persistent handle (already clean).
    Absent,
    /// Our SRK was there and has been evicted.
    Evicted,
    /// The handle is occupied by a key that is not ours (another stack
    /// squatting irlume's handle); left untouched.
    Foreign,
}

/// The RSA modulus (the public area's "unique" field) of `public`, or `None`
/// for a non-RSA key.
fn rsa_modulus(public: &Public) -> Option<&[u8]> {
    match public {
        Public::Rsa { unique, .. } => Some(unique.value()),
        _ => None,
    }
}

/// Test helper wrapping [`evict_persistent_srk_through`] with `IRLUME_TCTI`
/// and `IRLUME_SRK_HANDLE` from the current environment.
#[cfg(test)]
pub(crate) fn evict_persistent_srk() -> Result<SrkEviction> {
    evict_persistent_srk_through(
        std::env::var("IRLUME_TCTI").ok().as_deref(),
        persistent_srk_raw(),
    )
}

/// Evict irlume's persisted SRK from its owner-hierarchy persistent handle
/// `handle` through the TPM transport `tcti` (a value `IRLUME_TCTI` could
/// hold, or the default transports for `None`), as irlumed's own settings
/// name them: uninstall reads them from irlumed's unit, since its own process
/// need not carry them (#1088).
///
/// The uninstall path calls this only after every sealed envelope on the host
/// is provably gone, because envelopes are children of this key: evicting
/// while any remain would orphan secrets nothing could unseal again.
///
/// Identity is exact, not shape-level: the shape check used for parent
/// selection (`is_irlume_srk`: attributes + empty policy + RSA-2048) also
/// matches another stack's plain RSA-2048 primary, which is acceptable when
/// choosing a parent to USE but not when destroying a key. `create_primary`
/// over our SRK template is deterministic on a given TPM, so our persisted
/// SRK's modulus equals a fresh derivation bit-for-bit; the eviction compares
/// those moduli. The cost is one extra primary derivation (seconds; the same
/// one-time cost first use pays), acceptable at uninstall time. A key at our
/// handle with any other modulus is never touched, and a missing handle is a
/// success (the clean state), not an error.
///
/// # Errors
///
/// `Error::Tpm` when `handle` is not a persistent handle, the TPM cannot be
/// opened, its capabilities or public areas cannot be read, the comparison
/// primary cannot be derived, or the eviction command itself is refused;
/// callers treat this as a non-fatal orphan (the key is harmless without
/// irlume's data).
pub fn evict_persistent_srk_through(tcti: Option<&str>, handle: u32) -> Result<SrkEviction> {
    let mut ctx = open_context_through(tcti)?;
    let persistent = PersistentTpmHandle::new(handle).map_err(tpm_err)?;
    // A read failure is a transport error, not evidence about identity (the
    // #757 review caught every-error-is-foreign): propagate it, so the
    // uninstall reports a failed check instead of a preserved foreign key.
    let Some((key_handle, persisted_public, _)) = read_persistent_public(&mut ctx, handle)? else {
        return Ok(SrkEviction::Absent);
    };
    if !derives_from_srk_template(&mut ctx, &persisted_public)? {
        // A persistent object is never flushed (the load path's rule); the
        // ESYS reference goes away with the context.
        return Ok(SrkEviction::Foreign);
    }
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.evict_control(
            Provision::Owner,
            key_handle.into(),
            Persistent::Persistent(persistent),
        )
    })
    .map_err(tpm_err)?;
    // No flush: evict_control already destroyed the object, so an ESYS flush
    // of the stale handle would log the exact ERROR noise #601 removed.
    Ok(SrkEviction::Evicted)
}

/// Test helper wrapping [`evict_da_exempt_srks_through`] with `IRLUME_TCTI`
/// from the current environment.
#[cfg(test)]
pub(crate) fn evict_da_exempt_srks() -> Result<Vec<u32>> {
    evict_da_exempt_srks_through(std::env::var("IRLUME_TCTI").ok().as_deref())
}

/// Evict irlume's DA-exempt storage key (ADR-0034 §3, the template
/// `da_exempt_srk_template` builds) from every owner persistent handle that
/// holds it, through the TPM transport `tcti` as
/// [`evict_persistent_srk_through`] takes it (#1088), and return those
/// handles; none is a success.
///
/// The key's handle is recorded in irlume's state directory, which uninstall
/// wipes first, so the handles are scanned instead. A key with the template's
/// shape is compared with one fresh derivation of the template and evicted
/// only when its modulus is the same, the rule of
/// [`evict_persistent_srk_through`]; the label in the template's `unique`
/// keeps another stack's TCG storage key from matching. The derivation runs
/// only when some key has that shape.
///
/// # Errors
///
/// `Error::Tpm` when the TPM cannot be opened, a handle or public area cannot
/// be read, the comparison key cannot be derived, or an eviction is refused.
/// Handles evicted before the error are not reported; a later call finds the
/// rest.
pub fn evict_da_exempt_srks_through(tcti: Option<&str>) -> Result<Vec<u32>> {
    let mut ctx = open_context_through(tcti)?;
    let template = da_exempt_srk_template()?;
    let mut derived: Option<Public> = None;
    let mut evicted = Vec::new();
    for handle in persistent_handles(&mut ctx)? {
        if !OWNER_PERSISTENT.contains(&handle) {
            continue;
        }
        let persistent = PersistentTpmHandle::new(handle).map_err(tpm_err)?;
        let object = ctx
            .tr_from_tpm_public(TpmHandle::Persistent(persistent))
            .map_err(tpm_err)?;
        let key_handle = KeyHandle::from(ESYS_TR::from(object));
        // As in `evict_persistent_srk_through`, a read failure is not evidence.
        let (public, _, _) = ctx.read_public(key_handle).map_err(tpm_err)?;
        if !has_template_shape(&public, &template) {
            continue;
        }
        if derived.is_none() {
            derived = Some(derive_public(&mut ctx, template.clone())?);
        }
        let Some(derived) = &derived else {
            continue;
        };
        if compare_moduli(&public, derived) != DerivedKey::Same {
            continue;
        }
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                key_handle.into(),
                Persistent::Persistent(persistent),
            )
        })
        .map_err(tpm_err)?;
        evicted.push(handle);
    }
    Ok(evicted)
}

/// Every persistent handle the TPM reports, in order. A TPM returns at most
/// one capability buffer per GetCapability and sets moreData when handles
/// remain, so this asks again from the handle after the last one until it
/// does not (tpm2-tools' vacant-handle search reads one page only).
fn persistent_handles(ctx: &mut Context) -> Result<Vec<u32>> {
    let mut handles = Vec::new();
    let mut from = TPM2_PERSISTENT_FIRST;
    loop {
        let (data, more) = ctx
            .get_capability(CapabilityType::Handles, from, HANDLES_PER_PAGE)
            .map_err(tpm_err)?;
        let CapabilityData::Handles(list) = data else {
            return Err(Error::Tpm(
                "TPM returned a non-handle capability for a handle query".into(),
            ));
        };
        let page: Vec<u32> = list.into_inner().into_iter().map(u32::from).collect();
        let next = next_handle_page(more, from, &page)?;
        handles.extend(page);
        match next {
            Some(next) => from = next,
            None => return Ok(handles),
        }
    }
}

/// Where the next page of a persistent handle scan starts, or `None` when the
/// TPM said it returned the last. A page that claims more but does not move
/// past `from` is an error, not a loop.
fn next_handle_page(more: bool, from: u32, page: &[u32]) -> Result<Option<u32>> {
    if !more {
        return Ok(None);
    }
    match page.last() {
        Some(&last) if last >= from && last < TPM2_PERSISTENT_LAST => Ok(Some(last + 1)),
        _ => Err(Error::Tpm(format!(
            "TPM reported more persistent handles after {from:#010x} but returned none past it"
        ))),
    }
}

/// Whether `public` has the shape of irlume's original SRK: RSA, our
/// [`srk_template`] attributes, SHA-256 name hash, an empty authPolicy, and a
/// 2048-bit key. A non-match means another stack's key is squatting our
/// persistent handle (clevis / systemd-cryptenroll keys carry a non-empty
/// authPolicy, and may be ECC), so it fails the comparison and we fall back to
/// a transient SRK. A match is enough to use the key as a parent, not to
/// destroy it ([`evict_persistent_srk_through`] derives the key to compare).
fn is_irlume_srk(public: &Public) -> Result<bool> {
    Ok(has_template_shape(public, &srk_template()?))
}

/// Whether `public` has `template`'s RSA attributes, name hash, authPolicy and
/// key size. Another stack's key can have the same shape, so this picks a
/// parent to use or a candidate to compare, never a key to destroy.
fn has_template_shape(public: &Public, template: &Public) -> bool {
    let Public::Rsa {
        object_attributes,
        name_hashing_algorithm,
        auth_policy,
        parameters,
        ..
    } = public
    else {
        return false;
    };
    let Public::Rsa {
        object_attributes: want_attrs,
        name_hashing_algorithm: want_hash,
        auth_policy: want_policy,
        parameters: want_params,
        ..
    } = template
    else {
        return false;
    };
    // Compare key size, not the whole `parameters` struct: a TPM normalizes the
    // template's default RSA exponent (0) to 65537 on read-back, so a full
    // equality check would reject our OWN key and force the slow transient path
    // on every call. Attributes, authPolicy and key size are enough to choose
    // a parent; only a derivation tells whose key it is.
    object_attributes == want_attrs
        && name_hashing_algorithm == want_hash
        && auth_policy == want_policy
        && parameters.key_bits() == want_params.key_bits()
}

/// Get irlume's SRK, persisting it on first use.
///
/// `create_primary` over [`srk_template`] is deterministic, but deriving an
/// RSA-2048 primary costs >10s on slow firmware TPMs, too slow for the PAM
/// client timeout on every unseal. We derive it once and `evict_control` it to a
/// persistent handle; every later call just loads that handle. The persisted key
/// is bit-for-bit identical, so envelopes sealed earlier still load.
///
/// When another key holds the persistent handle, a transient SRK is derived
/// for this call. [`SrkMode::ReadOnly`] and [`SrkMode::Move`] never persist
/// a new SRK at a free handle; they derive a transient one there too.
///
/// While irlume's DA-exempt storage key is persisted, nothing but irlumed's
/// start derives the original key (ADR-0034, the Phase 3 amendment): in
/// [`SrkMode::Initialize`] and [`SrkMode::ReadOnly`], a call that finds the
/// original key away from its handle fails instead of deriving it, so an
/// authentication neither pays for the derivation nor persists a key a
/// retirement removed, and the envelope moves at its move point. In
/// [`SrkMode::Move`] a transient key is derived and nothing is persisted.
/// Only with no persisted irlume key at all does the per-call derivation of
/// section 3.2's fallback apply, and does [`SrkMode::Initialize`] persist the
/// original key.
///
/// Returns the handle and whether it is persistent (a persistent handle must NOT
/// be flushed by the caller).
fn load_or_create_srk(ctx: &mut Context, mode: SrkMode) -> Result<(KeyHandle, bool)> {
    let persistent = persistent_srk_handle()?;
    let wanted = TpmHandle::Persistent(persistent);

    // Quiet first-use probe (#601): tr_from_tpm_public answers a handle that
    // does not exist yet with three esys ERROR lines in the journal, and the
    // missing handle is the EXPECTED state on a fresh install's first enroll.
    // Ask GetCapability first, so the expected miss never prints as an error;
    // the probe below then only runs against a handle that is really there.
    if handle_present(ctx, wanted)? {
        if let Ok(object) = ctx.tr_from_tpm_public(wanted) {
            let key_handle = KeyHandle::from(ESYS_TR::from(object));
            let is_ours = match ctx.read_public(key_handle) {
                Ok((public, _, _)) => is_irlume_srk(&public)?,
                Err(_) => false,
            };
            if is_ours {
                // A handle obtained via tr_from_tpm_public starts with no tracked
                // auth; our SRK was created with an empty authValue, so tell ESYS so
                // loading a child under it doesn't fail with TPM_RC_AUTH_UNAVAILABLE.
                ctx.tr_set_auth(object, Auth::default()).map_err(tpm_err)?;
                return Ok((key_handle, true));
            }
            // Persistent handle occupied by a foreign key: leave it untouched and
            // use a transient SRK this run (correct, just slower). The
            // transient key persists nothing, so a read-only unseal takes this
            // path too; only persisting a new SRK needs `SrkMode::Initialize`.
            refuse_beside_da_exempt_key(ctx, mode)?;
            let transient = create_srk(ctx)?;
            return Ok((transient, false));
        }
    }

    refuse_beside_da_exempt_key(ctx, mode)?;
    // A read-only unseal never persists an SRK, and a move persists none
    // while the DA-exempt key is persisted. The deterministic template
    // derives the same primary transiently, which is the parent an envelope
    // sealed while another key held the handle has, and which also opens one
    // sealed under a persistent SRK that has since been evicted.
    if mode == SrkMode::ReadOnly || (mode == SrkMode::Move && da_exempt_key_persisted(ctx)?) {
        let transient = create_srk(ctx)?;
        return Ok((transient, false));
    }
    mode.initialize(|| {
        // First run: derive the primary (one-time slow step) and persist it.
        // Said in our words, because the library's logging for the expected
        // handle miss this path replaces is three ERROR lines (#601).
        irlume_common::dlog!(
            "irlume: first TPM use on this machine: deriving and persisting the \
         storage root key (a few seconds on slow TPMs)"
        );
        let transient = create_srk(ctx)?;
        let persisted = ctx.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                transient.into(),
                Persistent::Persistent(persistent),
            )
        });
        let _ = ctx.flush_context(transient.into());
        let persisted = persisted.map_err(tpm_err)?;
        ctx.tr_set_auth(persisted, Auth::default())
            .map_err(tpm_err)?;
        Ok((KeyHandle::from(ESYS_TR::from(persisted)), true))
    })
}

/// Run `body` with irlume's persistent SRK as parent. Never flushes the SRK when
/// persistent: persistence is the whole point (avoids re-deriving a slow RSA
/// primary on every call).
fn with_srk<T>(
    ctx: &mut Context,
    body: impl FnOnce(&mut Context, &KeyHandle) -> Result<T>,
) -> Result<T> {
    with_srk_mode(ctx, SrkMode::Initialize, body)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SrkMode {
    /// Persist irlume's SRK at its free handle on first use. While the
    /// DA-exempt key is persisted, fail rather than derive the original key.
    Initialize,
    /// Never persist an SRK: use the one at the handle, or a transient one
    /// derived from the same template when the handle is free or another key
    /// holds it. While the DA-exempt key is persisted, fail rather than
    /// derive the original key.
    ReadOnly,
    /// irlumed's start moving an envelope off the original key
    /// ([`unseal_for_move`]): as [`SrkMode::Initialize`], except that while
    /// the DA-exempt key is persisted a transient original key is derived
    /// and nothing is persisted.
    Move,
}

/// Fail, in every mode but [`SrkMode::Move`], when irlume's DA-exempt key
/// is persisted: the original key is not at its handle, and only irlumed's
/// start derives it then (ADR-0034, the Phase 3 amendment). With no
/// DA-exempt key persisted this returns `Ok`, and the caller derives the
/// original key as section 3.2's fallback does.
fn refuse_beside_da_exempt_key(ctx: &mut Context, mode: SrkMode) -> Result<()> {
    if mode == SrkMode::Move || !da_exempt_key_persisted(ctx)? {
        return Ok(());
    }
    Err(Error::Tpm(format!(
        "irlume's original storage key is not at {:#010x}, and with its DA-exempt \
         key persisted only irlumed's start derives it; the envelope moves onto the \
         DA-exempt key at its move point (irlumed's start for a template key, the next \
         password login for a keyring secret)",
        persistent_srk_raw()
    )))
}

/// Whether irlume's DA-exempt storage key is persisted: irlumed recorded it,
/// and the key at the recorded handle has the recorded TPM name and the
/// DA-exempt template's shape, as [`with_seal_parent`] requires of a parent.
fn da_exempt_key_persisted(ctx: &mut Context) -> Result<bool> {
    let Some((handle, name)) = storage_key::recorded_key() else {
        return Ok(false);
    };
    Ok(da_exempt_key_at(ctx, handle, &name, true)?.is_some())
}

impl SrkMode {
    fn initialize<T>(self, initialize: impl FnOnce() -> Result<T>) -> Result<T> {
        if self == Self::ReadOnly {
            return Err(Error::Policy(
                "read-only unseal requires the existing irlume storage root key".into(),
            ));
        }
        initialize()
    }
}

fn with_srk_mode<T>(
    ctx: &mut Context,
    mode: SrkMode,
    body: impl FnOnce(&mut Context, &KeyHandle) -> Result<T>,
) -> Result<T> {
    let (srk, persistent) = load_or_create_srk(ctx, mode)?;
    let result = body(ctx, &srk);
    if !persistent {
        let _ = ctx.flush_context(srk.into());
    }
    result
}

/// The parent for a new seal (ADR-0034 §3.3): irlume's DA-exempt storage key
/// when irlumed recorded it and the key at that handle has the recorded TPM
/// name and the DA-exempt template's shape, with the record to keep in the
/// envelope; otherwise the original key, as [`with_srk`] finds or persists it.
/// A key with that shape has a sensitive area the TPM generated and never
/// releases (fixedTPM, sensitiveDataOrigin), so even a planted one keeps what
/// is sealed under it secret. The new key is never derived here: only
/// irlumed's start-up step persists it.
fn with_seal_parent<T>(
    ctx: &mut Context,
    body: impl FnOnce(&mut Context, &KeyHandle, Option<ParentKey>) -> Result<T>,
) -> Result<T> {
    if let Some((handle, name)) = storage_key::recorded_key() {
        if let Some(key) = da_exempt_key_at(ctx, handle, &name, true)? {
            let parent = ParentKey {
                handle,
                name: storage_key::hex(&name),
            };
            return body(ctx, &key, Some(parent));
        }
    }
    with_srk(ctx, |ctx, srk| body(ctx, srk, None))
}

/// The parent to load `env`'s object under: the key the envelope records,
/// found at its handle with its TPM name, or for an envelope without a record
/// the original key in `mode`. A recorded key that is not there is an error:
/// no other key can load the object, and finding the key by its name is
/// irlumed's start-up step's work, never an authentication's.
fn with_envelope_parent<T>(
    ctx: &mut Context,
    env: &SealedEnvelope,
    mode: SrkMode,
    body: impl FnOnce(&mut Context, &KeyHandle) -> Result<T>,
) -> Result<T> {
    let Some(parent) = &env.parent else {
        return with_srk_mode(ctx, mode, body);
    };
    let name = irlume_common::decode_hex(&parent.name)
        .ok_or_else(|| Error::Protocol("the envelope's storage key name is not hex".into()))?;
    // The handle is a hint and the name decides (ADR-0034 §3.3). irlumed
    // records the key with this name, as its DA-exempt key or as a weak key a
    // replacement superseded (whose envelopes move off it at their move
    // points), at a handle its start checked it can seal under; that handle
    // is tried first, then the envelope's own. The TPM name does not cover
    // the authorization value, so a same-named copy another stack persisted
    // at the envelope's handle since cannot shadow the recorded one. Both
    // the recorded key and the superseded ones come from one read of the
    // record, so a start that supersedes the recorded key meanwhile cannot
    // hide it from both.
    let (recorded, superseded) = storage_key::da_exempt_keys();
    let mut handles: Vec<u32> = recorded
        .into_iter()
        .chain(superseded)
        .filter(|(_, hex)| irlume_common::decode_hex(hex).as_deref() == Some(name.as_slice()))
        .map(|(handle, _)| handle)
        .collect();
    handles.push(parent.handle);
    handles.dedup();
    let mut key = None;
    for handle in handles {
        key = da_exempt_key_at(ctx, handle, &name, false)?;
        if key.is_some() {
            break;
        }
    }
    let key = key.ok_or_else(|| {
        Error::Tpm(format!(
            "the storage key this envelope is sealed under is not at {:#010x}",
            parent.handle
        ))
    })?;
    body(ctx, &key)
}

/// The persistent key at `handle` when its TPM name is `name` and, with
/// `check_shape`, it has the DA-exempt template's shape; `None` otherwise.
/// When `check_shape` is false, checks the cached name via `tr_get_name`
/// without an extra `TPM2_ReadPublic` round-trip. The handle is probed first,
/// so that a free one logs no esys error (#601). A persistent object is never
/// flushed.
fn da_exempt_key_at(
    ctx: &mut Context,
    handle: u32,
    name: &[u8],
    check_shape: bool,
) -> Result<Option<KeyHandle>> {
    if !OWNER_PERSISTENT.contains(&handle) {
        return Ok(None);
    }
    let (object, key) = if check_shape {
        let Some((key, public, found)) = read_persistent_public(ctx, handle)? else {
            return Ok(None);
        };
        if found.as_slice() != name || !has_template_shape(&public, &da_exempt_srk_template()?) {
            return Ok(None);
        }
        (ObjectHandle::from(ESYS_TR::from(key)), key)
    } else {
        let Some((object, found)) = persistent_name(ctx, handle)? else {
            return Ok(None);
        };
        if found.as_slice() != name {
            return Ok(None);
        }
        (object, KeyHandle::from(ESYS_TR::from(object)))
    };
    // The key's authValue is empty; tell ESYS so, as for the original key.
    ctx.tr_set_auth(object, Auth::default()).map_err(tpm_err)?;
    Ok(Some(key))
}

/// True when this machine could seal under a strictly stronger policy than
/// `current` right now. Used by the login-time self-heal to auto-upgrade an
/// envelope sealed under a weaker policy (a signed Tier 1 envelope from an
/// earlier release, or a literal one written before pcrlock was provisioned)
/// without the user re-arming, and without churning the TPM on a machine
/// already at its best available policy. Only signals availability; the
/// actual round-trip verification happens in [`seal`].
pub fn stronger_tier_available_than(current: &SealedEnvelope) -> bool {
    let binding = read_pcrlock_json().ok().and_then(|p| p.binding());
    let Some(rank) = current_strength_rank(current, binding.as_ref()) else {
        // An unrelated or unreadable prediction cannot establish that a
        // working envelope lost protection. Keep it until a verified reseal.
        return false;
    };
    stronger_tier_than(
        rank,
        || binding.is_some_and(|b| b.rank > 0),
        || crate::envelope::binds_firmware_state(&policy_pcrs()),
    )
}

/// True when `current` should move now: a strictly stronger policy is
/// available ([`stronger_tier_available_than`]), or `current` is under the
/// original storage key while irlumed recorded irlume's DA-exempt key as
/// persisted (ADR-0034 §3.3: being under the old key counts as a reason to
/// move, like a weaker tier). Reads the policy files and the storage-key
/// record only. The seal checks the recorded key at its handle, and a
/// candidate that did not land on it moves nothing (`move_gain`).
pub fn move_available(current: &SealedEnvelope) -> bool {
    stronger_tier_available_than(current)
        || on_original_key_with_da_exempt_key(current)
        || on_superseded_key(current)
}

/// Whether `current` is under the weak DA-exempt key a replacement
/// superseded (ADR-0034, Phase 3 amendment, #1073 item 2), with a policy
/// whose rank is established: like an envelope on the original key, it has
/// a reason to move onto the DA-exempt key irlumed now records.
fn on_superseded_key(current: &SealedEnvelope) -> bool {
    let Some(parent) = &current.parent else {
        return false;
    };
    if !storage_key::superseded_keys()
        .iter()
        .any(|(_, name)| *name == parent.name)
    {
        return false;
    }
    let binding = if matches!(current.policy, PolicyKind::PcrlockNv { .. }) {
        read_pcrlock_json().ok().and_then(|p| p.binding())
    } else {
        None
    };
    current_strength_rank(current, binding.as_ref()).is_some()
}

/// Whether `current` is under the original storage key while irlumed
/// recorded its DA-exempt key, with a policy whose rank is established: an
/// envelope bound to an unrelated or unreadable prediction is kept until a
/// verified reseal, as [`stronger_tier_available_than`] keeps it.
fn on_original_key_with_da_exempt_key(current: &SealedEnvelope) -> bool {
    if current.parent.is_some() || storage_key::recorded_key().is_none() {
        return false;
    }
    let binding = if matches!(current.policy, PolicyKind::PcrlockNv { .. }) {
        read_pcrlock_json().ok().and_then(|p| p.binding())
    } else {
        None
    };
    current_strength_rank(current, binding.as_ref()).is_some()
}

/// What moving an envelope to a candidate sealed for it gains (ADR-0034
/// §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveGain {
    /// A strictly stronger policy, on the same kind of storage key.
    StrongerPolicy,
    /// irlume's DA-exempt storage key in place of the original one, under a
    /// policy that is no weaker.
    DaExemptKey,
    /// Both.
    Both,
}

impl MoveGain {
    /// Where the envelope moved, for a log line.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::StrongerPolicy => "a stronger TPM policy",
            Self::DaExemptKey => "irlume's DA-exempt storage key",
            Self::Both => "a stronger TPM policy under irlume's DA-exempt storage key",
        }
    }
}

/// What `candidate`, sealed to replace `current`, gains: a strictly stronger
/// policy, the DA-exempt storage key in place of the original one under a
/// policy that is no weaker, or both. `None` when it gains neither, or when
/// it would take `current` off the DA-exempt key, where a lockout would stop
/// it again. Ranks both sides against the same current prediction, after
/// sealing and before publication. Unknown is not a weak rank: neither a
/// candidate nor an existing envelope with an unestablished binding may
/// authorize a move.
pub(crate) fn move_gain(candidate: &SealedEnvelope, current: &SealedEnvelope) -> Option<MoveGain> {
    if current.parent.is_some() && candidate.parent.is_none() {
        return None;
    }
    // A candidate under another key than `current` must be under the key the
    // record holds now: a start that superseded the candidate's key since it
    // was sealed (an overlapping start replacing a weak key, say) makes it
    // no move, whatever it gains, and the next move point seals again. The
    // recorded key and the superseded ones are read from one state of the
    // record.
    let mut off_superseded = false;
    if let Some(to) = &candidate.parent {
        let from = current.parent.as_ref().map(|from| from.name.as_str());
        if from != Some(to.name.as_str()) {
            let (recorded, superseded) = storage_key::da_exempt_keys();
            if recorded.as_ref().map(|(_, name)| name.as_str()) != Some(to.name.as_str()) {
                return None;
            }
            off_superseded =
                from.is_some_and(|from| superseded.iter().any(|(_, name)| name == from));
        }
    }
    let binding = if matches!(candidate.policy, PolicyKind::PcrlockNv { .. })
        || matches!(current.policy, PolicyKind::PcrlockNv { .. })
    {
        read_pcrlock_json().ok().and_then(|p| p.binding())
    } else {
        None
    };
    let candidate_rank = current_strength_rank(candidate, binding.as_ref())?;
    let current_rank = current_strength_rank(current, binding.as_ref())?;
    // Onto the DA-exempt key from the original key, or from a key the
    // recorded one superseded.
    let to_da_exempt_key =
        (current.parent.is_none() && candidate.parent.is_some()) || off_superseded;
    match (candidate_rank.cmp(&current_rank), to_da_exempt_key) {
        (std::cmp::Ordering::Greater, false) => Some(MoveGain::StrongerPolicy),
        (std::cmp::Ordering::Greater, true) => Some(MoveGain::Both),
        (std::cmp::Ordering::Equal, true) => Some(MoveGain::DaExemptKey),
        _ => None,
    }
}

/// pcrlock replays the current prediction, not the seal-time PCR list. The NV
/// index must match; unseal still verifies the NV Name bound into the object's
/// authPolicy and the policy digest stored in that index. No TPM probe here.
fn current_strength_rank(env: &SealedEnvelope, binding: Option<&PcrlockBinding>) -> Option<u8> {
    match env.policy {
        PolicyKind::PcrlockNv { nv_index } => {
            let binding = binding.filter(|b| b.nv_index == nv_index)?;
            Some(binding.rank)
        }
        _ => Some(env.strength_rank()),
    }
}

/// Availability over the current rank, with the validated pcrlock binding and
/// configured literal firmware binding passed in. The final comparison reads
/// the prediction again, since it may change while a candidate is sealed.
fn stronger_tier_than(
    current: u8,
    pcrlock: impl FnOnce() -> bool,
    literal_binds_firmware: impl FnOnce() -> bool,
) -> bool {
    let pcrlock_rank = PolicyKind::PcrlockNv { nv_index: 0 }.strength_rank();
    (literal_binds_firmware() && current < PolicyKind::PcrLiteral.strength_rank())
        || (current < pcrlock_rank && pcrlock())
}

/// Seal `secret` under the best policy available on this machine, trying each
/// tier in order and round-trip-verifying before trusting it:
///   * Tier 2: if a systemd-pcrlock policy covering a firmware-measured PCR
///     is provisioned ([`pcrlock_for_sealing`]), a `PolicyAuthorizeNV`
///     against its NV index.
///     `make-policy` re-predicts the index across firmware / Secure Boot
///     updates, so those don't require a reseal either.
///   * Tier 3: otherwise a literal `PolicyPCR` over the configured PCRs
///     ([`policy_pcrs`], default PCR 7). If those PCRs move (dbx/Secure Boot
///     update) the envelope stops unsealing and the user re-runs `keyring arm`.
///
/// A signed `PolicyAuthorize` over systemd's PCR 11 signature (Tier 1) is
/// never tried, even where a UKI publishes one: it binds only what the
/// operating system measures, which a literal PCR 7 seal outranks.
///
/// Every producer funnels through here (keyring arm, the template key, both
/// reseal self-heals), so a reseal re-runs the ladder: it can move an envelope
/// up a tier when one became available, and only lands on a lower tier when
/// the higher one genuinely does not unseal on this machine.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn seal(secret: &[u8]) -> Result<SealedEnvelope> {
    if let Some((nv_index, plock)) = read_pcrlock_for_sealing() {
        // A pcrlock seal can SUCCEED yet be un-unsealable on this boot (e.g.
        // the policy predicts a PCR this OS never extends, so the super-PCR
        // replay fails): the "sealed but unusable" trap. Only trust it after
        // a round-trip; otherwise fall back to the literal PCR seal, which is
        // bound to values read from this TPM.
        match seal_pcrlock(secret, nv_index, &plock) {
            Ok(env) => match unseal(&env) {
                Ok(rt) if rt.as_slice() == secret => return Ok(env),
                Ok(_) => eprintln!(
                    "irlume: pcrlock seal round-trip mismatch; falling back to literal PCR seal"
                ),
                Err(e) => eprintln!(
                    "irlume: pcrlock seal doesn't unseal on this boot ({e}); falling back to literal PCR seal"
                ),
            },
            Err(e) => eprintln!(
                "irlume: pcrlock seal unavailable ({e}); falling back to literal PCR seal"
            ),
        }
    }
    seal_with_pcrs(secret, &policy_pcrs())
}

/// Seal `secret` under a literal `PolicyPCR` over `pcrs` (empty ⇒ no binding:
/// any boot state can unseal; use only for testing).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn seal_with_pcrs(secret: &[u8], pcrs: &[u32]) -> Result<SealedEnvelope> {
    let sensitive = SensitiveData::try_from(secret).map_err(tpm_err)?;
    let pcrs = pcrs.to_vec();
    let mut ctx = open_context()?;

    with_seal_parent(&mut ctx, |ctx, srk, parent| {
        // Read right before the object is created: the policy commits to these
        // values, and the copy stashed for diagnosis is the same reading.
        let pcr_values = read_pcr_values(ctx, &pcrs)?;
        let tmpl = sealed_template(literal_auth_policy(&pcr_values)?)?;

        let created = with_session(ctx, Some(*srk), SessionType::Hmac, |ctx, session| {
            ctx.execute_with_session(Some(session), |ctx| {
                ctx.create(*srk, tmpl, None, Some(sensitive), None, None)
            })
            .map_err(tpm_err)
        })?;

        Ok(SealedEnvelope {
            // This layer seals bytes and does not know what they mean; the
            // keyring layer stamps the real kind before saving.
            secret: crate::envelope::SecretKind::default(),
            version: crate::envelope::CURRENT_VERSION,
            policy: PolicyKind::PcrLiteral,
            pcrs: pcrs.clone(),
            public: created.out_public.marshall().map_err(tpm_err)?,
            private: created.out_private.to_vec(),
            pcr_values,
            password_wrap: None,
            uid: None,
            parent,
        })
    })
}

/// Marker on the transient "a PCR moved while our policy session was open"
/// failure, so the retry decision never re-parses a TPM message itself.
const PCR_CHANGED_MARKER: &str = "pcr-update-counter-moved";

/// How many times to rebuild the policy session after [`Error::Tpm`] carrying
/// [`PCR_CHANGED_MARKER`].
///
/// Three, because the trigger is another process extending a PCR and the boot
/// window that produces them is short: systemd extends PCR 11 at each boot
/// phase and PCR 15 when a user session starts, and the second of those is
/// fired BY the login we are serving. Retrying forever would instead hide a
/// machine whose PCRs are genuinely churning.
const PCR_CHANGED_RETRIES: u32 = 3;

/// Ceiling on the time the retries may add, checked before starting another
/// attempt.
///
/// A count alone is the wrong bound here, because an unseal is not a fixed
/// cost: it is ~0.2s on an fTPM but ~2.7s on a discrete TPM replaying 8 bound
/// PCRs, so three retries is half a second on one machine and eight seconds on
/// another. This code runs inside the PAM auth stack, where the login BLOCKS on
/// it, and an 11-second login is the exact regression #246 existed to remove.
/// Whichever bound is reached first wins, so a slow TPM spends at most one more
/// attempt past this and a fast one still gets all three.
///
/// Exhausting the budget costs a keyring password prompt, not a failed login.
const PCR_CHANGED_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Turn a TPM failure into an [`Error`], tagging the one response code that is
/// worth retrying.
///
/// `TPM2_RC_PCR_CHANGED` (`TPM2_RC_VER1 + 0x028`) does not mean the policy was
/// wrong. `PolicyPCR` records the TPM's global `pcrUpdateCounter` in the
/// session; ANY process extending ANY PCR bumps that counter and invalidates
/// the session, whether or not the PCR it touched is one we bind. It is a race,
/// not a verdict, and the same attempt run again normally succeeds.
fn retryable_tpm_err(e: tss_esapi::Error) -> Error {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    if let tss_esapi::Error::Tss2Error(rc) = e {
        if rc.kind() == Some(Tss2ResponseCodeKind::PcrChanged) {
            return Error::Tpm(format!("{PCR_CHANGED_MARKER}: {e}"));
        }
    }
    Error::Tpm(e.to_string())
}

/// Whether `e` is the transient PCR-counter race, i.e. worth another attempt.
///
/// A predicate rather than an inline match so the retry decision is a value a
/// test can construct directly; the condition itself needs a concurrent PCR
/// extend to produce, which no unit test can arrange.
pub fn is_pcr_changed_race(e: &Error) -> bool {
    matches!(e, Error::Tpm(m) if m.contains(PCR_CHANGED_MARKER))
}

/// Release the sealed secret iff the bound policy is satisfied. Dispatches on the
/// envelope's [`PolicyKind`].
///
/// Retries the whole attempt on `TPM2_RC_PCR_CHANGED`, the race in which
/// another process extends a PCR and invalidates our open policy session (see
/// [`is_pcr_changed_race`]). Each try must start a FRESH session: once the TPM
/// has rejected a policy session for a moved counter, that session stays dead,
/// so re-running the dispatch (which opens its own session) is the recovery,
/// not re-issuing the failed command. This is the same gap systemd closed in
/// systemd/systemd#35657, where unsealing already retried but the `PolicyPCR`
/// leg did not.
///
/// An envelope under the original storage key fails, deriving nothing, when
/// that key is not at its handle while irlume's DA-exempt key is persisted:
/// only irlumed's start derives it then (`unseal_for_move`).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn unseal(env: &SealedEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    unseal_with_mode(env, SrkMode::Initialize)
}

/// Unseal without persisting a storage root key. Where irlume's SRK handle
/// is free or another key holds it, this derives a transient SRK for the
/// call, as a seal there does; it persists nothing.
///
/// # Errors
/// Returns an error if the TPM cannot be opened, the original key is not at
/// its handle while irlume's DA-exempt key is persisted (as for [`unseal`]),
/// or policy unsealing fails.
pub(crate) fn unseal_read_only(env: &SealedEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    unseal_with_mode(env, SrkMode::ReadOnly)
}

/// [`unseal`] for irlumed's start moving `env` off the original storage key
/// (ADR-0034, the Phase 3 amendment). While irlume's DA-exempt key is
/// persisted, an envelope under the original key whose handle is free (a
/// retired key, or one evicted by hand) or held by another stack's key is
/// opened through a transient derivation of the original template, and
/// nothing is persisted; every other unseal fails there instead. With no
/// DA-exempt key persisted this is [`unseal`].
///
/// # Errors
/// As [`unseal`].
pub(crate) fn unseal_for_move(env: &SealedEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    unseal_with_mode(env, SrkMode::Move)
}

fn unseal_with_mode(env: &SealedEnvelope, mode: SrkMode) -> Result<Zeroizing<Vec<u8>>> {
    env.validate_version()?;
    let out = retry_on_pcr_race(
        PCR_CHANGED_RETRIES,
        PCR_CHANGED_RETRY_BUDGET,
        || match &env.policy {
            PolicyKind::PcrLiteral => unseal_literal(env, mode),
            PolicyKind::Authorized {
                pubkey_pem,
                policy_ref,
            } => unseal_authorized(env, pubkey_pem, policy_ref, mode),
            PolicyKind::PcrlockNv { nv_index } => unseal_pcrlock(env, *nv_index, mode),
        },
    )?;
    // Lock the unsealed secret (login password / template key) against swap and
    // core dumps for as long as it lives.
    irlume_common::memlock::lock_slice(&out);
    Ok(out)
}

#[cfg(test)]
mod envelope_version_tests {
    use super::*;

    fn unknown_envelope(version: u32, pcr_values: Vec<PcrValue>) -> SealedEnvelope {
        SealedEnvelope {
            version,
            policy: PolicyKind::PcrLiteral,
            secret: crate::envelope::SecretKind::LoginPassword,
            pcrs: vec![7],
            public: Vec::new(),
            private: Vec::new(),
            pcr_values,
            password_wrap: None,
            uid: None,
            parent: None,
        }
    }

    #[test]
    fn unseal_rejects_unknown_envelope_version_before_opening_tpm() {
        for version in [0, crate::envelope::CURRENT_VERSION + 1] {
            let envelope = unknown_envelope(version, Vec::new());
            assert!(matches!(
                unseal(&envelope),
                Err(Error::Protocol(message)) if message.contains("unsupported TPM envelope version")
            ));
        }
    }

    #[test]
    fn diagnose_rejects_unknown_envelope_version_before_empty_return_or_tpm() {
        for pcr_values in [
            Vec::new(),
            vec![PcrValue {
                pcr: 7,
                value: vec![0; 32],
            }],
        ] {
            let envelope = unknown_envelope(crate::envelope::CURRENT_VERSION + 1, pcr_values);
            assert!(matches!(
                diagnose_pcrs(&envelope),
                Err(Error::Protocol(message)) if message.contains("unsupported TPM envelope version")
            ));
        }
    }
}

/// Run `attempt` until it stops losing to the PCR-counter race, at most
/// `limit` extra times and never starting one past `budget`.
///
/// Both bounds, because they guard different things: `limit` stops a machine
/// whose PCRs churn constantly from looping, and `budget` stops a slow TPM from
/// turning three retries into an eight-second login. Whichever is reached first
/// ends it.
///
/// A separate function taking a closure because the CONDITION cannot be staged
/// in a unit test: producing a real `TPM2_RC_PCR_CHANGED` needs another process
/// to extend a counter-moving PCR at the right microsecond. The loop's
/// BEHAVIOUR is still a value a test can pin: how many times it re-runs, that
/// it stops on either bound, that it returns the successful result, and that it
/// gives up with the original error rather than a synthesised one.
fn retry_on_pcr_race<T, F>(limit: u32, budget: std::time::Duration, mut attempt: F) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    let start = std::time::Instant::now();
    let mut tries = 0;
    loop {
        match attempt() {
            Err(e) if is_pcr_changed_race(&e) && tries < limit && start.elapsed() < budget => {
                tries += 1;
                // Worth a line: without it a retried unseal is invisible, and
                // the difference between "this machine races occasionally" and
                // "this machine races every time" is the whole diagnosis.
                eprintln!(
                    "irlume: TPM policy session lost to a concurrent PCR extend; \
                     retrying unseal ({tries}/{limit})"
                );
            }
            other => return other,
        }
    }
}

/// Unseal a literal-`PolicyPCR` envelope: replay the bound PCRs into a policy
/// session and unseal.
#[allow(clippy::redundant_closure_call)]
fn unseal_literal(env: &SealedEnvelope, mode: SrkMode) -> Result<Zeroizing<Vec<u8>>> {
    let mut ctx = open_context()?;

    with_envelope_parent(&mut ctx, env, mode, |ctx, srk| {
        let public = Public::unmarshall(&env.public).map_err(tpm_err)?;
        let private = Private::try_from(env.private.clone()).map_err(tpm_err)?;

        let sealed_handle = ctx
            .execute_with_nullauth_session(|ctx| ctx.load(*srk, private, public))
            .map_err(tpm_err)?;

        // Scoped fallible region so the loaded object is flushed on every exit.
        let result: Result<Zeroizing<Vec<u8>>> = (|| {
            with_session(ctx, Some(*srk), SessionType::Policy, |ctx, session| {
                if !env.pcrs.is_empty() {
                    let sel = pcr_selection(&env.pcrs)?;
                    let policy = PolicySession::try_from(session).map_err(tpm_err)?;
                    ctx.policy_pcr(policy, Digest::default(), sel)
                        .map_err(retryable_tpm_err)?;
                }
                let data = ctx
                    .execute_with_session(Some(session), |ctx| ctx.unseal(sealed_handle.into()))
                    .map_err(|e| policy_aware_err(ctx, e, env))?;
                Ok(Zeroizing::new(data.to_vec()))
            })
        })();

        let _ = ctx.flush_context(sealed_handle.into());
        result
    })
}

// ---------------------------------------------------------------------------
// Tier 1: signed-PCR PolicyAuthorize (systemd UKI / systemd-boot).
// ---------------------------------------------------------------------------

/// Seal `secret` under a `PolicyAuthorize` over systemd's PCR-signing public
/// key. The object's `authPolicy` commits only to that key's Name (not to any
/// concrete PCR value), so any PCR state for which systemd has shipped a valid
/// signature can unseal. Binds exactly the PCRs systemd signs (read from the
/// signature file, typically PCR 11). Uses an empty `policyRef`, matching
/// systemd's convention. [`seal`] no longer writes this policy; tests use it
/// to build the envelopes earlier releases wrote.
#[cfg(test)]
pub(crate) fn seal_authorized(secret: &[u8]) -> Result<SealedEnvelope> {
    let sensitive = SensitiveData::try_from(secret).map_err(tpm_err)?;
    let pubkey_pem = crate::pcrsig::load_pubkey_pem()?;
    let pcrs = crate::pcrsig::signed_pcrs(crate::pcrsig::DEFAULT_BANK)
        .ok_or_else(|| Error::Policy("signed-PCR file has no usable signatures".into()))?;
    let policy_ref: Vec<u8> = Vec::new();

    let mut ctx = open_context()?;
    let pcr_values = read_pcr_values(&mut ctx, &pcrs)?;

    // The authorized policy depends only on the signing key's Name + policyRef.
    let key_name = {
        let key_handle = load_external_pubkey(&mut ctx, &pubkey_pem)?;
        let name = ctx.tr_get_name(key_handle.into()).map_err(tpm_err);
        let _ = ctx.flush_context(key_handle.into());
        name?
    };
    let auth_policy = authorize_policy_digest(key_name.value(), &policy_ref)?;

    with_srk(&mut ctx, |ctx, srk| {
        let tmpl = sealed_template(auth_policy.clone())?;
        let created = with_session(ctx, Some(*srk), SessionType::Hmac, |ctx, session| {
            ctx.execute_with_session(Some(session), |ctx| {
                ctx.create(*srk, tmpl, None, Some(sensitive), None, None)
            })
            .map_err(tpm_err)
        })?;

        Ok(SealedEnvelope {
            // This layer seals bytes and does not know what they mean; the
            // keyring layer stamps the real kind before saving.
            secret: crate::envelope::SecretKind::default(),
            version: crate::envelope::CURRENT_VERSION,
            policy: PolicyKind::Authorized {
                pubkey_pem: pubkey_pem.clone(),
                policy_ref: policy_ref.clone(),
            },
            pcrs: pcrs.clone(),
            public: created.out_public.marshall().map_err(tpm_err)?,
            private: created.out_private.to_vec(),
            pcr_values: pcr_values.clone(),
            password_wrap: None,
            uid: None,
            parent: None,
        })
    })
}

/// Unseal a `PolicyAuthorize`-bound object: replay `PolicyPCR` over the current
/// PCRs, find a signature whose authorized policy matches the resulting digest,
/// verify it under the public key, and run `PolicyAuthorize` to satisfy the
/// object's policy.
#[allow(clippy::redundant_closure_call)]
fn unseal_authorized(
    env: &SealedEnvelope,
    pubkey_pem: &str,
    policy_ref: &[u8],
    mode: SrkMode,
) -> Result<Zeroizing<Vec<u8>>> {
    // Load and parse signed-PCR policy artifacts before opening the TPM so
    // `/dev/tpm0` is never held across filesystem I/O (matching
    // `unseal_pcrlock` and `diagnose_pcrs`).
    let sigs = crate::pcrsig::load_signatures(crate::pcrsig::DEFAULT_BANK)?;
    let mut ctx = open_context()?;

    with_envelope_parent(&mut ctx, env, mode, |ctx, srk| {
        with_session(ctx, Some(*srk), SessionType::Policy, |ctx, session| {
            let policy_session = PolicySession::try_from(session).map_err(tpm_err)?;

            // 1. Fold the current PCR state in and read the resulting policy
            //    digest, the "approved policy" that must carry a signature.
            let sel = pcr_selection(&env.pcrs)?;
            ctx.policy_pcr(policy_session, Digest::default(), sel)
                .map_err(retryable_tpm_err)?;
            let approved = ctx.policy_get_digest(policy_session).map_err(tpm_err)?;

            // 2. Find candidate signatures for exactly this PCR set + policy digest.
            let candidates: Vec<_> =
                crate::pcrsig::all_for_policy(&sigs, &env.pcrs, approved.value()).collect();
            if candidates.is_empty() {
                return Err(Error::Policy(
                    "no signed PCR policy matches the current boot state \
                     (kernel/UKI not yet enrolled; re-sign required)"
                        .into(),
                ));
            }

            // 3. Verify a candidate signature over aHash = H(approvedPolicy ‖ ref)
            //    under the envelope's public key, yielding a verification ticket.
            //    When multiple signatures exist for the same (pcrs, pol) (e.g.
            //    dual-signed during key rotation), try each candidate until one
            //    verifies. The key is flushed as soon as the ticket exists,
            //    BEFORE the sealed object is loaded: the ticket and the key's
            //    Name are all PolicyAuthorize needs, so the conversation never
            //    holds more than one transient object at a time. On the raw
            //    device that leaves a minimum chip (three transient slots) two
            //    free slots for concurrent resource-manager clients (ADR-0026).
            let key_handle = load_external_pubkey(ctx, pubkey_pem)?;
            let verified: Result<(
                tss_esapi::structures::Name,
                tss_esapi::structures::VerifiedTicket,
            )> = (|| {
                let key_name = ctx.tr_get_name(key_handle.into()).map_err(tpm_err)?;
                let digest = a_hash(approved.value(), policy_ref)?;
                let mut last_err = None;
                for sig in candidates {
                    let signature = match PublicKeyRsa::try_from(sig.sig.clone())
                        .and_then(|rsa_sig| RsaSignature::create(HashingAlgorithm::Sha256, rsa_sig))
                    {
                        Ok(rsa_sig) => Signature::RsaSsa(rsa_sig),
                        Err(e) => {
                            last_err = Some(tpm_err(e));
                            continue;
                        }
                    };
                    match ctx.verify_signature(key_handle, digest.clone(), signature) {
                        Ok(ticket) => return Ok((key_name, ticket)),
                        Err(e) => last_err = Some(tpm_err(e)),
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    Error::Policy(
                        "no candidate PCR signature verified against the envelope key".into(),
                    )
                }))
            })();
            let _ = ctx.flush_context(key_handle.into());
            let (key_name, ticket) = verified?;

            // 4. Authorize: rewrite the session policy to the key-bound
            //    value, which equals the object's authPolicy.
            let ref_nonce = Nonce::try_from(policy_ref.to_vec()).map_err(tpm_err)?;
            ctx.policy_authorize(
                policy_session,
                approved.clone(),
                ref_nonce,
                &key_name,
                ticket,
            )
            .map_err(tpm_err)?;

            // 5. Load the sealed object and unseal it under the now-satisfied
            //    policy session. Scoped so the object is flushed on every exit.
            let public = Public::unmarshall(&env.public).map_err(tpm_err)?;
            let private = Private::try_from(env.private.clone()).map_err(tpm_err)?;
            let sealed_handle = ctx
                .execute_with_nullauth_session(|ctx| ctx.load(*srk, private, public))
                .map_err(tpm_err)?;
            let data = ctx
                .execute_with_session(Some(session), |ctx| ctx.unseal(sealed_handle.into()))
                .map_err(|e| policy_aware_err(ctx, e, env));
            let _ = ctx.flush_context(sealed_handle.into());
            Ok(Zeroizing::new(data?.to_vec()))
        })
    })
}

/// Load an external RSA public key (SPKI PEM) into the TPM under the Owner
/// hierarchy so its Name can be taken and signatures verified against it.
/// The hierarchy matters: `TPM2_VerifySignature` over a key loaded under the
/// Null hierarchy yields a null verification ticket, which `TPM2_PolicyAuthorize`
/// rejects with `TPM_RC_VALUE` on both swtpm and real TPMs, so the Tier-1
/// signed-PCR unseal always fell back. Loading under Owner produces a ticket
/// PolicyAuthorize accepts. The key's Name (which the sealed object's authPolicy
/// commits to) is hierarchy-independent, so this does not change the policy.
fn load_external_pubkey(ctx: &mut Context, pubkey_pem: &str) -> Result<KeyHandle> {
    let public = rsa_pem_to_public(pubkey_pem)?;
    ctx.load_external_public(public, Hierarchy::Owner)
        .map_err(tpm_err)
}

/// Parse a SubjectPublicKeyInfo PEM into the RSA modulus and exponent.
///
/// Pure and unit-tested against a real key fixture. Strictly validates the
/// public SPKI/PKCS#1 structure via `der`/`spki` before either loading the key
/// into the TPM (`rsa_pem_to_public`) or constructing a public verification key
/// for policy diagnosis (`authorized_rsa_key`).
fn rsa_spki_parts(pubkey_pem: &str) -> Result<(Vec<u8>, u32)> {
    use der::asn1::ObjectIdentifier;
    use der::asn1::UintRef;
    use der::{Decode, Sequence};
    use spki::SubjectPublicKeyInfoOwned;

    /// PKCS#1 RSAPublicKey: SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    #[derive(Sequence)]
    struct RsaPublicKey<'a> {
        n: UintRef<'a>,
        e: UintRef<'a>,
    }

    // der 0.8.2's streaming PEM reader does not enforce complete nested values.
    // Decode the envelope first, then use the strict DER reader so an illicit
    // AlgorithmIdentifier field cannot be consumed as the outer public key.
    let (label, bytes) = der::pem::decode_vec(pubkey_pem.as_bytes())
        .map_err(|e| Error::Policy(format!("parse PCR public key: {e}")))?;
    if label != "PUBLIC KEY" {
        return Err(Error::Policy(
            "PCR public key must use the PUBLIC KEY PEM label".into(),
        ));
    }
    let spki = SubjectPublicKeyInfoOwned::from_der(&bytes)
        .map_err(|e| Error::Policy(format!("parse PCR public key: {e}")))?;
    // The previous decoder (the rsa crate) rejected non-RSA AlgorithmIdentifiers;
    // keep that strictness: a non-RSA SPKI whose BIT STRING happened to hold a
    // PKCS#1 sequence must never load as an RSA TPM key. RFC 3279 requires
    // rsaEncryption parameters to be NULL (absent-or-NULL is what the
    // RustCrypto decoders accept).
    const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return Err(Error::Policy(
            "PCR public key is not an RSA key (unexpected algorithm OID)".into(),
        ));
    }
    if let Some(params) = &spki.algorithm.parameters {
        if !params.is_null() {
            return Err(Error::Policy(
                "PCR public key has non-NULL rsaEncryption parameters".into(),
            ));
        }
    }
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| Error::Policy("PCR public key bit string is not byte aligned".into()))?;
    let key = RsaPublicKey::from_der(key_bytes)
        .map_err(|e| Error::Policy(format!("parse PCR public key: {e}")))?;
    let e = key.e.as_bytes();
    if e.is_empty() || e.len() > 4 {
        return Err(Error::Policy("PCR key exponent too large".into()));
    }
    let mut buf = [0u8; 4];
    buf[4 - e.len()..].copy_from_slice(e);
    Ok((key.n.as_bytes().to_vec(), u32::from_be_bytes(buf)))
}

/// Build a tss-esapi `Public` for an external RSA verification key from a
/// SubjectPublicKeyInfo PEM.
fn rsa_pem_to_public(pubkey_pem: &str) -> Result<Public> {
    let (modulus, exponent_raw) = rsa_spki_parts(pubkey_pem)?;
    let key_bits = match modulus.len() * 8 {
        2048 => RsaKeyBits::Rsa2048,
        3072 => RsaKeyBits::Rsa3072,
        4096 => RsaKeyBits::Rsa4096,
        other => {
            return Err(Error::Policy(format!(
                "unsupported PCR key size: {other} bits"
            )))
        }
    };
    let exponent = RsaExponent::create(exponent_raw).map_err(tpm_err)?;

    let attrs = ObjectAttributesBuilder::new()
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_decrypt(false)
        .with_restricted(false)
        .with_fixed_tpm(false)
        .with_fixed_parent(false)
        .with_sensitive_data_origin(false)
        .build()
        .map_err(tpm_err)?;

    // Null scheme: the verification scheme (RSASSA/SHA-256) is supplied per
    // operation in the `Signature` passed to `verify_signature`.
    let params = PublicRsaParameters::new(
        SymmetricDefinitionObject::Null,
        RsaScheme::create(RsaSchemeAlgorithm::Null, None).map_err(tpm_err)?,
        key_bits,
        exponent,
    );

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_rsa_parameters(params)
        .with_rsa_unique_identifier(PublicKeyRsa::try_from(modulus).map_err(tpm_err)?)
        .build()
        .map_err(tpm_err)
}

/// Compute the object `authPolicy` produced by `TPM2_PolicyAuthorize` from an
/// empty starting policy: reset to a zero digest, fold in the command code + the
/// signing key's Name, then the policyRef. Mirrors the TPM2 spec so we don't
/// need a null verification ticket in a trial session.
#[cfg(test)]
fn authorize_policy_digest(key_name: &[u8], policy_ref: &[u8]) -> Result<Digest> {
    let mut h = Sha256::new();
    h.update([0u8; 32]); // reset to Zero Digest (SHA-256 size)
    h.update(TPM_CC_POLICY_AUTHORIZE);
    h.update(key_name);
    let d1 = h.finalize();

    let mut h2 = Sha256::new();
    h2.update(d1);
    h2.update(policy_ref);
    Digest::try_from(h2.finalize().to_vec()).map_err(tpm_err)
}

/// aHash = H(approvedPolicy ‖ policyRef), the message a PolicyAuthorize
/// signature must cover.
fn a_hash(approved_policy: &[u8], policy_ref: &[u8]) -> Result<Digest> {
    let mut h = Sha256::new();
    h.update(approved_policy);
    h.update(policy_ref);
    Digest::try_from(h.finalize().to_vec()).map_err(tpm_err)
}

/// Build an RSA public verification key from an envelope's `pubkey_pem` with
/// the same SPKI validation and key-size bounds as [`rsa_pem_to_public`].
fn authorized_rsa_key(pubkey_pem: &str) -> Result<rsa::PublicKey> {
    let (modulus, exponent) = rsa_spki_parts(pubkey_pem)?;
    match modulus.len() * 8 {
        2048 | 3072 | 4096 => {}
        other => {
            return Err(Error::Policy(format!(
                "unsupported PCR key size: {other} bits"
            )));
        }
    }
    rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(&modulus),
        rsa::BoxedUint::from(u64::from(exponent)),
        2048..=4096,
    )
    .map_err(|_| Error::Policy("PCR public key has an unusable RSA modulus or exponent".into()))
}

/// Verify an RSASSA-PKCS1-v1_5 / SHA-256 signature over `a_hash` under `key`
/// (matching `TPM2_VerifySignature` with `TPM_ALG_RSASSA` + `TPM_ALG_SHA256`).
fn verify_authorized_signature(key: &rsa::PublicKey, digest: &Digest, sig: &[u8]) -> bool {
    key.verify(rsa::Pkcs1v15Sign::new::<Sha256>(), digest.value(), sig)
        .is_ok()
}

/// Exercise the pure (no-TPM) parsers that `irlumed` runs on a loaded
/// [`SealedEnvelope`]: version check, policy strength ranking, `TPM2B_PUBLIC`
/// unmarshalling, `TPM2B_PRIVATE` framing, hex decoding of `parent.name`, and
/// RSA SPKI PEM parsing for [`PolicyKind::Authorized`] envelopes (both TPM
/// external-key construction and software verification key parsing).
///
/// Every present field parser runs even when an earlier field is malformed so
/// fuzz targets reach later parsers on partially valid envelopes; the first
/// error encountered (if any) is returned. Does not touch the TPM or run
/// Argon2 on `password_wrap`.
///
/// # Errors
/// Returns the first [`Error::Protocol`], [`Error::Tpm`], or [`Error::Policy`]
/// reported by any field parser.
pub fn parse_envelope_fields(env: &SealedEnvelope) -> Result<()> {
    let mut first_err: Option<Error> = None;
    let mut record = |res: Result<()>| {
        if first_err.is_none() {
            if let Err(err) = res {
                first_err = Some(err);
            }
        }
    };

    record(env.validate_version());
    let _ = env.strength_rank();
    record(Public::unmarshall(&env.public).map(|_| ()).map_err(tpm_err));
    record(
        Private::try_from(env.private.clone())
            .map(|_| ())
            .map_err(tpm_err),
    );
    if let Some(parent) = &env.parent {
        record(
            irlume_common::decode_hex(&parent.name)
                .map(|_| ())
                .ok_or_else(|| Error::Protocol("parent key name is not valid hex".into())),
        );
    }
    if let PolicyKind::Authorized { pubkey_pem, .. } = &env.policy {
        record(rsa_pem_to_public(pubkey_pem).map(|_| ()));
        record(authorized_rsa_key(pubkey_pem).map(|_| ()));
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Tier 2: systemd-pcrlock PolicyAuthorizeNV (GRUB2 + Secure Boot/dbx).
//
// `systemd-pcrlock make-policy` predicts acceptable PCR states from the TPM
// event log and writes the resulting "super PCR" policy digest (marshalled
// TPMT_HA: 2-byte alg id + SHA-256 digest) into a TPM NV index recorded in
// `/var/lib/systemd/pcrlock.json`. The seal/unseal scheme follows systemd's
// `src/shared/tpm2-util.c` and `src/pcrlock/pcrlock.c` (LGPL-2.1-or-later):
//   * Seal: compute authPolicy via a trial `PolicyAuthorizeNV` over the
//     written NV index (whose Name includes TPMA_NV_WRITTEN), then create
//     the policy-only sealed object under the SRK.
//   * Unseal: start a live Policy session, replay one `PolicyPCR` over all
//     single-value PCRs, then for each multi-value PCR (ascending) run live
//     `PolicyPCR` followed by `PolicyOR` (flat for <= 8 branches, or
//     systemd's balanced 8-way nested `PolicyOR` tree up to 5 levels for > 8
//     branches), then owner-auth `PolicyAuthorizeNV`, then `Unseal`.
// Re-running `make-policy` after firmware/dbx updates rewrites the NV index
// without resealing the object. `Context::policy_authorize_nv` is supplied by
// the pinned `tss-esapi` fork in `[patch.crates-io]`.
// ---------------------------------------------------------------------------

/// systemd's pcrlock prediction, read from `/var/lib/systemd/pcrlock.json`.
const PCRLOCK_JSON: &str = "/var/lib/systemd/pcrlock.json";

/// Upper bound on `pcrlock.json` (16 MiB): covers 32,768-branch nested
/// PolicyOR predictions while keeping FIFOs, devices, or oversized files from
/// hanging or exhausting memory in `irlumed`.
const MAX_PCRLOCK_JSON_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum digests accepted by a single `TPM2_PolicyOR` command
/// (`TPM2_POLICY_OR_MAX_BRANCHES` in systemd).
const POLICY_OR_MAX_BRANCHES: usize = 8;

/// Maximum nesting levels for a balanced `PolicyOR` tree
/// (`TPM2_POLICY_OR_MAX_DEPTH` in systemd; 8^5 = 32,768 alternatives per PCR).
const POLICY_OR_MAX_DEPTH: usize = 5;

/// Number of `PolicyOR` groups needed to fold `n` nodes up one tree level.
fn policy_or_n_groups(n: usize) -> usize {
    n.div_ceil(POLICY_OR_MAX_BRANCHES)
}

/// Number of nested `PolicyOR` levels needed to fold `n` branches to one root.
fn policy_or_depth(mut n: usize) -> usize {
    let mut depth = 0;
    while n > 1 {
        n = policy_or_n_groups(n);
        depth += 1;
    }
    depth
}

/// Whether `n` alternative branches fit within [`POLICY_OR_MAX_DEPTH`] levels.
fn policy_or_branches_supported(n: usize) -> bool {
    n > 0 && policy_or_depth(n) <= POLICY_OR_MAX_DEPTH
}

/// Evenly distribute `level` across `policy_or_n_groups(level.len())` groups,
/// matching systemd's `tpm2_policy_or_tree_group_slice` so the first `n % g`
/// groups take one extra element and no single-branch OR occurs.
fn policy_or_group_slice<T>(level: &[T], group: usize) -> &[T] {
    let n = level.len();
    let g = policy_or_n_groups(n);
    let base = n / g;
    let rem = n % g;
    let size = base + usize::from(group < rem);
    let start = if group < rem {
        group * (base + 1)
    } else {
        rem * (base + 1) + (group - rem) * base
    };
    &level[start..start + size]
}

/// Inverse of [`policy_or_group_slice`]: which group in a level of `n` nodes
/// contains `index` (matches systemd's `tpm2_policy_or_tree_group_of`).
fn policy_or_group_of(n: usize, index: usize) -> usize {
    let g = policy_or_n_groups(n);
    let base = n / g;
    let rem = n % g;
    let first_big = rem * (base + 1);
    if index < first_big {
        index / (base + 1)
    } else {
        rem + (index - first_big) / base
    }
}

/// Materialized balanced 8-way `PolicyOR` tree: `levels[0]` holds the leaves,
/// each subsequent level holds the flat `PolicyOR` digest of each group below,
/// and the final level holds the single root digest.
#[derive(Clone)]
struct PolicyOrTree {
    levels: Vec<Vec<Digest>>,
}

impl PolicyOrTree {
    fn build(branches: Vec<Digest>) -> Result<Self> {
        let n = branches.len();
        if n == 0 {
            return Err(Error::Policy(
                "PolicyOR requires at least one branch".into(),
            ));
        }
        if !policy_or_branches_supported(n) {
            return Err(Error::Policy(format!(
                "PolicyOR over {n} branches exceeds the {POLICY_OR_MAX_DEPTH}-level limit"
            )));
        }
        if n <= POLICY_OR_MAX_BRANCHES {
            let root = policy_or_digest(&branches)?;
            return Ok(Self {
                levels: vec![branches, vec![root]],
            });
        }
        let depth = policy_or_depth(n);
        let mut levels = Vec::with_capacity(depth + 1);
        levels.push(branches);
        for _ in 0..depth {
            let prev = levels
                .last()
                .ok_or_else(|| Error::Policy("empty PolicyOR tree".into()))?;
            let n_groups = policy_or_n_groups(prev.len());
            let mut next = Vec::with_capacity(n_groups);
            for g in 0..n_groups {
                next.push(policy_or_digest(policy_or_group_slice(prev, g))?);
            }
            levels.push(next);
        }
        Ok(Self { levels })
    }

    fn leaves(&self) -> &[Digest] {
        &self.levels[0]
    }

    fn root(&self) -> &Digest {
        &self.levels[self.levels.len() - 1][0]
    }
}

#[cfg(test)]
fn policy_or_tree_digest(branches: &[Digest]) -> Result<Digest> {
    if branches.is_empty() {
        return Err(Error::Policy(
            "PolicyOR requires at least one branch".into(),
        ));
    }
    if !policy_or_branches_supported(branches.len()) {
        return Err(Error::Policy(format!(
            "PolicyOR over {} branches exceeds the {POLICY_OR_MAX_DEPTH}-level limit",
            branches.len()
        )));
    }
    if branches.len() <= POLICY_OR_MAX_BRANCHES {
        return policy_or_digest(branches);
    }
    Ok(PolicyOrTree::build(branches.to_vec())?.root().clone())
}

#[derive(serde::Deserialize)]
struct PcrlockJson {
    #[serde(rename = "pcrBank")]
    pcr_bank: String,
    #[serde(rename = "pcrValues")]
    pcr_values: Vec<PcrlockEntry>,
    /// The self-referential policy NV index, absent when `make-policy` ran
    /// without allocating one (e.g. `--recovery-pin=yes` setups).
    #[serde(rename = "nvIndex", default)]
    nv_index: Option<u64>,
}

#[derive(serde::Deserialize)]
struct PcrlockEntry {
    pcr: u32,
    /// One or more allowed SHA-256 PCR values (hex), as predicted by make-policy.
    values: Vec<String>,
}

/// A usable prediction's association and firmware-binding rank. This is file
/// evidence for migration decisions, not proof that the TPM accepts the policy.
struct PcrlockBinding {
    nv_index: u32,
    rank: u8,
}

impl PcrlockJson {
    fn binding(&self) -> Option<PcrlockBinding> {
        let nv_index = u32::try_from(self.nv_index?).ok()?;
        NvIndexTpmHandle::new(nv_index).ok()?;
        // Validate every entry before calling an OS-only policy weak. The
        // parser checks the bank and nonempty mask; hex32 is also used by the
        // real policy replay. Duplicates and unsupported PCRs/OR depth cannot
        // describe a usable systemd super-PCR policy.
        let mut seen = [false; 24];
        for entry in &self.pcr_values {
            pcr_slot(entry.pcr).ok()?;
            let selected = seen.get_mut(entry.pcr as usize)?;
            if *selected || !policy_or_branches_supported(entry.values.len()) {
                return None;
            }
            *selected = true;
            for value in &entry.values {
                hex32(value).ok()?;
            }
        }
        let pcrs: Vec<_> = self.pcr_values.iter().map(|e| e.pcr).collect();
        Some(PcrlockBinding {
            nv_index,
            rank: if crate::envelope::binds_firmware_state(&pcrs) {
                PolicyKind::PcrlockNv { nv_index }.strength_rank()
            } else {
                0
            },
        })
    }
}

fn read_pcrlock_json() -> Result<PcrlockJson> {
    // IRLUME_PCRLOCK_JSON redirects the prediction file, like the other
    // sandbox overrides; tests provision a TPM and point this at a fixture.
    let path = std::env::var("IRLUME_PCRLOCK_JSON").unwrap_or_else(|_| PCRLOCK_JSON.to_string());
    let raw = crate::envelope::read_bounded(std::path::Path::new(&path), MAX_PCRLOCK_JSON_BYTES)
        .map_err(|e| {
            Error::Policy(format!(
                "cannot read {path}: {e} (run `systemd-pcrlock make-policy` first)"
            ))
        })?;
    parse_pcrlock_json(&raw, &path)
}

/// Parse and validate a pcrlock prediction. Rejects a policy that would provide
/// no measured-boot protection: an empty protection mask (zero PCRs) or any PCR
/// entry with no predicted values. `systemd-pcrlock make-policy` emits an empty
/// mask when nothing in the boot chain correlates with its components ("Set of
/// PCRs to use for policy is empty. Generated policy will not provide any
/// protection"); binding a secret to that is a false sense of security, so both
/// seal (refuse to arm) and unseal (fail-safe to the password) reject it here.
fn parse_pcrlock_json(raw: &[u8], source: &str) -> Result<PcrlockJson> {
    // `source` is the path the bytes came from (the IRLUME_PCRLOCK_JSON
    // override or the default), so the error names the file actually read.
    let plock: PcrlockJson = serde_json::from_slice(raw)
        .map_err(|e| Error::Policy(format!("malformed {source}: {e}")))?;
    if plock.pcr_bank != "sha256" {
        return Err(Error::Policy(format!(
            "pcrlock bank is {:?}; only sha256 is supported",
            plock.pcr_bank
        )));
    }
    if plock.pcr_values.is_empty() || plock.pcr_values.iter().any(|e| e.values.is_empty()) {
        return Err(Error::Policy(
            "pcrlock policy covers no PCRs (empty protection mask); it would provide no \
             measured-boot protection. Re-run `systemd-pcrlock make-policy` with a full \
             component set, or arm a literal-PCR / signed-PCR seal instead."
                .into(),
        ));
    }
    Ok(plock)
}

fn hex32(s: &str) -> Result<[u8; 32]> {
    let bytes = irlume_common::decode_hex(s)
        .ok_or_else(|| Error::Policy("bad hex in pcrlock.json PCR value".into()))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| Error::Policy("pcrlock PCR value is not 32 bytes".into()))
}

/// The `pcrDigest` a `TPM2_PolicyPCR` commits to for a selection: SHA-256 over
/// the selected PCR values, concatenated in ascending PCR order (the order the
/// TPM itself uses). `values` must already be in that order.
fn pcr_composite_digest(values: &[[u8; 32]]) -> Result<Digest> {
    let mut h = Sha256::new();
    for v in values {
        h.update(v);
    }
    Digest::try_from(h.finalize().to_vec()).map_err(tpm_err)
}

fn try_nv_index_handle(ctx: &mut Context, nv_index: u32) -> Result<Option<NvIndexHandle>> {
    let tpm_handle = NvIndexTpmHandle::new(nv_index).map_err(tpm_err)?;
    let wanted = TpmHandle::NvIndex(tpm_handle);
    // Same quiet-probe rationale as the SRK (#601): an undefined NV index is
    // the pcrlock-not-provisioned state, not an error worth three esys lines.
    if !handle_present(ctx, wanted)? {
        return Ok(None);
    }
    let obj: ObjectHandle = ctx.tr_from_tpm_public(wanted).map_err(tpm_err)?;
    Ok(Some(NvIndexHandle::from(obj)))
}

fn nv_index_handle(ctx: &mut Context, nv_index: u32) -> Result<NvIndexHandle> {
    try_nv_index_handle(ctx, nv_index)?.ok_or_else(|| {
        Error::Tpm(format!(
            "NV index {nv_index:#x} is not defined on this TPM (pcrlock not provisioned)"
        ))
    })
}

/// One step of a systemd super-PCR policy, replayable in a trial session to
/// derive intermediate digests (the OR-branch digests the live session needs).
#[cfg(test)]
#[derive(Clone)]
enum PolicyStep {
    /// `TPM2_PolicyPCR` over `sel` committing to the given composite `digest`.
    Pcr { sel: Vec<u32>, digest: Digest },
    /// `TPM2_PolicyOR` over precomputed branch digests (flat or nested tree).
    Or(Vec<Digest>),
}

/// `TPM_CC_PolicyPCR`, TCG TPM 2.0 Library Part 2 "Structures", command codes.
const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
/// `TPM_CC_PolicyOR`.
const TPM_CC_POLICY_OR: u32 = 0x0000_0171;
/// `TPM_ALG_SHA256`.
const TPM_ALG_SHA256: u16 = 0x000B;

/// A `TPML_PCR_SELECTION` in the TPM's own wire encoding.
///
/// The policy digest is taken over the marshalled structure, so this has to
/// match the TPM byte for byte: `UINT32 count`, then per selection a
/// `TPMI_ALG_HASH` (UINT16), a `UINT8 sizeofSelect`, and that many bitmap
/// bytes, PCR n living in bit n%8 of byte n/8. Part 2 §10.9.7.
fn marshal_pcr_selection(pcrs: &[u32]) -> Vec<u8> {
    // Three bytes covers PCRs 0-23, which is every PCR irlume will select; the
    // TPM reports sizeofSelect=3 for SHA-256 on every part we have measured.
    let mut bitmap = [0u8; 3];
    for &p in pcrs {
        if let Some(byte) = bitmap.get_mut((p / 8) as usize) {
            *byte |= 1 << (p % 8);
        }
    }
    let mut out = Vec::with_capacity(4 + 2 + 1 + bitmap.len());
    out.extend_from_slice(&1u32.to_be_bytes()); // one selection: SHA-256
    out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    out.push(bitmap.len() as u8);
    out.extend_from_slice(&bitmap);
    out
}

/// `TPM2_PolicyPCR`'s effect on a policy digest, computed without a TPM.
///
/// Part 3 §23.7 eq. 20: `policyDigest_new := H(policyDigest_old ||
/// TPM_CC_PolicyPCR || pcrs || pcrDigest)`. In a trial session the TPM uses the
/// supplied `pcrDigest` rather than reading PCRs, which is exactly the case
/// this replaces, so the two must agree; `software_digests_match_a_trial_session`
/// asserts that against real hardware.
fn policy_pcr_digest(old: &Digest, pcrs: &[u32], pcr_digest: &Digest) -> Result<Digest> {
    let mut h = Sha256::new();
    h.update(old.value());
    h.update(TPM_CC_POLICY_PCR.to_be_bytes());
    h.update(marshal_pcr_selection(pcrs));
    h.update(pcr_digest.value());
    Digest::try_from(h.finalize().to_vec()).map_err(tpm_err)
}

/// `TPM2_PolicyOR`'s effect on a policy digest, computed without a TPM.
///
/// Part 3 §23.6 NOTE 2: the running digest is RESET to zero first, then
/// `H(0...0 || TPM_CC_PolicyOR || digests)` where `digests` is the branch
/// digests concatenated, values only. The reset is why an OR erases whatever
/// came before it, and why the prefix has to be replayed per branch.
fn policy_or_digest(branches: &[Digest]) -> Result<Digest> {
    let mut h = Sha256::new();
    h.update([0u8; 32]);
    h.update(TPM_CC_POLICY_OR.to_be_bytes());
    for b in branches {
        h.update(b.value());
    }
    Digest::try_from(h.finalize().to_vec()).map_err(tpm_err)
}

/// Replay `steps` in software and return the resulting policy digest.
///
/// This is what a trial session was doing, without the TPM. The derivation cost
/// one trial session per predicted branch, measured at 8.2s on a ThinkPad X13
/// (17 branches on a discrete TPM), which is why it had to be memoized and then
/// warmed at startup; in software it is a handful of SHA-256 blocks (#248).
/// TCG Part 3 §23.19 says PolicyGetDigest ALLOWS the TPM to precompute a
/// policy, not that it is required, and systemd computes the same values the
/// same way.
#[cfg(test)]
fn software_replay(steps: &[PolicyStep]) -> Result<Digest> {
    let mut digest = Digest::try_from(vec![0u8; 32]).map_err(tpm_err)?;
    for step in steps {
        digest = match step {
            PolicyStep::Pcr { sel, digest: pcr } => policy_pcr_digest(&digest, sel, pcr)?,
            PolicyStep::Or(branches) => policy_or_tree_digest(branches)?,
        };
    }
    Ok(digest)
}

/// Run `steps` in a fresh trial session and return the resulting policy digest.
///
/// No longer on any hot path: [`software_replay`] computes the same values
/// without the TPM. Kept because it is the ORACLE that proves it does, in
/// `software_digests_match_a_trial_session`.
/// Test-only, so a future edit that puts a trial session back on the hot path
/// has to say so explicitly.
#[cfg(test)]
fn trial_replay(ctx: &mut Context, steps: &[PolicyStep]) -> Result<Digest> {
    with_session(ctx, None, SessionType::Trial, |ctx, session| {
        let policy = PolicySession::try_from(session).map_err(tpm_err)?;
        for step in steps {
            match step {
                PolicyStep::Pcr { sel, digest } => {
                    ctx.policy_pcr(policy, digest.clone(), pcr_selection(sel)?)
                        .map_err(tpm_err)?;
                }
                PolicyStep::Or(branches) => {
                    ctx.policy_or(policy, digest_list(branches)?)
                        .map_err(tpm_err)?;
                }
            }
        }
        ctx.policy_get_digest(policy).map_err(tpm_err)
    })
}

fn raw_digest_list(digests: &[Digest]) -> tss_esapi::Result<DigestList> {
    let mut list = DigestList::new();
    for d in digests {
        list.add(d.clone())?;
    }
    Ok(list)
}

fn digest_list(digests: &[Digest]) -> Result<DigestList> {
    raw_digest_list(digests).map_err(tpm_err)
}

/// A single-value PCR group plus the ordered multi-value PCRs of a super policy.
#[derive(Clone)]
struct SuperPcr {
    /// Single-value PCRs, ascending (replayed live as one PolicyPCR at unseal).
    singles: Vec<u32>,
    /// Multi-value PCRs, ascending: the PCR and its PolicyOR tree.
    multis: Vec<(u32, PolicyOrTree)>,
    /// The final super-PCR policy digest written into the pcrlock NV index.
    #[cfg(test)]
    root: Digest,
}

/// Reconstruct systemd's super-PCR policy structure from the prediction
/// (mirrors `tpm2_calculate_policy_super_pcr`).
///
/// Pure: the branch digests are hash recurrences defined by TCG Part 3 (§23.7
/// for PolicyPCR, §23.6 for PolicyOR), so no TPM is consulted. When a PCR has
/// more than 8 predicted values, branches are folded into systemd's balanced
/// 8-way nested `PolicyOR` tree up to [`POLICY_OR_MAX_DEPTH`] levels.
fn build_super_pcr(plock: &PcrlockJson) -> Result<SuperPcr> {
    let mut entries: Vec<(u32, Vec<[u8; 32]>)> = plock
        .pcr_values
        .iter()
        .map(|e| {
            let vals = e
                .values
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>>>()?;
            Ok((e.pcr, vals))
        })
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by_key(|(pcr, _)| *pcr);
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(Error::Policy(
            "pcrlock policy lists the same PCR more than once".into(),
        ));
    }

    let singles: Vec<u32> = entries
        .iter()
        .filter(|(_, v)| v.len() == 1)
        .map(|(pcr, _)| *pcr)
        .collect();
    let single_values: Vec<[u8; 32]> = entries
        .iter()
        .filter(|(_, v)| v.len() == 1)
        .map(|(_, v)| v[0])
        .collect();

    let mut running = Digest::try_from(vec![0u8; 32]).map_err(tpm_err)?;
    if !singles.is_empty() {
        running = policy_pcr_digest(&running, &singles, &pcr_composite_digest(&single_values)?)?;
    }

    let mut multis: Vec<(u32, PolicyOrTree)> = Vec::new();
    for (pcr, values) in entries.iter().filter(|(_, v)| v.len() > 1) {
        if !policy_or_branches_supported(values.len()) {
            return Err(Error::Policy(format!(
                "PCR {pcr} has {} predicted values, exceeding the {POLICY_OR_MAX_DEPTH}-level PolicyOR limit",
                values.len()
            )));
        }
        let mut branches = Vec::with_capacity(values.len());
        for val in values {
            let pcr_digest = pcr_composite_digest(&[*val])?;
            branches.push(policy_pcr_digest(&running, &[*pcr], &pcr_digest)?);
        }
        let tree = PolicyOrTree::build(branches)?;
        running = tree.root().clone();
        multis.push((*pcr, tree));
    }

    Ok(SuperPcr {
        singles,
        multis,
        #[cfg(test)]
        root: running,
    })
}

enum ReplayOrError {
    Tpm(tss_esapi::Error),
    NoBranchMatch,
}

/// Replay one multi-value PCR's [`PolicyOrTree`] into a live policy session
/// right after `PolicyPCR(pcr)` updated the session digest (matches systemd's
/// `tpm2_policy_or`).
fn replay_policy_or(
    ctx: &mut Context,
    policy: PolicySession,
    tree: &PolicyOrTree,
) -> std::result::Result<(), ReplayOrError> {
    let leaves = tree.leaves();
    if leaves.len() <= POLICY_OR_MAX_BRANCHES {
        let list = raw_digest_list(leaves).map_err(ReplayOrError::Tpm)?;
        ctx.policy_or(policy, list).map_err(ReplayOrError::Tpm)?;
        return Ok(());
    }
    let current = ctx.policy_get_digest(policy).map_err(ReplayOrError::Tpm)?;
    let Some(mut index) = leaves.iter().position(|d| d.value() == current.value()) else {
        return Err(ReplayOrError::NoBranchMatch);
    };
    for level in &tree.levels[..tree.levels.len() - 1] {
        let group = policy_or_group_of(level.len(), index);
        let slice = policy_or_group_slice(level, group);
        let list = raw_digest_list(slice).map_err(ReplayOrError::Tpm)?;
        ctx.policy_or(policy, list).map_err(ReplayOrError::Tpm)?;
        index = group;
    }
    Ok(())
}

/// Compute the sealed object's `authPolicy` (a `PolicyAuthorizeNV` over the NV
/// index) using a trial session. The index's Name (WRITTEN bit set once
/// make-policy has written it) fully determines the digest; the TPM reads it.
fn pcrlock_auth_policy(ctx: &mut Context, nv: NvIndexHandle) -> Result<Digest> {
    with_session(ctx, None, SessionType::Trial, |ctx, session| {
        let policy = PolicySession::try_from(session).map_err(tpm_err)?;
        ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.policy_authorize_nv(policy, NvAuth::Owner, nv)
        })
        .map_err(tpm_err)?;
        ctx.policy_get_digest(policy).map_err(tpm_err)
    })
}

/// Seal `secret` bound to the systemd-pcrlock NV index at `nv_index` using a
/// prediction already read from `pcrlock.json`.
fn seal_pcrlock(secret: &[u8], nv_index: u32, plock: &PcrlockJson) -> Result<SealedEnvelope> {
    let sensitive = SensitiveData::try_from(secret).map_err(tpm_err)?;
    let mut pcrs: Vec<u32> = plock.pcr_values.iter().map(|e| e.pcr).collect();
    pcrs.sort_unstable();

    let mut ctx = open_context()?;
    let pcr_values = read_pcr_values(&mut ctx, &pcrs)?;
    let nv = nv_index_handle(&mut ctx, nv_index)?;
    let auth_policy = pcrlock_auth_policy(&mut ctx, nv)?;

    with_seal_parent(&mut ctx, |ctx, srk, parent| {
        let tmpl = sealed_template(auth_policy.clone())?;
        let created = with_session(ctx, Some(*srk), SessionType::Hmac, |ctx, session| {
            ctx.execute_with_session(Some(session), |ctx| {
                ctx.create(*srk, tmpl, None, Some(sensitive), None, None)
            })
            .map_err(tpm_err)
        })?;

        Ok(SealedEnvelope {
            // This layer seals bytes and does not know what they mean; the
            // keyring layer stamps the real kind before saving.
            secret: crate::envelope::SecretKind::default(),
            version: crate::envelope::CURRENT_VERSION,
            policy: PolicyKind::PcrlockNv { nv_index },
            pcrs: pcrs.clone(),
            public: created.out_public.marshall().map_err(tpm_err)?,
            private: created.out_private.to_vec(),
            pcr_values: pcr_values.clone(),
            password_wrap: None,
            uid: None,
            parent,
        })
    })
}

/// Unseal a `PolicyAuthorizeNV`-bound object against `nv_index`: replay the live
/// super-PCR policy, run PolicyAuthorizeNV, and unseal.
#[allow(clippy::redundant_closure_call)]
fn unseal_pcrlock(
    env: &SealedEnvelope,
    nv_index: u32,
    mode: SrkMode,
) -> Result<Zeroizing<Vec<u8>>> {
    let plock = read_pcrlock_for_index(nv_index)?;
    let super_pcr = build_super_pcr(&plock)?;
    let mut ctx = open_context()?;
    let nv = nv_index_handle(&mut ctx, nv_index)?;

    with_envelope_parent(&mut ctx, env, mode, |ctx, srk| {
        let public = Public::unmarshall(&env.public).map_err(tpm_err)?;
        let private = Private::try_from(env.private.clone()).map_err(tpm_err)?;
        let sealed_handle = ctx
            .execute_with_nullauth_session(|ctx| ctx.load(*srk, private, public))
            .map_err(tpm_err)?;

        let result: Result<Zeroizing<Vec<u8>>> = (|| {
            with_session(ctx, Some(*srk), SessionType::Policy, |ctx, session| {
                let policy = PolicySession::try_from(session).map_err(tpm_err)?;

                // Super-PCR replay against LIVE PCRs (empty digest => the TPM
                // reads current PCRs). Single-value PCRs first as one PolicyPCR,
                // then each multi-value PCR: live PolicyPCR + PolicyOR (flat or
                // balanced nested tree) over the precomputed branch digests.
                if !super_pcr.singles.is_empty() {
                    ctx.policy_pcr(
                        policy,
                        Digest::default(),
                        pcr_selection(&super_pcr.singles)?,
                    )
                    .map_err(retryable_tpm_err)?;
                }
                for (pcr, tree) in &super_pcr.multis {
                    ctx.policy_pcr(policy, Digest::default(), pcr_selection(&[*pcr])?)
                        .map_err(retryable_tpm_err)?;
                    match replay_policy_or(ctx, policy, tree) {
                        Ok(()) => {}
                        Err(ReplayOrError::Tpm(e)) => return Err(policy_aware_err(ctx, e, env)),
                        Err(ReplayOrError::NoBranchMatch) => {
                            return Err(policy_mismatch_err(
                                ctx,
                                "live PCR state does not match any predicted pcrlock branch".into(),
                                env,
                            ));
                        }
                    }
                }

                ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
                    ctx.policy_authorize_nv(policy, NvAuth::Owner, nv)
                })
                .map_err(|e| policy_aware_err(ctx, e, env))?;

                let data = ctx
                    .execute_with_session(Some(session), |ctx| ctx.unseal(sealed_handle.into()))
                    .map_err(|e| policy_aware_err(ctx, e, env))?;
                Ok(Zeroizing::new(data.to_vec()))
            })
        })();

        let _ = ctx.flush_context(sealed_handle.into());
        result
    })
}

/// Test helper sealing directly under a provisioned pcrlock NV index.
#[cfg(test)]
pub(crate) fn seal_with_pcrlock(secret: &[u8], nv_index: u32) -> Result<SealedEnvelope> {
    let _ = SensitiveData::try_from(secret).map_err(tpm_err)?;
    let plock = read_pcrlock_json()?;
    seal_pcrlock(secret, nv_index, &plock)
}

/// The NV index of a usable systemd-pcrlock policy, or `None` when this
/// machine has none: `pcrlock.json` absent (the common case), unparseable,
/// rejected by the empty-policy guard, or carrying no NV index. [`seal`] uses
/// this to decide whether the Tier 2 rung exists on this machine.
pub fn pcrlock_provisioned() -> Option<u32> {
    let plock = read_pcrlock_json().ok()?;
    u32::try_from(plock.nv_index?).ok()
}

/// Read and validate `pcrlock.json` once for sealing: returns the NV index and
/// parsed prediction only when the policy covers a firmware-measured PCR.
fn read_pcrlock_for_sealing() -> Option<(u32, PcrlockJson)> {
    let plock = read_pcrlock_json().ok()?;
    let binding = plock.binding()?;
    (binding.rank > 0).then_some((binding.nv_index, plock))
}

/// The NV index of the provisioned pcrlock policy when [`seal`] uses it: one
/// that covers a firmware-measured PCR (0 to 7). A policy over OS-measured
/// PCRs only (PCR 15, say) binds less of the platform than the literal PCR 7
/// seal, so the ladder takes that instead, and the upgrade check does not
/// count it.
pub fn pcrlock_for_sealing() -> Option<u32> {
    read_pcrlock_for_sealing().map(|(nv_index, _)| nv_index)
}

/// Whether [`seal`] takes the pcrlock rung on this boot, checked without
/// sealing anything (#1077). The checks are what the seal's round trip
/// unseals through:
/// - a provisioned policy that binds firmware state ([`pcrlock_for_sealing`]);
/// - its NV index defined;
/// - a policy session that replays the predicted super-PCR policy against
///   the live PCRs and passes `PolicyAuthorizeNV`, which accepts the session
///   only when its digest is the policy the index holds.
///
/// `false` is where the seal falls back to the literal PCR policy: no such
/// policy, a prediction no policy session can replay (a PCR no selection
/// carries, such as 17 to 22, or more branches than the nested PolicyOR depth
/// supports), no index, or a replay the TPM refuses as a mismatch (a stale
/// index, PCRs no branch predicts, an owner authorization the empty one does
/// not satisfy). Nothing is loaded, sealed or unsealed.
///
/// # Errors
///
/// When the TPM cannot be opened, its handles cannot be listed, a session
/// cannot be started, or a policy command fails for another reason than a
/// mismatch: a transport error, or a PCR that changed during the replay (a
/// race the seal itself retries). The check then says nothing either way.
pub fn pcrlock_seals_here() -> Result<bool> {
    let Some((nv_index, plock)) = read_pcrlock_for_sealing() else {
        return Ok(false);
    };
    // Build selections and PolicyOR trees from the same read before opening
    // the TPM; a prediction that cannot be built falls back there too.
    let replayable = (|| -> Result<_> {
        let super_pcr = build_super_pcr(&plock)?;
        let singles = if super_pcr.singles.is_empty() {
            None
        } else {
            Some(pcr_selection(&super_pcr.singles)?)
        };
        let multis = super_pcr
            .multis
            .into_iter()
            .map(|(pcr, tree)| Ok((pcr_selection(&[pcr])?, tree)))
            .collect::<Result<Vec<_>>>()?;
        Ok((singles, multis))
    })();
    let Ok((singles, multis)) = replayable else {
        return Ok(false);
    };
    let mut ctx = open_context()?;
    let Some(nv) = try_nv_index_handle(&mut ctx, nv_index)? else {
        return Ok(false);
    };
    with_session(&mut ctx, None, SessionType::Policy, |ctx, session| {
        let policy = PolicySession::try_from(session).map_err(tpm_err)?;
        let replayed = (|| -> std::result::Result<(), ReplayOrError> {
            if let Some(singles) = singles {
                ctx.policy_pcr(policy, Digest::default(), singles)
                    .map_err(ReplayOrError::Tpm)?;
            }
            for (selection, tree) in multis {
                ctx.policy_pcr(policy, Digest::default(), selection)
                    .map_err(ReplayOrError::Tpm)?;
                replay_policy_or(ctx, policy, &tree)?;
            }
            ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.policy_authorize_nv(policy, NvAuth::Owner, nv)
            })
            .map_err(ReplayOrError::Tpm)
        })();
        match replayed {
            Ok(()) => Ok(true),
            Err(ReplayOrError::NoBranchMatch) => Ok(false),
            Err(ReplayOrError::Tpm(e)) if policy_refused(&e) => Ok(false),
            Err(ReplayOrError::Tpm(e)) => Err(retryable_tpm_err(e)),
        }
    })
}

/// Whether a policy command failed because the policy is not satisfied, not
/// because the TPM could not run it: PolicyOR with no matching branch, and
/// PolicyAuthorizeNV over an index that does not hold the session's policy
/// (TPM 2.0 Library Part 3, 23.6 and 23.22: `TPM_RC_VALUE`,
/// `TPM_RC_NV_UNINITIALIZED`, `TPM_RC_NV_LOCKED`, `TPM_RC_INSUFFICIENT`,
/// `TPM_RC_HASH`), or an owner authorization or NV access the empty one does
/// not satisfy.
fn policy_refused(e: &tss_esapi::Error) -> bool {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Kind;
    matches!(
        e,
        tss_esapi::Error::Tss2Error(rc) if matches!(
            rc.kind(),
            Some(
                Kind::Value
                    | Kind::PolicyFail
                    | Kind::NvUninitialized
                    | Kind::NvLocked
                    | Kind::NvAuthorization
                    | Kind::Insufficient
                    | Kind::Hash
                    | Kind::AuthFail
                    | Kind::BadAuth
            )
        )
    )
}

/// The policy PCRs ([`policy_pcrs`]) a literal seal cannot bind: `IRLUME_PCRS`
/// naming PCRs 17 to 22, or one past 23, which the seal refuses as
/// unsupported. A configuration error, unlike a bank that cannot be read now.
pub fn unsupported_policy_pcrs() -> Vec<u32> {
    policy_pcrs()
        .into_iter()
        .filter(|&pcr| pcr_slot(pcr).is_err())
        .collect()
}

/// Marker `policy_aware_err` embeds when it diagnoses PCR drift;
/// [`is_pcr_mismatch`] keys on it, so the two stay in sync here.
const PCR_MISMATCH_MARKER: &str = "PCR mismatch";

/// Whether `e` is a TPM policy-mismatch response (`TPM_RC_POLICY_FAIL` or
/// `TPM_RC_VALUE`), the only failures that warrant diagnosing PCR drift.
/// Lockout, bad authorization, NV-locked, and transport errors must never be
/// relabelled as PCR drift.
fn is_policy_mismatch_rc(e: &tss_esapi::Error) -> bool {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Kind;
    matches!(
        e,
        tss_esapi::Error::Tss2Error(rc) if matches!(rc.kind(), Some(Kind::PolicyFail | Kind::Value))
    )
}

fn policy_mismatch_err(ctx: &mut Context, base: String, env: &SealedEnvelope) -> Error {
    match diagnose_pcrs_on(ctx, env) {
        Ok(changed) if !changed.is_empty() => Error::Policy(format!(
            "{base}: {PCR_MISMATCH_MARKER}: {changed:?} changed since seal"
        )),
        _ => Error::Tpm(base),
    }
}

/// Turn a failed policy or unseal command into an [`Error`]: the PCR-counter
/// race stays retryable, policy-mismatch codes (`PolicyFail`, `Value`) name
/// the PCRs that drifted from the envelope's active policy, and all other
/// failures (lockout, bad auth, NV locked, transport) stay plain TPM errors.
///
/// The PCRs are read on `ctx`, the conversation whose command failed. A
/// second conversation opened beside it would meet EBUSY on the raw device,
/// which takes one opener at a time (#1320). After a TPM error response the
/// read is valid: `PCR_Read` takes no handle and no authorization,
/// `execute_with_session` has put the earlier session slots (none) back
/// before `map_err` runs, and ESYS takes the next command on the context.
fn policy_aware_err(ctx: &mut Context, e: tss_esapi::Error, env: &SealedEnvelope) -> Error {
    // The counter race first, and it must not be diagnosed as drift: it is not
    // a statement about any PCR's VALUE, so the diagnosis would find nothing
    // changed and the failure would be reported as a plain TPM error that
    // nothing retries. `Unseal` itself can return it, not just `PolicyPCR`.
    let retryable = retryable_tpm_err(e);
    if is_pcr_changed_race(&retryable) {
        return retryable;
    }
    let base = e.to_string();
    if !is_policy_mismatch_rc(&e) {
        return Error::Tpm(base);
    }
    policy_mismatch_err(ctx, base, env)
}

/// True when `e` is the PCR-drift unseal failure `policy_aware_err` tags
/// (Secure Boot / firmware / dbx change moved a bound PCR). Kept next to the
/// construction site so callers never re-parse the message themselves.
pub fn is_pcr_mismatch(e: &Error) -> bool {
    matches!(e, Error::Policy(m) if m.contains(PCR_MISMATCH_MARKER))
}

/// Compare current PCR values against what `env.policy` accepts:
/// - `PcrLiteral`: compares against the seal-time `env.pcr_values` snapshot.
/// - `PcrlockNv`: verifies live PCRs against `pcrlock.json` predictions for
///   that NV index (not stale seal-time `env.pcr_values`).
/// - `Authorized`: verifies a `pcrsig` entry for `env.pcrs` matches the live
///   `PolicyPCR` digest and cryptographically verifies against the envelope's
///   signing key and `policy_ref`.
///
/// Returns the PCRs that drifted (empty means healthy). Opens its own TPM
/// conversation only after validating policy files, so call it while this
/// thread holds no TPM context; a refused unseal calls `diagnose_pcrs_on`
/// on its existing context (#1320).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn diagnose_pcrs(env: &SealedEnvelope) -> Result<Vec<u32>> {
    env.validate_version()?;
    diagnose_pcrs_with(None, env)
}

/// [`diagnose_pcrs`] on `ctx`, a conversation already open. Every caller has
/// checked the envelope's version: `diagnose_pcrs` first, and the unseals of
/// `unseal_with_mode` before they open a conversation.
fn diagnose_pcrs_on(ctx: &mut Context, env: &SealedEnvelope) -> Result<Vec<u32>> {
    diagnose_pcrs_with(Some(ctx), env)
}

fn with_optional_context<T>(
    ctx: Option<&mut Context>,
    op: impl FnOnce(&mut Context) -> Result<T>,
) -> Result<T> {
    match ctx {
        Some(existing) => op(existing),
        None => {
            let mut owned = open_context()?;
            op(&mut owned)
        }
    }
}

fn diagnose_pcrs_with(ctx: Option<&mut Context>, env: &SealedEnvelope) -> Result<Vec<u32>> {
    match &env.policy {
        PolicyKind::PcrLiteral => {
            if env.pcr_values.is_empty() {
                return Ok(Vec::new());
            }
            let current = with_optional_context(ctx, |ctx| read_pcr_values(ctx, &env.pcrs))?;
            Ok(diagnose_literal_pcrs(&env.pcr_values, &current))
        }
        PolicyKind::PcrlockNv { nv_index } => {
            let plock = read_pcrlock_for_index(*nv_index)?;
            with_optional_context(ctx, |ctx| diagnose_pcrlock_on(ctx, &plock))
        }
        PolicyKind::Authorized {
            pubkey_pem,
            policy_ref,
        } => {
            if env.pcrs.is_empty() {
                return Ok(Vec::new());
            }
            let key = authorized_rsa_key(pubkey_pem)?;
            let sigs = crate::pcrsig::load_signatures(crate::pcrsig::DEFAULT_BANK)?;
            with_optional_context(ctx, |ctx| {
                diagnose_authorized_on(ctx, &env.pcrs, &key, policy_ref, &sigs)
            })
        }
    }
}

fn read_pcrlock_for_index(nv_index: u32) -> Result<PcrlockJson> {
    let plock = read_pcrlock_json()?;
    if plock.nv_index != Some(u64::from(nv_index)) {
        return Err(Error::Policy(format!(
            "pcrlock.json NV index {:?} does not match envelope NV index {nv_index:#x}",
            plock.nv_index
        )));
    }
    Ok(plock)
}

fn diagnose_literal_pcrs(expected: &[PcrValue], current: &[PcrValue]) -> Vec<u32> {
    expected
        .iter()
        .filter(|exp| {
            current
                .iter()
                .find(|now| now.pcr == exp.pcr)
                .is_some_and(|now| now.value != exp.value)
        })
        .map(|exp| exp.pcr)
        .collect()
}

fn diagnose_pcrlock_on(ctx: &mut Context, plock: &PcrlockJson) -> Result<Vec<u32>> {
    let mut pcrs: Vec<u32> = plock.pcr_values.iter().map(|e| e.pcr).collect();
    pcrs.sort_unstable();
    pcrs.dedup();
    let current = read_pcr_values(ctx, &pcrs)?;
    diagnose_pcrlock_pcrs(plock, &current)
}

fn diagnose_pcrlock_pcrs(plock: &PcrlockJson, current: &[PcrValue]) -> Result<Vec<u32>> {
    let mut entries: Vec<(u32, Vec<[u8; 32]>)> = plock
        .pcr_values
        .iter()
        .map(|e| {
            let vals = e
                .values
                .iter()
                .map(|s| hex32(s))
                .collect::<Result<Vec<_>>>()?;
            Ok((e.pcr, vals))
        })
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by_key(|(pcr, _)| *pcr);
    let mut drifted = Vec::new();
    for (pcr, allowed) in entries {
        let matched = current
            .iter()
            .find(|now| now.pcr == pcr)
            .is_some_and(|now| allowed.iter().any(|v| v.as_slice() == now.value.as_slice()));
        if !matched && !drifted.contains(&pcr) {
            drifted.push(pcr);
        }
    }
    Ok(drifted)
}

fn diagnose_authorized_on(
    ctx: &mut Context,
    pcrs: &[u32],
    key: &rsa::PublicKey,
    policy_ref: &[u8],
    sigs: &[crate::pcrsig::PcrSignature],
) -> Result<Vec<u32>> {
    let current = read_pcr_values(ctx, pcrs)?;
    diagnose_authorized_pcrs(pcrs, &current, key, policy_ref, sigs)
}

fn diagnose_authorized_pcrs(
    pcrs: &[u32],
    current: &[PcrValue],
    key: &rsa::PublicKey,
    policy_ref: &[u8],
    sigs: &[crate::pcrsig::PcrSignature],
) -> Result<Vec<u32>> {
    let approved = literal_auth_policy(current)?;
    let digest = a_hash(approved.value(), policy_ref)?;
    let verified = crate::pcrsig::all_for_policy(sigs, pcrs, approved.value())
        .any(|sig| verify_authorized_signature(key, &digest, &sig.sig));
    if verified {
        Ok(Vec::new())
    } else {
        Ok(pcrs.to_vec())
    }
}

#[cfg(test)]
#[path = "tpm_sealing_tests.rs"]
mod sealing_tests;

#[cfg(test)]
pub(crate) mod tests;
