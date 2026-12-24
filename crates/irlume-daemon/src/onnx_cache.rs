// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Zero-TOCTOU host-local pre-optimized and pre-packed ONNX model cache (ADR-0047).
//!
//! Shipped monolithic ONNX weights (`glintr100.onnx`, `liveness_vit.onnx`) stay
//! unchanged under `/usr/share/irlume/models/`. On trusted hosts where
//! `/var/cache/irlume` is root-owned mode `0700`, `irlumed` derives a host-local
//! pre-optimized ONNX graph plus page-aligned prepacked external initializer
//! data under `/var/cache/irlume/onnx/<cache_key>/`. On warm startups, ONNX
//! Runtime maps the verified `.onnx.data` file cleanly into kernel-evictable
//! `RssFile`, dropping five-model `RssAnon` by ~95% while staying bit-exact.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const PREFETCH_COOLDOWN: Duration = Duration::from_secs(5);

/// Default system cache root provisioned by `tmpfiles.d` (`0700 root:root`).
pub(crate) const DEFAULT_CACHE_ROOT: &str = "/var/cache/irlume";

/// Maximum time a daemon waits for a contended `.build.lock` before falling
/// back to in-memory model loading (well below `WatchdogSec=90s`).
const LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(50);

const ONNX_SUBDIR: &str = "onnx";
const BUILD_LOCK_NAME: &str = ".build.lock";
const MODEL_FILENAME: &str = "model.onnx";
const DATA_FILENAME: &str = "model.onnx.data";
const RECEIPT_FILENAME: &str = "receipt.json";

const KEY_DOMAIN_TAG: &str = "irlume-onnx-cache-v1";
const OPT_PROFILE_TAG: &str = "L3-prepack-ext-1024-v1";
const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Minimum free space required on `/var/cache/irlume` before deriving a cache entry
/// (1,536 MiB leaves headroom for both heavy models plus staging).
pub(crate) const MIN_FREE_BYTES: u64 = 1_536 * 1024 * 1024;

const STREAM_BUF_BYTES: usize = 256 * 1024;
const MAX_MODEL_PROTO_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
const MAX_PROTO_DEPTH: usize = 32;

const FS_VERITY_HASH_ALG_SHA256: u32 = 1;
const FS_VERITY_HASH_ALG_SHA256_U16: u16 = 1;

// Linux ioctl encodings matching `<linux/fsverity.h>`:
//   FS_IOC_ENABLE_VERITY  = _IOW('f', 133, struct fsverity_enable_arg)  (size 128)
//   FS_IOC_MEASURE_VERITY = _IOWR('f', 134, struct fsverity_digest)     (size 4)
const FS_IOC_ENABLE_VERITY: u64 = 0x4080_6685;
const FS_IOC_MEASURE_VERITY: u64 = 0xc004_6686;

static STAGING_NONCE: AtomicU64 = AtomicU64::new(0);

/// Heavy model roles eligible for host-local prepacked caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeavyRole {
    Recognizer,
    RgbPad,
}

impl HeavyRole {
    pub(crate) const fn tag(self) -> &'static str {
        match self {
            Self::Recognizer => "recognizer",
            Self::RgbPad => "rgb_pad",
        }
    }
}

/// Runtime cache configuration. Production always uses [`CacheConfig::system`].
#[derive(Clone, Debug)]
pub(crate) struct CacheConfig {
    pub(crate) cache_root: PathBuf,
    pub(crate) expected_uid: u32,
    pub(crate) min_free_bytes: u64,
    #[cfg(test)]
    pub(crate) trust_base: Option<PathBuf>,
}

impl CacheConfig {
    pub(crate) fn system() -> Self {
        Self {
            cache_root: PathBuf::from(DEFAULT_CACHE_ROOT),
            expected_uid: 0,
            min_free_bytes: MIN_FREE_BYTES,
            #[cfg(test)]
            trust_base: None,
        }
    }
}

/// Successful load from the host-local prepacked ONNX cache.
#[derive(Debug)]
pub(crate) struct CacheLoadOutcome<T> {
    pub(crate) session: T,
    pub(crate) fsverity_active: bool,
    pub(crate) disk_bytes: u64,
    pub(crate) cache_hit: bool,
    /// Verified read-only (`O_RDONLY | O_CLOEXEC`) descriptor for `model.onnx.data`
    /// retained for optional RAM-headroom-gated `POSIX_FADV_WILLNEED` prefetch.
    pub(crate) data_fd: OwnedFd,
    /// Verified byte length of `model.onnx.data`.
    pub(crate) data_len: u64,
}

/// Reason the prepacked cache was bypassed so callers fall back to `HashedModel`.
#[derive(Debug)]
pub(crate) enum CacheError {
    UntrustedRoot(String),
    InsufficientSpace {
        avail_bytes: u64,
        required_bytes: u64,
    },
    Io(io::Error),
    InvalidArtifact(String),
    Export(irlume_common::Error),
    Load(irlume_common::Error),
    SourceChanged(String),
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedRoot(msg) => write!(f, "untrusted cache root: {msg}"),
            Self::InsufficientSpace {
                avail_bytes,
                required_bytes,
            } => write!(
                f,
                "insufficient free space ({} MiB available, {} MiB required)",
                avail_bytes / (1024 * 1024),
                required_bytes / (1024 * 1024)
            ),
            Self::Io(e) => write!(f, "cache I/O error: {e}"),
            Self::InvalidArtifact(msg) => write!(f, "invalid cache artifact: {msg}"),
            Self::Export(e) => write!(f, "prepacked export failed: {e}"),
            Self::Load(e) => write!(f, "prepacked session load failed: {e}"),
            Self::SourceChanged(msg) => write!(f, "source model changed: {msg}"),
        }
    }
}

impl From<io::Error> for CacheError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FsVerityDigests {
    model_sha256: String,
    data_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CacheReceipt {
    schema_version: u32,
    role_tag: String,
    source_sha256: String,
    model_sha256: String,
    data_sha256: String,
    fsverity: Option<FsVerityDigests>,
}

struct VerifiedEntry {
    fsverity_active: bool,
    disk_bytes: u64,
    data_fd: OwnedFd,
    data_len: u64,
}

/// Stream-hash `path` with a 256 KiB buffer (symlink-tolerant so NixOS/test
/// model links remain supported; security is bound to the SHA-256 digest).
pub(crate) fn stream_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    stream_sha256_reader(&mut file)
}

fn stream_sha256_reader(reader: &mut impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Deterministic NUL-delimited 64-hex SHA-256 cache key (ADR-0047 §4.2).
pub(crate) fn compute_cache_key(
    role: HeavyRole,
    source_sha256: &str,
    ort_version: &str,
    ort_build_info: &str,
    cpu_isa: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_DOMAIN_TAG.as_bytes());
    hasher.update(b"\0");
    hasher.update(role.tag().as_bytes());
    hasher.update(b"\0");
    hasher.update(source_sha256.as_bytes());
    hasher.update(b"\0");
    hasher.update(ort_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(ort_build_info.as_bytes());
    hasher.update(b"\0");
    hasher.update(cpu_isa.as_bytes());
    hasher.update(b"\0");
    hasher.update(OPT_PROFILE_TAG.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Host CPU ISA fingerprint covering all features relevant to ORT NCHWc layout
/// transforms and MLAS prepacked GEMM/Conv kernels.
pub(crate) fn cpu_isa_fingerprint() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        let mut features: Vec<&'static str> = Vec::with_capacity(17);
        if std::arch::is_x86_feature_detected!("sse4.2") {
            features.push("sse4.2");
        }
        if std::arch::is_x86_feature_detected!("avx") {
            features.push("avx");
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            features.push("avx2");
        }
        if std::arch::is_x86_feature_detected!("fma") {
            features.push("fma");
        }
        if std::arch::is_x86_feature_detected!("f16c") {
            features.push("f16c");
        }
        if std::arch::is_x86_feature_detected!("avx512f") {
            features.push("avx512f");
        }
        if std::arch::is_x86_feature_detected!("avx512bw") {
            features.push("avx512bw");
        }
        if std::arch::is_x86_feature_detected!("avx512dq") {
            features.push("avx512dq");
        }
        if std::arch::is_x86_feature_detected!("avx512vl") {
            features.push("avx512vl");
        }
        if std::arch::is_x86_feature_detected!("avx512vnni") {
            features.push("avx512vnni");
        }
        if std::arch::is_x86_feature_detected!("avx512bf16") {
            features.push("avx512bf16");
        }
        if std::arch::is_x86_feature_detected!("avx512fp16") {
            features.push("avx512fp16");
        }
        // Features whose std `is_x86_feature_detected!` names are not yet
        // stable on Rust 1.88 (`avxvnni`, `avxvnniint8`, `amx_*`) are queried
        // directly from CPUID leaf 7 + OS XCR0 state.
        let (avxvnni, avxvnniint8, amx_tile, amx_bf16, amx_int8) = detect_x86_leaf7_extra();
        if avxvnni {
            features.push("avxvnni");
        }
        if avxvnniint8 {
            features.push("avxvnniint8");
        }
        if amx_tile {
            features.push("amx_tile");
        }
        if amx_bf16 {
            features.push("amx_bf16");
        }
        if amx_int8 {
            features.push("amx_int8");
        }
        features.sort_unstable();
        format!("x86_64:{}", features.join(","))
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut features: Vec<&'static str> = Vec::with_capacity(6);
        if std::arch::is_aarch64_feature_detected!("neon") {
            features.push("neon");
        }
        if std::arch::is_aarch64_feature_detected!("fp16") {
            features.push("fp16");
        }
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            features.push("dotprod");
        }
        if std::arch::is_aarch64_feature_detected!("i8mm") {
            features.push("i8mm");
        }
        if std::arch::is_aarch64_feature_detected!("bf16") {
            features.push("bf16");
        }
        if std::arch::is_aarch64_feature_detected!("sve") {
            features.push("sve");
        }
        features.sort_unstable();
        format!("aarch64:{}", features.join(","))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        format!("{}:", std::env::consts::ARCH)
    }
}

#[cfg(target_arch = "x86_64")]
fn detect_x86_leaf7_extra() -> (bool, bool, bool, bool, bool) {
    use std::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};

    // SAFETY: CPUID is always available on x86_64.
    let max_leaf = unsafe { __cpuid(0).eax };
    if max_leaf < 7 {
        return (false, false, false, false, false);
    }
    // SAFETY: `max_leaf >= 7` guarantees leaf 1 and leaf 7 subleaf 0 exist.
    let leaf1_ecx = unsafe { __cpuid(1).ecx };
    // SAFETY: `max_leaf >= 7` guarantees leaf 7 subleaf 0 exists.
    let l7s0 = unsafe { __cpuid_count(7, 0) };

    let os_avx = std::arch::is_x86_feature_detected!("avx");
    let (avxvnni, avxvnniint8) = if os_avx && l7s0.eax >= 1 {
        // SAFETY: `l7s0.eax >= 1` guarantees leaf 7 subleaf 1 exists.
        let l7s1 = unsafe { __cpuid_count(7, 1) };
        ((l7s1.eax & (1 << 4)) != 0, (l7s1.edx & (1 << 4)) != 0)
    } else {
        (false, false)
    };

    const XSAVE_AND_OSXSAVE: u32 = (1 << 26) | (1 << 27);
    let has_osxsave = (leaf1_ecx & XSAVE_AND_OSXSAVE) == XSAVE_AND_OSXSAVE;
    let os_amx = if has_osxsave {
        // SAFETY: CPUID leaf 1 ECX bits 26 (`XSAVE`) and 27 (`OSXSAVE`) confirm
        // XGETBV is supported and enabled by the OS and will not fault with #UD.
        let xcr0 = unsafe { _xgetbv(0) };
        (xcr0 & 0x0006_0000) == 0x0006_0000
    } else {
        false
    };
    let amx_tile = os_amx && (l7s0.edx & (1 << 24)) != 0;
    let amx_bf16 = amx_tile && (l7s0.edx & (1 << 22)) != 0;
    let amx_int8 = amx_tile && (l7s0.edx & (1 << 25)) != 0;

    (avxvnni, avxvnniint8, amx_tile, amx_bf16, amx_int8)
}

/// Load a heavy model session through the host-local prepacked cache, deriving
/// and atomically publishing it on a miss (ADR-0047).
///
/// The caller MUST have already verified `role.accepts(source_sha256)` on a
/// manifest-pinned model. Unmanifested custom models must never call this.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit closures keep vision session construction and source verification decoupled from cache I/O"
)]
pub(crate) fn load_or_build_cached<T>(
    config: &CacheConfig,
    role: HeavyRole,
    source_sha256: &str,
    ort_version: &str,
    ort_build_info: &str,
    heartbeat: &dyn Fn(),
    read_verified_source: impl FnOnce() -> Result<irlume_common::HashedModel, CacheError>,
    export_prepacked: impl FnOnce(&[u8], &Path, &str) -> irlume_common::Result<()>,
    load_prepacked: impl FnOnce(&Path) -> irlume_common::Result<T>,
) -> Result<CacheLoadOutcome<T>, CacheError> {
    load_or_build_cached_with_verify(
        config,
        role,
        source_sha256,
        ort_version,
        ort_build_info,
        heartbeat,
        read_verified_source,
        export_prepacked,
        load_prepacked,
        |_| Ok(()),
    )
}

/// Like [`load_or_build_cached`], but also executes `verify_staged` on a newly
/// built cold-path session before promoting `.tmp-*` to `<cache_key>`
/// (ADR-0047 amendment 2026-12-23). Warm cache hits skip `verify_staged` so
/// idle pre-auth `VmRSS`, warm startup latency, and `IRLUME_MODEL_PREFETCH=0`
/// page-fault boundaries are preserved.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit closures keep vision session construction, self-testing, and source verification decoupled from cache I/O"
)]
pub(crate) fn load_or_build_cached_with_verify<T>(
    config: &CacheConfig,
    role: HeavyRole,
    source_sha256: &str,
    ort_version: &str,
    ort_build_info: &str,
    heartbeat: &dyn Fn(),
    read_verified_source: impl FnOnce() -> Result<irlume_common::HashedModel, CacheError>,
    export_prepacked: impl FnOnce(&[u8], &Path, &str) -> irlume_common::Result<()>,
    load_prepacked: impl FnOnce(&Path) -> irlume_common::Result<T>,
    verify_staged: impl FnOnce(&mut T) -> irlume_common::Result<()>,
) -> Result<CacheLoadOutcome<T>, CacheError> {
    let cpu_isa = cpu_isa_fingerprint();
    let cache_key = compute_cache_key(role, source_sha256, ort_version, ort_build_info, &cpu_isa);
    let cache_root_fd = open_cache_root(config)?;
    let onnx_fd = ensure_private_subdir(&cache_root_fd, ONNX_SUBDIR, config.expected_uid, true)?;
    let onnx_dir_path = config.cache_root.join(ONNX_SUBDIR);
    let lock_file = open_build_lock(&onnx_fd, config.expected_uid)?;

    // Fast path: hold LOCK_SH across verification AND ORT's commit_from_file
    // so no concurrent rebuild or stale-key pruner can unlink `<cache_key>`.
    let lock = FlockGuard::lock_shared(lock_file, heartbeat)?;
    if let Ok(verified) = verify_cached_entry(
        &onnx_fd,
        &cache_key,
        config.expected_uid,
        role,
        source_sha256,
        ort_version,
    ) {
        let model_path = onnx_dir_path.join(&cache_key).join(MODEL_FILENAME);
        match load_prepacked(&model_path) {
            Ok(session) => {
                return Ok(CacheLoadOutcome {
                    session,
                    fsverity_active: verified.fsverity_active,
                    disk_bytes: verified.disk_bytes,
                    cache_hit: true,
                    data_fd: verified.data_fd,
                    data_len: verified.data_len,
                });
            }
            Err(load_err) => {
                // Best-effort nonblocking quarantine of the unbootable cache key
                // under LOCK_EX so the next startup rebuilds cleanly without
                // stalling this fallback path behind another builder.
                let lock_file = lock.unlock_into_file();
                if let Ok(_ex_lock) = FlockGuard::try_lock_exclusive(lock_file) {
                    let _ = remove_entry_at(&onnx_fd, &cache_key);
                    let _ = onnx_fd.sync_all();
                }
                return Err(CacheError::Load(load_err));
            }
        }
    }

    // Slow path: release LOCK_SH, acquire LOCK_EX, double-check, then derive.
    // Keep LOCK_EX held across slow-path load_prepacked calls instead of
    // downgrading to LOCK_SH (Linux flock(2) downgrade is not atomic and can
    // expose a window for another builder to prune `<cache_key>`).
    let lock_file = lock.unlock_into_file();
    let _lock = FlockGuard::lock_exclusive(lock_file, heartbeat)?;

    // Re-verify in case a concurrent startup populated `<cache_key>` while we
    // waited for LOCK_EX.
    if let Ok(verified) = verify_cached_entry(
        &onnx_fd,
        &cache_key,
        config.expected_uid,
        role,
        source_sha256,
        ort_version,
    ) {
        let model_path = onnx_dir_path.join(&cache_key).join(MODEL_FILENAME);
        match load_prepacked(&model_path) {
            Ok(session) => {
                return Ok(CacheLoadOutcome {
                    session,
                    fsverity_active: verified.fsverity_active,
                    disk_bytes: verified.disk_bytes,
                    cache_hit: true,
                    data_fd: verified.data_fd,
                    data_len: verified.data_len,
                });
            }
            Err(load_err) => {
                // Already holding LOCK_EX: quarantine the unbootable key directly.
                let _ = remove_entry_at(&onnx_fd, &cache_key);
                let _ = onnx_fd.sync_all();
                return Err(CacheError::Load(load_err));
            }
        }
    }

    // Remove any corrupt or partial `<cache_key>` directory and reclaim any
    // abandoned `.tmp-*` staging directories under LOCK_EX BEFORE checking
    // free space so a killed prior export cannot wedge future starts in
    // InsufficientSpace.
    if remove_entry_at(&onnx_fd, &cache_key).is_ok() {
        let _ = onnx_fd.sync_all();
    }
    prune_abandoned_staging_dirs(&onnx_fd);

    // Ensure enough free disk space before staging a new entry.
    let (avail_bytes, fs_block_size) = query_fs_stats(&onnx_fd)?;
    if avail_bytes < config.min_free_bytes {
        return Err(CacheError::InsufficientSpace {
            avail_bytes,
            required_bytes: config.min_free_bytes,
        });
    }

    let source_model = read_verified_source()?;
    if source_model.sha256() != source_sha256 {
        return Err(CacheError::SourceChanged(format!(
            "expected {source_sha256}, read {}",
            source_model.sha256()
        )));
    }
    // Fast pre-export gate (ADR-0047 amendment 2026-12-23): avoid creating a
    // staging directory or writing ~168 MiB of exported weights on ORT < 1.32
    // hosts when the source graph already contains `MatMulNBits`.
    if !ort_supports_matmul_nbits_prepack(ort_version)
        && onnx_proto_has_matmul_nbits(source_model.bytes())
    {
        return Err(CacheError::InvalidArtifact(matmul_nbits_ort_floor_reason(
            ort_version,
        )));
    }

    let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    let staging_name = format!(".tmp-{}-{}-{nonce}", role.tag(), std::process::id());
    let _ = remove_entry_at(&onnx_fd, &staging_name);
    let staging_fd = create_exclusive_private_dir(&onnx_fd, &staging_name, config.expected_uid)?;
    let mut staging_guard = StagingGuard {
        parent_fd: &onnx_fd,
        name: staging_name.clone(),
        active: true,
    };

    let staging_model_path = onnx_dir_path.join(&staging_name).join(MODEL_FILENAME);
    heartbeat();
    export_prepacked(source_model.bytes(), &staging_model_path, DATA_FILENAME)
        .map_err(CacheError::Export)?;
    drop(source_model);
    crate::trim_glibc_arenas();
    heartbeat();

    // Open exported files via verified O_NOFOLLOW fds, validate protobuf
    // structure, compute digests, tighten permissions, opportunistically enable
    // fs-verity, and lock down to mode 0400.
    let (model_sha256, model_len, model_fd) = inspect_exported_artifact(
        &staging_fd,
        MODEL_FILENAME,
        config.expected_uid,
        true,
        DATA_FILENAME,
        ort_version,
    )?;
    let (data_sha256, data_len, data_fd) = inspect_exported_artifact(
        &staging_fd,
        DATA_FILENAME,
        config.expected_uid,
        false,
        DATA_FILENAME,
        ort_version,
    )?;

    fchmod_checked(&model_fd, 0o600)?;
    fchmod_checked(&data_fd, 0o600)?;
    model_fd.sync_all()?;
    data_fd.sync_all()?;

    let fsverity = try_enable_and_measure_verity(&model_fd, &data_fd, fs_block_size);

    fchmod_checked(&model_fd, 0o400)?;
    fchmod_checked(&data_fd, 0o400)?;
    verify_strict_private(&model_fd, config.expected_uid, true)?;
    verify_strict_private(&data_fd, config.expected_uid, true)?;
    drop(model_fd);
    let data_fd: OwnedFd = data_fd.into();

    let receipt = CacheReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        role_tag: role.tag().to_string(),
        source_sha256: source_sha256.to_string(),
        model_sha256,
        data_sha256,
        fsverity: fsverity.clone(),
    };
    let receipt_len = write_private_receipt(&staging_fd, &receipt, config.expected_uid)?;
    staging_fd.sync_all()?;
    drop(staging_fd);

    // Load and self-test the staged artifact while still under LOCK_EX and
    // BEFORE publishing or pruning any previous same-role key: if ORT rejects
    // the export or the cold-build output probe fails, `staging_guard` cleans
    // `.tmp-*` and the previous key stays intact.
    // On POSIX/Linux, ORT's mmap holds the open inode of `model.onnx.data`, so
    // the subsequent same-filesystem `rename_at` preserves the live mapping.
    let mut session = load_prepacked(&staging_model_path).map_err(CacheError::Load)?;
    verify_staged(&mut session).map_err(CacheError::Load)?;

    rename_at(&onnx_fd, &staging_name, &cache_key)?;
    staging_guard.defuse();
    onnx_fd.sync_all()?;

    prune_stale_entries(&onnx_fd, role, &cache_key, config.expected_uid);

    Ok(CacheLoadOutcome {
        session,
        fsverity_active: fsverity.is_some(),
        disk_bytes: model_len
            .saturating_add(data_len)
            .saturating_add(receipt_len),
        cache_hit: false,
        data_fd,
        data_len,
    })
}

/// Fast non-destructive check for whether a published `<cache_key>` directory
/// exists beneath a trusted `cache_root` (used by `verify_models` to avoid
/// allocating a 249 MiB source buffer on warm cache hits).
pub(crate) fn has_published_entry(
    config: &CacheConfig,
    role: HeavyRole,
    source_sha256: &str,
    ort_version: &str,
    ort_build_info: &str,
) -> bool {
    let Ok(root_fd) = open_cache_root(config) else {
        return false;
    };
    let Ok(onnx_fd) = openat_fd(
        root_fd.as_raw_fd(),
        c"onnx",
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    ) else {
        return false;
    };
    let key = compute_cache_key(
        role,
        source_sha256,
        ort_version,
        ort_build_info,
        &cpu_isa_fingerprint(),
    );
    let Ok(key_c) = CString::new(key) else {
        return false;
    };
    openat_fd(
        onnx_fd.as_raw_fd(),
        &key_c,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .is_ok()
}

/// Check whether `config` resolves to a trusted private cache root.
pub(crate) fn validate_cache_root(config: &CacheConfig) -> Result<(), CacheError> {
    open_cache_root(config).map(|_| ())
}

fn open_cache_root(config: &CacheConfig) -> Result<File, CacheError> {
    #[cfg(test)]
    if let Some(base) = &config.trust_base {
        let relative = config.cache_root.strip_prefix(base).map_err(|_| {
            CacheError::UntrustedRoot("cache_root is not beneath trust_base".into())
        })?;
        let base_c = path_to_cstring(base)?;
        let base_fd = open_dir_opath(&base_c).map_err(|e| {
            CacheError::UntrustedRoot(format!("cannot open trust base {}: {e}", base.display()))
        })?;
        return walk_ancestors_and_cache(base_fd, relative, config.expected_uid);
    }
    open_root_ancestors_and_cache(&config.cache_root, config.expected_uid)
}

/// Walk `/` through every ancestor of `cache_root` using `O_PATH | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC`.
///
/// Ancestors require `uid == expected_uid && (mode & 0o022) == 0`; `cache_root`
/// itself requires strict `uid == expected_uid && (mode & 0o077) == 0`.
pub(crate) fn open_root_ancestors_and_cache(
    cache_root: &Path,
    expected_uid: u32,
) -> Result<File, CacheError> {
    let relative = cache_root.strip_prefix("/").map_err(|_| {
        CacheError::UntrustedRoot(format!(
            "cache root must be absolute: {}",
            cache_root.display()
        ))
    })?;
    let root_fd = open_dir_opath(c"/")
        .map_err(|e| CacheError::UntrustedRoot(format!("cannot open /: {e}")))?;
    walk_ancestors_and_cache(root_fd, relative, expected_uid)
}

fn walk_ancestors_and_cache(
    mut dir: File,
    relative: &Path,
    expected_uid: u32,
) -> Result<File, CacheError> {
    let mut parts: Vec<&OsStr> = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => parts.push(name),
            _ => {
                return Err(CacheError::UntrustedRoot(
                    "cache root contains non-normal path component".into(),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(CacheError::UntrustedRoot(
            "cache root must not be the filesystem root".into(),
        ));
    }

    verify_ancestor_dir(&dir, expected_uid, "root")?;

    let last_idx = parts.len() - 1;
    for (idx, part) in parts.iter().enumerate() {
        let cname = os_str_to_cstring(part)?;
        let next = openat_fd(
            dir.as_raw_fd(),
            &cname,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .map_err(|e| {
            CacheError::UntrustedRoot(format!(
                "cannot traverse component {}: {e}",
                Path::new(part).display()
            ))
        })?;
        if idx < last_idx {
            verify_ancestor_dir(&next, expected_uid, &Path::new(part).display().to_string())?;
        } else {
            verify_strict_private(&next, expected_uid, false)?;
        }
        dir = next;
    }

    reopen_verified_dir(&dir, expected_uid)
}

fn verify_ancestor_dir(fd: &File, expected_uid: u32, label: &str) -> Result<(), CacheError> {
    let meta = fd.metadata()?;
    if !meta.is_dir() {
        return Err(CacheError::UntrustedRoot(format!(
            "ancestor {label} is not a directory"
        )));
    }
    if meta.uid() != expected_uid {
        return Err(CacheError::UntrustedRoot(format!(
            "ancestor {label} owned by uid {}, expected {expected_uid}",
            meta.uid()
        )));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(CacheError::UntrustedRoot(format!(
            "ancestor {label} has loose mode {:04o}",
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

fn verify_strict_private(
    fd: &File,
    expected_uid: u32,
    expect_file: bool,
) -> Result<(), CacheError> {
    let meta = fd.metadata()?;
    if expect_file {
        if !meta.is_file() {
            return Err(CacheError::UntrustedRoot(
                "cache entry is not a regular file".into(),
            ));
        }
    } else if !meta.is_dir() {
        return Err(CacheError::UntrustedRoot(
            "cache entry is not a directory".into(),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(CacheError::UntrustedRoot(format!(
            "cache entry owned by uid {}, expected {expected_uid}",
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(CacheError::UntrustedRoot(format!(
            "cache entry has non-private mode {:04o}",
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

fn reopen_verified_dir(opath_fd: &File, expected_uid: u32) -> Result<File, CacheError> {
    let opath_meta = opath_fd.metadata()?;
    let fd_link = CString::new(format!("/proc/self/fd/{}", opath_fd.as_raw_fd()))
        .map_err(|_| CacheError::UntrustedRoot("invalid fd path".into()))?;
    // SAFETY: `fd_link` is a valid NUL-terminated `/proc/self/fd/<n>` path for
    // the live `opath_fd` owned by this function's caller.
    let raw = unsafe {
        libc::open(
            fd_link.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(CacheError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a fresh open descriptor owned exclusively by this File.
    let dir = unsafe { File::from_raw_fd(raw) };
    let meta = dir.metadata()?;
    if meta.dev() != opath_meta.dev() || meta.ino() != opath_meta.ino() {
        return Err(CacheError::UntrustedRoot(
            "cache directory inode changed during reopen".into(),
        ));
    }
    verify_strict_private(&dir, expected_uid, false)?;
    Ok(dir)
}

fn ensure_private_subdir(
    parent_fd: &File,
    name: &str,
    expected_uid: u32,
    tighten_group_read: bool,
) -> Result<File, CacheError> {
    let cname = CString::new(name)
        .map_err(|_| CacheError::UntrustedRoot("directory name contains NUL".into()))?;
    let opened = match openat_fd(
        parent_fd.as_raw_fd(),
        &cname,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // SAFETY: `parent_fd` is a valid directory fd and `cname` is NUL-terminated.
            let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o700) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(CacheError::Io(err));
                }
            }
            openat_fd(
                parent_fd.as_raw_fd(),
                &cname,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )?
        }
        Err(e) => return Err(CacheError::UntrustedRoot(format!("open {name}: {e}"))),
    };

    let meta = opened.metadata()?;
    if !meta.is_dir() || meta.uid() != expected_uid || (meta.mode() & 0o022) != 0 {
        return Err(CacheError::UntrustedRoot(format!(
            "subdir {name} has untrusted owner/mode (uid {}, mode {:04o})",
            meta.uid(),
            meta.mode() & 0o7777
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        // Under systemd `UMask=0027`, a pre-existing directory can carry
        // group-read/exec (`0o750`, no group/world write and no world bits).
        // Tighten via fchmod on the verified fd; refuse any world bits.
        if tighten_group_read && (meta.mode() & 0o007) == 0 {
            fchmod_checked(&opened, 0o700)?;
        } else {
            return Err(CacheError::UntrustedRoot(format!(
                "subdir {name} has non-private mode {:04o}",
                meta.mode() & 0o7777
            )));
        }
    }
    verify_strict_private(&opened, expected_uid, false)?;
    Ok(opened)
}

fn create_exclusive_private_dir(
    parent_fd: &File,
    name: &str,
    expected_uid: u32,
) -> Result<File, CacheError> {
    let cname = CString::new(name)
        .map_err(|_| CacheError::UntrustedRoot("staging name contains NUL".into()))?;
    // SAFETY: `parent_fd` is a verified directory fd and `cname` is NUL-terminated.
    if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o700) } != 0 {
        return Err(CacheError::Io(io::Error::last_os_error()));
    }
    let dir = openat_fd(
        parent_fd.as_raw_fd(),
        &cname,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )?;
    let meta = dir.metadata()?;
    if !meta.is_dir() || meta.uid() != expected_uid {
        return Err(CacheError::UntrustedRoot(
            "staging dir owner/type mismatch".into(),
        ));
    }
    fchmod_checked(&dir, 0o700)?;
    verify_strict_private(&dir, expected_uid, false)?;
    Ok(dir)
}

fn open_build_lock(onnx_fd: &File, expected_uid: u32) -> Result<File, CacheError> {
    let cname = c".build.lock";
    let file = openat_fd(
        onnx_fd.as_raw_fd(),
        cname,
        libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != expected_uid || (meta.mode() & 0o022) != 0 {
        return Err(CacheError::UntrustedRoot(format!(
            "{BUILD_LOCK_NAME} has untrusted owner/mode"
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        if (meta.mode() & 0o007) == 0 {
            fchmod_checked(&file, 0o600)?;
        } else {
            return Err(CacheError::UntrustedRoot(format!(
                "{BUILD_LOCK_NAME} has non-private mode {:04o}",
                meta.mode() & 0o7777
            )));
        }
    }
    verify_strict_private(&file, expected_uid, true)?;
    Ok(file)
}

struct FlockGuard {
    file: Option<File>,
}

impl FlockGuard {
    fn lock_shared(file: File, heartbeat: &dyn Fn()) -> io::Result<Self> {
        Self::lock_with_timeout(file, libc::LOCK_SH, LOCK_ACQUIRE_TIMEOUT, heartbeat)
    }

    fn lock_exclusive(file: File, heartbeat: &dyn Fn()) -> io::Result<Self> {
        Self::lock_with_timeout(file, libc::LOCK_EX, LOCK_ACQUIRE_TIMEOUT, heartbeat)
    }

    fn try_lock_exclusive(file: File) -> io::Result<Self> {
        flock_retry(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)?;
        Ok(Self { file: Some(file) })
    }

    fn lock_with_timeout(
        file: File,
        op: libc::c_int,
        timeout: Duration,
        heartbeat: &dyn Fn(),
    ) -> io::Result<Self> {
        let deadline = Instant::now() + timeout;
        let fd = file.as_raw_fd();
        loop {
            match flock_retry(fd, op | libc::LOCK_NB) {
                Ok(()) => return Ok(Self { file: Some(file) }),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    heartbeat();
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for ONNX model cache lock",
                        ));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(remaining.min(LOCK_RETRY_INTERVAL));
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn unlock_into_file(mut self) -> File {
        let file = self.file.take().expect("lock file present");
        let _ = flock_retry(file.as_raw_fd(), libc::LOCK_UN);
        file
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = flock_retry(file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn flock_retry(fd: RawFd, op: libc::c_int) -> io::Result<()> {
    loop {
        // SAFETY: `fd` is a valid open file descriptor and `op` is a valid flock op.
        if unsafe { libc::flock(fd, op) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

struct StagingGuard<'a> {
    parent_fd: &'a File,
    name: String,
    active: bool,
}

impl StagingGuard<'_> {
    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = remove_entry_at(self.parent_fd, &self.name);
        }
    }
}

fn verify_cached_entry(
    onnx_fd: &File,
    cache_key: &str,
    expected_uid: u32,
    role: HeavyRole,
    source_sha256: &str,
    ort_version: &str,
) -> Result<VerifiedEntry, CacheError> {
    let key_c = CString::new(cache_key)
        .map_err(|_| CacheError::InvalidArtifact("cache key contains NUL".into()))?;
    let key_opath = openat_fd(
        onnx_fd.as_raw_fd(),
        &key_c,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )?;
    verify_strict_private(&key_opath, expected_uid, false)?;
    let key_fd = reopen_verified_dir(&key_opath, expected_uid)?;

    let (mut receipt_fd, receipt_len) =
        open_verified_readonly_file(&key_fd, RECEIPT_FILENAME, expected_uid, true)?;
    if receipt_len == 0 || receipt_len > MAX_RECEIPT_BYTES {
        return Err(CacheError::InvalidArtifact(
            "receipt.json size out of bounds".into(),
        ));
    }
    let mut receipt_bytes = Vec::with_capacity(receipt_len as usize);
    Read::take(&mut receipt_fd, MAX_RECEIPT_BYTES + 1).read_to_end(&mut receipt_bytes)?;
    if receipt_bytes.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(CacheError::InvalidArtifact("receipt.json grew".into()));
    }
    let receipt: CacheReceipt = serde_json::from_slice(&receipt_bytes)
        .map_err(|e| CacheError::InvalidArtifact(format!("malformed receipt.json: {e}")))?;
    if receipt.schema_version != RECEIPT_SCHEMA_VERSION
        || receipt.role_tag != role.tag()
        || receipt.source_sha256 != source_sha256
    {
        return Err(CacheError::InvalidArtifact(
            "receipt metadata mismatch".into(),
        ));
    }

    let (mut model_fd, model_len) =
        open_verified_readonly_file(&key_fd, MODEL_FILENAME, expected_uid, true)?;
    let (mut data_fd, data_len) =
        open_verified_readonly_file(&key_fd, DATA_FILENAME, expected_uid, true)?;
    if model_len == 0 || data_len == 0 {
        return Err(CacheError::InvalidArtifact(
            "cached model or data file is empty".into(),
        ));
    }

    let fsverity_active = if let Some(expected_fv) = &receipt.fsverity {
        let model_fv = measure_fsverity(&model_fd)
            .map_err(|e| CacheError::InvalidArtifact(format!("model.onnx fs-verity check: {e}")))?;
        let data_fv = measure_fsverity(&data_fd).map_err(|e| {
            CacheError::InvalidArtifact(format!("model.onnx.data fs-verity check: {e}"))
        })?;
        if model_fv != expected_fv.model_sha256 || data_fv != expected_fv.data_sha256 {
            return Err(CacheError::InvalidArtifact(
                "fs-verity digest mismatch".into(),
            ));
        }
        true
    } else {
        let model_sha = stream_sha256_reader(&mut model_fd)?;
        if model_sha != receipt.model_sha256 {
            return Err(CacheError::InvalidArtifact(
                "model.onnx SHA-256 mismatch".into(),
            ));
        }
        let data_sha = stream_sha256_reader(&mut data_fd)?;
        if data_sha != receipt.data_sha256 {
            return Err(CacheError::InvalidArtifact(
                "model.onnx.data SHA-256 mismatch".into(),
            ));
        }
        false
    };

    if !ort_supports_matmul_nbits_prepack(ort_version) {
        if model_len > MAX_MODEL_PROTO_BYTES {
            return Err(CacheError::InvalidArtifact(
                "cached model.onnx exceeds size bound".into(),
            ));
        }
        model_fd.seek(SeekFrom::Start(0))?;
        let mut model_bytes = Vec::with_capacity(model_len as usize);
        Read::take(&mut model_fd, MAX_MODEL_PROTO_BYTES + 1).read_to_end(&mut model_bytes)?;
        if model_bytes.len() as u64 > MAX_MODEL_PROTO_BYTES {
            return Err(CacheError::InvalidArtifact(
                "cached model.onnx grew beyond bound".into(),
            ));
        }
        let validated = validate_prepacked_onnx_proto(&model_bytes, DATA_FILENAME)?;
        if validated.has_matmul_nbits {
            return Err(CacheError::InvalidArtifact(matmul_nbits_ort_floor_reason(
                ort_version,
            )));
        }
    }

    Ok(VerifiedEntry {
        fsverity_active,
        disk_bytes: model_len
            .saturating_add(data_len)
            .saturating_add(receipt_len),
        data_fd: data_fd.into(),
        data_len,
    })
}

/// Runtime rollback valve for off-worker `POSIX_FADV_WILLNEED` page-cache
/// prefetch of verified ADR-0047 prepacked `model.onnx.data` files.
pub(crate) fn model_prefetch_enabled() -> bool {
    !matches!(std::env::var("IRLUME_MODEL_PREFETCH"), Ok(v) if v.trim() == "0")
}

/// Parse `MemAvailable` in bytes from `/proc/meminfo` contents. Fails closed
/// (`None`) on missing, non-numeric, overflowing, trailing-token, or non-`kB` entries.
pub(crate) fn mem_available_bytes_from_meminfo(text: &str) -> Option<u64> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemAvailable:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let kib = parts.next()?.parse::<u64>().ok()?;
        let unit = parts.next()?;
        if unit != "kB" || parts.next().is_some() {
            return None;
        }
        return kib.checked_mul(1024);
    }
    None
}

fn read_proc_mem_available_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    mem_available_bytes_from_meminfo(&text)
}

/// Require at least `2x` the combined prepacked `model.onnx.data` byte length
/// in kernel `MemAvailable` before issuing `POSIX_FADV_WILLNEED` so low-RAM or
/// zram laptops never suffer page reclaim or swap thrash.
pub(crate) fn has_prefetch_ram_headroom(
    total_data_bytes: u64,
    mem_available_bytes: Option<u64>,
) -> bool {
    if total_data_bytes == 0 {
        return false;
    }
    let Some(available) = mem_available_bytes else {
        return false;
    };
    let Some(required) = total_data_bytes.checked_mul(2) else {
        return false;
    };
    available >= required
}

/// Linux caps the readahead initiated by a single `POSIX_FADV_WILLNEED` call
/// (e.g. 8 MiB per call on Linux 6.18), so advising `(0, 0)` on a 168-298 MiB
/// weight blob leaves almost the entire file cold. Advise successive 4 MiB
/// ranges across the complete retained length so all pages actually warm.
const PREFETCH_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

fn advise_fd_willneed_with(
    fd: RawFd,
    len: u64,
    chunk_bytes: u64,
    mut advise_range: impl FnMut(RawFd, libc::off_t, libc::off_t) -> libc::c_int,
) {
    if len == 0 || chunk_bytes == 0 {
        return;
    }
    let mut offset = 0u64;
    while offset < len {
        let step = (len - offset).min(chunk_bytes);
        let (Ok(off), Ok(chunk_len)) = (libc::off_t::try_from(offset), libc::off_t::try_from(step))
        else {
            break;
        };
        let rc = advise_range(fd, off, chunk_len);
        if rc != 0 {
            irlume_common::dlog!(
                "onnx_cache: posix_fadvise(WILLNEED) returned errno {rc} for fd {fd} at offset {offset}"
            );
            break;
        }
        offset = offset.saturating_add(step);
    }
}

fn advise_fd_willneed(fd: RawFd, len: u64) {
    advise_fd_willneed_with(fd, len, PREFETCH_CHUNK_BYTES, |fd, off, chunk_len| {
        // SAFETY: `fd` is a valid open read-only regular file descriptor owned by
        // the caller's `Arc<Vec<(OwnedFd, u64)>>` snapshot for the duration of
        // this call; `off` and `chunk_len` are non-negative `off_t` bounds inside
        // the verified file length.
        unsafe { libc::posix_fadvise(fd, off, chunk_len, libc::POSIX_FADV_WILLNEED) }
    });
}

struct PrefetchShared {
    files: Arc<Vec<(OwnedFd, u64)>>,
    pending: bool,
    shutdown: bool,
}

/// Single idle-sleeping background worker that issues RAM-headroom-gated
/// `POSIX_FADV_WILLNEED` hints off the engine worker and D-Bus monitor paths.
struct ModelPrefetchWorker {
    shared: Arc<(Mutex<PrefetchShared>, Condvar)>,
    #[cfg(test)]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ModelPrefetchWorker {
    fn spawn_with(
        advise: Arc<dyn Fn(RawFd, u64) + Send + Sync>,
        mem_available: Arc<dyn Fn() -> Option<u64> + Send + Sync>,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
        enabled: Arc<dyn Fn() -> bool + Send + Sync>,
        cooldown: Duration,
    ) -> Result<Self, &'static str> {
        let shared = Arc::new((
            Mutex::new(PrefetchShared {
                files: Arc::new(Vec::new()),
                pending: false,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("irlume-prefetch".into())
            .spawn(move || {
                let mut last_prefetched: Option<Instant> = None;
                loop {
                    let snapshot = {
                        let (lock, cvar) = &*worker_shared;
                        let Ok(mut state) = lock.lock() else {
                            return;
                        };
                        while !state.pending && !state.shutdown {
                            let Ok(guard) = cvar.wait(state) else {
                                return;
                            };
                            state = guard;
                        }
                        if state.shutdown {
                            return;
                        }
                        state.pending = false;
                        Arc::clone(&state.files)
                    };

                    if snapshot.is_empty() || !enabled() {
                        continue;
                    }
                    let current = now();
                    if let Some(prev) = last_prefetched {
                        if current.saturating_duration_since(prev) < cooldown {
                            continue;
                        }
                    }
                    let total_bytes = snapshot
                        .iter()
                        .try_fold(0u64, |acc, (_, len)| acc.checked_add(*len))
                        .unwrap_or(u64::MAX);
                    let avail = mem_available();
                    if !has_prefetch_ram_headroom(total_bytes, avail) {
                        irlume_common::dlog!(
                            "onnx_cache: skipping model prefetch (total={} MiB, MemAvailable={:?})",
                            total_bytes / (1024 * 1024),
                            avail.map(|b| b / (1024 * 1024))
                        );
                        continue;
                    }
                    last_prefetched = Some(current);
                    for (fd, len) in snapshot.iter() {
                        if worker_shared
                            .0
                            .lock()
                            .map(|guard| guard.shutdown)
                            .unwrap_or(true)
                        {
                            return;
                        }
                        advise(fd.as_raw_fd(), *len);
                    }
                    irlume_common::dlog!(
                        "onnx_cache: prefetched {} prepacked weight file(s) ({} MiB)",
                        snapshot.len(),
                        total_bytes / (1024 * 1024)
                    );
                }
            })
            .map_err(|_| "spawn model prefetch worker failed")?;
        #[cfg(not(test))]
        let _ = handle;
        Ok(Self {
            shared,
            #[cfg(test)]
            handle: Some(handle),
        })
    }

    fn set_files(&self, files: Vec<(OwnedFd, u64)>) {
        if let Ok(mut state) = self.shared.0.lock() {
            state.files = Arc::new(files);
        }
    }

    fn request(&self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut state) = lock.lock() {
            if !state.shutdown && !state.files.is_empty() {
                state.pending = true;
                cvar.notify_one();
            }
        }
    }
}

#[cfg(test)]
impl Drop for ModelPrefetchWorker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut state) = lock.lock() {
            state.shutdown = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

static PREFETCH_WORKER: OnceLock<Option<ModelPrefetchWorker>> = OnceLock::new();

fn global_prefetch_worker() -> Option<&'static ModelPrefetchWorker> {
    PREFETCH_WORKER
        .get_or_init(|| {
            ModelPrefetchWorker::spawn_with(
                Arc::new(advise_fd_willneed),
                Arc::new(read_proc_mem_available_bytes),
                Arc::new(Instant::now),
                Arc::new(model_prefetch_enabled),
                PREFETCH_COOLDOWN,
            )
            .ok()
        })
        .as_ref()
}

/// Register the daemon's current verified read-only `model.onnx.data`
/// descriptors for RAM-headroom-gated off-worker page-cache prefetch.
/// Replacing with a new set closes any superseded descriptors cleanly; when
/// `IRLUME_MODEL_PREFETCH=0`, avoids spawning the worker thread or retaining fds.
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "production startup registers verified cache fds; unit tests exercise ModelPrefetchWorker directly"
    )
)]
pub(crate) fn register_prefetch_files(files: Vec<(OwnedFd, u64)>) {
    if files.is_empty() || !model_prefetch_enabled() {
        if let Some(Some(worker)) = PREFETCH_WORKER.get() {
            worker.set_files(Vec::new());
        }
        return;
    }
    if let Some(worker) = global_prefetch_worker() {
        worker.set_files(files);
    }
}

/// Request an asynchronous, RAM-headroom-gated page-cache prefetch of the
/// registered prepacked `model.onnx.data` files. Never blocks the caller.
pub(crate) fn request_model_prefetch() {
    if !model_prefetch_enabled() {
        return;
    }
    if let Some(Some(worker)) = PREFETCH_WORKER.get() {
        worker.request();
    }
}

fn inspect_exported_artifact(
    staging_fd: &File,
    name: &str,
    expected_uid: u32,
    validate_onnx_proto: bool,
    expected_ext_location: &str,
    ort_version: &str,
) -> Result<(String, u64, File), CacheError> {
    let (mut file, len) = open_verified_readonly_file(staging_fd, name, expected_uid, false)?;
    if len == 0 {
        return Err(CacheError::InvalidArtifact(format!(
            "exported {name} is empty"
        )));
    }
    let sha256 = if validate_onnx_proto {
        if len > MAX_MODEL_PROTO_BYTES {
            return Err(CacheError::InvalidArtifact(format!(
                "exported {name} exceeds {} MiB bound",
                MAX_MODEL_PROTO_BYTES / (1024 * 1024)
            )));
        }
        let mut bytes = Vec::with_capacity(len as usize);
        Read::take(&mut file, MAX_MODEL_PROTO_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MODEL_PROTO_BYTES {
            return Err(CacheError::InvalidArtifact(format!(
                "exported {name} grew beyond bound"
            )));
        }
        let validated = validate_prepacked_onnx_proto(&bytes, expected_ext_location)?;
        if validated.has_matmul_nbits && !ort_supports_matmul_nbits_prepack(ort_version) {
            return Err(CacheError::InvalidArtifact(matmul_nbits_ort_floor_reason(
                ort_version,
            )));
        }
        file.seek(SeekFrom::Start(0))?;
        hex_lower(&Sha256::digest(&bytes))
    } else {
        let digest = stream_sha256_reader(&mut file)?;
        file.seek(SeekFrom::Start(0))?;
        digest
    };
    Ok((sha256, len, file))
}

fn open_verified_readonly_file(
    dir_fd: &File,
    name: &str,
    expected_uid: u32,
    strict_private: bool,
) -> Result<(File, u64), CacheError> {
    let cname = CString::new(name)
        .map_err(|_| CacheError::UntrustedRoot("filename contains NUL".into()))?;
    let path_fd = openat_fd(
        dir_fd.as_raw_fd(),
        &cname,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )?;
    let path_meta = path_fd.metadata()?;
    if !path_meta.is_file() {
        return Err(CacheError::UntrustedRoot(format!(
            "{name} is not a regular file"
        )));
    }
    if path_meta.uid() != expected_uid {
        return Err(CacheError::UntrustedRoot(format!(
            "{name} owned by uid {}, expected {expected_uid}",
            path_meta.uid()
        )));
    }
    let disallowed_mask = if strict_private { 0o077 } else { 0o022 };
    if (path_meta.mode() & disallowed_mask) != 0 {
        return Err(CacheError::UntrustedRoot(format!(
            "{name} has disallowed mode {:04o}",
            path_meta.mode() & 0o7777
        )));
    }
    let fd_link = CString::new(format!("/proc/self/fd/{}", path_fd.as_raw_fd()))
        .map_err(|_| CacheError::UntrustedRoot("invalid fd link".into()))?;
    // SAFETY: `fd_link` points to the live `path_fd` regular file inode.
    let raw = unsafe { libc::open(fd_link.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(CacheError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a newly opened descriptor owned by this File.
    let file = unsafe { File::from_raw_fd(raw) };
    let meta = file.metadata()?;
    if meta.dev() != path_meta.dev() || meta.ino() != path_meta.ino() || !meta.is_file() {
        return Err(CacheError::UntrustedRoot(format!(
            "{name} inode changed during reopen"
        )));
    }
    Ok((file, meta.len()))
}

fn write_private_receipt(
    staging_fd: &File,
    receipt: &CacheReceipt,
    expected_uid: u32,
) -> Result<u64, CacheError> {
    let json = serde_json::to_vec_pretty(receipt)
        .map_err(|e| CacheError::InvalidArtifact(format!("serialize receipt.json: {e}")))?;
    let cname = c"receipt.json";
    let mut file = openat_fd(
        staging_fd.as_raw_fd(),
        cname,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?;
    fchmod_checked(&file, 0o600)?;
    file.write_all(&json)?;
    file.sync_all()?;
    fchmod_checked(&file, 0o400)?;
    verify_strict_private(&file, expected_uid, true)?;
    Ok(json.len() as u64)
}

fn fchmod_checked(file: &File, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: `file` is a valid open descriptor owned by this process.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn normalize_verity_block_size(fs_bsize: u64, page_size: u64) -> u32 {
    let max_block = if page_size >= 512 && page_size.is_power_of_two() {
        page_size
    } else {
        4096
    };
    if (512..=max_block).contains(&fs_bsize) && fs_bsize.is_power_of_two() {
        u32::try_from(fs_bsize).unwrap_or(4096)
    } else {
        4096
    }
}

fn query_fs_stats(dir_fd: &File) -> io::Result<(u64, u32)> {
    // SAFETY: `statvfs` is a POD C struct that can be zero-initialized before
    // `fstatvfs` populates every field.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is a valid open directory descriptor and `st` is writable.
    if unsafe { libc::fstatvfs(dir_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    // SAFETY: `sysconf(_SC_PAGESIZE)` takes no pointers and returns the host
    // page size (or -1 on error, handled cleanly by `try_from`).
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
    #[expect(
        clippy::useless_conversion,
        reason = "statvfs field widths differ between 32-bit and 64-bit Linux targets"
    )]
    let avail = u64::from(st.f_bavail).saturating_mul(u64::from(unit));
    #[expect(
        clippy::useless_conversion,
        reason = "statvfs field widths differ between 32-bit and 64-bit Linux targets"
    )]
    let block_size = normalize_verity_block_size(u64::from(st.f_bsize), page_size);
    Ok((avail, block_size))
}

#[repr(C)]
struct FsVerityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    reserved1: u32,
    sig_ptr: u64,
    reserved2: [u64; 11],
}

const _: () = assert!(std::mem::size_of::<FsVerityEnableArg>() == 128);

#[repr(C)]
struct FsVerityDigestBuf {
    digest_algorithm: u16,
    digest_size: u16,
    digest: [u8; 64],
}

fn try_enable_and_measure_verity(
    model_fd: &File,
    data_fd: &File,
    block_size: u32,
) -> Option<FsVerityDigests> {
    let model_fv = enable_and_measure_one(model_fd, block_size)?;
    let data_fv = enable_and_measure_one(data_fd, block_size)?;
    Some(FsVerityDigests {
        model_sha256: model_fv,
        data_sha256: data_fv,
    })
}

fn enable_and_measure_one(fd: &File, block_size: u32) -> Option<String> {
    match enable_fsverity(fd, block_size) {
        Ok(()) => measure_fsverity(fd).ok(),
        Err(e) => {
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOTTY)
            ) {
                None
            } else {
                irlume_common::jout_debug!(
                    "irlumed: opportunistic fs-verity enable skipped ({e}); using SHA-256 receipt"
                );
                None
            }
        }
    }
}

fn enable_fsverity(fd: &File, block_size: u32) -> io::Result<()> {
    let arg = FsVerityEnableArg {
        version: 1,
        hash_algorithm: FS_VERITY_HASH_ALG_SHA256,
        block_size,
        salt_size: 0,
        salt_ptr: 0,
        sig_size: 0,
        reserved1: 0,
        sig_ptr: 0,
        reserved2: [0; 11],
    };
    // SAFETY: `fd` is a valid O_RDONLY file descriptor and `&arg` points to a
    // properly initialized 128-byte `struct fsverity_enable_arg`.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), FS_IOC_ENABLE_VERITY as libc::Ioctl, &arg) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(());
    }
    Err(err)
}

fn measure_fsverity(fd: &File) -> io::Result<String> {
    let mut buf = FsVerityDigestBuf {
        digest_algorithm: 0,
        digest_size: 64,
        digest: [0; 64],
    };
    // SAFETY: `fd` is a valid open file descriptor and `&mut buf` matches
    // `struct fsverity_digest` followed by `digest_size = 64` writable bytes.
    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            FS_IOC_MEASURE_VERITY as libc::Ioctl,
            &mut buf,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if buf.digest_algorithm != FS_VERITY_HASH_ALG_SHA256_U16 || buf.digest_size != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected fs-verity digest alg={} size={}",
                buf.digest_algorithm, buf.digest_size
            ),
        ));
    }
    Ok(hex_lower(&buf.digest[..32]))
}

fn rename_at(dir_fd: &File, old_name: &str, new_name: &str) -> io::Result<()> {
    let old_c = CString::new(old_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))?;
    let new_c = CString::new(new_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))?;
    // SAFETY: `dir_fd` is a verified open directory fd and both names are NUL-terminated.
    if unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            old_c.as_ptr(),
            dir_fd.as_raw_fd(),
            new_c.as_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reclaim abandoned `.tmp-*` staging directories left behind by a previously
/// killed export. Caller must hold `LOCK_EX` on `.build.lock`.
fn prune_abandoned_staging_dirs(onnx_fd: &File) {
    let Ok(names) = list_dir_names(onnx_fd) else {
        return;
    };
    let mut removed = false;
    for name in names {
        if name.starts_with(".tmp-") && remove_entry_at(onnx_fd, &name).is_ok() {
            removed = true;
        }
    }
    if removed {
        let _ = onnx_fd.sync_all();
    }
}

/// Prune leftover `.tmp-*` staging directories and obsolete `<cache_key>`
/// sibling entries for the same `role` while preserving `active_key` and
/// entries belonging to other roles. Caller must hold `LOCK_EX`.
fn prune_stale_entries(onnx_fd: &File, role: HeavyRole, active_key: &str, expected_uid: u32) {
    let Ok(names) = list_dir_names(onnx_fd) else {
        return;
    };
    for name in names {
        if name == active_key || name == BUILD_LOCK_NAME {
            continue;
        }
        if name.starts_with(".tmp-") {
            let _ = remove_entry_at(onnx_fd, &name);
            continue;
        }
        if is_hex64(&name) && entry_matches_role(onnx_fd, &name, role, expected_uid) {
            let _ = remove_entry_at(onnx_fd, &name);
        }
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn entry_matches_role(onnx_fd: &File, dir_name: &str, role: HeavyRole, expected_uid: u32) -> bool {
    let Ok(cname) = CString::new(dir_name) else {
        return false;
    };
    let Ok(sub_opath) = openat_fd(
        onnx_fd.as_raw_fd(),
        &cname,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    ) else {
        return false;
    };
    let Ok(sub_fd) = reopen_verified_dir(&sub_opath, expected_uid) else {
        return false;
    };
    let Ok((mut receipt_fd, len)) =
        open_verified_readonly_file(&sub_fd, RECEIPT_FILENAME, expected_uid, true)
    else {
        return false;
    };
    if len == 0 || len > MAX_RECEIPT_BYTES {
        return false;
    }
    let mut buf = Vec::with_capacity(len as usize);
    if Read::take(&mut receipt_fd, MAX_RECEIPT_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    serde_json::from_slice::<CacheReceipt>(&buf).is_ok_and(|receipt| receipt.role_tag == role.tag())
}

fn list_dir_names(dir_fd: &File) -> io::Result<Vec<String>> {
    let dup = openat_fd(
        dir_fd.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?;
    let raw = std::os::fd::IntoRawFd::into_raw_fd(dup);
    // SAFETY: `raw` is a fresh directory descriptor transferred to `fdopendir`.
    let dirp = unsafe { libc::fdopendir(raw) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed so ownership of `raw` remains with us.
        unsafe { libc::close(raw) };
        return Err(err);
    }
    let mut out = Vec::new();
    loop {
        // SAFETY: `dirp` is a valid non-null `DIR*` owned by this function.
        let entry = unsafe { libc::readdir(dirp) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `entry` is non-null and `d_name` is NUL-terminated by libc.
        let name_bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        if let Ok(name) = std::str::from_utf8(name_bytes) {
            out.push(name.to_string());
        }
    }
    // SAFETY: `dirp` is valid and closed exactly once here (also closing `raw`).
    unsafe { libc::closedir(dirp) };
    Ok(out)
}

/// Remove a file, symlink, or directory tree beneath `parent_fd` without ever
/// following symlinks.
fn remove_entry_at(parent_fd: &File, name: &str) -> io::Result<()> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in entry name"))?;
    match openat_fd(
        parent_fd.as_raw_fd(),
        &cname,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    ) {
        Ok(dir) => {
            let _ = fchmod_checked(&dir, 0o700);
            for child in list_dir_names(&dir)? {
                remove_entry_at(&dir, &child)?;
            }
            drop(dir);
            // SAFETY: `parent_fd` is a valid directory fd and `cname` is NUL-terminated.
            if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) }
                != 0
            {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {
            // SAFETY: `parent_fd` is a valid directory fd and `cname` is NUL-terminated.
            if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn open_dir_opath(path: &CStr) -> io::Result<File> {
    // SAFETY: `path` is a valid NUL-terminated string.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened descriptor owned by this File.
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn openat_fd(
    dir_fd: RawFd,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    // SAFETY: `dir_fd` is an open directory descriptor, `name` is NUL-terminated,
    // and `mode` is passed for `O_CREAT`.
    let raw = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, mode) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh owned fd transferred into `OwnedFd` -> `File`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    Ok(File::from(owned))
}

fn os_str_to_cstring(s: &OsStr) -> Result<CString, CacheError> {
    CString::new(s.as_bytes())
        .map_err(|_| CacheError::UntrustedRoot("path component contains NUL".into()))
}

#[cfg(test)]
fn path_to_cstring(path: &Path) -> Result<CString, CacheError> {
    os_str_to_cstring(path.as_os_str())
}

// ---------------------------------------------------------------------------
// Safe ONNX protobuf wire validator (no external protobuf dependency)
// ---------------------------------------------------------------------------

/// Minimum ONNX Runtime `(major, minor)` version required to trust ADR-0047
/// external prepacked initializers for `MatMulNBits` graphs (ADR-0047 amendment
/// 2026-12-23). ONNX Runtime `1.29.0` returned `NaN` after reloading prepacked
/// 8-bit `MatMulNBits` (`accuracy_level=4`) initializers while raw loads
/// succeeded; fixed in `1.32.0`.
const MIN_ORT_MATMUL_NBITS_PREPACK: (u32, u32) = (1, 32);

/// Human-readable reason used when a `MatMulNBits` graph falls back to
/// in-memory loading on ONNX Runtime `< 1.32.0`.
pub(crate) fn matmul_nbits_ort_floor_reason(ort_version: &str) -> String {
    format!(
        "MatMulNBits prepacked cache requires ONNX Runtime >= {}.{}.0 (found {ort_version})",
        MIN_ORT_MATMUL_NBITS_PREPACK.0, MIN_ORT_MATMUL_NBITS_PREPACK.1
    )
}

fn is_valid_semver_ident_list(s: &str, reject_numeric_leading_zero: bool) -> bool {
    !s.is_empty()
        && s.split('.').all(|seg| {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return false;
            }
            if reject_numeric_leading_zero
                && seg.len() > 1
                && seg.starts_with('0')
                && seg.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            true
        })
}

fn parse_semver_u32(part: &str) -> Option<u32> {
    if part.is_empty()
        || !part.bytes().all(|b| b.is_ascii_digit())
        || (part.len() > 1 && part.starts_with('0'))
    {
        return None;
    }
    part.parse::<u32>().ok()
}

/// Return `true` only when `ort_version` parses as a valid SemVer 2.0 (or
/// `major.minor`) version at or above `1.32.0`. Pre-releases of `1.32.0`
/// (e.g. `1.32.0-rc.1`) precede `1.32.0` and fail closed (`false`), while
/// build metadata (`1.32.0+git.1234`, `1.32.1+build.01`) and later versions
/// (`1.32.1-rc.1`) satisfy the floor. Unparseable strings (including numeric
/// prerelease identifiers with leading zeros per SemVer 2.0.0 section 9) fail
/// closed (`false`).
pub(crate) fn ort_supports_matmul_nbits_prepack(ort_version: &str) -> bool {
    let trimmed = ort_version.trim();
    let (before_build, build_opt) = match trimmed.split_once('+') {
        Some((before, build)) => (before, Some(build)),
        None => (trimmed, None),
    };
    if build_opt.is_some_and(|build| !is_valid_semver_ident_list(build, false)) {
        return false;
    }
    let (core, pre_opt) = match before_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (before_build, None),
    };
    if pre_opt.is_some_and(|pre| !is_valid_semver_ident_list(pre, true)) {
        return false;
    }
    let mut parts = core.split('.');
    let (Some(major_str), Some(minor_str)) = (parts.next(), parts.next()) else {
        return false;
    };
    let patch_opt = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let (Some(major), Some(minor)) = (parse_semver_u32(major_str), parse_semver_u32(minor_str))
    else {
        return false;
    };
    let patch = match patch_opt {
        Some(patch_str) => match parse_semver_u32(patch_str) {
            Some(p) => p,
            None => return false,
        },
        None => 0,
    };
    if (major, minor) > MIN_ORT_MATMUL_NBITS_PREPACK {
        return true;
    }
    if (major, minor) < MIN_ORT_MATMUL_NBITS_PREPACK {
        return false;
    }
    patch > 0 || pre_opt.is_none()
}

/// Fast pre-export scan checking whether a raw source ONNX `ModelProto` uses
/// `MatMulNBits` in any node (root graph, nested subgraphs, training info, or
/// functions). Skips tensor initializers and raw weight payloads in O(1) slice
/// arithmetic without requiring external prepacked metadata. Non-protobuf
/// buffers return `false`; post-export [`validate_prepacked_onnx_proto`] still
/// enforces full structural validation.
pub(crate) fn onnx_proto_has_matmul_nbits(bytes: &[u8]) -> bool {
    let mut state = ProtoScanState::default();
    match scan_model_proto(bytes, None, &mut state, 0) {
        Ok(()) => state.matmul_nbits_seen,
        Err(_) => false,
    }
}

/// Summary extracted while validating an exported ONNX `ModelProto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidatedOnnxProto {
    /// Whether any `NodeProto` (root graph, nested subgraph, training info, or
    /// function) uses the `MatMulNBits` operator.
    pub(crate) has_matmul_nbits: bool,
}

#[derive(Default)]
struct ProtoScanState {
    graph_seen: bool,
    external_tensors: usize,
    prepacked_0_seen: bool,
    matmul_nbits_seen: bool,
}

/// Validate a freshly exported ONNX `ModelProto` wire buffer:
/// - Confirm a `GraphProto` (field 7) is present.
/// - Confirm every `TensorProto.external_data` `"location"` entry anywhere in
///   the model (initializers, sparse initializers, node attributes, subgraphs,
///   training info, functions) equals `expected_location` (rejecting `/`, `..`,
///   or any foreign filename).
/// - Confirm every tensor with `data_location == EXTERNAL (1)` declares a
///   validated `"location"`.
/// - Confirm at least one `"prepacked_0"` entry exists (proving ONNX Runtime
///   honored `session.save_external_prepacked_constant_initializers`).
/// - Record whether any `NodeProto` invokes `MatMulNBits`.
pub(crate) fn validate_prepacked_onnx_proto(
    bytes: &[u8],
    expected_location: &str,
) -> Result<ValidatedOnnxProto, CacheError> {
    if expected_location.is_empty()
        || expected_location == "."
        || expected_location == ".."
        || expected_location.contains(['/', '\\', '\0'])
    {
        return Err(CacheError::InvalidArtifact(
            "expected external data location is not a single filename".into(),
        ));
    }
    let mut state = ProtoScanState::default();
    scan_model_proto(bytes, Some(expected_location), &mut state, 0)?;
    if !state.graph_seen {
        return Err(CacheError::InvalidArtifact(
            "exported ONNX model has no GraphProto".into(),
        ));
    }
    if state.external_tensors == 0 {
        return Err(CacheError::InvalidArtifact(
            "exported ONNX model has no external tensor initializers".into(),
        ));
    }
    if !state.prepacked_0_seen {
        return Err(CacheError::InvalidArtifact(
            "exported ONNX model lacks prepacked_0 entries (runtime ignored prepacking)".into(),
        ));
    }
    Ok(ValidatedOnnxProto {
        has_matmul_nbits: state.matmul_nbits_seen,
    })
}

fn scan_model_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (7, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                state.graph_seen = true;
                scan_graph_proto(msg, expected_location, state, depth + 1)?;
            }
            // ONNX ModelProto.training_info = 20 (repeated TrainingInfoProto).
            (20, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_training_info_proto(msg, expected_location, state, depth + 1)?;
            }
            // ONNX ModelProto.functions = 25 (repeated FunctionProto).
            (25, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_function_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_training_info_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1 | 2, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_graph_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_function_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            // ONNX FunctionProto.node = 7 (repeated NodeProto).
            (7, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_node_proto(msg, expected_location, state, depth + 1)?;
            }
            // ONNX FunctionProto.attribute_proto = 11 (repeated AttributeProto).
            (11, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_attribute_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_graph_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_node_proto(msg, expected_location, state, depth + 1)?;
            }
            (5, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            (15, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_sparse_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_node_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            // ONNX NodeProto.op_type = 4 (optional string).
            (4, 2) => {
                let op_type = read_len_delimited(&mut buf)?;
                if op_type == b"MatMulNBits" {
                    state.matmul_nbits_seen = true;
                }
            }
            (5, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_attribute_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_attribute_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (5 | 10, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            (6 | 11, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_graph_proto(msg, expected_location, state, depth + 1)?;
            }
            (22 | 23, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_sparse_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_sparse_tensor_proto(
    mut buf: &[u8],
    expected_location: &str,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1 | 2, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_tensor_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_tensor_proto(
    mut buf: &[u8],
    expected_location: &str,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), CacheError> {
    check_proto_depth(depth)?;
    let mut data_location: Option<u64> = None;
    let mut saw_location = false;
    while !buf.is_empty() {
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (13, 2) => {
                let entry_buf = read_len_delimited(&mut buf)?;
                let (key, val) = parse_string_string_entry(entry_buf)?;
                if key == "location" {
                    if val != expected_location {
                        return Err(CacheError::InvalidArtifact(format!(
                            "unexpected external_data location {val:?}, expected {expected_location:?}"
                        )));
                    }
                    saw_location = true;
                } else if key == "prepacked_0" && !val.is_empty() {
                    state.prepacked_0_seen = true;
                }
            }
            (14, 0) => {
                data_location = Some(read_varint(&mut buf)?);
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    if data_location == Some(1) {
        if !saw_location {
            return Err(CacheError::InvalidArtifact(
                "EXTERNAL TensorProto is missing external_data location".into(),
            ));
        }
        state.external_tensors += 1;
    } else if saw_location {
        state.external_tensors += 1;
    }
    Ok(())
}

fn parse_string_string_entry(mut buf: &[u8]) -> Result<(&str, &str), CacheError> {
    let mut key = "";
    let mut val = "";
    while !buf.is_empty() {
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw = read_len_delimited(&mut buf)?;
                key = std::str::from_utf8(raw).map_err(|_| {
                    CacheError::InvalidArtifact("non-UTF8 key in external_data".into())
                })?;
            }
            (2, 2) => {
                let raw = read_len_delimited(&mut buf)?;
                val = std::str::from_utf8(raw).map_err(|_| {
                    CacheError::InvalidArtifact("non-UTF8 value in external_data".into())
                })?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok((key, val))
}

fn check_proto_depth(depth: usize) -> Result<(), CacheError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(CacheError::InvalidArtifact(
            "ONNX protobuf nesting depth exceeded".into(),
        ));
    }
    Ok(())
}

fn read_tag(buf: &mut &[u8]) -> Result<(u32, u8), CacheError> {
    let raw = read_varint(buf)?;
    let field_num = u32::try_from(raw >> 3)
        .map_err(|_| CacheError::InvalidArtifact("protobuf field number overflow".into()))?;
    if field_num == 0 {
        return Err(CacheError::InvalidArtifact(
            "protobuf field number 0".into(),
        ));
    }
    let wire_type = (raw & 0x7) as u8;
    Ok((field_num, wire_type))
}

fn read_varint(buf: &mut &[u8]) -> Result<u64, CacheError> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = buf
            .split_first()
            .ok_or_else(|| CacheError::InvalidArtifact("truncated protobuf varint".into()))?;
        *buf = rest;
        if shift == 63 && byte > 1 {
            return Err(CacheError::InvalidArtifact(
                "protobuf varint overflow".into(),
            ));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err(CacheError::InvalidArtifact(
        "protobuf varint exceeds 10 bytes".into(),
    ))
}

fn read_len_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], CacheError> {
    let len = read_varint(buf)?;
    let len = usize::try_from(len)
        .map_err(|_| CacheError::InvalidArtifact("protobuf length overflow".into()))?;
    if buf.len() < len {
        return Err(CacheError::InvalidArtifact(
            "truncated protobuf length-delimited field".into(),
        ));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn skip_wire_value(buf: &mut &[u8], wire_type: u8) -> Result<(), CacheError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf)?;
            Ok(())
        }
        1 => {
            if buf.len() < 8 {
                return Err(CacheError::InvalidArtifact(
                    "truncated protobuf 64-bit field".into(),
                ));
            }
            *buf = &buf[8..];
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf)?;
            Ok(())
        }
        5 => {
            if buf.len() < 4 {
                return Err(CacheError::InvalidArtifact(
                    "truncated protobuf 32-bit field".into(),
                ));
            }
            *buf = &buf[4..];
            Ok(())
        }
        other => Err(CacheError::InvalidArtifact(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn current_uid() -> u32 {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }

    fn test_tempdir(tag: &str) -> PathBuf {
        let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "irlume-onnx-cache-test-{tag}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test tempdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod base");
        dir
    }

    fn make_trusted_tree(tag: &str) -> (PathBuf, CacheConfig) {
        let base = test_tempdir(tag);
        let var = base.join("var");
        let cache = var.join("cache");
        let root = cache.join("irlume");
        fs::create_dir(&var).unwrap();
        fs::set_permissions(&var, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(&cache).unwrap();
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = CacheConfig {
            cache_root: root,
            expected_uid: current_uid(),
            min_free_bytes: 1024,
            trust_base: Some(base.clone()),
        };
        (base, cfg)
    }

    fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_bytes_field(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
        pb_varint(u64::from(field_num) << 3 | 2, out);
        pb_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn pb_varint_field(field_num: u32, val: u64, out: &mut Vec<u8>) {
        pb_varint(u64::from(field_num) << 3, out);
        pb_varint(val, out);
    }

    fn pb_kv(key: &str, val: &str) -> Vec<u8> {
        let mut out = Vec::new();
        pb_bytes_field(1, key.as_bytes(), &mut out);
        pb_bytes_field(2, val.as_bytes(), &mut out);
        out
    }

    fn synthetic_model_proto(entries: &[(&str, &str)], data_location: Option<u64>) -> Vec<u8> {
        let mut tensor = Vec::new();
        for &(k, v) in entries {
            let kv = pb_kv(k, v);
            pb_bytes_field(13, &kv, &mut tensor);
        }
        if let Some(loc) = data_location {
            pb_varint_field(14, loc, &mut tensor);
        }
        let mut graph = Vec::new();
        pb_bytes_field(5, &tensor, &mut graph);
        let mut model = Vec::new();
        pb_bytes_field(7, &graph, &mut model);
        model
    }

    #[test]
    fn open_root_rejects_loose_ancestors_loose_leaf_and_symlinks() {
        let (base, cfg) = make_trusted_tree("trust");
        assert!(open_cache_root(&cfg).is_ok());

        // Group-writable ancestor (0775) must be refused.
        let anc = base.join("var/cache");
        fs::set_permissions(&anc, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            open_cache_root(&cfg),
            Err(CacheError::UntrustedRoot(_))
        ));
        fs::set_permissions(&anc, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_cache_root(&cfg).is_ok());

        // Loose cache leaf (0750) must be refused (0o077 mask).
        fs::set_permissions(&cfg.cache_root, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            open_cache_root(&cfg),
            Err(CacheError::UntrustedRoot(_))
        ));
        fs::set_permissions(&cfg.cache_root, fs::Permissions::from_mode(0o700)).unwrap();

        // Symlinked cache root must be refused via O_NOFOLLOW.
        let real_target = base.join("real-target");
        fs::create_dir(&real_target).unwrap();
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir(&cfg.cache_root).unwrap();
        symlink(&real_target, &cfg.cache_root).unwrap();
        assert!(matches!(
            open_cache_root(&cfg),
            Err(CacheError::UntrustedRoot(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn umask_0027_group_readable_subdir_tightens_to_0700_and_artifacts_lock_to_0400() {
        let (base, cfg) = make_trusted_tree("umask");
        let onnx_dir = cfg.cache_root.join(ONNX_SUBDIR);
        fs::create_dir(&onnx_dir).unwrap();
        // Simulate a pre-existing `onnx/` created under `UMask=0027` (`0750`).
        fs::set_permissions(&onnx_dir, fs::Permissions::from_mode(0o750)).unwrap();

        let proto = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "Gemm+123|0;16;0"),
            ],
            Some(1),
        );
        let source_bytes = b"synthetic-source-model";
        let source_sha = hex_lower(&Sha256::digest(source_bytes));

        let outcome = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &source_sha,
            "1.29.0",
            "test-build",
            &|| {},
            || Ok(irlume_common::HashedModel::new(source_bytes.to_vec())),
            |_bytes, out_model, ext_name| {
                // Simulate ORT writing files with `0640` under `UMask=0027`.
                fs::write(out_model, &proto).unwrap();
                fs::set_permissions(out_model, fs::Permissions::from_mode(0o640)).unwrap();
                let data_path = out_model.parent().unwrap().join(ext_name);
                fs::write(&data_path, b"prepacked-weights-blob").unwrap();
                fs::set_permissions(&data_path, fs::Permissions::from_mode(0o640)).unwrap();
                Ok(())
            },
            |model_path| {
                assert!(model_path.is_file());
                Ok(42usize)
            },
        )
        .expect("cache build succeeds");
        assert!(!outcome.cache_hit);
        assert_eq!(outcome.session, 42);

        // Verify `onnx/` was tightened to 0700 and published artifacts to 0400.
        assert_eq!(fs::metadata(&onnx_dir).unwrap().mode() & 0o7777, 0o700);
        let key = compute_cache_key(
            HeavyRole::Recognizer,
            &source_sha,
            "1.29.0",
            "test-build",
            &cpu_isa_fingerprint(),
        );
        let key_dir = onnx_dir.join(&key);
        assert_eq!(fs::metadata(&key_dir).unwrap().mode() & 0o7777, 0o700);
        for file in [MODEL_FILENAME, DATA_FILENAME, RECEIPT_FILENAME] {
            assert_eq!(
                fs::metadata(key_dir.join(file)).unwrap().mode() & 0o7777,
                0o400,
                "{file} must be mode 0400"
            );
        }

        // Second call hits the verified cache without calling export or source reader.
        let warm = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &source_sha,
            "1.29.0",
            "test-build",
            &|| {},
            || panic!("warm hit must not re-read source"),
            |_, _, _| panic!("warm hit must not re-export"),
            |model_path| {
                assert_eq!(model_path, key_dir.join(MODEL_FILENAME));
                Ok(99usize)
            },
        )
        .expect("warm cache hit succeeds");
        assert!(warm.cache_hit);
        assert_eq!(warm.session, 99);
        assert!(warm.disk_bytes > 0);

        // Loose mode (0640) on cached model.onnx must invalidate the hit and trigger rebuild.
        fs::set_permissions(
            key_dir.join(MODEL_FILENAME),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let rebuilt = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &source_sha,
            "1.29.0",
            "test-build",
            &|| {},
            || Ok(irlume_common::HashedModel::new(source_bytes.to_vec())),
            |_bytes, out_model, ext_name| {
                fs::write(out_model, &proto).unwrap();
                fs::write(
                    out_model.parent().unwrap().join(ext_name),
                    b"rebuilt-weights-blob",
                )
                .unwrap();
                Ok(())
            },
            |_| Ok(100usize),
        )
        .expect("loose artifact triggers safe rebuild");
        assert!(!rebuilt.cache_hit);
        assert_eq!(rebuilt.session, 100);
        assert_eq!(
            fs::metadata(key_dir.join(MODEL_FILENAME)).unwrap().mode() & 0o7777,
            0o400
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn protobuf_validator_accepts_prepacked_and_rejects_traversal_or_missing_prepack() {
        let valid = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("offset", "0"),
                ("length", "1024"),
                ("prepacked_0", "Gemm+42|0;1024;0"),
            ],
            Some(1),
        );
        assert!(validate_prepacked_onnx_proto(&valid, DATA_FILENAME).is_ok());

        // Path traversal location must be rejected.
        for bad_loc in [
            "../evil.data",
            "/etc/shadow",
            "sub/model.onnx.data",
            "other",
        ] {
            let bad = synthetic_model_proto(
                &[("location", bad_loc), ("prepacked_0", "Gemm+42|0;1024;0")],
                Some(1),
            );
            assert!(
                matches!(
                    validate_prepacked_onnx_proto(&bad, DATA_FILENAME),
                    Err(CacheError::InvalidArtifact(_))
                ),
                "must reject external_data location {bad_loc:?}"
            );
        }

        // Missing prepacked_0 (runtime ignored prepacking flag) must be rejected.
        let no_prepack = synthetic_model_proto(&[("location", DATA_FILENAME)], Some(1));
        assert!(matches!(
            validate_prepacked_onnx_proto(&no_prepack, DATA_FILENAME),
            Err(CacheError::InvalidArtifact(_))
        ));

        // EXTERNAL tensor missing location must be rejected.
        let missing_loc = synthetic_model_proto(&[("prepacked_0", "Gemm+42|0;1024;0")], Some(1));
        assert!(matches!(
            validate_prepacked_onnx_proto(&missing_loc, DATA_FILENAME),
            Err(CacheError::InvalidArtifact(_))
        ));

        // Path traversal hidden inside ModelProto.training_info (field 20 ->
        // initialization field 1 / algorithm field 2) must also be rejected.
        for training_field in [1u32, 2u32] {
            let mut hidden_tensor = Vec::new();
            pb_bytes_field(13, &pb_kv("location", "../escape.data"), &mut hidden_tensor);
            pb_varint_field(14, 1, &mut hidden_tensor);
            let mut hidden_graph = Vec::new();
            pb_bytes_field(5, &hidden_tensor, &mut hidden_graph);
            let mut training_info = Vec::new();
            pb_bytes_field(training_field, &hidden_graph, &mut training_info);
            let mut model_with_training = valid.clone();
            pb_bytes_field(20, &training_info, &mut model_with_training);
            assert!(
                matches!(
                    validate_prepacked_onnx_proto(&model_with_training, DATA_FILENAME),
                    Err(CacheError::InvalidArtifact(_))
                ),
                "must reject traversal inside training_info field {training_field}"
            );
        }

        // Valid FunctionProto with output string (field 5) must NOT be misparsed
        // as a NodeProto, while traversal inside ModelProto.functions (field 25 ->
        // FunctionProto.node field 7 or FunctionProto.attribute_proto field 11)
        // must be rejected.
        let mut clean_fn = Vec::new();
        pb_bytes_field(1, b"custom_fn", &mut clean_fn);
        pb_bytes_field(5, b"y_out", &mut clean_fn);
        let mut model_with_clean_fn = valid.clone();
        pb_bytes_field(25, &clean_fn, &mut model_with_clean_fn);
        validate_prepacked_onnx_proto(&model_with_clean_fn, DATA_FILENAME)
            .expect("valid FunctionProto with output string field 5 must be accepted");

        let mut bad_tensor = Vec::new();
        pb_bytes_field(13, &pb_kv("location", "../fn_escape.data"), &mut bad_tensor);
        pb_varint_field(14, 1, &mut bad_tensor);
        let mut bad_attr = Vec::new();
        pb_bytes_field(5, &bad_tensor, &mut bad_attr);

        // FunctionProto.node (field 7) -> NodeProto.attribute (field 5) -> AttributeProto.t (field 5).
        let mut bad_node = Vec::new();
        pb_bytes_field(5, &bad_attr, &mut bad_node);
        let mut fn_with_bad_node = clean_fn.clone();
        pb_bytes_field(7, &bad_node, &mut fn_with_bad_node);
        let mut model_with_bad_fn_node = valid.clone();
        pb_bytes_field(25, &fn_with_bad_node, &mut model_with_bad_fn_node);
        assert!(
            matches!(
                validate_prepacked_onnx_proto(&model_with_bad_fn_node, DATA_FILENAME),
                Err(CacheError::InvalidArtifact(_))
            ),
            "must reject traversal inside FunctionProto.node (field 7)"
        );

        // FunctionProto.attribute_proto (field 11) -> AttributeProto.t (field 5).
        let mut fn_with_bad_attr = clean_fn.clone();
        pb_bytes_field(11, &bad_attr, &mut fn_with_bad_attr);
        let mut model_with_bad_fn_attr = valid.clone();
        pb_bytes_field(25, &fn_with_bad_attr, &mut model_with_bad_fn_attr);
        assert!(
            matches!(
                validate_prepacked_onnx_proto(&model_with_bad_fn_attr, DATA_FILENAME),
                Err(CacheError::InvalidArtifact(_))
            ),
            "must reject traversal inside FunctionProto.attribute_proto (field 11)"
        );
    }

    #[test]
    fn warm_load_failure_quarantines_unbootable_cache_key() {
        let (base, cfg) = make_trusted_tree("quarantine");
        let proto = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "Gemm+77|0;16;0"),
            ],
            Some(1),
        );
        let src = b"quarantine-test-source";
        let sha = hex_lower(&Sha256::digest(src));

        load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &sha,
            "1.29.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), b"weights").unwrap();
                Ok(())
            },
            |_| Ok(()),
        )
        .expect("initial build succeeds");

        let key = compute_cache_key(
            HeavyRole::Recognizer,
            &sha,
            "1.29.0",
            "b1",
            &cpu_isa_fingerprint(),
        );
        let key_dir = cfg.cache_root.join(ONNX_SUBDIR).join(&key);
        assert!(key_dir.is_dir(), "cache key exists before warm failure");

        let err = load_or_build_cached::<()>(
            &cfg,
            HeavyRole::Recognizer,
            &sha,
            "1.29.0",
            "b1",
            &|| {},
            || panic!("warm hit should not call source reader"),
            |_, _, _| panic!("warm hit should not call exporter"),
            |_| {
                Err(irlume_common::Error::Hardware(
                    "synthetic warm load failure".into(),
                ))
            },
        )
        .unwrap_err();
        assert!(matches!(err, CacheError::Load(_)));
        assert!(
            !key_dir.exists(),
            "unbootable cache key must be quarantined on warm load failure"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn normalize_verity_block_size_clamps_to_power_of_two_within_page_size() {
        assert_eq!(normalize_verity_block_size(4096, 4096), 4096);
        assert_eq!(normalize_verity_block_size(1024, 4096), 1024);
        assert_eq!(normalize_verity_block_size(512, 4096), 512);
        assert_eq!(normalize_verity_block_size(0, 4096), 4096);
        assert_eq!(normalize_verity_block_size(256, 4096), 4096);
        assert_eq!(normalize_verity_block_size(3000, 4096), 4096);
        assert_eq!(normalize_verity_block_size(65536, 4096), 4096);
        assert_eq!(normalize_verity_block_size(16384, 16384), 16384);
    }

    #[test]
    fn cache_key_is_nul_delimited_and_changes_on_every_field() {
        let base = compute_cache_key(
            HeavyRole::Recognizer,
            "aaa",
            "1.29.0",
            "build-a",
            "x86_64:avx2",
        );
        assert_eq!(base.len(), 64);
        assert_ne!(
            base,
            compute_cache_key(HeavyRole::RgbPad, "aaa", "1.29.0", "build-a", "x86_64:avx2")
        );
        assert_ne!(
            base,
            compute_cache_key(
                HeavyRole::Recognizer,
                "aab",
                "1.29.0",
                "build-a",
                "x86_64:avx2"
            )
        );
        assert_ne!(
            base,
            compute_cache_key(
                HeavyRole::Recognizer,
                "aaa",
                "1.32.0",
                "build-a",
                "x86_64:avx2"
            )
        );
        assert_ne!(
            base,
            compute_cache_key(
                HeavyRole::Recognizer,
                "aaa",
                "1.29.0",
                "build-b",
                "x86_64:avx2"
            )
        );
        assert_ne!(
            base,
            compute_cache_key(
                HeavyRole::Recognizer,
                "aaa",
                "1.29.0",
                "build-a",
                "x86_64:avx2,avxvnni"
            )
        );
        // NUL delimiting prevents boundary ambiguity between adjacent fields.
        assert_ne!(
            compute_cache_key(HeavyRole::Recognizer, "ab", "cd", "e", "f"),
            compute_cache_key(HeavyRole::Recognizer, "a", "bcd", "e", "f")
        );
    }

    #[test]
    fn stale_key_pruning_removes_old_same_role_and_tmp_while_keeping_other_roles() {
        let (base, cfg) = make_trusted_tree("prune");
        let proto = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "Gemm+99|0;16;0"),
            ],
            Some(1),
        );

        let build_one = |role: HeavyRole, src: &[u8]| {
            let sha = hex_lower(&Sha256::digest(src));
            load_or_build_cached(
                &cfg,
                role,
                &sha,
                "1.29.0",
                "b1",
                &|| {},
                || Ok(irlume_common::HashedModel::new(src.to_vec())),
                |_b, out_model, ext| {
                    fs::write(out_model, &proto).unwrap();
                    fs::write(out_model.parent().unwrap().join(ext), b"weights").unwrap();
                    Ok(())
                },
                |_| Ok(()),
            )
            .expect("build succeeds");
            compute_cache_key(role, &sha, "1.29.0", "b1", &cpu_isa_fingerprint())
        };

        let old_rec = build_one(HeavyRole::Recognizer, b"rec-v1");
        let active_pad = build_one(HeavyRole::RgbPad, b"pad-v1");
        let stale_tmp = cfg.cache_root.join(ONNX_SUBDIR).join(".tmp-leftover-99");
        fs::create_dir(&stale_tmp).unwrap();
        fs::set_permissions(&stale_tmp, fs::Permissions::from_mode(0o700)).unwrap();

        let new_rec = build_one(HeavyRole::Recognizer, b"rec-v2");
        let onnx_dir = cfg.cache_root.join(ONNX_SUBDIR);
        assert!(!onnx_dir.join(&old_rec).exists(), "old recognizer pruned");
        assert!(!stale_tmp.exists(), "leftover .tmp dir pruned");
        assert!(onnx_dir.join(&new_rec).is_dir(), "new recognizer kept");
        assert!(onnx_dir.join(&active_pad).is_dir(), "other role kept");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fstatvfs_free_space_guard_triggers_clean_fallback() {
        let (base, mut cfg) = make_trusted_tree("space");
        cfg.min_free_bytes = u64::MAX;
        let err = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            "0123456789abcdef",
            "1.29.0",
            "b1",
            &|| {},
            || panic!("must fail before reading source"),
            |_, _, _| panic!("must fail before exporting"),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, CacheError::InsufficientSpace { .. }));
        assert!(err.to_string().contains("insufficient free space"));
        let sys = CacheConfig::system();
        assert_eq!(sys.cache_root, Path::new(DEFAULT_CACHE_ROOT));
        assert_eq!(sys.expected_uid, 0);
        assert_eq!(sys.min_free_bytes, MIN_FREE_BYTES);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn end_to_end_real_model_cache_export_warm_reload_is_bit_exact() {
        let _guard = crate::tests::env_lock();
        crate::tests::ort_init();
        let rec_path = PathBuf::from(crate::tests::model_path("glintr100.onnx"));
        if !rec_path.is_file() {
            return;
        }
        let (base, cfg) = make_trusted_tree("e2e");
        let source_sha = stream_sha256(&rec_path).expect("stream sha256");
        let (ort_ver, ort_build) = irlume_auth::ort_runtime_identity().expect("ort identity");

        let cold = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &source_sha,
            ort_ver,
            ort_build,
            &|| {},
            || Ok(irlume_common::HashedModel::new(fs::read(&rec_path)?)),
            irlume_auth::Embedder::export_prepacked_model,
            irlume_auth::Embedder::load_from_prepacked_file,
        )
        .expect("cold cache build");
        assert!(!cold.cache_hit);
        let cold_verity = cold.fsverity_active;
        let mut cold_emb = cold.session;

        let warm = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &source_sha,
            ort_ver,
            ort_build,
            &|| {},
            || panic!("warm reload must not read source model"),
            |_, _, _| panic!("warm reload must not re-export"),
            irlume_auth::Embedder::load_from_prepacked_file,
        )
        .expect("warm cache reload");
        assert!(warm.cache_hit);
        assert_eq!(warm.fsverity_active, cold_verity);
        let mut warm_emb = warm.session;

        let mut mem_emb =
            irlume_auth::Embedder::load_from_memory(&fs::read(&rec_path).unwrap()).unwrap();
        let chip: Vec<u8> = (0..(112 * 112 * 3))
            .map(|i| ((i * 37 + 11) % 256) as u8)
            .collect();
        let ref_bits = mem_emb.embed(&chip).unwrap().map(f32::to_bits);
        assert_eq!(cold_emb.embed(&chip).unwrap().map(f32::to_bits), ref_bits);
        assert_eq!(warm_emb.embed(&chip).unwrap().map(f32::to_bits), ref_bits);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn abandoned_staging_dirs_are_reclaimed_before_free_space_check() {
        let (base, mut cfg) = make_trusted_tree("reclaim-staging");
        let onnx_dir = cfg.cache_root.join(ONNX_SUBDIR);
        fs::create_dir_all(&onnx_dir).unwrap();
        fs::set_permissions(&onnx_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let abandoned = onnx_dir.join(".tmp-recognizer-99999-0");
        fs::create_dir_all(&abandoned).unwrap();
        fs::write(abandoned.join("model.onnx.data"), b"abandoned-bytes").unwrap();

        cfg.min_free_bytes = u64::MAX;
        let err = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            "a".repeat(64).as_str(),
            "1.29.0",
            "b1",
            &|| {},
            || panic!("must fail before reading source"),
            |_, _, _| panic!("must fail before exporting"),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, CacheError::InsufficientSpace { .. }));
        assert!(
            !abandoned.exists(),
            "abandoned .tmp-* staging dir must be reclaimed before rejecting InsufficientSpace"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cold_load_failure_leaves_previous_key_intact_and_cleans_staging() {
        let (base, cfg) = make_trusted_tree("cold-load-fail");
        let proto = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "Gemm+77|0;16;0"),
            ],
            Some(1),
        );
        let src = b"cold-load-fail-source";
        let sha = hex_lower(&Sha256::digest(src));
        let cpu = cpu_isa_fingerprint();
        let prev_key = compute_cache_key(HeavyRole::Recognizer, &sha, "1.28.0", "b1", &cpu);
        let next_key = compute_cache_key(HeavyRole::Recognizer, &sha, "1.29.0", "b1", &cpu);

        load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &sha,
            "1.28.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), b"weights-v1").unwrap();
                Ok(())
            },
            |_| Ok(()),
        )
        .expect("initial key build succeeds");
        let onnx_dir = cfg.cache_root.join(ONNX_SUBDIR);
        assert!(onnx_dir.join(&prev_key).is_dir());

        let err = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &sha,
            "1.29.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), b"weights-v2").unwrap();
                Ok(())
            },
            |_| -> irlume_common::Result<()> {
                Err(irlume_common::Error::Io(
                    "simulated cold load reject".into(),
                ))
            },
        )
        .unwrap_err();
        assert!(matches!(err, CacheError::Load(_)));
        assert!(
            onnx_dir.join(&prev_key).is_dir(),
            "previous published same-role key must remain intact when new staged load fails"
        );
        assert!(
            !onnx_dir.join(&next_key).exists(),
            "unbootable staged export must never be published"
        );
        let remaining_tmp: Vec<_> = fs::read_dir(&onnx_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(
            remaining_tmp.is_empty(),
            "staging dir must be cleaned up when staged load fails"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn contended_cache_lock_times_out_with_heartbeats_for_clean_fallback() {
        use std::sync::atomic::AtomicUsize;

        let (base, cfg) = make_trusted_tree("lock-timeout");
        let root_fd = open_cache_root(&cfg).unwrap();
        let onnx_fd = ensure_private_subdir(&root_fd, ONNX_SUBDIR, cfg.expected_uid, true).unwrap();
        let holder_file = open_build_lock(&onnx_fd, cfg.expected_uid).unwrap();
        let _holder = FlockGuard::lock_exclusive(holder_file, &|| {}).unwrap();

        let waiter_file = open_build_lock(&onnx_fd, cfg.expected_uid).unwrap();
        let beats = AtomicUsize::new(0);
        let beat = || {
            beats.fetch_add(1, Ordering::Relaxed);
        };
        let err = match FlockGuard::lock_with_timeout(
            waiter_file,
            libc::LOCK_SH,
            Duration::from_millis(120),
            &beat,
        ) {
            Ok(_) => panic!("contended lock must time out instead of blocking indefinitely"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            beats.load(Ordering::Relaxed) >= 1,
            "lock retry loop must heartbeat watchdog while contended"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn meminfo_parser_and_ram_headroom_gate_enforce_2x_headroom_and_fail_closed() {
        let sample = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\nBuffers:          123456 kB\n";
        assert_eq!(
            mem_available_bytes_from_meminfo(sample),
            Some(8_192_000u64 * 1024)
        );
        assert_eq!(mem_available_bytes_from_meminfo(""), None);
        assert_eq!(
            mem_available_bytes_from_meminfo("MemTotal: 16384000 kB\n"),
            None
        );
        assert_eq!(
            mem_available_bytes_from_meminfo("MemAvailable: notanumber kB\n"),
            None
        );
        assert_eq!(
            mem_available_bytes_from_meminfo("MemAvailable: 8192000 MB\n"),
            None
        );
        assert_eq!(
            mem_available_bytes_from_meminfo("MemAvailable: 8192000 kB extra\n"),
            None
        );

        let mib = 1024u64 * 1024;
        let data_bytes = 949 * mib;
        assert!(!has_prefetch_ram_headroom(data_bytes, Some(1536 * mib)));
        assert!(!has_prefetch_ram_headroom(
            data_bytes,
            Some(data_bytes * 2 - 1)
        ));
        assert!(has_prefetch_ram_headroom(data_bytes, Some(data_bytes * 2)));
        assert!(has_prefetch_ram_headroom(data_bytes, Some(4096 * mib)));
        assert!(!has_prefetch_ram_headroom(data_bytes, None));
        assert!(!has_prefetch_ram_headroom(0, Some(4096 * mib)));
        assert!(!has_prefetch_ram_headroom(u64::MAX, Some(u64::MAX)));
    }

    #[test]
    fn prefetch_worker_advises_retained_fds_respects_cooldown_ram_headroom_and_env_disable() {
        use std::os::fd::{AsRawFd, OwnedFd, RawFd};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;

        let dir = std::env::temp_dir().join(format!(
            "irlume-prefetch-test-{}-{}",
            std::process::id(),
            STAGING_NONCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f1_path = dir.join("rec.onnx.data");
        let f2_path = dir.join("vit.onnx.data");
        fs::write(&f1_path, vec![1u8; 4096]).unwrap();
        fs::write(&f2_path, vec![2u8; 8192]).unwrap();
        let fd1: OwnedFd = File::open(&f1_path).unwrap().into();
        let fd2: OwnedFd = File::open(&f2_path).unwrap().into();
        let raw1 = fd1.as_raw_fd();
        let raw2 = fd2.as_raw_fd();

        let advised: Arc<Mutex<Vec<(RawFd, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let advised_cb = Arc::clone(&advised);
        let base_now = Instant::now();
        let clock: Arc<Mutex<Instant>> = Arc::new(Mutex::new(base_now));
        let clock_cb = Arc::clone(&clock);
        let mem_avail: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(Some(1024 * 1024)));
        let mem_cb = Arc::clone(&mem_avail);
        let enabled: Arc<Mutex<bool>> = Arc::new(Mutex::new(true));
        let enabled_cb = Arc::clone(&enabled);

        let worker = ModelPrefetchWorker::spawn_with(
            Arc::new(move |fd, len| {
                advised_cb.lock().unwrap().push((fd, len));
            }),
            Arc::new(move || *mem_cb.lock().unwrap()),
            Arc::new(move || *clock_cb.lock().unwrap()),
            Arc::new(move || *enabled_cb.lock().unwrap()),
            Duration::from_secs(5),
        )
        .expect("spawn prefetch worker");

        worker.set_files(vec![(fd1, 4096), (fd2, 8192)]);

        let wait_for_len = |expected: usize| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if advised.lock().unwrap().len() == expected {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!(
                "expected {expected} advised fds, got {:?}",
                *advised.lock().unwrap()
            );
        };

        // 1. First trigger advises both retained fds with their exact byte lengths.
        worker.request();
        wait_for_len(2);
        assert_eq!(*advised.lock().unwrap(), vec![(raw1, 4096), (raw2, 8192)]);

        // 2. Second trigger within 5 s cooldown is skipped.
        *clock.lock().unwrap() = base_now + Duration::from_secs(4);
        worker.request();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(advised.lock().unwrap().len(), 2);

        // 3. Trigger after >= 5 s with low MemAvailable (< 2 * 12288) is skipped.
        *clock.lock().unwrap() = base_now + Duration::from_secs(6);
        *mem_avail.lock().unwrap() = Some(20_000);
        worker.request();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(advised.lock().unwrap().len(), 2);

        // 4. Trigger with disabled switch is skipped.
        *mem_avail.lock().unwrap() = Some(1024 * 1024);
        *enabled.lock().unwrap() = false;
        worker.request();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(advised.lock().unwrap().len(), 2);

        // 5. Re-enabled with >= 2x RAM headroom after cooldown advises both again.
        *enabled.lock().unwrap() = true;
        worker.request();
        wait_for_len(4);
        assert_eq!(
            *advised.lock().unwrap(),
            vec![(raw1, 4096), (raw2, 8192), (raw1, 4096), (raw2, 8192)]
        );

        // 5b. Clearing files via set_files(vec![]) releases descriptors and suppresses further calls.
        worker.set_files(Vec::new());
        *clock.lock().unwrap() = base_now + Duration::from_secs(20);
        worker.request();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(advised.lock().unwrap().len(), 4);

        // 6. Verify env var switch IRLUME_MODEL_PREFETCH=0 disables prefetch.
        {
            let _env = crate::tests::env_lock();
            let prev = std::env::var_os("IRLUME_MODEL_PREFETCH");
            std::env::remove_var("IRLUME_MODEL_PREFETCH");
            assert!(model_prefetch_enabled());
            std::env::set_var("IRLUME_MODEL_PREFETCH", "1");
            assert!(model_prefetch_enabled());
            std::env::set_var("IRLUME_MODEL_PREFETCH", "0");
            assert!(!model_prefetch_enabled());
            std::env::set_var("IRLUME_MODEL_PREFETCH", " 0 ");
            assert!(!model_prefetch_enabled());
            match prev {
                Some(v) => std::env::set_var("IRLUME_MODEL_PREFETCH", v),
                None => std::env::remove_var("IRLUME_MODEL_PREFETCH"),
            }
        }

        drop(worker);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn advise_fd_willneed_chunks_large_files_in_bounded_offset_ranges() {
        let mut calls: Vec<(RawFd, libc::off_t, libc::off_t)> = Vec::new();
        advise_fd_willneed_with(7, 0, PREFETCH_CHUNK_BYTES, |fd, off, len| {
            calls.push((fd, off, len));
            0
        });
        assert!(
            calls.is_empty(),
            "empty file should issue zero fadvise calls"
        );

        let chunk = PREFETCH_CHUNK_BYTES;
        let total = chunk * 2 + 1234;
        advise_fd_willneed_with(9, total, chunk, |fd, off, len| {
            calls.push((fd, off, len));
            0
        });
        assert_eq!(
            calls,
            vec![
                (9, 0, chunk as libc::off_t),
                (9, chunk as libc::off_t, chunk as libc::off_t),
                (9, (chunk * 2) as libc::off_t, 1234),
            ]
        );

        // Non-zero errno stops advising further ranges for that fd.
        calls.clear();
        advise_fd_willneed_with(11, chunk * 3, chunk, |fd, off, len| {
            calls.push((fd, off, len));
            if off > 0 {
                libc::EINVAL
            } else {
                0
            }
        });
        assert_eq!(
            calls,
            vec![
                (11, 0, chunk as libc::off_t),
                (11, chunk as libc::off_t, chunk as libc::off_t),
            ]
        );
    }

    #[test]
    fn cache_load_outcome_retains_verified_readonly_data_fd_on_cold_export_and_warm_hit() {
        use std::os::fd::AsRawFd;

        let (base, cfg) = make_trusted_tree("retain-data-fd");
        let src = b"fake-source-model-bytes-retain-fd";
        let sha = hex_lower(&Sha256::digest(src));
        let proto = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "Gemm+77|0;16;0"),
            ],
            Some(1),
        );
        let weights = b"prepacked-weight-blob-1234567890";

        let cold = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &sha,
            "1.29.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), weights).unwrap();
                Ok(())
            },
            |_| Ok(()),
        )
        .expect("cold export succeeds");
        assert!(!cold.cache_hit);
        assert_eq!(cold.data_len, weights.len() as u64);
        // SAFETY: `cold.data_fd` is an open owned descriptor; F_GETFL inspects flags.
        let cold_flags = unsafe { libc::fcntl(cold.data_fd.as_raw_fd(), libc::F_GETFL) };
        assert!(cold_flags >= 0);
        assert_eq!(cold_flags & libc::O_ACCMODE, libc::O_RDONLY);

        let warm = load_or_build_cached(
            &cfg,
            HeavyRole::Recognizer,
            &sha,
            "1.29.0",
            "b1",
            &|| {},
            || panic!("warm hit must not re-read source"),
            |_, _, _| panic!("warm hit must not re-export"),
            |_| Ok(()),
        )
        .expect("warm cache hit succeeds");
        assert!(warm.cache_hit);
        assert_eq!(warm.data_len, weights.len() as u64);
        // SAFETY: `warm.data_fd` is an open owned descriptor; F_GETFL inspects flags.
        let warm_flags = unsafe { libc::fcntl(warm.data_fd.as_raw_fd(), libc::F_GETFL) };
        assert!(warm_flags >= 0);
        assert_eq!(warm_flags & libc::O_ACCMODE, libc::O_RDONLY);

        let _ = fs::remove_dir_all(&base);
    }

    fn synthetic_model_proto_with_node_op(
        op_type: &[u8],
        ext_kv: &[(&str, &str)],
        data_location: Option<u64>,
    ) -> Vec<u8> {
        let mut tensor = Vec::new();
        for (k, v) in ext_kv {
            pb_bytes_field(13, &pb_kv(k, v), &mut tensor);
        }
        if let Some(dl) = data_location {
            pb_varint_field(14, dl, &mut tensor);
        }
        let mut node = Vec::new();
        pb_bytes_field(4, op_type, &mut node);
        let mut graph = Vec::new();
        pb_bytes_field(1, &node, &mut graph);
        pb_bytes_field(5, &tensor, &mut graph);
        let mut model = Vec::new();
        pb_bytes_field(7, &graph, &mut model);
        model
    }

    #[test]
    fn ort_supports_matmul_nbits_prepack_enforces_1_32_floor() {
        for ok in [
            "1.32",
            "1.32.0",
            "1.32.1",
            "1.32.1-rc.1",
            "1.32.1-0a",
            "1.32.1+build.01",
            "1.32.0+g1234",
            "1.32.0+git.1234",
            "1.33.0",
            "1.33.0-dev",
            "2.0.0",
            "2.0.0-alpha.1",
            " 1.32.0 ",
        ] {
            assert!(
                ort_supports_matmul_nbits_prepack(ok),
                "expected ORT {ok:?} to satisfy MatMulNBits prepack floor"
            );
        }
        for bad in [
            "",
            "1",
            "1.24.0",
            "1.28.1",
            "1.29.0",
            "1.31.9",
            "0.99.0",
            "1.32-rc1",
            "1.32-foo",
            "1.32.0-rc1",
            "1.32.0-rc.1",
            "1.32.0-alpha.1",
            "1.32.1-rc.01",
            "1.32.1-01",
            "1.32-",
            "1.32+",
            "1.32.0-",
            "1.32.0+",
            "1.32.0-???",
            "1.32.0+a..b",
            "+1.32.0",
            "1.+32.0",
            "01.032.00",
            "1.032.0",
            "1.32.foo",
            "1.32.0.1",
            "v1.32.0",
            "unknown",
        ] {
            assert!(
                !ort_supports_matmul_nbits_prepack(bad),
                "expected ORT {bad:?} to fail closed for MatMulNBits prepack"
            );
        }
    }

    #[test]
    fn protobuf_validator_detects_matmul_nbits_in_graph_subgraphs_and_functions() {
        let kv = [
            ("location", DATA_FILENAME),
            ("prepacked_0", "MatMul+1|0;16;0"),
        ];
        let plain = synthetic_model_proto_with_node_op(b"MatMulInteger", &kv, Some(1));
        assert!(
            !validate_prepacked_onnx_proto(&plain, DATA_FILENAME)
                .expect("valid plain proto")
                .has_matmul_nbits
        );
        assert!(!onnx_proto_has_matmul_nbits(&plain));

        let root_nbits = synthetic_model_proto_with_node_op(b"MatMulNBits", &kv, Some(1));
        assert!(
            validate_prepacked_onnx_proto(&root_nbits, DATA_FILENAME)
                .expect("valid root MatMulNBits proto")
                .has_matmul_nbits
        );
        assert!(onnx_proto_has_matmul_nbits(&root_nbits));

        let mut nbits_node = Vec::new();
        pb_bytes_field(4, b"MatMulNBits", &mut nbits_node);
        let mut sub_graph = Vec::new();
        pb_bytes_field(1, &nbits_node, &mut sub_graph);

        let build_model_with_attr_subgraph = |attr_field: u32| -> Vec<u8> {
            let mut attr = Vec::new();
            pb_bytes_field(1, b"body", &mut attr);
            pb_bytes_field(attr_field, &sub_graph, &mut attr);
            let mut if_node = Vec::new();
            pb_bytes_field(4, b"If", &mut if_node);
            pb_bytes_field(5, &attr, &mut if_node);

            let mut tensor = Vec::new();
            for (k, v) in kv {
                pb_bytes_field(13, &pb_kv(k, v), &mut tensor);
            }
            pb_varint_field(14, 1, &mut tensor);
            let mut graph = Vec::new();
            pb_bytes_field(1, &if_node, &mut graph);
            pb_bytes_field(5, &tensor, &mut graph);
            let mut model = Vec::new();
            pb_bytes_field(7, &graph, &mut model);
            model
        };

        // Nested subgraph in AttributeProto.g (field 6) and AttributeProto.graphs (field 11).
        for (label, attr_field) in [("AttributeProto.g", 6u32), ("AttributeProto.graphs", 11u32)] {
            let sub_model = build_model_with_attr_subgraph(attr_field);
            assert!(
                validate_prepacked_onnx_proto(&sub_model, DATA_FILENAME)
                    .expect(label)
                    .has_matmul_nbits,
                "validate_prepacked_onnx_proto must detect MatMulNBits in {label}"
            );
            assert!(
                onnx_proto_has_matmul_nbits(&sub_model),
                "onnx_proto_has_matmul_nbits must detect MatMulNBits in {label}"
            );
        }

        // TrainingInfoProto.initialization (field 20 -> 1) and .algorithm (field 20 -> 2).
        for (label, ti_field) in [
            ("TrainingInfoProto.initialization", 1u32),
            ("TrainingInfoProto.algorithm", 2u32),
        ] {
            let mut ti = Vec::new();
            pb_bytes_field(ti_field, &sub_graph, &mut ti);
            let mut ti_model = plain.clone();
            pb_bytes_field(20, &ti, &mut ti_model);
            assert!(
                validate_prepacked_onnx_proto(&ti_model, DATA_FILENAME)
                    .expect(label)
                    .has_matmul_nbits,
                "validate_prepacked_onnx_proto must detect MatMulNBits in {label}"
            );
            assert!(
                onnx_proto_has_matmul_nbits(&ti_model),
                "onnx_proto_has_matmul_nbits must detect MatMulNBits in {label}"
            );
        }

        // ModelProto.functions (field 25 -> FunctionProto.node field 7).
        let mut func = Vec::new();
        pb_bytes_field(1, b"quant_fn", &mut func);
        pb_bytes_field(7, &nbits_node, &mut func);
        let mut fn_model = plain.clone();
        pb_bytes_field(25, &func, &mut fn_model);
        assert!(
            validate_prepacked_onnx_proto(&fn_model, DATA_FILENAME)
                .expect("valid FunctionProto.node MatMulNBits")
                .has_matmul_nbits
        );
        assert!(onnx_proto_has_matmul_nbits(&fn_model));

        // ModelProto.functions (field 25 -> FunctionProto.attribute_proto field 11 -> AttributeProto.g field 6).
        let mut fn_attr = Vec::new();
        pb_bytes_field(1, b"sub", &mut fn_attr);
        pb_bytes_field(6, &sub_graph, &mut fn_attr);
        let mut func_with_attr = Vec::new();
        pb_bytes_field(1, b"quant_attr_fn", &mut func_with_attr);
        pb_bytes_field(11, &fn_attr, &mut func_with_attr);
        let mut fn_attr_model = plain.clone();
        pb_bytes_field(25, &func_with_attr, &mut fn_attr_model);
        assert!(
            validate_prepacked_onnx_proto(&fn_attr_model, DATA_FILENAME)
                .expect("valid FunctionProto.attribute_proto MatMulNBits")
                .has_matmul_nbits
        );
        assert!(onnx_proto_has_matmul_nbits(&fn_attr_model));
    }

    #[test]
    fn load_or_build_cached_rejects_matmul_nbits_below_ort_1_32_and_accepts_at_1_32() {
        let (base, cfg) = make_trusted_tree("nbits-ort-floor");
        let nbits_proto = synthetic_model_proto_with_node_op(
            b"MatMulNBits",
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "MatMulNBits+1|0;16;0"),
            ],
            Some(1),
        );
        let weights = b"prepacked-nbits-weights-blob";

        // 1. Pre-export fast rejection when source ONNX already contains MatMulNBits
        //    on ORT < 1.32: exporter and loader must never be called (zero disk writes).
        let nbits_src = synthetic_model_proto_with_node_op(b"MatMulNBits", &[], None);
        let nbits_sha = hex_lower(&Sha256::digest(&nbits_src));
        let pre_err = load_or_build_cached(
            &cfg,
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.29.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(nbits_src.clone())),
            |_b, _out, _ext| panic!("pre-export gate must skip export on ORT 1.29.0"),
            |_| -> irlume_common::Result<usize> {
                panic!("pre-export gate must skip load on ORT 1.29.0")
            },
        )
        .expect_err("ORT 1.29.0 must reject MatMulNBits source before export");
        assert!(
            matches!(&pre_err, CacheError::InvalidArtifact(msg) if msg.contains("MatMulNBits") && msg.contains("1.32.0")),
            "unexpected pre-export error: {pre_err:?}"
        );
        assert!(!has_published_entry(
            &cfg,
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.29.0",
            "b1"
        ));

        // 2. Post-export defense-in-depth when a non-MatMulNBits source exports a
        //    MatMulNBits graph on ORT 1.29.0: staging dir must be cleaned up.
        let src = b"fake-non-nbits-source-model";
        let sha = hex_lower(&Sha256::digest(src));
        let err = load_or_build_cached(
            &cfg,
            HeavyRole::RgbPad,
            &sha,
            "1.29.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &nbits_proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), weights).unwrap();
                Ok(())
            },
            |_| -> irlume_common::Result<usize> {
                panic!("must reject MatMulNBits prepack before loading on ORT 1.29.0")
            },
        )
        .expect_err("ORT 1.29.0 must reject MatMulNBits prepacked cache");
        assert!(
            matches!(&err, CacheError::InvalidArtifact(msg) if msg.contains("MatMulNBits") && msg.contains("1.32.0")),
            "unexpected error: {err:?}"
        );
        assert!(
            !has_published_entry(&cfg, HeavyRole::RgbPad, &sha, "1.29.0", "b1"),
            "rejected ORT 1.29.0 build must not publish a cache entry"
        );
        let onnx_dir = cfg.cache_root.join(ONNX_SUBDIR);
        let leftover_tmps: Vec<_> = fs::read_dir(&onnx_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(leftover_tmps.is_empty(), "staging dir must be cleaned up");

        // 3. ORT 1.32.0 accepts MatMulNBits prepacked cache cleanly.
        let ok = load_or_build_cached(
            &cfg,
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.32.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(nbits_src.clone())),
            |_b, out_model, ext| {
                fs::write(out_model, &nbits_proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), weights).unwrap();
                Ok(())
            },
            |_| Ok(99usize),
        )
        .expect("ORT 1.32.0 accepts MatMulNBits prepacked cache");
        assert!(!ok.cache_hit);
        assert_eq!(ok.session, 99);
        assert!(has_published_entry(
            &cfg,
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.32.0",
            "b1"
        ));

        // 4. Pre-existing ORT 1.29.0 MatMulNBits cache entry written by an older
        //    daemon prior to this gate: warm load must reject and purge it without
        //    calling export or load.
        let legacy_key = compute_cache_key(
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.29.0",
            "b1",
            &cpu_isa_fingerprint(),
        );
        let legacy_dir = onnx_dir.join(&legacy_key);
        fs::create_dir(&legacy_dir).unwrap();
        fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let legacy_model = legacy_dir.join(MODEL_FILENAME);
        let legacy_data = legacy_dir.join(DATA_FILENAME);
        let legacy_receipt = legacy_dir.join(RECEIPT_FILENAME);
        fs::write(&legacy_model, &nbits_proto).unwrap();
        fs::write(&legacy_data, weights).unwrap();
        let receipt = CacheReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION,
            role_tag: HeavyRole::RgbPad.tag().to_string(),
            source_sha256: nbits_sha.clone(),
            model_sha256: hex_lower(&Sha256::digest(&nbits_proto)),
            data_sha256: hex_lower(&Sha256::digest(weights)),
            fsverity: None,
        };
        fs::write(&legacy_receipt, serde_json::to_vec(&receipt).unwrap()).unwrap();
        for f in [&legacy_model, &legacy_data, &legacy_receipt] {
            fs::set_permissions(f, fs::Permissions::from_mode(0o400)).unwrap();
        }
        assert!(has_published_entry(
            &cfg,
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.29.0",
            "b1"
        ));

        let legacy_err = load_or_build_cached(
            &cfg,
            HeavyRole::RgbPad,
            &nbits_sha,
            "1.29.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(nbits_src.clone())),
            |_b, _out, _ext| panic!("legacy ORT 1.29.0 MatMulNBits entry must not re-export"),
            |_| -> irlume_common::Result<usize> {
                panic!("pre-existing ORT 1.29.0 MatMulNBits cache entry must never load")
            },
        )
        .expect_err("legacy ORT 1.29.0 MatMulNBits cache entry must be rejected");
        assert!(matches!(legacy_err, CacheError::InvalidArtifact(_)));
        assert!(
            !has_published_entry(&cfg, HeavyRole::RgbPad, &nbits_sha, "1.29.0", "b1"),
            "pre-existing ORT 1.29.0 MatMulNBits cache entry must be purged"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cold_build_verify_staged_failure_prevents_publish_and_warm_hit_skips_reverify() {
        use std::sync::atomic::AtomicUsize;

        let (base, cfg) = make_trusted_tree("verify-staged");
        let proto = synthetic_model_proto(
            &[
                ("location", DATA_FILENAME),
                ("prepacked_0", "MatMul+1|0;16;0"),
            ],
            Some(1),
        );
        let src = b"verify-staged-source";
        let sha = hex_lower(&Sha256::digest(src));
        let onnx_dir = cfg.cache_root.join(ONNX_SUBDIR);

        // Publish a healthy previous key first so we confirm failure preserves it.
        load_or_build_cached(
            &cfg,
            HeavyRole::RgbPad,
            &sha,
            "1.31.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), b"weights-v1").unwrap();
                Ok(())
            },
            |_| Ok(1usize),
        )
        .expect("baseline key build succeeds");
        assert!(has_published_entry(
            &cfg,
            HeavyRole::RgbPad,
            &sha,
            "1.31.0",
            "b1"
        ));

        // Cold build whose self-test fails must never publish or drop the old key.
        let fail_err = load_or_build_cached_with_verify(
            &cfg,
            HeavyRole::RgbPad,
            &sha,
            "1.32.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), b"weights-v2").unwrap();
                Ok(())
            },
            |_| Ok(2usize),
            |_| {
                Err(irlume_common::Error::Hardware(
                    "ViT PAD prepacked self-test failed: non-finite output logits".into(),
                ))
            },
        )
        .expect_err("failing cold-build self-test must reject cache entry");
        assert!(matches!(fail_err, CacheError::Load(_)));
        assert!(
            !has_published_entry(&cfg, HeavyRole::RgbPad, &sha, "1.32.0", "b1"),
            "failed self-test must not publish cache key"
        );
        assert!(
            has_published_entry(&cfg, HeavyRole::RgbPad, &sha, "1.31.0", "b1"),
            "previous same-role key must remain intact after failed self-test"
        );
        let leftover_tmps: Vec<_> = fs::read_dir(&onnx_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "staging dir must be cleaned up on self-test failure"
        );

        // Passing cold build invokes verify_staged once; subsequent warm hit skips it.
        let verify_calls = AtomicUsize::new(0);
        let cold = load_or_build_cached_with_verify(
            &cfg,
            HeavyRole::RgbPad,
            &sha,
            "1.32.0",
            "b1",
            &|| {},
            || Ok(irlume_common::HashedModel::new(src.to_vec())),
            |_b, out_model, ext| {
                fs::write(out_model, &proto).unwrap();
                fs::write(out_model.parent().unwrap().join(ext), b"weights-v2").unwrap();
                Ok(())
            },
            |_| Ok(42usize),
            |_| {
                verify_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )
        .expect("healthy cold build publishes");
        assert!(!cold.cache_hit);
        assert_eq!(verify_calls.load(Ordering::Relaxed), 1);

        let warm = load_or_build_cached_with_verify(
            &cfg,
            HeavyRole::RgbPad,
            &sha,
            "1.32.0",
            "b1",
            &|| {},
            || panic!("warm hit must not read source"),
            |_, _, _| panic!("warm hit must not export"),
            |_| Ok(42usize),
            |_| {
                verify_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )
        .expect("warm hit succeeds without re-running self-test");
        assert!(warm.cache_hit);
        assert_eq!(
            verify_calls.load(Ordering::Relaxed),
            1,
            "warm cache hit must not re-run cold-build self-test"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
