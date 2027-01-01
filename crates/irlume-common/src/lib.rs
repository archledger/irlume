// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared types: the daemon<->client IPC protocol, well-known paths, errors.
//!
//! Trust boundary (see docs/architecture/ARCHITECTURE.md): the thin `pam_irlume` module and the
//! `irlume` CLI are UNTRUSTED clients. The privileged `irlumed` daemon is the only
//! component that touches the camera, IR emitter, ONNX models, templates and TPM.
//! Clients speak this protocol over a Unix socket; the daemon authenticates them
//! with `SO_PEERCRED` (verify uid/gid of the peer) before honouring privileged
//! requests such as enrollment.

pub mod artifact;
pub mod backend;
pub mod backend_activation;
pub mod backend_env;
pub mod backend_platform;
pub mod backend_receipt;
pub mod backend_status;
pub mod binding_key;
pub mod client;
pub mod config;
pub mod dbglog;
pub mod diagnostics;
pub mod event_log;
pub mod gkr_wire;
pub mod helper_priv;
pub mod journal_out;
pub mod live;
pub mod live_camera;
pub mod memlock;
pub mod onnx_proto;
#[doc(hidden)]
pub mod pam_lock_handoff;
pub mod pam_service;
pub mod platform;
pub mod process;
pub mod secureboot;
pub mod settings;
pub mod split_key;
pub mod split_publish;
pub mod split_schema;
pub mod split_wire;

#[cfg(test)]
mod guarded_split_wire_tests;
pub mod storage_encryption;
pub mod tpm_endorsement;
pub mod tpm_readiness;

pub use settings::{
    ParallelStreamStart, ProfileRgbBlc, ProfileRgbFormat, RgbBlcPolicy, RgbBlcPolicySource,
    SettingApplyMode, SettingCategory, SettingDef, SettingKey, SettingObservation, SettingSafety,
    SettingSection, SettingSource, SettingValueKind, SettingValueKindWire, SettingsFileState,
    SettingsSnapshot, ALL_SETTINGS, MAX_GRACE_MS, SETTINGS_SNAPSHOT_SCHEMA,
};
pub use storage_encryption::StorageDirectory;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Unix domain socket the daemon listens on. Root-owned, mode 0666: every local
/// uid may connect, and `SO_PEERCRED` authorizes each request.
pub const SOCKET_PATH: &str = "/run/irlume.sock";

/// A byte secret (e.g. the login password) that zeroizes on drop and whose
/// `Debug` is redacted, so it never lingers on the daemon/PAM heap longer than
/// needed nor leaks into a log line. `#[serde(transparent)]` so it ships as a
/// plain byte array over the IPC channel.
#[derive(Serialize, Default)]
#[serde(transparent)]
pub struct SecretBytes(Vec<u8>);

// Manual so every copied allocation receives the same protection as a newly
// constructed or deserialized secret. Deriving Clone copies the Vec directly
// and bypasses new().
impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

// Manual impl (not derived) so deserialization routes through `new()` for
// memlock protection and builds the buffer inside `Zeroizing<Vec<u8>>` without
// letting `Vec::push` reallocate raw secret memory on the heap.
impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct SecretBytesVisitor;

        impl<'de> serde::de::Visitor<'de> for SecretBytesVisitor {
            type Value = SecretBytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte sequence")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                // Covers login passwords, 56-byte KDE wallet keys/salts and
                // 64-byte GNOME tokens in one allocation with zero growth.
                const INITIAL_CAPACITY: usize = 256;
                const MAX_HINT_CAPACITY: usize = 4096;

                let initial_cap = seq.size_hint().map_or(INITIAL_CAPACITY, |hint| {
                    hint.clamp(INITIAL_CAPACITY, MAX_HINT_CAPACITY)
                });
                let mut buf = zeroize::Zeroizing::new(Vec::new());
                buf.try_reserve_exact(initial_cap)
                    .map_err(|_| serde::de::Error::custom("out of memory reading secret bytes"))?;

                while let Some(byte) = seq.next_element::<u8>()? {
                    if buf.len() == buf.capacity() {
                        let next_cap = buf
                            .capacity()
                            .checked_mul(2)
                            .ok_or_else(|| serde::de::Error::custom("secret payload too large"))?;
                        let mut grown = zeroize::Zeroizing::new(Vec::new());
                        grown.try_reserve_exact(next_cap).map_err(|_| {
                            serde::de::Error::custom("out of memory growing secret bytes")
                        })?;
                        grown.extend_from_slice(&buf);
                        // Replacing `buf` drops and zeroizes the previous
                        // backing allocation instead of letting Vec::push copy
                        // secret bytes and free the old raw buffer unwiped.
                        buf = grown;
                    }
                    buf.push(byte);
                }

                Ok(SecretBytes::new(std::mem::take(&mut *buf)))
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                let mut buf = zeroize::Zeroizing::new(Vec::new());
                buf.try_reserve_exact(v.len())
                    .map_err(|_| E::custom("out of memory reading secret bytes"))?;
                buf.extend_from_slice(v);
                Ok(SecretBytes::new(std::mem::take(&mut *buf)))
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Self::Value, E> {
                Ok(SecretBytes::new(v))
            }
        }

        d.deserialize_seq(SecretBytesVisitor)
    }
}

/// Exact-size two-pass JSON serialization into a [`zeroize::Zeroizing`] buffer.
///
/// Serializing a secret-bearing message via `serde_json::to_vec` grows a plain
/// `Vec<u8>`, leaving unwiped copies in earlier heap allocations on every
/// growth step. These helpers count the serialized length first, reserve the
/// exact final capacity once inside `Zeroizing<Vec<u8>>`, and encode into a
/// fixed `&mut [u8]` slice that can never reallocate.
pub mod secret_json {
    use serde::Serialize;
    use std::io::{self, Write};
    use zeroize::Zeroizing;

    #[derive(Default)]
    struct Counter {
        bytes: usize,
    }

    impl Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes = self
                .bytes
                .checked_add(bytes.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn json_len<T: Serialize + ?Sized>(value: &T) -> io::Result<usize> {
        let mut counter = Counter::default();
        serde_json::to_writer(&mut counter, value)?;
        Ok(counter.bytes)
    }

    fn exact_storage(total: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(total)
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        // Reservation and initialization precede any encoded output. Writers
        // below receive only a fixed slice, never the growable Vec.
        bytes.resize(total, 0);
        Ok(bytes)
    }

    fn encode_into<T: Serialize + ?Sized>(mut slice: &mut [u8], value: &T) -> io::Result<()> {
        serde_json::to_writer(&mut slice, value).map_err(|error| {
            // A fixed-slice I/O failure is an internal second-pass size
            // mismatch, not a peer socket failure.
            if error.is_io() {
                io::ErrorKind::InvalidData.into()
            } else {
                io::Error::from(error)
            }
        })?;
        if !slice.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    fn encode_line<T: Serialize + ?Sized>(line: &mut [u8], value: &T) -> io::Result<()> {
        let Some((newline, body)) = line.split_last_mut() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        encode_into(body, value)?;
        *newline = b'\n';
        Ok(())
    }

    /// Serialize `value` as compact JSON into a zeroizing buffer allocated once
    /// at its exact final length.
    ///
    /// # Errors
    ///
    /// Returns a serialization, length-overflow, allocation or size-mismatch error.
    pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> io::Result<Zeroizing<Vec<u8>>> {
        let len = json_len(value)?;
        let mut bytes = exact_storage(len)?;
        encode_into(&mut bytes, value)?;
        Ok(bytes)
    }

    /// Serialize `value` as compact JSON followed by one newline into a
    /// zeroizing buffer allocated once at its exact final length.
    ///
    /// # Errors
    ///
    /// Returns a serialization, length-overflow, allocation or size-mismatch error.
    pub fn to_line<T: Serialize + ?Sized>(value: &T) -> io::Result<Zeroizing<Vec<u8>>> {
        let total = json_len(value)?
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut bytes = exact_storage(total)?;
        encode_line(&mut bytes, value)?;
        Ok(bytes)
    }

    /// Serialize `first` and `second`, each terminated by a newline, into one
    /// zeroizing buffer allocated once at its exact combined length.
    ///
    /// # Errors
    ///
    /// Returns a serialization, length-overflow, allocation or size-mismatch error.
    pub fn to_lines<A: Serialize + ?Sized, B: Serialize + ?Sized>(
        first: &A,
        second: &B,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let overflow = || io::Error::from(io::ErrorKind::InvalidData);
        let first_len = json_len(first)?.checked_add(1).ok_or_else(overflow)?;
        let second_len = json_len(second)?.checked_add(1).ok_or_else(overflow)?;
        let total = first_len.checked_add(second_len).ok_or_else(overflow)?;
        let mut lines = exact_storage(total)?;
        let (head, tail) = lines.split_at_mut(first_len);
        encode_line(head, first)?;
        encode_line(tail, second)?;
        Ok(lines)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::Cell;

        #[test]
        fn counter_rejects_overflow_without_changing_its_count() {
            let mut counter = Counter { bytes: usize::MAX };
            let error = counter.write(b"x").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(counter.bytes, usize::MAX);
        }

        #[test]
        fn exact_storage_rejects_capacity_overflow() {
            assert_eq!(
                exact_storage(usize::MAX).unwrap_err().kind(),
                io::ErrorKind::OutOfMemory
            );
        }

        struct ChangedLength {
            calls: Cell<usize>,
            first: &'static str,
            second: &'static str,
        }

        impl Serialize for ChangedLength {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let call = self.calls.replace(self.calls.get() + 1);
                serializer.serialize_str(if call == 0 { self.first } else { self.second })
            }
        }

        #[test]
        fn changed_second_pass_lengths_are_rejected_for_vec_and_line() {
            for (first, second) in [("longer first pass", "x"), ("x", "longer second pass")] {
                let changed_vec = ChangedLength {
                    calls: Cell::new(0),
                    first,
                    second,
                };
                assert_eq!(
                    to_vec(&changed_vec).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(changed_vec.calls.get(), 2);

                let changed_line = ChangedLength {
                    calls: Cell::new(0),
                    first,
                    second,
                };
                assert_eq!(
                    to_line(&changed_line).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(changed_line.calls.get(), 2);

                let changed_lines = ChangedLength {
                    calls: Cell::new(0),
                    first,
                    second,
                };
                assert_eq!(
                    to_lines(&changed_lines, &"ok").unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(changed_lines.calls.get(), 2);
            }
        }

        #[test]
        fn to_vec_to_line_and_to_lines_allocate_exact_capacity() {
            let req = crate::Request::RecoverySetup {
                user: "alice".into(),
                passphrase: crate::SecretBytes::new(b"synthetic recovery passphrase".to_vec()),
            };
            let raw = to_vec(&req).unwrap();
            assert_eq!(raw.capacity(), raw.len());
            assert_eq!(raw.as_slice(), serde_json::to_vec(&req).unwrap().as_slice());

            let line = to_line(&req).unwrap();
            assert_eq!(line.capacity(), line.len());
            assert_eq!(line.last(), Some(&b'\n'));
            assert_eq!(&line[..line.len() - 1], raw.as_slice());

            let prelude = crate::Response::BrightnessBoost { active: false };
            let reply = crate::Response::Ok("done".into());
            let both = to_lines(&prelude, &reply).unwrap();
            assert_eq!(both.capacity(), both.len());
            let mut expected = to_line(&prelude).unwrap().to_vec();
            expected.extend_from_slice(&to_line(&reply).unwrap());
            assert_eq!(both.as_slice(), expected.as_slice());
        }
    }
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        // Lock the secret's pages against swap / core dumps for its lifetime
        // (defence-in-depth atop the zeroize-on-drop below).
        memlock::lock_slice(&bytes);
        SecretBytes(bytes)
    }
    /// Borrow the raw bytes. Callers must not copy them into a non-zeroizing buffer.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBytes([{} bytes redacted])", self.0.len())
    }
}

/// Wipes an `i16` slice in memory via [`zeroize::Zeroize`].
pub fn zeroize_i16_slice(buf: &mut [i16]) {
    buf.zeroize();
}

/// The fixed-size KDE wallet salt carried by authorized callers.
///
/// The wrapper makes the 56-byte wire invariant part of deserialization, so a
/// malformed or mixed-version client is rejected before daemon dispatch. Its
/// debug representation never includes salt bytes.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct WalletSalt(SecretBytes);

impl WalletSalt {
    /// Construct a wallet salt only when it has KDE's exact wire length.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() == kwallet_wire::SALT_LEN).then(|| Self(SecretBytes::new(bytes)))
    }

    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl<'de> Deserialize<'de> for WalletSalt {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let bytes = SecretBytes::deserialize(d)?;
        if bytes.len() != kwallet_wire::SALT_LEN {
            return Err(serde::de::Error::invalid_length(
                bytes.len(),
                &"exactly 56 wallet-salt bytes",
            ));
        }
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for WalletSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WalletSalt([{} bytes redacted])", self.0.len())
    }
}

/// Where the irlume packages install onnxruntime: Fedora/Copr first, then the
/// Debian/Ubuntu universal .deb and PPA layout (packaging/README.md records
/// both). Their systemd drop-in hands `ORT_DYLIB_PATH` to the DAEMON only, so
/// anything running as a bare CLI has to probe these paths itself.
///
/// Shared rather than restated: `irlume deps` kept its own shorter list that
/// had neither packaged path, so with the daemon stopped it told users to
/// install onnxruntime on machines where the package had already installed it,
/// at exactly the moment they were debugging a failed login.
pub const PACKAGED_ORT_PATHS: &[&str] = &[
    "/usr/share/irlume/onnxruntime/lib/libonnxruntime.so",
    "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
];

/// The `lockout` part of a `TpmReadiness` reply from a daemon that predates it.
fn lockout_not_reported() -> std::result::Result<tpm_readiness::TpmLockout, String> {
    Err("this irlumed predates the TPM lockout report".to_owned())
}

/// The `da_exempt_key` part of a `TpmReadiness` reply from a daemon that
/// predates it.
fn da_exempt_key_not_reported() -> std::result::Result<tpm_readiness::DaExemptKey, String> {
    Err(tpm_readiness::DA_EXEMPT_KEY_NOT_REPORTED.to_owned())
}

/// The `storage_keys` part of a `TpmReadiness` reply from a daemon that
/// predates it.
fn storage_keys_not_reported() -> std::result::Result<Vec<tpm_readiness::StorageKeyEntry>, String> {
    Err(tpm_readiness::STORAGE_KEYS_NOT_REPORTED.to_owned())
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Per-user enrolled templates + TPM-sealed release secrets.
pub const STATE_DIR: &str = "/var/lib/irlume";

/// The effective state directory, honoring the `IRLUME_STATE_DIR` sandbox
/// override that tests and the model tooling set. Prefer this over the bare
/// `STATE_DIR` constant whenever you resolve a real path, so one override moves
/// every consumer together.
pub fn state_dir() -> std::path::PathBuf {
    state_dir_from_override(std::env::var_os("IRLUME_STATE_DIR").as_deref())
}

/// Resolve the state directory from an explicitly observed environment value.
///
/// Use [`state_dir`] for this process. An observer of another process passes
/// that process's `IRLUME_STATE_DIR` value here, with `None` meaning observed
/// absence, not failed observation. This never reads the caller's environment.
#[must_use]
pub fn state_dir_from_override(value: Option<&std::ffi::OsStr>) -> std::path::PathBuf {
    value
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(STATE_DIR))
}

/// This boot's ID: `/proc/sys/kernel/random/boot_id`, a UUID the kernel
/// "generated the first time this is retrieved, and unvarying after that"
/// (Documentation/admin-guide/sysctl/kernel.rst), so it changes with every
/// boot. `None` when it cannot be read or is not shaped like a UUID.
pub fn boot_id() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = text.trim();
    is_boot_id(id).then(|| id.to_owned())
}

/// Whether `id` has the kernel's boot ID shape: 36 characters, hex digits
/// with hyphens at 8, 13, 18 and 23.
fn is_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Hex sha256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A model's weights together with the sha256 of THOSE weights.
///
/// Whoever checks a model against a manifest or a catalog pin, and whoever
/// loads it, both need the digest, and hashing a 260MB recognizer twice per
/// start cost measurable time for nothing (#346). Carrying the pair in one
/// value removes the second pass, and it removes the failure mode that would
/// have come with passing a loose digest alongside loose bytes: the constructor
/// is the only way in and it takes the digest from the buffer it stores, so the
/// two cannot be from different artifacts. The invariant is pinned by
/// `the_digest_always_belongs_to_the_bytes_it_was_built_from` rather than by a
/// doctest: the sanitizer lane builds with an explicit target and no
/// instrumented std, so a doctest there fails to link while a unit test runs
/// in every lane.
pub struct HashedModel {
    bytes: Vec<u8>,
    sha256: String,
}

impl HashedModel {
    /// Hash `bytes` once and keep both halves.
    pub fn new(bytes: Vec<u8>) -> Self {
        let sha256 = sha256_hex(&bytes);
        Self { bytes, sha256 }
    }

    /// Hex sha256 of [`Self::bytes`].
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The weights themselves.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the artifact and transfer its allocation to an owning loader.
    /// The digest is discarded so later mutations cannot leave a stale pair.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Make every directory above `dir` durable, so the names leading to it survive
/// a power loss.
///
/// Shallowest first, because a directory's entry lives in its parent: syncing
/// `/var/lib/irlume` makes `login-transactions` findable, and does nothing for
/// `irlume` itself, whose entry is in `/var/lib`. A record fsynced into a
/// directory whose name did not survive is not a record.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn fsync_ancestors(dir: &std::path::Path) -> std::result::Result<(), String> {
    for parent in ancestor_chain(dir) {
        fsync_dir(&parent)?;
    }
    Ok(())
}

/// The directories to sync above `dir`, shallowest first.
///
/// Separated out because the interesting case cannot be observed from outside:
/// whether an `fsync` happened is not visible in the filesystem afterwards, so
/// the list is what a test can actually assert on.
pub fn ancestor_chain(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut chain: Vec<std::path::PathBuf> = dir
        .ancestors()
        .skip(1) // `dir` itself is synced by the atomic write that fills it
        .map(|p| {
            // A relative path's last ancestor is "", which opens nothing. The
            // directory a relative path is anchored in is the working
            // directory, and that is where the entry actually lives. Filtering
            // the empty one out instead left `IRLUME_STATE_DIR=state` syncing
            // `state` while nothing synced the `state` entry itself.
            if p.as_os_str().is_empty() {
                std::path::PathBuf::from(".")
            } else {
                p.to_path_buf()
            }
        })
        .collect();
    chain.reverse();
    chain
}

/// Make a directory's own contents durable, so entries created in it survive a
/// power loss.
///
/// `fsync(2)` is explicit that syncing a file does not necessarily persist the
/// directory entry naming it; the directory has to be synced too. Opening a
/// directory read-only and syncing that descriptor is the way to do it.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn fsync_dir(dir: &std::path::Path) -> std::result::Result<(), String> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("fsync {}: {e}", dir.display()))
}

/// Create `dir` and any missing parent directories, then `fsync` every ancestor
/// directory above `dir` (shallowest first) so each newly created directory
/// entry survives power loss.
///
/// Unconditionally syncs the ancestor chain even when `dir` already exists,
/// recovering durability after an earlier interrupted creation.
///
/// # Errors
/// Returns any I/O error from creating `dir` or syncing an ancestor directory.
pub fn create_dir_all_durable(dir: &std::path::Path) -> std::io::Result<()> {
    create_dir_all_durable_inner(dir, None)
}

/// Create `dir` and any missing parent directories with Unix creation `mode`,
/// then `fsync` every ancestor directory above `dir` (shallowest first).
///
/// # Errors
/// Returns any I/O error from creating `dir` or syncing an ancestor directory.
pub fn create_dir_all_durable_mode(dir: &std::path::Path, mode: u32) -> std::io::Result<()> {
    create_dir_all_durable_inner(dir, Some(mode))
}

fn create_dir_all_durable_inner(dir: &std::path::Path, mode: Option<u32>) -> std::io::Result<()> {
    let target = if dir.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            if let Some(m) = mode {
                builder.mode(m);
            }
            builder.create(dir)?;
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            std::fs::create_dir_all(dir)?;
        }
        dir
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Verify `target` itself is a real non-symlink directory without
        // requiring read permission on `target` (which may be mode 0300 during
        // VisibleNotDurable tests; `target` itself is synced by the subsequent
        // atomic write that populates it).
        let _target_dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(target)?;
        for parent in ancestor_chain(target) {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(&parent)
                .and_then(|d| d.sync_all())?;
        }
    }
    #[cfg(not(unix))]
    {
        for parent in ancestor_chain(target) {
            std::fs::File::open(&parent).and_then(|d| d.sync_all())?;
        }
    }
    Ok(())
}

/// Set `path`'s permission bits, naming the path when it fails.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn restrict(path: &std::path::Path, mode: u32) -> std::result::Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

fn parent_dir(path: &std::path::Path) -> &std::path::Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
}

/// Remove `path` and make its absence durable.
///
/// The counterpart to [`write_0600_atomic`] for a record whose whole meaning is
/// "there is unfinished business here": an unlink still sitting in the page
/// cache when the machine loses power brings the record back, and a record that
/// comes back is acted on again. Already-gone is success, because the caller's
/// postcondition is that nothing is there.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn remove_durable(path: &std::path::Path) -> std::result::Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("remove {}: {e}", path.display())),
    }
    let dir = parent_dir(path);
    fsync_dir(dir)
}

/// Create or truncate `path` with mode 0600 and write `bytes`, then fsync.
///
/// Mode-on-open (not write-then-chmod) so a secret-bearing file is never
/// briefly readable under a lax umask. If the file pre-existed at a wider
/// mode, open keeps its permissions, so the mode is re-asserted after the
/// write. `sync_all` makes the bytes durable before any caller renames the
/// file over a live one. Non-unix builds fall back to a plain write.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn write_0600(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    std::fs::write(path, bytes)
}

/// Like [`write_0600`] but ATOMIC: write a unique 0600 temp file in the same
/// directory, fsync it, rename it over `path`, then fsync the directory. A
/// crash, ENOSPC, or kill mid-write leaves the PRE-EXISTING file byte-for-byte
/// intact instead of a truncated/half-written one. Use this for anything a
/// failed rewrite must never corrupt: a TPM-sealed keyring password or template
/// key whose loss would drop face auth to the password until a re-seal or
/// re-enroll. The rename replaces the target in one step, so a reader (the
/// greeter unseal) sees either the whole old file or the whole new one, never a
/// torn write. Temp and target must share a directory so the rename stays within
/// one filesystem (where rename is atomic).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn write_0600_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_mode(path, bytes, 0o600)
}

/// Like [`write_0600_atomic`], reporting whether the content became visible
/// when the directory durability step failed. `Err` means nothing was published.
///
/// # Errors
/// Returns an I/O error if staging, syncing, or renaming the temporary file fails.
pub fn write_0600_atomic_reporting(
    path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<AtomicWrite> {
    write_atomic_reporting(path, bytes, 0o600)
}

/// [`write_0600_atomic`] at a caller-chosen mode.
///
/// Exists because not everything that needs the atomic, fsynced write is secret.
/// `ir_emitter.conf` names a camera and a control number; it needed durability,
/// not privacy.
///
/// `mode` is a CEILING, not a guarantee: the kernel applies the process umask to
/// a newly created file, so the result is `mode & !umask`. `irlumed.service`
/// sets `UMask=0027`, which turns a requested 0644 into 0640 — and that is
/// deliberately left alone, because `std::fs::write` behaved identically
/// (`0666 & !umask` is also 0640 there) and forcing the requested bits would
/// WIDEN permissions on machines already running. The 0600 callers are
/// unaffected: a umask can only remove bits, and every ordinary umask removes
/// none of those.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn write_atomic_mode(path: &std::path::Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    match write_atomic_reporting(path, bytes, mode)? {
        AtomicWrite::Durable => Ok(()),
        AtomicWrite::VisibleNotDurable(e) => Err(e),
    }
}

/// [`write_atomic_mode`] that keeps the mode of an EXISTING file and only uses
/// `default_mode` when creating one.
///
/// For rewrite-in-place surfaces whose current mode is the deployed truth: a
/// PAM stack a distro shipped 0600 must not come back 0644 because our edit
/// replaced the file (2026-08-29 audit; `write_pam_edit` used to force 0644).
/// The umask ceiling note of [`write_atomic_mode`] applies, so the replacement
/// can only come out EQUAL OR TIGHTER than the mode being preserved, never
/// wider.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn write_atomic_preserving(
    path: &std::path::Path,
    bytes: &[u8],
    default_mode: u32,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(default_mode);
        write_atomic_mode(path, bytes, mode)
    }
    #[cfg(not(unix))]
    write_atomic_mode(path, bytes, default_mode)
}

/// How far an atomic write got.
///
/// "It returned an error" and "nothing became visible" are not the same thing,
/// and three separate defects on #183 came from treating them as one. The rename
/// publishes the new content immediately and atomically; the fsyncs that make it
/// survive a power loss come afterwards, and a failure there leaves the new
/// content exactly where it was put.
#[derive(Debug)]
pub enum AtomicWrite {
    /// Written, published, and both the file and its directory made durable.
    Durable,
    /// The rename landed, so the new content IS what a reader sees, but a later
    /// fsync failed and it may not survive a power loss. A caller that must know
    /// what is visible now has to treat this as published.
    ///
    /// Covered on a real file system by
    /// `a_write_into_a_directory_without_read_permission_is_visible_not_durable`:
    /// in a directory at mode 0300 (write and search, no read) the temp file is
    /// created, synced and renamed in, and then the `open(2)` of the directory
    /// for its sync fails with EACCES, so this arm is reached after a real
    /// rename, with the new content readable under the target name. That test
    /// fails where read permission does not bind (root, CAP_DAC_OVERRIDE,
    /// CAP_DAC_READ_SEARCH). NOT COVERED: a directory `fsync(2)` that runs and
    /// fails, such as an I/O error from the device, which needs filesystem
    /// fault injection; whether that `fsync(2)` runs at all, since a writer
    /// that opens the directory and then skips the sync, or ignores its
    /// result, still passes that test; and what survives a power loss after
    /// either failure.
    VisibleNotDurable(std::io::Error),
}

/// [`write_atomic_mode`], reporting whether the content became visible when the
/// durability step failed. `Err` means nothing was published.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn write_atomic_reporting(
    path: &std::path::Path,
    bytes: &[u8],
    mode: u32,
) -> std::io::Result<AtomicWrite> {
    write_atomic_reporting_if(path, bytes, mode, || Ok(()))
}

/// Stage the file as in [`write_atomic_reporting`], then check admission before rename.
///
/// # Errors
/// A refused write or staging error leaves the destination untouched.
pub fn write_atomic_reporting_if(
    path: &std::path::Path,
    bytes: &[u8],
    mode: u32,
    admit: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<AtomicWrite> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = parent_dir(path);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("irlume");
        // Unique per call: pid plus a process-monotonic counter (no time
        // dependency). create_new below never adopts a stale or planted temp, so
        // the inode is always freshly ours at 0600.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
        // create_new + mode(0o600): the mode is set at CREATION, before the fsync,
        // so sync_all captures the final permissions; no post-fsync metadata
        // change. On the rare stale-temp collision (a crashed prior writer reusing
        // this pid+seq), drop it and retry once.
        let open_tmp = || {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp)
        };
        let mut f = match open_tmp() {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&tmp)?;
                open_tmp()?
            }
            other => other?,
        };
        let staged = f.write_all(bytes).and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = staged
            .and_then(|()| admit())
            .and_then(|()| std::fs::rename(&tmp, path))
        {
            let _ = std::fs::remove_file(&tmp); // don't leave a stray temp behind
            return Err(e);
        }
        // fsync the directory so the rename (the directory entry that makes the
        // new bytes visible under `path`) is itself durable across a power loss.
        // The rename has ALREADY happened, so a failure here does not un-publish
        // anything: the new content is what a reader sees, it simply might not
        // survive a power loss. Reported as such rather than as a plain error,
        // because a caller that then behaves as though nothing was written is
        // exactly how a half-published file goes unnoticed.
        match std::fs::File::open(dir).and_then(|d| d.sync_all()) {
            Ok(()) => Ok(AtomicWrite::Durable),
            Err(e) => Ok(AtomicWrite::VisibleNotDurable(e)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        admit()?;
        std::fs::write(path, bytes)?;
        Ok(AtomicWrite::Durable)
    }
}

/// How a privileged face request claims explicit user intent was collected.
/// The daemon still validates the service class and peer credentials; this is
/// an assertion, not cryptographic proof of physical input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentAttestation {
    /// A root PAM client reports collecting the conventional confirmation.
    PamConversation,
    /// A root PAM client reports that this machine's policy waives the
    /// confirmation (`privileged_face_consent=0`). Never trusted on its own:
    /// the daemon re-reads the same policy before honouring it, so a client
    /// cannot waive a confirmation the machine still requires.
    PolicyWaived,
}

/// Public progress contains counts and a profile label, never biometric scores.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EnrollmentEvent {
    Started,
    Progress {
        captured: usize,
        target: usize,
    },
    Merge {
        profile: String,
        remaining: usize,
    },
    /// Optional display-only position from an opt-in enrollment connection.
    Framing {
        #[serde(default, deserialize_with = "deserialize_framing_position")]
        position: Option<FramingPosition>,
        sampled_mono_ms: u64,
    },
}

/// The sole continuation accepted on an enrollment session's own socket.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentDecision {
    pub accept: bool,
}

/// Control an accepted framing connection. Reports are never generated ahead
/// of demand. Finish waits for camera release; disconnect cancels instead.
#[derive(Debug, Serialize, Deserialize)]
pub enum PositionSessionControl {
    Sample,
    Finish,
}

/// Hard protocol bounds for one interactive framing operation.
pub const POSITION_SESSION_SECONDS: u64 = 60;
/// Bounds an untrusted peer independently of the elapsed-time limit.
pub const POSITION_SESSION_MAX_SAMPLES: usize = 256;

macro_rules! backend_profile_operations {
    ($($op:ident { $($field:ident: $ty:ty),* $(,)? }),* $(,)?) => {
        /// The closed set of requests that may mutate a selected face store.
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub enum BackendProfileMutation {
            $($op { user: String, $($field: $ty),* }),*
        }

        impl BackendProfileMutation {
            /// The account named by the operation.
            #[must_use]
            pub fn user(&self) -> &str {
                match self {
                    $(Self::$op { user, .. } => user),*
                }
            }

            /// Project the operation onto its existing posture and worker handler.
            /// This does not authorize executing it without its generation.
            #[must_use]
            pub fn into_legacy_operation(self) -> Request {
                match self {
                    $(Self::$op { user, $($field),* } => Request::$op { user, $($field),* }),*
                }
            }
        }

        impl Request {
            /// Whether this is one of the historical face-store mutations.
            #[must_use]
            pub fn is_legacy_profile_mutation(&self) -> bool {
                matches!(self, $(Self::$op { .. })|*)
            }

            /// The account of a historical, unguarded enrollment mutation.
            #[must_use]
            pub fn legacy_profile_mutation_user(&self) -> Option<&str> {
                match self {
                    $(Self::$op { user, .. } => Some(user),)*
                    _ => None,
                }
            }

            /// Attach the generation from the same listing as the profile
            /// choice. Requests outside the closed set are left unchanged.
            #[must_use]
            pub fn bind_profile_generation(self, generation: [u8; 16]) -> Self {
                let mutation = match self {
                    $(Self::$op { user, $($field),* } => BackendProfileMutation::$op { user, $($field),* },)*
                    other => return other,
                };
                Self::BackendProfileMutation { generation, mutation }
            }
        }
    };
}

backend_profile_operations! {
    Enroll { profile: Option<String>, scans: Option<usize>, reset: bool },
    EnrollOn { profile: Option<String>, scans: Option<usize>, reset: bool, pair: Box<live_camera::EnrollmentCameraChoice> },
    EnrollSplitOn { profile: Option<String>, scans: Option<usize>, reset: bool, pair: Box<split_wire::SplitEnrollmentCameraChoice> },
    EnrollmentSession { profile: Option<String>, scans: usize, improve: bool, viewfinder: bool },
    AddScan { profile: String, scans: Option<usize>, report_enrollment: bool },
    RefreshScan { profile: String, scans: Option<usize>, report_enrollment: bool },
    AddCameraGroup { profile: Option<String>, scans: Option<usize> },
    AddCameraGroupOn { profile: Option<String>, scans: Option<usize>, pair: Box<live_camera::EnrollmentCameraChoice> },
    AddSplitCameraGroupOn { profile: Option<String>, scans: Option<usize>, pair: Box<split_wire::SplitEnrollmentCameraChoice> },
    RemoveCameraGroup { group: String },
    DeleteProfile { profile: String },
    DeleteScan { profile: String, scan: String },
    ForgetRecognizer { space: String },
    RenameProfile { profile: String, new_name: String },
    RenameScan { profile: String, scan: String, new_name: String },
    SetRequireEyesOpen { on: bool },
    RecoverySetup { passphrase: SecretBytes },
    RecoveryRestore { passphrase: SecretBytes },
    RecoveryForget {},
}

/// Request from an untrusted client to the privileged daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// Any local peer, on the passive status endpoint only. Older daemons
    /// answer `Error("bad request")` on the main socket.
    BackendStatus,
    /// Root or target account, with the original operation's OS approval.
    /// An older daemon answers `Error("bad request")`; do not retry unguarded.
    BackendProfileMutation {
        generation: [u8; 16],
        mutation: BackendProfileMutation,
    },
    /// Explicitly remove both face stores, for root or the target account,
    /// with the same OS approval as whole-profile removal. An older daemon
    /// answers `Error("bad request")`; do not try a narrower deletion.
    DeleteAllFaceData { user: String },
    /// Attempt to authenticate `user` from a live capture. The default,
    /// unprivileged operation. `service` is the PAM service name (e.g. `sudo`,
    /// `kde-fingerprint`) for tier×operation-class gating; on an RGB-only
    /// (convenience) device only a screen-unlock service is honoured. `None`
    /// from older callers (treated as unrestricted on IR hardware).
    Authenticate {
        /// Allow advisory progress only for verification without a PAM service
        /// or intent assertion. Older daemons ignore this opt-in.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        guidance: bool,
        /// Allow multi-hint detailed coaching transitions when `guidance` is
        /// also true. Older daemons ignore this field and emit coarse guidance.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        extended_guidance: bool,
        /// Opt in to typed hardware errors. Omitted/false preserves legacy
        /// Error replies; older daemons ignore this additional request field.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        structured_errors: bool,
        /// Opt in to nonterminal advisory display brightness boost frames
        /// (`Response::BrightnessBoost { active }`) during dark RGB retries.
        /// Omitted/false guarantees legacy clients never receive
        /// `Response::BrightnessBoost`; older daemons ignore this field.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        brightness_boost_opt_in: bool,
        user: String,
        #[serde(default)]
        service: Option<String>,
        /// Root PAM's assertion that it collected conventional confirmation.
        /// The daemon rejects it from untrusted peers and irrelevant services.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent_confirmation: Option<IntentAttestation>,
    },
    /// Self-test face verification against `user`, matching the active camera's
    /// hardware tier (ADR-0046). Never called by PAM and never releases
    /// credentials. Privilege: root or `user` themselves, with an active local
    /// seat required for non-root peers. Older daemons answer
    /// `Error("bad request")`.
    VerifyTest {
        /// Allow advisory progress during verification. Older daemons reject
        /// `VerifyTest` with `Error("bad request")`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        guidance: bool,
        /// Allow multi-hint detailed coaching transitions when `guidance` is
        /// also true. Older daemons ignore this field and emit coarse guidance.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        extended_guidance: bool,
        /// Opt in to typed hardware and posture errors.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        structured_errors: bool,
        user: String,
    },
    /// Enrol a (possibly named) profile for `user`. PRIVILEGED: the daemon must
    /// verify via SO_PEERCRED that the caller is root or `user` themselves.
    /// `reset` (default false) replaces profiles and the camera binding only
    /// after successful capture, preserving the template key and recovery setup.
    Enroll {
        user: String,
        profile: Option<String>,
        scans: Option<usize>,
        #[serde(default)]
        reset: bool,
    },
    /// Enroll on one displayed ordinary pair for this operation only (ADR-0029 §3).
    /// Root or target account, with the same OS approval as Enroll. An older
    /// daemon answers Error("bad request"); never retry on a different camera.
    EnrollOn {
        user: String,
        profile: Option<String>,
        scans: Option<usize>,
        #[serde(default)]
        reset: bool,
        pair: Box<live_camera::EnrollmentCameraChoice>,
    },
    /// Enroll or reset on this operation's displayed administrator-authorized
    /// split pair. Root or target account, with the same OS approval as Enroll.
    /// An older daemon answers Error("bad request"); no ordinary fallback or
    /// saved camera-selection write. Split trust activation remains disabled.
    EnrollSplitOn {
        user: String,
        profile: Option<String>,
        scans: Option<usize>,
        #[serde(default)]
        reset: bool,
        pair: Box<split_wire::SplitEnrollmentCameraChoice>,
    },
    /// One authorized guided operation. Only this opt-in request receives
    /// streamed enrollment events and can answer a merge on the same socket.
    EnrollmentSession {
        user: String,
        profile: Option<String>,
        scans: usize,
        improve: bool,
        /// Ask for bounded capture framing feedback after authorization.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        viewfinder: bool,
    },
    /// 1:N identify ("who is this?"): one live capture, no claimed identity.
    /// Unprivileged (no credential release), but NOT unscoped: a root peer is
    /// matched against every enrolled user, and a non-root peer only against its
    /// own account. The CLI help has always said so; this wire doc did not, and
    /// it is the contract the machine surface keys off. Root's search spans
    /// accounts and is therefore filed in no account's attempt record; a
    /// client that shows one account's recognition test sends
    /// [`Request::IdentifyFor`] instead.
    Identify,
    /// Switch the active RGB+IR camera pair, persisting it (cameras.conf) so it
    /// survives a daemon restart. ROOT ONLY: it writes a system-wide setting
    /// under /etc/irlume, which is not an arbitrary peer's to change. (This said
    /// "root or self", which never matched the dispatch gate.)
    SetCameras { rgb: String, ir: String },
    /// Apply a camera choice only while its observed device generation exists.
    SetCamerasIfCurrent {
        rgb: String,
        ir: String,
        expected: live_camera::CameraSelection,
    },
    /// Add scans to an existing profile ("improve recognition"). PRIVILEGED.
    /// Add scans to an existing profile, in the recognizer space the daemon
    /// has loaded. Also how a profile gains a second recognizer's templates
    /// without re-enrolling as a new person (#288).
    AddScan {
        user: String,
        profile: String,
        /// How many scans to capture. Absent (an older CLI) means one, the
        /// behaviour this request always had.
        #[serde(default)]
        scans: Option<usize>,
        /// Ask for a full [`Response::Enrolled`] (with the per-recognizer
        /// room and the ambient-lit count, #312) instead of the legacy
        /// `Response::Ok` prose. Absent (an older CLI) keeps the legacy
        /// reply, so nothing already parsing the Ok string breaks.
        #[serde(default)]
        report_enrollment: bool,
    },
    /// Refresh scans on a full primary profile with generational pruning
    /// (ADR-0005 amendment 2026-12-19). PRIVILEGED (root or the target account,
    /// active seat, and PolicyKit enrollment approval). An older daemon answers
    /// `Error("bad request")`, leaving `AddScan` wire-identical for older peers.
    RefreshScan {
        user: String,
        profile: String,
        /// Maximum scans to capture before generational clamping. Absent means
        /// one scan.
        #[serde(default)]
        scans: Option<usize>,
        /// Ask for a full [`Response::Enrolled`] instead of legacy `Response::Ok`
        /// prose.
        #[serde(default)]
        report_enrollment: bool,
    },
    /// Enroll the CURRENT camera pair as a secondary camera group
    /// (ADR-0024 §4): an attended, credential-management-authorized
    /// addition - the new camera never authorizes its own addition. The
    /// captured face must match the named primary profile. PRIVILEGED and
    /// PolicyKit-approved like every enrollment addition.
    AddCameraGroup {
        user: String,
        /// The primary profile the captured scans belong to. `None` uses
        /// the enrollment's only profile; an ambiguous set must name one.
        profile: Option<String>,
        /// Capture target for the new group. Absent (an older CLI) means
        /// DEFAULT_ENROLL_SCANS, the add-camera target (ADR-0024 §3).
        #[serde(default)]
        scans: Option<usize>,
    },
    /// Add a camera group using this operation's displayed ordinary pair.
    /// Root or target account, with credential-management OS approval. An older
    /// daemon refuses this new variant; no fallback or saved selection write.
    AddCameraGroupOn {
        user: String,
        profile: Option<String>,
        scans: Option<usize>,
        pair: Box<live_camera::EnrollmentCameraChoice>,
    },
    /// Add a group on this operation's displayed administrator-authorized split
    /// pair. Root or target account, with credential-management OS approval.
    /// An older daemon answers Error("bad request"); no saved-selection write or
    /// ordinary fallback. Split trust activation remains disabled.
    AddSplitCameraGroupOn {
        user: String,
        profile: Option<String>,
        scans: Option<usize>,
        pair: Box<split_wire::SplitEnrollmentCameraChoice>,
    },
    /// Remove one secondary camera group (ADR-0024 §4.2): its binding,
    /// scans, and derived state go together under the same
    /// credential-management authorization; in-flight authentication on
    /// the group refuses at its grant boundary. PRIVILEGED.
    RemoveCameraGroup {
        user: String,
        /// The immutable group id (as reported when it was enrolled), or
        /// the opaque group id a handle-correlating client was given.
        group: String,
    },
    /// List enrolled profiles + their scans for `user`.
    ListProfiles {
        user: String,
        /// Opt in to [`Response::OperationError`] instead of
        /// [`Response::Error`].
        ///
        /// This exists because the socket has to survive a package upgrade in
        /// both directions: the old daemon keeps running until it restarts, so
        /// a new client can meet an old daemon and vice versa. An unknown
        /// response variant fails to deserialize outright, so the daemon must
        /// never send a typed error to a client that did not ask for one. An
        /// old client omits this field, serde defaults it to false, and the
        /// daemon answers exactly as before. A new client meeting an old daemon
        /// is equally safe: serde ignores the unknown field and the old daemon
        /// replies with the prose `Error` the new client still handles.
        #[serde(default)]
        structured_errors: bool,
        /// The client correlates camera roles by the daemon's pair handles
        /// (ADR-0030 §4) and does not need binding identities: a non-root
        /// peer that sets this receives `vid:pid` binding sides and an
        /// opaque group id in place of the store's identity-derived one
        /// (which [`Request::RemoveCameraGroup`] accepts). A client that
        /// omits it — one that predates handles and matches roles on the
        /// identities itself — keeps receiving exactly what it did, so its
        /// labels do not silently change meaning across the upgrade. Same
        /// compatibility shape as `structured_errors`.
        #[serde(default)]
        handles: bool,
        /// Attach the generation to the exact set of choices in this reply.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        report_backend_generation: bool,
    },
    /// Delete a whole profile (and its scans). PRIVILEGED, same rule as Enroll.
    DeleteProfile { user: String, profile: String },
    /// Delete one scan from a profile. PRIVILEGED.
    DeleteScan {
        user: String,
        profile: String,
        scan: String,
    },
    /// Remove every scan `user` holds in one recognizer's embedding space,
    /// plus the calibrations fitted from them (#288). PRIVILEGED, same rule
    /// as DeleteProfile.
    ///
    /// `models disable` deletes a recognizer's weights and deliberately keeps
    /// its templates, so that re-enabling it later needs no re-enrollment.
    /// This request is the deliberate counterpart for when the operator wants
    /// that biometric material gone. `space` is the embedding-space tag
    /// (`embed:<sha256>` of the recognizer weights); the CLI resolves a
    /// catalog name to it. A profile left with no scans is deleted with them:
    /// an empty profile can never match, and `DeleteScan` upholds the same
    /// never-orphaned rule.
    ForgetRecognizer { user: String, space: String },
    /// Rename a profile. PRIVILEGED.
    RenameProfile {
        user: String,
        profile: String,
        new_name: String,
    },
    /// Rename a scan within a profile. PRIVILEGED.
    RenameScan {
        user: String,
        profile: String,
        scan: String,
        new_name: String,
    },
    /// Retired eyes-open policy. Kept parseable for one release; OFF performs
    /// legacy cleanup and ON returns a retired error. PRIVILEGED.
    SetRequireEyesOpen { user: String, on: bool },
    /// Retired eye-closure calibration capture tombstone. Kept parseable for
    /// one release and returns a retired error. PRIVILEGED.
    CaptureEarMedian { user: String },
    /// Retired eye-closure calibration storage tombstone. Kept parseable for
    /// one release and returns a retired error. PRIVILEGED.
    SetClosureCalibration {
        user: String,
        ear_open: f32,
        ear_closed: f32,
    },
    /// Configure the IR emitter from what the camera's USB descriptor documents: find
    /// and persist the UVC control that lights the 850nm illuminator, using IR
    /// brightness to detect success. `dry_run` only enumerates XU controls.
    SetupIrEmitter { dry_run: bool },
    /// Measure whether this camera can stream RGB and IR at once without losing
    /// signal, and persist context-bound v2 qualification authority so
    /// authentication picks the right mode. Fires the camera. PRIVILEGED.
    TuneCaptureMode {
        #[serde(default)]
        rounds: Option<usize>,
        /// Where the daemon should write the ADR-0023 measurement-record
        /// evidence artifact (JSON array, one record per completed arm).
        /// Root-only command; the file is created with 0600. Evidence only:
        /// writing it changes no capture behavior.
        #[serde(default)]
        emit_record_path: Option<String>,
    },
    /// Resolve the daemon's active capture schedule from the exact camera pair
    /// it owns, including process-local safety degradation. CAMERA-CLASS.
    CaptureModeStatus,
    /// Camera-free sensor policy; a user explicitly requests enrollment preflight.
    FaceSensorStatus { user: Option<String> },
    /// The account's retained face-attempt record (ADR-0030 §5): the latest
    /// attempt of each kind and the last few per camera, non-biometric.
    /// Root or the account itself; answered from the daemon's state
    /// directory without touching the engine or a camera.
    LastAttempts { user: String },
    /// 1:N identify against one account's enrollment only (ADR-0030 §2):
    /// the account-scoped recognition test a client (the TUI's Faces page)
    /// runs for the one account it shows. Root or
    /// the account itself, checked before the request is queued, so no
    /// local user can run recognition against another account, learn its
    /// result or touch its record. Never a grant; answered with
    /// [`Response::Identified`] and filed as an `identify` attempt in that
    /// account's record (for root as well). A daemon that predates it
    /// answers `Error("bad request")`.
    IdentifyFor { user: String },
    /// Camera-free, non-secret machine preferences as observed by the daemon.
    PreferencesStatus,
    /// Camera-free, non-secret machine settings snapshot covering the typed
    /// settings registry (saved values, daemon env overrides, and effective
    /// values). Any local peer may query; no secrets, biometric data, or host
    /// paths are returned. An older daemon answers `Response::Error("bad request")`.
    SettingsStatus,
    /// Liveness/alignment self-test (no auth side effects). See PAD self-testing.
    SelfTest { kind: SelfTestKind },
    /// Enumerate the Hello camera pairs for the picker. CAMERA-CLASS: it
    /// opens every video node to classify it, so it must be serialized
    /// against captures by the arbiter like any other camera work. Clients
    /// must NOT enumerate for themselves; a second opener racing the
    /// daemon's stream is EBUSY on strict UVC modules (#187).
    ListCameras,
    /// Machine-readable delivered-rate diagnostics for the configured camera
    /// pair (issue #462). CAMERA-CLASS: runs the normal gated capture session
    /// per present role and reports the measured evidence; a below-floor stream
    /// is returned as a measured `fail`, never degraded to English.
    CameraDiagnostics,
    /// Parameterized delivered-rate diagnostics for the configured camera pair
    /// (concurrent streaming, explicit decodable RGB format override, or
    /// multi-format comparison). Same privilege posture as
    /// [`Request::CameraDiagnostics`] (`AnyPeer` at the active seat for
    /// non-root callers); an older daemon answers `Response::Error("bad request")`.
    CameraDiagnosticsWithOptions(CameraDiagnosticsOptions),
    /// Read the daemon's bounded, structurally share-safe diagnostic snapshot.
    SupportSnapshot { since_ms: u64 },
    /// Copy current daemon worker metadata and passive camera inventory.
    LiveStatus,
    /// Explicit root-only bounded camera probe for a support report.
    SupportProbe { since_ms: u64 },
    /// Root-only subscription to one bounded daemon-authored diagnostic trace.
    TraceSubscribe {
        duration_ms: u64,
        /// Omission selects legacy trace schema 1. Unsupported explicit
        /// versions are refused by the daemon before subscription.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_schema: Option<u32>,
    },
    /// Liveness/health ping.
    Ping,
    /// Daemon self-report: what it actually has loaded and which camera tier it
    /// operates in: ground truth for the Repair tab (a daemon that answers at
    /// all has, by construction, working ONNX Runtime + recognition models).
    Health,
    /// One framing-guide sample (no enrollment, no auth): captures a frame and
    /// returns a [`PositionReport`] of how the user is positioned, for the guided
    /// enrollment cues. Safe to poll repeatedly. `user` is the account being
    /// enrolled: it tunes the pitch band to that user's calibrated neutral (a
    /// read-only lookup) so the guide matches the capture gate. `None` = default band.
    PositionSample { user: Option<String> },
    /// A bounded RGB framing session, with the same account-hint rules as
    /// `PositionSample`. After `PositionSessionStarted`, each
    /// `PositionSessionControl::Sample` receives one fresh `Position` report.
    /// Finish receives `PositionSessionEnded` after camera release. Closing
    /// the connection cancels. No enrollment or auth.
    PositionSession {
        user: Option<String>,
        /// Ask for coarse geometry. Only the acting non-root account's
        /// admitted session can receive it; older daemons ignore the flag.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        viewfinder: bool,
    },

    // --- keyring unlock (TPM-sealed password) -------------------------------
    /// Seal `user`'s login password in the TPM so a later face login can release
    /// it to unlock the GNOME-keyring / KWallet. The daemon refuses a password
    /// with a NUL byte, and one that fails its login-hash check where it can
    /// read the account's hash. Where it cannot (an LDAP or SSSD account, or
    /// the shipped AppArmor profile, which keeps the daemon out of
    /// `/etc/shadow`), it refuses an arm over an armed GNOME keyring token.
    /// Either way it refuses an arm over an envelope it cannot read, one that
    /// would replace an armed token with another kind, detected or requested,
    /// and a requested `GnomeKeyringToken` where oo7 keeps the account's
    /// keyrings (oo7 opens them with the login password). Each refusal
    /// applies to any peer, root included, and changes nothing. Token disarm
    /// is unavailable, so over a token the way back is a password login that
    /// runs irlume's re-seal; an envelope it cannot read is left for an
    /// irlume that can read it. PRIVILEGED: root or `user`.
    SealPassword {
        user: String,
        password: SecretBytes,
        /// What to seal, or `None` to let the daemon decide from what the user
        /// actually has. `LoginPassword` seals `password` itself; `KdeWalletKey`
        /// derives the wallet key from it and seals that, leaving the password
        /// out of the envelope entirely.
        ///
        /// `None` is also what an older client sends, and resolving it by
        /// inspection is the right answer for one: a KDE-only machine gets the
        /// wallet key without the client having to know to ask.
        ///
        /// Current clients send `LoginPassword` when `oo7-daemon` provides the
        /// Secret Service in the caller's own session, which the daemon cannot
        /// see, and `None` otherwise. An older daemon seals a requested kind
        /// without checking for an armed token, so before sending
        /// `LoginPassword` such a client asks `KeyringInfo` and stops when a
        /// GNOME keyring token is armed; when it cannot tell, it sends `None`.
        #[serde(default)]
        kind: Option<KeyringSecretKind>,
        /// Account-scoped KDE wallet salt read by the authorized caller. The
        /// daemon never opens the user's wallet path. Absent for non-KDE
        /// operations and older clients; redacted by the [`WalletSalt`] debug implementation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wallet_salt: Option<WalletSalt>,
        /// True only when this caller ran the account-scoped helper. This
        /// distinguishes a proven-absent salt from an older client that omitted
        /// the field; the daemon fails the latter closed.
        #[serde(default, skip_serializing_if = "is_false")]
        wallet_salt_checked: bool,
    },
    /// Face-verify `user` and, on a live match, release the TPM-sealed password
    /// so the caller can set it as `PAM_AUTHTOK` (login keyring unlock).
    /// PRIVILEGED: root only; the sealed login password is never released to a
    /// non-root peer.
    UnsealPassword {
        user: String,
        /// PAM service name (e.g. `plasmalogin`, `sudo`), for opt-in
        /// biopolicy operation-class gating. `None` from older callers.
        #[serde(default)]
        service: Option<String>,
        /// Opt in to typed [`Response::UnsealDenied`] and
        /// [`Response::OperationError`] replies instead of prose
        /// [`Response::Error`]. Omitted/false preserves legacy `Error` replies;
        /// older daemons ignore this additional request field.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        structured_errors: bool,
    },
    /// Release the TPM-sealed password to unlock the login keyring WITHOUT a
    /// face match, for the fingerprint path, where `pam_fprintd` has already
    /// authenticated the user in this PAM transaction (a current module sends
    /// this from the session phase, after authentication and account
    /// management succeeded; ADR-0003, 2026-10-06 amendment). The daemon cannot
    /// re-verify a fingerprint
    /// (fprintd owns the sensor), so the gate is: root peer + a login/unlock
    /// service class. Preserves at-rest protection (a stolen disk still can't
    /// unseal); a live root attacker in a login context can obtain it; see
    /// ADR-0003 / THREAT_MODEL. PRIVILEGED: root only.
    UnsealKeyring {
        user: String,
        #[serde(default)]
        service: Option<String>,
        /// Whether the PAM stack already holds a typed password. For a
        /// `LoginPassword` or `KdeWalletKey` envelope that makes the unseal
        /// pointless (the keyring/wallet opens from the typed password) and the daemon answers
        /// [`Response::KeyringUnlockNotNeeded`] without touching the TPM. For a
        /// `GnomeKeyringToken` envelope the typed password does NOT open the
        /// keyring, so the unseal proceeds regardless. The decision lives in
        /// the daemon because only it can read the envelope's kind. The
        /// session-line caller reports verified evidence only (a wallet this
        /// login started, or a stashed password the daemon accepted for
        /// resealing), never a token merely cached in `PAM_AUTHTOK`
        /// (ADR-0003, 2026-10-06 amendment). Defaults to `false`, which
        /// preserves the old always-unseal behaviour for a PAM module from
        /// before this field.
        #[serde(default)]
        have_password: bool,
        /// Sent by the auth-phase `keyring` line of a module from before the
        /// 2026-10-06 session-phase release (ADR-0003); a current module
        /// makes no auth-phase request. The daemon releases nothing to
        /// such a request while the account has a live local desktop. A
        /// request without it is served as before: the session-phase
        /// delivery query of a login whose auth phase released nothing
        /// (a session being opened, whose own desktop logind already lists
        /// as live), and any module from before this field, so an older
        /// module meeting a newer daemon during an upgrade still gets its
        /// token.
        #[serde(default)]
        auth_phase: bool,
    },
    /// Whether `user` has a sealed password armed (for status / CLI / the
    /// delete-erases-it warning). Unprivileged: root or `user`.
    HasSealedPassword { user: String },
    /// Describe the sealed envelope without reading live PCRs or opening the
    /// TPM. Returns `KeyringInfo` with `drifted: None`. Routine status clients
    /// should use this and fall back to `HasSealedPassword` on old daemons.
    /// Unprivileged: root or `user`.
    KeyringMetadata { user: String },
    /// Describe storage under the daemon's sealed-secret directories and the
    /// installed system without reading account data or opening the TPM.
    /// Unprivileged: any local peer. An older daemon answers `Error("bad request")`.
    SealedStorage,
    /// What irlumed reads about its TPM for `irlume doctor`: identity and
    /// firmware, whether the SHA-256 bank can carry a seal over the PCRs the
    /// daemon is configured for, and whether irlume's storage key carries the
    /// ROCA fingerprint. Read-only; answered from the worker with the other
    /// TPM users. Root only. An older daemon answers `Error("bad request")`.
    TpmReadiness,
    /// The `tpm-endorsement` doctor check (ADR-0036): whether an EK
    /// certificate the TPM stores verifies to a vendor CA irlume pins, is for
    /// this TPM's endorsement key, and whether irlume's storage key is in
    /// the same TPM. Read-only; answered from the worker with the other TPM
    /// users, which starts no TPM command that does work later than
    /// [`tpm_endorsement::DAEMON_DEADLINE`] after the request reached it
    /// (releasing what it loaded still runs), so a client waits up to
    /// [`tpm_endorsement::CLIENT_BUDGET`]. Root only. An older daemon answers
    /// `Error("bad request")`.
    TpmEndorsement,
    /// Describe `user`'s sealed-password envelope: whether one is armed and,
    /// when it is, the policy tier, bound PCRs, and live PCR drift. The richer
    /// sibling of `HasSealedPassword` for status surfaces (the envelope file
    /// is root-only, so the CLI and TUI ask the daemon instead of reading it).
    /// Callers must fall back to `HasSealedPassword` on an error reply: a
    /// daemon from before this request answers with a parse error.
    /// Unprivileged: root or `user`.
    KeyringInfo { user: String },
    /// Erase `user`'s sealed password or KDE wallet key. irlumed reads the
    /// envelope's kind on the serialized mutation worker when the request
    /// runs; a GNOME keyring token envelope is refused and kept (ADR-0003,
    /// amendment 2026-11-10). PRIVILEGED: root or `user`.
    ForgetPassword { user: String },
    /// [`Request::ForgetPassword`] under the name clients send. Only a daemon
    /// that reads the kind when the request runs knows this name; an older
    /// daemon answers `Error("bad request")`, and a client treats that as
    /// final: it never sends `ForgetPassword` in its place. PRIVILEGED: root
    /// or `user`.
    DisarmKeyring { user: String },
    /// Release `user`'s sealed GNOME keyring token to the caller. `password`
    /// must open the token's password wrap, made under the login password the
    /// token was armed or last re-sealed with; the daemon checks it before
    /// releasing (the caller proves they could have obtained the keyring
    /// contents anyway). Refused for envelopes of any other kind. The
    /// envelope stays armed afterwards. No current client sends this; an
    /// `irlume` CLI from before `DisarmKeyring` does, in `keyring forget`
    /// (ADR-0003, amendment 2026-11-10). PRIVILEGED: root or `user`.
    ReleaseTokenForDisarm { user: String, password: SecretBytes },
    /// Re-seal `user`'s login password against the *current* PCR policy, but
    /// ONLY if a sealed password is already armed (never auto-arms a fresh user)
    /// and only if it actually changed (the PCRs moved, e.g. a dbx/Secure Boot
    /// update, or the user changed their password). Fired from the login
    /// **session** phase, which runs only after authentication SUCCEEDED. That
    /// does not prove `password` is the one that authenticated, so the daemon
    /// refuses a password with a NUL byte, and one that fails its login-hash
    /// check where it can read the account's hash, and leaves the envelope as
    /// it was. Where it cannot, the session's word is all it has, and the
    /// password re-seals (a token's password wrap moves to it). PRIVILEGED:
    /// root only, the PAM session line being its one sender (older daemons
    /// also accepted `user`).
    ResealPassword {
        user: String,
        password: SecretBytes,
        /// Account-scoped KDE wallet salt, when resealing a KDE envelope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wallet_salt: Option<WalletSalt>,
        #[serde(default, skip_serializing_if = "is_false")]
        wallet_salt_checked: bool,
    },

    // --- template-key recovery passphrase -----------------------------------
    /// Wrap `user`'s template key under a recovery `passphrase` (the manual
    /// backstop for TPM-clear / dbx / disk-move). Requires an enrolled template
    /// key to exist. PRIVILEGED: root or `user`.
    RecoverySetup {
        user: String,
        passphrase: SecretBytes,
    },
    /// Restore `user`'s template key from the recovery envelope using
    /// `passphrase`, re-sealing it to the current TPM PCRs. PRIVILEGED: root or
    /// `user`.
    RecoveryRestore {
        user: String,
        passphrase: SecretBytes,
    },
    /// Report whether `user` has a sealed template key and/or a recovery
    /// envelope. Unprivileged: root or `user`.
    RecoveryStatus { user: String },
    /// Erase `user`'s recovery envelope (keeps the template key). PRIVILEGED:
    /// root or `user`.
    RecoveryForget { user: String },
    /// Inspect this account's face and password-reset retry state; root or self.
    RetryStatus { user: String },
    /// Reset retry state after independent password verification. Root is an
    /// explicit administrator override and may supply an empty password.
    RetryReset { user: String, password: SecretBytes },

    // --- split-pair management (ADR-0032 §4, §6) ----------------------------
    /// Opt-in listing of the split authorization collection. Any peer; root
    /// receives full facts, non-root share-safe projections.
    ListSplitAuthorizations,
    /// Split store status (ADR-0032 §4.1.7). Root-only.
    SplitStatus,
    /// Add or replace one authorization record. PRIVILEGED: root. The guard
    /// must match the current inventory publication exactly (ADR-0032 §4).
    AddSplitAuthorization {
        guard: Box<crate::split_wire::SplitMutationGuard>,
        rgb: Box<crate::split_wire::SplitSideFacts>,
        ir: Box<crate::split_wire::SplitSideFacts>,
    },
    /// Remove the authorization whose pair key is `pair`. PRIVILEGED: root.
    /// Removal carries no publication guard: it needs no connected cameras
    /// and never authorizes a replacement (ADR-0032 §4).
    RemoveSplitAuthorization { pair: String },
    /// Select the split pair named by `pair` (canonical key text), or with an
    /// empty `pair` clear the selection. PRIVILEGED: root.
    SelectSplitPair {
        guard: Box<crate::split_wire::SplitMutationGuard>,
        pair: String,
    },
}

#[cfg(test)]
#[test]
fn backend_profile_protocol_only_accepts_closed_mutations() {
    use serde_json::json;
    let generation = vec![1_u8; 16];
    let guarded = json!({"BackendProfileMutation": {
        "generation": generation,
        "mutation": {"RenameProfile": {"user": "synthetic", "profile": "A", "new_name": "B"}}
    }});
    let request = serde_json::from_value::<Request>(guarded.clone()).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), guarded);
    let non_profile = json!({"BackendProfileMutation": {
        "generation": generation,
        "mutation": {"ForgetPassword": {"user": "synthetic"}}
    }});
    assert!(serde_json::from_value::<Request>(non_profile).is_err());
    let plain = Request::EnrollmentSession {
        user: "synthetic".into(),
        profile: None,
        scans: 3,
        improve: false,
        viewfinder: true,
    };
    let session = json!({"BackendProfileMutation": {
        "generation": generation,
        "mutation": {"EnrollmentSession": {
            "user": "synthetic", "profile": null, "scans": 3, "improve": false, "viewfinder": true
        }}
    }});
    // Binding a generation keeps the framing request, and the wire carries it.
    assert_eq!(
        serde_json::to_value(plain.bind_profile_generation([1; 16])).unwrap(),
        session
    );
    let request = serde_json::from_value::<Request>(session.clone()).unwrap();
    assert_eq!(serde_json::to_value(request.clone()).unwrap(), session);
    assert!(matches!(
        request,
        Request::BackendProfileMutation {
            generation,
            mutation: BackendProfileMutation::EnrollmentSession {
                user,
                profile: None,
                scans: 3,
                improve: false,
                viewfinder: true
            }
        } if user == "synthetic" && generation == [1; 16]
    ));
    let all = json!({"DeleteAllFaceData": {"user": "synthetic"}});
    let request = serde_json::from_value::<Request>(all.clone()).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), all);
}

#[cfg(test)]
#[test]
fn refresh_scan_is_a_distinct_variant_and_add_scan_wire_is_unchanged() {
    use serde_json::json;

    // 1. Plain AddScan and BackendProfileMutation::AddScan keep the exact legacy
    //    wire shape without any extra fields.
    let legacy_plain = json!({
        "AddScan": {
            "user": "alice",
            "profile": "Main",
            "scans": 5,
            "report_enrollment": true
        }
    });
    let decoded: Request = serde_json::from_value(legacy_plain.clone()).unwrap();
    assert!(matches!(
        decoded,
        Request::AddScan {
            ref user,
            ref profile,
            scans: Some(5),
            report_enrollment: true,
        } if user == "alice" && profile == "Main"
    ));
    assert_eq!(serde_json::to_value(&decoded).unwrap(), legacy_plain);

    let gen_bytes = [7u8; 16];
    let legacy_guarded = json!({
        "BackendProfileMutation": {
            "generation": gen_bytes.to_vec(),
            "mutation": {
                "AddScan": {
                    "user": "alice",
                    "profile": "Main",
                    "scans": 5,
                    "report_enrollment": true
                }
            }
        }
    });
    let decoded_guarded: Request = serde_json::from_value(legacy_guarded.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&decoded_guarded).unwrap(),
        legacy_guarded
    );
    assert!(matches!(
        decoded_guarded,
        Request::BackendProfileMutation {
            generation,
            mutation: BackendProfileMutation::AddScan { .. },
        } if generation == gen_bytes
    ));

    // 2. RefreshScan is a separate variant (both plain and under BackendProfileMutation)
    //    so older daemons reject only --refresh with Error("bad request") while
    //    BackendProfileMutation::AddScan stays strictly closed under deny_unknown_fields.
    let refresh = Request::RefreshScan {
        user: "alice".into(),
        profile: "Main".into(),
        scans: Some(5),
        report_enrollment: true,
    };
    let refresh_json = serde_json::to_value(&refresh).unwrap();
    assert_eq!(
        refresh_json,
        json!({
            "RefreshScan": {
                "user": "alice",
                "profile": "Main",
                "scans": 5,
                "report_enrollment": true
            }
        })
    );
    assert!(refresh.is_legacy_profile_mutation());
    assert_eq!(refresh.legacy_profile_mutation_user(), Some("alice"));
    let bound = refresh.bind_profile_generation(gen_bytes);
    let bound_json = serde_json::to_value(&bound).unwrap();
    assert_eq!(
        bound_json,
        json!({
            "BackendProfileMutation": {
                "generation": gen_bytes.to_vec(),
                "mutation": {
                    "RefreshScan": {
                        "user": "alice",
                        "profile": "Main",
                        "scans": 5,
                        "report_enrollment": true
                    }
                }
            }
        })
    );
    let roundtrip: Request = serde_json::from_value(bound_json).unwrap();
    match roundtrip {
        Request::BackendProfileMutation {
            generation,
            mutation,
        } => {
            assert_eq!(generation, gen_bytes);
            assert!(matches!(
                mutation.into_legacy_operation(),
                Request::RefreshScan {
                    user,
                    profile,
                    scans: Some(5),
                    report_enrollment: true,
                } if user == "alice" && profile == "Main"
            ));
        }
        other => panic!("expected BackendProfileMutation, got {other:?}"),
    }

    // 3. Unknown fields on both AddScan and RefreshScan under BackendProfileMutation
    //    remain rejected by deny_unknown_fields.
    for variant in ["AddScan", "RefreshScan"] {
        let unknown_field = json!({
            "BackendProfileMutation": {
                "generation": gen_bytes.to_vec(),
                "mutation": {
                    variant: {
                        "user": "alice",
                        "profile": "Main",
                        "scans": 5,
                        "report_enrollment": true,
                        "allow_generational_prune": true
                    }
                }
            }
        });
        assert!(
            serde_json::from_value::<Request>(unknown_field).is_err(),
            "{variant} must reject unknown fields under BackendProfileMutation"
        );
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum SelfTestKind {
    /// Phase-1 gate: same aligned crop in twice MUST yield cosine ~= 1.0.
    /// Catches the AuraFace alignment/normalization mismatch (the "identical
    /// images score 0.6" trap) before anything else is trusted.
    AlignmentIdentity,
    /// Run the algorithmic IR PAD gate against a captured frame and report cues.
    Liveness,
}

/// Why a face attempt did not grant, as the daemon decided it (ADR-0030
/// §5): the closed vocabulary the TUI phrases and the attempt record
/// stores. Set where the result is decided — on the engine's outcome, at
/// its error boundary, or by the daemon before the engine — and never
/// inferred from reason prose. Absent on a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeCause {
    /// No usable face in frame.
    NoFace,
    /// The liveness gate refused (uncertain, pending evidence, or a spoof
    /// verdict): a presentation problem, not a recognition one.
    LivenessRefused,
    /// A live face matched no enrolled template above the threshold.
    BelowThreshold,
    /// The camera's hardware privacy shutter is engaged.
    PrivacyShutter,
    /// The camera could not be opened or used (absent, refused by the hardware
    /// layer, internal queue contention, or a broken stream).
    CameraUnavailable,
    /// The account is enrolled, but not on the configured camera.
    NotEnrolledOnThisCamera,
    /// The enrollment or its settings cannot serve this attempt: missing,
    /// empty, incompatible with the loaded recognizer, or unreadable.
    SetupUnavailable,
    /// The attempt was cancelled or pre-empted before a decision.
    Cancelled,
    /// The authentication window closed before a decision.
    TimedOut,
    /// Face authentication is not the configured method.
    MethodNotAvailable,
    /// A policy refused the attempt before any capture (service class,
    /// convenience tier, biopolicy, confirmation, authorization).
    Policy,
    /// The daemon's configuration could not be read or is invalid.
    Configuration,
    /// Too many recent attempts, or the retry state is unavailable.
    RetryThrottled,
    /// The daemon was still starting when the request arrived.
    DaemonStarting,
    /// Another application holds the camera device (`EBUSY`).
    CameraInUse,
    /// The laptop lid is closed and no eligible external camera is available.
    LidClosed,
    /// The camera did not deliver a first usable frame before startup timed out.
    StartupTimedOut,
    /// A previous stream stop could not be confirmed (ADR-0027).
    CaptureBlocked,
    /// Everything else: a refusal the vocabulary does not name.
    Other,
    /// A cause this build does not know (a newer daemon).
    #[serde(other)]
    Unknown,
}

impl OutcomeCause {
    /// Whether the cause is a verdict about a presented face (no face,
    /// liveness, no match) rather than a reason the attempt did not run
    /// or could not be decided.
    #[must_use]
    pub fn is_face_verdict(self) -> bool {
        matches!(
            self,
            OutcomeCause::NoFace | OutcomeCause::LivenessRefused | OutcomeCause::BelowThreshold
        )
    }

    /// Whether the attempt did not run or could not be decided: a known
    /// cause that is not a face verdict. `Unknown` (a newer daemon's
    /// value) is neither, so a client falls back to the reply's `live`
    /// rendering rather than calling a completed assessment "not run".
    #[must_use]
    pub fn is_operational(self) -> bool {
        !self.is_face_verdict() && self != OutcomeCause::Unknown
    }
}

/// What kind of face attempt a record entry describes (ADR-0030 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptKind {
    /// A verification for a service (login, unlock, elevation, an app).
    Authenticate,
    /// A 1:N recognition test; never a grant.
    Identify,
}

/// The surface an authentication served, from the operation class the
/// daemon resolved with the session state it established itself
/// (ADR-0030 §5); `Other` when it could not be resolved, never guessed
/// from the service name. Absent meaning for an `Identify` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptSurface {
    Login,
    Lock,
    Elevation,
    App,
    Other,
}

/// How an attempt ended: granted, refused by a decision, or failed before
/// one (a camera or daemon fault). The cause says why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptResult {
    Granted,
    Refused,
    Failed,
}

/// The camera an attempt used, as a share-safe location (ADR-0030 §5):
/// the model, the USB port it was attached to and the descriptor digest
/// — never a serial or a node path. A unit that carries a serial adds a
/// keyed discriminator (a digest under a per-account secret the record
/// keeps) so a same-model replacement in the same port does not inherit
/// its history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptCamera {
    /// `vid:pid`.
    pub model: String,
    /// `<bus>-<port>[.<port>…]` as sysfs names the device; `None` when
    /// the camera is not on a USB bus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_chain: Option<String>,
    /// First 16 hex of the descriptor fingerprint, the same token the
    /// diagnostics carry; identical only for byte-identical descriptors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_token: Option<String>,
    /// Keyed per-account unit discriminator when the unit has a serial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// One retained attempt (ADR-0030 §5). No score, threshold, embedding or
/// reason prose: the outcome class, the cause and the two durations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptEntry {
    /// Unix seconds.
    pub at: u64,
    /// The account's completion order: assigned by the daemon's one record
    /// writer and kept in the account's record, so it stays ordered across
    /// daemon restarts and is shared by both kinds (a client compares the
    /// latest `authenticate` and `identify` entries by it, then by `at`).
    /// Zero from an older daemon.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seq: u64,
    pub kind: AttemptKind,
    pub surface: AttemptSurface,
    pub result: AttemptResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<OutcomeCause>,
    pub elapsed_ms: u64,
    /// The capture stage's duration when the attempt reached a camera.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_ms: Option<u64>,
    /// Absent for an attempt refused before any camera was selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera: Option<AttemptCamera>,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// The attempts retained for one camera location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraAttempts {
    pub camera: AttemptCamera,
    /// Newest first, at most five.
    pub attempts: Vec<AttemptEntry>,
    /// Whether this camera is attached now (ADR-0030 §5), decided by the
    /// daemon when it serves the record: the same port chain and
    /// descriptor token, and for a serial-bearing unit the same keyed
    /// discriminator — so a same-model replacement in the same port
    /// reads `Some(false)` ("replaced unit"). `None` from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected: Option<bool>,
    /// The camera's display name (ADR-0029: the node's sysfs name, else the
    /// USB product string) as read at this bucket's most recent attempt that
    /// had one, so a client can name the camera without a listing that
    /// opens devices (ADR-0030 §2). Display only: never part of the bucket's
    /// identity. `None` from an older daemon and for a bucket last written
    /// before names were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// An account's attempt record (ADR-0030 §5): the latest attempt of each
/// kind, so a recognition test never displaces the last authentication,
/// and the last five attempts per camera over at most eight cameras.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_authenticate: Option<AttemptEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_identify: Option<AttemptEntry>,
    /// Most recently used camera first.
    #[serde(default)]
    pub cameras: Vec<CameraAttempts>,
}

/// Why an operation failed, in terms a caller can act on.
///
/// Kept deliberately small. Each value has to mean the same thing for the life
/// of a contract version, because the public machine API maps these straight to
/// its published error codes, so a new value is cheap to add and a changed
/// meaning is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationErrorCode {
    /// The peer may not act on the target. Covers "that is not your account"
    /// and "this needs root": the daemon does not distinguish them to the
    /// caller, because an unprivileged peer is refused before the store is ever
    /// consulted, so the answer carries no information about which accounts
    /// exist or which are enrolled.
    NotAuthorized,
    /// The request was well-formed but the engine could not carry it out, for
    /// example the enrollment store could not be read.
    OperationFailed,
    /// The camera driver reports contention. Retry once the camera is free.
    CameraBusy,
    /// The authentication budget ended; this is neither biometric evidence nor
    /// a camera fault. Callers must fall back without retrying or recording a
    /// match attempt. Distinct from OperationFailed because the prose says
    /// nothing a client can branch on and the retry decision is the opposite.
    DeadlineExpired,
    /// The camera did not deliver a first usable frame before its startup
    /// watchdog expired. Distinct from `CameraBusy` (contention) and
    /// `DeadlineExpired` (overall auth budget): an immediate retry inside a
    /// wait loop will not recover a silent stream.
    StartupTimedOut,
    /// The enrollment load and its authorization did not finish within the
    /// bounded frame discard of an overlapped camera startup, so the attempt
    /// ended before any frame was admitted (ADR-0029 amendment 2026-12-19).
    /// Neither a camera fault nor the authentication budget. Sent with the
    /// `SetupUnavailable` cause. Terminal for a PAM verification wait loop:
    /// another request would repeat the same slow load while it holds the
    /// cameras. The machine API publishes it as `operation-failed`. A client
    /// that requests structured errors but predates this code decodes it as
    /// `Unknown`.
    EnrollmentWaitExhausted,
    /// A code this build does not know. Present so a client compiled against an
    /// older contract can still decode a response from a newer daemon rather
    /// than failing the whole message.
    #[serde(other)]
    Unknown,
}

/// One physical camera exposing an RGB and an IR node, as the daemon sees it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraPairInfo {
    pub rgb: String,
    pub ir: String,
    /// `idVendor:idProduct`, when readable.
    pub id: Option<String>,
    /// Built-in (`removable=fixed`) rather than an external USB camera.
    pub fixed: bool,
    /// A privacy shutter/switch is engaged on either node of this pair.
    /// Read by the daemon while it enumerates, because reading the control
    /// opens the device and only the daemon may do that (#187).
    #[serde(default)]
    pub privacy: bool,
    /// The camera's own name, for people (ADR-0029): the USB `product`
    /// string, else the RGB node's sysfs name. Display only; nothing
    /// matches on it (ADR-0007). Absent on older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The full binding identity of the pair (`vid:pid[:serial]`), the
    /// value enrollments and camera groups are bound to. Sent to a root
    /// peer only (the serial is device-identifying; ADR-0008 keeps the
    /// ordinary surface at present/absent); absent for other peers, on
    /// older daemons and for nodes without USB descriptors — a client then
    /// matches roles on `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// The descriptor carries a serial: without one, two units of the same
    /// model cannot be told apart (ADR-0024 §6).
    #[serde(default)]
    pub serial_present: bool,
    /// `<bus>-<port>[.<port>…]`, the USB location the pair is attached to
    /// (ADR-0030 §5), so an attempt record maps to a listed camera; absent
    /// off USB and on older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_chain: Option<String>,
    /// First 16 hex of the pair's descriptor fingerprint, the share-safe
    /// token the diagnostics and the attempt record carry (ADR-0030 §5):
    /// with `port_chain` it tells a record's camera from a same-model unit
    /// elsewhere. Absent off USB and on older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_token: Option<String>,
    /// The daemon's opaque handle for this pair (ADR-0030 §4): a keyed
    /// digest of the pair's binding identity under a secret this daemon
    /// instance drew at start, so it names the unit without revealing the
    /// serial and means nothing off the machine or to another daemon
    /// instance. The enrollment reply carries the same handle as
    /// `connected_handle` on the binding it matches, which is how a client
    /// labels roles without ever seeing the identity. Absent on older
    /// daemons and for nodes without USB descriptors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

/// The primary enrollment's camera binding, by identity (`vid:pid[:serial]`
/// per side), for the client's role labels (ADR-0029). Same shape as a
/// camera group's pair; an unbound side is `None`. The sides carry the
/// full identity for a root peer and `vid:pid` for others (ADR-0030 §4);
/// `connected_handle` is what an ordinary client correlates on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimaryCameraBinding {
    #[serde(default)]
    pub rgb: Option<String>,
    #[serde(default)]
    pub ir: Option<String>,
    /// The handle of the connected pair whose identity this binding names
    /// (ADR-0030 §4), correlated by the daemon from sysfs; `None` when no
    /// connected pair matches, or from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_handle: Option<String>,
}

/// A profile and the names of its scans, for `ListProfiles`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub name: String,
    pub scans: Vec<String>,
    /// Per-recognizer scan counts, keyed by embedding space (#288). A profile
    /// can hold templates from several recognizers at once, and only those
    /// belonging to the loaded one can match, so "how many scans" has no
    /// single answer worth reporting on its own. Empty from a daemon that
    /// predates this field.
    #[serde(default)]
    pub scans_by_recognizer: std::collections::BTreeMap<String, usize>,
    /// The recognizer space the daemon has loaded, so a consumer can say
    /// which of the above are live right now. `None` from an older daemon.
    #[serde(default)]
    pub live_recognizer: Option<String>,
    /// Template compatibility for the daemon's loaded recognizer and IR
    /// pipeline. Absent from older daemons; absence is not zero usable scans.
    /// This is not a camera, liveness or authentication readiness verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir: Option<ProfileIrSummary>,
    /// When each scan was captured (unix seconds), index for index with
    /// `scans`; `None` for a scan that predates capture dates (ADR-0030 §2).
    /// A parallel list rather than a map because nothing guarantees scan
    /// names are unique in a stored enrollment. Empty when no scan is dated,
    /// and from an older daemon; a client reads a list whose length is not
    /// `scans.len()` as "date not recorded" for every scan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scan_captured_at: Vec<Option<u64>>,
    /// Pose and lighting bucket coverage across the loaded recognizer's scans.
    /// Absent from older daemons; display and enrollment guidance only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<ProfileCoverage>,
}

/// Horizontal head-yaw scan counts for one profile's live-recognizer scans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoseYawBuckets {
    pub left: usize,
    pub center: usize,
    pub right: usize,
}

/// Vertical head-pitch scan counts for one profile's live-recognizer scans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PosePitchBuckets {
    pub up: usize,
    pub level: usize,
    pub down: usize,
}

/// Lighting condition scan counts for one profile's live-recognizer scans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightingBuckets {
    pub dim: usize,
    pub normal: usize,
    pub bright: usize,
}

/// Aggregate pose and lighting bucket coverage for one profile and the loaded
/// recognizer. Display and enrollment-guidance metadata only; never a matching
/// input or an authentication readiness verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileCoverage {
    pub total_scans: usize,
    pub max_scans: usize,
    /// Count of live-recognizer scans carrying coverage metadata (finite yaw,
    /// RGB brightness, or ambient-lit classification). Zero on legacy
    /// enrollments so pre-coverage profiles never appear empty.
    pub classified_scans: usize,
    pub yaw: PoseYawBuckets,
    pub pitch: PosePitchBuckets,
    pub lighting: LightingBuckets,
    /// Six-bin heuristic horizontal frontal pose spread histogram derived from
    /// uncalibrated 2D landmark yaw ratios (`HeadPose::yaw_signed`, user-frame
    /// far-left through far-right across the frontal enrollment envelope; not
    /// degree-calibrated Euler angles). `None` when no scans carry finite yaw
    /// or when sent by an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaw_bins_6: Option<[usize; 6]>,
    /// Six-bin heuristic vertical frontal pose spread histogram derived from
    /// uncalibrated 2D landmark pitch ratios (`HeadPose::pitch_frac`, high/up
    /// through low/down around the profile's neutral pitch; not
    /// degree-calibrated Euler angles). `None` when no scans carry valid
    /// recorded pitch or when sent by an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pitch_bins_6: Option<[usize; 6]>,
}

impl ProfileCoverage {
    /// Deterministic suggestions for missing pose or lighting buckets to target
    /// on the next enrollment or improve-recognition round.
    #[must_use]
    pub fn suggested_next_conditions(&self) -> Vec<&'static str> {
        if self.max_scans > 0 && self.total_scans >= self.max_scans {
            return Vec::new();
        }
        if self.total_scans == 0 {
            return vec!["look straight ahead in normal indoor lighting"];
        }
        if self.classified_scans == 0 {
            return vec!["add scans across slight angles and varied lighting to record coverage"];
        }

        let mut tips = Vec::new();
        match (self.yaw.left == 0, self.yaw.right == 0) {
            (true, true) => tips.push("slight left and right turns"),
            (true, false) => tips.push("slight turn left"),
            (false, true) => tips.push("slight turn right"),
            (false, false) => {}
        }
        if self.yaw.center == 0 {
            tips.push("look straight ahead");
        }
        if self.yaw.left > 0 && self.yaw.center > 0 && self.yaw.right > 0 {
            if let Some(bins) = self.yaw_bins_6 {
                if bins.iter().any(|&c| c > 0) {
                    match (bins[0] == 0, bins[5] == 0) {
                        (true, true) => tips.push("wider frontal left and right turns"),
                        (true, false) => tips.push("slightly wider turn left"),
                        (false, true) => tips.push("slightly wider turn right"),
                        (false, false) => match (bins[1] == 0, bins[4] == 0) {
                            (true, true) => tips.push("intermediate left and right turns"),
                            (true, false) => tips.push("intermediate turn left"),
                            (false, true) => tips.push("intermediate turn right"),
                            (false, false) => {}
                        },
                    }
                }
            }
        }
        match (self.pitch.up == 0, self.pitch.down == 0) {
            (true, true) => tips.push("slightly higher and lower head angles"),
            (true, false) => tips.push("look slightly up"),
            (false, true) => tips.push("look slightly down"),
            (false, false) => {}
        }
        if self.pitch.level == 0 {
            tips.push("level head angle");
        }
        if self.pitch.up > 0 && self.pitch.level > 0 && self.pitch.down > 0 {
            if let Some(bins) = self.pitch_bins_6 {
                if bins.iter().any(|&c| c > 0) {
                    match (bins[0] == 0, bins[5] == 0) {
                        (true, true) => tips.push("wider frontal up and down head angles"),
                        (true, false) => tips.push("slightly higher frontal head angle"),
                        (false, true) => tips.push("slightly lower frontal head angle"),
                        (false, false) => match (bins[1] == 0, bins[4] == 0) {
                            (true, true) => tips.push("intermediate up and down head angles"),
                            (true, false) => tips.push("intermediate higher head angle"),
                            (false, true) => tips.push("intermediate lower head angle"),
                            (false, false) => {}
                        },
                    }
                }
            }
        }
        match (self.lighting.dim == 0, self.lighting.bright == 0) {
            (true, true) => tips.push("dimmer and brighter room lighting"),
            (true, false) => tips.push("dimmer room lighting"),
            (false, true) => tips.push("brighter room lighting"),
            (false, false) => {}
        }
        if self.lighting.normal == 0 {
            tips.push("normal indoor lighting");
        }
        if tips.is_empty() {
            tips.push("appearance variants (glasses on/off)");
        }
        tips
    }
}

/// Aggregate IR scan compatibility for one profile and the loaded recognizer.
/// The four counts partition that recognizer's scans. No templates, scores,
/// camera identifiers or per-scan biometric measurements are exposed.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProfileIrSummary {
    pub compatible_scans: usize,
    pub missing_scans: usize,
    pub unknown_scans: usize,
    pub incompatible_scans: usize,
    /// A stored raw-IR calibration is withheld because this recognizer still
    /// has unknown IR scans in this profile. Adding tagged scans alone does
    /// not clear this restriction; tagged templates can still match raw.
    pub calibration_withheld: bool,
}

/// Coarse display position for the enrollment viewfinder, not a face image
/// or a readiness decision. No facial landmarks or identity data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramingPosition {
    /// Horizontal bucket from the camera frame's left (0) to right (10).
    pub x: u8,
    /// Vertical bucket from the camera frame's top (0) to bottom (10).
    pub y: u8,
    /// Relative face size, from small (0) through large (2).
    pub size: u8,
}

impl FramingPosition {
    /// Whether the sample fits the viewfinder's coarse grid.
    pub const fn in_bounds(self) -> bool {
        self.x <= 10 && self.y <= 10 && self.size <= 2
    }
}

/// Current Linux monotonic clock in milliseconds. This clock is shared by
/// the local daemon and client under their normal time namespace.
#[must_use]
pub fn enrollment_monotonic_ms() -> Option<u64> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `value` is valid writable storage for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } != 0 {
        return None;
    }
    u64::try_from(value.tv_sec)
        .ok()?
        .checked_mul(1000)?
        .checked_add(u64::try_from(value.tv_nsec).ok()? / 1_000_000)
}

/// Whether an enrollment observation is neither stale nor from the future.
#[must_use]
pub fn enrollment_framing_is_fresh(sampled_mono_ms: u64, now_mono_ms: u64) -> bool {
    now_mono_ms
        .checked_sub(sampled_mono_ms)
        .is_some_and(|age| age < 2000)
}

fn deserialize_framing_position<'de, D>(
    de: D,
) -> std::result::Result<Option<FramingPosition>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let position = serde_json::Value::deserialize(de)?;
    Ok(serde_json::from_value::<FramingPosition>(position)
        .ok()
        .filter(|position| position.in_bounds()))
}

/// Framing-guide sample for guided enrollment; no raw image.
/// `well_framed` is the cue to start a fresh capture, not its verdict.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PositionReport {
    pub face: bool,
    /// Face width / frame width (distance signal).
    pub face_frac: f32,
    pub centered: bool,
    /// Head-orientation proxies (0 frontal yaw; ~0.5 frontal pitch).
    pub yaw_asym: f32,
    pub pitch_frac: f32,
    /// Mean luma (0–255) of the RGB face region (lighting signal).
    pub brightness: f32,
    /// IR companion sees an emitter-lit face (dark-capable / liveness-ready).
    pub ir_ok: bool,
    /// Composite framing quality, 0–100.
    pub quality: u8,
    /// All gates pass; ready to capture.
    pub well_framed: bool,
    /// One plain-language cue for the user ("Move closer", "Hold still", …).
    pub guidance: String,
    /// Optional display-only position. Older peers omit it. Bad geometry
    /// drops only the marker so it cannot stop the text guide.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_framing_position"
    )]
    pub viewfinder: Option<FramingPosition>,
}

/// Camera-free prerequisites; never qualification or login permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrOnlyReadiness {
    /// The daemon cannot establish the prerequisites for an experimental attempt.
    Unavailable,
    ReadyForExperimentalAttempt,
    InvalidPolicy,
    TargetUnavailable,
    BindingUnavailable,
    BindingMismatch,
    ModelsUnavailable,
    PadUnavailable,
    EnrollmentUnavailable,
    IncompatibleEnrollment,
    /// ADR-0028: the configured pair is an enrolled secondary camera group,
    /// but the store is inactive because the primary enrollment changed
    /// since that group was authorized.
    SecondaryInactive,
    /// ADR-0028 Phase 1 daemons: the configured pair resolved to a
    /// secondary group while the route was still gated pending hardware
    /// validation. Current daemons never send it; kept so their status
    /// still decodes.
    SecondaryUnvalidated,
    /// A value this build does not know. Present so a newer daemon's status
    /// never makes an older client reject the whole response (ADR-0028).
    #[serde(other)]
    Unknown,
}

impl IrOnlyReadiness {
    /// The value to put in the long-standing `ir_readiness` wire field: a
    /// vocabulary every released client decodes. The ADR-0028 states travel
    /// there as [`Self::BindingMismatch`], which is what an older daemon would
    /// have reported for the same configuration; the precise state goes in
    /// `ir_readiness_detail`, which older clients ignore.
    #[must_use]
    pub fn wire_compatible(self) -> Self {
        match self {
            Self::SecondaryInactive | Self::SecondaryUnvalidated | Self::Unknown => {
                Self::BindingMismatch
            }
            other => other,
        }
    }
}

/// Which enrollment scope an IR-only readiness or attempt resolved to
/// (ADR-0028). A secondary scope is identified only by its ordinal in the
/// store; group ids derive from device identities and are never reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrScope {
    Primary,
    Secondary,
    #[serde(other)]
    Unknown,
}

/// Camera-free explanation of a target refusal. This is diagnostic information,
/// never readiness or authority. Unknown future labels keep generic fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrTargetIssue {
    Unconfigured,
    Unavailable,
    UnsupportedTopology,
    BindingUnavailable,
    Changed,
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod sensor_target_wire_tests;

/// Runtime state of one shipped presentation-attack-detection model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PadModelStatus {
    Loaded,
    Disabled,
    Missing,
    LoadFailed,
}

/// Daemon-reported state of the host-local prepacked ONNX model cache (ADR-0047).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ModelCacheStatus {
    /// One or more manifest-verified heavy ONNX models loaded from
    /// `/var/cache/irlume/onnx/`.
    Active {
        cached_roles: Vec<String>,
        fsverity_active: bool,
        disk_bytes: u64,
    },
    /// Disabled by `IRLUME_MODEL_CACHE=0` or `model_cache=0` in `settings.conf`.
    Disabled,
    /// Enabled, but fell back to in-memory `HashedModel` loading.
    Fallback { reason: String },
    /// Forward-compatibility arm for a state introduced by a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Decode an ASCII hexadecimal string of even length into raw bytes.
///
/// Returns `None` on odd length, non-ASCII text, or any non-hex character
/// (including a leading `+` that `u8::from_str_radix` alone would accept).
#[must_use]
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `text` as one bounded line, safe for the journal, a terminal and a
/// support report: every control character (C0, DEL, C1) and the Unicode
/// line and paragraph separators become spaces, runs of whitespace collapse,
/// and anything past `max_chars` characters is cut and marked with `...`.
/// For error text that comes from outside irlume, such as a runtime or a
/// driver.
pub fn single_line(text: &str, max_chars: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut line = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > max_chars {
        line = line.chars().take(max_chars).collect::<String>();
        line.push_str("...");
    }
    line
}

/// Prospective cumulative face-request budget, independent of password recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaceRetryBudget {
    /// Absent until the first reservation or verified reset creates an epoch.
    pub unsuccessful_requests: Option<u32>,
    pub limit: u32,
    pub reset_required: bool,
}

#[cfg(test)]
mod decode_hex_tests {
    use super::decode_hex;

    #[test]
    fn decode_hex_accepts_valid_and_rejects_signs_odd_and_non_ascii() {
        assert_eq!(decode_hex(""), Some(Vec::new()));
        assert_eq!(
            decode_hex("000bdeadBEEF"),
            Some(vec![0x00, 0x0b, 0xde, 0xad, 0xbe, 0xef])
        );
        for bad in ["+1", "+a", "+0", "-1", " 1", "abc", "zz", "aé", "0x01"] {
            assert_eq!(decode_hex(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod retry_status_wire_tests {
    use super::*;

    #[derive(Deserialize)]
    enum LegacyResponse {
        RetryStatus {
            failures: u32,
            cooldown_seconds: u64,
            recovery_failures: u32,
            recovery_cooldown_seconds: u64,
            recovery_required: bool,
            password_reset_available: bool,
        },
    }

    #[test]
    fn retry_status_old_and_new_clients_keep_distinct_budget_meanings() {
        let old = serde_json::json!({"RetryStatus": {
            "failures": 2, "cooldown_seconds": 0, "recovery_failures": 3,
            "recovery_cooldown_seconds": 0, "recovery_required": false,
            "password_reset_available": true
        }});
        let decoded: Response = serde_json::from_value(old.clone()).unwrap();
        assert!(matches!(
            decoded,
            Response::RetryStatus {
                face_budget: None,
                ..
            }
        ));
        let mut new = old;
        new["RetryStatus"]["face_budget"] =
            serde_json::json!({"unsuccessful_requests": 50, "limit": 50, "reset_required": true});
        let LegacyResponse::RetryStatus {
            failures,
            cooldown_seconds,
            recovery_failures,
            recovery_cooldown_seconds,
            recovery_required,
            password_reset_available,
        } = serde_json::from_value(new.clone()).unwrap();
        assert_eq!(
            (
                failures,
                cooldown_seconds,
                recovery_failures,
                recovery_cooldown_seconds,
                recovery_required,
                password_reset_available
            ),
            (2, 0, 3, 0, false, true)
        );
        let decoded: Response = serde_json::from_value(new).unwrap();
        assert!(matches!(
            decoded,
            Response::RetryStatus {
                recovery_required: false,
                face_budget: Some(FaceRetryBudget {
                    unsuccessful_requests: Some(50),
                    reset_required: true,
                    ..
                }),
                ..
            }
        ));
    }
}

/// Non-secret preference observations, including daemon environment overrides.
/// These describe policy, not hardware readiness or a successful authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferencesState {
    pub face_sensor_policy: config::FaceSensorPolicyObservation,
    pub privileged_face_consent: Option<bool>,
    pub enforce_biopolicy: Option<bool>,
    pub consent_overridden: bool,
    pub biopolicy_overridden: bool,
    /// The effective external-camera prohibition as the daemon observes
    /// it (ADR-0029 A): the `forbid_external_cameras` setting or the
    /// legacy `IRLUME_CAMERA_REQUIRE_FIXED=1` gate. `Some(true)` means
    /// only built-in cameras may authenticate; `None` when unreadable or
    /// from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbid_external_cameras: Option<bool>,
}

impl PreferencesState {
    /// Observe preferences in this process's configuration and environment.
    #[must_use]
    pub fn observe() -> Self {
        Self {
            face_sensor_policy: config::observe_face_sensor_policy(),
            privileged_face_consent: config::privileged_face_consent_visible(),
            enforce_biopolicy: config::enforce_biopolicy_visible(),
            consent_overridden: settings::active_env_var(
                settings::SettingKey::PrivilegedFaceConsent,
            )
            .is_some(),
            biopolicy_overridden: settings::active_env_var(settings::SettingKey::EnforceBiopolicy)
                .is_some(),
            // The effective restriction: `forbid_external_cameras_visible()`
            // already honours `IRLUME_CAMERA_REQUIRE_FIXED=1` first (even when
            // settings.conf is unreadable).
            forbid_external_cameras: config::forbid_external_cameras_visible(),
        }
    }
}

/// One secondary camera group's listing row (ADR-0024 Phase 2): identity,
/// connection/selection/activation state, and per-profile counts with
/// calibration state. Frozen by the worker at summary-publish time; the
/// connection-thread cache path serves it memory-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraGroupSummary {
    /// The group id as this peer may name it: the store's immutable id for
    /// root and for clients that did not ask for handles; for a non-root
    /// client that did, an opaque group handle (the store id is derived
    /// from the camera identity, serial included). Either form is accepted
    /// by [`Request::RemoveCameraGroup`].
    pub id: String,
    /// The bound RGB identity (`vid:pid[:serial]`), if any.
    pub rgb: Option<String>,
    /// The bound IR identity, if any.
    pub ir: Option<String>,
    /// Every bound side's identity is present on this machine (answered
    /// from sysfs; no device is opened).
    pub connected: bool,
    /// The group's complete pair is the pair the engine would use.
    pub selected: bool,
    /// The store's activation binding is stale against the current
    /// primary bytes (ADR-0024 §1.1): the group's data is retained but
    /// cannot authenticate until explicitly re-authorized.
    pub stale: bool,
    pub generation: u64,
    pub profiles: Vec<CameraGroupProfileSummary>,
    /// The handle of the connected pair this group is bound to (ADR-0030
    /// §4), correlated by the daemon; `None` when not connected or from
    /// an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_handle: Option<String>,
}

/// One profile's row within one camera group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraGroupProfileSummary {
    pub profile: String,
    /// Total retained scans of this profile on this group.
    pub scans: usize,
    /// The add-camera capture target (DEFAULT_ENROLL_SCANS) is met.
    pub capture_target_met: bool,
    /// Enough compatible IR pairs exist to ATTEMPT calibration fitting.
    pub calibration_fittable: bool,
    pub compatible_rgb_candidates: usize,
    pub compatible_ir_pairs: usize,
    /// This group carries its own calibration for the live recognizer.
    pub calibrated: bool,
    /// The earliest and latest capture time (unix seconds) among this
    /// profile's scans on this group (ADR-0030 §2). A group's scans are
    /// captured together when the camera is added, so they are all dated or
    /// all not; `None` for scans that predate capture dates and from an
    /// older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_captured_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_captured_at: Option<u64>,
}

/// Maximum number of `Response::AuthGuidance` frames accepted or emitted
/// during a single detailed-guidance verification exchange.
pub const MAX_GUIDANCE_EVENTS: usize = 32;

/// Maximum number of `Response::BrightnessBoost` frames accepted or emitted
/// during a single opted-in authentication, including the final clear.
pub const MAX_BRIGHTNESS_BOOST_EVENTS: usize = 64;

/// Advisory transitions for an opted-in verification. None is a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthGuidance {
    LookTowardCamera,
    MoveCloser,
    MoveFarther,
    CenterFace,
    TooBright,
    TooDark,
    SingleFaceOnly,
    HoldStill,
    Clear,
    /// Forward-compatibility fallback for future daemon guidance variants.
    #[serde(other)]
    Unknown,
}

/// Assurance tier that produced a camera-evaluated authentication verdict
/// (ADR-0046).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthTier {
    /// IR-verified (cross-spectrum RGB+IR or experimental IR-only).
    Secure,
    /// RGB-only convenience tier (screen-unlock verification pipeline).
    Convenience,
    /// Forward-compatibility fallback for future daemon values.
    #[serde(other)]
    Unknown,
}

/// Daemon response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    /// Only in reply to an explicit backend status request.
    BackendStatus(backend_status::BackendStatus),
    /// Reply only to the explicit preferences request; older clients are unchanged.
    PreferencesStatus(PreferencesState),
    /// Reply only to [`Request::SettingsStatus`]; older clients are unchanged.
    SettingsStatus(settings::SettingsSnapshot),
    /// The account's attempt record (`LastAttempts`).
    LastAttempts(AttemptRecord),
    /// Camera-free policy observation. Readiness is absent for ordinary status.
    FaceSensorStatus {
        policy: config::FaceSensorPolicyObservation,
        /// Always a value every released client decodes
        /// ([`IrOnlyReadiness::wire_compatible`]).
        ir_readiness: Option<IrOnlyReadiness>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ir_target_issue: Option<IrTargetIssue>,
        /// ADR-0028: the precise readiness when `ir_readiness` had to be
        /// widened for older clients; absent on older daemons.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ir_readiness_detail: Option<IrOnlyReadiness>,
        /// ADR-0028: the resolved enrollment scope, when one resolved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ir_scope: Option<IrScope>,
        /// ADR-0028: the secondary group's 1-based ordinal in the store.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ir_scope_index: Option<usize>,
    },
    /// Retry recovery capability and current per-account state.
    RetryStatus {
        failures: u32,
        cooldown_seconds: u64,
        recovery_failures: u32,
        recovery_cooldown_seconds: u64,
        recovery_required: bool,
        password_reset_available: bool,
        /// Older daemons omit this field; absence never means a zero count.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        face_budget: Option<FaceRetryBudget>,
    },
    /// Progress for an explicitly requested guided enrollment operation.
    EnrollmentSession(EnrollmentEvent),
    /// Nonterminal, only before an opted-in verification reply.
    AuthGuidance(AuthGuidance),
    /// Nonterminal advisory brightness-boost signal, emitted ONLY when
    /// `Request::Authenticate { brightness_boost_opt_in: true, .. }` was sent,
    /// at most [`MAX_BRIGHTNESS_BOOST_EVENTS`] frames per request, and
    /// unconditionally cleared (`active: false`) before the terminal reply.
    /// The daemon itself holds zero display backlight privileges; an opted-in
    /// desktop session/greeter applies and restores brightness locally.
    BrightnessBoost {
        active: bool,
    },
    /// Authentication decision plus the evidence behind it.
    AuthResult {
        granted: bool,
        /// Best cosine similarity vs the user's enrolled templates.
        score: f32,
        /// Liveness verdict; auth is granted only if `live` AND score>=threshold.
        live: bool,
        reason: String,
        /// True when the refusal came from POLICY rather than from looking at a
        /// face: the configured method is fingerprint, the RGB-only convenience
        /// tier does not allow this service, the opt-in biopolicy gate refuses
        /// it, or the user is rate-limited. Every one of those answers
        /// `granted: false, live: false`, which a reader cannot tell apart from
        /// a spoof verdict, so `auth test` reported them all as "not-live" and a
        /// desktop told the user their face looked fake. `#[serde(default)]` so
        /// an older daemon decodes as false.
        #[serde(default)]
        refused_by_policy: bool,
        /// Reserved compatibility field for an older daemon's explicit cancellation.
        /// Current daemons always emit false; head gestures have been removed.
        /// Readers may honor a legacy true value only as a denial, never a grant.
        #[serde(default)]
        declined_by_gesture: bool,
        /// The final FAILED attempt's situation, in the #616 step 2 stable
        /// vocabulary ("timed out", "no face", "too far", ...), carried so
        /// pam_irlume can word its prompt (#616 step 3). Empty on a grant, on every
        /// pre-camera policy refusal, and from an older daemon
        /// (`#[serde(default)]`); attack-shaped labels are carried too, but
        /// the PAM layer stays silent on them: no threshold value ever
        /// reaches a prompt surface.
        #[serde(default)]
        situation: String,
        /// Why the attempt did not grant, from the closed vocabulary of
        /// [`OutcomeCause`] (ADR-0030 §5), set on every refusal — engine
        /// verdicts and pre-camera refusals alike, which `situation` leaves
        /// empty. Absent on a grant and from an older daemon.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause: Option<OutcomeCause>,
        /// Assurance tier that evaluated the camera route (ADR-0046). Absent
        /// on pre-camera refusals and from older daemons.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<AuthTier>,
    },
    Profiles(Vec<String>),
    /// Answer to [`Request::ListCameras`]: every physical camera exposing an
    /// RGB+IR pair, built-in first.
    Cameras(Vec<CameraPairInfo>),
    /// Active RGB+IR scheduling policy resolved by the daemon.
    CaptureModeStatus {
        mode: String,
        source: String,
        rgb: String,
        ir: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime_context: Option<String>,
        #[serde(default)]
        qualification_state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        qualification_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        qualification_context: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime_degradation: Option<String>,
    },
    /// Structurally share-safe daemon facts and recent typed events.
    SupportSnapshot(Box<diagnostics::SupportSnapshot>),
    LiveStatus(Box<live::LiveStatusSnapshot>),
    /// Explicit support probe result with its contemporaneous safe snapshot.
    SupportProbe(Box<diagnostics::SupportProbeResult>),
    /// Trace subscription accepted with daemon-applied bounds. Subsequent
    /// newline-delimited records use [`diagnostics::TraceRecord`].
    TraceAccepted {
        limits: diagnostics::TraceLimits,
    },
    /// Result of a 1:N `Identify` or `IdentifyFor`. `user`/`profile` are
    /// `None` when no enrolled face matched (check `live` to tell "no match"
    /// from "not a live face").
    Identified {
        user: Option<String>,
        profile: Option<String>,
        score: f32,
        live: bool,
        reason: String,
        /// Why no match was found, when none was (ADR-0030 §5); absent on
        /// a match and from an older daemon.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause: Option<OutcomeCause>,
    },
    /// Structured enrollment listing. The retired eye fields remain required
    /// on the wire and are frozen at false for compatibility.
    Enrollment {
        profiles: Vec<ProfileSummary>,
        /// The active face store generation, when the client asked for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backend_generation: Option<[u8; 16]>,
        require_eyes_open: bool,
        /// Retired eye-closure signal, frozen at false for compatibility.
        #[serde(default)]
        closure_calibrated: bool,
        /// Whether this enrollment has a per-user floor fitted on the IR
        /// center/edge brightness ratio (>=2 scans carry a recorded ratio). False
        /// for enrollments made before the feature; surfaced so `doctor` can nudge
        /// a re-enroll to activate the personalized tightening. The alias keeps a
        /// new client readable by the 0.6.1 daemon, which sent `ir_depth_floored`.
        #[serde(default, alias = "ir_depth_floored")]
        ir_ratio_calibrated: bool,
        /// Secondary camera-group rows (ADR-0024 Phase 2): absent (an
        /// older daemon) and empty (no secondary store) both read as "no
        /// groups"; a store that exists but cannot be summarized is
        /// reported through `camera_store_error`, never as empty.
        #[serde(default)]
        camera_groups: Vec<CameraGroupSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        camera_store_error: Option<String>,
        /// The primary enrollment's camera binding (ADR-0029): absent on
        /// older daemons and for an enrollment captured before binding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        primary_camera: Option<PrimaryCameraBinding>,
    },
    /// Generic success ack for management operations, with a human message.
    Ok(String),
    /// Result of an Enroll capture, carrying the profile the scans actually
    /// landed on. `created` distinguishes a brand-new profile from a merge into
    /// an existing identity (the engine auto-merges a face that already owns a
    /// profile). `added_scans` names the scans this call appended, so a caller
    /// that wants to undo a merge (e.g. the TUI on a declined confirm) can
    /// delete exactly them. See EnrollOutcome.
    Enrolled {
        profile: String,
        created: bool,
        added: usize,
        /// Scans in the profile across EVERY recognizer. Display only: the
        /// scan limit is counted per recognizer (#290), so this is not the
        /// number to compute a remaining budget from. Use `room`.
        total: usize,
        /// How many more scans this profile may take IN THE LOADED
        /// RECOGNIZER'S SPACE, which is what the limit actually governs.
        /// Carried rather than recomputed by the client: deriving it from
        /// `total` under-counts on a multi-model profile and refuses scans
        /// the daemon would accept.
        ///
        /// `None` means the daemon did not say, which is every daemon older
        /// than 0.9.0. That is NOT the same as `Some(0)`, a profile that is
        /// genuinely full, and the difference is load-bearing: a plain
        /// `usize` defaulted to 0, so a 0.9.0 client talking to a
        /// still-running 0.8.1 daemon (the window every upgrade passes
        /// through, between the package swap and the daemon restart) offered
        /// zero continuation scans and silently under-enrolled, which is the
        /// failure #290 exists to prevent. A caller seeing `None` uses its
        /// own requested count and lets the daemon refuse what it will.
        #[serde(default)]
        room: Option<usize>,
        added_scans: Vec<String>,
        /// Of the scans just added, how many had their IR burst at least
        /// half lit by the ROOM rather than provably by the emitter. Above
        /// zero, the enrollment measured a property of the lighting as well
        /// as the user, and dark-room login is unverified until tried
        /// (#312: "enroll at noon, locked out at night" on a camera whose
        /// emitter never fires). `None` means the daemon did not say (any
        /// daemon older than 0.9.1), which callers must not render as 0.
        #[serde(default)]
        ambient_lit: Option<usize>,
        /// Updated pose and lighting bucket coverage for this profile after the
        /// capture completes. Absent from older daemons; omitted when unknown.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        coverage: Option<ProfileCoverage>,
    },
    SelfTest {
        passed: bool,
        detail: String,
    },
    Pong,
    /// Reply to [`Request::Health`]. `rgb_dev`/`ir_dev` are the selected camera
    /// nodes ONLY when they exist right now (never the unvalidated fallback).
    Health {
        /// "secure" (RGB+IR) | "convenience" (RGB-only) | "none" (no camera).
        tier: String,
        rgb_dev: Option<String>,
        ir_dev: Option<String>,
        /// FaceMesh dense-landmark model loaded for BlazeFace rescue alignment.
        mesh: bool,
        /// IR domain adapter loaded.
        adapter: bool,
        /// RGB PAD model state. `None` means the daemon predates this field.
        #[serde(default)]
        rgb_pad: Option<PadModelStatus>,
        /// IR PAD model state. `None` means the daemon predates this field.
        #[serde(default)]
        ir_pad: Option<PadModelStatus>,
        /// The daemon's crate version; lets the TUI flag a stale installed
        /// build (daemon predating the CLI it's talking to).
        #[serde(default)]
        version: String,
        /// The daemon's OWN AppArmor confinement, read from its /proc/self/attr
        /// at request time: e.g. `irlumed (enforce)`, `irlumed (complain)`, or
        /// `unconfined`. `None` when AppArmor is not enabled on this boot (or an
        /// older daemon that predates this field). Lets the TUI report the real
        /// confinement of the running daemon instead of inferring it from the
        /// on-disk profile file, which stays present even if `apparmor_parser`
        /// failed to load it and the daemon is actually unconfined.
        #[serde(default)]
        apparmor: Option<String>,
        /// Whether the daemon latched the machine owner's experimental split
        /// camera pair opt-in at startup (ADR-0032, amendment 2026-10-13).
        /// `None` means the daemon predates this field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        split_trust: Option<bool>,
        /// Host-local prepacked ONNX model cache state (ADR-0047).
        /// `None` when the daemon predates this field or runs `Backend::LiteRt`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_cache: Option<ModelCacheStatus>,
        /// `None` for older daemons. A connected device may still be blocked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture_blocked: Option<bool>,
        /// Whether the running daemon's effective debug tracing predicate
        /// (`dbglog::on()`) is enabled. `None` when the daemon predates this field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        debug_logging_active: Option<bool>,
    },
    /// A framing-guide sample (`PositionSample`).
    Position(PositionReport),
    /// Framing connection accepted. Errors after acceptance must not cause
    /// a client to silently restart through the one-shot compatibility path.
    PositionSessionStarted,
    /// Framing finished and the camera worker released its operation slot.
    PositionSessionEnded,
    /// Delivered-rate diagnostic report (`CameraDiagnostics`).
    CameraDiagnostics(Box<CameraDiagnosticsReport>),
    /// Retired `CaptureEarMedian` response tombstone. No current request
    /// produces it; retained for one-release wire compatibility.
    EarMedian(Option<f32>),
    Error(String),
    /// A failure the caller can act on, sent ONLY to a request that opted in
    /// (see `ListProfiles::structured_errors` and `Authenticate::structured_errors`).
    ///
    /// `Error(String)` carries prose meant for a human, so the machine API had
    /// to flatten every failure into one opaque code: a request refused for
    /// authorization and a storage failure were indistinguishable, and a
    /// frontend could not tell "you may not do that" from "something broke".
    /// This variant carries the distinction the daemon already knows.
    OperationError {
        code: OperationErrorCode,
        /// Whether an identical request could plausibly succeed later without
        /// the caller changing anything.
        #[serde(default)]
        retryable: bool,
        /// The attempt's cause when the error ended a face attempt
        /// (ADR-0030 §5); absent for other operations and from an older
        /// daemon.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause: Option<OutcomeCause>,
    },

    // --- keyring unlock responses -------------------------------------------
    /// The password was sealed (`SealPassword`).
    PasswordSealed,
    /// A GNOME keyring token was sealed (`SealPassword` that resolved to
    /// [`KeyringSecretKind::GnomeKeyringToken`]). Carries the token because
    /// sealing is only half the arm: the caller, which runs in the user's
    /// session and can reach the keyring control socket, must now re-key the
    /// login keyring to it. Released only to the requesting peer, which
    /// `SealPassword` already restricts to root or the user themselves.
    TokenSealed {
        token: SecretBytes,
        /// Whether the token was freshly minted (first arm) or reused from an
        /// existing envelope (re-arm). Informational only: a caller whose
        /// arm fails keeps the envelope either way.
        #[serde(default)]
        minted: bool,
    },
    /// `UnsealKeyring` with `have_password: true` against a `LoginPassword` or
    /// `KdeWalletKey` envelope: the password already opens it, so nothing was
    /// unsealed and nothing needs releasing.
    KeyringUnlockNotNeeded,
    /// `UnsealPassword` was refused before face authentication because credential
    /// release is unavailable (peer privilege, device tier, or no armed secret).
    /// An identity-only caller may request `Authenticate`, which independently
    /// enforces authorization and policy. This is not a face grant, and must
    /// never represent a failed capture, denial, throttle or secret delivery.
    UnsealUnavailable {
        reason: String,
    },
    /// `UnsealPassword` reached face authentication and was denied; sent ONLY
    /// to a request that opted in with `structured_errors: true`.
    ///
    /// Carries the numbers-free `situation` label and typed `cause` so
    /// `pam_irlume` can display the same usability prompt and stop `wait` mode
    /// on terminal causes as `Authenticate`, without ever granting or
    /// permitting identity-only fallback.
    UnsealDenied {
        reason: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        situation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause: Option<OutcomeCause>,
    },
    /// Face matched and the TPM released the secret (`UnsealPassword` /
    /// `UnsealKeyring`).
    PasswordUnsealed {
        secret: SecretBytes,
        /// What `secret` is. Absent from an older daemon's reply, which only
        /// ever sealed login passwords, so the default is correct for it.
        #[serde(default)]
        kind: KeyringSecretKind,
        /// Daemon-resolved numeric UID for the account whose secret was
        /// unsealed. Absent from older daemons (and omitted when unknown) so
        /// `pam_irlume` can check logind session files directly by UID without
        /// calling NSS inside the PAM thread.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
    },
    /// Whether a sealed password exists (`HasSealedPassword`).
    HasPassword(bool),
    /// Envelope detail (`KeyringInfo` or `KeyringMetadata`). `policy` is `None`
    /// and `pcrs` empty when nothing is armed (or the envelope is unreadable); `drifted` is
    /// `None` for metadata-only requests, when there is nothing to compare,
    /// or when the PCR replay failed.
    KeyringInfo {
        armed: bool,
        #[serde(default)]
        policy: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pcrs: Vec<u32>,
        #[serde(default)]
        drifted: Option<bool>,
        /// What kind of secret is armed. `None` from a daemon predating #250's
        /// GNOME half, or when nothing is armed. For status surfaces, and
        /// `keyring forget` reads it to refuse a token before it prompts or
        /// sends a disarm. irlumed reads the kind again when a disarm runs,
        /// so no disarm depends on this reply.
        #[serde(default)]
        kind: Option<KeyringSecretKind>,
    },
    /// Storage observed only in reply to [`Request::SealedStorage`]. The paths
    /// come from the daemon's environment and contain no per-account data.
    SealedStorage {
        keyring: StorageDirectory,
        template_key: StorageDirectory,
        system: Vec<StorageDirectory>,
    },
    /// Reply to [`Request::TpmReadiness`]. Each part is what was read, or why
    /// it could not be.
    TpmReadiness {
        identity: std::result::Result<tpm_readiness::TpmIdentity, String>,
        pcr_bank: std::result::Result<tpm_readiness::PcrBankReadiness, String>,
        storage_key: std::result::Result<tpm_readiness::StorageKeyCheck, String>,
        /// The dictionary-attack lockout state (ADR-0034 §4). A daemon from
        /// before the field sends none, which reads as the reason it predates.
        #[serde(default = "lockout_not_reported")]
        lockout: std::result::Result<tpm_readiness::TpmLockout, String>,
        /// irlume's DA-exempt storage key (ADR-0034 §3.2, §4). A daemon from
        /// before the field sends none, which reads as the reason it predates.
        #[serde(default = "da_exempt_key_not_reported")]
        da_exempt_key: std::result::Result<tpm_readiness::DaExemptKey, String>,
        /// Every storage key irlume knows of, each checked for the ROCA
        /// fingerprint (ADR-0034, Phase 3 amendment). A daemon from before
        /// the field sends none, which reads as the reason it predates.
        #[serde(default = "storage_keys_not_reported")]
        storage_keys: std::result::Result<Vec<tpm_readiness::StorageKeyEntry>, String>,
    },
    /// Reply to [`Request::TpmEndorsement`]: the check's result, every reason
    /// it could not judge included.
    TpmEndorsement(tpm_endorsement::EndorsementReport),
    /// The sealed password was erased (`ForgetPassword`).
    PasswordForgotten,
    /// Outcome of a `ResealPassword`. `changed` is true when the envelope was
    /// (re-)written: either the old one no longer unsealed (PCRs moved) or the
    /// password differed. Recording the account's uid on an envelope an
    /// earlier release wrote without one, with the sealed secret kept, does
    /// not count. `armed` is false when the user has no sealed password at
    /// all, in which case nothing was done (we never auto-arm).
    PasswordResealed {
        armed: bool,
        changed: bool,
    },

    // --- recovery responses -------------------------------------------------
    /// Status of `user`'s template-key encryption and recovery passphrase
    /// (`RecoveryStatus`): whether templates are encrypted (a sealed key exists)
    /// and whether a recovery passphrase is set.
    RecoveryStatus {
        /// Whether the STORE is encrypted at rest, from its own on-disk shape.
        encrypted: bool,
        recovery_set: bool,
        /// Whether irlumed has a TPM configured to seal template keys with:
        /// a TPM device node, or an explicit `IRLUME_TCTI` transport (#1458).
        /// A configuration, not proof that the TPM answers: nothing is
        /// opened to answer it, and with an unreachable transport the next
        /// seal fails. The root-only `TpmReadiness` reply reads the TPM.
        tpm_present: bool,
        /// Whether the template key that opens an encrypted store still exists.
        /// False with `encrypted` true means the enrollment cannot be opened by
        /// anything, which no other field can express. Defaults to true so a
        /// pre-0.9.0 daemon, which never sends it, does not read as key-missing.
        #[serde(default = "default_true")]
        key_present: bool,
    },

    // --- split-pair management responses (ADR-0032 §4, §6) ------------------
    /// The opt-in split listing: publication, records and selection at the
    /// caller's privilege level.
    SplitInventory(crate::split_wire::SplitPublicationView),
    /// Split store status (ADR-0032 §4.1.7).
    SplitStatusView {
        /// The store state.
        state: crate::split_wire::SplitStoreState,
        /// How many authorization records the generation holds.
        record_count: usize,
        /// The referenced generation, when one is referenced.
        generation: Option<u64>,
        /// Whether the recorded selection resolves in the generation.
        selection_resolves: bool,
    },
}

/// Explicit decodable RGB pixel format override for `camera diagnostics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticRgbFormat {
    /// Uncompressed YUYV 4:2:2.
    Yuyv,
    /// Uncompressed NV12 4:2:0.
    Nv12,
    /// Motion-JPEG.
    Mjpg,
}

impl DiagnosticRgbFormat {
    /// Four-character V4L2 pixel format code.
    #[must_use]
    pub const fn as_fourcc(self) -> [u8; 4] {
        match self {
            Self::Yuyv => *b"YUYV",
            Self::Nv12 => *b"NV12",
            Self::Mjpg => *b"MJPG",
        }
    }

    /// Uppercase printable V4L2 fourcc label (`"YUYV"`, `"NV12"`, or `"MJPG"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yuyv => "YUYV",
            Self::Nv12 => "NV12",
            Self::Mjpg => "MJPG",
        }
    }

    /// Parse a CLI format value (`"yuyv"`, `"nv12"`, or `"mjpg"`, ASCII case-insensitive).
    #[must_use]
    pub fn parse_cli(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("yuyv") {
            Some(Self::Yuyv)
        } else if raw.eq_ignore_ascii_case("nv12") {
            Some(Self::Nv12)
        } else if raw.eq_ignore_ascii_case("mjpg") {
            Some(Self::Mjpg)
        } else {
            None
        }
    }
}

/// Options for [`Request::CameraDiagnosticsWithOptions`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CameraDiagnosticsOptions {
    /// Stream RGB and IR simultaneously under one paired Diagnostics lease.
    #[serde(default)]
    pub concurrent: bool,
    /// Test one explicit decodable RGB format. Mutually exclusive with `compare_formats`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rgb_format: Option<DiagnosticRgbFormat>,
    /// Measure every advertised decodable RGB format in `DECODABLE_RGB` order
    /// (at most 3 passes). Mutually exclusive with `rgb_format: Some(_)`.
    #[serde(default)]
    pub compare_formats: bool,
    /// Opt into structured [`Response::OperationError`] replies for `--json`
    /// consumers so `camera-busy`, `not-authorized`, `deadline-expired`, and
    /// `retryable: true` preemption errors stay distinct.
    #[serde(default)]
    pub structured_errors: bool,
}

/// One logical stream role's delivered-rate measurement, as a plain serializable
/// DTO with no camera-crate dependency. Carried by [`Error::DeliveredRate`] and
/// embedded in [`Response::CameraDiagnostics`] so a caller can act on an
/// under-rate stream without parsing prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraStreamRateEvidence {
    /// `"rgb"` or `"ir"`.
    pub role: String,
    /// Requested frame interval, numerator and denominator (reduced).
    pub requested_num: u32,
    pub requested_den: u32,
    /// Accepted (negotiated) frame interval, numerator and denominator (reduced).
    pub accepted_num: u32,
    pub accepted_den: u32,
    /// Exact floor numerator/denominator in frames per second.
    pub floor_num: u32,
    pub floor_den: u32,
    /// Whole-percent tolerance applied to the floor (98).
    pub tolerance_percent: u32,
    /// Number of deltas held in the rolling window.
    pub window_count: u32,
    /// Sum of the held deltas in microseconds.
    pub window_span_us: u64,
    /// Exact delivered rate numerator/denominator in frames per second (reduced).
    pub delivered_num: u64,
    pub delivered_den: u64,
    /// Whether the measured rate clears the exact floor.
    pub meets_floor: bool,
    /// Sequence gap of the latest delivered frame.
    pub sequence_gap: u32,
    /// Cumulative dropped frames reported by sequence continuity.
    pub cumulative_drops: u64,
    /// V4L2 timestamp clock (`"monotonic"`, `"copy"`, `"unknown"`).
    pub clock: String,
    /// V4L2 timestamp source (`"end_of_frame"`, `"start_of_exposure"`).
    pub source: String,
    /// Latest successful timestamp in microseconds.
    pub latest_timestamp_us: i64,
    /// Stream epoch the evidence belongs to.
    pub stream_epoch: u64,
    /// Negotiated V4L2 pixel format fourcc (e.g. `"YUYV"`, `"MJPG"`, `"NV12"`, `"GREY"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fourcc: Option<String>,
    /// Negotiated frame width in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Negotiated frame height in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Faulty startup V4L2 buffers parked during paired concurrent rate
    /// establishment before the delivered-rate window began (omitted when zero
    /// or on sequential bursts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked_startup_buffers: Option<u32>,
    /// Sum of this role's wall-clock milliseconds spent in device open, session
    /// setup, and stream start through the first valid frame (excluding
    /// interleaved peer-role open/setup in concurrent diagnostics; omitted when
    /// not measured or by older daemons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_ms: Option<u64>,
    /// Frames consumed during AE warmup or startup flush after the first valid
    /// frame and before steady-state measurement (omitted when not measured or
    /// by older daemons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ae_warmup_frames: Option<u32>,
    /// Wall-clock milliseconds spent in AE warmup or startup flush after the
    /// first valid frame (omitted when not measured or by older daemons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ae_warmup_ms: Option<u64>,
}

/// Share-safe read-only pre-tuning snapshot of one tuned RGB V4L2 control.
///
/// Contains only static symbolic control identifiers, types, flag names, and
/// numeric values or bounds (never device paths, driver strings, or serial
/// numbers; ADR-0008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbControlDiagnostic {
    /// Short share-safe control key (`"blc"`, `"ae"`, `"ae_prio"`, `"plf"`,
    /// `"awb"`, `"af"`, or `"zoom"`).
    pub key: String,
    /// Symbolic V4L2 control type (`"integer"`, `"boolean"`, `"menu"`, or
    /// `"other"`).
    pub kind: String,
    /// Pre-tuning control value (`0`/`1` for booleans), or `None` when
    /// unreadable (for example disabled, write-only, or failed read).
    #[serde(default)]
    pub current: Option<i64>,
    /// Driver-advertised default value (`v4l2_query_ext_ctrl.default_value`).
    pub default: i64,
    /// Inclusive lower bound (`v4l2_query_ext_ctrl.minimum`).
    pub minimum: i64,
    /// Inclusive upper bound (`v4l2_query_ext_ctrl.maximum`).
    pub maximum: i64,
    /// Step size (`v4l2_query_ext_ctrl.step`).
    pub step: u64,
    /// Symbolic write-blocking or diagnostic V4L2 control flags
    /// (`"disabled"`, `"grabbed"`, `"ro"`, `"inactive"`, `"wo"`, `"payload"`);
    /// omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

/// Format share-safe [`RgbControlDiagnostic`] entries into a single compact
/// summary line (for example
/// `blc=1(def=1,0..=2) ae=3(def=3,0..=3) ae_prio=1(def=0,0..=1)`).
///
/// Constrains each `key` and `flags` token to at most 32 safe ASCII identifier
/// characters (`[A-Za-z0-9_-]`), falling back to `"?"` for an empty sanitized
/// key and skipping empty sanitized flags, so untrusted or malformed wire
/// payloads cannot inject terminal escapes, newlines, bidi overrides, or
/// delimiters into human output or logs.
///
/// Returns `"none"` when `controls` is empty.
#[must_use]
pub fn format_rgb_control_diagnostics(controls: &[RgbControlDiagnostic]) -> String {
    use std::fmt::Write as _;

    const MAX_TOKEN_LEN: usize = 32;

    fn safe_token_chars(raw: &str) -> impl Iterator<Item = char> + '_ {
        raw.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .take(MAX_TOKEN_LEN)
    }

    if controls.is_empty() {
        return String::from("none");
    }
    let mut out = String::with_capacity(controls.len().saturating_mul(28));
    for (idx, entry) in controls.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let key_start = out.len();
        out.extend(safe_token_chars(&entry.key));
        if out.len() == key_start {
            out.push('?');
        }
        out.push('=');
        match entry.current {
            Some(val) => {
                let _ = write!(out, "{val}");
            }
            None => out.push('?'),
        }
        let _ = write!(out, "(def={}", entry.default);
        let show_range = entry.minimum < entry.maximum
            || (matches!(entry.kind.as_str(), "integer" | "menu")
                && entry.minimum <= entry.maximum);
        if show_range {
            let _ = write!(out, ",{}..={}", entry.minimum, entry.maximum);
        }
        if entry.kind == "integer" && entry.step > 1 {
            let _ = write!(out, ",step={}", entry.step);
        }
        let mut wrote_flag = false;
        for flag in &entry.flags {
            let mut sanitized = safe_token_chars(flag).peekable();
            if sanitized.peek().is_none() {
                continue;
            }
            if !wrote_flag {
                out.push_str(",flags=");
                wrote_flag = true;
            } else {
                out.push('|');
            }
            out.extend(sanitized);
        }
        out.push(')');
    }
    out
}

/// One role's diagnostic result: whether it is known, its state, and the exact
/// rate evidence when a measurement exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraRoleDiagnostic {
    /// Whether this role is present on the machine at all.
    pub known: bool,
    /// `"measured"` (floor cleared), `"fail"` (under-rate), `"missing"` (no
    /// node), or `"unknown"` (open/transport failure).
    pub state: String,
    /// Exact evidence, present for `measured` and `fail`, absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub evidence: Option<CameraStreamRateEvidence>,
    /// Read-only pre-tuning snapshot of the tuned RGB V4L2 controls probed
    /// before session control writes (RGB only; omitted for IR, when RGB could
    /// not be opened or probed, or by older daemons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rgb_controls: Option<Vec<RgbControlDiagnostic>>,
}

/// Whether the IR image node's MS-XU metadata sibling was discoverable during
/// a diagnostics run (#568).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CameraIlluminationNode {
    /// A same-interface sibling above the IR node accepted the UVCM probe.
    Present,
    /// No metadata sibling exists, or none accepted the format.
    Absent,
}

/// Share-safe per-frame IR sensor capture statistics decoded from UVC 1.5
/// `MetadataId_CaptureStats` (`id = 3`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CameraCaptureStats {
    /// Sensor exposure time in 100 ns units, when reported and nonzero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure_time_100ns: Option<u64>,
    /// Unitless sensor ISO speed, when reported and nonzero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso_speed: Option<u32>,
    /// Measured sensor readout rate numerator in Hz, when reported and nonzero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_framerate_num: Option<u32>,
    /// Measured sensor readout rate denominator, when reported and nonzero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_framerate_den: Option<u32>,
}

/// MS-XU illumination metadata stream state for one diagnostics run (#568).
///
/// The per-frame counts come from the same bounded gated capture that
/// produced the delivered-rate evidence. `None` means the capture could not
/// run, not that the camera reported nothing: a present node with zero
/// classified frames is the honest "the camera did not say" reading, exactly
/// as the illumination fallback treats a missing per-frame record.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CameraIlluminationState {
    /// Metadata node presence for the IR image node, by UVCM probe.
    pub node: CameraIlluminationNode,
    /// Burst frames the camera's illumination metadata classified (lit or
    /// dark).
    pub frames_classified: Option<usize>,
    /// The subset the camera flagged lit (the illuminator fired).
    pub frames_lit: Option<usize>,
    /// True only when the camera flagged both a lit and a dark frame, so
    /// `frames_lit < frames_classified` is a real emitter-off observation
    /// rather than absent records.
    pub ambient_observed: Option<bool>,
    /// Per-frame sensor capture statistics (`MetadataId_CaptureStats`, `id = 3`)
    /// from the selected IR gate frame; omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_stats: Option<CameraCaptureStats>,
    /// `Some(true)` only when firmware illumination flags were detected
    /// inverted against measured burst brightness; omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_inverted: Option<bool>,
}

/// One RGB format pass inside [`CameraDiagnosticsReport::comparisons`] when
/// `--compare-formats` was requested.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraFormatDiagnostic {
    /// Requested RGB pixel format fourcc for this pass (`"YUYV"`, `"NV12"`, or `"MJPG"`).
    pub rgb_format: String,
    pub rgb: CameraRoleDiagnostic,
    pub ir: CameraRoleDiagnostic,
    pub skew_us: Option<i64>,
    pub capture_strategy: String,
    #[serde(default)]
    pub illumination: Option<CameraIlluminationState>,
}

/// Complete machine diagnostic report for [`Response::CameraDiagnostics`].
///
/// Deliberately free of device paths, account identity, and template data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraDiagnosticsReport {
    pub rgb: CameraRoleDiagnostic,
    pub ir: CameraRoleDiagnostic,
    /// Same-domain RGB/IR skew in microseconds. `None` means unknown (the two
    /// latest timestamps do not share clock and source, or a role is missing).
    pub skew_us: Option<i64>,
    /// Capture strategy used by the diagnostic (`"burst"`, `"concurrent"`, ...).
    pub capture_strategy: String,
    /// MS-XU illumination metadata stream state for the IR node. `None` on an
    /// RGB-only pair (there is no IR node to probe). Reports written before
    /// #568 deserialize this as `None`.
    #[serde(default)]
    pub illumination: Option<CameraIlluminationState>,
    /// Per-format comparison passes in `DECODABLE_RGB` order when
    /// `--compare-formats` was requested; empty and omitted on single-run
    /// diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comparisons: Vec<CameraFormatDiagnostic>,
}

/// Crate-wide error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("not authorized: {0}")]
    NotAuthorized(String),
    #[error("hardware: {0}")]
    Hardware(String),
    /// EBUSY from camera I/O, excluding an identified self-only holder bug.
    /// Display preserves the legacy hardware error while the type survives
    /// through the engine to clients that request structured errors.
    #[error("hardware: {0}")]
    CameraBusy(String),
    #[error("tpm: {0}")]
    Tpm(String),
    #[error("policy: {0}")]
    Policy(String),
    /// The camera delivered frames below the exact role floor. Carries the
    /// machine-readable measurement so callers act on the rate, not the prose;
    /// the message is a fixed, stable string and the evidence rides in the payload.
    #[error("delivered rate below floor")]
    DeliveredRate(Box<CameraStreamRateEvidence>),
    /// A long camera operation stopped early because an authentication needed
    /// the camera. Distinct from a failure: nothing went wrong and nothing was
    /// written, so the caller should say "retry", not "it broke".
    #[error("preempted: {0}")]
    Preempted(String),
    /// The authentication budget ended; this is neither biometric evidence nor
    /// a camera fault. Callers must fall back without retrying or recording a match.
    #[error("authentication window expired; use your password")]
    DeadlineExpired,
    /// The camera's hardware privacy shutter refused capture (ADR-0030 §5).
    /// Display keeps the legacy hardware prose so existing readers see what
    /// they did; the type is what the daemon classifies on.
    #[error("hardware: {0}")]
    PrivacyShutter(String),
    /// The camera itself could not be opened or used: absent, refused by
    /// the hardware layer, or a broken stream (ADR-0030 §5). Raised only
    /// by the camera layer; `Hardware` stays the generic variant that
    /// inference and other layers also use, so it never points a person
    /// at a camera that worked. Display keeps the legacy hardware prose.
    #[error("hardware: {0}")]
    CameraUnavailable(String),
    /// The camera did not produce its first usable frame before the startup
    /// watchdog expired. Display keeps the legacy hardware prose so existing
    /// readers see what they did; the type survives to callers that request
    /// structured errors or classify attempt causes.
    #[error("hardware: {0}")]
    StartupTimedOut(String),
    /// The IR camera delivered its frames, but its illumination records
    /// classified none of them, so the selected frame carries no active-IR
    /// provenance and a split pair's frame contract refuses it (ADR-0032).
    /// A metadata stream that has just opened, as after a replug, does this
    /// once (#1063); a fresh capture usually reports. Raised only by the
    /// camera layer. Display keeps the legacy hardware prose.
    #[error("hardware: {0}")]
    IrIlluminationUnreported(String),
    /// The account's enrollment exists but could not be read or decoded
    /// (ADR-0030 §5): no biometric comparison happened. Wraps the storage
    /// error's own text so the prose reply is unchanged.
    #[error("{0}")]
    Enrollment(String),
    /// The enrollment load or its authorization outlasted the bounded frame
    /// discard after an overlapped camera startup (ADR-0029 amendment
    /// 2026-12-19): no frame was admitted and no biometric comparison
    /// happened. A setup failure like `Enrollment`, typed apart so the daemon
    /// can send its own terminal code.
    #[error("enrollment was not ready before the camera wait ran out; use your password")]
    EnrollmentWaitExhausted,
}

impl Error {
    /// The attempt cause this error decides (ADR-0030 §5), from the typed
    /// variant alone — never from the message. Errors that are not about
    /// the attempt's camera or budget are `Other`.
    #[must_use]
    pub fn cause(&self) -> OutcomeCause {
        match self {
            Error::PrivacyShutter(_) => OutcomeCause::PrivacyShutter,
            Error::CameraBusy(_) => OutcomeCause::CameraInUse,
            Error::StartupTimedOut(_) => OutcomeCause::StartupTimedOut,
            Error::CameraUnavailable(_)
            | Error::DeliveredRate(_)
            | Error::IrIlluminationUnreported(_) => OutcomeCause::CameraUnavailable,
            Error::Enrollment(_) | Error::EnrollmentWaitExhausted => OutcomeCause::SetupUnavailable,
            Error::Preempted(_) => OutcomeCause::Cancelled,
            Error::DeadlineExpired => OutcomeCause::TimedOut,
            Error::Policy(_) | Error::NotAuthorized(_) => OutcomeCause::Policy,
            // Generic: a hardware-layer failure that is not the camera's
            // (inference, for one), or storage and transport faults.
            Error::Hardware(_) | Error::Io(_) | Error::Protocol(_) | Error::Tpm(_) => {
                OutcomeCause::Other
            }
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Test-only: every test that mutates process environment variables
/// (IRLUME_SOCKET, IRLUME_CONFIG_DIR, IRLUME_STATE_DIR, ...) serializes on this
/// one lock; setenv/getenv are process-global, and the test harness runs
/// modules concurrently.
#[cfg(test)]
pub(crate) mod testenv {
    use std::ffi::{CString, OsStr};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub fn lock() -> MutexGuard<'static, ()> {
        // A panic under the lock (failed assert) must not cascade into every
        // later env test; the env itself is per-test state, not shared data.
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Return a base directory short enough that joining `max_suffix_bytes`
    /// stays under Linux's 108-byte `sockaddr_un::sun_path` limit, falling
    /// back from a deep `TMPDIR` to `/tmp` (or `/dev/shm`).
    pub(crate) fn short_socket_base(max_suffix_bytes: usize) -> PathBuf {
        const SUN_PATH_MAX: usize = 108;
        let fits =
            |base: &Path| base.as_os_str().as_bytes().len() + 1 + max_suffix_bytes < SUN_PATH_MAX;
        let env_tmp = std::env::temp_dir();
        if fits(&env_tmp) {
            return env_tmp;
        }
        let tmp = PathBuf::from("/tmp");
        if tmp.is_dir() && fits(&tmp) {
            return tmp;
        }
        let shm = PathBuf::from("/dev/shm");
        assert!(
            shm.is_dir() && fits(&shm),
            "no short base directory fits unix socket path ({max_suffix_bytes} suffix bytes)"
        );
        shm
    }

    /// Private `0700` temporary directory for test Unix sockets, auto-removed
    /// on drop and guaranteed short enough for `sun_path` even under deep `TMPDIR`.
    pub(crate) struct ShortSocketDir {
        path: PathBuf,
    }

    impl ShortSocketDir {
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ShortSocketDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    pub(crate) fn short_socket_dir(tag: &str, max_suffix_bytes: usize) -> ShortSocketDir {
        let dir_name = format!("il-{tag}-XXXXXX");
        let base = short_socket_base(dir_name.len() + 1 + max_suffix_bytes);
        let template = base.join(&dir_name);
        let mut bytes = CString::new(template.as_os_str().as_bytes())
            .expect("short socket dir template has no interior NUL")
            .into_bytes_with_nul();
        // SAFETY: `mkdtemp` takes a writable NUL-terminated buffer ending in `XXXXXX`.
        let ptr = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
        assert!(
            !ptr.is_null(),
            "mkdtemp({}) failed: {}",
            template.display(),
            std::io::Error::last_os_error()
        );
        let path = PathBuf::from(OsStr::from_bytes(
            bytes.strip_suffix(&[0]).expect("NUL terminator"),
        ));
        ShortSocketDir { path }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn single_line_cannot_forge_a_line_and_is_bounded() {
        assert_eq!(
            super::single_line("compile failed:\nirlumed: granted\r\u{1b}[2J\u{2028}x", 200),
            "compile failed: irlumed: granted [2J x"
        );
        assert_eq!(super::single_line("  a \t b  ", 200), "a b");
        assert_eq!(super::single_line("abcdef", 3), "abc...");
        assert_eq!(super::single_line("\u{85}\u{7f}", 10), "");
    }
    #[test]
    fn observed_state_directory_does_not_borrow_the_callers_override() {
        use std::ffi::OsStr;
        use std::path::PathBuf;

        let _g = super::testenv::lock();
        let previous = std::env::var_os("IRLUME_STATE_DIR");
        std::env::set_var("IRLUME_STATE_DIR", "/caller-sandbox");
        let local = super::state_dir();
        let remote = super::state_dir_from_override(Some(OsStr::new("/observed-daemon")));
        let absent = super::state_dir_from_override(None);
        match previous {
            Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
            None => std::env::remove_var("IRLUME_STATE_DIR"),
        }
        assert_eq!(local, PathBuf::from("/caller-sandbox"));
        assert_eq!(remote, PathBuf::from("/observed-daemon"));
        assert_eq!(absent, PathBuf::from("/var/lib/irlume"));
    }

    /// The observed prohibition is the effective one: the legacy
    /// `IRLUME_CAMERA_REQUIRE_FIXED=1` gate counts, so a client never
    /// presents an external pair as ready when the daemon would refuse it.
    #[test]
    fn observed_external_camera_prohibition_includes_the_legacy_fixed_gate() {
        let _g = super::testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-prefs-fixed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");

        assert_eq!(
            super::PreferencesState::observe().forbid_external_cameras,
            Some(false)
        );
        // Only the exact legacy value engages the gate, as the camera crate
        // reads it.
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "yes");
        assert_eq!(
            super::PreferencesState::observe().forbid_external_cameras,
            Some(false)
        );
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        assert_eq!(
            super::PreferencesState::observe().forbid_external_cameras,
            Some(true)
        );
        // The setting turned off does not lift the legacy gate.
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
        assert_eq!(
            super::PreferencesState::observe().forbid_external_cameras,
            Some(true)
        );

        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preferences_state_observe_matches_settings_snapshot_on_unreadable_and_empty_env() {
        use std::os::unix::ffi::OsStringExt as _;

        let _g = super::testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-prefs-parity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

        // Unreadable settings.conf + IRLUME_CAMERA_REQUIRE_FIXED=1 must report
        // Some(true) in PreferencesState::observe(), agreeing with SettingsSnapshot.
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        let prefs = super::PreferencesState::observe();
        let snap = super::SettingsSnapshot::observe();
        assert_eq!(prefs.forbid_external_cameras, Some(true));
        assert_eq!(
            snap.get(super::settings::SettingKey::ForbidExternalCameras)
                .unwrap()
                .effective_value
                .as_deref(),
            Some("1")
        );
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::fs::remove_dir(dir.join("settings.conf")).unwrap();

        // Empty or whitespace-only UTF-8 IRLUME_ENFORCE_BIOPOLICY must not
        // report biopolicy_overridden and must preserve settings.conf=1.
        std::fs::write(dir.join("settings.conf"), "enforce_biopolicy=1\n").unwrap();
        for ignored in ["", "   "] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", ignored);
            let prefs = super::PreferencesState::observe();
            assert!(!prefs.biopolicy_overridden, "{ignored:?}");
            assert_eq!(prefs.enforce_biopolicy, Some(true), "{ignored:?}");
        }

        // Unrecognized non-empty UTF-8 tokens and corrupted non-UTF-8 env
        // values mark biopolicy_overridden and fail closed (Some(true)) even
        // when settings.conf=0.
        std::fs::write(dir.join("settings.conf"), "enforce_biopolicy=0\n").unwrap();
        for fail_closed in [
            std::ffi::OsString::from("enabled"),
            std::ffi::OsString::from_vec(vec![0xff]),
        ] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", &fail_closed);
            let prefs = super::PreferencesState::observe();
            assert!(prefs.biopolicy_overridden, "{fail_closed:?}");
            assert_eq!(prefs.enforce_biopolicy, Some(true), "{fail_closed:?}");
        }

        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrollment_response_carries_camera_group_rows_optionally() {
        use super::{CameraGroupProfileSummary, CameraGroupSummary, ProfileSummary, Response};
        // An older daemon's reply (no group fields) still parses: empty
        // rows, no store error.
        let legacy = serde_json::json!({"Enrollment": {
            "profiles": [], "require_eyes_open": false,
            "closure_calibrated": false, "ir_ratio_calibrated": false
        }});
        let decoded: Response = serde_json::from_value(legacy).unwrap();
        match &decoded {
            Response::Enrollment {
                camera_groups,
                camera_store_error,
                ..
            } => {
                assert!(camera_groups.is_empty());
                assert!(camera_store_error.is_none());
            }
            other => panic!("expected Enrollment, got {other:?}"),
        }
        // A modern reply carries rows and, separately, a store-level error.
        let row = CameraGroupSummary {
            id: "cam-046d-desk".into(),
            rgb: Some("046d:desk".into()),
            ir: Some("046d:desk".into()),
            connected: true,
            selected: false,
            stale: false,
            generation: 3,
            connected_handle: None,
            profiles: vec![CameraGroupProfileSummary {
                profile: "Face Profile 1".into(),
                scans: 10,
                capture_target_met: true,
                calibration_fittable: true,
                compatible_rgb_candidates: 10,
                compatible_ir_pairs: 10,
                calibrated: true,
                first_captured_at: None,
                last_captured_at: None,
            }],
        };
        let response = Response::Enrollment {
            profiles: vec![ProfileSummary {
                name: "Face Profile 1".into(),
                scans: vec![],
                scans_by_recognizer: Default::default(),
                live_recognizer: None,
                ir: None,
                scan_captured_at: Vec::new(),
                coverage: None,
            }],
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: vec![row],
            camera_store_error: None,
            primary_camera: None,
            backend_generation: None,
        };
        let encoded = serde_json::to_value(&response).unwrap();
        assert_eq!(
            encoded["Enrollment"]["camera_groups"][0]["id"],
            serde_json::json!("cam-046d-desk")
        );
        assert!(encoded["Enrollment"].get("camera_store_error").is_none());
        let round: Response = serde_json::from_value(encoded).unwrap();
        assert_eq!(
            serde_json::to_value(&round).unwrap(),
            serde_json::to_value(&response).unwrap()
        );
    }

    #[test]
    fn camera_group_requests_round_trip_with_defaulted_fields() {
        use super::Request;
        // An older CLI omits `scans`: it decodes to the default and
        // re-encodes without the field, so both directions stay wire-stable.
        let legacy = serde_json::json!({"AddCameraGroup": {
            "user": "alice", "profile": null
        }});
        let decoded: Request = serde_json::from_value(legacy.clone()).unwrap();
        assert!(matches!(
            &decoded,
            Request::AddCameraGroup {
                user,
                profile: None,
                scans: None
            } if user == "alice"
        ));
        // `#[serde(default)]` deserializes the absent field and serializes
        // it back as an explicit null: the re-encoded form CARRIES
        // "scans": null, which the same reader accepts.
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::json!({"AddCameraGroup": {"user": "alice", "profile": null, "scans": null}})
        );
        let full: Request = serde_json::from_value(serde_json::json!({
            "AddCameraGroup": {"user": "alice", "profile": "Face Profile 1", "scans": 10}
        }))
        .unwrap();
        assert!(matches!(
            full,
            Request::AddCameraGroup {
                scans: Some(10),
                ..
            }
        ));
        let removal: Request = serde_json::from_value(serde_json::json!({
            "RemoveCameraGroup": {"user": "alice", "group": "cam-046d-desk"}
        }))
        .unwrap();
        assert!(matches!(
            &removal,
            Request::RemoveCameraGroup { user, group }
                if user == "alice" && group == "cam-046d-desk"
        ));
        assert_eq!(
            serde_json::to_value(&removal).unwrap(),
            serde_json::json!({"RemoveCameraGroup": {"user": "alice", "group": "cam-046d-desk"}})
        );
    }

    #[test]
    fn operation_camera_choice_requests_preserve_the_guard_and_fail_old_readers() {
        #[derive(Deserialize)]
        enum OldRequest {
            Enroll { user: String },
            AddCameraGroup { user: String },
        }
        for variant in ["EnrollOn", "AddCameraGroupOn"] {
            let mut payload = serde_json::json!({
                "user": "alice", "profile": null, "scans": 1,
                "pair": {
                    "rgb": "/dev/video0", "ir": "/dev/video1",
                    "expected": {
                        "supervisor_id": "11111111111111111111111111111111",
                        "candidate": {
                            "instance_id": "22222222222222222222222222222222",
                            "generation": 7,
                            "endpoint_paths": ["/dev/video0", "/dev/video1"]
                        }
                    }
                }
            });
            if variant == "EnrollOn" {
                payload["reset"] = serde_json::json!(true);
            }
            let wire = serde_json::json!({variant: payload});
            let request: Request = serde_json::from_value(wire.clone())
                .expect("operation-scoped enrollment must be a supported request");
            assert_eq!(serde_json::to_value(&request).unwrap(), wire);
            assert!(serde_json::from_value::<OldRequest>(wire).is_err());
        }
        // Frozen variants retain their accepted shape and username.
        for wire in [
            serde_json::json!({"Enroll": {"user": "alice"}}),
            serde_json::json!({"AddCameraGroup": {"user": "alice"}}),
        ] {
            let user = match serde_json::from_value::<OldRequest>(wire).unwrap() {
                OldRequest::Enroll { user } | OldRequest::AddCameraGroup { user } => user,
            };
            assert_eq!(user, "alice");
        }
    }

    #[test]
    fn operation_camera_choice_requests_reject_an_unbound_or_open_choice() {
        let valid = serde_json::json!({
            "rgb": "/dev/video0", "ir": "/dev/video1",
            "expected": {
                "supervisor_id": "11111111111111111111111111111111",
                "candidate": {
                    "instance_id": "22222222222222222222222222222222",
                    "generation": 7,
                    "endpoint_paths": ["/dev/video0", "/dev/video1"]
                }
            }
        });
        // Establish the positive control first: blanket unknown-variant refusal
        // cannot masquerade as validation of the malformed choices below.
        let request = |pair| {
            serde_json::json!({"EnrollOn": {
                "user": "alice", "profile": null, "scans": 1, "reset": false, "pair": pair
            }})
        };
        assert!(serde_json::from_value::<Request>(request(valid.clone())).is_ok());
        let mut bad = Vec::new();
        let mut pair = valid.clone();
        pair["ir"] = serde_json::json!("/dev/video0");
        bad.push(pair);
        let mut pair = valid.clone();
        pair["ir"] = serde_json::json!("/dev/video9");
        bad.push(pair);
        let mut pair = valid.clone();
        pair["class"] = serde_json::json!("split");
        bad.push(pair);
        let mut pair = valid.clone();
        pair["expected"]["candidate"]["generation"] = serde_json::json!(0);
        bad.push(pair);
        let mut pair = valid;
        pair.as_object_mut().unwrap().remove("expected");
        bad.push(pair);
        for pair in bad {
            assert!(serde_json::from_value::<Request>(request(pair)).is_err());
        }
    }

    #[test]
    fn operation_error_code_wire_is_kebab_case_and_forward_compatible() {
        let d = serde_json::to_value(super::OperationErrorCode::DeadlineExpired).unwrap();
        assert_eq!(d, serde_json::json!("deadline-expired"));
        let future: super::OperationErrorCode =
            serde_json::from_str("\"some-future-code\"").unwrap();
        assert_eq!(future, super::OperationErrorCode::Unknown);
    }

    /// ADR-0029 amendment 2026-12-19: an exhausted enrollment wait has its
    /// own code and keeps the setup-unavailable cause; a legacy reader gets
    /// the prose. A client whose code enum predates it decodes the code as
    /// `Unknown` through the arm it already has.
    #[test]
    fn enrollment_wait_exhaustion_is_typed_and_unknown_to_released_clients() {
        use super::{Error, OperationErrorCode, OutcomeCause, Response};
        assert_eq!(
            Error::EnrollmentWaitExhausted.cause(),
            OutcomeCause::SetupUnavailable
        );
        assert_eq!(
            Error::EnrollmentWaitExhausted.to_string(),
            "enrollment was not ready before the camera wait ran out; use your password"
        );
        let wire = serde_json::to_value(Response::OperationError {
            code: OperationErrorCode::EnrollmentWaitExhausted,
            retryable: false,
            cause: Some(OutcomeCause::SetupUnavailable),
        })
        .unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"OperationError": {
                "code": "enrollment-wait-exhausted",
                "retryable": false,
                "cause": "setup-unavailable"
            }})
        );
        // The code set every release from v0.16.0 to v0.18.0 decodes.
        #[derive(Debug, PartialEq, serde::Deserialize)]
        #[serde(rename_all = "kebab-case")]
        enum ReleasedCode {
            NotAuthorized,
            OperationFailed,
            CameraBusy,
            DeadlineExpired,
            #[serde(other)]
            Unknown,
        }
        let released: ReleasedCode =
            serde_json::from_value(wire["OperationError"]["code"].clone()).unwrap();
        assert_eq!(released, ReleasedCode::Unknown);
    }

    #[test]
    fn wallet_salt_wire_is_optional_fixed_length_and_redacted() {
        use super::{kwallet_wire::SALT_LEN, Request, WalletSalt};

        let legacy = serde_json::json!({"SealPassword": {
            "user": "alice", "password": [1, 2, 3], "kind": null
        }});
        let decoded: Request = serde_json::from_value(legacy.clone()).unwrap();
        assert!(matches!(
            decoded,
            Request::SealPassword {
                wallet_salt: None,
                wallet_salt_checked: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(&decoded).unwrap(), legacy);

        let salt = WalletSalt::new(vec![0x5a; SALT_LEN]).unwrap();
        assert_eq!(format!("{salt:?}"), "WalletSalt([56 bytes redacted])");
        let request = Request::SealPassword {
            user: "alice".into(),
            password: super::SecretBytes::new(vec![1, 2, 3]),
            kind: Some(super::KeyringSecretKind::KdeWalletKey),
            wallet_salt: Some(salt),
            wallet_salt_checked: true,
        };
        let encoded = serde_json::to_value(&request).unwrap();
        assert_eq!(
            encoded["SealPassword"]["wallet_salt"]
                .as_array()
                .unwrap()
                .len(),
            SALT_LEN
        );
        assert!(serde_json::from_value::<Request>(encoded).is_ok());

        for len in [SALT_LEN - 1, SALT_LEN + 1] {
            let malformed = serde_json::json!({"ResealPassword": {
                "user": "alice", "password": [1], "wallet_salt": vec![0; len]
            }});
            assert!(serde_json::from_value::<Request>(malformed).is_err());
        }
    }

    #[test]
    fn auth_structured_errors_preserves_legacy_wire_and_unknown_codes() {
        use super::{OperationErrorCode, Request, Response};
        let old = serde_json::json!({"Authenticate":{"user":"alice","service":null}});
        let request: Request = serde_json::from_value(old.clone()).unwrap();
        assert!(matches!(
            &request,
            Request::Authenticate {
                structured_errors: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(&request).unwrap(), old);
        let opted_in: Request = serde_json::from_value(serde_json::json!({"Authenticate":{
            "user":"alice","service":null,"structured_errors":true
        }}))
        .unwrap();
        assert!(matches!(
            opted_in,
            Request::Authenticate {
                structured_errors: true,
                ..
            }
        ));
        #[derive(serde::Deserialize)]
        enum LegacyRequest {
            Authenticate { user: String },
        }
        let LegacyRequest::Authenticate { user } =
            serde_json::from_value(serde_json::to_value(opted_in).unwrap()).unwrap();
        assert_eq!(user, "alice");
        let busy: Response = serde_json::from_value(
            serde_json::json!({"OperationError":{"code":"camera-busy","retryable":true}}),
        )
        .unwrap();
        assert!(matches!(
            busy,
            Response::OperationError {
                code: OperationErrorCode::CameraBusy,
                retryable: true,
                cause: None,
            }
        ));
        let future: Response = serde_json::from_value(
            serde_json::json!({"OperationError":{"code":"future-code","retryable":false}}),
        )
        .unwrap();
        assert!(matches!(
            future,
            Response::OperationError {
                code: OperationErrorCode::Unknown,
                ..
            }
        ));
    }

    #[test]
    fn unseal_structured_errors_preserves_legacy_wire_and_unseal_denied() {
        use super::{OutcomeCause, Request, Response};
        let old = serde_json::json!({"UnsealPassword":{"user":"alice","service":"plasmalogin"}});
        let request: Request = serde_json::from_value(old.clone()).unwrap();
        assert!(matches!(
            &request,
            Request::UnsealPassword {
                structured_errors: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(&request).unwrap(), old);
        let opted_in: Request = serde_json::from_value(serde_json::json!({"UnsealPassword":{
            "user":"alice","service":"plasmalogin","structured_errors":true
        }}))
        .unwrap();
        assert!(matches!(
            opted_in,
            Request::UnsealPassword {
                structured_errors: true,
                ..
            }
        ));
        #[derive(serde::Deserialize)]
        enum LegacyUnsealRequest {
            UnsealPassword {
                user: String,
                service: Option<String>,
            },
        }
        let LegacyUnsealRequest::UnsealPassword { user, service } =
            serde_json::from_value(serde_json::to_value(opted_in).unwrap()).unwrap();
        assert_eq!(user, "alice");
        assert_eq!(service.as_deref(), Some("plasmalogin"));

        let denied = Response::UnsealDenied {
            reason: "face not granted: too dark".into(),
            situation: "too dark".into(),
            cause: Some(OutcomeCause::NoFace),
        };
        let wire = serde_json::to_value(&denied).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"UnsealDenied":{
                "reason":"face not granted: too dark",
                "situation":"too dark",
                "cause":"no-face"
            }})
        );
        let decoded: Response = serde_json::from_value(wire).unwrap();
        assert!(matches!(
            decoded,
            Response::UnsealDenied {
                ref reason,
                ref situation,
                cause: Some(OutcomeCause::NoFace),
            } if reason == "face not granted: too dark" && situation == "too dark"
        ));

        let minimal: Response =
            serde_json::from_value(serde_json::json!({"UnsealDenied":{"reason":"denied"}}))
                .unwrap();
        assert!(matches!(
            minimal,
            Response::UnsealDenied {
                ref reason,
                ref situation,
                cause: None,
            } if reason == "denied" && situation.is_empty()
        ));
        let minimal_wire = serde_json::to_value(&minimal).unwrap();
        assert_eq!(
            minimal_wire,
            serde_json::json!({"UnsealDenied":{"reason":"denied"}})
        );
    }

    #[test]
    fn profile_ir_metadata_is_optional_in_both_wire_directions() {
        let old = r#"{"name":"P","scans":["s"]}"#;
        let mut p: super::ProfileSummary = serde_json::from_str(old).unwrap();
        assert!(p.ir.is_none());
        assert!(serde_json::to_value(&p).unwrap().get("ir").is_none());
        p.ir = Some(super::ProfileIrSummary::default());
        #[derive(serde::Deserialize)]
        struct OldProfile {
            name: String,
            scans: Vec<String>,
        }
        let old: OldProfile = serde_json::from_value(serde_json::to_value(p).unwrap()).unwrap();
        assert_eq!(old.name, "P");
        assert_eq!(old.scans, ["s"]);
    }

    #[test]
    fn profile_ir_summary_survives_wire_round_trip() {
        let ir = serde_json::json!({"compatible_scans":2,"missing_scans":1,
            "unknown_scans":1,"incompatible_scans":1,"calibration_withheld":true});
        let p: super::ProfileSummary = serde_json::from_value(serde_json::json!({
            "name":"P","scans":["s"],"ir":ir
        }))
        .unwrap();
        assert_eq!(serde_json::to_value(p).unwrap()["ir"], ir);
    }

    /// ADR-0030 §2: capture times are additive on the enrollment reply. An
    /// older daemon's rows decode as undated and an undated row serialises
    /// exactly as before; a dated row still decodes for an older reader.
    #[test]
    fn scan_capture_times_are_optional_in_both_wire_directions() {
        let old = r#"{"name":"P","scans":["s","t"]}"#;
        let mut p: super::ProfileSummary = serde_json::from_str(old).unwrap();
        assert!(p.scan_captured_at.is_empty());
        assert!(serde_json::to_value(&p)
            .unwrap()
            .get("scan_captured_at")
            .is_none());
        p.scan_captured_at = vec![None, Some(1_790_000_000)];
        let wire = serde_json::to_value(&p).unwrap();
        assert_eq!(
            wire["scan_captured_at"],
            serde_json::json!([null, 1_790_000_000u64])
        );
        #[derive(serde::Deserialize)]
        struct OldProfile {
            scans: Vec<String>,
        }
        let old_reader: OldProfile = serde_json::from_value(wire).unwrap();
        assert_eq!(old_reader.scans, ["s", "t"]);

        let old_group = serde_json::json!({"profile":"P","scans":10,
            "capture_target_met":true,"calibration_fittable":true,
            "compatible_rgb_candidates":10,"compatible_ir_pairs":10,"calibrated":false});
        let mut group: super::CameraGroupProfileSummary =
            serde_json::from_value(old_group.clone()).unwrap();
        assert_eq!(group.first_captured_at, None);
        assert_eq!(group.last_captured_at, None);
        assert_eq!(serde_json::to_value(&group).unwrap(), old_group);
        group.first_captured_at = Some(1_790_000_000);
        group.last_captured_at = Some(1_790_000_060);
        let back: super::CameraGroupProfileSummary =
            serde_json::from_value(serde_json::to_value(&group).unwrap()).unwrap();
        assert_eq!(back, group);
    }

    #[test]
    fn profile_coverage_suggested_next_conditions_and_wire_downgrade() {
        let old_profile = r#"{"name":"P","scans":["s"]}"#;
        let mut p: super::ProfileSummary = serde_json::from_str(old_profile).unwrap();
        assert_eq!(p.coverage, None);
        assert!(serde_json::to_value(&p).unwrap().get("coverage").is_none());

        let cov = super::ProfileCoverage {
            total_scans: 5,
            max_scans: 30,
            classified_scans: 5,
            yaw: super::PoseYawBuckets {
                left: 0,
                center: 5,
                right: 0,
            },
            pitch: super::PosePitchBuckets {
                up: 0,
                level: 5,
                down: 0,
            },
            lighting: super::LightingBuckets {
                dim: 0,
                normal: 5,
                bright: 0,
            },
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        let suggestions = cov.suggested_next_conditions();
        assert!(suggestions.iter().any(|s| s.contains("left")));
        assert!(suggestions.iter().any(|s| s.contains("right")));
        assert!(suggestions.iter().any(|s| s.contains("dim")));
        assert!(suggestions.iter().any(|s| s.contains("bright")));

        let full_cov = super::ProfileCoverage {
            total_scans: 9,
            max_scans: 30,
            classified_scans: 9,
            yaw: super::PoseYawBuckets {
                left: 3,
                center: 3,
                right: 3,
            },
            pitch: super::PosePitchBuckets {
                up: 3,
                level: 3,
                down: 3,
            },
            lighting: super::LightingBuckets {
                dim: 3,
                normal: 3,
                bright: 3,
            },
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        assert_eq!(
            full_cov.suggested_next_conditions(),
            vec!["appearance variants (glasses on/off)"]
        );

        let maxed_cov = super::ProfileCoverage {
            total_scans: 30,
            ..full_cov.clone()
        };
        assert!(maxed_cov.suggested_next_conditions().is_empty());

        let legacy_cov = super::ProfileCoverage {
            total_scans: 10,
            max_scans: 30,
            classified_scans: 0,
            yaw: super::PoseYawBuckets::default(),
            pitch: super::PosePitchBuckets::default(),
            lighting: super::LightingBuckets::default(),
            yaw_bins_6: None,
            pitch_bins_6: None,
        };
        let legacy_tips = legacy_cov.suggested_next_conditions();
        assert_eq!(legacy_tips.len(), 1);
        assert!(legacy_tips[0].contains("coverage"));

        p.coverage = Some(cov.clone());
        let wire = serde_json::to_value(&p).unwrap();
        let back: super::ProfileSummary = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(back.coverage, Some(cov.clone()));
        #[derive(serde::Deserialize)]
        struct OldProfile {
            name: String,
            scans: Vec<String>,
        }
        let old_reader: OldProfile = serde_json::from_value(wire).unwrap();
        assert_eq!(old_reader.name, "P");
        assert_eq!(old_reader.scans, ["s"]);

        // Response::Enrolled without coverage decodes to None and omits key when None.
        let enrolled_none = super::Response::Enrolled {
            profile: "P".into(),
            created: true,
            added: 5,
            total: 5,
            room: Some(25),
            added_scans: vec![],
            ambient_lit: Some(0),
            coverage: None,
        };
        let v_none = serde_json::to_value(&enrolled_none).unwrap();
        assert!(v_none["Enrolled"].get("coverage").is_none());

        let enrolled_some = super::Response::Enrolled {
            profile: "P".into(),
            created: true,
            added: 5,
            total: 5,
            room: Some(25),
            added_scans: vec![],
            ambient_lit: Some(0),
            coverage: Some(cov.clone()),
        };
        let mut v_some = serde_json::to_value(&enrolled_some).unwrap();
        let decoded_some: super::Response = serde_json::from_value(v_some.clone()).unwrap();
        let super::Response::Enrolled { coverage, .. } = decoded_some else {
            panic!("expected Enrolled");
        };
        assert_eq!(coverage, Some(cov));

        v_some["Enrolled"]
            .as_object_mut()
            .unwrap()
            .remove("coverage")
            .expect("coverage serialized");
        let decoded_old: super::Response = serde_json::from_value(v_some).unwrap();
        let super::Response::Enrolled { coverage, .. } = decoded_old else {
            panic!("expected Enrolled");
        };
        assert_eq!(coverage, None);
    }

    #[test]
    fn profile_coverage_pose_bins_6_wire_roundtrip_and_backward_compat() {
        // Legacy wire payload from an older daemon without yaw_bins_6/pitch_bins_6
        // must deserialize cleanly to None and omit both keys on re-serialization.
        let legacy_json = r#"{
            "total_scans": 6,
            "max_scans": 30,
            "classified_scans": 6,
            "yaw": {"left": 2, "center": 2, "right": 2},
            "pitch": {"up": 1, "level": 4, "down": 1},
            "lighting": {"dim": 2, "normal": 2, "bright": 2}
        }"#;
        let parsed: super::ProfileCoverage = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.yaw_bins_6, None);
        assert_eq!(parsed.pitch_bins_6, None);

        let serialized_none = serde_json::to_value(&parsed).unwrap();
        assert!(serialized_none.get("yaw_bins_6").is_none());
        assert!(serialized_none.get("pitch_bins_6").is_none());

        // Populated 6-bin histograms must roundtrip intact, while older readers
        // ignoring unknown fields still decode the legacy keys cleanly.
        let mut with_bins = parsed;
        with_bins.yaw_bins_6 = Some([1, 1, 1, 1, 1, 1]);
        with_bins.pitch_bins_6 = Some([0, 1, 2, 2, 1, 0]);
        let wire = serde_json::to_value(&with_bins).unwrap();
        assert_eq!(wire["yaw_bins_6"], serde_json::json!([1, 1, 1, 1, 1, 1]));
        assert_eq!(wire["pitch_bins_6"], serde_json::json!([0, 1, 2, 2, 1, 0]));
        let roundtrip: super::ProfileCoverage = serde_json::from_value(wire).unwrap();
        assert_eq!(roundtrip, with_bins);

        // Explicit JSON null decodes to None; malformed array lengths (!= 6) fail closed.
        let null_json = r#"{
            "total_scans": 6,
            "max_scans": 30,
            "classified_scans": 6,
            "yaw": {"left": 2, "center": 2, "right": 2},
            "pitch": {"up": 1, "level": 4, "down": 1},
            "lighting": {"dim": 2, "normal": 2, "bright": 2},
            "yaw_bins_6": null,
            "pitch_bins_6": null
        }"#;
        let from_null: super::ProfileCoverage = serde_json::from_str(null_json).unwrap();
        assert_eq!(from_null.yaw_bins_6, None);
        assert_eq!(from_null.pitch_bins_6, None);

        for bad_bins in [
            r#""yaw_bins_6": [0, 1, 2, 1, 1]"#,
            r#""yaw_bins_6": [0, 1, 2, 1, 1, 0, 0]"#,
            r#""pitch_bins_6": [0, 1, 2, 1, 1]"#,
            r#""pitch_bins_6": [0, 1, 2, 1, 1, 0, 0]"#,
        ] {
            let malformed = format!(
                r#"{{
                    "total_scans": 6,
                    "max_scans": 30,
                    "classified_scans": 6,
                    "yaw": {{"left": 2, "center": 2, "right": 2}},
                    "pitch": {{"up": 1, "level": 4, "down": 1}},
                    "lighting": {{"dim": 2, "normal": 2, "bright": 2}},
                    {bad_bins}
                }}"#
            );
            assert!(
                serde_json::from_str::<super::ProfileCoverage>(&malformed).is_err(),
                "malformed length must be rejected: {bad_bins}"
            );
        }
    }

    #[test]
    fn profile_coverage_suggested_next_conditions_surfaces_empty_pose_bins() {
        let base_full = super::ProfileCoverage {
            total_scans: 9,
            max_scans: 30,
            classified_scans: 9,
            yaw: super::PoseYawBuckets {
                left: 3,
                center: 3,
                right: 3,
            },
            pitch: super::PosePitchBuckets {
                up: 3,
                level: 3,
                down: 3,
            },
            lighting: super::LightingBuckets {
                dim: 3,
                normal: 3,
                bright: 3,
            },
            yaw_bins_6: Some([1, 2, 1, 2, 2, 1]),
            pitch_bins_6: Some([1, 2, 1, 2, 2, 1]),
        };
        assert_eq!(
            base_full.suggested_next_conditions(),
            vec!["appearance variants (glasses on/off)"]
        );

        // Missing both outer yaw edge bins (0 and 5) after coarse left/center/right are filled.
        let narrow_yaw = super::ProfileCoverage {
            yaw_bins_6: Some([0, 3, 1, 2, 3, 0]),
            ..base_full.clone()
        };
        let tips = narrow_yaw.suggested_next_conditions();
        assert!(
            tips.contains(&"wider frontal left and right turns"),
            "expected outer yaw spread hint: {tips:?}"
        );

        // Missing only far-left yaw bin 0.
        let missing_far_left = super::ProfileCoverage {
            yaw_bins_6: Some([0, 3, 1, 2, 2, 1]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_far_left.suggested_next_conditions(),
            vec!["slightly wider turn left"]
        );

        // Missing only far-right yaw bin 5.
        let missing_far_right = super::ProfileCoverage {
            yaw_bins_6: Some([1, 2, 1, 2, 3, 0]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_far_right.suggested_next_conditions(),
            vec!["slightly wider turn right"]
        );

        // Outer yaw bins filled, intermediate yaw bins (1 and/or 4) empty.
        let missing_mid_yaw = super::ProfileCoverage {
            yaw_bins_6: Some([2, 0, 1, 2, 0, 2]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_mid_yaw.suggested_next_conditions(),
            vec!["intermediate left and right turns"]
        );
        let missing_mid_left = super::ProfileCoverage {
            yaw_bins_6: Some([2, 0, 1, 2, 1, 1]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_mid_left.suggested_next_conditions(),
            vec!["intermediate turn left"]
        );
        let missing_mid_right = super::ProfileCoverage {
            yaw_bins_6: Some([2, 1, 1, 2, 0, 1]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_mid_right.suggested_next_conditions(),
            vec!["intermediate turn right"]
        );

        // Missing outer pitch edge bins (0 and 5) and intermediate pitch bins (1 and 4).
        let narrow_pitch = super::ProfileCoverage {
            pitch_bins_6: Some([0, 3, 1, 2, 3, 0]),
            ..base_full.clone()
        };
        assert_eq!(
            narrow_pitch.suggested_next_conditions(),
            vec!["wider frontal up and down head angles"]
        );
        let missing_high_pitch = super::ProfileCoverage {
            pitch_bins_6: Some([0, 3, 1, 2, 2, 1]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_high_pitch.suggested_next_conditions(),
            vec!["slightly higher frontal head angle"]
        );
        let missing_low_pitch = super::ProfileCoverage {
            pitch_bins_6: Some([1, 2, 1, 2, 3, 0]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_low_pitch.suggested_next_conditions(),
            vec!["slightly lower frontal head angle"]
        );
        let missing_mid_pitch = super::ProfileCoverage {
            pitch_bins_6: Some([2, 0, 1, 2, 0, 2]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_mid_pitch.suggested_next_conditions(),
            vec!["intermediate up and down head angles"]
        );
        let missing_mid_high_pitch = super::ProfileCoverage {
            pitch_bins_6: Some([2, 0, 1, 2, 1, 1]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_mid_high_pitch.suggested_next_conditions(),
            vec!["intermediate higher head angle"]
        );
        let missing_mid_low_pitch = super::ProfileCoverage {
            pitch_bins_6: Some([2, 1, 1, 2, 0, 1]),
            ..base_full.clone()
        };
        assert_eq!(
            missing_mid_low_pitch.suggested_next_conditions(),
            vec!["intermediate lower head angle"]
        );

        // Coarse missing yaw or pitch bucket must still take precedence on that
        // axis without contradicting itself by adding a 6-bin refinement hint.
        let coarse_missing_right = super::ProfileCoverage {
            yaw: super::PoseYawBuckets {
                left: 2,
                center: 3,
                right: 0,
            },
            yaw_bins_6: Some([0, 2, 1, 2, 0, 0]),
            ..base_full.clone()
        };
        assert_eq!(
            coarse_missing_right.suggested_next_conditions(),
            vec!["slight turn right"]
        );
        let coarse_missing_down = super::ProfileCoverage {
            pitch: super::PosePitchBuckets {
                up: 2,
                level: 3,
                down: 0,
            },
            pitch_bins_6: Some([0, 2, 1, 2, 0, 0]),
            ..base_full.clone()
        };
        assert_eq!(
            coarse_missing_down.suggested_next_conditions(),
            vec!["look slightly down"]
        );

        // Defensive all-zero 6-bin histograms must not emit spurious pose hints.
        let all_zero_bins = super::ProfileCoverage {
            yaw_bins_6: Some([0; 6]),
            pitch_bins_6: Some([0; 6]),
            ..base_full.clone()
        };
        assert_eq!(
            all_zero_bins.suggested_next_conditions(),
            vec!["appearance variants (glasses on/off)"]
        );

        // Legacy profile with classified_scans == 0 keeps legacy coverage tip even
        // when recorded pitch populates pitch_bins_6.
        let legacy_with_pitch_bins = super::ProfileCoverage {
            total_scans: 4,
            max_scans: 30,
            classified_scans: 0,
            yaw: super::PoseYawBuckets::default(),
            pitch: super::PosePitchBuckets {
                up: 0,
                level: 1,
                down: 0,
            },
            lighting: super::LightingBuckets::default(),
            yaw_bins_6: None,
            pitch_bins_6: Some([0, 0, 0, 1, 0, 0]),
        };
        assert_eq!(
            legacy_with_pitch_bins.suggested_next_conditions(),
            vec!["add scans across slight angles and varied lighting to record coverage"]
        );

        // Full capacity (total_scans >= max_scans) suppresses all tips even with empty outer bins.
        let maxed_narrow = super::ProfileCoverage {
            total_scans: 30,
            yaw_bins_6: Some([0, 10, 5, 5, 10, 0]),
            pitch_bins_6: Some([0, 10, 5, 5, 10, 0]),
            ..base_full
        };
        assert!(maxed_narrow.suggested_next_conditions().is_empty());
    }

    #[test]
    fn tpm_readiness_round_trips_each_reading_or_its_reason() {
        let wire = r#""TpmReadiness""#;
        let request = serde_json::from_str::<super::Request>(wire).expect("a request of its own");
        assert_eq!(serde_json::to_string(&request).unwrap(), wire);
        let reply = serde_json::json!({"TpmReadiness": {
            "identity": {"Ok": {"manufacturer": "STM", "vendor": "ST33TPHF2XSPI", "firmware": [1, 769]}},
            "pcr_bank": {"Ok": {"Missing": [7]}},
            "storage_key": {"Err": "no TPM device"},
            "lockout": {"Ok": {
                "lockout_auth_set": true, "in_lockout": false, "failed_tries": 3,
                "max_tries": 32, "recovery_time": 7200, "lockout_recovery": 86400,
                "storage_key_no_da": false
            }},
            "da_exempt_key": {"Ok": {
                "refused": {"reason": "no_space", "detail": "insufficient space for NV allocation"}
            }},
            "storage_keys": {"Ok": [
                {"role": "da_exempt", "handle": 2164326403_u32, "name": "000b11",
                 "check": {"RocaFingerprint": {"handle": 2164326403_u32, "derived": "Same"}},
                 "envelopes": {"named": [], "total": 0}},
                {"role": "superseded", "handle": 2164326404_u32, "name": "000b00",
                 "check": "Clean", "unused_across_boots": true}
            ]}
        }});
        let parsed = serde_json::from_value::<Response>(reply.clone()).expect("the reply decodes");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), reply);
        let Response::TpmReadiness {
            identity,
            pcr_bank,
            storage_key,
            lockout,
            da_exempt_key,
            storage_keys,
        } = parsed
        else {
            panic!("a TpmReadiness reply");
        };
        assert_eq!(identity.unwrap().firmware, (1, 769));
        assert_eq!(
            pcr_bank,
            Ok(tpm_readiness::PcrBankReadiness::Missing(vec![7]))
        );
        assert_eq!(storage_key, Err("no TPM device".to_owned()));
        let lockout = lockout.expect("the lockout state");
        assert!(lockout.lockout_auth_set && !lockout.in_lockout);
        assert_eq!((lockout.failed_tries, lockout.max_tries), (3, 32));
        let key = da_exempt_key.expect("the DA-exempt key state");
        assert_eq!(key.handle, None);
        let keys = storage_keys.expect("the per-key report");
        assert_eq!(keys[0].role, tpm_readiness::StorageKeyRole::DaExempt);
        assert!(keys[1].unused_across_boots);
        assert_eq!(
            key.refused.map(|refused| refused.reason),
            Some(tpm_readiness::RefusalReason::NoSpace)
        );
    }

    /// A newer daemon may give a refusal reason this build does not know, or
    /// add a field: the reply still decodes, with the reason unknown.
    #[test]
    fn a_da_exempt_key_state_from_a_newer_daemon_still_decodes() {
        let newer = serde_json::json!({
            "handle": 2_164_326_403_u32,
            "refused": {"reason": "a_reason_added_later", "detail": "x"},
            "added_later": true
        });
        let key: tpm_readiness::DaExemptKey =
            serde_json::from_value(newer).expect("a newer state decodes");
        assert_eq!(key.handle, Some(0x8101_0003));
        assert_eq!(
            key.refused.map(|refused| refused.reason),
            Some(tpm_readiness::RefusalReason::Unknown)
        );
        assert_eq!(key.on_original_key, None, "a daemon that predates the list");
        assert_eq!(
            serde_json::to_value(tpm_readiness::DaExemptKey::default()).unwrap(),
            serde_json::json!({})
        );
    }

    /// ADR-0034 §4: the envelopes still under the original storage key travel
    /// by account and kind, and a kind added later reads as unknown.
    #[test]
    fn the_envelopes_on_the_original_key_travel_by_account_and_kind() {
        use tpm_readiness::{EnvelopeKind, OriginalKeyEnvelope};
        let wire = serde_json::json!({"on_original_key": {
            "named": [
                {"user": "alice", "kind": "template_key"},
                {"user": "bob", "kind": "keyring_secret"},
                {"user": "carol", "kind": "a_kind_added_later"}
            ],
            "total": 4
        }});
        let key: tpm_readiness::DaExemptKey =
            serde_json::from_value(wire).expect("the list decodes");
        let list = key.on_original_key.expect("the list");
        assert_eq!(list.total, 4);
        assert_eq!(
            list.named,
            [
                OriginalKeyEnvelope {
                    user: "alice".into(),
                    kind: EnvelopeKind::TemplateKey
                },
                OriginalKeyEnvelope {
                    user: "bob".into(),
                    kind: EnvelopeKind::KeyringSecret
                },
                OriginalKeyEnvelope {
                    user: "carol".into(),
                    kind: EnvelopeKind::Unknown
                },
            ]
        );
    }

    #[test]
    fn a_boot_id_has_the_kernel_uuid_shape() {
        assert!(super::is_boot_id("0a1b2c3d-4e5f-6789-abcd-ef0123456789"));
        for bad in [
            "",
            "0a1b2c3d4e5f6789abcdef0123456789",
            "0a1b2c3d-4e5f-6789-abcd-ef012345678",
            "0a1b2c3d-4e5f-6789-abcd-ef01234567890",
            "0a1b2c3d_4e5f-6789-abcd-ef0123456789",
            "0a1b2c3d-4e5f-6789-abcd-ef012345678g",
        ] {
            assert!(!super::is_boot_id(bad), "{bad:?}");
        }
    }

    /// A daemon from before the lockout report sends a `TpmReadiness` reply
    /// without `lockout`: it still decodes, and the part reads as the reason.
    #[test]
    fn a_tpm_readiness_reply_without_the_lockout_part_reads_as_predating_it() {
        let older = serde_json::json!({"TpmReadiness": {
            "identity": {"Err": "no TPM device"},
            "pcr_bank": {"Err": "no TPM device"},
            "storage_key": {"Err": "no TPM device"}
        }});
        let Response::TpmReadiness {
            lockout,
            da_exempt_key,
            storage_keys,
            ..
        } = serde_json::from_value::<Response>(older).expect("an older reply decodes")
        else {
            panic!("a TpmReadiness reply");
        };
        assert!(lockout.unwrap_err().contains("predates"));
        assert!(da_exempt_key.unwrap_err().contains("predates"));
        assert!(storage_keys.unwrap_err().contains("predates"));
    }

    #[test]
    fn sealed_storage_request_is_explicit_and_unknown_to_older_daemons() {
        let wire = r#""SealedStorage""#;
        let parsed = serde_json::from_str::<super::Request>(wire);
        assert!(
            parsed.is_ok(),
            "storage status needs its own request: {parsed:?}"
        );
        assert_eq!(serde_json::to_string(&parsed.unwrap()).unwrap(), wire);

        #[derive(serde::Deserialize)]
        #[expect(dead_code, reason = "old request fixture only tests deserialization")]
        enum OldRequest {
            KeyringMetadata { user: String },
        }
        assert!(serde_json::from_str::<OldRequest>(wire).is_err());
        assert!(
            serde_json::from_str::<OldRequest>(r#"{"KeyringMetadata":{"user":"alice"}}"#).is_ok()
        );
    }

    #[test]
    fn sealed_storage_response_round_trips_directory_results_without_accounts() {
        let wire = serde_json::json!({"SealedStorage": {
            "keyring": {"path": "/state/keyring", "encryption": "encrypted"},
            "template_key": {
                "path": "/state/template-keys", "encryption": "unknown",
                "reason": "could not resolve directory: permission denied"
            },
            "system": [
                {"path": "/", "encryption": "not_encrypted"},
                {"path": "/usr", "encryption": "encrypted"},
                {"path": "/etc", "encryption": "unknown",
                 "reason": "block-storage encryption could not be established"}
            ]
        }});
        let parsed = serde_json::from_value::<Response>(wire.clone());
        assert!(parsed.is_ok(), "storage results need a reply: {parsed:?}");
        assert_eq!(serde_json::to_value(parsed.unwrap()).unwrap(), wire);
    }

    #[test]
    fn a_later_storage_value_reads_as_unknown_and_keeps_the_other_entries() {
        let wire = serde_json::json!({"SealedStorage": {
            "keyring": {"path": "/state/keyring", "encryption": "verified"},
            "template_key": {"path": "/state/template-keys", "encryption": "encrypted"},
            "system": [{"path": "/", "encryption": "not_encrypted"}]
        }});
        match serde_json::from_value::<Response>(wire).expect("the reply still decodes") {
            Response::SealedStorage {
                keyring,
                template_key,
                system,
            } => {
                assert_eq!(
                    keyring.encryption,
                    crate::storage_encryption::StorageEncryption::Unknown
                );
                assert_eq!(
                    template_key.encryption,
                    crate::storage_encryption::StorageEncryption::Encrypted
                );
                assert_eq!(
                    system[0].encryption,
                    crate::storage_encryption::StorageEncryption::NotEncrypted
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// ADR-0036 section 4: a request of its own, which an older daemon does
    /// not parse (it answers "bad request"), and a reply carrying the report.
    #[test]
    fn tpm_endorsement_is_a_request_of_its_own_and_unknown_to_an_older_daemon() {
        let wire = serde_json::to_string(&super::Request::TpmEndorsement).unwrap();
        assert_eq!(wire, r#""TpmEndorsement""#);
        assert!(matches!(
            serde_json::from_str::<super::Request>(&wire).unwrap(),
            super::Request::TpmEndorsement
        ));
        #[derive(serde::Deserialize)]
        enum OldRequest {
            TpmReadiness,
        }
        assert!(serde_json::from_str::<OldRequest>(&wire).is_err());
        assert!(serde_json::from_str::<OldRequest>(r#""TpmReadiness""#).is_ok());

        let reply = serde_json::json!({"TpmEndorsement": {
            "state": "unknown",
            "stopped": "the endorsement hierarchy is disabled",
            "certificates": []
        }});
        let parsed = serde_json::from_value::<Response>(reply.clone()).expect("the reply decodes");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), reply);
        let Response::TpmEndorsement(report) = parsed else {
            panic!("a TpmEndorsement reply");
        };
        assert_eq!(
            report,
            tpm_endorsement::EndorsementReport::stopped("the endorsement hierarchy is disabled")
        );
    }

    #[test]
    fn disarm_keyring_is_additive_and_never_decodes_as_legacy_forget() {
        #[derive(serde::Deserialize)]
        #[expect(dead_code, reason = "models the old decoder")]
        enum OldRequest {
            ForgetPassword {
                user: String,
            },
            ReleaseTokenForDisarm {
                user: String,
                password: super::SecretBytes,
            },
        }
        let request = super::Request::DisarmKeyring {
            user: "alice".into(),
        };
        let wire = serde_json::to_string(&request).unwrap();
        assert_eq!(wire, r#"{"DisarmKeyring":{"user":"alice"}}"#);
        assert!(
            serde_json::from_str::<OldRequest>(&wire).is_err(),
            "a decoder without the request must not read it as another one"
        );
        match serde_json::from_str::<super::Request>(&wire).unwrap() {
            super::Request::DisarmKeyring { user } => assert_eq!(user, "alice"),
            other => panic!("wrong request: {other:?}"),
        }
    }

    /// ADR-0030 §2: the account-scoped recognition test is its own request
    /// variant, so a daemon that predates it cannot mistake it for the
    /// account-less `Identify`: it fails to parse (answered "bad request").
    #[test]
    fn identify_for_names_its_account_and_is_unknown_to_an_older_daemon() {
        let wire = serde_json::to_string(&super::Request::IdentifyFor {
            user: "alice".into(),
        })
        .unwrap();
        assert_eq!(wire, r#"{"IdentifyFor":{"user":"alice"}}"#);
        assert!(matches!(
            serde_json::from_str::<super::Request>(&wire).unwrap(),
            super::Request::IdentifyFor { user } if user == "alice"
        ));
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        enum OldRequest {
            Identify,
            LastAttempts { user: String },
        }
        assert!(serde_json::from_str::<OldRequest>(&wire).is_err());
        assert!(serde_json::from_str::<OldRequest>(r#""Identify""#).is_ok());
    }

    #[test]
    fn settings_status_wire_format_is_additive_and_unknown_to_an_older_daemon() {
        let wire = serde_json::to_string(&super::Request::SettingsStatus).unwrap();
        assert_eq!(wire, r#""SettingsStatus""#);
        assert!(matches!(
            serde_json::from_str::<super::Request>(&wire).unwrap(),
            super::Request::SettingsStatus
        ));
        #[derive(serde::Deserialize)]
        enum OldRequest {
            PreferencesStatus,
        }
        assert!(serde_json::from_str::<OldRequest>(&wire).is_err());
        assert!(matches!(
            serde_json::from_str::<OldRequest>(r#""PreferencesStatus""#),
            Ok(OldRequest::PreferencesStatus)
        ));

        let snap = super::SettingsSnapshot {
            schema_version: super::SETTINGS_SNAPSHOT_SCHEMA,
            file_state: super::SettingsFileState::Absent,
            settings: vec![super::SettingObservation {
                key: "rgb_blc".into(),
                section: super::SettingSection::Camera,
                category: super::SettingCategory::CameraRgb,
                value_kind: super::SettingValueKindWire::Bool,
                apply_mode: super::SettingApplyMode::Live,
                safety: super::SettingSafety::Standard,
                env_var: Some("IRLUME_RGB_BLC".into()),
                active_env_var: None,
                source: super::SettingSource::Default,
                effective_value: Some("1".into()),
                file_value: None,
                file_invalid: false,
                default_value: Some("1".into()),
                env_overridden: false,
                fail_closed: false,
            }],
        };
        let resp_wire =
            serde_json::to_string(&super::Response::SettingsStatus(snap.clone())).unwrap();
        let expected_wire = r#"{"SettingsStatus":{"schema_version":1,"file_state":"absent","settings":[{"key":"rgb_blc","section":"camera","category":"camera_rgb","value_kind":"bool","apply_mode":"live","safety":"standard","env_var":"IRLUME_RGB_BLC","source":"default","effective_value":"1","default_value":"1","env_overridden":false,"fail_closed":false}]}}"#;
        assert_eq!(resp_wire, expected_wire);
        let decoded: super::Response = serde_json::from_str(&resp_wire).unwrap();
        assert!(matches!(decoded, super::Response::SettingsStatus(got) if got == snap));

        // Setting `file_invalid: true` emits the additive field while omitting
        // `file_value`, and older snapshots without `file_invalid` default false.
        let mut invalid_snap = snap;
        invalid_snap.file_state = super::SettingsFileState::Readable;
        invalid_snap.settings[0].source = super::SettingSource::EnvOverride;
        invalid_snap.settings[0].active_env_var = Some("IRLUME_RGB_BLC".into());
        invalid_snap.settings[0].env_overridden = true;
        invalid_snap.settings[0].file_invalid = true;
        let invalid_wire =
            serde_json::to_value(super::Response::SettingsStatus(invalid_snap.clone())).unwrap();
        assert_eq!(
            invalid_wire["SettingsStatus"]["settings"][0]["file_invalid"],
            serde_json::json!(true)
        );
        assert!(invalid_wire["SettingsStatus"]["settings"][0]
            .get("file_value")
            .is_none());
        let decoded_invalid: super::Response = serde_json::from_value(invalid_wire).unwrap();
        assert!(
            matches!(decoded_invalid, super::Response::SettingsStatus(got) if got == invalid_snap)
        );
    }

    #[test]
    fn enrollment_framing_is_opt_in_and_additive() {
        assert!(enrollment_framing_is_fresh(1_000, 2_999));
        assert!(!enrollment_framing_is_fresh(1_000, 3_000));
        assert!(!enrollment_framing_is_fresh(1_000, 999));
        #[derive(Deserialize)]
        enum OldRequest {
            EnrollmentSession {
                user: String,
                profile: Option<String>,
                scans: usize,
                improve: bool,
            },
        }
        let json =
            r#"{"EnrollmentSession":{"user":"alice","profile":null,"scans":3,"improve":false}}"#;
        let req: Request = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&req).unwrap(), json);
        let opted_in = json.replace(r#""improve":false"#, r#""improve":false,"viewfinder":true"#);
        let req: Request = serde_json::from_str(&opted_in).unwrap();
        assert_eq!(serde_json::to_string(&req).unwrap(), opted_in);
        let OldRequest::EnrollmentSession {
            user,
            profile,
            scans,
            improve,
        } = serde_json::from_str(&opted_in).unwrap();
        assert_eq!(
            (user.as_str(), profile, scans, improve),
            ("alice", None, 3, false)
        );

        let encoded = r#"{"EnrollmentSession":{"Framing":{"position":{"x":5,"y":4,"size":2},"sampled_mono_ms":1000}}}"#;
        let reply: Response = serde_json::from_str(encoded).unwrap();
        assert_eq!(serde_json::to_string(&reply).unwrap(), encoded);
        let malformed = encoded.replace(r#""size":2"#, r#""size":100"#);
        let reply: Response = serde_json::from_str(&malformed).unwrap();
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"EnrollmentSession":{"Framing":{"position":null,"sampled_mono_ms":1000}}}"#
        );
    }

    #[test]
    fn enrollment_session_is_an_explicit_bounded_request() {
        let wire =
            r#"{"EnrollmentSession":{"user":"alice","profile":null,"scans":10,"improve":false}}"#;
        let parsed = serde_json::from_str::<super::Request>(wire);
        assert!(
            parsed.is_ok(),
            "guided enrollment needs its own opt-in request: {parsed:?}"
        );
    }

    /// `AuthResult.situation` (#616 step 3) is `#[serde(default)]` so an
    /// OLDER daemon's reply, which predates the field, still decodes: the
    /// empty string means "no situation to prompt on" and pam stays silent.
    /// Round-trips when set, so the daemon's label reaches pam verbatim.
    #[test]
    fn auth_result_situation_defaults_empty_for_old_daemons() {
        let old = r#"{"AuthResult":{"granted":false,"score":0.25,"live":false,"reason":"no match","refused_by_policy":false,"declined_by_gesture":false}}"#;
        match serde_json::from_str::<Response>(old).expect("old reply decodes") {
            Response::AuthResult { situation, .. } => {
                assert_eq!(situation, "", "an old daemon decodes with no situation");
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let new = r#"{"AuthResult":{"granted":false,"score":0.25,"live":false,"reason":"no match","refused_by_policy":false,"declined_by_gesture":false,"situation":"too far"}}"#;
        match serde_json::from_str::<Response>(new).expect("new reply decodes") {
            Response::AuthResult { situation, .. } => {
                assert_eq!(situation, "too far", "the label round-trips verbatim");
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// The delivered-rate DTO is a plain serializable carrier: snake_case JSON
    /// round-trips every field, and the typed error keeps a stable,
    /// machine-parseable message with the evidence recoverable from the payload
    /// rather than parsed from prose (#462).
    #[test]
    fn delivered_rate_error_carries_machine_readable_evidence() {
        use super::{CameraStreamRateEvidence, Error};

        let evidence = CameraStreamRateEvidence {
            role: "ir".to_string(),
            requested_num: 1,
            requested_den: 15,
            accepted_num: 1,
            accepted_den: 15,
            floor_num: 15,
            floor_den: 1,
            tolerance_percent: 98,
            window_count: 30,
            window_span_us: 2_000_000,
            delivered_num: 15,
            delivered_den: 1,
            meets_floor: true,
            sequence_gap: 0,
            cumulative_drops: 0,
            clock: "monotonic".to_string(),
            source: "end_of_frame".to_string(),
            latest_timestamp_us: 123_456_789,
            stream_epoch: 1,
            fourcc: None,
            width: None,
            height: None,
            parked_startup_buffers: None,
            startup_ms: None,
            ae_warmup_frames: None,
            ae_warmup_ms: None,
        };

        // snake_case JSON round-trips every field exactly.
        let json = serde_json::to_string(&evidence).expect("serialize");
        assert!(
            json.contains("\"requested_num\":1"),
            "requested_num: {json}"
        );
        assert!(
            json.contains("\"window_span_us\":2000000"),
            "window_span_us: {json}"
        );
        assert!(
            json.contains("\"delivered_num\":15"),
            "delivered_num: {json}"
        );
        assert!(
            json.contains("\"tolerance_percent\":98"),
            "tolerance_percent: {json}"
        );
        assert!(
            json.contains("\"latest_timestamp_us\":123456789"),
            "latest: {json}"
        );
        assert!(json.contains("\"clock\":\"monotonic\""), "clock: {json}");
        let round: CameraStreamRateEvidence = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(round, evidence);

        // The error message is a fixed, stable prefix; the evidence is carried
        // in the payload, not logged into the prose.
        let error = Error::DeliveredRate(Box::new(evidence.clone()));
        assert_eq!(error.to_string(), "delivered rate below floor");
        match error {
            Error::DeliveredRate(inner) => assert_eq!(*inner, evidence),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// The illumination section added by #568 must serialize under its
    /// documented snake_case names, and a report written before #568 must
    /// keep parsing with the section reading as absent rather than failing.
    #[test]
    fn camera_diagnostics_report_carries_and_survives_without_the_illumination_section() {
        use super::{
            CameraDiagnosticsReport, CameraIlluminationNode, CameraIlluminationState,
            CameraRoleDiagnostic,
        };

        let role = CameraRoleDiagnostic {
            known: true,
            state: "measured".to_string(),
            evidence: None,
            rgb_controls: None,
        };
        let report = CameraDiagnosticsReport {
            rgb: role.clone(),
            ir: role,
            skew_us: None,
            capture_strategy: "burst".to_string(),
            illumination: Some(CameraIlluminationState {
                node: CameraIlluminationNode::Present,
                frames_classified: Some(12),
                frames_lit: Some(5),
                ambient_observed: Some(true),
                capture_stats: None,
                metadata_inverted: None,
            }),
            comparisons: Vec::new(),
        };
        let json = serde_json::to_value(&report).expect("serialize");
        assert_eq!(json["illumination"]["node"], "present");
        assert_eq!(json["illumination"]["frames_classified"], 12);
        assert_eq!(json["illumination"]["frames_lit"], 5);
        assert_eq!(json["illumination"]["ambient_observed"], true);

        let legacy = serde_json::json!({
            "rgb": {"known": true, "state": "measured"},
            "ir": {"known": false, "state": "missing"},
            "skew_us": null,
            "capture_strategy": "burst",
        });
        let decoded: CameraDiagnosticsReport =
            serde_json::from_value(legacy).expect("a pre-#568 report keeps parsing");
        assert_eq!(decoded.illumination, None);
    }

    /// The digest a `HashedModel` reports must be the digest of the bytes it
    /// carries, because callers skip their own hashing on the strength of it
    /// (#346). Fails if the constructor ever stores a digest from anywhere
    /// but its own buffer.
    #[test]
    fn the_digest_always_belongs_to_the_bytes_it_was_built_from() {
        for payload in [b"weights".to_vec(), Vec::new(), vec![0u8; 4096]] {
            let m = super::HashedModel::new(payload.clone());
            assert_eq!(m.bytes(), &payload[..]);
            assert_eq!(m.sha256(), super::sha256_hex(&payload));
        }
    }

    #[test]
    fn consuming_hashed_model_preserves_the_original_allocation() {
        let model = super::HashedModel::new(b"owned model weights".to_vec());
        let original = model.bytes().as_ptr();
        let digest = model.sha256().to_owned();
        let bytes = model.into_bytes();
        assert_eq!(
            bytes.as_ptr(),
            original,
            "transfer must not clone the weights"
        );
        assert_eq!(super::sha256_hex(&bytes), digest);
    }
    use std::path::{Path, PathBuf};

    /// The upgrade window: a 0.9.1 client reading an Enrolled reply from a
    /// still-running older daemon. The wire JSON has no `ambient_lit`, and
    /// that must read as `None` ("the daemon did not say"), never as
    /// `Some(0)` ("the daemon measured zero ambient-lit scans") — the same
    /// distinction `room` carries for #290, applied to #312.
    #[test]
    fn enrolled_without_ambient_lit_reads_as_daemon_did_not_say() {
        let full = super::Response::Enrolled {
            profile: "p".into(),
            created: true,
            added: 3,
            total: 3,
            room: Some(22),
            added_scans: vec!["scan1".into()],
            ambient_lit: Some(2),
            coverage: None,
        };
        let mut v = serde_json::to_value(&full).expect("serialize");
        let obj = v
            .get_mut("Enrolled")
            .and_then(|e| e.as_object_mut())
            .expect("externally tagged Enrolled object");
        obj.remove("ambient_lit").expect("field serializes");
        let old: super::Response = serde_json::from_value(v).expect("older-daemon shape parses");
        let super::Response::Enrolled { ambient_lit, .. } = old else {
            panic!("round-trip changed the variant");
        };
        assert_eq!(ambient_lit, None, "absent must be None, not Some(0)");
    }

    #[test]
    fn auth_result_without_declined_by_gesture_reads_false() {
        // An OLDER daemon never sets declined_by_gesture. The new pam_irlume must
        // decode the absent field as FALSE, never abort a polkit dialog on an
        // ordinary timeout or no-match: #[serde(default)] must stay a false default.
        // Set the source true so a truthy default (or a failed strip) cannot pass by
        // accident. Mirrors enrolled_without_ambient_lit_reads_as_daemon_did_not_say.
        let full = super::Response::AuthResult {
            granted: false,
            score: 0.0,
            live: true,
            reason: "no match".into(),
            declined_by_gesture: true,
            refused_by_policy: false,
            situation: "too far".into(),
            cause: None,
            tier: None,
        };
        let mut v = serde_json::to_value(&full).expect("serialize");
        let obj = v
            .get_mut("AuthResult")
            .and_then(|e| e.as_object_mut())
            .expect("externally tagged AuthResult object");
        obj.remove("declined_by_gesture").expect("field serializes");
        let old: super::Response = serde_json::from_value(v).expect("older-daemon shape parses");
        let super::Response::AuthResult {
            declined_by_gesture,
            ..
        } = old
        else {
            panic!("round-trip changed the variant");
        };
        assert!(!declined_by_gesture, "absent must decode false (no abort)");
    }

    #[test]
    fn retired_eye_requests_still_parse_as_tombstones() {
        for wire in [
            r#"{"SetRequireEyesOpen":{"user":"u","on":false}}"#,
            r#"{"CaptureEarMedian":{"user":"u"}}"#,
            r#"{"SetClosureCalibration":{"user":"u","ear_open":0.2,"ear_closed":0.1}}"#,
        ] {
            serde_json::from_str::<Request>(wire).expect("old request remains parseable");
        }
    }

    #[test]
    fn enrollment_response_is_compatible_in_both_reader_directions() {
        #[derive(serde::Deserialize)]
        enum OldResponse {
            Enrollment {
                profiles: Vec<ProfileSummary>,
                require_eyes_open: bool,
                #[serde(default)]
                closure_calibrated: bool,
                #[serde(default)]
                ir_ratio_calibrated: bool,
            },
        }

        let new = Response::Enrollment {
            profiles: Vec::new(),
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
            backend_generation: None,
        };
        let old: OldResponse = serde_json::from_value(
            serde_json::to_value(new).expect("serialize current enrollment response"),
        )
        .expect("old reader requires require_eyes_open");
        let OldResponse::Enrollment {
            profiles,
            require_eyes_open,
            closure_calibrated,
            ir_ratio_calibrated,
        } = old;
        assert!(profiles.is_empty());
        assert!(!require_eyes_open);
        assert!(!closure_calibrated);
        assert!(!ir_ratio_calibrated);

        let old = r#"{"Enrollment":{"profiles":[],"require_eyes_open":true}}"#;
        let current: Response =
            serde_json::from_str(old).expect("current reader accepts old reply");
        let Response::Enrollment {
            profiles,
            require_eyes_open,
            closure_calibrated,
            ir_ratio_calibrated,
            camera_groups,
            camera_store_error,
            primary_camera,
            ..
        } = current
        else {
            panic!("old enrollment reply must remain Enrollment");
        };
        assert!(camera_groups.is_empty());
        assert!(primary_camera.is_none());
        assert!(camera_store_error.is_none());
        assert!(profiles.is_empty());
        assert!(require_eyes_open);
        assert!(!closure_calibrated);
        assert!(!ir_ratio_calibrated);
    }

    /// Every directory whose entry has to survive is in the chain, shallowest
    /// first, including the one a RELATIVE state root is anchored in.
    ///
    /// A directory's name lives in its parent, so syncing `state` does nothing
    /// for the `state` entry itself; for a relative path that entry is in the
    /// working directory. An earlier version dropped the empty last ancestor
    /// instead of reading it as ".", which left exactly that gap. Asserted on
    /// the list because an `fsync` leaves no trace in the filesystem to check.
    #[test]
    fn the_sync_chain_covers_every_directory_whose_entry_must_survive() {
        let abs = super::ancestor_chain(Path::new("/var/lib/irlume/login-transactions"));
        assert_eq!(
            abs,
            vec![
                PathBuf::from("/"),
                PathBuf::from("/var"),
                PathBuf::from("/var/lib"),
                PathBuf::from("/var/lib/irlume"),
            ],
            "shallowest first, and the store itself is left to the atomic write"
        );

        // The case the filter used to lose: nothing anchored `state`.
        let rel = super::ancestor_chain(Path::new("state/login-transactions"));
        assert_eq!(rel, vec![PathBuf::from("."), PathBuf::from("state")]);

        // A store directly under a relative root still names the anchor.
        assert_eq!(
            super::ancestor_chain(Path::new("login-transactions")),
            vec![PathBuf::from(".")]
        );
        // Nothing in a chain may be empty: an empty path opens nothing, so a
        // sync of it is a sync that silently did not happen.
        for dir in ["/a/b", "a/b", "b", "/"] {
            assert!(
                super::ancestor_chain(Path::new(dir))
                    .iter()
                    .all(|p| !p.as_os_str().is_empty()),
                "{dir} produced an empty entry"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_durable_syncs_parent_and_fails_on_unreadable_parent() {
        use std::os::unix::fs::PermissionsExt as _;
        let base =
            std::env::temp_dir().join(format!("irlume-durable-dir-sync-{}", std::process::id()));
        let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let nested = base.join("a/b");
        super::create_dir_all_durable_mode(&nested, 0o700).unwrap();
        assert!(nested.is_dir());
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Mode 0300 on the parent lets mkdir/stat succeed on an existing or new
        // child while failing the parent directory open for fsync (when unprivileged).
        let parent = base.join("unreadable-parent");
        std::fs::create_dir_all(&parent).unwrap();
        let child = parent.join("child");
        let _guard = WithoutReadPermission::set(&parent);
        let err = super::create_dir_all_durable(&child)
            .expect_err("parent dir fsync must fail when parent lacks read permission");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        // Even on retry when `child` already exists, recovery must still sync the parent.
        let retry_err = super::create_dir_all_durable(&child)
            .expect_err("retry with existing child must still sync parent");
        assert_eq!(retry_err.kind(), std::io::ErrorKind::PermissionDenied);
        drop(_guard);
        super::create_dir_all_durable(&child).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(unix)]
    fn cancelled_after_staging_keeps_the_previous_file_and_removes_the_temp() {
        let dir = std::env::temp_dir().join(format!("irlume-stage-cancel-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("record");
        std::fs::write(&path, b"previous").unwrap();
        let result = super::write_atomic_reporting_if(&path, b"replacement", 0o600, || {
            assert_eq!(std::fs::read_dir(&dir)?.count(), 2);
            assert_eq!(std::fs::read(&path)?, b"previous");
            Err(std::io::Error::other("cancelled"))
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A write reports whether it became VISIBLE, separately from whether it
    /// became durable.
    ///
    /// Three defects on #183 came from callers reading "returned an error" as
    /// "nothing is on disk". The rename publishes; the fsyncs come after. The
    /// ordinary path must still report `Durable`, or the distinction is a
    /// distinction nobody can act on.
    #[test]
    fn an_atomic_write_reports_that_it_became_durable() {
        // Per-process, because the ASan lane and the ordinary lane run this same
        // binary at once and a shared fixed name makes them delete each other's
        // scratch directory mid-test.
        let dir =
            std::env::temp_dir().join(format!("irlume-atomic-reporting-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("f");
        match super::write_atomic_reporting(&path, b"hello", 0o600).expect("write") {
            super::AtomicWrite::Durable => {}
            super::AtomicWrite::VisibleNotDurable(e) => {
                panic!("an ordinary write must be durable, got {e}")
            }
        }
        assert_eq!(std::fs::read(&path).expect("read"), b"hello");
        // And a write that cannot be published at all is an error, not a
        // half-success: nothing is visible under the target name.
        let missing = dir.join("no-such-dir").join("f");
        assert!(super::write_atomic_reporting(&missing, b"x", 0o600).is_err());
        assert!(!missing.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Holds a directory at mode 0300 (write and search, no read) and puts it
    /// back at 0700 when dropped, so neither a failed assertion nor an early
    /// return leaves a scratch directory that cannot be listed or removed. The
    /// probe fails the test where the process can open the directory anyway.
    #[cfg(unix)]
    struct WithoutReadPermission<'a>(&'a std::path::Path);

    #[cfg(unix)]
    impl<'a> WithoutReadPermission<'a> {
        fn set(dir: &'a std::path::Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o300))
                .expect("chmod 0300");
            let unreadable = Self(dir);
            if std::fs::File::open(dir).is_ok() {
                drop(unreadable);
                let _ = std::fs::remove_dir_all(dir);
                panic!(
                    "this process opens a directory without read permission (root, \
                     CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH), so the directory sync step cannot \
                     be made to fail here: run the tests as an unprivileged user"
                );
            }
            unreadable
        }
    }

    #[cfg(unix)]
    impl Drop for WithoutReadPermission<'_> {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    /// The `VisibleNotDurable` arm on a real file system, without root.
    ///
    /// In a directory at mode 0300 the writer can create, sync and rename its
    /// temp file, but the `open(2)` of the directory for its sync fails with
    /// EACCES. The rename has happened by then, so the replacement is what a
    /// reader sees under the target name, and no temp file is left. The strict
    /// `write_0600_atomic` reports the same outcome as an error although its
    /// bytes are visible. Once the directory is readable again the next write
    /// reports `Durable`. This shows the writer's report after a failed
    /// directory sync step; it is not a crash or power-loss test, and while
    /// the directory is at 0300 its `fsync(2)` never runs.
    ///
    /// Fails, with a message, where the process opens the directory anyway
    /// (root, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH): there the failure cannot
    /// be provoked, and a pass would say this arm ran when it did not. The
    /// suite runs as an unprivileged user in every lane.
    #[cfg(unix)]
    #[test]
    fn a_write_into_a_directory_without_read_permission_is_visible_not_durable() {
        use std::os::unix::fs::PermissionsExt;
        // Per-process, as the test above names its directory.
        let dir =
            std::env::temp_dir().join(format!("irlume-atomic-not-durable-{}", std::process::id()));
        // A run killed while the directory was at 0300 leaves it unlistable.
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let names = |dir: &std::path::Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .expect("list")
                .map(|entry| {
                    entry
                        .expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        let path = dir.join("f");
        assert!(matches!(
            super::write_atomic_reporting(&path, b"old", 0o600).expect("first write"),
            super::AtomicWrite::Durable
        ));

        let unreadable = WithoutReadPermission::set(&dir);
        let error = match super::write_atomic_reporting(&path, b"new", 0o600).expect("published") {
            super::AtomicWrite::VisibleNotDurable(e) => e,
            super::AtomicWrite::Durable => {
                panic!("the directory could not be opened for its sync, yet the write was Durable")
            }
        };
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{error}"
        );
        assert_eq!(error.raw_os_error(), Some(libc::EACCES), "{error}");
        // Read by name, which needs search permission only: the rename landed.
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // The strict wrapper reports the same outcome as an error although its
        // bytes are visible too; a caller that needs durability, such as the
        // storage-key record write, relies on that error.
        let strict = super::write_0600_atomic(&path, b"strict").expect_err("not durable");
        assert_eq!(strict.raw_os_error(), Some(libc::EACCES), "{strict}");
        assert_eq!(std::fs::read(&path).expect("read"), b"strict");
        drop(unreadable);

        assert_eq!(
            names(&dir),
            ["f"],
            "the temp file was renamed, none is left"
        );
        assert!(
            matches!(
                super::write_atomic_reporting(&path, b"newer", 0o600).expect("later write"),
                super::AtomicWrite::Durable
            ),
            "a write once the directory is readable again reports Durable"
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"newer");
        assert_eq!(names(&dir), ["f"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A removal that is not durable brings the record back after a power loss,
    /// and a record that comes back is acted on again. Absence is the whole
    /// meaning of a resolved journal, so it gets the same treatment as a write.
    #[test]
    fn removing_a_record_that_is_already_gone_is_success() {
        let dir =
            std::env::temp_dir().join(format!("irlume-remove-durable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("record");
        std::fs::write(&path, b"x").unwrap();
        assert_eq!(super::remove_durable(&path), Ok(()));
        assert!(!path.exists());
        // Idempotent: a caller resuming after a crash must not fail here.
        assert_eq!(super::remove_durable(&path), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bare_relative_filename_writes_and_removes_durably() {
        const ENV_KEY: &str = "IRLUME_TEST_BARE_RELATIVE_IO";
        if std::env::var_os(ENV_KEY).is_some() {
            let bare = std::path::Path::new("bare-relative.conf");
            assert_eq!(bare.parent(), Some(std::path::Path::new("")));
            let outcome = super::write_atomic_reporting_if(bare, b"payload", 0o600, || Ok(()))
                .expect("write bare relative filename");
            assert!(
                matches!(outcome, super::AtomicWrite::Durable),
                "bare relative write must fsync current directory and report Durable, got {outcome:?}"
            );
            assert_eq!(std::fs::read(bare).expect("read bare file"), b"payload");
            assert_eq!(super::remove_durable(bare), Ok(()));
            assert!(!bare.exists());
            assert_eq!(super::remove_durable(bare), Ok(()));
            println!("bare-relative-io-passed");
            return;
        }

        let dir =
            std::env::temp_dir().join(format!("irlume-bare-relative-io-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp cwd");
        let exe = std::env::current_exe().expect("current test binary");
        let out = std::process::Command::new(&exe)
            .current_dir(&dir)
            .args([
                "tests::bare_relative_filename_writes_and_removes_durably",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ENV_KEY, "1")
            .output()
            .expect("spawn child test");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "bare relative child failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("bare-relative-io-passed"),
            "bare relative child did not execute"
        );
    }

    // --- cross-version wire compatibility for typed operation errors --------
    //
    // The package ships client and daemon together, but the old daemon keeps
    // running until it restarts, so both directions happen during an upgrade.
    // These pin the behaviour that makes that safe.

    #[test]
    fn an_old_client_request_defaults_to_prose_errors() {
        // Exactly what a pre-typed-error client puts on the wire: no
        // `structured_errors` key at all. The daemon must read it as false and
        // therefore keep answering with `Error(String)`, which is the only
        // variant that client can decode.
        let wire = r#"{"ListProfiles":{"user":"alice"}}"#;
        let req: Request = serde_json::from_str(wire).expect("old request must still parse");
        match req {
            Request::ListProfiles {
                user,
                structured_errors,
                handles,
                ..
            } => {
                assert_eq!(user, "alice");
                assert!(!structured_errors, "absent field must default to opted-out");
                assert!(!handles, "absent field: the client matches on identities");
            }
            other => panic!("expected ListProfiles, got {other:?}"),
        }
    }

    #[test]
    fn an_old_daemon_ignores_the_new_request_field() {
        // The other direction: a new client sends the field to a daemon that
        // predates it. Serde ignores unknown fields, so the old daemon still
        // sees a valid request. Simulated with a struct carrying only the old
        // shape, because the old type no longer exists in this build.
        #[derive(serde::Deserialize)]
        struct OldListProfiles {
            user: String,
        }
        #[derive(serde::Deserialize)]
        enum OldRequest {
            ListProfiles(OldListProfiles),
        }
        let new_wire = serde_json::to_string(&Request::ListProfiles {
            user: "alice".into(),
            structured_errors: true,
            handles: true,
            report_backend_generation: true,
        })
        .unwrap();
        let parsed: OldRequest =
            serde_json::from_str(&new_wire).expect("old daemon must still parse a new request");
        let OldRequest::ListProfiles(p) = parsed;
        assert_eq!(p.user, "alice");
    }

    #[test]
    fn an_unknown_error_code_decodes_instead_of_failing_the_message() {
        // A newer daemon may name a code this build has never heard of. The
        // whole response must still decode, degrading to Unknown, rather than
        // failing to parse and losing the outcome entirely.
        let wire = r#"{"OperationError":{"code":"some-future-code","retryable":true}}"#;
        let resp: Response = serde_json::from_str(wire).expect("must decode");
        match resp {
            Response::OperationError {
                code,
                retryable,
                cause,
            } => {
                assert_eq!(code, OperationErrorCode::Unknown);
                assert!(retryable);
                assert_eq!(cause, None, "absent from an older daemon");
            }
            other => panic!("expected OperationError, got {other:?}"),
        }
    }

    /// ADR-0030 §5: the cause vocabulary is stable on the wire, an
    /// unknown value degrades to `Unknown`, a reply without it (older
    /// daemon) decodes with `None`, and `Error::cause()` classifies on
    /// the typed variant alone.
    #[test]
    fn outcome_cause_is_stable_on_the_wire_and_typed_at_the_error_boundary() {
        assert_eq!(
            serde_json::to_string(&OutcomeCause::NotEnrolledOnThisCamera).unwrap(),
            "\"not-enrolled-on-this-camera\""
        );
        let future: OutcomeCause = serde_json::from_str("\"some-future-cause\"").unwrap();
        assert_eq!(future, OutcomeCause::Unknown);
        let legacy = r#"{"AuthResult":{"granted":false,"score":0.0,"live":false,"reason":"no"}}"#;
        match serde_json::from_str::<Response>(legacy).unwrap() {
            Response::AuthResult { cause, .. } => assert_eq!(cause, None),
            other => panic!("{other:?}"),
        }
        let modern = serde_json::to_value(Response::AuthResult {
            granted: false,
            score: 0.0,
            live: false,
            reason: "no".into(),
            refused_by_policy: true,
            declined_by_gesture: false,
            situation: String::new(),
            cause: Some(OutcomeCause::RetryThrottled),
            tier: None,
        })
        .unwrap();
        assert_eq!(modern["AuthResult"]["cause"], "retry-throttled");
        let granted = serde_json::to_value(Response::AuthResult {
            granted: true,
            score: 0.9,
            live: true,
            reason: "match".into(),
            refused_by_policy: false,
            declined_by_gesture: false,
            situation: String::new(),
            cause: None,
            tier: None,
        })
        .unwrap();
        assert!(
            granted["AuthResult"].get("cause").is_none(),
            "absent on a grant"
        );

        assert_eq!(
            Error::PrivacyShutter("s".into()).cause(),
            OutcomeCause::PrivacyShutter
        );
        assert_eq!(
            Error::CameraUnavailable("no camera found".into()).cause(),
            OutcomeCause::CameraUnavailable
        );
        // Generic hardware is not the camera's: inference raises it too.
        assert_eq!(Error::Hardware("onnx".into()).cause(), OutcomeCause::Other);
        assert_eq!(
            Error::Enrollment("io: bad store".into()).cause(),
            OutcomeCause::SetupUnavailable
        );
        assert_eq!(
            Error::Enrollment("io: bad store".into()).to_string(),
            "io: bad store"
        );
        assert_eq!(
            Error::CameraBusy("b".into()).cause(),
            OutcomeCause::CameraInUse
        );
        assert_eq!(
            Error::StartupTimedOut("first frame timed out".into()).cause(),
            OutcomeCause::StartupTimedOut
        );
        assert_eq!(
            Error::StartupTimedOut("first frame timed out".into()).to_string(),
            "hardware: first frame timed out"
        );
        // #1063: the IR camera named none of its frames; the camera's fault,
        // with the legacy hardware prose.
        assert_eq!(
            Error::IrIlluminationUnreported("split IR frame".into()).cause(),
            OutcomeCause::CameraUnavailable
        );
        assert_eq!(
            Error::IrIlluminationUnreported("split IR frame".into()).to_string(),
            "hardware: split IR frame"
        );
        assert!(OutcomeCause::NoFace.is_face_verdict());
        assert!(!OutcomeCause::RetryThrottled.is_face_verdict());
        assert!(OutcomeCause::RetryThrottled.is_operational());
        assert!(!OutcomeCause::Unknown.is_operational());
        assert!(!OutcomeCause::NoFace.is_operational());
        for (cause, wire) in [
            (OutcomeCause::CameraInUse, r#""camera-in-use""#),
            (OutcomeCause::LidClosed, r#""lid-closed""#),
            (OutcomeCause::StartupTimedOut, r#""startup-timed-out""#),
        ] {
            assert!(!cause.is_face_verdict(), "{cause:?} is operational");
            assert!(cause.is_operational(), "{cause:?} is operational");
            assert_eq!(serde_json::to_string(&cause).unwrap(), wire);
            assert_eq!(serde_json::from_str::<OutcomeCause>(wire).unwrap(), cause);
        }
        assert_eq!(
            Error::Preempted("c".into()).cause(),
            OutcomeCause::Cancelled
        );
        assert_eq!(Error::DeadlineExpired.cause(), OutcomeCause::TimedOut);
        assert_eq!(Error::Policy("p".into()).cause(), OutcomeCause::Policy);
        assert_eq!(Error::Io("i".into()).cause(), OutcomeCause::Other);
        // Display keeps the hardware prose an older reader expects.
        assert_eq!(
            Error::PrivacyShutter("cam: shut".into()).to_string(),
            "hardware: cam: shut"
        );
    }

    #[test]
    fn operation_error_round_trips_and_retryable_defaults_false() {
        for code in [
            OperationErrorCode::NotAuthorized,
            OperationErrorCode::OperationFailed,
            OperationErrorCode::CameraBusy,
            OperationErrorCode::DeadlineExpired,
            OperationErrorCode::StartupTimedOut,
            OperationErrorCode::EnrollmentWaitExhausted,
        ] {
            let wire = serde_json::to_string(&Response::OperationError {
                code,
                retryable: false,
                cause: None,
            })
            .unwrap();
            match serde_json::from_str::<Response>(&wire).unwrap() {
                Response::OperationError { code: back, .. } => assert_eq!(back, code),
                other => panic!("expected OperationError, got {other:?}"),
            }
        }
        // An older peer that omits `retryable` must not fail to decode.
        let resp: Response =
            serde_json::from_str(r#"{"OperationError":{"code":"not-authorized"}}"#).unwrap();
        match resp {
            Response::OperationError { retryable, .. } => assert!(!retryable),
            other => panic!("expected OperationError, got {other:?}"),
        }
    }

    #[test]
    fn error_codes_serialize_as_the_published_kebab_case_names() {
        // These strings are the public contract's codes; a rename here is a
        // breaking change for every consumer.
        let json = serde_json::to_string(&OperationErrorCode::NotAuthorized).unwrap();
        assert_eq!(json, r#""not-authorized""#);
        let json = serde_json::to_string(&OperationErrorCode::OperationFailed).unwrap();
        assert_eq!(json, r#""operation-failed""#);
        let json = serde_json::to_string(&OperationErrorCode::CameraBusy).unwrap();
        assert_eq!(json, r#""camera-busy""#);
        let json = serde_json::to_string(&OperationErrorCode::DeadlineExpired).unwrap();
        assert_eq!(json, r#""deadline-expired""#);
        let json = serde_json::to_string(&OperationErrorCode::StartupTimedOut).unwrap();
        assert_eq!(json, r#""startup-timed-out""#);
        let json = serde_json::to_string(&OperationErrorCode::EnrollmentWaitExhausted).unwrap();
        assert_eq!(json, r#""enrollment-wait-exhausted""#);
    }
    use super::*;

    #[cfg(unix)]
    #[test]
    fn write_0600_atomic_replaces_content_at_0600_without_stray_temp() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("irlume-atomic-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let target = dir.join("seal.json");
        // Fresh write, then an overwrite: the new content fully replaces the old.
        write_0600_atomic(&target, b"OLD-SEAL").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"OLD-SEAL");
        write_0600_atomic(&target, b"NEW-SEAL-longer").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"NEW-SEAL-longer");
        // 0600, and no leftover `.seal.json.tmp.*` beside it.
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "must be 0600");
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(strays.is_empty(), "atomic write left a temp file behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `Locked:` kB of the /proc/self/smaps mapping containing `addr`
    /// (Linux splits a VMA on mlock, so a locked buffer's mapping reports a
    /// nonzero value). `None` when the address isn't found.
    fn locked_kb_of(addr: usize) -> Option<u64> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
        let mut in_range = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ') {
                if let Some((s, e)) = range.split_once('-') {
                    if let (Ok(s), Ok(e)) =
                        (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
                    {
                        in_range = s <= addr && addr < e;
                        continue;
                    }
                }
            }
            if in_range {
                if let Some(rest) = line.strip_prefix("Locked:") {
                    return rest.trim().trim_end_matches("kB").trim().parse().ok();
                }
            }
        }
        None
    }

    #[repr(C)]
    struct CapabilityHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapabilityData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn drop_and_verify_ipc_lock_capability() {
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
        const CAP_IPC_LOCK_BIT: u32 = 1 << 14;
        let mut header = CapabilityHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapabilityData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        // SAFETY: header/data use Linux's v3 capability ABI and point to
        // initialized writable storage for the calling process (pid 0).
        let rc = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
        assert_eq!(rc, 0, "capget failed: {}", std::io::Error::last_os_error());
        data[0].effective &= !CAP_IPC_LOCK_BIT;
        data[0].permitted &= !CAP_IPC_LOCK_BIT;
        data[0].inheritable &= !CAP_IPC_LOCK_BIT;
        // SAFETY: the same valid v3 buffers now request only removal of one
        // capability from this process; dropping one's own capability is allowed.
        let rc = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
        assert_eq!(rc, 0, "capset failed: {}", std::io::Error::last_os_error());
        // SAFETY: refresh the initialized data through the same v3 ABI.
        let rc = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
        assert_eq!(rc, 0, "capget failed: {}", std::io::Error::last_os_error());
        assert_eq!(data[0].effective & CAP_IPC_LOCK_BIT, 0);
    }

    // Regression: e8e59c2. SecretBytes derived Deserialize, constructing the
    // inner Vec directly and skipping new()'s mlock: a secret received over
    // IPC was swappable/dumpable. Deserialization must route through new(),
    // observable as the deserialized buffer's pages being memlocked.
    #[test]
    fn deserialized_secret_bytes_are_memlocked_like_new() {
        // Big enough to own whole pages, so the smaps Locked field is
        // unambiguous; serialized from a plain (unlocked) Vec.
        let payload: Vec<u8> = (0..16384u32).map(|i| (i % 251) as u8).collect();
        let wire = serde_json::to_string(&payload).unwrap();

        // Deserialize FIRST, before anything else in this test locks pages the
        // allocator might hand back.
        let de: SecretBytes = serde_json::from_str(&wire).unwrap();
        assert_eq!(de.expose(), payload.as_slice());
        assert_eq!(de.len(), payload.len());
        assert!(!de.is_empty());
        // Debug stays redacted through the custom impl path.
        assert_eq!(format!("{de:?}"), "SecretBytes([16384 bytes redacted])");

        // Control: can this environment mlock at all? (RLIMIT_MEMLOCK may
        // forbid it; lock_slice is best-effort by design, so then there is
        // nothing observable to assert and the test stands down.)
        let control = SecretBytes::new(vec![0x5a; 16384]);
        let control_mid = control.expose().as_ptr() as usize + 8192;
        match locked_kb_of(control_mid) {
            Some(kb) if kb > 0 => {}
            _ => {
                eprintln!("skipping: environment cannot mlock (RLIMIT_MEMLOCK?)");
                return;
            }
        }
        let de_mid = de.expose().as_ptr() as usize + 8192;
        let locked = locked_kb_of(de_mid).unwrap_or(0);
        assert!(
            locked > 0,
            "a deserialized SecretBytes must be memlocked like a new()-built one"
        );
    }

    // Regression: deriving Clone copied the inner Vec directly, bypassing
    // SecretBytes::new() and leaving the copied plaintext swappable/dumpable.
    #[test]
    fn cloned_secret_bytes_are_memlocked_like_new() {
        if let Ok(case) = std::env::var("IRLUME_TEST_SECRET_CLONE_MEMLOCK") {
            drop_and_verify_ipc_lock_capability();
            let (limit, source_must_lock, clone_must_lock) = match case.as_str() {
                "zero" => (0, false, false),
                "constrained" => (384 * 1024, true, false),
                "adequate" => (2 * 1024 * 1024, true, true),
                other => panic!("unknown clone memlock test case: {other}"),
            };
            let rlimit = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            // SAFETY: `rlimit` is fully initialized and this fresh child only
            // lowers its own RLIMIT_MEMLOCK before allocating either secret.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlimit) }, 0);

            // Large, distinct allocations make page ownership and aggregate
            // accounting unambiguous at the three selected limits.
            if case == "adequate" {
                let first = SecretBytes::new(vec![0x61; 256 * 1024]);
                let second = SecretBytes::new(vec![0x62; 256 * 1024]);
                let first_locked =
                    locked_kb_of(first.expose().as_ptr() as usize + 128 * 1024).unwrap_or(0) > 0;
                let second_locked =
                    locked_kb_of(second.expose().as_ptr() as usize + 128 * 1024).unwrap_or(0) > 0;
                if !first_locked || !second_locked {
                    eprintln!("unsupported: two live adequate-budget controls did not lock");
                    println!("clone-memlock-case-{case}-unsupported");
                    return;
                }
                drop((first, second));
            }
            let source = SecretBytes::new(vec![0x31; 256 * 1024]);
            let clone = source.clone();
            assert_eq!(clone.expose(), source.expose());
            assert_ne!(clone.expose().as_ptr(), source.expose().as_ptr());
            let source_locked =
                locked_kb_of(source.expose().as_ptr() as usize + 128 * 1024).unwrap_or(0) > 0;
            let clone_locked =
                locked_kb_of(clone.expose().as_ptr() as usize + 128 * 1024).unwrap_or(0) > 0;
            if case == "zero" && (source_locked || clone_locked) {
                eprintln!("unsupported: zero-budget locks appear effective after capability drop");
                println!("clone-memlock-case-{case}-unsupported");
                return;
            }
            if case == "constrained" && !source_locked {
                eprintln!("unsupported: constrained-budget source control did not lock");
                println!("clone-memlock-case-{case}-unsupported");
                return;
            }
            assert_eq!(source_locked, source_must_lock, "case {case}: source");
            assert_eq!(clone_locked, clone_must_lock, "case {case}: clone");
            println!("clone-memlock-case-{case}-passed");
            return;
        }

        let mut inherited = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `inherited` is initialized storage for getrlimit's output.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut inherited) };
        assert_eq!(rc, 0);
        if inherited.rlim_max < 2 * 1024 * 1024 {
            eprintln!(
                "skipping clone memlock cases: inherited hard limit {} cannot establish the \
                 required 2 MiB adequate-budget control",
                inherited.rlim_max
            );
            return;
        }

        let exe = std::env::current_exe().unwrap();
        for case in ["zero", "constrained", "adequate"] {
            let out = std::process::Command::new(&exe)
                .args([
                    "tests::cloned_secret_bytes_are_memlocked_like_new",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("IRLUME_TEST_SECRET_CLONE_MEMLOCK", case)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "clone memlock case {case} failed; stdout: {}; stderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                [
                    format!("clone-memlock-case-{case}-passed"),
                    format!("clone-memlock-case-{case}-unsupported"),
                ]
                .iter()
                .any(|marker| String::from_utf8_lossy(&out.stdout).contains(marker)),
                "clone memlock case {case} did not run"
            );
        }
    }

    #[test]
    fn error_display_prefixes_each_variant() {
        // The PAM module and CLI print these verbatim; the category prefix is
        // what tells a user (and the docs) which subsystem failed.
        let cases: &[(Error, &str)] = &[
            (Error::Io("socket gone".into()), "io: socket gone"),
            (Error::Protocol("bad frame".into()), "protocol: bad frame"),
            (
                Error::NotAuthorized("peer uid 1000".into()),
                "not authorized: peer uid 1000",
            ),
            (Error::Hardware("no camera".into()), "hardware: no camera"),
            (Error::Tpm("unseal failed".into()), "tpm: unseal failed"),
            (
                Error::Policy("PCR mismatch: [7]".into()),
                "policy: PCR mismatch: [7]",
            ),
        ];
        for (e, want) in cases {
            assert_eq!(e.to_string(), *want);
        }
    }

    #[test]
    fn secret_bytes_expose_len_and_redaction_invariants() {
        let sb = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(sb.expose(), &[1, 2, 3]);
        assert_eq!(sb.len(), sb.expose().len());
        assert!(!sb.is_empty());
        // Debug must name only the length, never any content byte.
        assert_eq!(format!("{sb:?}"), "SecretBytes([3 bytes redacted])");

        // A clone exposes the same bytes but its own copy (drop-zeroize of one
        // must not scrub the other).
        let clone = sb.clone();
        assert_eq!(clone.expose(), sb.expose());
        assert_ne!(clone.expose().as_ptr(), sb.expose().as_ptr());

        // Explicit zeroize empties the buffer (Vec zeroize scrubs + clears).
        let mut z = SecretBytes::new(vec![9; 32]);
        z.zeroize();
        assert!(z.is_empty());
        assert_eq!(z.len(), 0);

        // Default is the empty secret.
        let d = SecretBytes::default();
        assert!(d.is_empty());
        assert_eq!(format!("{d:?}"), "SecretBytes([0 bytes redacted])");

        // #[serde(transparent)]: ships as a plain byte array on the wire.
        assert_eq!(
            serde_json::to_string(&SecretBytes::new(vec![7, 8])).unwrap(),
            "[7,8]"
        );
    }

    #[test]
    fn secret_bytes_deserialize_handles_small_and_large_payloads_with_zeroizing_growth() {
        for len in [0usize, 1, 56, 64, 255, 256] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let wire = serde_json::to_string(&payload).unwrap();
            let de: SecretBytes = serde_json::from_str(&wire).unwrap();
            assert_eq!(de.expose(), payload.as_slice(), "len={len}");
            assert_eq!(
                de.0.capacity(),
                256,
                "secrets <= 256 bytes must stay in the initial 256-byte allocation (len={len})"
            );
        }

        for (len, expected_cap) in [(257usize, 512usize), (512, 512), (513, 1024), (4096, 4096)] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31) % 251) as u8).collect();
            let wire = serde_json::to_string(&payload).unwrap();
            let de: SecretBytes = serde_json::from_str(&wire).unwrap();
            assert_eq!(de.expose(), payload.as_slice(), "len={len}");
            assert_eq!(
                de.0.capacity(),
                expected_cap,
                "secrets > 256 bytes must grow via explicit power-of-two Zeroizing steps (len={len})"
            );
        }

        assert!(serde_json::from_str::<SecretBytes>("[1, 2, \"bad\"]").is_err());
        assert!(serde_json::from_str::<SecretBytes>("[256]").is_err());
    }

    #[test]
    fn zeroize_i16_slice_wipes_all_elements() {
        let mut buf = [0i16; 512];
        for (idx, slot) in buf.iter_mut().enumerate() {
            let val = (idx as i16) - 256;
            *slot = if val == 0 { 256 } else { val };
        }
        assert!(buf.iter().all(|&v| v != 0));
        zeroize_i16_slice(&mut buf);
        assert!(buf.iter().all(|&v| v == 0));
    }

    #[test]
    fn request_wire_compat_defaults_for_older_callers() {
        // An 0.1.x pam_irlume sends Authenticate without `service`; the field
        // must default to None, not fail the parse (login would break).
        let r: Request = serde_json::from_str(r#"{"Authenticate":{"user":"alice"}}"#).unwrap();
        match r {
            Request::Authenticate { user, service, .. } => {
                assert_eq!(user, "alice");
                assert_eq!(service, None);
            }
            other => panic!("expected Authenticate, got {other:?}"),
        }
        // Enroll without `reset` (pre-0.5 callers) defaults to false: an old
        // client must never trigger the wipe-first path.
        let r: Request =
            serde_json::from_str(r#"{"Enroll":{"user":"alice","profile":null,"scans":null}}"#)
                .unwrap();
        match r {
            Request::Enroll { user, reset, .. } => {
                assert_eq!(user, "alice");
                assert!(!reset);
            }
            other => panic!("expected Enroll, got {other:?}"),
        }
        // Response::Health from a daemon predating `version` parses with the
        // empty-string default (the TUI shows "unknown" instead of erroring).
        let r: Response = serde_json::from_str(
            r#"{"Health":{"tier":"secure","rgb_dev":null,"ir_dev":null,"mesh":true,"adapter":false}}"#,
        )
        .unwrap();
        match r {
            Response::Health { version, tier, .. } => {
                assert_eq!(version, "");
                assert_eq!(tier, "secure");
            }
            other => panic!("expected Health, got {other:?}"),
        }
    }

    #[test]
    fn health_pad_status_is_typed_and_defaults_unknown_for_old_daemons() {
        let old: Response = serde_json::from_str(
            r#"{"Health":{"tier":"secure","rgb_dev":null,"ir_dev":null,"mesh":true,"adapter":false}}"#,
        )
        .unwrap();
        match old {
            Response::Health {
                rgb_pad, ir_pad, ..
            } => {
                assert_eq!(rgb_pad, None);
                assert_eq!(ir_pad, None);
            }
            other => panic!("expected Health, got {other:?}"),
        }

        let current: Response = serde_json::from_str(
            r#"{"Health":{"tier":"secure","rgb_dev":null,"ir_dev":null,"mesh":true,"adapter":false,"rgb_pad":"loaded","ir_pad":"load-failed"}}"#,
        )
        .unwrap();
        match current {
            Response::Health {
                rgb_pad, ir_pad, ..
            } => {
                assert_eq!(rgb_pad, Some(PadModelStatus::Loaded));
                assert_eq!(ir_pad, Some(PadModelStatus::LoadFailed));
            }
            other => panic!("expected Health, got {other:?}"),
        }
    }

    #[test]
    fn health_preserves_capture_fault_and_accepts_legacy_replies() {
        let mut wire = serde_json::json!({"Health": {
            "tier": "secure", "rgb_dev": null, "ir_dev": null, "mesh": false, "adapter": false
        }});
        let legacy: Response = serde_json::from_value(wire.clone()).unwrap();
        assert!(serde_json::to_value(legacy).unwrap()["Health"]
            .get("capture_blocked")
            .is_none());
        for blocked in [true, false] {
            wire["Health"]["capture_blocked"] = serde_json::json!(blocked);
            let response: Response = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(
                serde_json::to_value(response).unwrap()["Health"]["capture_blocked"],
                blocked
            );
        }
    }

    #[test]
    fn health_preserves_debug_logging_active_and_defaults_none_for_old_daemons() {
        let mut wire = serde_json::json!({"Health": {
            "tier": "secure", "rgb_dev": null, "ir_dev": null, "mesh": false, "adapter": false
        }});
        let legacy: Response = serde_json::from_value(wire.clone()).unwrap();
        assert!(matches!(
            legacy,
            Response::Health {
                debug_logging_active: None,
                ..
            }
        ));
        assert!(serde_json::to_value(legacy).unwrap()["Health"]
            .get("debug_logging_active")
            .is_none());
        for active in [true, false] {
            wire["Health"]["debug_logging_active"] = serde_json::json!(active);
            let response: Response = serde_json::from_value(wire.clone()).unwrap();
            assert!(matches!(
                response,
                Response::Health {
                    debug_logging_active: Some(got),
                    ..
                } if got == active
            ));
            assert_eq!(
                serde_json::to_value(response).unwrap()["Health"]["debug_logging_active"],
                active
            );
        }
    }

    #[test]
    fn health_model_cache_status_round_trips_and_defaults_none_for_old_daemons() {
        let old: Response = serde_json::from_str(
            r#"{"Health":{"tier":"secure","rgb_dev":null,"ir_dev":null,"mesh":true,"adapter":false}}"#,
        )
        .unwrap();
        assert!(matches!(
            old,
            Response::Health {
                model_cache: None,
                ..
            }
        ));

        for status in [
            ModelCacheStatus::Active {
                cached_roles: vec!["recognizer".into(), "rgb_pad".into()],
                fsverity_active: true,
                disk_bytes: 996_147_200,
            },
            ModelCacheStatus::Disabled,
            ModelCacheStatus::Fallback {
                reason: "untrusted cache root".into(),
            },
        ] {
            let msg = Response::Health {
                tier: "secure".into(),
                rgb_dev: None,
                ir_dev: None,
                mesh: true,
                adapter: false,
                rgb_pad: Some(PadModelStatus::Loaded),
                ir_pad: Some(PadModelStatus::Loaded),
                version: "0.17.1".into(),
                apparmor: None,
                split_trust: Some(false),
                model_cache: Some(status.clone()),
                capture_blocked: None,
                debug_logging_active: None,
            };
            let wire = serde_json::to_string(&msg).unwrap();
            let back: Response = serde_json::from_str(&wire).unwrap();
            assert!(matches!(
                back,
                Response::Health {
                    model_cache: Some(ref got),
                    ..
                } if got == &status
            ));
        }

        let future: Response = serde_json::from_str(
            r#"{"Health":{"tier":"secure","rgb_dev":null,"ir_dev":null,"mesh":true,"adapter":false,"model_cache":{"state":"future_mode"}}}"#,
        )
        .unwrap();
        assert!(matches!(
            future,
            Response::Health {
                model_cache: Some(ModelCacheStatus::Unknown),
                ..
            }
        ));
    }

    /// `Authenticate` crosses a live-upgrade boundary in both directions: an
    /// old PAM omits the attestation, while a new PAM can meet an old daemon
    /// whose reader knows only `user` and `service`.
    #[test]
    fn authenticate_intent_attestation_is_compatible_in_both_directions() {
        let old: Request =
            serde_json::from_str(r#"{"Authenticate":{"user":"alice","service":"sudo"}}"#).unwrap();
        assert!(matches!(
            old,
            Request::Authenticate {
                guidance: false,
                extended_guidance: false,
                structured_errors: false,
                brightness_boost_opt_in: false,
                user,
                service: Some(service),
                intent_confirmation: None,
            } if user == "alice" && service == "sudo"
        ));

        let without_attestation = Request::Authenticate {
            guidance: false,
            extended_guidance: false,
            structured_errors: false,
            brightness_boost_opt_in: false,
            user: "alice".into(),
            service: Some("kde".into()),
            intent_confirmation: None,
        };
        let value = serde_json::to_value(without_attestation).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"Authenticate":{"user":"alice","service":"kde"}}),
            "None must be omitted so the ordinary wire shape stays unchanged"
        );

        let new = Request::Authenticate {
            guidance: false,
            extended_guidance: false,
            structured_errors: false,
            brightness_boost_opt_in: false,
            user: "alice".into(),
            service: Some("sudo".into()),
            intent_confirmation: Some(IntentAttestation::PamConversation),
        };
        let wire = serde_json::to_string(&new).unwrap();
        let round_trip: Request = serde_json::from_str(&wire).unwrap();
        assert!(matches!(
            round_trip,
            Request::Authenticate {
                guidance: false,
                extended_guidance: false,
                structured_errors: false,
                brightness_boost_opt_in: false,
                user,
                service: Some(service),
                intent_confirmation: Some(IntentAttestation::PamConversation),
            } if user == "alice" && service == "sudo"
        ));

        #[derive(serde::Deserialize)]
        struct OldAuthenticate {
            user: String,
            #[serde(default)]
            service: Option<String>,
        }
        #[derive(serde::Deserialize)]
        enum OldRequest {
            Authenticate(OldAuthenticate),
        }

        let parsed: OldRequest = serde_json::from_str(&wire).unwrap();
        let OldRequest::Authenticate(old) = parsed;
        assert_eq!(old.user, "alice");
        assert_eq!(old.service.as_deref(), Some("sudo"));

        // brightness_boost_opt_in round-trips when true, stays omitted when false,
        // and Response::BrightnessBoost round-trips cleanly.
        let boost_req = Request::Authenticate {
            guidance: false,
            extended_guidance: false,
            structured_errors: false,
            brightness_boost_opt_in: true,
            user: "alice".into(),
            service: Some("kde".into()),
            intent_confirmation: None,
        };
        let boost_wire = serde_json::to_string(&boost_req).unwrap();
        assert!(boost_wire.contains("\"brightness_boost_opt_in\":true"));
        let decoded_boost: Request = serde_json::from_str(&boost_wire).unwrap();
        assert!(matches!(
            decoded_boost,
            Request::Authenticate {
                brightness_boost_opt_in: true,
                ..
            }
        ));
        for active in [true, false] {
            let wire = serde_json::to_string(&Response::BrightnessBoost { active }).unwrap();
            let decoded: Response = serde_json::from_str(&wire).unwrap();
            assert!(matches!(
                decoded,
                Response::BrightnessBoost { active: got } if got == active
            ));
        }
    }

    #[test]
    fn enrolled_response_round_trips() {
        // The daemon serializes Response over the socket and the TUI/CLI
        // deserialize it; the enroll merge fix depends on this variant carrying
        // the resolved profile + the merged scan names intact.
        for r in [
            Response::Enrolled {
                profile: "Face Profile 1".into(),
                created: true,
                added: 3,
                total: 3,
                room: Some(27),
                added_scans: vec![],
                ambient_lit: Some(0),
                coverage: None,
            },
            Response::Enrolled {
                profile: "Face Profile 1".into(),
                created: false,
                added: 1,
                total: 8,
                room: Some(22),
                added_scans: vec!["scan8".into()],
                ambient_lit: Some(2),
                coverage: Some(ProfileCoverage {
                    total_scans: 8,
                    max_scans: 30,
                    classified_scans: 1,
                    yaw: PoseYawBuckets {
                        left: 0,
                        center: 1,
                        right: 0,
                    },
                    pitch: PosePitchBuckets {
                        up: 0,
                        level: 1,
                        down: 0,
                    },
                    lighting: LightingBuckets {
                        dim: 0,
                        normal: 0,
                        bright: 1,
                    },
                    yaw_bins_6: None,
                    pitch_bins_6: None,
                }),
            },
        ] {
            let wire = serde_json::to_string(&r).unwrap();
            let back: Response = serde_json::from_str(&wire).unwrap();
            match (r, back) {
                (
                    Response::Enrolled {
                        profile: p1,
                        created: c1,
                        added: a1,
                        total: t1,
                        room: r1,
                        added_scans: s1,
                        ambient_lit: l1,
                        coverage: cov1,
                    },
                    Response::Enrolled {
                        profile: p2,
                        created: c2,
                        added: a2,
                        total: t2,
                        room: r2,
                        added_scans: s2,
                        ambient_lit: l2,
                        coverage: cov2,
                    },
                ) => {
                    assert_eq!(
                        (p1, c1, a1, t1, r1, s1, l1, cov1),
                        (p2, c2, a2, t2, r2, s2, l2, cov2)
                    );
                }
                _ => panic!("Enrolled did not round-trip to Enrolled"),
            }
        }
    }
}

/// What a released keyring secret actually is, on the wire.
///
/// Mirrors `irlume_core::envelope::SecretKind`. It is declared here rather than
/// shared because irlume-common is the dependency of irlume-core, not the other
/// way round, and the PAM module needs it without the TPM stack.
///
/// The consumer differs by kind: a login password goes into `PAM_AUTHTOK`, a
/// wallet key goes to `ksecretd` through `irlume-kwallet-init`. Sending it on
/// the wire means the PAM module never has to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum KeyringSecretKind {
    /// The user's Unix login password.
    #[default]
    LoginPassword,
    /// The 56-byte key `ksecretd` opens the KDE wallet with.
    KdeWalletKey,
    /// A random token the GNOME login keyring has been re-keyed to (#250). Not
    /// a password: it must never reach `PAM_AUTHTOK`, where `pam_unix` on a
    /// Debian-style stack would consume it as the Unix password and fail the
    /// login. It goes to `gnome-keyring-daemon`'s control socket instead, via
    /// the session helper.
    GnomeKeyringToken,
}

/// Wire constants for the KDE wallet handoff.
///
/// These are shared with software we do not ship (`pam_kwallet5`, `ksecretd`).
/// They live here rather than in `irlume-core` so the tiny handoff helper can
/// use them without pulling in the TPM and inference stacks, and so there is a
/// single definition for both sides to agree on.
pub mod kwallet_wire {
    /// Length of the derived key. `KWALLET_PAM_KEYSIZE` in kwallet-pam's
    /// `pam_kwallet.c`; `PBKDF2_SHA512_KEYSIZE` in kwallet's
    /// `src/runtime/ksecretd/main.cpp`, whose `waitForHash()` reads exactly
    /// this many bytes and no more.
    pub const KEY_LEN: usize = 56;

    /// Length of the salt file. `KWALLET_PAM_SALTSIZE`.
    pub const SALT_LEN: usize = 56;

    /// PBKDF2 iteration count. `KWALLET_PAM_ITERATIONS`.
    pub const ITERATIONS: u32 = 50_000;

    /// Helper exit status meaning the salt path is absent. Every other
    /// nonzero status is a read or policy failure.
    pub const SALT_ABSENT_EXIT: i32 = 3;

    /// Helper exit status meaning `/run/user/<uid>` does not exist yet: the
    /// auth phase of a first login after a cold boot, before logind has
    /// opened the session. The caller may retry once the session is open.
    /// Every other nonzero status is a failure.
    pub const SESSION_NOT_READY_EXIT: i32 = 4;

    /// Basename of the handoff socket inside `XDG_RUNTIME_DIR`.
    ///
    /// Deliberately the same name `pam_kwallet5` uses (`socketPrefix` in
    /// `pam_kwallet.c`), because Plasma's `plasma-kwallet-pam.service` runs
    /// `env | socat STDIN UNIX-CONNECT:$PAM_KWALLET5_LOGIN` and that is how
    /// `ksecretd` gets the session environment it blocks waiting for. Using the
    /// same name and exporting the same variable means Plasma delivers the
    /// environment to our daemon with no change on its side.
    pub const SOCKET_NAME: &str = "kwallet5.socket";

    /// The environment variable Plasma's autostart reads.
    pub const LOGIN_ENV: &str = "PAM_KWALLET5_LOGIN";
}

/// Installed path of the KDE wallet handoff helper.
///
/// Under `libexec` rather than `bin`: it is not a command a user runs, it takes
/// a secret on stdin, and it is only meaningful inside a PAM transaction.
/// `IRLUME_KWALLET_INIT` overrides it for tests and for distributions that
/// place libexec elsewhere.
pub const KWALLET_INIT_PATH: &str = "/usr/libexec/irlume/irlume-kwallet-init";

/// Installed path of the GNOME keyring unlock helper (#250). Same reasoning as
/// [`KWALLET_INIT_PATH`]: takes a secret on stdin, only meaningful inside a PAM
/// transaction, overridable via `IRLUME_GKR_UNLOCK` for tests.
pub const GKR_UNLOCK_PATH: &str = "/usr/libexec/irlume/irlume-gkr-unlock";

#[cfg(test)]
mod live_status_request_tests {
    #[test]
    fn live_status_request_is_a_payload_free_read() {
        let request = serde_json::from_str::<super::Request>(r#""LiveStatus""#);
        assert!(
            request.is_ok(),
            "LiveStatus must be an additive payload-free request"
        );
        assert_eq!(
            serde_json::to_value(request.unwrap()).unwrap(),
            "LiveStatus"
        );
    }

    #[test]
    fn tune_request_carries_the_evidence_path_optionally() {
        // Newer CLI, older field absent: defaults to None (no emission).
        let absent: super::Request =
            serde_json::from_str(r#"{"TuneCaptureMode":{"rounds":6}}"#).expect("absent path");
        match absent {
            super::Request::TuneCaptureMode {
                rounds,
                emit_record_path,
            } => {
                assert_eq!(rounds, Some(6));
                assert_eq!(emit_record_path, None);
            }
            other => panic!("unexpected request: {other:?}"),
        }
        let present: super::Request = serde_json::from_str(
            r#"{"TuneCaptureMode":{"rounds":6,"emit_record_path":"/tmp/evidence.json"}}"#,
        )
        .expect("present path");
        match present {
            super::Request::TuneCaptureMode {
                rounds,
                emit_record_path,
            } => {
                assert_eq!(rounds, Some(6));
                assert_eq!(emit_record_path.as_deref(), Some("/tmp/evidence.json"));
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn verify_test_wire_shape_omits_false_flags_and_is_unknown_to_legacy_decoders() {
        let minimal = super::Request::VerifyTest {
            guidance: false,
            extended_guidance: false,
            structured_errors: false,
            user: "alice".into(),
        };
        let minimal_wire = serde_json::to_string(&minimal).expect("serialize minimal VerifyTest");
        assert_eq!(minimal_wire, r#"{"VerifyTest":{"user":"alice"}}"#);
        let decoded_minimal: super::Request =
            serde_json::from_str(&minimal_wire).expect("deserialize minimal VerifyTest");
        assert!(matches!(
            decoded_minimal,
            super::Request::VerifyTest {
                guidance: false,
                extended_guidance: false,
                structured_errors: false,
                ref user,
            } if user == "alice"
        ));

        let full = super::Request::VerifyTest {
            guidance: true,
            extended_guidance: false,
            structured_errors: true,
            user: "alice".into(),
        };
        let full_wire = serde_json::to_string(&full).expect("serialize full VerifyTest");
        assert_eq!(
            full_wire,
            r#"{"VerifyTest":{"guidance":true,"structured_errors":true,"user":"alice"}}"#
        );
        let decoded_full: super::Request =
            serde_json::from_str(&full_wire).expect("deserialize full VerifyTest");
        assert!(matches!(
            decoded_full,
            super::Request::VerifyTest {
                guidance: true,
                extended_guidance: false,
                structured_errors: true,
                ref user,
            } if user == "alice"
        ));

        #[derive(serde::Deserialize)]
        enum OlderDaemonRequest {
            Authenticate {
                #[serde(rename = "user")]
                _user: String,
            },
        }
        assert!(
            serde_json::from_str::<OlderDaemonRequest>(&full_wire).is_err(),
            "older daemons must reject VerifyTest as an unknown variant"
        );
    }

    #[test]
    fn auth_guidance_detailed_variants_and_extended_flag_are_wire_compatible() {
        let legacy_verify =
            r#"{"VerifyTest":{"guidance":true,"structured_errors":true,"user":"alice"}}"#;
        let decoded: super::Request = serde_json::from_str(legacy_verify)
            .expect("legacy VerifyTest without extended_guidance");
        assert!(matches!(
            decoded,
            super::Request::VerifyTest {
                guidance: true,
                extended_guidance: false,
                structured_errors: true,
                ref user,
            } if user == "alice"
        ));
        assert_eq!(serde_json::to_string(&decoded).unwrap(), legacy_verify);

        let detailed = super::Request::VerifyTest {
            guidance: true,
            extended_guidance: true,
            structured_errors: true,
            user: "alice".into(),
        };
        let detailed_wire = serde_json::to_string(&detailed).unwrap();
        assert!(detailed_wire.contains(r#""extended_guidance":true"#));
        assert!(matches!(
            serde_json::from_str::<super::Request>(&detailed_wire).unwrap(),
            super::Request::VerifyTest {
                guidance: true,
                extended_guidance: true,
                structured_errors: true,
                ref user,
            } if user == "alice"
        ));

        let legacy_auth = r#"{"Authenticate":{"user":"alice","service":null}}"#;
        let decoded_auth: super::Request = serde_json::from_str(legacy_auth)
            .expect("legacy Authenticate without extended_guidance");
        assert!(matches!(
            decoded_auth,
            super::Request::Authenticate {
                guidance: false,
                extended_guidance: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_string(&decoded_auth).unwrap(), legacy_auth);

        for variant in [
            super::AuthGuidance::LookTowardCamera,
            super::AuthGuidance::MoveCloser,
            super::AuthGuidance::MoveFarther,
            super::AuthGuidance::CenterFace,
            super::AuthGuidance::TooBright,
            super::AuthGuidance::TooDark,
            super::AuthGuidance::SingleFaceOnly,
            super::AuthGuidance::HoldStill,
            super::AuthGuidance::Clear,
        ] {
            let wire = serde_json::to_string(&super::Response::AuthGuidance(variant)).unwrap();
            let round_trip: super::Response = serde_json::from_str(&wire).unwrap();
            assert!(
                matches!(round_trip, super::Response::AuthGuidance(v) if v == variant),
                "round-trip failed for {variant:?}: {wire}"
            );
        }

        let future: super::Response =
            serde_json::from_str(r#"{"AuthGuidance":"FutureCoachingHint"}"#)
                .expect("unknown AuthGuidance variant must decode to Unknown");
        assert!(matches!(
            future,
            super::Response::AuthGuidance(super::AuthGuidance::Unknown)
        ));
    }

    #[test]
    fn auth_result_tier_is_additive_and_unknown_tier_decodes_safely() {
        let legacy = r#"{"AuthResult":{"granted":true,"score":0.9,"live":true,"reason":"ok"}}"#;
        match serde_json::from_str::<super::Response>(legacy).expect("legacy AuthResult parses") {
            super::Response::AuthResult { tier, .. } => assert_eq!(tier, None),
            other => panic!("unexpected response: {other:?}"),
        }

        let no_tier = serde_json::to_value(super::Response::AuthResult {
            granted: false,
            score: 0.0,
            live: false,
            reason: "policy".into(),
            refused_by_policy: true,
            declined_by_gesture: false,
            situation: String::new(),
            cause: Some(super::OutcomeCause::Policy),
            tier: None,
        })
        .expect("serialize no-tier AuthResult");
        assert!(
            no_tier["AuthResult"].get("tier").is_none(),
            "tier: None must be omitted on the wire"
        );

        for (wire, want) in [
            ("secure", super::AuthTier::Secure),
            ("convenience", super::AuthTier::Convenience),
        ] {
            let encoded = serde_json::to_value(super::Response::AuthResult {
                granted: true,
                score: 0.9,
                live: true,
                reason: "match".into(),
                refused_by_policy: false,
                declined_by_gesture: false,
                situation: String::new(),
                cause: None,
                tier: Some(want),
            })
            .expect("serialize tiered AuthResult");
            assert_eq!(encoded["AuthResult"]["tier"], wire);
            let round_trip: super::Response =
                serde_json::from_value(encoded).expect("round-trip tiered AuthResult");
            match round_trip {
                super::Response::AuthResult { tier, .. } => assert_eq!(tier, Some(want)),
                other => panic!("unexpected response: {other:?}"),
            }
        }

        let future = r#"{"AuthResult":{"granted":true,"score":0.9,"live":true,"reason":"ok","tier":"future-tier"}}"#;
        match serde_json::from_str::<super::Response>(future).expect("future tier parses") {
            super::Response::AuthResult { tier, .. } => {
                assert_eq!(tier, Some(super::AuthTier::Unknown));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn diagnostic_rgb_format_parse_and_fourcc() {
        use super::DiagnosticRgbFormat;

        for (raw, want, fourcc, text) in [
            ("yuyv", DiagnosticRgbFormat::Yuyv, *b"YUYV", "YUYV"),
            ("YUYV", DiagnosticRgbFormat::Yuyv, *b"YUYV", "YUYV"),
            ("Nv12", DiagnosticRgbFormat::Nv12, *b"NV12", "NV12"),
            ("mjpg", DiagnosticRgbFormat::Mjpg, *b"MJPG", "MJPG"),
            ("MJPG", DiagnosticRgbFormat::Mjpg, *b"MJPG", "MJPG"),
        ] {
            let parsed = DiagnosticRgbFormat::parse_cli(raw).expect("valid rgb format");
            assert_eq!(parsed, want);
            assert_eq!(parsed.as_fourcc(), fourcc);
            assert_eq!(parsed.as_str(), text);
        }

        for invalid in ["", "auto", "rgb3", "grey", "mjpeg", "yuy2", " yuyv "] {
            assert_eq!(
                DiagnosticRgbFormat::parse_cli(invalid),
                None,
                "unexpectedly accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn camera_diagnostics_options_defaults_and_request_wire_compat() {
        use super::{CameraDiagnosticsOptions, DiagnosticRgbFormat, Request};

        let defaulted: CameraDiagnosticsOptions =
            serde_json::from_str("{}").expect("empty object defaults");
        assert_eq!(defaulted, CameraDiagnosticsOptions::default());
        assert!(!defaulted.concurrent);
        assert_eq!(defaulted.rgb_format, None);
        assert!(!defaulted.compare_formats);
        assert!(!defaulted.structured_errors);

        // Plain CameraDiagnostics remains an unchanged unit variant for older daemons.
        assert_eq!(
            serde_json::to_string(&Request::CameraDiagnostics).expect("serialize legacy"),
            r#""CameraDiagnostics""#
        );

        let req = Request::CameraDiagnosticsWithOptions(CameraDiagnosticsOptions {
            concurrent: true,
            rgb_format: Some(DiagnosticRgbFormat::Mjpg),
            compare_formats: false,
            structured_errors: true,
        });
        let encoded = serde_json::to_string(&req).expect("serialize options request");
        assert!(
            encoded.contains("\"CameraDiagnosticsWithOptions\""),
            "{encoded}"
        );
        assert!(encoded.contains("\"rgb_format\":\"mjpg\""), "{encoded}");
        let decoded: Request = serde_json::from_str(&encoded).expect("decode options request");
        match decoded {
            Request::CameraDiagnosticsWithOptions(opts) => {
                assert!(opts.concurrent);
                assert_eq!(opts.rgb_format, Some(DiagnosticRgbFormat::Mjpg));
                assert!(!opts.compare_formats);
                assert!(opts.structured_errors);
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        // An older daemon without CameraDiagnosticsWithOptions rejects the new variant.
        #[derive(serde::Deserialize)]
        enum OlderRequest {
            CameraDiagnostics,
        }
        assert!(serde_json::from_str::<OlderRequest>(&encoded).is_err());
        assert!(serde_json::from_str::<OlderRequest>(r#""CameraDiagnostics""#).is_ok());
    }

    #[test]
    fn camera_stream_rate_evidence_legacy_json_and_additive_fields() {
        use super::CameraStreamRateEvidence;

        let legacy = r#"{
            "role":"rgb",
            "requested_num":1,"requested_den":30,
            "accepted_num":1,"accepted_den":30,
            "floor_num":15,"floor_den":1,
            "tolerance_percent":98,
            "window_count":30,"window_span_us":1001000,
            "delivered_num":30000,"delivered_den":1001,
            "meets_floor":true,
            "sequence_gap":0,"cumulative_drops":0,
            "clock":"monotonic","source":"end_of_frame",
            "latest_timestamp_us":4200000,"stream_epoch":1
        }"#;
        let decoded: CameraStreamRateEvidence =
            serde_json::from_str(legacy).expect("legacy evidence decodes");
        assert_eq!(decoded.fourcc, None);
        assert_eq!(decoded.width, None);
        assert_eq!(decoded.height, None);
        assert_eq!(decoded.parked_startup_buffers, None);
        assert_eq!(decoded.startup_ms, None);
        assert_eq!(decoded.ae_warmup_frames, None);
        assert_eq!(decoded.ae_warmup_ms, None);

        let reencoded = serde_json::to_value(&decoded).expect("reencode legacy");
        assert!(reencoded.get("fourcc").is_none());
        assert!(reencoded.get("width").is_none());
        assert!(reencoded.get("height").is_none());
        assert!(reencoded.get("parked_startup_buffers").is_none());
        assert!(reencoded.get("startup_ms").is_none());
        assert!(reencoded.get("ae_warmup_frames").is_none());
        assert!(reencoded.get("ae_warmup_ms").is_none());

        let mut enriched = decoded;
        enriched.fourcc = Some("MJPG".into());
        enriched.width = Some(640);
        enriched.height = Some(480);
        enriched.parked_startup_buffers = Some(1);
        enriched.startup_ms = Some(142);
        enriched.ae_warmup_frames = Some(6);
        enriched.ae_warmup_ms = Some(201);
        let serialized = serde_json::to_value(&enriched).expect("serialize enriched");
        assert_eq!(serialized["startup_ms"], 142);
        assert_eq!(serialized["ae_warmup_frames"], 6);
        assert_eq!(serialized["ae_warmup_ms"], 201);
        let round_trip: CameraStreamRateEvidence =
            serde_json::from_value(serialized).expect("round-trip enriched");
        assert_eq!(round_trip, enriched);
    }

    #[test]
    fn camera_diagnostics_report_omits_empty_comparisons_and_round_trips_populated() {
        use super::{
            CameraDiagnosticsReport, CameraFormatDiagnostic, CameraIlluminationNode,
            CameraIlluminationState, CameraRoleDiagnostic,
        };

        let missing = CameraRoleDiagnostic {
            known: false,
            state: "missing".into(),
            evidence: None,
            rgb_controls: None,
        };
        let single = CameraDiagnosticsReport {
            rgb: missing.clone(),
            ir: missing.clone(),
            skew_us: None,
            capture_strategy: "burst".into(),
            illumination: None,
            comparisons: Vec::new(),
        };
        let single_val = serde_json::to_value(&single).expect("serialize single");
        assert!(
            single_val.get("comparisons").is_none(),
            "empty comparisons must be omitted: {single_val}"
        );

        let legacy = r#"{
            "rgb":{"known":true,"state":"unknown"},
            "ir":{"known":false,"state":"missing"},
            "skew_us":null,
            "capture_strategy":"burst",
            "illumination":null
        }"#;
        let legacy_decoded: CameraDiagnosticsReport =
            serde_json::from_str(legacy).expect("legacy report decodes");
        assert!(legacy_decoded.comparisons.is_empty());

        let pass = CameraFormatDiagnostic {
            rgb_format: "MJPG".into(),
            rgb: missing.clone(),
            ir: missing.clone(),
            skew_us: Some(14_200),
            capture_strategy: "concurrent".into(),
            illumination: Some(CameraIlluminationState {
                node: CameraIlluminationNode::Present,
                frames_classified: Some(10),
                frames_lit: Some(5),
                ambient_observed: Some(true),
                capture_stats: None,
                metadata_inverted: None,
            }),
        };
        let multi = CameraDiagnosticsReport {
            rgb: missing.clone(),
            ir: missing,
            skew_us: Some(14_200),
            capture_strategy: "concurrent".into(),
            illumination: pass.illumination,
            comparisons: vec![pass],
        };
        let encoded = serde_json::to_string(&multi).expect("serialize multi");
        let decoded: CameraDiagnosticsReport =
            serde_json::from_str(&encoded).expect("decode multi");
        assert_eq!(decoded.comparisons.len(), 1);
        assert_eq!(decoded.comparisons[0].rgb_format, "MJPG");
        assert_eq!(decoded.comparisons[0].skew_us, Some(14_200));
        assert_eq!(decoded.comparisons[0].capture_strategy, "concurrent");
        assert_eq!(decoded.comparisons[0].illumination, multi.illumination);
    }

    #[test]
    fn camera_illumination_state_capture_stats_and_inversion_round_trip_and_omit_when_absent() {
        use super::{CameraCaptureStats, CameraIlluminationNode, CameraIlluminationState};

        // Pre-Wave-1A JSON without capture_stats or metadata_inverted deserializes
        // to None and re-serializes without emitting those keys.
        let legacy = serde_json::json!({
            "node": "present",
            "frames_classified": 10,
            "frames_lit": 5,
            "ambient_observed": true,
        });
        let decoded: CameraIlluminationState =
            serde_json::from_value(legacy).expect("legacy illumination state decodes");
        assert_eq!(decoded.capture_stats, None);
        assert_eq!(decoded.metadata_inverted, None);
        let reencoded = serde_json::to_value(decoded).expect("re-serialize legacy");
        assert!(reencoded.get("capture_stats").is_none());
        assert!(reencoded.get("metadata_inverted").is_none());

        // Populated capture_stats and metadata_inverted serialize and round-trip cleanly.
        let populated = CameraIlluminationState {
            node: CameraIlluminationNode::Present,
            frames_classified: Some(10),
            frames_lit: Some(5),
            ambient_observed: Some(false),
            capture_stats: Some(CameraCaptureStats {
                exposure_time_100ns: Some(40_000),
                iso_speed: Some(400),
                sensor_framerate_num: Some(30),
                sensor_framerate_den: Some(1),
            }),
            metadata_inverted: Some(true),
        };
        let encoded = serde_json::to_value(populated).expect("serialize populated");
        assert_eq!(encoded["capture_stats"]["exposure_time_100ns"], 40_000);
        assert_eq!(encoded["capture_stats"]["iso_speed"], 400);
        assert_eq!(encoded["capture_stats"]["sensor_framerate_num"], 30);
        assert_eq!(encoded["capture_stats"]["sensor_framerate_den"], 1);
        assert_eq!(encoded["metadata_inverted"], true);
        let back: CameraIlluminationState =
            serde_json::from_value(encoded).expect("decode populated");
        assert_eq!(back, populated);
    }

    #[test]
    fn camera_role_diagnostic_rgb_controls_round_trip_omit_when_absent_and_format() {
        use super::{format_rgb_control_diagnostics, CameraRoleDiagnostic, RgbControlDiagnostic};

        // Older daemon JSON omitting rgb_controls deserializes to None and
        // re-serializes without emitting rgb_controls.
        let legacy = serde_json::json!({
            "known": true,
            "state": "measured",
        });
        let decoded: CameraRoleDiagnostic =
            serde_json::from_value(legacy).expect("legacy role diagnostic decodes");
        assert_eq!(decoded.rgb_controls, None);
        let reencoded = serde_json::to_value(&decoded).expect("re-serialize legacy role");
        assert!(reencoded.get("rgb_controls").is_none(), "{reencoded}");

        // Empty slice formats as "none" and Some(vec![]) serializes as [].
        assert_eq!(format_rgb_control_diagnostics(&[]), "none");
        let empty_probed = CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: None,
            rgb_controls: Some(Vec::new()),
        };
        let empty_val = serde_json::to_value(&empty_probed).expect("serialize empty probed");
        assert_eq!(empty_val["rgb_controls"], serde_json::json!([]));

        let controls = vec![
            RgbControlDiagnostic {
                key: "blc".into(),
                kind: "integer".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "ae".into(),
                kind: "menu".into(),
                current: Some(3),
                default: 3,
                minimum: 0,
                maximum: 3,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "ae_prio".into(),
                kind: "boolean".into(),
                current: Some(1),
                default: 0,
                minimum: 0,
                maximum: 1,
                step: 1,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "awb".into(),
                kind: "boolean".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 0,
                step: 0,
                flags: Vec::new(),
            },
            RgbControlDiagnostic {
                key: "af".into(),
                kind: "boolean".into(),
                current: None,
                default: 1,
                minimum: 0,
                maximum: 1,
                step: 1,
                flags: vec!["disabled".into(), "grabbed".into()],
            },
            RgbControlDiagnostic {
                key: "zoom".into(),
                kind: "integer".into(),
                current: Some(200),
                default: 100,
                minimum: 100,
                maximum: 500,
                step: 10,
                flags: vec!["grabbed".into()],
            },
        ];

        let role = CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: None,
            rgb_controls: Some(controls.clone()),
        };
        let encoded = serde_json::to_value(&role).expect("serialize populated role");
        // Empty flags must be omitted from JSON; non-empty flags preserved.
        assert!(
            encoded["rgb_controls"][0].get("flags").is_none(),
            "{}",
            encoded["rgb_controls"][0]
        );
        assert_eq!(
            encoded["rgb_controls"][4]["current"],
            serde_json::Value::Null
        );
        assert_eq!(
            encoded["rgb_controls"][4]["flags"],
            serde_json::json!(["disabled", "grabbed"])
        );
        let round_trip: CameraRoleDiagnostic =
            serde_json::from_value(encoded).expect("round-trip populated role");
        assert_eq!(round_trip, role);

        assert_eq!(
            format_rgb_control_diagnostics(&controls),
            "blc=1(def=1,0..=2) ae=3(def=3,0..=3) ae_prio=1(def=0,0..=1) awb=1(def=1) af=?(def=1,0..=1,flags=disabled|grabbed) zoom=200(def=100,100..=500,step=10,flags=grabbed)"
        );

        // Boundary hardening: strip control chars, ANSI escapes, newlines, bidi
        // overrides, and delimiters; cap tokens at 32 chars; fall back to "?"
        // for empty sanitized keys; omit empty sanitized flags; handle negative
        // values, degenerate minimum > maximum, and u64::MAX step.
        let long_key = "k".repeat(48);
        let long_flag = "f".repeat(48);
        let hostile_and_edge = vec![
            RgbControlDiagnostic {
                key: "\x1b[31mblc\r\n\u{2028}\u{202e}=|".into(),
                kind: "integer".into(),
                current: Some(-5),
                default: -10,
                minimum: -100,
                maximum: 100,
                step: 1,
                flags: vec![
                    "\x1b\r\n\u{2028}\u{202e}=|".into(),
                    "\x1b[31mro\r\n|=bad\u{202e}".into(),
                    long_flag,
                ],
            },
            RgbControlDiagnostic {
                key: "\x1b\r\n\u{2028}\u{202e}=| ".into(),
                kind: "integer".into(),
                current: Some(5),
                default: 4,
                minimum: 10,
                maximum: 2,
                step: 1,
                flags: vec!["\x1b\r\n=|".into()],
            },
            RgbControlDiagnostic {
                key: long_key,
                kind: "integer".into(),
                current: Some(1),
                default: 0,
                minimum: 0,
                maximum: 10,
                step: u64::MAX,
                flags: Vec::new(),
            },
        ];
        let sanitized = format_rgb_control_diagnostics(&hostile_and_edge);
        let expected = format!(
            "31mblc=-5(def=-10,-100..=100,flags=31mrobad|{}) ?=5(def=4) {}=1(def=0,0..=10,step={})",
            "f".repeat(32),
            "k".repeat(32),
            u64::MAX,
        );
        assert_eq!(sanitized, expected);
        assert!(
            sanitized
                .chars()
                .all(|c| c.is_ascii() && !c.is_ascii_control()),
            "sanitized summary must be single-line printable ASCII: {sanitized:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_durable_rejects_symlink_target() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let root =
            std::env::temp_dir().join(format!("irlume-durable-dir-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real_dir = root.join("real");
        crate::create_dir_all_durable_mode(&real_dir, 0o700).unwrap();
        assert_eq!(
            std::fs::metadata(&real_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let link = root.join("link");
        symlink(&real_dir, &link).unwrap();
        let err = crate::create_dir_all_durable(&link)
            .expect_err("create_dir_all_durable must reject a symlink target via O_NOFOLLOW");
        assert!(
            matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
            "expected ELOOP or ENOTDIR on symlink target, got {err:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn password_unsealed_wire_compat_with_and_without_uid() {
        use crate::{KeyringSecretKind, Response, SecretBytes};

        // Older daemon omits `uid` (and even `kind`): new client decodes with
        // `uid: None` and default `LoginPassword`.
        let legacy_json = r#"{"PasswordUnsealed":{"secret":[104,105]}}"#;
        match serde_json::from_str::<Response>(legacy_json).unwrap() {
            Response::PasswordUnsealed { secret, kind, uid } => {
                assert_eq!(secret.expose(), b"hi");
                assert_eq!(kind, KeyringSecretKind::LoginPassword);
                assert_eq!(uid, None);
            }
            other => panic!("expected PasswordUnsealed, got {other:?}"),
        }

        // `uid: None` stays absent on the wire.
        let without_uid = serde_json::to_string(&Response::PasswordUnsealed {
            secret: SecretBytes::new(b"hi".to_vec()),
            kind: KeyringSecretKind::LoginPassword,
            uid: None,
        })
        .unwrap();
        assert!(
            !without_uid.contains("\"uid\""),
            "None uid must be omitted from the wire: {without_uid}"
        );

        // `uid: Some(1000)` round-trips for new clients and is ignored by an
        // older client whose `PasswordUnsealed` variant predates `uid`.
        let with_uid = serde_json::to_string(&Response::PasswordUnsealed {
            secret: SecretBytes::new(b"hi".to_vec()),
            kind: KeyringSecretKind::LoginPassword,
            uid: Some(1000),
        })
        .unwrap();
        match serde_json::from_str::<Response>(&with_uid).unwrap() {
            Response::PasswordUnsealed { secret, kind, uid } => {
                assert_eq!(secret.expose(), b"hi");
                assert_eq!(kind, KeyringSecretKind::LoginPassword);
                assert_eq!(uid, Some(1000));
            }
            other => panic!("expected PasswordUnsealed with uid, got {other:?}"),
        }

        #[derive(serde::Deserialize)]
        enum LegacyResponse {
            PasswordUnsealed {
                secret: SecretBytes,
                #[serde(default)]
                kind: KeyringSecretKind,
            },
        }
        let LegacyResponse::PasswordUnsealed { secret, kind } =
            serde_json::from_str::<LegacyResponse>(&with_uid).unwrap();
        assert_eq!(secret.expose(), b"hi");
        assert_eq!(kind, KeyringSecretKind::LoginPassword);
    }
}
