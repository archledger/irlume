// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! On-disk TPM envelope format for a sealed secret.
//!
//! ```json
//! {
//!   "version": 1,
//!   "policy": { "kind": "PcrLiteral" },
//!   "pcrs": [7],
//!   "public":  "<base64 TPM2B_PUBLIC>",
//!   "private": "<base64 TPM2B_PRIVATE>",
//!   "pcr_values": [{ "pcr": 7, "value": "<base64 sha256>" }]
//! }
//! ```
//!
//! The sealed object's `authPolicy` for the literal tier shown here is a
//! `PolicyPCR` digest over `pcrs` (here PCR 7, the UEFI Secure Boot state):
//! the TPM rejects unseal the moment any bound PCR drifts. The other
//! `PolicyKind` tiers (signed, pcrlock) deliberately survive different kinds
//! of drift; see `PolicyKind` below. `pcr_values` is diagnostics only; the
//! TPM itself enforces policy via the digest baked into `public`.

use base64::{engine::general_purpose::STANDARD, Engine};
use irlume_common::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Current envelope schema version for newly written envelopes.
pub const CURRENT_VERSION: u32 = 1;

/// The largest envelope file [`SealedEnvelope::load`] reads, in bytes. One
/// irlume writes holds two TPM blobs, the PCR list and at most a signing key
/// and a password wrap, all as base64 in pretty JSON: a few KiB. The limit
/// also covers every envelope an earlier release could write, when
/// `IRLUME_PCRS` was not deduplicated and each listed PCR, repeats included,
/// was stored with its value: the kernel caps one environment string at
/// 128 KiB (`MAX_ARG_STRLEN`), so the daemon saw at most about 65,500 entries
/// (`7,` each), about 6 MiB of envelope.
pub const MAX_ENVELOPE_BYTES: u64 = 8 * 1024 * 1024;

/// How the sealed object's `authPolicy` is satisfied at unseal time. Older
/// envelopes have no `policy` field and default to [`PolicyKind::PcrLiteral`],
/// so they keep loading unchanged.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(tag = "kind")]
pub enum PolicyKind {
    /// Tier 3 (universal): a literal `PolicyPCR` digest over `pcrs`. Breaks on
    /// any bound-PCR drift; the user re-runs `keyring arm` to rebind.
    #[default]
    PcrLiteral,
    /// Tier 1 (UKI/systemd-boot): `PolicyAuthorize` over a signing public key.
    /// Any PCR state for which a valid systemd-issued signature exists unseals,
    /// so kernel updates don't require a reseal. That signature covers PCR 11
    /// alone, which the operating system measures itself, so it binds less
    /// of the platform than PCR 7 or pcrlock. New seals no longer use this
    /// tier; an existing envelope still unseals and moves to a bound tier on
    /// its next verified reseal.
    Authorized {
        pubkey_pem: String,
        #[serde(with = "b64", default, skip_serializing_if = "Vec::is_empty")]
        policy_ref: Vec<u8>,
    },
    /// Tier 2 (GRUB2 + systemd-pcrlock): `PolicyAuthorizeNV` against a pcrlock
    /// NV index that holds the currently-valid PCR policy. `make-policy`
    /// re-predicts the index across Secure Boot / firmware updates, so PCR 7 /
    /// dbx changes don't require a reseal.
    PcrlockNv { nv_index: u32 },
}

impl PolicyKind {
    /// Strength rank of this policy, higher is stronger: pcrlock NV (Tier 2) >
    /// literal PolicyPCR (Tier 3) > signed PolicyAuthorize (Tier 1). The tier
    /// numbers name the boot setup, not the strength. pcrlock and the literal
    /// PCR 7 policy bind the firmware and Secure Boot state; the signed policy
    /// binds only PCR 11, which the operating system measures itself. Used,
    /// through [`SealedEnvelope::strength_rank`], to rank a recorded binding.
    pub fn strength_rank(&self) -> u8 {
        match self {
            PolicyKind::PcrlockNv { .. } => 3,
            PolicyKind::PcrLiteral => 2,
            PolicyKind::Authorized { .. } => 1,
        }
    }

    /// Human-readable tier label, shared by `irlume diag`, `status`, and the
    /// TUI so every surface names the tiers the same way.
    pub fn describe(&self) -> String {
        match self {
            PolicyKind::PcrLiteral => "literal PolicyPCR (Tier 3)".to_string(),
            PolicyKind::Authorized { .. } => "signed PolicyAuthorize (Tier 1)".to_string(),
            PolicyKind::PcrlockNv { nv_index } => format!("pcrlock NV 0x{nv_index:x} (Tier 2)"),
        }
    }
}

/// What the sealed blob actually is.
///
/// The two are released to different consumers and are not interchangeable: a
/// login password goes into `PAM_AUTHTOK` for `pam_gnome_keyring`, a KDE wallet
/// key goes to `ksecretd` on its startup pipe and would be meaningless as an
/// `AUTHTOK`. Recording it means a migrated envelope cannot be handed to the
/// wrong one, which would surface as an unexplained wallet prompt rather than
/// as an error.
///
/// Envelopes written before #250 have no `secret` field and default to
/// [`SecretKind::LoginPassword`], which is what they hold.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum SecretKind {
    /// The user's Unix login password.
    #[default]
    LoginPassword,
    /// The 56-byte PBKDF2 key `ksecretd` opens the KDE wallet with. See
    /// [`crate::kwallet`].
    KdeWalletKey,
    /// A random token the GNOME login keyring was re-keyed to at arm time
    /// (#250). Unlike the other two kinds it is not derivable from the login
    /// password, so an envelope of this kind also carries a
    /// [`SealedEnvelope::password_wrap`]: without it, the first PCR drift would
    /// strand the keyring on a secret nothing can reproduce.
    GnomeKeyringToken,
}

impl SecretKind {
    /// Human-readable label, shared by `keyring status`, `diag` and the TUI so
    /// every surface names it the same way.
    pub fn describe(&self) -> &'static str {
        match self {
            SecretKind::LoginPassword => "login password",
            SecretKind::KdeWalletKey => "KDE wallet key",
            SecretKind::GnomeKeyringToken => "GNOME keyring token",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcrValue {
    pub pcr: u32,
    #[serde(with = "b64")]
    pub value: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u32,
    /// How the object's policy is satisfied. Absent in v1 literal envelopes →
    /// defaults to [`PolicyKind::PcrLiteral`].
    #[serde(default)]
    pub policy: PolicyKind,
    /// What the sealed blob is. Absent in envelopes written before #250 →
    /// defaults to [`SecretKind::LoginPassword`].
    #[serde(default)]
    pub secret: SecretKind,
    /// PCRs replayed via `PolicyPCR` at unseal time.
    pub pcrs: Vec<u32>,
    #[serde(with = "b64")]
    pub public: Vec<u8>,
    #[serde(with = "b64")]
    pub private: Vec<u8>,
    /// SHA-256 values for `pcrs`, same order, captured at seal time (diagnostics).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pcr_values: Vec<PcrValue>,
    /// The same secret again, wrapped under an Argon2id key derived from the
    /// user's LOGIN password ([`crate::recovery`]). Present only for
    /// [`SecretKind::GnomeKeyringToken`], where it is the recovery path the TPM
    /// seal cannot provide: when the PCRs drift, the next verified-password
    /// login unwraps the token from this and re-seals it (see
    /// [`crate::keyring::reseal_password`]). For the other kinds the password
    /// already reproduces the secret, so wrapping it would only add an offline
    /// crack surface for no capability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_wrap: Option<crate::recovery::RecoveryEnvelope>,
    /// The uid of the account this envelope was written for
    /// ([`crate::account`]). A loader does not release an envelope whose
    /// uid differs from the account's current uid. Absent in envelopes
    /// written before it was recorded: those are accepted, and the next
    /// write records it. Older releases ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// The storage key this envelope is sealed under, when it is irlume's
    /// DA-exempt one (ADR-0034 §3.3): its handle and TPM name. A load uses
    /// only a key with that name at that handle. Absent: the original key,
    /// found as before. Older releases ignore the field, so they cannot open
    /// an envelope that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentKey>,
}

/// The storage key an envelope is sealed under ([`SealedEnvelope::parent`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentKey {
    /// The owner persistent handle the key was at when the envelope was
    /// sealed. A hint: the name decides.
    pub handle: u32,
    /// The key's TPM name in hex: its name algorithm and the hash of its
    /// public area.
    pub name: String,
}

/// Whether a literal policy over `pcrs` binds anything the firmware measured:
/// PCRs 0 to 7 are extended before the operating system runs, so a system
/// booted another way cannot give them their sealed values.
pub fn binds_firmware_state(pcrs: &[u32]) -> bool {
    pcrs.iter().any(|&pcr| pcr < 8)
}

impl SealedEnvelope {
    /// The strength rank of this envelope's recorded binding: its policy's
    /// [`PolicyKind::strength_rank`], except that a literal or pcrlock
    /// policy leaving out every firmware-measured PCR (an `IRLUME_PCRS`
    /// override such as `11`, or a custom pcrlock policy over OS PCRs only)
    /// ranks below every policy, so a reseal never moves an envelope onto
    /// one, and moves an envelope off one when something better is there.
    ///
    /// A signed envelope over a firmware-measured PCR (a custom signature, not
    /// systemd's PCR 11 one) ranks as the literal policy, so a reseal moves it
    /// only to pcrlock and never swaps its update tolerance for a literal seal
    /// that binds no more.
    ///
    /// For pcrlock this describes seal-time metadata only: reprovisioning can
    /// change the binding without changing the envelope. Migration decisions
    /// use the currently provisioned policy through [`crate::tpm`], refusing
    /// replacement when its association with the envelope is unknown.
    pub fn strength_rank(&self) -> u8 {
        match self.policy {
            PolicyKind::PcrLiteral | PolicyKind::PcrlockNv { .. }
                if !binds_firmware_state(&self.pcrs) =>
            {
                0
            }
            PolicyKind::Authorized { .. } if binds_firmware_state(&self.pcrs) => {
                PolicyKind::PcrLiteral.strength_rank()
            }
            ref policy => policy.strength_rank(),
        }
    }

    /// Check that this envelope uses [`CURRENT_VERSION`].
    ///
    /// # Errors
    /// [`Error::Protocol`] when `self.version` is not [`CURRENT_VERSION`].
    pub fn validate_version(&self) -> Result<()> {
        if self.version != CURRENT_VERSION {
            return Err(Error::Protocol(format!(
                "unsupported TPM envelope version: {}",
                self.version
            )));
        }
        Ok(())
    }

    /// Read the envelope at `path`: only a regular file that `path` itself
    /// names (a symbolic link there is refused, not followed), opened
    /// non-blocking so a FIFO is refused at once, and at most
    /// [`MAX_ENVELOPE_BYTES`] of it.
    ///
    /// # Errors
    /// [`Error::Io`] when the file cannot be opened or read, is not a regular
    /// file, or is larger than [`MAX_ENVELOPE_BYTES`]; [`Error::Protocol`]
    /// when it is not an envelope of the current version.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_envelope_file(path).map_err(|e| Error::Io(e.to_string()))?;
        let envelope: Self =
            serde_json::from_slice(&bytes).map_err(|e| Error::Protocol(e.to_string()))?;
        envelope.validate_version()?;
        Ok(envelope)
    }

    /// Write the envelope as a root-only (0600) file: it contains the wrapped
    /// secret blob; only the TPM can unseal it, but keep it unreadable anyway.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn save(&self, path: &Path) -> Result<()> {
        match self.save_reporting(path)? {
            irlume_common::AtomicWrite::Durable => Ok(()),
            irlume_common::AtomicWrite::VisibleNotDurable(e) => Err(Error::Io(e.to_string())),
        }
    }

    /// [`save`](Self::save), telling a write that published apart from one
    /// that did not: `VisibleNotDurable` means readers already see this
    /// envelope although syncing its directory failed, and `Err` means
    /// nothing was published.
    ///
    /// # Errors
    /// Returns the directory, serialization or write error when nothing was
    /// published.
    pub fn save_reporting(&self, path: &Path) -> Result<irlume_common::AtomicWrite> {
        if let Some(parent) = path.parent() {
            irlume_common::create_dir_all_durable(parent).map_err(|e| Error::Io(e.to_string()))?;
        }
        let s = serde_json::to_string_pretty(self).map_err(|e| Error::Protocol(e.to_string()))?;
        // Every reader refuses an envelope above MAX_ENVELOPE_BYTES, so one
        // that large is never written: the live seal stays as it was.
        if s.len() as u64 > MAX_ENVELOPE_BYTES {
            return Err(Error::Protocol(format!(
                "sealed envelope would be {} bytes, more than the {MAX_ENVELOPE_BYTES} a reader \
                 accepts; nothing was written",
                s.len()
            )));
        }
        // Atomic: a failed rewrite (ENOSPC, power loss, kill) must never corrupt
        // the live seal. Every seal writer (keyring arm/reseal, template-key
        // reseal) goes through here, so this one change protects them all; the
        // greeter unseal always reads a whole envelope, old or new.
        irlume_common::write_atomic_reporting(path, s.as_bytes(), 0o600)
            .map_err(|e| Error::Io(e.to_string()))
    }
}

/// The bytes of the envelope file at `path`, under the rules
/// [`SealedEnvelope::load`] states.
fn read_envelope_file(path: &Path) -> std::io::Result<Vec<u8>> {
    read_bounded(path, MAX_ENVELOPE_BYTES)
}

/// The bytes of the regular file at `path`, at most `max` of them: a
/// symbolic link is not followed, a FIFO or device is refused without
/// blocking, and a larger file is an error. The type and size come from the
/// opened file itself, so nothing can be swapped in between the check and the
/// read. For files in the state directory, which is untrusted where it is
/// writable offline (ADR-0034 §5).
pub(crate) fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Error as IoError, ErrorKind, Read as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    let too_large = || IoError::new(ErrorKind::FileTooLarge, format!("larger than {max} bytes"));
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                IoError::new(ErrorKind::InvalidInput, "a symbolic link, not followed")
            } else {
                e
            }
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(IoError::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    if meta.len() > max {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    // The limit holds even for a file that grows after the size check.
    (&file).take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(too_large());
    }
    Ok(bytes)
}

mod b64 {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        use serde::Deserialize;
        let s = String::deserialize(d)?;
        STANDARD.decode(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-0034 §3.3: an envelope written before the parent record parses
    /// with none, which means the original key, and is written back without
    /// the field; one with a parent keeps it.
    #[test]
    fn an_envelope_records_its_parent_and_an_older_one_parses_without() {
        let older = serde_json::json!({
            "version": 1, "pcrs": [7], "public": "", "private": ""
        });
        let env: SealedEnvelope = serde_json::from_value(older).expect("an older envelope");
        assert!(env.parent.is_none());
        assert!(serde_json::to_value(&env).unwrap().get("parent").is_none());
        let parent = ParentKey {
            handle: 0x8101_0003,
            name: format!("000b{}", "ab".repeat(32)),
        };
        let env = SealedEnvelope {
            parent: Some(parent.clone()),
            ..env
        };
        let back: SealedEnvelope =
            serde_json::from_slice(&serde_json::to_vec(&env).unwrap()).expect("round trip");
        assert_eq!(back.parent, Some(parent));
    }

    /// The largest envelope an earlier release could write, from a
    /// 128 KiB `IRLUME_PCRS` of repeated PCRs stored one value each, still
    /// loads.
    #[test]
    fn the_largest_envelope_an_earlier_release_could_write_still_loads() {
        let dir =
            std::env::temp_dir().join(format!("irlume-envelope-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let entries = (128 * 1024 - "IRLUME_PCRS=".len()) / "7,".len() + 1;
        let envelope = SealedEnvelope {
            secret: SecretKind::default(),
            version: CURRENT_VERSION,
            policy: PolicyKind::PcrLiteral,
            pcrs: vec![7; entries],
            public: vec![0; 512],
            private: vec![0; 512],
            pcr_values: (0..entries)
                .map(|_| PcrValue {
                    pcr: 7,
                    value: vec![0xab; 32],
                })
                .collect(),
            password_wrap: None,
            uid: None,
            parent: None,
        };
        let path = dir.join("legacy.json");
        // Written the way an earlier release did: no size check.
        fs::write(&path, serde_json::to_string_pretty(&envelope).unwrap()).unwrap();
        let size = fs::metadata(&path).unwrap().len();
        assert!(size < MAX_ENVELOPE_BYTES, "{size} bytes");
        assert!(SealedEnvelope::load(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// An envelope larger than every reader accepts is never written, and
    /// the file already there is kept.
    #[test]
    fn an_envelope_larger_than_a_reader_accepts_is_not_written() {
        let dir = std::env::temp_dir().join(format!("irlume-envelope-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("alice.json");
        let envelope = |pcrs: Vec<u32>, pcr_values: Vec<PcrValue>| SealedEnvelope {
            secret: SecretKind::default(),
            version: CURRENT_VERSION,
            policy: PolicyKind::PcrLiteral,
            pcrs,
            public: Vec::new(),
            private: Vec::new(),
            pcr_values,
            password_wrap: None,
            uid: None,
            parent: None,
        };
        envelope(vec![7], Vec::new()).save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let values = (0..120_000)
            .map(|_| PcrValue {
                pcr: 7,
                value: vec![0; 32],
            })
            .collect();
        let large = envelope(vec![7; 120_000], values);
        let err = large.save(&path).unwrap_err();
        assert!(err.to_string().contains("nothing was written"), "{err}");
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "the envelope there is kept"
        );
        assert!(SealedEnvelope::load(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A literal or pcrlock envelope over no firmware-measured PCR (an
    /// `IRLUME_PCRS` such as `11`, a pcrlock policy over OS PCRs only) ranks
    /// below the signed policy, so a reseal never moves a signed envelope
    /// onto it; over PCR 7, or any of 0 to 7, it ranks as its policy does.
    #[test]
    fn an_envelope_ranks_by_the_pcrs_it_binds() {
        let sealed = |policy: PolicyKind, pcrs: &[u32]| SealedEnvelope {
            secret: SecretKind::default(),
            version: CURRENT_VERSION,
            policy,
            pcrs: pcrs.to_vec(),
            public: Vec::new(),
            private: Vec::new(),
            pcr_values: Vec::new(),
            password_wrap: None,
            uid: None,
            parent: None,
        };
        let signed = PolicyKind::Authorized {
            pubkey_pem: String::new(),
            policy_ref: Vec::new(),
        };
        let pcrlock = PolicyKind::PcrlockNv { nv_index: 1 };
        for policy in [PolicyKind::PcrLiteral, pcrlock] {
            assert!(sealed(policy.clone(), &[11]).strength_rank() < signed.strength_rank());
            assert!(sealed(policy.clone(), &[]).strength_rank() < signed.strength_rank());
            for pcrs in [&[7][..], &[0, 7], &[0, 2, 4], &[7, 11]] {
                assert_eq!(
                    sealed(policy.clone(), pcrs).strength_rank(),
                    policy.strength_rank(),
                    "{policy:?} {pcrs:?}"
                );
            }
        }
        // systemd's signed policy over PCR 11 ranks as itself; one a custom
        // signature put over a firmware PCR ranks as the literal policy.
        assert_eq!(sealed(signed.clone(), &[11]).strength_rank(), 1);
        assert_eq!(
            sealed(signed.clone(), &[7, 11]).strength_rank(),
            PolicyKind::PcrLiteral.strength_rank()
        );
    }

    #[test]
    fn strength_rank_orders_pcrlock_above_literal_above_signed() {
        let signed = PolicyKind::Authorized {
            pubkey_pem: String::new(),
            policy_ref: Vec::new(),
        };
        let pcrlock = PolicyKind::PcrlockNv { nv_index: 1 };
        let literal = PolicyKind::PcrLiteral;
        assert!(pcrlock.strength_rank() > literal.strength_rank());
        // A policy over PCR 11 alone binds less of the platform than a literal
        // PCR 7 seal, so that outranks it: a reseal moves a signed envelope to
        // a literal or pcrlock policy, never back.
        assert!(literal.strength_rank() > signed.strength_rank());
        assert_eq!(pcrlock.strength_rank(), 3);
        assert_eq!(signed.strength_rank(), 1);
    }

    #[test]
    fn envelope_roundtrips_through_json() {
        let env = SealedEnvelope {
            secret: SecretKind::LoginPassword,
            version: CURRENT_VERSION,
            policy: PolicyKind::PcrLiteral,
            pcrs: vec![7],
            public: vec![1, 2, 3],
            private: vec![4, 5, 6],
            pcr_values: vec![PcrValue {
                pcr: 7,
                value: vec![0xab; 32],
            }],
            password_wrap: None,
            uid: None,
            parent: None,
        };
        let s = serde_json::to_string(&env).unwrap();
        let back: SealedEnvelope = serde_json::from_str(&s).unwrap();
        assert_eq!(back.pcrs, env.pcrs);
        assert_eq!(back.policy, PolicyKind::PcrLiteral);
        assert_eq!(back.public, env.public);
        assert_eq!(back.private, env.private);
        assert_eq!(back.version, CURRENT_VERSION);
    }

    #[test]
    fn legacy_envelope_without_policy_defaults_to_literal() {
        // A v1 envelope written before the `policy` field existed must still
        // load and be treated as a literal-PCR seal.
        let json = r#"{"version":1,"pcrs":[7],"public":"AQID","private":"BAUG"}"#;
        let env: SealedEnvelope = serde_json::from_str(json).unwrap();
        assert_eq!(env.policy, PolicyKind::PcrLiteral);
        assert_eq!(env.pcrs, vec![7]);
    }

    #[test]
    fn describe_names_each_tier() {
        assert_eq!(
            PolicyKind::PcrLiteral.describe(),
            "literal PolicyPCR (Tier 3)"
        );
        assert_eq!(
            PolicyKind::Authorized {
                pubkey_pem: "PEM".into(),
                policy_ref: vec![0xde, 0xad],
            }
            .describe(),
            "signed PolicyAuthorize (Tier 1)"
        );
        assert_eq!(
            PolicyKind::PcrlockNv {
                nv_index: 0x1c00002
            }
            .describe(),
            "pcrlock NV 0x1c00002 (Tier 2)"
        );
    }

    #[test]
    fn authorized_variant_serde_roundtrips_and_skips_empty_policy_ref() {
        // Non-empty policy_ref is base64-encoded and survives a round-trip.
        let env = SealedEnvelope {
            secret: SecretKind::LoginPassword,
            version: CURRENT_VERSION,
            policy: PolicyKind::Authorized {
                pubkey_pem: "PEM-BODY".into(),
                policy_ref: vec![0xde, 0xad, 0xbe, 0xef],
            },
            pcrs: vec![11],
            public: vec![1],
            private: vec![2],
            pcr_values: vec![],
            password_wrap: None,
            uid: None,
            parent: None,
        };
        let s = serde_json::to_string(&env).unwrap();
        assert!(s.contains(r#""kind":"Authorized""#), "{s}");
        let back: SealedEnvelope = serde_json::from_str(&s).unwrap();
        assert_eq!(back.policy, env.policy);

        // Empty policy_ref must be omitted from the JSON and default back to empty.
        let env2 = SealedEnvelope {
            secret: SecretKind::LoginPassword,
            version: CURRENT_VERSION,
            policy: PolicyKind::Authorized {
                pubkey_pem: "P".into(),
                policy_ref: vec![],
            },
            pcrs: vec![11],
            public: vec![1],
            private: vec![2],
            pcr_values: vec![],
            password_wrap: None,
            uid: None,
            parent: None,
        };
        let s2 = serde_json::to_string(&env2).unwrap();
        assert!(!s2.contains("policy_ref"), "{s2}");
        let back2: SealedEnvelope = serde_json::from_str(&s2).unwrap();
        match back2.policy {
            PolicyKind::Authorized { policy_ref, .. } => assert!(policy_ref.is_empty()),
            other => panic!("expected Authorized, got {other:?}"),
        }
    }

    #[test]
    fn deserialize_rejects_invalid_base64_field() {
        // The b64 field deserializer must surface a decode error rather than
        // yielding garbage bytes.
        let bad = r#"{"version":1,"pcrs":[7],"public":"@@@","private":"BAUG"}"#;
        assert!(serde_json::from_str::<SealedEnvelope>(bad).is_err());
    }

    #[test]
    fn save_then_load_roundtrips_on_disk_with_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("irlume-env-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Nested path forces save() to create the missing parent directory.
        let p = dir.join("sub/sealed.json");
        let env = SealedEnvelope {
            secret: SecretKind::LoginPassword,
            version: CURRENT_VERSION,
            policy: PolicyKind::PcrlockNv {
                nv_index: 0x1c00002,
            },
            pcrs: vec![7, 11],
            public: vec![9, 8, 7],
            private: vec![0],
            pcr_values: vec![PcrValue {
                pcr: 7,
                value: vec![0x11; 32],
            }],
            password_wrap: None,
            uid: None,
            parent: None,
        };
        env.save(&p).unwrap();

        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "envelope must be root-only");

        let back = SealedEnvelope::load(&p).unwrap();
        assert_eq!(back.version, CURRENT_VERSION);
        assert_eq!(back.pcrs, vec![7, 11]);
        assert_eq!(back.public, vec![9, 8, 7]);
        assert_eq!(
            back.policy,
            PolicyKind::PcrlockNv {
                nv_index: 0x1c00002
            }
        );
        assert_eq!(back.pcr_values.len(), 1);
        assert_eq!(back.pcr_values[0].value, vec![0x11; 32]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_errors_on_missing_and_malformed_file() {
        let dir = std::env::temp_dir().join(format!("irlume-env-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("nope.json");
        assert!(matches!(SealedEnvelope::load(&missing), Err(Error::Io(_))));

        let bad = dir.join("bad.json");
        std::fs::write(&bad, "{ not json").unwrap();
        assert!(matches!(
            SealedEnvelope::load(&bad),
            Err(Error::Protocol(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unknown_versions() {
        let dir = std::env::temp_dir().join(format!("irlume-env-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealed.json");

        for version in [0, CURRENT_VERSION + 1] {
            std::fs::write(
                &path,
                format!(r#"{{"version":{version},"pcrs":[7],"public":"AQID","private":"BAUG"}}"#),
            )
            .unwrap();
            assert!(matches!(
                SealedEnvelope::load(&path),
                Err(Error::Protocol(message)) if message.contains("unsupported TPM envelope version")
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The largest envelope irlume writes: a signed policy with a 4096-bit
    /// key, every PCR bound with its value, and a password wrap.
    fn largest_envelope() -> SealedEnvelope {
        SealedEnvelope {
            version: CURRENT_VERSION,
            policy: PolicyKind::Authorized {
                pubkey_pem: "k".repeat(800),
                policy_ref: vec![0x5a; 64],
            },
            secret: SecretKind::GnomeKeyringToken,
            pcrs: (0..24).collect(),
            public: vec![0xa5; 512],
            private: vec![0x5a; 512],
            pcr_values: (0..24)
                .map(|pcr| PcrValue {
                    pcr,
                    value: vec![0x11; 32],
                })
                .collect(),
            password_wrap: Some(crate::recovery::RecoveryEnvelope {
                version: 1,
                kdf: "argon2id".into(),
                salt: "s".repeat(24),
                m_cost: 19_456,
                t_cost: 2,
                p_cost: 1,
                wrapped: "w".repeat(128),
                uid: Some(u32::MAX),
            }),
            uid: Some(u32::MAX),
            parent: None,
        }
    }

    #[test]
    fn load_reads_only_a_bounded_regular_file_at_the_path() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = std::env::temp_dir().join(format!("irlume-env-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let io_error = |path: &Path| match SealedEnvelope::load(path) {
            Err(Error::Io(message)) => message,
            other => panic!(
                "expected an I/O error for {}, got {other:?}",
                path.display()
            ),
        };

        // What irlume writes stays far below the limit, and loads.
        let real = dir.join("real.json");
        largest_envelope().save(&real).unwrap();
        let size = std::fs::metadata(&real).unwrap().len();
        assert!(size * 8 < MAX_ENVELOPE_BYTES, "{size} bytes");
        assert!(SealedEnvelope::load(&real).is_ok());

        // A link to a real envelope is refused, not followed.
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(io_error(&link).contains("symbolic link"));

        // A file past the limit is refused before it is parsed.
        let large = dir.join("large.json");
        let mut text = serde_json::to_string(&largest_envelope()).unwrap();
        text.push_str(&" ".repeat(MAX_ENVELOPE_BYTES as usize));
        std::fs::write(&large, text).unwrap();
        assert!(io_error(&large).contains("larger than"));

        assert!(io_error(&dir).contains("not a regular file"));

        // A FIFO with no writer is refused at once instead of blocking.
        let fifo = dir.join("fifo.json");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(SealedEnvelope::load(&reader).map(|_| ()));
        });
        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reading a FIFO must not block");
        assert!(
            matches!(&outcome, Err(Error::Io(message)) if message.contains("not a regular file")),
            "{outcome:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_reporting_syncs_new_directory_parent_before_publishing() {
        let dir = std::env::temp_dir().join(format!(
            "irlume-envelope-parent-sync-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let nested = dir.join("keyring").join("alice.json");
        {
            let _unreadable_parent = crate::testenv::WithoutReadPermission::set(&dir);
            let err = largest_envelope()
                .save_reporting(&nested)
                .expect_err("parent dir fsync failure must stop publication");
            assert!(
                matches!(err, Error::Io(_)),
                "expected Io error, got {err:?}"
            );
            assert!(
                !nested.exists(),
                "envelope must not be published when parent directory cannot be synced"
            );
        }
        assert!(matches!(
            largest_envelope().save_reporting(&nested).unwrap(),
            irlume_common::AtomicWrite::Durable
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
