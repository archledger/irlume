// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! TPM 2.0 readiness, firmware, PCR bank, lockout, storage-key, and Secure Boot doctor checks.

/// TPM character device the kernel exposes, if any (resource-managed preferred).
pub(crate) fn tpm_device() -> Option<&'static str> {
    ["/dev/tpmrm0", "/dev/tpm0"]
        .into_iter()
        .find(|d| std::path::Path::new(d).exists())
}

/// The doctor's `tpm` check and its line. A device node (`device`, what
/// [`tpm_device`] found) passes as it always has. Without one, irlumed may
/// still have a TPM this process cannot see (#1458, #1460): an explicit
/// `IRLUME_TCTI` transport, for example, or a device node in its own
/// namespace. The lines name irlumed as the reader and never say which way
/// it reached the TPM, which this process cannot observe. Only a read
/// proves it: `readiness`, irlumed's
/// root-only `TpmReadiness` reply, passes when it read the TPM's identity
/// and fails with its reason when it could not. When that reply cannot be
/// had (another caller than root, an older or absent irlumed), `ask` gets
/// `RecoveryStatus` for `user`, whose `tpm_present` says only that a TPM is
/// configured: unknown when it is, a failure when it is not.
/// Whether a `Request::TpmReadiness` reply is an actual root-privilege refusal.
pub(crate) fn readiness_privilege_refused(
    reply: &std::io::Result<irlume_common::Response>,
) -> bool {
    matches!(
        reply,
        Ok(irlume_common::Response::Error(error))
            if crate::endorsement_check::is_root_privilege_refusal(error)
    )
}

/// Structured result for doctor's `tpm` check: state, human line, sanitized
/// machine detail (`None` only for a local device node pass), and optional
/// typed [`crate::doctor_report::CheckReason`].
pub(crate) fn tpm_check_report(
    device: Option<&'static str>,
    user: &str,
    readiness: &std::io::Result<irlume_common::Response>,
    ask: impl FnOnce(&irlume_common::Request) -> std::io::Result<irlume_common::Response>,
) -> (
    crate::doctor_report::State,
    String,
    Option<String>,
    Option<crate::doctor_report::CheckReason>,
) {
    use crate::doctor_report::{CheckReason, State};
    use crate::tpm_presence::TpmPresence;
    match crate::tpm_presence::classify(device, user, readiness, ask) {
        TpmPresence::DeviceNode(d) => (State::Pass, format!("[doctor] TPM 2.0: {d} ✓"), None, None),
        TpmPresence::ReadByDaemon => (
            State::Pass,
            TPM_READ_BY_IRLUMED_LINE.to_owned(),
            Some("read by irlumed with no local device node".to_owned()),
            None,
        ),
        TpmPresence::Unreadable(reason) => (
            State::Fail,
            format!(
                "[doctor] TPM 2.0: no device node here, and irlumed could not read its \
                 TPM ({reason}) ✗; required for sealing"
            ),
            Some(
                "no local TPM device node, and irlumed could not read its configured TPM"
                    .to_owned(),
            ),
            None,
        ),
        TpmPresence::ConfiguredUnverified => (
            State::Unknown,
            TPM_CONFIGURED_UNVERIFIED_LINE.to_owned(),
            Some(
                "no local TPM device node; irlumed reports a TPM configured, but this caller \
                 could not verify it"
                    .to_owned(),
            ),
            readiness_privilege_refused(readiness).then_some(CheckReason::RequiresAdmin),
        ),
        TpmPresence::Absent => (
            State::Fail,
            TPM_NONE_LINE.to_owned(),
            Some("no local TPM device node, and irlumed reports no TPM configured".to_owned()),
            None,
        ),
        // Preserve the legacy failing exit contribution when irlumed gives no
        // answer, but give it a distinct human line and sanitized machine
        // detail instead of asserting "none" (DIAG-BUG-021).
        TpmPresence::Unanswered(reason) => {
            let machine_detail = if reason == "irlumed is not running" {
                "no local TPM device node, and irlumed is not running; a daemon-side TPM \
                 transport is not ruled out"
            } else if reason.contains("not authorized") || reason.contains("NotAuthorized") {
                "no local TPM device node, and irlumed refused the status query; a daemon-side \
                 TPM transport is not ruled out"
            } else {
                "no local TPM device node, and irlumed gave no TPM answer; a daemon-side TPM \
                 transport is not ruled out"
            };
            (
                State::Fail,
                format!(
                    "[doctor] TPM 2.0: no device node here, and irlumed gave no TPM answer \
                     ({reason}) ✗; a TPM irlumed reaches another way (an IRLUME_TCTI transport, \
                     for example) is not ruled out"
                ),
                Some(machine_detail.to_owned()),
                None,
            )
        }
    }
}

#[cfg(test)]
pub(crate) fn tpm_check(
    device: Option<&'static str>,
    user: &str,
    readiness: &std::io::Result<irlume_common::Response>,
    ask: impl FnOnce(&irlume_common::Request) -> std::io::Result<irlume_common::Response>,
) -> (crate::doctor_report::State, String) {
    let (state, line, _, _) = tpm_check_report(device, user, readiness, ask);
    (state, line)
}

/// The doctor's `tpm` line when irlumed read a TPM this process has no
/// device node for.
pub(crate) const TPM_READ_BY_IRLUMED_LINE: &str =
    "[doctor] TPM 2.0: read by irlumed, with no device node \
     here (irlumed reaches it another way, an IRLUME_TCTI transport for example) ✓";

/// The doctor's `tpm` line when irlumed has a TPM configured that this
/// caller could not have read.
pub(crate) const TPM_CONFIGURED_UNVERIFIED_LINE: &str =
    "[doctor] TPM 2.0: irlumed has a TPM configured \
     (an IRLUME_TCTI transport, for example), with no device node here; this check could \
     not verify it (root can)";

/// The doctor's `tpm` line when no TPM is found.
pub(crate) const TPM_NONE_LINE: &str =
    "[doctor] TPM 2.0: none (/dev/tpmrm0 absent) ✗; required for sealing";

/// What irlumed reported about its TPM ([`irlume_common::Request::TpmReadiness`]), each part
/// read or the reason it was not.
pub(crate) struct TpmReport {
    pub(crate) identity: Result<irlume_common::tpm_readiness::TpmIdentity, String>,
    pub(crate) pcr_bank: Result<irlume_common::tpm_readiness::PcrBankReadiness, String>,
    pub(crate) storage_key: Result<irlume_common::tpm_readiness::StorageKeyCheck, String>,
    pub(crate) lockout: Result<irlume_common::tpm_readiness::TpmLockout, String>,
    pub(crate) da_exempt_key: Result<irlume_common::tpm_readiness::DaExemptKey, String>,
    pub(crate) storage_keys: Result<Vec<irlume_common::tpm_readiness::StorageKeyEntry>, String>,
    /// True only when `Request::TpmReadiness` returned an actual root-privilege
    /// refusal from irlumed, never on timeouts, absent daemons, or older builds.
    pub(crate) privilege_refused: bool,
}

/// Ask irlumed for its TPM readiness. Every way of getting no report (an
/// older daemon, an absent one, a refusal, an unreadable reply) leaves each
/// part unread with the reason, and nothing here opens the TPM.
pub(crate) fn tpm_readiness(
    ask: impl FnOnce(&irlume_common::Request) -> std::io::Result<irlume_common::Response>,
) -> TpmReport {
    use irlume_common::Response;
    let (reason, privilege_refused) = match ask(&irlume_common::Request::TpmReadiness) {
        Ok(Response::TpmReadiness {
            identity,
            pcr_bank,
            storage_key,
            lockout,
            da_exempt_key,
            storage_keys,
        }) => {
            return TpmReport {
                identity,
                pcr_bank,
                storage_key,
                lockout,
                da_exempt_key,
                storage_keys,
                privilege_refused: false,
            }
        }
        Ok(Response::Error(error)) if error == "bad request" => (
            "this irlumed predates the TPM readiness report".to_owned(),
            false,
        ),
        Ok(Response::Error(error)) => {
            let refused = crate::endorsement_check::is_root_privilege_refusal(&error);
            (format!("irlumed: {error}"), refused)
        }
        Err(error) if irlume_common::client::proves_daemon_absent(&error) => {
            ("irlumed is not running".to_owned(), false)
        }
        Err(error) => (format!("irlumed's reply could not be read: {error}"), false),
        Ok(_) => ("irlumed returned an unexpected reply".to_owned(), false),
    };
    TpmReport {
        identity: Err(reason.clone()),
        pcr_bank: Err(reason.clone()),
        storage_key: Err(reason.clone()),
        lockout: Err(reason.clone()),
        da_exempt_key: Err(reason.clone()),
        storage_keys: Err(reason),
        privilege_refused,
    }
}

/// The `tpm-firmware` check: the TPM's maker and firmware version, any
/// published advisory for that version, and whether irlume's storage key
/// carries the ROCA fingerprint, which a later firmware update does not
/// remove.
pub(crate) fn tpm_firmware_check(
    identity: &Result<irlume_core::tpm::TpmIdentity, String>,
    storage_key: &Result<irlume_core::tpm::StorageKeyCheck, String>,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_core::tpm::{DerivedKey, FirmwareAdvisory, StorageKeyCheck};
    let describe = |id: &irlume_core::tpm::TpmIdentity| {
        let (major, minor) = id.firmware;
        let vendor = if id.vendor.is_empty() || id.vendor == id.manufacturer {
            String::new()
        } else {
            format!(" {}", id.vendor)
        };
        format!("{}{vendor}, firmware {major}.{minor}", id.manufacturer)
    };
    // A weak storage key is reported even when the TPM's identity was not read.
    if let Ok(StorageKeyCheck::RocaFingerprint { handle, derived }) = storage_key {
        let what = identity
            .as_ref()
            .map_or_else(|_| String::new(), |id| format!("{}: ", describe(id)));
        let evict = format!(
            "from the persistent handle irlumed read it at, {handle:#010x}, on the TPM \
             irlumed uses (pass its IRLUME_TCTI with `-T` if it sets one), for example \
             `sudo tpm2_evictcontrol -C o -c {handle:#010x}`, so the next seal derives a \
             new one. Face login then needs `irlume recovery restore` or a \
             re-enrollment, and the keyring secret reseals at the next password login. \
             Do not clear the whole TPM for this: that also drops every other key \
             sealed in it, such as a disk's"
        );
        let detail = match derived {
            Some(DerivedKey::Same) => format!(
                "{what}irlume's storage key carries the ROCA fingerprint \
                 (CVE-2017-15361). It was generated by a vulnerable Infineon library and \
                 stays weak whatever the firmware is now. Update the TPM firmware with the \
                 machine vendor's tool, then evict only irlume's key {evict}"
            ),
            // The key irlume derived before a firmware update fixed the key
            // generation no longer matches: that is the key to evict.
            Some(DerivedKey::Unaffected) => format!(
                "{what}irlume's storage key carries the ROCA fingerprint \
                 (CVE-2017-15361), but the TPM now derives a key without it from irlume's \
                 template, as it does once a firmware update has fixed its key generation, \
                 so this key most likely dates from before that update; it stays weak. \
                 Unless another tool placed it there and still uses it (`tpm2_readpublic \
                 -c {handle:#010x}` shows it), evict it {evict}"
            ),
            // irlume seals under it, but did not (or could not show it did)
            // derive it: no eviction command for a key another tool may use.
            Some(DerivedKey::Other) | None => {
                let why = if derived.is_some() {
                    "it is not the key irlume's template derives there: another tool may \
                     have placed it"
                } else {
                    "irlume could not derive its own key to compare, so another tool may \
                     have placed it"
                };
                format!(
                    "{what}the storage key at irlume's persistent handle {handle:#010x} \
                     carries the ROCA fingerprint (CVE-2017-15361), and irlume seals under \
                     it, but {why}. Update the TPM firmware with the machine vendor's \
                     tool, and find what else uses that key before removing it \
                     (`tpm2_readpublic -c {handle:#010x}`, on the TPM irlumed uses: pass \
                     its IRLUME_TCTI with `-T` if it sets one). Do not clear the whole TPM \
                     for this: that also drops every other key sealed in it, such as a \
                     disk's"
                )
            }
        };
        return (State::Warn, detail);
    }
    let id = match identity {
        Ok(id) => id,
        Err(e) => return (State::Unknown, format!("TPM not read: {e}")),
    };
    let what = describe(id);
    // On an Infineon part the firmware version alone does not show whether a
    // key generated before an update is still in use.
    if let (None, "IFX", Err(e)) = (id.advisory(), id.manufacturer.as_str(), storage_key) {
        return (
            State::Unknown,
            format!(
                "{what}: firmware past the ROCA range, but irlume's storage key could not \
                 be checked ({e}), and a key generated before an update stays weak"
            ),
        );
    }
    match id.advisory() {
        Some(FirmwareAdvisory::Roca) => (
            State::Warn,
            format!(
                "{what}: listed for CVE-2017-15361 (ROCA): it generates weak RSA keys, and \
                 irlume's storage key is one; update the TPM firmware with the machine \
                 vendor's tool and follow its guidance on regenerating keys"
            ),
        ),
        Some(FirmwareAdvisory::TpmFail) => (
            State::Info,
            format!(
                "{what}: listed for CVE-2019-16863 (TPM-FAIL, ECDSA signing), which irlume \
                 does not use; the machine vendor's TPM firmware update fixes it"
            ),
        ),
        None => (State::Info, what),
    }
}

/// The `tpm-pcr-bank` check: whether the SHA-256 bank can carry a literal seal
/// over the policy PCRs.
pub(crate) fn pcr_bank_check(
    bank: &Result<irlume_core::tpm::PcrBankReadiness, String>,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_core::tpm::PcrBankReadiness;
    match bank {
        Ok(PcrBankReadiness::Ready(pcrs)) => {
            (State::Pass, format!("SHA-256 values for PCRs {pcrs:?}"))
        }
        Ok(PcrBankReadiness::Missing(pcrs)) => (
            State::Fail,
            format!(
                "no SHA-256 value for PCRs {pcrs:?}: the SHA-256 PCR bank is not active, so \
                 sealing refuses; activate it in the firmware setup's TPM options"
            ),
        ),
        Ok(PcrBankReadiness::Unextended(pcrs)) => (
            State::Warn,
            format!(
                "PCRs {pcrs:?} are still zero in the SHA-256 bank: the firmware measures \
                 nothing there, so a seal to them binds no boot state"
            ),
        ),
        Err(e) => (State::Unknown, format!("PCRs not read: {e}")),
    }
}

/// The `tpm-lockout` check (ADR-0034 §4): the TPM's dictionary-attack state.
/// Its counter is shared by the whole TPM, so a lockout another TPM user
/// caused (wrong disk unlock PINs, a Windows Hello PIN on dual boot) blocks
/// every key that is not DA-exempt. A pass or info reading counts in neither
/// doctor's closing summary nor the `doctor --check` exit code, so every
/// reading that needs action is a warning.
pub(crate) fn tpm_lockout_check(
    lockout: &Result<irlume_core::tpm::TpmLockout, String>,
    da_exempt_key: &Result<irlume_common::tpm_readiness::DaExemptKey, String>,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    let refused = da_exempt_key
        .as_ref()
        .ok()
        .and_then(|key| key.refused.as_ref());
    let lockout = match (lockout, refused) {
        (Ok(lockout), _) => lockout,
        // The refusal is read from irlumed's record, not the TPM, so it stays
        // actionable when the lockout properties could not be read.
        (Err(e), Some(refused)) => {
            return (
                State::Warn,
                format!(
                    "lockout state not read ({e}), {}",
                    refusal_warning(refused, da_exempt_key)
                ),
            )
        }
        (Err(e), None) => return (State::Unknown, format!("lockout state not read: {e}")),
    };
    let counts = format!(
        "{} of {} failures, recovery interval {} s",
        lockout.failed_tries, lockout.max_tries, lockout.recovery_time
    );
    if lockout.in_lockout {
        let effect = if lockout.storage_key_no_da {
            "irlume's storage key is DA-exempt, so irlume is not affected, but disk \
             unlock PINs and other TPM PIN users on this machine are"
                .to_owned()
        } else if let Some(named) = original_key_envelopes(da_exempt_key, true) {
            format!(
                "these irlume envelopes are still on its original storage key, which the \
                 lockout blocks (ADR-0034 §3), so what each protects uses the password until \
                 it ends: {named}. Envelopes on irlume's DA-exempt storage key are not \
                 affected"
            )
        } else {
            "not every irlume envelope is on its DA-exempt storage key yet (ADR-0034 §3), \
             so face login with an encrypted enrollment (one a TPM-sealed template key \
             protects) and the release of sealed keyring secrets whose envelopes are still \
             on the original key use the password until it ends"
                .to_owned()
        };
        // The TPM keeps no "time left" value: a lockout ends one recovery
        // interval of powered-on time after the last failure, and a power
        // interruption can restart that wait (TPM 2.0 Library Part 1, 16.8.2;
        // a TPM may keep the elapsed time across a shutdown).
        let wait = format!(
            "It ends within {} s of powered-on time without another failure, and a power \
             cycle can restart that wait, so keep the machine running",
            lockout.recovery_time
        );
        // After a wrong lockout authorization the TPM refuses another try for
        // the lockout recovery time, or until a restart when that is 0
        // (Part 1, 16.8.2 and 16.8.5), and no property shows that state.
        let retry = if lockout.lockout_recovery == 0 {
            "a wrong value blocks another try until the next restart".to_owned()
        } else {
            format!(
                "a wrong value blocks another try for {} s",
                lockout.lockout_recovery
            )
        };
        // tpm2-tools picks its TPM from `-T`, then TPM2TOOLS_TCTI, then its
        // own defaults, so the command names the TPM irlumed reported on.
        const ON_IRLUMES_TPM: &str =
            "on the TPM irlumed uses (pass its IRLUME_TCTI with `-T` if it sets one)";
        let clear = if lockout.lockout_auth_set {
            format!(
                "an administrator who knows the lockout authorization can end it at once \
                 with `tpm2_dictionarylockout --clear-lockout --auth=file:-` {ON_IRLUMES_TPM}, \
                 which reads the value from standard input and keeps it off the process \
                 list; {retry}. If another operating system set that authorization, it \
                 holds the value"
            )
        } else {
            format!(
                "no lockout authorization value is set, so `tpm2_dictionarylockout \
                 --clear-lockout` {ON_IRLUMES_TPM} ends it at once"
            )
        };
        return (
            State::Warn,
            format!(
                "the TPM is in dictionary-attack lockout ({counts}): {effect}. {wait}. Or \
                 {clear}. Clearing the TPM also ends it but destroys every key sealed to \
                 it, irlume's included"
            ),
        );
    }
    if let Some(refused) = refused {
        return (
            State::Warn,
            format!(
                "not in lockout ({counts}), {}",
                refusal_warning(refused, da_exempt_key)
            ),
        );
    }
    // A current irlumed that could not report the key's state (an envelope
    // store or a recorded handle it could not read) leaves the reading
    // unknown. An older irlumed, which has no such report, changes nothing.
    if let Err(e) = da_exempt_key {
        if e != irlume_common::tpm_readiness::DA_EXEMPT_KEY_NOT_REPORTED {
            return (
                State::Unknown,
                format!(
                    "not in lockout ({counts}), but irlumed could not report irlume's DA-exempt \
                     storage key: {}",
                    irlume_common::single_line(e, 300)
                ),
            );
        }
    }
    if !lockout.lockout_auth_set {
        return (
            State::Info,
            format!(
                "not in lockout ({counts}); no lockout authorization value is set, so any \
                 process that can open the TPM can reset the lockout or change its \
                 parameters. This describes the machine, not irlume, which does not rely \
                 on the lockout"
            ),
        );
    }
    (
        State::Pass,
        format!("not in lockout ({counts}); a lockout authorization value is set"),
    )
}

/// The warning for a refused persist of irlume's DA-exempt storage key,
/// naming the envelopes that stay on the original key when irlumed listed
/// them.
pub(crate) fn refusal_warning(
    refused: &irlume_common::tpm_readiness::KeyRefusal,
    da_exempt_key: &Result<irlume_common::tpm_readiness::DaExemptKey, String>,
) -> String {
    let staying = match original_key_envelopes(da_exempt_key, false) {
        Some(named) => format!(
            "These envelopes stay on irlume's original key, which the next TPM lockout \
             would block: {named}"
        ),
        None => "irlume's envelopes stay on its original key, which the next TPM lockout \
                 would block"
            .to_owned(),
    };
    format!(
        "but irlumed could not persist irlume's DA-exempt storage key (ADR-0034 §3): {}. \
         {staying}. irlumed tries again {}",
        refusal_text(refused),
        refused.reason.when_retried()
    )
}

/// At most this many envelopes are named in a doctor line; irlumed sends at
/// most `tpm_readiness::MAX_NAMED_ENVELOPES`, and an older or altered one
/// may send more.
pub(crate) const MAX_ENVELOPES_SHOWN: usize = 12;

/// The envelopes irlumed listed as still under irlume's original storage key
/// (ADR-0034 §4), by account and kind, with what a TPM lockout blocks for each
/// when `with_effect`, and how many more there are. `None` when irlumed sent
/// no list (it predates it, or could not report) or the list is empty. Account
/// names come from irlumed's state directory: they are cleaned again here, as
/// for a refusal's detail.
pub(crate) fn original_key_envelopes(
    da_exempt_key: &Result<irlume_common::tpm_readiness::DaExemptKey, String>,
    with_effect: bool,
) -> Option<String> {
    use irlume_common::tpm_readiness::EnvelopeKind;
    let list = da_exempt_key.as_ref().ok()?.on_original_key.as_ref()?;
    let total = usize::try_from(list.total)
        .unwrap_or(usize::MAX)
        .max(list.named.len());
    if total == 0 {
        return None;
    }
    let mut parts: Vec<String> = list
        .named
        .iter()
        .take(MAX_ENVELOPES_SHOWN)
        .map(|envelope| {
            let user = irlume_common::single_line(&envelope.user, 64);
            let (what, effect) = match envelope.kind {
                EnvelopeKind::TemplateKey => ("template key", Some("face login")),
                EnvelopeKind::KeyringSecret => (
                    "keyring secret",
                    Some("credential release after a face or fingerprint login"),
                ),
                EnvelopeKind::Unknown => ("envelope", None),
            };
            match effect.filter(|_| with_effect) {
                Some(effect) => format!("{user}'s {what} ({effect})"),
                None => format!("{user}'s {what}"),
            }
        })
        .collect();
    let rest = total - parts.len();
    if parts.is_empty() {
        parts.push(format!(
            "{rest} envelope{} under names irlumed does not show",
            if rest == 1 { "" } else { "s" }
        ));
    } else if rest > 0 {
        parts.push(format!("and {rest} more"));
    }
    Some(parts.join("; "))
}

/// irlume's original storage key and its retirement at irlumed's start
/// (ADR-0034, Phase 3 amendment), from irlumed's root-only report. A key
/// waiting to be retired is named with its handle and TPM name and what it
/// waits for. A key today's derivation does not give is offered the manual
/// command, with its warning, once no envelope is under it; a failed
/// retirement is not, since a derivation that errors says nothing about whose
/// key it is.
pub(crate) fn tpm_storage_keys_check(
    da_exempt_key: &Result<irlume_common::tpm_readiness::DaExemptKey, String>,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{OriginalKey, RetirementWait, DA_EXEMPT_KEY_NOT_REPORTED};
    let key = match da_exempt_key {
        Ok(key) => key,
        Err(e) if e == DA_EXEMPT_KEY_NOT_REPORTED => {
            return (
                State::Unknown,
                "this irlumed predates the storage key report".to_owned(),
            )
        }
        Err(e) => {
            return (
                State::Unknown,
                format!(
                    "irlumed could not report irlume's storage keys: {}",
                    irlume_common::single_line(e, 300)
                ),
            )
        }
    };
    let Some(original) = &key.original_key else {
        return (
            State::Unknown,
            "this irlumed predates the report of the original storage key's retirement".to_owned(),
        );
    };
    let (handle, name, wait) = match original {
        OriginalKey::NotRecorded => {
            return (
                State::Info,
                "irlumed has recorded no original storage key: none was persisted at its \
                 handle, or no start that derives no other key has checked it yet"
                    .to_owned(),
            )
        }
        OriginalKey::Retired { handle } => {
            return (
                State::Pass,
                format!(
                    "irlume's original storage key is no longer persisted at {handle:#010x} \
                     (retired at irlumed's start, or evicted by hand)"
                ),
            )
        }
        OriginalKey::Unknown => {
            return (
                State::Unknown,
                "irlumed reported a state of the original storage key this build does not \
                 know"
                    .to_owned(),
            )
        }
        OriginalKey::Waiting { handle, name, wait } => (handle, name, wait),
    };
    // irlumed sends hex; an older or altered daemon's text is cleaned again.
    let name: String = name
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(160)
        .collect();
    let key = if name.is_empty() {
        format!("irlume's original storage key at {handle:#010x}")
    } else {
        format!("irlume's original storage key at {handle:#010x} (TPM name {name})")
    };
    const ON_IRLUMES_TPM: &str =
        "on the TPM irlumed uses (pass its IRLUME_TCTI with `-T` if it sets one)";
    match wait {
        RetirementWait::Envelopes => {
            let named = original_key_envelopes(da_exempt_key, false).unwrap_or_else(|| {
                "an envelope irlumed cannot read, which counts as one".to_owned()
            });
            (
                State::Info,
                format!(
                    "{key} still has envelopes under it ({named}); they move onto the DA-exempt \
                     storage key at their move points, and irlumed retires the key once none \
                     has been under it since a start in an earlier boot"
                ),
            )
        }
        RetirementWait::UnsettledMoves { envelopes, total } => (
            State::Info,
            format!(
                "{key} has no envelope under it, but a move off it in this boot is not yet \
                 shown durable ({}); irlumed's first start in a later boot counts again",
                envelope_names(envelopes, *total)
            ),
        ),
        RetirementWait::Count => (
            State::Info,
            format!(
                "{key} has no envelope under it; irlumed's next start counts them, and a \
                 start in a later boot retires it"
            ),
        ),
        RetirementWait::LaterBoot => (
            State::Info,
            format!(
                "{key} has had no envelope under it since a start in this boot; irlumed \
                 retires it at its first start in a later boot"
            ),
        ),
        RetirementWait::NextStart => {
            let auth_unchecked = da_exempt_key
                .as_ref()
                .ok()
                .is_some_and(|d| d.da_exempt_auth_checked == Some(false));
            let detail = if auth_unchecked {
                format!(
                    "{key} has had no envelope under it since a start in an earlier boot; \
                     irlumed retires it at its next start if the DA-exempt storage key accepts \
                     sealing authorization (not checked by this read-only poll)"
                )
            } else {
                format!(
                    "{key} has had no envelope under it since a start in an earlier boot; \
                     irlumed retires it at its next start"
                )
            };
            (State::Info, detail)
        }
        RetirementWait::DaExemptKey => (
            State::Warn,
            format!(
                "{key} waits for irlume's DA-exempt storage key, which is not at its \
                 recorded handle or which irlume cannot seal under; irlumed retires the \
                 original key only beside it (see tpm-lockout for a refused persist)"
            ),
        ),
        RetirementWait::Failed {
            detail,
            in_this_boot,
        } => {
            let when = if *in_this_boot {
                "at its first start in a later boot"
            } else {
                "at its next start"
            };
            (
                State::Warn,
                format!(
                    "the last retirement of {key} failed ({}); irlumed tries again {when}. \
                     Only a derivation shows the key is irlume's, so evict nothing by hand \
                     for this",
                    irlume_common::single_line(detail, 300)
                ),
            )
        }
        // The census counts an envelope irlumed cannot read, which the list
        // does not name: either one keeps the manual command back.
        RetirementWait::NotReproduced { in_use } => {
            match (*in_use, original_key_envelopes(da_exempt_key, false)) {
                (true, named) | (false, named @ Some(_)) => {
                    let named = named.unwrap_or_else(|| {
                        "an envelope irlumed cannot read, which counts as one".to_owned()
                    });
                    (
                        State::Info,
                        format!(
                            "{key} is not the key today's derivation of irlume's template gives, \
                         so irlume never evicts it; envelopes are still under it ({named}) and \
                         move onto the DA-exempt storage key first"
                        ),
                    )
                }
                (false, None) => (
                    State::Warn,
                    format!(
                        "{key} is not the key today's derivation of irlume's template gives, so \
                     irlume never evicts it, and no envelope is under it. Find what else uses \
                     it first (`tpm2_readpublic -c {handle:#010x}`, {ON_IRLUMES_TPM}); if \
                     nothing does, evict it by hand with `sudo tpm2_evictcontrol -C o -c \
                     {handle:#010x}` {ON_IRLUMES_TPM}. Do not clear the whole TPM for this: \
                     that also drops every other key sealed in it, such as a disk's"
                    ),
                ),
            }
        }
        RetirementWait::Unchecked => (
            State::Info,
            format!(
                "{key} is not the key irlumed recorded there; irlumed's next start that \
                 derives no other key checks it"
            ),
        ),
        RetirementWait::HandleChanged { configured } => {
            let now = configured.map_or_else(
                || "a value irlumed refuses".to_owned(),
                |configured| format!("{configured:#010x}"),
            );
            (
                State::Info,
                format!(
                    "{key} was recorded at that handle, but irlumed's IRLUME_SRK_HANDLE now \
                     names {now}; irlumed retires the original key only at the handle \
                     IRLUME_SRK_HANDLE names, so it leaves this one. Set IRLUME_SRK_HANDLE \
                     back to {handle:#010x} for irlumed to retire it there"
                ),
            )
        }
        RetirementWait::Unknown => (
            State::Unknown,
            format!("{key} waits for something this build does not know"),
        ),
    }
}

/// `envelopes` by account and kind, as doctor names them: at most
/// [`MAX_ENVELOPES_SHOWN`], each account name cleaned again, with how many
/// of `total` are not shown.
pub(crate) fn envelope_names(
    envelopes: &[irlume_common::tpm_readiness::OriginalKeyEnvelope],
    total: u32,
) -> String {
    use irlume_common::tpm_readiness::EnvelopeKind;
    let total = usize::try_from(total)
        .unwrap_or(usize::MAX)
        .max(envelopes.len());
    if envelopes.is_empty() {
        return format!(
            "{total} envelope{} under names irlumed does not show",
            if total == 1 { "" } else { "s" }
        );
    }
    let mut parts: Vec<String> = envelopes
        .iter()
        .take(MAX_ENVELOPES_SHOWN)
        .map(|envelope| {
            let what = match envelope.kind {
                EnvelopeKind::TemplateKey => "template key",
                EnvelopeKind::KeyringSecret => "keyring secret",
                EnvelopeKind::Unknown => "envelope",
            };
            format!(
                "{}'s {what}",
                irlume_common::single_line(&envelope.user, 64)
            )
        })
        .collect();
    let rest = total - parts.len();
    if rest > 0 {
        parts.push(format!("and {rest} more"));
    }
    parts.join("; ")
}

/// The `tpm-firmware` check over every storage key irlume knows of
/// (ADR-0034, Phase 3 amendment, #1073 item 2): [`tpm_firmware_check`] for
/// the TPM and the original key, which an older irlumed's reply also carries,
/// then what irlumed's per-key report says of the DA-exempt key and the keys
/// it superseded ([`storage_key_notes`]), the worst state of them all.
pub(crate) fn tpm_firmware_report(
    identity: &Result<irlume_core::tpm::TpmIdentity, String>,
    storage_key: &Result<irlume_core::tpm::StorageKeyCheck, String>,
    storage_keys: &Result<Vec<irlume_common::tpm_readiness::StorageKeyEntry>, String>,
    da_exempt_key: &Result<irlume_common::tpm_readiness::DaExemptKey, String>,
) -> (crate::doctor_report::State, String) {
    let (state, detail) = tpm_firmware_check(identity, storage_key);
    let notes = storage_key_notes(storage_key, storage_keys, da_exempt_key);
    if notes.is_empty() {
        return (state, detail);
    }
    let worst = notes
        .iter()
        .fold(state, |worst, (state, _)| worse_state(worst, *state));
    let mut text = detail.trim_end_matches('.').to_owned();
    for (_, note) in notes {
        text.push_str(". ");
        text.push_str(note.trim_end_matches('.'));
    }
    (worst, text)
}

/// The more serious of two doctor states: fail, warn, unknown, info, pass.
pub(crate) fn worse_state(
    a: crate::doctor_report::State,
    b: crate::doctor_report::State,
) -> crate::doctor_report::State {
    use crate::doctor_report::State;
    let rank = |state: State| match state {
        State::Fail => 4,
        State::Warn => 3,
        State::Unknown => 2,
        State::Info => 1,
        State::Pass => 0,
    };
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

/// What irlumed's per-key report says of irlume's DA-exempt storage key and
/// the keys it superseded: a weak DA-exempt key with why it is not replaced
/// yet (the firmware still generates affected keys, or the replacement was
/// refused) or that irlumed's next start replaces it; and each superseded
/// key still persisted, with the envelopes that still name it, or, once none
/// has named it since a start in an earlier boot, the manual command with
/// its warning, since irlume never evicts a key no derivation gives; a weak
/// original key the record names at a handle `IRLUME_SRK_HANDLE` no longer
/// names; a weak key in a role a newer irlumed added, with no command; and
/// `unknown` when a current irlumed could not make the report. Nothing from an irlumed that
/// predates the report. What irlumed sent is cleaned again.
pub(crate) fn storage_key_notes(
    storage_key: &Result<irlume_core::tpm::StorageKeyCheck, String>,
    storage_keys: &Result<Vec<irlume_common::tpm_readiness::StorageKeyEntry>, String>,
    da_exempt_key: &Result<irlume_common::tpm_readiness::DaExemptKey, String>,
) -> Vec<(crate::doctor_report::State, String)> {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{
        DerivedKey, StorageKeyCheck, StorageKeyRole, STORAGE_KEYS_NOT_REPORTED,
    };
    let entries = match storage_keys {
        Ok(entries) => entries,
        // An older irlumed reports the original key alone, as before.
        Err(e) if e == STORAGE_KEYS_NOT_REPORTED => return Vec::new(),
        // A current one that could not check the others must not read as
        // clean for them.
        Err(e) => {
            return vec![(
                State::Unknown,
                format!(
                    "irlumed could not check irlume's DA-exempt and superseded storage keys: {}",
                    irlume_common::single_line(e, 300)
                ),
            )]
        }
    };
    let key = da_exempt_key.as_ref().ok();
    const ON_IRLUMES_TPM: &str =
        "on the TPM irlumed uses (pass its IRLUME_TCTI with `-T` if it sets one)";
    let mut notes = Vec::new();
    for entry in entries {
        let handle = entry.handle;
        let name: String = entry
            .name
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(160)
            .collect();
        let named = |entry: &irlume_common::tpm_readiness::StorageKeyEntry| {
            entry
                .envelopes
                .as_ref()
                .filter(|envelopes| envelopes.total > 0)
                .map(|envelopes| envelope_names(&envelopes.named, envelopes.total))
        };
        let weak = matches!(entry.check, StorageKeyCheck::RocaFingerprint { .. });
        match entry.role {
            StorageKeyRole::DaExempt if weak => {
                let derived = match entry.check {
                    StorageKeyCheck::RocaFingerprint { derived, .. } => derived,
                    _ => None,
                };
                let what = format!(
                    "irlume's DA-exempt storage key at {handle:#010x} carries the ROCA \
                     fingerprint (CVE-2017-15361)"
                );
                let refused = key.and_then(|key| key.replacement_refused.as_ref());
                let firmware_weak =
                    key.is_some_and(|key| key.derivation_weak) || derived == Some(DerivedKey::Same);
                let note = if let Some(refused) = refused {
                    format!(
                        "{what}, and irlumed could not persist its replacement: {}. The weak \
                         key stays in use, and irlumed tries again {}",
                        refusal_text(refused),
                        refused.reason.when_retried()
                    )
                } else if let Err(e) = da_exempt_key {
                    format!(
                        "{what}; whether irlumed's start replaces it is unknown, since irlumed \
                         could not report its replacement state ({})",
                        irlume_common::single_line(e, 300)
                    )
                } else if key.is_some_and(|key| !key.any_envelope) {
                    // irlumed's start checks the key only while an envelope
                    // is stored, so it promises nothing before one is.
                    let then = if firmware_weak {
                        "once the TPM firmware is updated with the machine vendor's tool, since \
                         today's derivation of its template is weak too"
                    } else {
                        "onto a clean key when today's derivation of its template gives one"
                    };
                    format!(
                        "{what}. No envelope is stored yet, so irlumed's start leaves it and new \
                         seals go under it; the first start after one is made (`sudo systemctl \
                         restart irlumed` after enrolling) replaces it by moving its envelopes, \
                         {then}"
                    )
                } else if firmware_weak {
                    format!(
                        "{what}, and so does the key today's derivation of its template gives: \
                         update the TPM firmware with the machine vendor's tool. irlumed then \
                         replaces the key at its next start by moving its envelopes onto a \
                         clean one, with no recovery or re-enrollment"
                    )
                } else if derived == Some(DerivedKey::Unaffected) {
                    format!(
                        "{what}, but today's derivation of its template gives a clean key, \
                         so irlumed replaces it at its next start by moving its envelopes"
                    )
                } else {
                    format!(
                        "{what}. irlumed's next start derives its template again and replaces \
                         it by moving its envelopes when that gives a clean key; when it is \
                         weak too, update the TPM firmware with the machine vendor's tool"
                    )
                };
                notes.push((State::Warn, note));
            }
            StorageKeyRole::Superseded if entry.check != StorageKeyCheck::Absent => {
                let what = if weak {
                    format!(
                        "the weak key at {handle:#010x} (TPM name {name}), which irlume's \
                         DA-exempt storage key replaced, carries the ROCA fingerprint \
                         (CVE-2017-15361)"
                    )
                } else {
                    format!(
                        "the key at {handle:#010x} (TPM name {name}), which irlume's \
                         DA-exempt storage key superseded, is still persisted"
                    )
                };
                let state = if weak { State::Warn } else { State::Info };
                let note = match named(entry) {
                    Some(named) => format!(
                        "{what}; envelopes still name it ({named}) and move onto the DA-exempt \
                         key at their move points (a template key at irlumed's next start, a \
                         keyring secret at the next password login)"
                    ),
                    None if entry.unused_across_boots => format!(
                        "{what}; no envelope has named it since a start in an earlier boot, \
                         and irlume never evicts a key no derivation gives. Find what else \
                         uses it first (`tpm2_readpublic -c {handle:#010x}`, {ON_IRLUMES_TPM}); \
                         if nothing does, evict it by hand with `sudo tpm2_evictcontrol -C o \
                         -c {handle:#010x}` {ON_IRLUMES_TPM}. Do not clear the whole TPM for \
                         this: that also drops every other key sealed in it, such as a disk's"
                    ),
                    None => format!(
                        "{what}; no envelope names it now, and once a start in a later boot \
                         finds the same, doctor names the manual command"
                    ),
                };
                notes.push((state, note));
            }
            // The original key at a handle IRLUME_SRK_HANDLE no longer names;
            // the one at the configured handle is the original-key reading.
            StorageKeyRole::Original
                if weak
                    && !matches!(
                        storage_key,
                        Ok(StorageKeyCheck::RocaFingerprint { handle: checked, .. })
                            if *checked == handle
                    ) =>
            {
                notes.push((
                    State::Warn,
                    format!(
                        "irlume's original storage key recorded at {handle:#010x} (TPM name \
                         {name}), a handle irlumed's IRLUME_SRK_HANDLE no longer names, carries \
                         the ROCA fingerprint (CVE-2017-15361). irlumed uses the original key \
                         only at the handle IRLUME_SRK_HANDLE names: the `tpm-storage-keys` \
                         check says what setting it back involves"
                    ),
                ));
            }
            // A role a newer irlumed added: what to do about it is that
            // release's to say, but a weak key must not read as clean.
            StorageKeyRole::Unknown if weak => notes.push((
                State::Warn,
                format!(
                    "irlumed reports a storage key at {handle:#010x} (TPM name {name}), in a \
                     role this irlume does not know, that carries the ROCA fingerprint \
                     (CVE-2017-15361); update irlume to see what irlumed does about it"
                ),
            )),
            _ => {}
        }
    }
    notes
}

/// Why irlume's DA-exempt storage key could not be persisted, in words, with
/// the TPM's own as one bounded line: irlumed cleans it, and an older or
/// altered daemon's text is cleaned again here.
pub(crate) fn refusal_text(refused: &irlume_common::tpm_readiness::KeyRefusal) -> String {
    use irlume_common::tpm_readiness::RefusalReason;
    let reason = match refused.reason {
        RefusalReason::NoSpace => "the TPM has no room for another persistent object",
        RefusalReason::NoFreeHandle => "no owner persistent handle is free",
        RefusalReason::OwnerAuthorization => {
            "an owner authorization is set, and irlume derives and persists its keys with \
             an empty one"
        }
        RefusalReason::HandleOverride => {
            "IRLUME_SRK_HANDLE does not name an owner persistent handle"
        }
        RefusalReason::Other | RefusalReason::Unknown => "the TPM refused it",
    };
    format!(
        "{reason} ({})",
        irlume_common::single_line(&refused.detail, 300)
    )
}

/// The `secure-boot-certificates` check: where this machine stands in
/// Microsoft's 2026 Secure Boot certificate rollover, which moves PCR 7.
pub(crate) fn certificate_rollover_check(
    rollover: &irlume_common::secureboot::CertificateRollover,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_common::secureboot::CertificateRollover;
    match rollover {
        CertificateRollover::Updated => (
            State::Pass,
            "Microsoft's 2023 Secure Boot certificates are enrolled".to_owned(),
        ),
        CertificateRollover::Pending(missing) => {
            let names: Vec<String> = missing
                .iter()
                .map(|(database, name)| format!("{name} ({database})"))
                .collect();
            (
                State::Warn,
                format!(
                    "still to be enrolled: {}. Microsoft's 2011 Secure Boot certificates \
                     expire in 2026, and the update (`fwupdmgr update` with fwupd 2.0.8 or \
                     later, or the firmware vendor's) changes PCR 7. A seal bound to PCR 7 \
                     then stops opening: face login falls back to the password until \
                     `irlume recovery restore` or a re-enrollment, and the keyring secret \
                     reseals at the next password login. Set a recovery passphrase first \
                     (`irlume recovery setup`)",
                    names.join(", ")
                ),
            )
        }
        CertificateRollover::NotMicrosoft => (
            State::Info,
            "Secure Boot uses its own keys, which Microsoft's 2026 rollover does not change"
                .to_owned(),
        ),
        CertificateRollover::NoKeys => (
            State::Info,
            "no Secure Boot keys are enrolled (setup mode), so there is nothing to roll over"
                .to_owned(),
        ),
        CertificateRollover::NotUefi => (
            State::Info,
            "not a UEFI boot: no Secure Boot databases".to_owned(),
        ),
        CertificateRollover::Unreadable => (
            State::Unknown,
            "the Secure Boot KEK and db could not be read, or are absent outside setup mode"
                .to_owned(),
        ),
    }
}

/// The firmware event log as `doctor` could read it, for `pcr7-binding`.
pub(crate) enum EventLogRead {
    /// The log, with PCR 7's SHA-256 value or why that could not be read.
    Bytes(Vec<u8>, Result<[u8; 32], String>),
    Absent,
    /// securityfs is not mounted, so a missing log says nothing.
    NoSecurityfs,
    NotRoot,
    Unreadable(String),
}

pub(crate) fn read_event_log() -> EventLogRead {
    use irlume_common::event_log::{
        pcr_value, securityfs_shown, EVENT_LOG, PCR7_SHA256, SECURITYFS,
    };
    match std::fs::read(EVENT_LOG) {
        Ok(bytes) => {
            let value = std::fs::read_to_string(PCR7_SHA256)
                .map_err(|e| format!("{PCR7_SHA256}: {e}"))
                .and_then(|text| {
                    pcr_value(&text).ok_or_else(|| format!("{PCR7_SHA256} holds no SHA-256 value"))
                });
            EventLogRead::Bytes(bytes, value)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if securityfs_shown(std::path::Path::new(SECURITYFS)) {
                EventLogRead::Absent
            } else {
                EventLogRead::NoSecurityfs
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => EventLogRead::NotRoot,
        Err(e) => EventLogRead::Unreadable(e.to_string()),
    }
}

/// Firmware-written text from the event log (a UEFI variable name) as
/// visible ASCII on one bounded line: anything else shows as `?`.
pub(crate) fn firmware_text(text: &str) -> String {
    const MAX: usize = 32;
    let mut out: String = text
        .chars()
        .take(MAX)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if text.chars().count() > MAX {
        out.push_str("...");
    }
    out
}

/// The `pcr7-binding` check with a typed [`crate::doctor_report::CheckReason`]
/// emitted only when the firmware event log returned `PermissionDenied` (`NotRoot`).
pub(crate) fn pcr7_binding_check_with_reason(
    read: &EventLogRead,
) -> (
    crate::doctor_report::State,
    String,
    Option<crate::doctor_report::CheckReason>,
) {
    let (state, detail) = pcr7_binding_check(read);
    let reason = matches!(read, EventLogRead::NotRoot)
        .then_some(crate::doctor_report::CheckReason::RequiresAdmin);
    (state, detail, reason)
}

/// The `pcr7-binding` check: what PCR 7 bound in this boot, from the
/// firmware's event log once it accounts for PCR 7's value, judged against
/// the PCR 7 measurements Microsoft's BitLocker guidance lists.
pub(crate) fn pcr7_binding_check(read: &EventLogRead) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_common::event_log::Untrusted;
    let (bytes, value) = match read {
        EventLogRead::Bytes(bytes, value) => (bytes, value),
        EventLogRead::Absent => {
            return (
                State::Info,
                "no firmware event log: the kernel exposes none for this TPM".to_owned(),
            )
        }
        EventLogRead::NoSecurityfs => {
            return (
                State::Unknown,
                "securityfs is not mounted at /sys/kernel/security (a container or a \
                 chroot), so the firmware event log could not be looked for"
                    .to_owned(),
            )
        }
        EventLogRead::NotRoot => {
            return (
                State::Unknown,
                "the firmware event log is readable by root only (`sudo irlume doctor`)".to_owned(),
            )
        }
        EventLogRead::Unreadable(e) => {
            return (
                State::Unknown,
                format!("the firmware event log could not be read: {e}"),
            )
        }
    };
    let value = match value {
        Ok(value) => value,
        Err(e) => {
            return (
                State::Unknown,
                format!(
                    "PCR 7's value, which the firmware event log must account for, could not \
                     be read: {e}"
                ),
            )
        }
    };
    let why = match irlume_common::event_log::verified_pcr7(bytes, value) {
        Ok(pcr7) => return pcr7_binding_verdict(&pcr7),
        Err(Untrusted::NotCryptoAgile) => "the firmware event log is not in the crypto-agile \
                                           format, or its Spec ID header is not one that \
                                           format allows"
            .to_owned(),
        Err(Untrusted::Incomplete) => "the firmware event log ends in an event that does not \
                                       parse (one that runs past the end, or does not carry \
                                       one digest for each algorithm the log declares), so \
                                       the events after it are unread"
            .to_owned(),
        Err(Untrusted::NoSha256) => "a PCR 7 event in the firmware event log carries no \
                                     SHA-256 digest, so the log cannot be checked against \
                                     PCR 7"
            .to_owned(),
        Err(Untrusted::Replay) => "the firmware event log does not account for the value \
                                   PCR 7 holds: replaying its SHA-256 digests gives another \
                                   value, so PCR 7 was extended with something the log does \
                                   not show"
            .to_owned(),
        Err(Untrusted::Payload(count)) => format!(
            "{count} PCR 7 event(s) in the firmware event log do not hash to their recorded \
             digest, so the log does not show what PCR 7 was extended with"
        ),
        Err(Untrusted::Malformed(count)) => format!(
            "{count} PCR 7 event(s) in the firmware event log do not have the form their type \
             requires (UEFI variable data for a configuration or authority event, a 4-byte \
             0 or all ones for a separator that records no error, 0 or 1 for SecureBoot), so \
             the log does not show what PCR 7 was extended with"
        ),
    };
    (State::Unknown, why)
}

/// The 2023 certificate that takes over signing from a 2011 Microsoft CA that
/// signs boot loaders (Microsoft's 2026 certificate rollover).
pub(crate) fn signing_ca_successor(name: &str) -> Option<&'static str> {
    match name {
        "Microsoft Corporation UEFI CA 2011" => Some("Microsoft UEFI CA 2023"),
        "Microsoft Windows Production PCA 2011" => Some("Windows UEFI CA 2023"),
        _ => None,
    }
}

/// The `pcr7-binding` verdict from what PCR 7 recorded, in a log already
/// shown to account for PCR 7's value.
pub(crate) fn pcr7_binding_verdict(
    pcr7: &irlume_common::event_log::Pcr7<'_>,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    const AFTER: &str = "Turn it back on in the firmware setup. That changes PCR 7, so set a \
                         recovery passphrase first (`irlume recovery setup`)";
    use irlume_common::event_log::SECURE_BOOT_CONFIGURATION;
    if pcr7.separator_errors > 0 {
        return (
            State::Warn,
            "the firmware recorded a measurement error in PCR 7 (a separator measured as 1, \
             not 0), so what it measured there may be incomplete and PCR 7 may not show \
             what booted"
                .to_owned(),
        );
    }
    if pcr7.actions.iter().any(|a| a == "UEFI Debug Mode") {
        return (
            State::Warn,
            "the firmware recorded UEFI debug mode in PCR 7. Debug mode can bypass \
                 Secure Boot, so PCR 7 does not show what booted, and BitLocker will not \
                 bind to it then. Turn debug mode off in the firmware setup. That changes \
                 PCR 7, so set a recovery passphrase first (`irlume recovery setup`)"
                .to_owned(),
        );
    }
    if pcr7.actions.iter().any(|a| a == "DMA Protection Disabled") {
        return (
            State::Warn,
            format!(
                "the firmware recorded in PCR 7 that pre-boot DMA protection is off: a \
                 device on a DMA-capable port can change memory before the system starts, \
                 which PCR 7 does not show. {AFTER}"
            ),
        );
    }
    if pcr7.secure_boot == Some(false) {
        return (
            State::Warn,
            "Secure Boot was measured as off (or its SecureBoot variable as absent), so \
             PCR 7 binds no signature check and a seal bound to it does not depend on \
             what boots"
                .to_owned(),
        );
    }
    // Microsoft's BitLocker guidance: SecureBoot, PK, KEK, db and dbx under
    // their UEFI GUIDs, in this order with nothing in between, then an
    // optional separator, then the authorities.
    let in_order = pcr7.configuration.len() >= SECURE_BOOT_CONFIGURATION.len()
        && pcr7
            .configuration
            .iter()
            .zip(SECURE_BOOT_CONFIGURATION)
            .all(|(setting, (name, guid))| setting.name == name && setting.guid == guid);
    if !in_order {
        let measured = if pcr7.configuration.is_empty() {
            "nothing".to_owned()
        } else {
            let mut names: Vec<String> = pcr7
                .configuration
                .iter()
                .take(8)
                .map(|setting| {
                    let name = firmware_text(&setting.name);
                    let known = SECURE_BOOT_CONFIGURATION
                        .iter()
                        .find(|(n, _)| *n == setting.name);
                    match known {
                        Some((_, guid)) if *guid != setting.guid => {
                            format!("{name} (under another vendor GUID)")
                        }
                        _ => name,
                    }
                })
                .collect();
            if pcr7.configuration.len() > 8 {
                names.push("...".to_owned());
            }
            names.join(", ")
        };
        return (
            State::Warn,
            format!(
                "the firmware measured the Secure Boot configuration into PCR 7 as \
                 {measured}, not SecureBoot, PK, KEK, db and dbx in that order, so PCR 7 \
                 may not bind the Secure Boot policy (BitLocker does not bind to PCR 7 over \
                 such a log)"
            ),
        );
    }
    if pcr7.leading_configuration < SECURE_BOOT_CONFIGURATION.len() {
        return (
            State::Warn,
            "the firmware measured other events into PCR 7 before or between SecureBoot, \
             PK, KEK, db and dbx, so PCR 7 may not bind the Secure Boot policy as \
             measured (BitLocker does not bind to PCR 7 over such a log)"
                .to_owned(),
        );
    }
    let empty: Vec<&str> = pcr7.configuration[..3]
        .iter()
        .filter(|setting| !setting.data)
        .map(|setting| setting.name.as_str())
        .collect();
    if !empty.is_empty() {
        return (
            State::Warn,
            format!(
                "the firmware measured {} into PCR 7 with no data, so PCR 7 does not bind \
                 who may change the Secure Boot databases (BitLocker counts that as \
                 missing)",
                empty.join(" and ")
            ),
        );
    }
    if pcr7.authorities.iter().any(|a| a.disables_validation()) {
        return (
            State::Warn,
            "shim measured MokSBState into PCR 7: its validation is disabled \
             (`mokutil --disable-validation`), so it loads images without checking them \
             and PCR 7 binds no boot chain past shim. `sudo mokutil --enable-validation` \
             turns it back on. That changes PCR 7, so set a recovery passphrase first \
             (`irlume recovery setup`)"
                .to_owned(),
        );
    }
    if !pcr7.authorities.iter().any(|a| a.verifies_images()) {
        let detail = if pcr7.authorities.is_empty() {
            "no authority was measured into PCR 7: nothing verified what booted, so a \
             seal bound to PCR 7 binds no boot chain"
                .to_owned()
        } else {
            let names: Vec<String> = pcr7
                .authorities
                .iter()
                .take(8)
                .map(|a| format!("`{}`", firmware_text(&a.variable)))
                .collect();
            format!(
                "PCR 7 records no authority that verified an image, only policy ({}): \
                 nothing verified what booted, so a seal bound to PCR 7 binds no boot chain",
                names.join(", ")
            )
        };
        return (State::Warn, detail);
    }
    if pcr7.extraneous > 0 {
        return (
            State::Warn,
            format!(
                "the firmware measured {} image or driver load(s) into PCR 7, which \
                 Microsoft's guidance calls extraneous there: PCR 7 then changes whenever \
                 those binaries do, and BitLocker does not bind to it over such a log",
                pcr7.extraneous
            ),
        );
    }
    if pcr7.other > 0 {
        let kinds: Vec<String> = pcr7
            .other_kinds
            .iter()
            .map(|kind| format!("{kind:#010x}"))
            .collect();
        return (
            State::Unknown,
            format!(
                "PCR 7 also holds {} event(s) of a type doctor does not read ({}), so what \
                 PCR 7 binds is not fully known",
                pcr7.other,
                kinds.join(", ")
            ),
        );
    }
    // Firmware decides how many authorities there are: name at most eight.
    const MAX_NAMES: usize = 8;
    let mut names: Vec<String> = Vec::new();
    let mut unnamed = 0usize;
    let mut successors: Vec<&str> = Vec::new();
    for authority in &pcr7.authorities {
        let name = match authority.variable.as_str() {
            "db" if authority.verifies_images() => {
                let microsoft = irlume_common::event_log::authority_certificate(authority)
                    .and_then(irlume_common::secureboot::microsoft_certificate);
                // A boot loader signed by the 2011 CA's 2023 replacement is
                // measured with that certificate instead, which moves PCR 7.
                if let Some(successor) = microsoft.and_then(signing_ca_successor) {
                    if !successors.contains(&successor) {
                        successors.push(successor);
                    }
                }
                microsoft.map_or_else(
                    || "a db entry that is not Microsoft's".to_owned(),
                    |name| format!("{name} (db)"),
                )
            }
            "MokListRT" if authority.verifies_images() => {
                "an entry of shim's MokList (its vendor's or an enrolled MOK)".to_owned()
            }
            "vendor_db" if authority.verifies_images() => {
                "an entry of shim's built-in vendor database".to_owned()
            }
            "Shim" if authority.verifies_images() => "shim's built-in certificate".to_owned(),
            "SbatLevel" if authority.guid == irlume_common::event_log::SHIM_LOCK => {
                "shim's SBAT revocation level".to_owned()
            }
            other => format!("an authority from `{}`", firmware_text(other)),
        };
        if names.contains(&name) {
            continue;
        }
        if names.len() < MAX_NAMES {
            names.push(name);
        } else {
            unnamed += 1;
        }
    }
    if unnamed > 0 {
        names.push(format!("{unnamed} more"));
    }
    let mut detail = format!(
        "PCR 7 binds Secure Boot on, its databases and the authorities that verified this \
         boot: {}",
        names.join("; ")
    );
    if !successors.is_empty() {
        detail.push_str(&format!(
            ". A boot loader signed by {} instead, as distributions ship after the 2011 \
             CAs' expiry, changes PCR 7: a seal bound to it then needs `irlume recovery \
             restore` or a re-enrollment, so keep a recovery passphrase set \
             (`irlume recovery setup`)",
            successors.join(" or ")
        ));
    }
    (State::Pass, detail)
}

/// The `shim-validation` check: whether shim verifies what it loads. shim
/// measures into PCR 7 the certificate that verified each image; with its
/// validation disabled it measures none, so PCR 7 binds no boot chain.
pub(crate) fn shim_validation_check(
    validation: irlume_common::secureboot::ShimValidation,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_common::secureboot::ShimValidation;
    match validation {
        ShimValidation::Enforcing => (
            State::Pass,
            "shim verifies the boot loader and kernel it loads".to_owned(),
        ),
        ShimValidation::Disabled => (
            State::Warn,
            "shim's Secure Boot validation is disabled (`mokutil --disable-validation`): \
             shim loads images without checking their signatures, so PCR 7 records that \
             setting but no boot chain, and a seal bound to PCR 7 does not depend on what \
             boots. Turn it back on with `sudo mokutil --enable-validation`, confirmed in \
             MokManager at the next boot. That changes PCR 7, so set a recovery passphrase \
             first (`irlume recovery setup`): face login then needs `irlume recovery \
             restore` or a re-enrollment, and the keyring secret reseals at the next \
             password login"
                .to_owned(),
        ),
        ShimValidation::SecureBootOff => (
            State::Info,
            "Secure Boot is not enforcing, so shim verifies nothing either way (see \
             secure-boot)"
                .to_owned(),
        ),
        ShimValidation::NotShim => (State::Info, "this boot did not go through shim".to_owned()),
        ShimValidation::NotUefi => (State::Info, "not a UEFI boot".to_owned()),
        ShimValidation::Unreadable => (
            State::Unknown,
            "the SecureBoot variable could not be read from efivarfs".to_owned(),
        ),
    }
}
