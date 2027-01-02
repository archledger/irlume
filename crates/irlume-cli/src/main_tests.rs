// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Unit tests for CLI dispatch, daemon client helpers, keyring commands, and doctor checks.

use super::*;
use irlume_common::backend::SELECTION_PATH;
use std::io::ErrorKind;
use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::path::Path;

#[test]
fn main_denies_third_party_telemetry_before_anything_else() {
    let source = include_str!("main.rs");
    let after = source
        .split("fn main() -> std::process::ExitCode {")
        .nth(1)
        .expect("fn main");
    let first = after
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("//"))
        .expect("a first statement");
    assert_eq!(
        first,
        "irlume_common::process::deny_third_party_telemetry();"
    );
}

fn selector_in(dir: &Path) -> std::path::PathBuf {
    dir.join(Path::new(SELECTION_PATH).file_name().unwrap())
}

fn selection(generation: u8) -> irlume_common::backend::Selection {
    irlume_common::backend::Selection {
        backend: irlume_common::backend::Backend::LiteRt,
        generation: [generation; 16],
    }
}

fn reported(
    active: Option<irlume_common::backend::Selection>,
) -> std::io::Result<(u32, irlume_common::backend_status::BackendStatus)> {
    use irlume_common::backend_status::{BackendReadiness, BackendStatus};
    let readiness = if active.is_some() {
        BackendReadiness::Ready
    } else {
        BackendReadiness::Starting
    };
    Ok((0, BackendStatus { active, readiness }))
}

#[test]
fn a_recovery_operation_binds_the_generation_the_daemon_confirms() {
    use super::recovery_generation;
    let selected = selection(7);
    assert_eq!(
        recovery_generation(Ok(selected), reported(Some(selected))).unwrap(),
        [7; 16]
    );
    // Another selection, none, a daemon that does not answer, or a record
    // that cannot be read: nothing is bound, so nothing reaches the daemon.
    assert!(recovery_generation(Ok(selected), reported(Some(selection(8)))).is_err());
    assert!(recovery_generation(Ok(selected), reported(None)).is_err());
    assert!(recovery_generation(
        Ok(selected),
        Err(std::io::Error::new(ErrorKind::NotFound, "no status socket"))
    )
    .is_err());
    assert!(recovery_generation(
        Err(irlume_common::backend::SelectionError::Untrusted),
        reported(Some(selected))
    )
    .is_err());
}

#[test]
fn only_the_two_recovery_operations_need_no_profile_choice() {
    use irlume_common::Request;
    let passphrase = irlume_common::SecretBytes::new(b"correct horse battery".to_vec());
    let alice = || "alice".to_owned();
    assert!(super::chooses_no_profile(&Request::RecoveryRestore {
        user: alice(),
        passphrase: passphrase.clone(),
    }));
    assert!(super::chooses_no_profile(&Request::RecoveryForget {
        user: alice()
    }));
    for binds in [
        Request::DeleteProfile {
            user: alice(),
            profile: "P".into(),
        },
        Request::RecoverySetup {
            user: alice(),
            passphrase,
        },
        Request::RenameProfile {
            user: alice(),
            profile: "P".into(),
            new_name: "Q".into(),
        },
    ] {
        assert!(!super::chooses_no_profile(&binds));
    }
}

#[test]
fn profile_backend_routing_without_receipt_accepts_absence_through_a_symlinked_directory() {
    let (root, _scratch) = crate::testenv::scratch("profile-routing-symlink");
    let target = root.join("config");
    std::fs::create_dir(&target).unwrap();
    let link = root.join("irlume");
    symlink(target, &link).unwrap();
    let path = selector_in(&link);
    assert!(profile_backend_record_absent_at(&path, Ok(false)));
    assert!(!profile_backend_record_absent_at(&path, Ok(true)));
}

#[test]
fn profile_backend_routing_without_receipt_accepts_absence_in_a_group_writable_directory() {
    let (root, _scratch) = crate::testenv::scratch("profile-routing-group-writable");
    let dir = root.join("irlume");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let path = selector_in(&dir);
    assert!(profile_backend_record_absent_at(&path, Ok(false)));
    assert!(!profile_backend_record_absent_at(&path, Ok(true)));
}

#[test]
fn profile_backend_routing_requires_known_receipt_absence_to_skip_the_trusted_walk() {
    let (root, _scratch) = crate::testenv::scratch("profile-routing-missing-parent");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o775)).unwrap();
    let path = selector_in(&root.join("irlume"));
    assert!(profile_backend_record_absent_at(&path, Ok(false)));
    assert!(!profile_backend_record_absent_at(&path, Ok(true)));
    assert!(!profile_backend_record_absent_at(
        &path,
        Err(std::io::Error::from_raw_os_error(libc::EACCES))
    ));
}

#[test]
fn profile_backend_routing_without_receipt_refuses_any_selector_entry_or_non_directory() {
    let (root, _scratch) = crate::testenv::scratch("profile-routing-entry");
    let path = selector_in(&root);
    std::fs::write(&path, "").unwrap();
    assert!(!profile_backend_record_absent_at(&path, Ok(false)));
    std::fs::remove_file(&path).unwrap();
    symlink("no-such-selector", &path).unwrap();
    assert!(!profile_backend_record_absent_at(&path, Ok(false)));

    let non_directory = root.join("not-a-directory");
    std::fs::write(&non_directory, "").unwrap();
    let path = selector_in(&non_directory);
    assert_eq!(
        std::fs::symlink_metadata(&path).unwrap_err().kind(),
        ErrorKind::NotADirectory
    );
    assert!(!profile_backend_record_absent_at(&path, Ok(false)));
}

#[test]
fn profile_backend_routing_without_receipt_refuses_a_non_searchable_directory() {
    let (root, _scratch) = crate::testenv::scratch("profile-routing-no-search");
    let dir = root.join("irlume");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o600)).unwrap();
    let path = selector_in(&dir);
    let error = std::fs::symlink_metadata(&path).unwrap_err();
    let absent = profile_backend_record_absent_at(&path, Ok(false));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    match error.kind() {
        ErrorKind::PermissionDenied => assert!(!absent),
        // A privileged caller may be able to prove absence here.
        ErrorKind::NotFound => assert!(absent),
        _ => panic!("unexpected selector lookup error: {error}"),
    }
}

/// #1069: the rows name exactly the cameras the packaged udev rule
/// covers; a hardened node the seat user's scan cannot open arrives as an
/// unreadable entry and must still get its row (Codex #1109 round 1).
#[test]
fn ir_node_access_rows_cover_classified_and_unreadable_nodes() {
    use crate::doctor_report::{Mode, Report, State};
    use irlume_camera::node_access::NodeAccess;
    let t480 = Some((0x5986, 0x1141));
    let human = Report::new(Mode::Human);
    // One device, both its nodes unreadable to the seat user: one row,
    // pass, naming both nodes.
    let rows = ir_node_access_rows(
        vec![
            (None, t480, NodeAccess::Hardened, "/dev/video0".into()),
            (None, t480, NodeAccess::Hardened, "/dev/video1".into()),
        ],
        &human,
    );
    let [(state, detail)] = rows.as_slice() else {
        panic!("one device gets one row, got {rows:?}")
    };
    assert_eq!(*state, State::Pass);
    assert!(
        detail.contains("5986:1141")
            && detail.contains("/dev/video0")
            && detail.contains("/dev/video1"),
        "{detail}"
    );
    // An RGB node of even an in-class device, a records-capable IR camera
    // (the ASUS) and a node whose USB identity was not read never row.
    assert!(ir_node_access_rows(
        vec![
            (
                Some(irlume_camera::Role::Rgb),
                t480,
                NodeAccess::Hardened,
                "/dev/video0".into()
            ),
            (
                Some(irlume_camera::Role::Ir),
                Some((0x3277, 0x0059)),
                NodeAccess::Shared("the seat tag is set".into()),
                "/dev/video2".into()
            ),
            (
                Some(irlume_camera::Role::Ir),
                None,
                NodeAccess::Shared("the seat tag is set".into()),
                "/dev/video3".into()
            ),
        ],
        &human,
    )
    .is_empty());
    // One shared node of the pair makes the device warn with the remedy.
    let rows = ir_node_access_rows(
        vec![
            (None, t480, NodeAccess::Hardened, "/dev/video0".into()),
            (
                None,
                t480,
                NodeAccess::Shared("owned by uid 1000".into()),
                "/dev/video1".into(),
            ),
        ],
        &human,
    );
    assert_eq!(rows[0].0, State::Warn);
    assert!(
        rows[0].1.contains("owned by uid 1000")
            && rows[0].1.contains("experimental split opt-in")
            && !rows[0].1.contains('\n'),
        "{}",
        rows[0].1
    );
    // Unreadable outranks hardened but never shared.
    let rows = ir_node_access_rows(
        vec![(None, t480, NodeAccess::Unreadable, "/dev/video0".into())],
        &human,
    );
    assert_eq!(rows[0].0, State::Unknown);
    assert!(rows[0].1.contains("/dev/video0"), "{}", rows[0].1);
}

/// `doctor --json` names the camera by its USB identity, never its nodes
/// (docs/reference/MACHINE-API.md, "Security and privacy"), in each state; the
/// human report names them for the same nodes.
#[test]
fn ir_node_access_rows_for_the_machine_report_name_the_camera_only() {
    use crate::doctor_report::{Mode, Report, State};
    use irlume_camera::node_access::NodeAccess;
    let t480 = Some((0x5986, 0x1141));
    let machine = Report::new(Mode::Collect);
    let human = Report::new(Mode::Human);
    for (access, state) in [
        (NodeAccess::Hardened, State::Pass),
        (NodeAccess::Shared("seat ACL".into()), State::Warn),
        (NodeAccess::Unreadable, State::Unknown),
    ] {
        let entries: Vec<NodeAccessFact> = vec![
            (None, t480, NodeAccess::Hardened, "/dev/video0".into()),
            (None, t480, access, "/dev/video1".into()),
        ];
        let rows = ir_node_access_rows(entries.clone(), &machine);
        let [(row_state, detail)] = rows.as_slice() else {
            panic!("one device gets one row, got {rows:?}")
        };
        assert_eq!(*row_state, state, "{detail}");
        assert!(
            detail.starts_with("5986:1141: ") && !detail.contains("/dev/"),
            "{detail}"
        );
        let rows = ir_node_access_rows(entries, &human);
        let [(row_state, detail)] = rows.as_slice() else {
            panic!("one device gets one row, got {rows:?}")
        };
        assert_eq!(*row_state, state, "{detail}");
        assert!(
            detail.starts_with("5986:1141 (/dev/video0, /dev/video1): "),
            "{detail}"
        );
    }
}

/// #1069: a shared node outranks an unreadable one, which outranks a
/// hardened one, so the one machine-level check reads the worst node.
#[test]
fn ir_node_access_worst_orders_warn_unknown_pass() {
    use crate::doctor_report::State;
    let row = |state| (state, String::new());
    assert_eq!(ir_node_access_worst(&[row(State::Pass)]), State::Pass);
    assert_eq!(
        ir_node_access_worst(&[row(State::Pass), row(State::Unknown)]),
        State::Unknown
    );
    assert_eq!(
        ir_node_access_worst(&[row(State::Unknown), row(State::Warn)]),
        State::Warn
    );
    assert_eq!(
        ir_node_access_worst(&[row(State::Warn), row(State::Pass)]),
        State::Warn
    );
}

/// Codex #1109 round 5: on a host where the packaged rule hardened the
/// no-records YUYV IR node, the seat user's scan cannot open it, and that
/// success must not fail the camera-nodes capability check.
#[test]
fn camera_nodes_count_a_deliberately_hardened_ir_node() {
    use crate::doctor_report::State;
    use irlume_camera::node_access::NodeAccess;
    // The hardened in-class unreadable node counts as IR capability.
    assert!(hardened_ir_node_present(
        Some(libc::EACCES),
        Some((0x5986, 0x1141)),
        NodeAccess::Hardened
    ));
    assert!(hardened_ir_node_present(
        Some(libc::EPERM),
        Some((0x5986, 0x1141)),
        NodeAccess::Hardened
    ));
    // A busy node is not hardening evidence, and neither are an off-table
    // identity, an identity sysfs could not read, or a node still shared.
    assert!(!hardened_ir_node_present(
        Some(libc::EBUSY),
        Some((0x5986, 0x1141)),
        NodeAccess::Hardened
    ));
    assert!(!hardened_ir_node_present(
        Some(libc::EACCES),
        Some((0x3277, 0x0059)),
        NodeAccess::Hardened
    ));
    assert!(!hardened_ir_node_present(
        Some(libc::EACCES),
        Some((0x5986, 0x1141)),
        NodeAccess::Shared("the seat tag is set".into())
    ));
    assert!(!hardened_ir_node_present(
        Some(libc::EACCES),
        None,
        NodeAccess::Hardened
    ));
    // The verdict mapping, including a hardened-only host passing.
    assert_eq!(camera_nodes_state(true, false, false), State::Pass);
    assert_eq!(camera_nodes_state(false, true, true), State::Pass);
    assert_eq!(camera_nodes_state(false, false, true), State::Pass);
    assert_eq!(camera_nodes_state(false, true, false), State::Fail);
    assert_eq!(camera_nodes_state(false, false, false), State::Warn);
}

#[test]
fn faillock_record_counting_matches_the_tally_format() {
    // Header only: a clean account answers with just the title + header.
    assert_eq!(
        count_faillock_records("archledger:\nWhen                Type  Source     Valid\n"),
        0
    );
    // The live 2026-09-17 incident's shape: three valid records.
    let incident = "archledger:\nWhen                Type  Source                                           Valid\n\
        2026-09-17 15:10:17 TTY   /dev/tty4                                            V\n\
        2026-09-17 15:10:40 TTY   /dev/tty4                                            V\n\
        2026-09-17 15:11:07 TTY   /dev/tty4                                            V\n";
    assert_eq!(count_faillock_records(incident), 3);
    // Only VALID records count; an invalidated row is not a lock.
    let mixed = "u:\nWhen Type Source Valid\n2026-09-17 15:10:17 TTY /dev/tty4 V\n2026-09-17 15:10:40 TTY /dev/tty4 R\n";
    assert_eq!(count_faillock_records(mixed), 1);
    assert_eq!(count_faillock_records(""), 0);
}

#[test]
fn tpm_firmware_wording_names_the_advisory_and_its_reach() {
    use crate::doctor_report::State;
    use irlume_core::tpm::{DerivedKey, StorageKeyCheck, TpmIdentity};
    let clean = Ok(StorageKeyCheck::Clean);
    let id = |manufacturer: &str, firmware| {
        Ok(TpmIdentity {
            manufacturer: manufacturer.into(),
            vendor: "LNL".into(),
            firmware,
        })
    };
    let (state, detail) = tpm_firmware_check(&id("INTC", (700, 20)), &clean);
    assert_eq!(
        (state, detail.as_str()),
        (State::Info, "INTC LNL, firmware 700.20")
    );
    let (state, detail) = tpm_firmware_check(&id("IFX", (7, 61)), &clean);
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("CVE-2017-15361") && detail.contains("storage key"),
        "{detail}"
    );
    let (state, detail) = tpm_firmware_check(&id("STM", (73, 8)), &clean);
    assert_eq!(state, State::Info, "TPM-FAIL is not on irlume's path");
    assert!(
        detail.contains("CVE-2019-16863") && detail.contains("does not use"),
        "{detail}"
    );
    // A key generated before a firmware update stays weak after it.
    let weak = |handle| {
        Ok(StorageKeyCheck::RocaFingerprint {
            handle,
            derived: Some(DerivedKey::Same),
        })
    };
    let (state, detail) = tpm_firmware_check(&id("IFX", (7, 85)), &weak(0x8101_0002));
    assert_eq!(state, State::Warn);
    assert!(
        detail.starts_with("IFX LNL, firmware 7.85: ")
            && detail.contains("ROCA fingerprint")
            && detail.contains("whatever the firmware"),
        "{detail}"
    );
    for needle in [
        "evict only irlume's key",
        "`sudo tpm2_evictcontrol -C o -c 0x81010002`",
        "IRLUME_TCTI",
        "Do not clear the whole TPM",
    ] {
        assert!(detail.contains(needle), "{needle}: {detail}");
    }
    // The advice names the handle irlumed read the key at, and the
    // warning stands when the TPM's identity could not be read.
    let (state, detail) = tpm_firmware_check(&Err("busy".into()), &weak(0x8100_0005));
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.starts_with("irlume's storage key carries the ROCA fingerprint")
            && detail.contains("`sudo tpm2_evictcontrol -C o -c 0x81000005`")
            && !detail.contains("0x81010002"),
        "{detail}"
    );
    // After a firmware update fixed the key generation, irlume's own key
    // is no longer the one the TPM derives: it is still the one to evict.
    let updated = Ok(StorageKeyCheck::RocaFingerprint {
        handle: 0x8101_0002,
        derived: Some(DerivedKey::Unaffected),
    });
    let (state, detail) = tpm_firmware_check(&id("IFX", (7, 85)), &updated);
    assert_eq!(state, State::Warn, "{detail}");
    for needle in [
        "ROCA fingerprint",
        "firmware update has fixed its key generation",
        "`tpm2_readpublic -c 0x81010002`",
        "`sudo tpm2_evictcontrol -C o -c 0x81010002`",
        "IRLUME_TCTI",
        "Do not clear the whole TPM",
    ] {
        assert!(detail.contains(needle), "{needle}: {detail}");
    }
    // A key with irlume's template that irlume did not derive, on
    // firmware that still generates affected keys, gets no eviction
    // command: another tool may rely on it.
    for derived in [Some(DerivedKey::Other), None] {
        let planted = Ok(StorageKeyCheck::RocaFingerprint {
            handle: 0x8101_0002,
            derived,
        });
        let (state, detail) = tpm_firmware_check(&id("IFX", (7, 85)), &planted);
        assert_eq!(state, State::Warn, "{detail}");
        assert!(
            detail.contains("ROCA fingerprint")
                && detail.contains("another tool may have placed it")
                && detail.contains("`tpm2_readpublic -c 0x81010002`")
                && detail.contains("IRLUME_TCTI with `-T`")
                && detail.contains("Do not clear the whole TPM")
                && !detail.contains("tpm2_evictcontrol"),
            "{derived:?}: {detail}"
        );
    }
    // A daemon from before the field answers without it.
    let old: StorageKeyCheck =
        serde_json::from_str(r#"{"RocaFingerprint":{"handle":2164326402}}"#).unwrap();
    assert_eq!(
        old,
        StorageKeyCheck::RocaFingerprint {
            handle: 0x8101_0002,
            derived: None
        }
    );
    let (state, detail) = tpm_firmware_check(&id("IFX", (7, 85)), &Ok(StorageKeyCheck::Absent));
    assert_eq!(state, State::Info, "{detail}");
    // A fixed Infineon whose key could not be checked is not shown as fine.
    let (state, detail) = tpm_firmware_check(&id("IFX", (7, 85)), &Err("ReadPublic failed".into()));
    assert_eq!(state, State::Unknown, "{detail}");
    assert!(detail.contains("ReadPublic failed"), "{detail}");
    // Elsewhere the key's state does not change the verdict.
    let (state, _) = tpm_firmware_check(&id("INTC", (700, 20)), &Err("busy".into()));
    assert_eq!(state, State::Info);
    let (state, detail) = tpm_firmware_check(
        &Err("irlumed: TPM readiness requires root (peer uid 1000)".into()),
        &Err(String::new()),
    );
    assert_eq!(state, State::Unknown);
    assert!(detail.contains("requires root"), "{detail}");
}

/// #1458: the `tpm` check agrees with irlumed, and claims a TPM is
/// reached only when irlumed read one. A device node passes as before,
/// without asking. With no node, irlumed's readiness report decides: an
/// identity read passes (through an explicit `IRLUME_TCTI` transport,
/// which the CLI cannot see); a TPM it could not read fails with the
/// reason; a report irlumed has no TPM for fails as before. When the
/// report cannot be had (root only, an older or absent irlumed), a
/// configured TPM in `RecoveryStatus` is unknown, not a pass, and none
/// fails as before.
#[test]
fn the_tpm_check_claims_a_tpm_only_when_irlumed_read_one() {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{TpmIdentity, NO_TPM_DEVICE};
    use irlume_common::{Request, Response};
    let report = |identity: Result<TpmIdentity, String>| -> std::io::Result<Response> {
        Ok(Response::TpmReadiness {
            identity,
            pcr_bank: Err("not read".into()),
            storage_key: Err("not read".into()),
            lockout: Err("not read".into()),
            da_exempt_key: Err("not read".into()),
            storage_keys: Err("not read".into()),
        })
    };
    let identity = TpmIdentity {
        manufacturer: "SW".into(),
        vendor: String::new(),
        firmware: (1, 0),
    };
    let status = |tpm_present: bool| {
        move |request: &Request| {
            assert!(
                matches!(request, Request::RecoveryStatus { user } if user == "alice"),
                "{request:?}"
            );
            Ok(Response::RecoveryStatus {
                encrypted: false,
                recovery_set: false,
                tpm_present,
                key_present: true,
            })
        }
    };
    let not_asked = |_: &Request| -> std::io::Result<Response> { panic!("asked irlumed") };
    let absent = || -> std::io::Result<Response> { Err(std::io::ErrorKind::NotFound.into()) };

    // A device node passes as before, without asking.
    assert_eq!(
        tpm_check(Some("/dev/tpmrm0"), "alice", &absent(), not_asked),
        (State::Pass, "[doctor] TPM 2.0: /dev/tpmrm0 ✓".to_owned())
    );
    // irlumed read the TPM, by whatever it is configured with.
    assert_eq!(
        tpm_check(None, "alice", &report(Ok(identity)), not_asked),
        (
            State::Pass,
            "[doctor] TPM 2.0: read by irlumed, with no device node here (irlumed \
             reaches it another way, an IRLUME_TCTI transport for example) ✓"
                .to_owned()
        )
    );
    // irlumed tried and could not read it.
    let reason = "tpm: the TPM could not be opened through the explicit transport \
                  IRLUME_TCTI: response code not recognized";
    let (state, line) = tpm_check(None, "alice", &report(Err(reason.into())), not_asked);
    assert_eq!(state, State::Fail, "{line}");
    assert_eq!(
        line,
        format!(
            "[doctor] TPM 2.0: no device node here, and irlumed could not read its \
             TPM ({reason}) ✗; required for sealing"
        )
    );
    // irlumed's own reason may name the transport; the doctor's words
    // never claim one (#1481 review): with no device node here, irlumed
    // may reach its TPM through IRLUME_TCTI or its own device node.
    let own_words = line.replace(reason, "");
    for claim in [
        "through IRLUME_TCTI",
        "explicit transport",
        "IRLUME_TCTI is set",
    ] {
        assert!(!own_words.contains(claim), "{own_words}");
    }
    // irlumed has no TPM configured at all.
    assert_eq!(
        tpm_check(None, "alice", &report(Err(NO_TPM_DEVICE.into())), not_asked),
        (State::Fail, TPM_NONE_LINE.to_owned())
    );
    // The report cannot be had: a configured TPM is not verified.
    let unverified = "[doctor] TPM 2.0: irlumed has a TPM configured (an IRLUME_TCTI \
                      transport, for example), with no device node here; this check \
                      could not verify it (root can)";
    for line in [TPM_READ_BY_IRLUMED_LINE, unverified] {
        for claim in [
            "through IRLUME_TCTI",
            "explicit transport",
            "IRLUME_TCTI is set",
        ] {
            assert!(!line.contains(claim), "{line}");
        }
        assert!(line.contains("for example"), "{line}");
    }
    for readiness in [
        Ok(Response::Error(
            "TPM readiness requires root (peer uid 1000)".into(),
        )),
        Ok(Response::Error("bad request".into())),
    ] {
        assert_eq!(
            tpm_check(None, "alice", &readiness, status(true)),
            (State::Unknown, unverified.to_owned())
        );
        assert_eq!(
            tpm_check(None, "alice", &readiness, status(false)),
            (State::Fail, TPM_NONE_LINE.to_owned())
        );
    }
    // irlumed is absent: distinct unanswered failure line, never "TPM 2.0: none" (DIAG-BUG-021).
    let (state, line, detail, reason) = tpm_check_report(None, "alice", &absent(), |_| absent());
    assert_eq!(state, State::Fail);
    assert!(!line.starts_with("[doctor] TPM 2.0: none"), "{line}");
    assert!(
        line.contains("irlumed gave no TPM answer (irlumed is not running)"),
        "{line}"
    );
    assert!(line.contains("is not ruled out"), "{line}");
    let detail = detail.expect("unanswered must carry sanitized machine detail");
    assert!(detail.contains("not ruled out"), "{detail}");
    assert!(!detail.contains("alice"), "{detail}");
    assert_eq!(reason, None);
}

/// No reply ever leads the CLI to the TPM: each way of getting none is
/// unknown with its reason, and a report passes through unchanged.
#[test]
fn tpm_readiness_comes_only_from_irlumed() {
    use irlume_common::tpm_readiness::{PcrBankReadiness, StorageKeyCheck};
    use irlume_common::{Request, Response};
    let reason = |reply: std::io::Result<Response>| {
        let report = tpm_readiness(|request| {
            assert!(matches!(request, Request::TpmReadiness));
            reply
        });
        assert_eq!(
            report.identity.as_ref().err(),
            report.pcr_bank.as_ref().err()
        );
        report.identity.unwrap_err()
    };
    assert!(reason(Ok(Response::Error("bad request".into()))).contains("predates"));
    assert!(reason(Err(std::io::ErrorKind::NotFound.into())).contains("not running"));
    assert!(reason(Err(std::io::ErrorKind::TimedOut.into())).contains("could not be read"));
    assert!(reason(Ok(Response::Error(
        "TPM readiness requires root (peer uid 1000)".into()
    )))
    .contains("requires root"));
    assert!(reason(Ok(Response::Pong)).contains("unexpected"));
    let lockout =
        irlume_common::tpm_readiness::TpmLockout::from_properties(0x4, 1, 32, 7200, 86400, false);
    let report = tpm_readiness(|_| {
        Ok(Response::TpmReadiness {
            identity: Err("busy".into()),
            pcr_bank: Ok(PcrBankReadiness::Ready(vec![7])),
            storage_key: Ok(StorageKeyCheck::Clean),
            lockout: Ok(lockout),
            da_exempt_key: Ok(irlume_common::tpm_readiness::DaExemptKey {
                handle: Some(0x8101_0003),
                ..Default::default()
            }),
            storage_keys: Ok(Vec::new()),
        })
    });
    assert_eq!(report.pcr_bank, Ok(PcrBankReadiness::Ready(vec![7])));
    assert_eq!(report.storage_key, Ok(StorageKeyCheck::Clean));
    assert_eq!(report.lockout, Ok(lockout));
    assert_eq!(report.identity.unwrap_err(), "busy");
    let unreachable = tpm_readiness(|_| Err(std::io::ErrorKind::NotFound.into()));
    assert!(unreachable.lockout.unwrap_err().contains("not running"));
    assert!(unreachable
        .da_exempt_key
        .unwrap_err()
        .contains("not running"));
}

/// ADR-0034 §4: a lockout is a warning whichever key irlume seals under,
/// worded for whether it blocks irlume; no lockout authorization is info;
/// otherwise pass; a lockout state not read is unknown.
#[test]
fn tpm_lockout_warns_in_lockout_and_says_whom_it_blocks() {
    use crate::doctor_report::State;
    use irlume_core::tpm::TpmLockout;
    let persisted = Ok(irlume_common::tpm_readiness::DaExemptKey::default());
    let state = |permanent, failed, no_da| {
        tpm_lockout_check(
            &Ok(TpmLockout::from_properties(
                permanent, failed, 32, 7200, 86400, no_da,
            )),
            &persisted,
        )
    };
    let (reading, detail) = state(0x204, 32, false);
    assert_eq!(reading, State::Warn);
    assert!(detail.contains("use the password"), "{detail}");
    assert!(detail.contains("encrypted enrollment"), "{detail}");
    assert!(detail.contains("--auth=file:-"), "{detail}");
    assert!(detail.contains("IRLUME_TCTI with `-T`"), "{detail}");
    assert!(detail.contains("within 7200 s"), "{detail}");
    assert!(detail.contains("another try for 86400 s"), "{detail}");
    assert!(detail.contains("keep the machine running"), "{detail}");
    assert!(detail.contains("destroys every key"), "{detail}");
    let (_, detail) = tpm_lockout_check(
        &Ok(TpmLockout::from_properties(0x204, 32, 32, 7200, 0, false)),
        &persisted,
    );
    assert!(detail.contains("until the next restart"), "{detail}");
    let (reading, detail) = state(0x204, 32, true);
    assert_eq!(reading, State::Warn);
    assert!(detail.contains("irlume is not affected"), "{detail}");
    let (reading, detail) = state(0x200, 32, false);
    assert_eq!(reading, State::Warn);
    assert!(detail.contains("no lockout authorization"), "{detail}");
    assert!(detail.contains("IRLUME_TCTI with `-T`"), "{detail}");
    assert!(!detail.contains("--auth"), "{detail}");
    let (reading, detail) = state(0x0, 3, false);
    assert_eq!(reading, State::Info);
    assert!(detail.contains("any process"), "{detail}");
    let (reading, detail) = state(0x4, 3, false);
    assert_eq!(reading, State::Pass);
    assert!(detail.contains("3 of 32 failures"), "{detail}");
    let (reading, detail) = tpm_lockout_check(&Err("irlumed is not running".into()), &persisted);
    assert_eq!(reading, State::Unknown);
    assert!(detail.contains("not running"), "{detail}");
}

/// ADR-0034 §4 and #1083: not in lockout, a refused persist of the
/// DA-exempt key is a warning that names the refusal and when irlumed
/// tries again; in lockout the lockout warning comes first; an older
/// daemon's missing part changes nothing.
#[test]
fn tpm_lockout_warns_when_the_da_exempt_key_could_not_be_persisted() {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{DaExemptKey, KeyRefusal, RefusalReason};
    use irlume_core::tpm::TpmLockout;
    let refused = |reason| {
        Ok(DaExemptKey {
            refused: Some(KeyRefusal {
                reason,
                detail: "the TPM's words".into(),
            }),
            ..Default::default()
        })
    };
    let calm = Ok(TpmLockout::from_properties(0x4, 0, 32, 7200, 86400, false));
    let (reading, detail) = tpm_lockout_check(&calm, &refused(RefusalReason::NoSpace));
    assert_eq!(reading, State::Warn);
    assert!(detail.contains("no room"), "{detail}");
    assert!(detail.contains("the TPM's words"), "{detail}");
    assert!(detail.contains("next TPM lockout"), "{detail}");
    assert!(
        detail.contains("next start once the TPM reports room"),
        "{detail}"
    );
    let (_, detail) = tpm_lockout_check(&calm, &refused(RefusalReason::OwnerAuthorization));
    assert!(detail.contains("owner authorization is set"), "{detail}");
    assert!(detail.contains("later boot"), "{detail}");
    assert!(!detail.contains("reports room"), "{detail}");
    let (_, detail) = tpm_lockout_check(&calm, &refused(RefusalReason::HandleOverride));
    assert!(
        detail.contains("next start once IRLUME_SRK_HANDLE is unset"),
        "{detail}"
    );
    let (_, detail) = tpm_lockout_check(&calm, &refused(RefusalReason::Unknown));
    assert!(detail.contains("refused it"), "{detail}");
    let locked = Ok(TpmLockout::from_properties(
        0x204, 32, 32, 7200, 86400, false,
    ));
    let (reading, detail) = tpm_lockout_check(&locked, &refused(RefusalReason::NoSpace));
    assert_eq!(reading, State::Warn);
    assert!(detail.contains("dictionary-attack lockout"), "{detail}");
    let older = Err(irlume_common::tpm_readiness::DA_EXEMPT_KEY_NOT_REPORTED.to_owned());
    let (reading, _) = tpm_lockout_check(&calm, &older);
    assert_eq!(reading, State::Pass, "an older irlumed changes nothing");
    let failed = Err("/var/lib/irlume/keyring: permission denied".to_owned());
    let (reading, detail) = tpm_lockout_check(&calm, &failed);
    assert_eq!(
        reading,
        State::Unknown,
        "a current irlumed's failure is surfaced"
    );
    assert!(detail.contains("could not report"), "{detail}");
    assert!(detail.contains("permission denied"), "{detail}");
    let (_, detail) = tpm_lockout_check(&calm, &refused(RefusalReason::Unknown));
    assert!(detail.contains("does not know the reason"), "{detail}");
    assert!(!detail.contains("later boot"), "{detail}");
    let unread: Result<TpmLockout, String> = Err("the TPM did not answer".into());
    let (reading, detail) = tpm_lockout_check(&unread, &refused(RefusalReason::NoSpace));
    assert_eq!(reading, State::Warn, "a recorded refusal stays actionable");
    assert!(detail.contains("lockout state not read"), "{detail}");
    assert!(detail.contains("no room"), "{detail}");
    let (reading, _) = tpm_lockout_check(&unread, &Ok(DaExemptKey::default()));
    assert_eq!(reading, State::Unknown);
    let hostile = Ok(DaExemptKey {
        refused: Some(KeyRefusal {
            reason: RefusalReason::Other,
            detail: "\u{1b}]0;title\u{7}\nnext line".into(),
        }),
        ..Default::default()
    });
    let (_, detail) = tpm_lockout_check(&calm, &hostile);
    assert!(!detail.chars().any(char::is_control), "{detail:?}");
}

/// ADR-0034, Phase 3 amendment (#1073 item 2): doctor's `tpm-firmware`
/// reads irlumed's per-key report. A weak DA-exempt key says why it is
/// not replaced yet (the firmware, a refused replacement) or that the
/// next start replaces it; a superseded key still persisted names the
/// envelopes still under it, and only once none has named it since a
/// start in an earlier boot is the manual command offered. A reply
/// without the list reads as before, and the original key's part stands.
#[test]
fn tpm_firmware_reports_every_weak_storage_key_by_role() {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{
        DaExemptKey, DerivedKey, EnvelopeKind, KeyRefusal, OriginalKeyEnvelope,
        OriginalKeyEnvelopes, RefusalReason, StorageKeyCheck, StorageKeyEntry, StorageKeyRole,
        STORAGE_KEYS_NOT_REPORTED,
    };
    let id = |manufacturer: &str, firmware: (u16, u16)| {
        Ok(irlume_core::tpm::TpmIdentity {
            manufacturer: manufacturer.into(),
            vendor: String::new(),
            firmware,
        })
    };
    let identity = id("INTC", (700, 20));
    let clean = Ok(StorageKeyCheck::Clean);
    let weak = |handle, derived| StorageKeyCheck::RocaFingerprint { handle, derived };
    let entry = |role, handle: u32, check, total: u32, unused_across_boots| StorageKeyEntry {
        role,
        handle,
        name: "000b11".into(),
        check,
        envelopes: Some(OriginalKeyEnvelopes {
            named: (0..total.min(1))
                .map(|_| OriginalKeyEnvelope {
                    user: "alice".into(),
                    kind: EnvelopeKind::TemplateKey,
                })
                .collect(),
            total,
        }),
        unused_across_boots,
    };
    let key = |derivation_weak, replacement_refused| {
        Ok(DaExemptKey {
            handle: Some(0x8101_0003),
            derivation_weak,
            replacement_refused,
            any_envelope: true,
            ..Default::default()
        })
    };
    let report = |entries: Vec<StorageKeyEntry>, da_exempt_key| {
        tpm_firmware_report(&identity, &clean, &Ok(entries), &da_exempt_key)
    };

    // Nothing weak: the original key's reading stands as it was.
    let (state, detail) = report(
        vec![entry(
            StorageKeyRole::DaExempt,
            0x8101_0003,
            StorageKeyCheck::Clean,
            0,
            false,
        )],
        key(false, None),
    );
    assert_eq!(
        (state, detail.clone()),
        tpm_firmware_check(&identity, &clean)
    );
    let older = tpm_firmware_report(
        &identity,
        &clean,
        &Err(STORAGE_KEYS_NOT_REPORTED.into()),
        &key(false, None),
    );
    assert_eq!(older, tpm_firmware_check(&identity, &clean));
    // A current irlumed that could not check them does not read as clean.
    let (state, detail) = tpm_firmware_report(
        &identity,
        &clean,
        &Err("the keyring store could not be read\nforged".into()),
        &key(false, None),
    );
    assert_eq!(state, State::Unknown);
    assert!(
        detail.contains("could not check") && !detail.contains('\n'),
        "{detail}"
    );

    let da_exempt = |derived| {
        entry(
            StorageKeyRole::DaExempt,
            0x8101_0003,
            weak(0x8101_0003, derived),
            1,
            false,
        )
    };
    let (state, detail) = report(vec![da_exempt(Some(DerivedKey::Same))], key(true, None));
    assert_eq!(state, State::Warn);
    assert!(detail.contains("update the TPM firmware"), "{detail}");
    let (_, detail) = report(
        vec![da_exempt(Some(DerivedKey::Unaffected))],
        key(false, None),
    );
    assert!(detail.contains("replaces it at its next start"), "{detail}");
    let (state, detail) = report(vec![da_exempt(None)], key(false, None));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("next start derives its template again"),
        "{detail}"
    );
    // Without the DA-exempt part of the reply, nothing says whether a
    // start replaces it: no promise either way.
    let (state, detail) = report(vec![da_exempt(None)], Err("the record lock".into()));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("is unknown")
            && detail.contains("the record lock")
            && !detail.contains("next start"),
        "{detail}"
    );
    // A weak original key the record names at another handle is
    // reported; the one at the configured handle is the original-key
    // reading, not repeated.
    let original_at = |handle| {
        entry(
            StorageKeyRole::Original,
            handle,
            weak(handle, None),
            0,
            false,
        )
    };
    let (state, detail) = report(vec![original_at(0x8101_0002)], key(false, None));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("0x81010002") && detail.contains("no longer names"),
        "{detail}"
    );
    let weak_here = Ok(StorageKeyCheck::RocaFingerprint {
        handle: 0x8101_0002,
        derived: None,
    });
    let (_, detail) = tpm_firmware_report(
        &identity,
        &weak_here,
        &Ok(vec![original_at(0x8101_0002)]),
        &key(false, None),
    );
    assert!(!detail.contains("no longer names"), "{detail}");
    // With no envelope stored, irlumed's start leaves the key: no
    // promise of a replacement at the next start.
    let empty = |derivation_weak| {
        Ok(DaExemptKey {
            handle: Some(0x8101_0003),
            derivation_weak,
            ..Default::default()
        })
    };
    for derivation_weak in [false, true] {
        let (state, detail) = report(vec![da_exempt(None)], empty(derivation_weak));
        assert_eq!(state, State::Warn);
        assert!(
            detail.contains("No envelope is stored yet")
                && !detail.contains("replaces it at its next start")
                && detail.contains("update") == derivation_weak,
            "{detail}"
        );
    }
    let refused = KeyRefusal {
        reason: RefusalReason::NoSpace,
        detail: "insufficient space\nforged".into(),
    };
    let (state, detail) = report(
        vec![da_exempt(Some(DerivedKey::Unaffected))],
        key(false, Some(refused)),
    );
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("could not persist its replacement"),
        "{detail}"
    );
    assert!(!detail.contains('\n'), "{detail}");

    let superseded = |total, across| {
        entry(
            StorageKeyRole::Superseded,
            0x8101_0004,
            weak(0x8101_0004, None),
            total,
            across,
        )
    };
    // A role a newer irlumed added: a weak key warns, with no command.
    let unknown = |check| entry(StorageKeyRole::Unknown, 0x8101_0006, check, 0, true);
    let (state, detail) = report(vec![unknown(weak(0x8101_0006, None))], key(false, None));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("role this irlume does not know") && !detail.contains("evictcontrol"),
        "{detail}"
    );
    let (state, detail) = report(vec![unknown(StorageKeyCheck::Clean)], key(false, None));
    assert_eq!(
        (state, detail),
        tpm_firmware_check(&identity, &clean),
        "a clean key in an unknown role adds nothing"
    );
    const EVICT: &str = "sudo tpm2_evictcontrol -C o -c 0x81010004";
    let (state, detail) = report(vec![superseded(1, false)], key(false, None));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("alice's template key") && !detail.contains(EVICT),
        "{detail}"
    );
    let (_, detail) = report(vec![superseded(0, false)], key(false, None));
    assert!(detail.contains("once a start in a later boot") && !detail.contains(EVICT));
    let (state, detail) = report(vec![superseded(0, true)], key(false, None));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains(EVICT) && detail.contains("tpm2_readpublic -c 0x81010004"),
        "{detail}"
    );
    // A superseded key that is gone, and a clean one still persisted.
    let (_, detail) = report(
        vec![entry(
            StorageKeyRole::Superseded,
            0x8101_0004,
            StorageKeyCheck::Absent,
            0,
            true,
        )],
        key(false, None),
    );
    assert_eq!(detail, tpm_firmware_check(&identity, &clean).1);
    let (state, _) = report(
        vec![entry(
            StorageKeyRole::Superseded,
            0x8101_0004,
            StorageKeyCheck::Clean,
            1,
            false,
        )],
        key(false, None),
    );
    assert_eq!(state, State::Info);
    // A weak original key keeps its warning, with the others after it.
    let roca = Ok(weak(0x8101_0002, Some(DerivedKey::Same)));
    let (state, detail) = tpm_firmware_report(
        &identity,
        &roca,
        &Ok(vec![superseded(1, false)]),
        &key(false, None),
    );
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("0x81010002") && detail.contains("0x81010004"),
        "{detail}"
    );
}

/// ADR-0034, Phase 3 amendment: doctor's `tpm-storage-keys` names a key
/// waiting to be retired with its handle, its TPM name and what it waits
/// for. A key today's derivation does not give gets the manual command
/// and its warning only once no envelope is under it; a failed
/// retirement never gets it. A daemon that predates the report, or
/// whose report could not be read, leaves it unknown, and what the
/// record supplied is cleaned again.
#[test]
fn tpm_storage_keys_says_what_the_original_keys_retirement_waits_for() {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{
        DaExemptKey, EnvelopeKind, OriginalKey, OriginalKeyEnvelope, OriginalKeyEnvelopes,
        RetirementWait, DA_EXEMPT_KEY_NOT_REPORTED,
    };
    let report = |original_key: Option<OriginalKey>, envelopes: Vec<OriginalKeyEnvelope>| {
        let total = u32::try_from(envelopes.len()).unwrap();
        Ok(DaExemptKey {
            original_key,
            on_original_key: Some(OriginalKeyEnvelopes {
                named: envelopes,
                total,
            }),
            ..Default::default()
        })
    };
    let waiting = |wait| {
        Some(OriginalKey::Waiting {
            handle: 0x8101_0002,
            name: "000bab".into(),
            wait,
        })
    };
    let alice = OriginalKeyEnvelope {
        user: "alice".into(),
        kind: EnvelopeKind::TemplateKey,
    };
    let check = |key| tpm_storage_keys_check(&key);
    const EVICT: &str = "tpm2_evictcontrol";

    let (state, detail) = check(Err(DA_EXEMPT_KEY_NOT_REPORTED.to_owned()));
    assert_eq!(state, State::Unknown, "{detail}");
    let (state, detail) = check(report(None, vec![]));
    assert_eq!(
        state,
        State::Unknown,
        "an irlumed without the report: {detail}"
    );
    let (state, detail) = check(Err("the store could not be read".into()));
    assert!(
        state == State::Unknown && detail.contains("could not report"),
        "{detail}"
    );
    let (state, _) = check(report(Some(OriginalKey::NotRecorded), vec![]));
    assert_eq!(state, State::Info);
    let (state, detail) = check(report(
        Some(OriginalKey::Retired {
            handle: 0x8101_0002,
        }),
        vec![],
    ));
    assert!(
        state == State::Pass && detail.contains("0x81010002"),
        "{detail}"
    );

    for (wait, envelopes, want, words) in [
        (
            RetirementWait::Envelopes,
            vec![alice.clone()],
            State::Info,
            "alice's template key",
        ),
        (
            RetirementWait::Count,
            vec![],
            State::Info,
            "next start counts",
        ),
        (
            RetirementWait::LaterBoot,
            vec![],
            State::Info,
            "first start in a later boot",
        ),
        (
            RetirementWait::NextStart,
            vec![],
            State::Info,
            "retires it at its next start",
        ),
        (
            RetirementWait::DaExemptKey,
            vec![],
            State::Warn,
            "DA-exempt storage key",
        ),
        (RetirementWait::Unchecked, vec![], State::Info, "checks it"),
        (
            RetirementWait::HandleChanged {
                configured: Some(0x8101_0010),
            },
            vec![],
            State::Info,
            "Set IRLUME_SRK_HANDLE back to 0x81010002",
        ),
        (
            RetirementWait::HandleChanged { configured: None },
            vec![],
            State::Info,
            "a value irlumed refuses",
        ),
        (
            RetirementWait::NotReproduced { in_use: true },
            vec![alice.clone()],
            State::Info,
            "envelopes are still under it",
        ),
        (
            RetirementWait::NotReproduced { in_use: false },
            vec![alice.clone()],
            State::Info,
            "alice's template key",
        ),
        (
            RetirementWait::NotReproduced { in_use: true },
            vec![],
            State::Info,
            "an envelope irlumed cannot read",
        ),
    ] {
        let (state, detail) = check(report(waiting(wait.clone()), envelopes));
        assert_eq!(state, want, "{wait:?}: {detail}");
        assert!(detail.contains(words), "{wait:?}: {detail}");
        assert!(
            detail.contains("0x81010002") && detail.contains("000bab"),
            "{detail}"
        );
        assert!(
            !detail.contains(EVICT),
            "{wait:?} offers no eviction: {detail}"
        );
    }
    let (state, detail) = check(Ok(DaExemptKey {
        handle: Some(0x8101_0003),
        original_key: waiting(RetirementWait::NextStart),
        on_original_key: Some(OriginalKeyEnvelopes {
            named: vec![],
            total: 0,
        }),
        da_exempt_auth_checked: Some(false),
        ..Default::default()
    }));
    assert_eq!(state, State::Info, "{detail}");
    assert!(
        detail.contains("if the DA-exempt storage key accepts sealing authorization")
            && detail.contains("not checked by this read-only poll")
            && !detail.contains(EVICT),
        "{detail}"
    );
    let (state, detail) = check(report(
        waiting(RetirementWait::UnsettledMoves {
            envelopes: vec![OriginalKeyEnvelope {
                user: "bob\u{1b}[2J".into(),
                kind: EnvelopeKind::KeyringSecret,
            }],
            total: 1,
        }),
        vec![],
    ));
    assert_eq!(state, State::Info);
    assert!(detail.contains("keyring secret") && !detail.chars().any(char::is_control));
    // More moves than irlumed names: the total stands.
    let many: Vec<OriginalKeyEnvelope> = (0..32)
        .map(|n| OriginalKeyEnvelope {
            user: format!("user{n:02}"),
            kind: EnvelopeKind::KeyringSecret,
        })
        .collect();
    let (_, detail) = check(report(
        waiting(RetirementWait::UnsettledMoves {
            envelopes: many,
            total: 40,
        }),
        vec![],
    ));
    assert!(detail.contains("and 28 more"), "{detail}");
    let (_, detail) = check(report(
        waiting(RetirementWait::UnsettledMoves {
            envelopes: vec![],
            total: 3,
        }),
        vec![],
    ));
    assert!(detail.contains("3 envelopes under names"), "{detail}");

    let (state, detail) = check(report(
        waiting(RetirementWait::NotReproduced { in_use: false }),
        vec![],
    ));
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("`sudo tpm2_evictcontrol -C o -c 0x81010002`")
            && detail.contains("tpm2_readpublic -c 0x81010002")
            && detail.contains("Do not clear the whole TPM"),
        "the manual path, with its warning: {detail}"
    );
    for in_this_boot in [true, false] {
        let (state, detail) = check(report(
            waiting(RetirementWait::Failed {
                detail: "TPM_RC_BAD_AUTH\nforged".into(),
                in_this_boot,
            }),
            vec![],
        ));
        assert_eq!(state, State::Warn);
        assert!(detail.contains("TPM_RC_BAD_AUTH") && !detail.contains('\n'));
        assert!(
            !detail.contains(EVICT),
            "a failed proof offers no eviction: {detail}"
        );
        let when = if in_this_boot {
            "first start in a later boot"
        } else {
            "at its next start"
        };
        assert!(detail.contains(when), "{detail}");
    }
    let (_, detail) = check(report(
        Some(OriginalKey::Waiting {
            handle: 0x8101_0002,
            name: "\u{1b}]0;title\u{7}zz".into(),
            wait: RetirementWait::Count,
        }),
        vec![],
    ));
    assert!(!detail.chars().any(char::is_control), "{detail:?}");
    assert!(!detail.contains("title"), "only hex is shown: {detail}");
    let (state, _) = check(report(Some(OriginalKey::Unknown), vec![]));
    assert_eq!(state, State::Unknown);
    let (state, _) = check(report(waiting(RetirementWait::Unknown), vec![]));
    assert_eq!(state, State::Unknown);
}

/// ADR-0034 §4: in lockout, doctor names each account and envelope kind
/// still on the original key and what the lockout blocks for it, and the
/// refused-persist warning names what stays there. Names are cleaned,
/// capped and counted; an empty or missing list keeps the general
/// wording.
#[test]
fn tpm_lockout_names_the_envelopes_still_on_the_original_key() {
    use crate::doctor_report::State;
    use irlume_common::tpm_readiness::{
        DaExemptKey, EnvelopeKind, KeyRefusal, OriginalKeyEnvelope, OriginalKeyEnvelopes,
        RefusalReason,
    };
    use irlume_core::tpm::TpmLockout;
    let envelope = |user: &str, kind| OriginalKeyEnvelope {
        user: user.into(),
        kind,
    };
    let listed = |named: Vec<OriginalKeyEnvelope>, total, refused| {
        Ok(DaExemptKey {
            refused,
            on_original_key: Some(OriginalKeyEnvelopes { named, total }),
            ..Default::default()
        })
    };
    let locked = Ok(TpmLockout::from_properties(
        0x204, 32, 32, 7200, 86400, false,
    ));
    let two = listed(
        vec![
            envelope("alice", EnvelopeKind::TemplateKey),
            envelope("bob", EnvelopeKind::KeyringSecret),
        ],
        2,
        None,
    );
    let (reading, detail) = tpm_lockout_check(&locked, &two);
    assert_eq!(reading, State::Warn);
    assert!(
        detail.contains(
            "alice's template key (face login); bob's keyring secret (credential release \
             after a face or fingerprint login)"
        ),
        "{detail}"
    );
    assert!(
        detail.contains("DA-exempt storage key are not affected"),
        "{detail}"
    );
    assert!(!detail.contains("not every irlume envelope"), "{detail}");

    let hostile = listed(
        vec![envelope("eve\u{1b}[2J\nx", EnvelopeKind::Unknown)],
        40,
        None,
    );
    let (_, detail) = tpm_lockout_check(&locked, &hostile);
    assert!(!detail.chars().any(char::is_control), "{detail:?}");
    assert!(detail.contains("'s envelope; and 39 more"), "{detail}");
    let unnamed = listed(Vec::new(), 3, None);
    let (_, detail) = tpm_lockout_check(&locked, &unnamed);
    assert!(
        detail.contains("3 envelopes under names irlumed does not show"),
        "{detail}"
    );
    let many = listed(
        (0..20)
            .map(|n| envelope(&format!("user{n:02}"), EnvelopeKind::TemplateKey))
            .collect(),
        20,
        None,
    );
    let (_, detail) = tpm_lockout_check(&locked, &many);
    assert!(detail.contains("user11's template key"), "{detail}");
    assert!(!detail.contains("user12"), "{detail}");
    assert!(detail.contains("and 8 more"), "{detail}");
    for general in [listed(Vec::new(), 0, None), Ok(DaExemptKey::default())] {
        let (_, detail) = tpm_lockout_check(&locked, &general);
        assert!(detail.contains("not every irlume envelope"), "{detail}");
    }

    let calm = Ok(TpmLockout::from_properties(0x4, 0, 32, 7200, 86400, false));
    let refused = listed(
        vec![envelope("alice", EnvelopeKind::TemplateKey)],
        1,
        Some(KeyRefusal {
            reason: RefusalReason::NoSpace,
            detail: "the TPM's words".into(),
        }),
    );
    let (reading, detail) = tpm_lockout_check(&calm, &refused);
    assert_eq!(reading, State::Warn);
    assert!(
        detail.contains("next TPM lockout would block: alice's template key."),
        "{detail}"
    );
    assert!(!detail.contains("(face login)"), "{detail}");
}

#[test]
fn pcr_bank_wording_fails_only_when_sealing_would_refuse() {
    use crate::doctor_report::State;
    use irlume_core::tpm::PcrBankReadiness;
    assert_eq!(
        pcr_bank_check(&Ok(PcrBankReadiness::Ready(vec![7]))).0,
        State::Pass
    );
    let (state, detail) = pcr_bank_check(&Ok(PcrBankReadiness::Missing(vec![7])));
    assert_eq!(state, State::Fail);
    assert!(detail.contains("sealing refuses"), "{detail}");
    assert_eq!(
        pcr_bank_check(&Ok(PcrBankReadiness::Unextended(vec![0, 7]))).0,
        State::Warn
    );
    assert_eq!(
        pcr_bank_check(&Err("no TPM device".into())).0,
        State::Unknown
    );
}

#[test]
fn pcr7_binding_names_what_weakens_or_anchors_pcr_7() {
    use crate::doctor_report::State;
    use irlume_common::event_log::{
        Authority, Pcr7, Setting, EFI_IMAGE_SECURITY_DATABASE, SECURE_BOOT_CONFIGURATION, SHIM_LOCK,
    };
    let not_microsoft =
        b"\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77\x77certificate";
    let shim = || Pcr7 {
        secure_boot: Some(true),
        configuration: SECURE_BOOT_CONFIGURATION
            .map(|(name, guid)| Setting {
                guid,
                name: name.to_owned(),
                data: true,
            })
            .to_vec(),
        leading_configuration: 5,
        authorities: vec![
            Authority {
                guid: EFI_IMAGE_SECURITY_DATABASE,
                variable: "db".into(),
                data: not_microsoft,
            },
            Authority {
                guid: SHIM_LOCK,
                variable: "SbatLevel".into(),
                data: b"sbat,1",
            },
            Authority {
                guid: SHIM_LOCK,
                variable: "MokListRT".into(),
                data: &[0x77; 40],
            },
        ],
        actions: vec![],
        separator_errors: 0,
        extraneous: 0,
        other: 0,
        other_kinds: vec![],
        unverified: 0,
        malformed: 0,
    };
    let (state, detail) = pcr7_binding_verdict(&shim());
    assert_eq!(state, State::Pass, "{detail}");
    for needle in [
        "a db entry that is not Microsoft's",
        "shim's SBAT revocation level",
        "shim's MokList",
    ] {
        assert!(detail.contains(needle), "{needle}: {detail}");
    }
    assert!(!detail.contains("changes PCR 7"), "{detail}");

    for (action, needle) in [
        ("UEFI Debug Mode", "debug mode"),
        ("DMA Protection Disabled", "DMA protection is off"),
    ] {
        let mut weakened = shim();
        weakened.actions.push(action.into());
        let (state, detail) = pcr7_binding_verdict(&weakened);
        assert_eq!(state, State::Warn, "{action}");
        assert!(detail.contains(needle) && detail.contains("`irlume recovery setup`"));
    }
    // A separator the firmware recorded as a measurement error.
    let mut error = shim();
    error.separator_errors = 1;
    let (state, detail) = pcr7_binding_verdict(&error);
    assert_eq!(state, State::Warn);
    assert!(detail.contains("measurement error in PCR 7"), "{detail}");
    // An image or driver load in PCR 7 is extraneous there.
    let mut loaded = shim();
    loaded.extraneous = 2;
    let (state, detail) = pcr7_binding_verdict(&loaded);
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("2 image or driver load(s) into PCR 7"),
        "{detail}"
    );
    // An event of a type doctor does not read leaves PCR 7 unknown.
    let mut spdm = shim();
    spdm.other = 3;
    spdm.other_kinds = vec![0x8000_00e3, 0x8000_00e4];
    let (state, detail) = pcr7_binding_verdict(&spdm);
    assert_eq!(state, State::Unknown);
    assert!(
        detail.contains("3 event(s) of a type doctor does not read (0x800000e3, 0x800000e4)"),
        "{detail}"
    );
    let mut off = shim();
    off.secure_boot = Some(false);
    off.configuration[0].data = false;
    let (state, detail) = pcr7_binding_verdict(&off);
    assert_eq!(state, State::Warn);
    assert!(detail.contains("measured as off"), "{detail}");
    let mut unverified = shim();
    unverified.authorities.clear();
    let (state, detail) = pcr7_binding_verdict(&unverified);
    assert_eq!(state, State::Warn);
    assert!(detail.contains("binds no boot chain"), "{detail}");
    // shim's SBAT level is policy: it verified no image.
    let mut sbat_only = shim();
    sbat_only.authorities.retain(|a| a.variable == "SbatLevel");
    let (state, detail) = pcr7_binding_verdict(&sbat_only);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("no authority that verified an image, only policy (`SbatLevel`)"),
        "{detail}"
    );
    // shim with its validation disabled measures MokSBState: the db entry
    // that verified shim does not cover what shim loads then.
    let mut disabled = shim();
    disabled.authorities.push(Authority {
        guid: SHIM_LOCK,
        variable: "MokSBState".into(),
        data: &[1],
    });
    let (state, detail) = pcr7_binding_verdict(&disabled);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("validation is disabled")
            && detail.contains("`sudo mokutil --enable-validation`"),
        "{detail}"
    );
    // An image authority without its signature data verified nothing.
    let mut hollow = shim();
    hollow.authorities.retain(|a| a.variable == "db");
    hollow.authorities[0].data = &[0x77; 16];
    assert_eq!(pcr7_binding_verdict(&hollow).0, State::Warn);
    // Firmware decides how many authorities there are; at most eight are
    // named, the rest counted.
    let mut many = shim();
    let names: Vec<String> = (0..20).map(|i| format!("Vendor{i}")).collect();
    for name in &names {
        many.authorities.push(Authority {
            guid: SHIM_LOCK,
            variable: name.clone(),
            data: &[1],
        });
    }
    let (state, detail) = pcr7_binding_verdict(&many);
    assert_eq!(state, State::Pass, "{detail}");
    assert!(
        detail.contains("`Vendor4`")
            && !detail.contains("`Vendor5`")
            && detail.contains("; 15 more"),
        "{detail}"
    );
    // A db authority under another GUID is not the signature database.
    let mut stray = shim();
    stray.authorities.retain(|a| a.variable == "db");
    stray.authorities[0].guid = SHIM_LOCK;
    assert_eq!(pcr7_binding_verdict(&stray).0, State::Warn);

    // Microsoft's order: SecureBoot, PK, KEK, db, dbx under their GUIDs,
    // nothing in between, with PK and KEK holding data.
    let mut no_kek = shim();
    no_kek.configuration.remove(2);
    let (state, detail) = pcr7_binding_verdict(&no_kek);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("as SecureBoot, PK, db, dbx, not SecureBoot, PK, KEK, db and dbx"),
        "{detail}"
    );
    let mut none = shim();
    none.configuration.clear();
    none.secure_boot = None;
    let (state, detail) = pcr7_binding_verdict(&none);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(detail.contains("as nothing,"), "{detail}");
    let mut swapped = shim();
    swapped.configuration.swap(3, 4);
    assert_eq!(pcr7_binding_verdict(&swapped).0, State::Warn);
    let mut vendor = shim();
    vendor.configuration[1].guid = SHIM_LOCK;
    let (state, detail) = pcr7_binding_verdict(&vendor);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("PK (under another vendor GUID)"),
        "{detail}"
    );
    let mut interleaved = shim();
    interleaved.leading_configuration = 3;
    let (state, detail) = pcr7_binding_verdict(&interleaved);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("other events into PCR 7 before or between"),
        "{detail}"
    );
    let mut extra = shim();
    extra.configuration.push(Setting {
        guid: EFI_IMAGE_SECURITY_DATABASE,
        name: "dbt".to_owned(),
        data: true,
    });
    extra.leading_configuration = 6;
    assert_eq!(
        pcr7_binding_verdict(&extra).0,
        State::Pass,
        "more variables after dbx"
    );
    let mut empty = shim();
    empty.configuration[1].data = false;
    empty.configuration[2].data = false;
    let (state, detail) = pcr7_binding_verdict(&empty);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("measured PK and KEK into PCR 7 with no data"),
        "{detail}"
    );
    let mut blank = shim();
    blank.secure_boot = None;
    blank.configuration[0].data = false;
    let (state, detail) = pcr7_binding_verdict(&blank);
    assert_eq!(state, State::Warn, "{detail}");
    assert!(
        detail.contains("measured SecureBoot into PCR 7 with no data"),
        "{detail}"
    );

    // Firmware-written names reach the output as visible ASCII only.
    let mut odd = shim();
    odd.authorities[2].variable = "Mok\u{1b}[2J\nList\u{202e}".into();
    let (state, detail) = pcr7_binding_verdict(&odd);
    assert_eq!(state, State::Pass);
    assert!(
        detail.contains("an authority from `Mok?[2J?List?`"),
        "{detail}"
    );
    let mut forged = shim();
    forged.configuration[2].name = "K\u{7}EK".into();
    let (_, detail) = pcr7_binding_verdict(&forged);
    assert!(detail.contains("PK, K?EK, db"), "{detail}");
    assert_eq!(
        firmware_text(&"x".repeat(40)),
        format!("{}...", "x".repeat(32))
    );

    assert_eq!(
        signing_ca_successor("Microsoft Corporation UEFI CA 2011"),
        Some("Microsoft UEFI CA 2023")
    );
    assert_eq!(
        signing_ca_successor("Microsoft Windows Production PCA 2011"),
        Some("Windows UEFI CA 2023")
    );
    assert_eq!(signing_ca_successor("Microsoft UEFI CA 2023"), None);

    assert_eq!(pcr7_binding_check(&EventLogRead::Absent).0, State::Info);
    for read in [
        EventLogRead::NoSecurityfs,
        EventLogRead::NotRoot,
        EventLogRead::Unreadable("EIO".into()),
        EventLogRead::Bytes(vec![0; 64], Err("no pcr-sha256".into())),
    ] {
        assert_eq!(pcr7_binding_check(&read).0, State::Unknown);
    }
    let (state, detail) = pcr7_binding_check(&EventLogRead::Bytes(vec![0; 64], Ok([0; 32])));
    assert_eq!(state, State::Unknown);
    assert!(detail.contains("crypto-agile"), "{detail}");
}

#[test]
fn shim_validation_wording_warns_only_when_shim_verifies_nothing() {
    use crate::doctor_report::State;
    use irlume_common::secureboot::ShimValidation;
    assert_eq!(
        shim_validation_check(ShimValidation::Enforcing).0,
        State::Pass
    );
    let (state, detail) = shim_validation_check(ShimValidation::Disabled);
    assert_eq!(state, State::Warn);
    for needle in [
        "PCR 7",
        "no boot chain",
        "`sudo mokutil --enable-validation`",
        "MokManager",
        "`irlume recovery setup`",
    ] {
        assert!(detail.contains(needle), "{needle}: {detail}");
    }
    for info in [
        ShimValidation::SecureBootOff,
        ShimValidation::NotShim,
        ShimValidation::NotUefi,
    ] {
        assert_eq!(shim_validation_check(info).0, State::Info, "{info:?}");
    }
    assert_eq!(
        shim_validation_check(ShimValidation::Unreadable).0,
        State::Unknown
    );
}

#[test]
fn certificate_rollover_wording_warns_before_pcr_7_moves() {
    use crate::doctor_report::State;
    use irlume_common::secureboot::CertificateRollover;
    assert_eq!(
        certificate_rollover_check(&CertificateRollover::Updated).0,
        State::Pass
    );
    let (state, detail) = certificate_rollover_check(&CertificateRollover::Pending(vec![
        ("KEK", "Microsoft Corporation KEK 2K CA 2023"),
        ("db", "Microsoft UEFI CA 2023"),
    ]));
    assert_eq!(state, State::Warn);
    for needle in [
        "Microsoft Corporation KEK 2K CA 2023 (KEK), Microsoft UEFI CA 2023 (db)",
        "PCR 7",
        "irlume recovery restore",
        "irlume recovery setup",
    ] {
        assert!(detail.contains(needle), "{needle}: {detail}");
    }
    for info in [
        CertificateRollover::NotMicrosoft,
        CertificateRollover::NoKeys,
        CertificateRollover::NotUefi,
    ] {
        assert_eq!(certificate_rollover_check(&info).0, State::Info, "{info:?}");
    }
    assert_eq!(
        certificate_rollover_check(&CertificateRollover::Unreadable).0,
        State::Unknown
    );
}

#[test]
fn doctor_check_flag_is_an_expact_match_not_a_prefix() {
    assert!(doctor_wants_check(&["--check".to_string()]));
    assert!(doctor_wants_check(&[
        "doctor".to_string(),
        "--check".to_string()
    ]));
    assert!(!doctor_wants_check(&[]));
    assert!(!doctor_wants_check(&["--checkout".to_string()]));
    assert!(!doctor_wants_check(&["--check=1".to_string()]));
}

/// A doctor run with a warning or failure ends with its summary line and
/// then where to report a problem, the private route first; a run with
/// neither prints no closing lines.
#[test]
fn doctor_closes_with_where_to_report_only_after_findings() {
    use crate::doctor_report::Summary;
    assert_eq!(doctor_closing(Summary::default()), None);
    for (warnings, failures) in [(1, 0), (0, 2), (3, 1)] {
        let closing = doctor_closing(Summary { warnings, failures }).expect("a closing");
        let summary = format!(
            "[doctor] summary: {warnings} warning(s), {failures} failure(s). Scripts: \
             `irlume doctor --check` exits 1 on warnings, 2 on failures.\n\n"
        );
        assert!(closing.starts_with(&summary), "{closing}");
        let rest = &closing[summary.len()..];
        let security = rest
            .find("security@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n")
            .expect("security contact");
        let issues = rest
            .find("https://github.com/archledger/irlume/issues/new/choose\n")
            .expect("issue chooser URL");
        assert!(security < issues, "{closing}");
        assert!(rest.contains("attach the file `irlume support-report` writes"));
        assert!(
            rest.contains(
                "\nDoctor output shows your account name and an added camera's serial\n\
                 number; you may replace both before posting.\n"
            ),
            "{closing}"
        );
        assert!(!closing.ends_with('\n'), "dout! adds the newline");
    }
}

/// Doctor asks for an unknown display manager's name and points to the
/// end of its output for where to report, instead of linking the issue
/// list itself.
#[test]
fn an_unknown_display_manager_is_asked_for_by_name_without_a_link() {
    let line = unknown_display_manager_line("newdm");
    assert!(line.contains("'newdm'"), "{line}");
    assert!(
        line.contains(
            "Please report its name so we can add it; where to report is at the\n     \
             end of this output."
        ),
        "{line}"
    );
    assert!(!line.contains("https://"), "{line}");
    assert!(!line.contains('\u{2014}'), "{line}");
    for row in line.lines() {
        assert!(row.chars().count() <= 80, "{row}");
    }
    // Doctor prints this line, and no longer links the issue list there.
    // Split literals keep this test's own text from matching.
    let source = include_str!("doctor/mod.rs");
    assert_eq!(
        source
            .matches(concat!("unknown_display_manager_line(", "&dm)"))
            .count(),
        1
    );
    assert!(!source.contains(concat!(
        "Please report it at https://",
        "github.com/archledger/irlume/issues so"
    )));
}

/// Doctor's unwired-login and polkit lines name `irlume login enable`
/// everywhere but NixOS, where that command refuses; there they name the
/// module and docs/user/NIXOS.md instead.
#[test]
fn doctor_wiring_remedies_name_the_module_on_nixos() {
    let login = unwired_login_line("alice", false);
    assert!(
        login.contains("sudo irlume login enable --apply"),
        "{login}"
    );
    let login = unwired_login_line("alice", true);
    assert!(
        login.contains("alice is enrolled")
            && login.contains("services.irlume.pam.services")
            && login.contains("docs/user/NIXOS.md"),
        "{login}"
    );
    assert!(!login.contains("irlume login enable"), "{login}");
    for bitwarden_action in [false, true] {
        let polkit = polkit_unwired_line(bitwarden_action, false);
        assert!(
            polkit.contains("sudo irlume login enable --with-polkit --apply"),
            "{polkit}"
        );
        let polkit = polkit_unwired_line(bitwarden_action, true);
        assert!(
            polkit.contains("docs/user/NIXOS.md") && !polkit.contains("irlume login enable"),
            "{polkit}"
        );
        assert_eq!(polkit.contains("Bitwarden"), bitwarden_action, "{polkit}");
    }
}

/// On a login screen irlume keeps face off (a LightDM serving remote
/// login screens, #859), doctor's unwired-login line names that login
/// manager and does not send the user to re-run `login enable`, which
/// leaves that stack as it is.
#[test]
fn doctor_names_a_login_screen_face_is_kept_off() {
    let line = face_kept_off_login_line("alice", "lightdm");
    assert!(
        line.contains("alice is enrolled")
            && line.contains("lightdm's login screen has no face line")
            && line.contains("remote login screens"),
        "{line}"
    );
    assert!(!line.contains("sudo irlume login enable --apply"), "{line}");
    assert!(!line.contains('\u{2014}'), "{line}");
}

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

#[test]
fn set_cameras_preserves_legacy_request_and_carries_guard_without_fallback() {
    let plain = argv(&["set-cameras", "/dev/video40", "/dev/video42"]);
    assert!(
        matches!(set_cameras_request(&plain), Ok(irlume_common::Request::SetCameras { rgb, ir })
        if rgb == "/dev/video40" && ir == "/dev/video42")
    );
    let guard = serde_json::json!({
        "supervisor_id":"11111111111111111111111111111111",
        "candidate":{"instance_id":"22222222222222222222222222222222",
            "generation":7, "endpoint_paths":["/dev/video40","/dev/video42"]}
    })
    .to_string();
    let mut guarded = plain;
    guarded.extend(["--expected-camera".into(), guard]);
    let request = set_cameras_request(&guarded).unwrap();
    assert!(
        matches!(request, irlume_common::Request::SetCamerasIfCurrent { ref rgb, ref ir, ref expected }
        if rgb == "/dev/video40" && ir == "/dev/video42" && expected.candidate.generation == 7)
    );
    let encoded = serde_json::to_value(&request).unwrap();
    assert!(encoded.get("SetCamerasIfCurrent").is_some());
    assert!(encoded.get("SetCameras").is_none());
}

#[test]
fn set_cameras_refuses_missing_malformed_or_unknown_guard_arguments() {
    for args in [
        argv(&["set-cameras"]),
        argv(&[
            "set-cameras",
            "/dev/video40",
            "/dev/video42",
            "--expected-camera",
        ]),
        argv(&[
            "set-cameras",
            "/dev/video40",
            "/dev/video42",
            "--expected-camera",
            "{}",
        ]),
        argv(&[
            "set-cameras",
            "/dev/video40",
            "/dev/video42",
            "--unknown",
            "{}",
        ]),
        argv(&["set-cameras", "/dev/video40", "/dev/video42", "unexpected"]),
    ] {
        assert!(set_cameras_request(&args).is_err());
    }
}

// ---- the shared flags-first subcommand scanner ----

/// One scanner serves every `<command> [--user U] <subcommand>` command,
/// so its whole behavior is pinned here once: the valued-flag step-over
/// (both spellings), the fallback to None, and tolerance of unknown
/// boolean flags.
#[test]
fn subcommand_after_valued_scans_past_flags_and_their_values() {
    let profiles = &["--user", "--profile", "--scans", "--name", "--scan"];
    let args = argv(&["profiles", "--user", "list", "add-scan"]);
    assert_eq!(subcommand_after_valued(&args, profiles), Some("add-scan"));
    // The `--flag=value` spelling carries its own value.
    let args = argv(&["profiles", "--user=tester", "list"]);
    assert_eq!(subcommand_after_valued(&args, profiles), Some("list"));
    // Subcommand first: unchanged.
    let args = argv(&["profiles", "list"]);
    assert_eq!(subcommand_after_valued(&args, profiles), Some("list"));
    // No subcommand at all: the last token was a valued flag's payload.
    let args = argv(&["profiles", "--user", "tester"]);
    assert_eq!(subcommand_after_valued(&args, profiles), None);
    // An unknown boolean flag does not swallow the subcommand.
    let args = argv(&["profiles", "--verbose", "list"]);
    assert_eq!(subcommand_after_valued(&args, profiles), Some("list"));
    // The per-user commands share only --user.
    let args = argv(&["keyring", "--user", "tester", "status"]);
    assert_eq!(subcommand_after_valued(&args, &["--user"]), Some("status"));
}

/// Drift tripwire: every valued flag the profiles family READS must be in
/// the scanner's VALUED list, or a flags-first caller's value would be
/// mistaken for the subcommand. Source-scanned the daemon-pin way: the
/// `flag(args, "--x")` reads name exactly what a value can follow.
#[test]
fn the_scanner_knows_every_valued_flag_profiles_reads() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/enroll_cmd.rs"),
    )
    .expect("read enroll_cmd source");
    let start = src.find("fn profiles(sub:").expect("profiles exists");
    let end = [
        src[start..].find("\npub(crate) fn "),
        src[start..].find("\nfn "),
    ]
    .into_iter()
    .flatten()
    .min()
    .map(|o| start + o)
    .expect("another fn follows profiles");
    let region = &src[start..end];
    let mut read: Vec<&str> = Vec::new();
    // Only the `flag(args, "--x")` call sites: a value can follow exactly
    // those, and unrelated string literals (usage prose, startswith
    // comparisons) must not pollute the list.
    let needle = "flag(args, \"";
    let mut at = 0;
    while let Some(hit) = region[at..].find(needle) {
        let hit_at = at + hit;
        // A word boundary before `flag`: `scans_flag(args, "profiles")`
        // passes a MESSAGE TAG, not a flag name, and must not match.
        let boundary = match region[..hit_at].chars().next_back() {
            Some(c) => !(c.is_ascii_alphanumeric() || c == '_'),
            None => true,
        };
        let from = hit_at + needle.len();
        let to = region[from..]
            .find('"')
            .map(|o| from + o)
            .expect("closed quote");
        if boundary {
            read.push(&region[from..to]);
        }
        at = to;
    }
    // --user reaches profiles through user_arg/flag ABOVE the region, so
    // it is asserted directly alongside everything the region reads.
    read.push("--user");
    read.sort_unstable();
    read.dedup();
    let valued = PROFILES_VALUED.to_vec();
    for flag in read {
        assert!(
            valued.contains(&flag),
            "{flag} is read as a valued flag by profiles but the scanner does not \
             step over it; a flags-first caller's value would become the subcommand"
        );
    }
}

#[test]
fn the_login_password_reader_hands_back_a_wiping_string() {
    // Heap hygiene is invisible at runtime: nothing a test can observe
    // distinguishes a wiped allocation from a freed one. The type is what
    // carries the wipe, so the type is what gets pinned. This stops
    // compiling if `read_password` returns to a plain `String`, which is
    // the state the TUI's `Pending::KeyringPw` was already out of.
    fn accepts_only_a_wiping_reader(_: fn(&str) -> Result<zeroize::Zeroizing<String>, String>) {}
    accepts_only_a_wiping_reader(read_password);
}

#[test]
fn every_login_password_prompt_hands_back_a_wiping_string() {
    // Same pin, one level up (#348). `read_password` returning `Zeroizing`
    // bought nothing on the paths most users actually take, because the
    // setup wizard and `reseal` read through `prompt_login_password`, which
    // kept its own plain `String`. Pinning the reader alone did not stop
    // that, so the prompt that wraps it is pinned too.
    fn accepts_only_a_wiping_prompt(_: fn() -> Option<zeroize::Zeroizing<String>>) {}
    accepts_only_a_wiping_prompt(commands::prompt_login_password);
}

#[test]
fn stream_minimum_checks_emit_both_ids_even_with_no_nodes() {
    // The machine API's completeness contract: a check never disappears
    // because it had nothing to say. A machine with no camera at all must
    // still carry both stream ids, as Info, or a consumer cannot tell an
    // older engine from a camera-less machine.
    let mut report = crate::doctor_report::Report::new(crate::doctor_report::Mode::Collect);
    stream_minimum_checks(
        &mut report,
        "/dev/irlume-test-no-such-rgb",
        "/dev/irlume-test-no-such-ir",
    );
    let checks = report.into_checks();
    for id in ["ir-stream-hello-minimum", "rgb-stream-hello-minimum"] {
        assert_eq!(
            checks.iter().filter(|c| c.id == id).count(),
            1,
            "{id} must appear exactly once"
        );
    }
}

#[test]
fn selected_stream_minimum_checks_emit_both_ids_when_selection_finds_no_pair() {
    let mut report = crate::doctor_report::Report::new(crate::doctor_report::Mode::Collect);
    selected_stream_minimum_checks(&mut report, None);

    let checks = report.into_checks();
    for id in ["ir-stream-hello-minimum", "rgb-stream-hello-minimum"] {
        assert_eq!(
            checks.iter().filter(|check| check.id == id).count(),
            1,
            "{id} must remain present when no camera pair is selected"
        );
    }
}

#[test]
fn usb_streaming_diagnostics_line_and_check_format_usb2_and_usb3() {
    let nexigo = irlume_camera::UsbStreamingDiagnostics {
        uvc_version: 0x0100,
        clock_frequency_hz: 15_000_000,
        is_isochronous: true,
        color_format: Some(irlume_camera::uvc_descriptor::VsColorFormat {
            color_primaries: 1,
            transfer_characteristics: 1,
            matrix_coefficients: 4,
        }),
        max_hs_bytes_per_uframe: Some(3072),
        bulk_max_packet_size: None,
        max_ss_bytes_per_interval: None,
        speed_millimbps: 480_000,
        yuyv_alt_bytes: Some(2400),
        nv12_alt_bytes: None,
        sibling_ir_alt_bytes: Some(1280),
    };
    let line = crate::doctor::format_usb_streaming_diagnostics_line(&nexigo);
    assert!(line.contains("clock=15MHz"), "{line}");
    assert!(line.contains("isoc"), "{line}");
    assert!(line.contains("color=(1,1,4)"), "{line}");
    assert!(
        line.contains(
            "yuyv=2400B/uf + ir=1280B/uf = 3680/3072 B/uf (above 3072 B/uf conservative pair threshold)"
        ),
        "{line}"
    );
    assert!(!line.contains('\u{2014}'), "no em dash: {line}");

    let brio = irlume_camera::UsbStreamingDiagnostics {
        uvc_version: 0x0100,
        clock_frequency_hz: 30_000_000,
        is_isochronous: true,
        color_format: Some(irlume_camera::uvc_descriptor::VsColorFormat {
            color_primaries: 1,
            transfer_characteristics: 1,
            matrix_coefficients: 4,
        }),
        max_hs_bytes_per_uframe: Some(1024),
        bulk_max_packet_size: None,
        max_ss_bytes_per_interval: Some(30_720),
        speed_millimbps: 5_000_000,
        yuyv_alt_bytes: None,
        nv12_alt_bytes: None,
        sibling_ir_alt_bytes: None,
    };
    let brio_line = crate::doctor::format_usb_streaming_diagnostics_line(&brio);
    assert!(brio_line.contains("clock=30MHz"), "{brio_line}");
    assert!(brio_line.contains("isoc"), "{brio_line}");
    assert!(brio_line.contains("max_ss=30720B/int"), "{brio_line}");

    // USB 3.0 camera running on a USB 2.0 port reports USB 2.0 periodic budget, not SuperSpeed.
    let usb3_on_usb2 = irlume_camera::UsbStreamingDiagnostics {
        speed_millimbps: 480_000,
        yuyv_alt_bytes: Some(2400),
        nv12_alt_bytes: Some(1984),
        sibling_ir_alt_bytes: Some(1024),
        ..brio.clone()
    };
    let degraded_line = crate::doctor::format_usb_streaming_diagnostics_line(&usb3_on_usb2);
    assert!(!degraded_line.contains("max_ss="), "{degraded_line}");
    assert!(
        degraded_line.contains("yuyv=2400B/uf + ir=1024B/uf = 3424/3072 B/uf"),
        "{degraded_line}"
    );
    assert!(degraded_line.contains("nv12=1984B/uf"), "{degraded_line}");

    // Bulk endpoint reports max_pkt=...B and never max_hs=...B/uf.
    let bulk = irlume_camera::UsbStreamingDiagnostics {
        uvc_version: 0x0150,
        clock_frequency_hz: 15_000_000,
        is_isochronous: false,
        color_format: None,
        max_hs_bytes_per_uframe: None,
        bulk_max_packet_size: Some(512),
        max_ss_bytes_per_interval: None,
        speed_millimbps: 480_000,
        yuyv_alt_bytes: None,
        nv12_alt_bytes: None,
        sibling_ir_alt_bytes: None,
    };
    let bulk_line = crate::doctor::format_usb_streaming_diagnostics_line(&bulk);
    assert!(bulk_line.contains("bulk"), "{bulk_line}");
    assert!(bulk_line.contains("max_pkt=512B"), "{bulk_line}");
    assert!(!bulk_line.contains("max_hs="), "{bulk_line}");

    // Always emits the check row when no pair is selected (machine-API contract).
    let mut report = crate::doctor_report::Report::new(crate::doctor_report::Mode::Collect);
    crate::doctor::selected_rgb_usb_streaming_check(&mut report, None);
    let checks = report.into_checks();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].id, "rgb-usb-streaming");
    assert_eq!(checks[0].state, crate::doctor_report::State::Info);
}

#[test]
fn camera_profiles_doctor_check_formats_sources_suppression_and_ignored_files() {
    use crate::doctor::{
        CameraProfilesDoctorContext, ProfileRgbBlcDisableReason, ProfileRgbBlcPrecedenceOverride,
        ProfileRgbFormatDisableReason,
    };
    use crate::doctor_report::State;
    use irlume_camera::profiles::{
        BusSpeedScope, CameraProfilesSummary, IgnoredProfileSummary, PreferredRgbBlc,
        PreferredRgbFormat, SelectedRgbBlcProfilePreference, SelectedRgbProfilePreference,
    };

    // Clean empty directory: Info, 0 loaded.
    let empty = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 0,
        ignored: Vec::new(),
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: None,
        selected_rgb: None,
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: None,
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&empty);
    assert_eq!(state, State::Info);
    assert_eq!(detail, "0 loaded");
    assert!(!detail.contains('\u{2014}'));

    // Active schema v2 profile preference.
    let active = CameraProfilesSummary {
        v1_count: 1,
        v2_count: 2,
        v3_count: 0,
        ignored: Vec::new(),
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: Some(2),
        selected_rgb: Some(SelectedRgbProfilePreference::Active {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            format: PreferredRgbFormat::Mjpg,
            scope: BusSpeedScope::Usb2,
        }),
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: Some(SelectedRgbBlcProfilePreference::NoRgbBlcPreference {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            schema_version: 2,
        }),
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&active);
    assert_eq!(state, State::Info);
    assert!(detail.contains("3 loaded (1 v1, 2 v2, 0 v3)"), "{detail}");
    assert!(
        detail.contains("RGB format source: profile 04f2:b6bf prefers MJPG (bus: usb2)"),
        "{detail}"
    );
    let line = crate::doctor::format_camera_profiles_line(state, &detail);
    assert!(line.starts_with("[doctor] camera profiles: "), "{line}");
    assert!(!line.contains('\u{2014}'));

    // Suppressed by IRLUME_PROFILE_RGB_FORMAT=0.
    let suppressed = CameraProfilesSummary {
        profile_rgb_format_enabled: false,
        selected_rgb: Some(SelectedRgbProfilePreference::SuppressedByEnv {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            format: PreferredRgbFormat::Mjpg,
        }),
        ..active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&suppressed);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("suppressed by IRLUME_PROFILE_RGB_FORMAT=0"),
        "{detail}"
    );
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_reason(
        &suppressed,
        ProfileRgbFormatDisableReason::SettingsConf,
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("suppressed by settings.conf profile_rgb_format=ignore"),
        "{detail}"
    );

    // Schema v3 preferred_rgb_blc: active, rollback valve (env + settings.conf),
    // kill switch (env + settings.conf), and explicit rgb_blc_policy (env + settings.conf).
    let v3_blc_active = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 1,
        v3_count: 1,
        selected_schema_version: Some(3),
        selected_rgb: Some(SelectedRgbProfilePreference::NoRgbFormatPreference {
            vid: "5986".into(),
            pid: "2113".into(),
            schema_version: 3,
        }),
        selected_rgb_blc: Some(SelectedRgbBlcProfilePreference::Active {
            vid: "5986".into(),
            pid: "2113".into(),
            policy: PreferredRgbBlc::Zero,
        }),
        ..empty.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&v3_blc_active);
    assert_eq!(state, State::Info);
    assert!(detail.contains("2 loaded (0 v1, 1 v2, 1 v3)"), "{detail}");
    assert!(
        detail.contains("RGB BLC source: profile 5986:2113 prefers zero"),
        "{detail}"
    );
    assert!(!detail.contains('\u{2014}'));

    let v3_blc_suppressed = CameraProfilesSummary {
        profile_rgb_blc_enabled: false,
        selected_rgb_blc: Some(SelectedRgbBlcProfilePreference::SuppressedByRollbackValve {
            vid: "5986".into(),
            pid: "2113".into(),
            policy: PreferredRgbBlc::Zero,
        }),
        ..v3_blc_active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &v3_blc_suppressed,
        CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::EnvZero,
            ..CameraProfilesDoctorContext::default()
        },
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains(
            "RGB BLC source: profile 5986:2113 preference zero suppressed by IRLUME_PROFILE_RGB_BLC=0 (using compiled auto)"
        ),
        "{detail}"
    );
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &v3_blc_suppressed,
        CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::EnvIgnore,
            ..CameraProfilesDoctorContext::default()
        },
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains(
            "RGB BLC source: profile 5986:2113 preference zero suppressed by IRLUME_PROFILE_RGB_BLC=ignore (using compiled auto)"
        ),
        "{detail}"
    );
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &v3_blc_suppressed,
        CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::SettingsConf,
            ..CameraProfilesDoctorContext::default()
        },
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains(
            "RGB BLC source: profile 5986:2113 preference zero suppressed by settings.conf profile_rgb_blc=ignore (using compiled auto)"
        ),
        "{detail}"
    );

    for (override_kind, expected_substr) in [
        (
            ProfileRgbBlcPrecedenceOverride::KillSwitchEnv,
            "RGB BLC source: profile 5986:2113 preference zero suppressed by IRLUME_RGB_BLC=0 (using keep)",
        ),
        (
            ProfileRgbBlcPrecedenceOverride::KillSwitchSettingsConf,
            "RGB BLC source: profile 5986:2113 preference zero suppressed by settings.conf rgb_blc=0 (using keep)",
        ),
        (
            ProfileRgbBlcPrecedenceOverride::PolicyEnv(irlume_common::RgbBlcPolicy::Boost),
            "RGB BLC source: profile 5986:2113 preference zero suppressed by IRLUME_RGB_BLC_POLICY=boost",
        ),
        (
            ProfileRgbBlcPrecedenceOverride::PolicySettingsConf(irlume_common::RgbBlcPolicy::Auto),
            "RGB BLC source: profile 5986:2113 preference zero suppressed by settings.conf rgb_blc_policy=auto",
        ),
    ] {
        let (state, detail) = crate::doctor::format_camera_profiles_summary_with_context(
            &v3_blc_active,
            CameraProfilesDoctorContext {
                blc_override: override_kind,
                ..CameraProfilesDoctorContext::default()
            },
        );
        assert_eq!(state, State::Info);
        assert!(detail.contains(expected_substr), "{detail}");
    }

    // No camera selected + profile_rgb_blc disabled surfaces the rollback valve clearly.
    let none_blc_off = CameraProfilesSummary {
        profile_rgb_blc_enabled: false,
        ..empty.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&none_blc_off);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("IRLUME_PROFILE_RGB_BLC=0 (schema v3 preferred_rgb_blc disabled)"),
        "{detail}"
    );
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &none_blc_off,
        CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::SettingsConf,
            ..CameraProfilesDoctorContext::default()
        },
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains(
            "settings.conf profile_rgb_blc=ignore (schema v3 preferred_rgb_blc disabled)"
        ),
        "{detail}"
    );

    // Bus-speed mismatch (whole Mbps, fractional Mbps, unknown speed) and BRIO quirk preservation.
    let mismatch = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::BusSpeedMismatch {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            format: PreferredRgbFormat::Mjpg,
            scope: BusSpeedScope::Usb2,
            speed_millimbps: 5_000_000,
        }),
        ..active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&mismatch);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("scope usb2 does not match 5000 Mbps link"),
        "{detail}"
    );

    let mismatch_frac = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::BusSpeedMismatch {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            format: PreferredRgbFormat::Mjpg,
            scope: BusSpeedScope::Usb3,
            speed_millimbps: 1_500,
        }),
        ..active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&mismatch_frac);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("scope usb3 does not match 1.5 Mbps link"),
        "{detail}"
    );

    let mismatch_unknown = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::BusSpeedMismatch {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            format: PreferredRgbFormat::Mjpg,
            scope: BusSpeedScope::Usb2,
            speed_millimbps: 0,
        }),
        ..active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&mismatch_unknown);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("scope usb2 does not match unknown link speed"),
        "{detail}"
    );

    // NoRgbFormatPreference, NoMatchingProfile (enabled and env-disabled), and None env-disabled.
    let no_pref = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::NoRgbFormatPreference {
            vid: "0001".into(),
            pid: "0001".into(),
            schema_version: 1,
        }),
        ..active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&no_pref);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("profile 0001:0001 v1 declares no preferred_rgb_format"),
        "{detail}"
    );

    let no_match_on = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::NoMatchingProfile),
        profile_rgb_format_enabled: true,
        ..empty.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&no_match_on);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("RGB format source: default (no matching profile)"),
        "{detail}"
    );

    let no_match_off = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::NoMatchingProfile),
        profile_rgb_format_enabled: false,
        ..empty.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&no_match_off);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("no matching profile; IRLUME_PROFILE_RGB_FORMAT=0"),
        "{detail}"
    );

    let none_off = CameraProfilesSummary {
        selected_rgb: None,
        profile_rgb_format_enabled: false,
        ..empty.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&none_off);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("IRLUME_PROFILE_RGB_FORMAT=0 (schema v2/v3 preferred_rgb_format disabled)"),
        "{detail}"
    );
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_reason(
        &no_match_off,
        ProfileRgbFormatDisableReason::SettingsConf,
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("no matching profile; settings.conf profile_rgb_format=ignore"),
        "{detail}"
    );
    let (state, detail) = crate::doctor::format_camera_profiles_summary_with_reason(
        &none_off,
        ProfileRgbFormatDisableReason::SettingsConf,
    );
    assert_eq!(state, State::Info);
    assert!(
        detail.contains(
            "settings.conf profile_rgb_format=ignore (schema v2/v3 preferred_rgb_format disabled)"
        ),
        "{detail}"
    );

    // Truncation (> MAX_SHOWN) prioritizes malformed files ahead of future-schema entries.
    let prioritized = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 0,
        ignored: vec![
            IgnoredProfileSummary {
                file_name: "0001-0001.toml".into(),
                reason: "unsupported schema_version 4".into(),
                future_schema: true,
            },
            IgnoredProfileSummary {
                file_name: "0002-0002.toml".into(),
                reason: "unsupported schema_version 4".into(),
                future_schema: true,
            },
            IgnoredProfileSummary {
                file_name: "0003-0003.toml".into(),
                reason: "unsupported schema_version 4".into(),
                future_schema: true,
            },
            IgnoredProfileSummary {
                file_name: "0004-0004.toml".into(),
                reason: "unsupported schema_version 4".into(),
                future_schema: true,
            },
            IgnoredProfileSummary {
                file_name: "zzzz-bad.toml".into(),
                reason: "group- or world-writable".into(),
                future_schema: false,
            },
        ],
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: None,
        selected_rgb: None,
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: None,
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&prioritized);
    assert_eq!(state, State::Warn);
    assert!(
        detail.contains("5 ignored (zzzz-bad.toml: group- or world-writable"),
        "malformed file must appear first ahead of future-schema entries: {detail}"
    );
    assert!(detail.contains("+1 more)"), "{detail}");
    assert!(
        !detail.contains("0004-0004.toml"),
        "fourth future-schema file should be the truncated entry: {detail}"
    );

    let brio = CameraProfilesSummary {
        selected_rgb: Some(SelectedRgbProfilePreference::BrioQuirkPreserved {
            vid: "046d".into(),
            pid: "085e".into(),
            format: PreferredRgbFormat::Mjpg,
        }),
        ..active.clone()
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&brio);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("Logitech BRIO 800x600 YUYV quirk preserved"),
        "{detail}"
    );

    // Future schema_version ignored stays Info (ADR-0023 §1).
    let future_only = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 0,
        ignored: vec![IgnoredProfileSummary {
            file_name: "1234-5678.toml".into(),
            reason: "unsupported schema_version 4 (loader supports 1, 2, or 3)".into(),
            future_schema: true,
        }],
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: None,
        selected_rgb: None,
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: None,
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&future_only);
    assert_eq!(state, State::Info);
    assert!(
        detail.contains("1 ignored (1234-5678.toml: unsupported schema_version 4"),
        "{detail}"
    );

    // Malformed ignored file warns and records `camera-profiles` check.
    let malformed = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 0,
        ignored: vec![IgnoredProfileSummary {
            file_name: "bad.toml".into(),
            reason: "filename bad.toml is not <vid>-<pid>.toml\nextra".into(),
            future_schema: false,
        }],
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: None,
        selected_rgb: None,
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: None,
    };
    let mut report = crate::doctor_report::Report::new(crate::doctor_report::Mode::Collect);
    crate::doctor::record_camera_profiles_check(&mut report, &malformed);
    let checks = report.into_checks();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].id, "camera-profiles");
    assert_eq!(checks[0].state, State::Warn);
    let check_detail = checks[0].detail.as_deref().unwrap_or_default();
    assert!(check_detail.contains("bad.toml:"), "{check_detail}");
    assert!(!check_detail.contains('\n'), "single-line sanitized detail");

    // Structural load error warns.
    let load_err = CameraProfilesSummary {
        load_error: Some("reading profiles: permission denied".into()),
        ..empty
    };
    let (state, detail) = crate::doctor::format_camera_profiles_summary(&load_err);
    assert_eq!(state, State::Warn);
    assert!(detail.contains("could not read"), "{detail}");
    assert!(detail.contains("permission denied"), "{detail}");
}

#[test]
fn doctor_resolves_camera_profiles_blc_overrides_and_rollback_valve_from_snapshot_and_env() {
    use crate::doctor::{
        resolve_camera_profiles_from_snapshot, ProfileRgbBlcDisableReason,
        ProfileRgbBlcPrecedenceOverride,
    };
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{
        RgbBlcPolicy, SettingKey, SettingObservation, SettingSource, SettingsSnapshot,
    };

    struct EnvRestoreGuard {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvRestoreGuard {
        fn clear(vars: &[&'static str]) -> Self {
            let saved = vars.iter().map(|&k| (k, std::env::var_os(k))).collect();
            for &k in vars {
                std::env::remove_var(k);
            }
            Self { saved }
        }
    }

    impl Drop for EnvRestoreGuard {
        fn drop(&mut self) {
            for (k, prev) in &self.saved {
                match prev {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    let _lock = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _env_guard = EnvRestoreGuard::clear(&[
        "IRLUME_PROFILE_RGB_FORMAT",
        "IRLUME_PROFILE_RGB_BLC",
        "IRLUME_RGB_BLC",
        "IRLUME_RGB_BLC_POLICY",
    ]);

    let make_obs = |key: SettingKey, source: SettingSource, val: Option<&str>| SettingObservation {
        key: key.as_str().to_owned(),
        source,
        effective_value: val.map(str::to_owned),
        ..SettingObservation::default()
    };

    // 1. Default daemon snapshot: both enabled, no BLC override.
    let snap_default = SettingsSnapshot {
        settings: vec![
            make_obs(
                SettingKey::ProfileRgbFormat,
                SettingSource::Default,
                Some("auto"),
            ),
            make_obs(
                SettingKey::ProfileRgbBlc,
                SettingSource::Default,
                Some("auto"),
            ),
            make_obs(SettingKey::RgbBlc, SettingSource::Default, Some("1")),
            make_obs(
                SettingKey::RgbBlcPolicy,
                SettingSource::Default,
                Some("auto"),
            ),
        ],
        ..SettingsSnapshot::default()
    };
    let (fmt_on, blc_on, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_default, SettingsOrigin::Daemon);
    assert!(fmt_on && blc_on);
    assert_eq!(ctx.blc_override, ProfileRgbBlcPrecedenceOverride::None);

    // 2. settings.conf profile_rgb_blc=ignore disables with SettingsConf reason;
    //    daemon env override carrying canonical "ignore" reports DaemonEnvOverride (not fabricated "=0" or "=ignore").
    let snap_file_ignore = SettingsSnapshot {
        settings: vec![make_obs(
            SettingKey::ProfileRgbBlc,
            SettingSource::File,
            Some("ignore"),
        )],
        ..SettingsSnapshot::default()
    };
    let (_, blc_on, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_file_ignore, SettingsOrigin::Daemon);
    assert!(!blc_on);
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::SettingsConf
    );

    let snap_daemon_env_ignore = SettingsSnapshot {
        settings: vec![make_obs(
            SettingKey::ProfileRgbBlc,
            SettingSource::EnvOverride,
            Some("ignore"),
        )],
        ..SettingsSnapshot::default()
    };
    let (_, blc_on, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_daemon_env_ignore, SettingsOrigin::Daemon);
    assert!(!blc_on);
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::DaemonEnvOverride
    );

    // 2b. Older running daemon omitting `profile_rgb_blc` (or LocalOlderDaemon predating
    //     SettingsStatus) must NOT assume schema v3 profile BLC is enabled.
    let snap_older_daemon = SettingsSnapshot {
        settings: vec![
            make_obs(
                SettingKey::ProfileRgbFormat,
                SettingSource::Default,
                Some("auto"),
            ),
            make_obs(SettingKey::RgbBlc, SettingSource::Default, Some("1")),
            make_obs(
                SettingKey::RgbBlcPolicy,
                SettingSource::Default,
                Some("auto"),
            ),
        ],
        ..SettingsSnapshot::default()
    };
    let (_, blc_on, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_older_daemon, SettingsOrigin::Daemon);
    assert!(
        !blc_on,
        "daemon snapshot omitting profile_rgb_blc must not claim v3 profile BLC applies"
    );
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon
    );
    let (_, blc_on_old, ctx_old) =
        resolve_camera_profiles_from_snapshot(&snap_default, SettingsOrigin::LocalOlderDaemon);
    assert!(!blc_on_old);
    assert_eq!(
        ctx_old.blc_disable_reason,
        ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon
    );

    // 2c. Unreadable/unknown settings.conf must surface unverified state instead of
    //     asserting that a matched schema v3 profile applies, unless higher-priority
    //     env vars fully settle the decision.
    let snap_unreadable = SettingsSnapshot {
        file_state: irlume_common::settings::SettingsFileState::Unreadable,
        settings: vec![
            make_obs(SettingKey::RgbBlc, SettingSource::Unreadable, None),
            make_obs(SettingKey::RgbBlcPolicy, SettingSource::Unreadable, None),
            make_obs(SettingKey::ProfileRgbBlc, SettingSource::Unreadable, None),
        ],
        ..SettingsSnapshot::default()
    };
    let (_, blc_on, ctx) = resolve_camera_profiles_from_snapshot(
        &snap_unreadable,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(!blc_on);
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings
    );
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::UnverifiedUnreadableSettings
    );
    let snap_unknown_profile = SettingsSnapshot {
        settings: vec![
            make_obs(SettingKey::RgbBlc, SettingSource::Default, Some("1")),
            make_obs(
                SettingKey::RgbBlcPolicy,
                SettingSource::Default,
                Some("auto"),
            ),
            make_obs(SettingKey::ProfileRgbBlc, SettingSource::Unknown, None),
        ],
        ..SettingsSnapshot::default()
    };
    let (_, blc_on, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_unknown_profile, SettingsOrigin::Daemon);
    assert!(!blc_on);
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings
    );
    // Higher-priority env kill switch still settles unreadable settings.conf cleanly.
    std::env::set_var("IRLUME_RGB_BLC", "0");
    let (_, _, ctx) = resolve_camera_profiles_from_snapshot(
        &snap_unreadable,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::KillSwitchEnv
    );
    // IRLUME_RGB_BLC=1 + IRLUME_RGB_BLC_POLICY=boost also settles Tiers 1-2 past unreadable file.
    std::env::set_var("IRLUME_RGB_BLC", "1");
    std::env::set_var("IRLUME_RGB_BLC_POLICY", "boost");
    let (_, _, ctx) = resolve_camera_profiles_from_snapshot(
        &snap_unreadable,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::PolicyEnv(RgbBlcPolicy::Boost)
    );
    std::env::remove_var("IRLUME_RGB_BLC");
    std::env::remove_var("IRLUME_RGB_BLC_POLICY");

    // Verify formatting for DaemonEnvOverride, UnsupportedByRunningDaemon, and UnverifiedUnreadableSettings.
    let v3_matched = irlume_camera::profiles::CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 1,
        ignored: Vec::new(),
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: Some(3),
        selected_rgb: None,
        profile_rgb_blc_enabled: false,
        selected_rgb_blc: Some(
            irlume_camera::profiles::SelectedRgbBlcProfilePreference::SuppressedByRollbackValve {
                vid: "5986".into(),
                pid: "2113".into(),
                policy: irlume_camera::profiles::PreferredRgbBlc::Zero,
            },
        ),
    };
    let (_, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &v3_matched,
        crate::doctor::CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::DaemonEnvOverride,
            ..crate::doctor::CameraProfilesDoctorContext::default()
        },
    );
    assert!(
        detail.contains(
            "RGB BLC source: profile 5986:2113 preference zero suppressed by IRLUME_PROFILE_RGB_BLC=0/ignore (using compiled auto)"
        ),
        "{detail}"
    );
    let (_, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &v3_matched,
        crate::doctor::CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon,
            ..crate::doctor::CameraProfilesDoctorContext::default()
        },
    );
    assert!(
        detail.contains(
            "RGB BLC source: profile 5986:2113 preference zero not applied by running irlumed (older daemon ignores schema v3 profiles)"
        ),
        "{detail}"
    );
    assert!(!detail.contains("prefers zero"), "{detail}");
    let (_, detail) = crate::doctor::format_camera_profiles_summary_with_context(
        &v3_matched,
        crate::doctor::CameraProfilesDoctorContext {
            blc_disable_reason: ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings,
            blc_override: ProfileRgbBlcPrecedenceOverride::UnverifiedUnreadableSettings,
            ..crate::doctor::CameraProfilesDoctorContext::default()
        },
    );
    assert!(
        detail.contains(
            "RGB BLC source: profile 5986:2113 preference zero unverified (settings.conf unreadable; cannot determine effective BLC policy)"
        ),
        "{detail}"
    );
    assert!(!detail.contains("prefers zero"), "{detail}");

    // 2d. Older running daemon ignores the ENTIRE schema-v3 TOML file (including
    //     `preferred_rgb_format`), whereas schema-v2 `preferred_rgb_format` stays active!
    let (fmt_on_older, blc_on_older, ctx_older_daemon) =
        resolve_camera_profiles_from_snapshot(&snap_older_daemon, SettingsOrigin::Daemon);
    assert!(fmt_on_older && !blc_on_older);
    let (_, blc_on_local_older, ctx_local_older) =
        resolve_camera_profiles_from_snapshot(&snap_default, SettingsOrigin::LocalOlderDaemon);
    assert!(!blc_on_local_older);

    let v3_with_format_and_blc = irlume_camera::profiles::CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 1,
        ignored: Vec::new(),
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: Some(3),
        selected_rgb: Some(
            irlume_camera::profiles::SelectedRgbProfilePreference::Active {
                vid: "5986".into(),
                pid: "2113".into(),
                format: irlume_camera::profiles::PreferredRgbFormat::Mjpg,
                scope: irlume_camera::profiles::BusSpeedScope::Usb2,
            },
        ),
        profile_rgb_blc_enabled: false,
        selected_rgb_blc: Some(
            irlume_camera::profiles::SelectedRgbBlcProfilePreference::SuppressedByRollbackValve {
                vid: "5986".into(),
                pid: "2113".into(),
                policy: irlume_camera::profiles::PreferredRgbBlc::Zero,
            },
        ),
    };
    let v3_format_only = irlume_camera::profiles::CameraProfilesSummary {
        selected_rgb_blc: Some(
            irlume_camera::profiles::SelectedRgbBlcProfilePreference::NoRgbBlcPreference {
                vid: "5986".into(),
                pid: "2113".into(),
                schema_version: 3,
            },
        ),
        ..v3_with_format_and_blc.clone()
    };
    for ctx_old_case in [ctx_older_daemon, ctx_local_older] {
        for summary_v3 in [&v3_with_format_and_blc, &v3_format_only] {
            let (_, detail) = crate::doctor::format_camera_profiles_summary_with_context(
                summary_v3,
                ctx_old_case,
            );
            assert!(
                detail.contains(
                    "RGB format source: profile 5986:2113 v3 preference MJPG not applied by running irlumed (older daemon ignores schema v3 profiles)"
                ),
                "schema v3 preferred_rgb_format must not be reported active on older daemon: {detail}"
            );
            assert!(
                !detail.contains("prefers MJPG"),
                "older daemon must never claim schema v3 prefers MJPG: {detail}"
            );
        }
    }

    // Matching schema-v2 profile declaring preferred_rgb_format MUST still report active
    // against the same older daemon (which supports schema v2 profile_rgb_format).
    let v2_with_format = irlume_camera::profiles::CameraProfilesSummary {
        v1_count: 0,
        v2_count: 1,
        v3_count: 0,
        ignored: Vec::new(),
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: Some(2),
        selected_rgb: Some(
            irlume_camera::profiles::SelectedRgbProfilePreference::Active {
                vid: "04f2".into(),
                pid: "b6bf".into(),
                format: irlume_camera::profiles::PreferredRgbFormat::Mjpg,
                scope: irlume_camera::profiles::BusSpeedScope::Usb2,
            },
        ),
        profile_rgb_blc_enabled: false,
        selected_rgb_blc: Some(
            irlume_camera::profiles::SelectedRgbBlcProfilePreference::NoRgbBlcPreference {
                vid: "04f2".into(),
                pid: "b6bf".into(),
                schema_version: 2,
            },
        ),
    };
    let (_, detail_v2) = crate::doctor::format_camera_profiles_summary_with_context(
        &v2_with_format,
        ctx_older_daemon,
    );
    assert!(
        detail_v2.contains("RGB format source: profile 04f2:b6bf prefers MJPG (bus: usb2)"),
        "schema v2 preferred_rgb_format must stay active on older daemon supporting profile_rgb_format: {detail_v2}"
    );

    // 3. Explicit settings.conf rgb_blc_policy=auto preempts profile BLC; invalid does not.
    let snap_file_auto = SettingsSnapshot {
        settings: vec![make_obs(
            SettingKey::RgbBlcPolicy,
            SettingSource::File,
            Some("auto"),
        )],
        ..SettingsSnapshot::default()
    };
    let (_, _, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_file_auto, SettingsOrigin::Daemon);
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::PolicySettingsConf(RgbBlcPolicy::Auto)
    );
    let snap_file_invalid = SettingsSnapshot {
        settings: vec![make_obs(
            SettingKey::RgbBlcPolicy,
            SettingSource::Invalid,
            Some("auto"),
        )],
        ..SettingsSnapshot::default()
    };
    let (_, _, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_file_invalid, SettingsOrigin::Daemon);
    assert_eq!(ctx.blc_override, ProfileRgbBlcPrecedenceOverride::None);

    // 4. Authoritative SettingsOrigin::Daemon: daemon env overrides CANNOT be
    //    masked by invoking-shell env vars (e.g. shell IRLUME_RGB_BLC=1 or
    //    IRLUME_PROFILE_RGB_BLC=auto must not hide daemon IRLUME_RGB_BLC=0 /
    //    daemon IRLUME_PROFILE_RGB_BLC=ignore / daemon IRLUME_PROFILE_RGB_FORMAT=0).
    let snap_daemon_authoritative = SettingsSnapshot {
        settings: vec![
            make_obs(
                SettingKey::ProfileRgbFormat,
                SettingSource::EnvOverride,
                Some("ignore"),
            ),
            make_obs(
                SettingKey::ProfileRgbBlc,
                SettingSource::EnvOverride,
                Some("ignore"),
            ),
            make_obs(SettingKey::RgbBlc, SettingSource::EnvOverride, Some("0")),
            make_obs(
                SettingKey::RgbBlcPolicy,
                SettingSource::EnvOverride,
                Some("zero"),
            ),
        ],
        ..SettingsSnapshot::default()
    };
    std::env::set_var("IRLUME_RGB_BLC", "1");
    std::env::set_var("IRLUME_RGB_BLC_POLICY", "boost");
    std::env::set_var("IRLUME_PROFILE_RGB_BLC", "auto");
    std::env::set_var("IRLUME_PROFILE_RGB_FORMAT", "auto");
    let (fmt_on, blc_on, ctx) =
        resolve_camera_profiles_from_snapshot(&snap_daemon_authoritative, SettingsOrigin::Daemon);
    assert!(
        !fmt_on,
        "shell IRLUME_PROFILE_RGB_FORMAT=auto must not mask daemon override"
    );
    assert!(
        !blc_on,
        "shell IRLUME_PROFILE_RGB_BLC=auto must not mask daemon override"
    );
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::DaemonEnvOverride
    );
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::KillSwitchEnv,
        "shell IRLUME_RGB_BLC=1 must not mask daemon IRLUME_RGB_BLC=0"
    );

    // 5. Fallback origin (daemon stopped): invoking-shell env overrides
    //    apply and preserve exact `=0` vs `=ignore` token attribution.
    std::env::remove_var("IRLUME_RGB_BLC");
    std::env::set_var("IRLUME_PROFILE_RGB_BLC", "0");
    std::env::set_var("IRLUME_RGB_BLC_POLICY", "boost");
    let (_, blc_on, ctx) = resolve_camera_profiles_from_snapshot(
        &snap_default,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(!blc_on);
    assert_eq!(ctx.blc_disable_reason, ProfileRgbBlcDisableReason::EnvZero);
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::PolicyEnv(RgbBlcPolicy::Boost)
    );

    std::env::set_var("IRLUME_PROFILE_RGB_BLC", "ignore");
    let (_, blc_on, ctx) = resolve_camera_profiles_from_snapshot(
        &snap_default,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(!blc_on);
    assert_eq!(
        ctx.blc_disable_reason,
        ProfileRgbBlcDisableReason::EnvIgnore
    );

    std::env::set_var("IRLUME_RGB_BLC", "0");
    let (_, _, ctx) = resolve_camera_profiles_from_snapshot(
        &snap_default,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert_eq!(
        ctx.blc_override,
        ProfileRgbBlcPrecedenceOverride::KillSwitchEnv
    );
}

#[test]
fn doctor_profile_rgb_format_reports_unreadable_settings_and_ignore_env_accurately() {
    use crate::doctor::{
        format_camera_profiles_summary_with_context, resolve_camera_profiles_from_snapshot,
        ProfileRgbFormatDisableReason,
    };
    use irlume_camera::profiles::{
        CameraProfilesSummary, PreferredRgbFormat, SelectedRgbProfilePreference,
    };
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{
        SettingKey, SettingObservation, SettingSource, SettingsFileState, SettingsSnapshot,
    };

    struct EnvRestoreGuard {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvRestoreGuard {
        fn clear(vars: &[&'static str]) -> Self {
            let saved = vars.iter().map(|&k| (k, std::env::var_os(k))).collect();
            for &k in vars {
                std::env::remove_var(k);
            }
            Self { saved }
        }
    }

    impl Drop for EnvRestoreGuard {
        fn drop(&mut self) {
            for (k, prev) in &self.saved {
                match prev {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    let _lock = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _env_guard = EnvRestoreGuard::clear(&["IRLUME_PROFILE_RGB_FORMAT"]);

    let make_obs = |key: SettingKey, source: SettingSource, val: Option<&str>| SettingObservation {
        key: key.as_str().to_owned(),
        source,
        effective_value: val.map(str::to_owned),
        ..SettingObservation::default()
    };

    // 1. Unreadable settings.conf must NOT report profile_rgb_format_enabled = true.
    let snap_unreadable = SettingsSnapshot {
        file_state: SettingsFileState::Unreadable,
        settings: vec![make_obs(
            SettingKey::ProfileRgbFormat,
            SettingSource::Unreadable,
            None,
        )],
        ..SettingsSnapshot::default()
    };
    let (fmt_on, _, ctx_unreadable) = resolve_camera_profiles_from_snapshot(
        &snap_unreadable,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(
        !fmt_on,
        "unreadable settings.conf must not claim profile_rgb_format is enabled"
    );
    assert_eq!(
        ctx_unreadable.format_disable_reason,
        ProfileRgbFormatDisableReason::UnverifiedUnreadableSettings
    );

    let suppressed_summary = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 1,
        v3_count: 0,
        ignored: Vec::new(),
        load_error: None,
        profile_rgb_format_enabled: false,
        selected_schema_version: Some(2),
        selected_rgb: Some(SelectedRgbProfilePreference::SuppressedByEnv {
            vid: "04f2".into(),
            pid: "b6bf".into(),
            format: PreferredRgbFormat::Mjpg,
        }),
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: None,
    };
    let (_, detail_unreadable) =
        format_camera_profiles_summary_with_context(&suppressed_summary, ctx_unreadable);
    assert!(
        detail_unreadable.contains("unverified (settings.conf unreadable"),
        "{detail_unreadable}"
    );
    assert!(
        !detail_unreadable.contains("IRLUME_PROFILE_RGB_FORMAT=0"),
        "{detail_unreadable}"
    );

    let none_summary = CameraProfilesSummary {
        selected_rgb: None,
        ..suppressed_summary.clone()
    };
    let (_, detail_none_unreadable) =
        format_camera_profiles_summary_with_context(&none_summary, ctx_unreadable);
    assert!(
        detail_none_unreadable.contains(
            "schema v2/v3 preferred_rgb_format status unverified (settings.conf unreadable)"
        ),
        "{detail_none_unreadable}"
    );

    // 2. File unreadable with omitted observation still fails closed to unverified.
    let snap_unreadable_omitted = SettingsSnapshot {
        file_state: SettingsFileState::Unreadable,
        settings: Vec::new(),
        ..SettingsSnapshot::default()
    };
    let (fmt_on_omitted, _, _) = resolve_camera_profiles_from_snapshot(
        &snap_unreadable_omitted,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(!fmt_on_omitted);

    // 3. Local IRLUME_PROFILE_RGB_FORMAT=ignore reports `=ignore` (not `=0`), and
    //    `selected_rgb: None` mentions schema v2/v3.
    let snap_default = SettingsSnapshot {
        settings: vec![make_obs(
            SettingKey::ProfileRgbFormat,
            SettingSource::Default,
            Some("auto"),
        )],
        ..SettingsSnapshot::default()
    };
    std::env::set_var("IRLUME_PROFILE_RGB_FORMAT", "ignore");
    let (fmt_on_ignore, _, ctx_ignore) = resolve_camera_profiles_from_snapshot(
        &snap_default,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(!fmt_on_ignore);
    assert_eq!(
        ctx_ignore.format_disable_reason,
        ProfileRgbFormatDisableReason::EnvIgnore
    );
    let (_, detail_ignore) =
        format_camera_profiles_summary_with_context(&suppressed_summary, ctx_ignore);
    assert!(
        detail_ignore.contains("IRLUME_PROFILE_RGB_FORMAT=ignore"),
        "{detail_ignore}"
    );
    assert!(
        !detail_ignore.contains("IRLUME_PROFILE_RGB_FORMAT=0"),
        "{detail_ignore}"
    );
    let (_, detail_none_ignore) =
        format_camera_profiles_summary_with_context(&none_summary, ctx_ignore);
    assert!(
        detail_none_ignore.contains(
            "IRLUME_PROFILE_RGB_FORMAT=ignore (schema v2/v3 preferred_rgb_format disabled)"
        ),
        "{detail_none_ignore}"
    );

    // 4. Local IRLUME_PROFILE_RGB_FORMAT=0 still reports `=0`.
    std::env::set_var("IRLUME_PROFILE_RGB_FORMAT", "0");
    let (fmt_on_zero, _, ctx_zero) = resolve_camera_profiles_from_snapshot(
        &snap_default,
        SettingsOrigin::LocalDaemonUnavailable,
    );
    assert!(!fmt_on_zero);
    assert_eq!(
        ctx_zero.format_disable_reason,
        ProfileRgbFormatDisableReason::EnvZero
    );
    let (_, detail_zero) =
        format_camera_profiles_summary_with_context(&suppressed_summary, ctx_zero);
    assert!(
        detail_zero.contains("IRLUME_PROFILE_RGB_FORMAT=0"),
        "{detail_zero}"
    );
    std::env::remove_var("IRLUME_PROFILE_RGB_FORMAT");

    // 5. Daemon env override carrying canonical "ignore" reports `0/ignore` rather than fabricated `=0`.
    let snap_daemon_env = SettingsSnapshot {
        settings: vec![make_obs(
            SettingKey::ProfileRgbFormat,
            SettingSource::EnvOverride,
            Some("ignore"),
        )],
        ..SettingsSnapshot::default()
    };
    let (fmt_on_daemon_env, _, ctx_daemon_env) =
        resolve_camera_profiles_from_snapshot(&snap_daemon_env, SettingsOrigin::Daemon);
    assert!(!fmt_on_daemon_env);
    assert_eq!(
        ctx_daemon_env.format_disable_reason,
        ProfileRgbFormatDisableReason::DaemonEnvOverride
    );
    let (_, detail_daemon_env) =
        format_camera_profiles_summary_with_context(&suppressed_summary, ctx_daemon_env);
    assert!(
        detail_daemon_env.contains("IRLUME_PROFILE_RGB_FORMAT=0/ignore"),
        "{detail_daemon_env}"
    );
}

#[test]
fn negotiated_stream_line_labels_human_output_without_changing_json_detail() {
    let shown = "640x480@30.00fps YUYV";
    let floor = "640x480@7.5fps";

    for meets in [Some(true), Some(false), None] {
        let line = crate::doctor::format_negotiated_stream_line("RGB", shown, floor, meets);
        assert!(
            line.starts_with(&format!("[doctor] RGB stream (negotiated): {shown}")),
            "unexpected human line for {meets:?}: {line}"
        );
        assert!(!line.contains('\u{2014}'), "no em dash: {line}");

        let mut report = crate::doctor_report::Report::new(crate::doctor_report::Mode::Collect);
        crate::doctor::record_negotiated_stream_check(
            &mut report,
            "rgb-stream-hello-minimum",
            "RGB",
            shown,
            floor,
            meets,
        );
        let checks = report.into_checks();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].id, "rgb-stream-hello-minimum");
        assert_eq!(checks[0].detail.as_deref(), Some(shown));
        assert!(
            !checks[0]
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("(negotiated)"),
            "JSON check detail must remain unchanged"
        );
    }
}

#[test]
fn devices_from_flags_honors_either_flag_alone() {
    let sel = || Some(("/dev/sel-rgb".to_string(), "/dev/sel-ir".to_string()));
    // No flags: no override, and the selection must not even run.
    assert_eq!(
        devices_from_flags(None, None, || unreachable!("no probe without flags")),
        None
    );
    // Both flags: taken verbatim, selection not consulted.
    assert_eq!(
        devices_from_flags(Some("/dev/r"), Some("/dev/i"), || unreachable!()),
        Some(("/dev/r".into(), "/dev/i".into()))
    );
    // --ir alone: the half the operator named is honored, the partner
    // comes from the selection. This is the case that was silently
    // dropped: the flag vanished and capture ran on the default node.
    assert_eq!(
        devices_from_flags(None, Some("/dev/video6"), sel),
        Some(("/dev/sel-rgb".into(), "/dev/video6".into()))
    );
    // --rgb alone, symmetric.
    assert_eq!(
        devices_from_flags(Some("/dev/video4"), None, sel),
        Some(("/dev/video4".into(), "/dev/sel-ir".into()))
    );
}

#[test]
fn shell_single_quote_keeps_a_hostile_profile_name_in_one_argument() {
    // Profile names are user text, root can list another user's profiles,
    // and this crate prints commands for a person to copy. A name
    // carrying a quote would otherwise close the quoting and append its
    // own command to something an administrator runs (#291 review).
    let name = "Face'; touch /tmp/irlume-command-injection; #";
    let quoted = shell_single_quote(name);
    assert_eq!(
        quoted,
        "'Face'\"'\"'; touch /tmp/irlume-command-injection; #'"
    );
    // The escaped form is what a shell actually parses back as one
    // argument: confirmed by asking a shell, not by reading the string.
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("printf '%s' {quoted}"))
        .output()
        .expect("sh");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        name,
        "the shell must see exactly the original name, as one argument"
    );
    // Ordinary names are unchanged apart from the wrapping quotes.
    assert_eq!(shell_single_quote("Face Profile 1"), "'Face Profile 1'");
}

#[test]
fn flag_returns_the_value_following_the_name() {
    let a = argv(&["--user", "alice", "--scans", "5"]);
    assert_eq!(flag(&a, "--user"), Some("alice"));
    assert_eq!(flag(&a, "--scans"), Some("5"));
    assert_eq!(flag(&a, "--name"), None);
}

#[test]
fn flag_with_the_name_in_last_position_has_no_value() {
    let a = argv(&["enroll", "--reset"]);
    assert_eq!(flag(&a, "--reset"), None);
}

/// A value-taking flag given with no value is an omission, not an absence.
///
/// `enroll --scans` fired a real camera capture at the DEFAULT count while
/// the operator had asked for a number and lost it to the shell or a typo.
/// The same shape reaches `camera-tune --rounds`, which runs the IR emitter.
#[test]
fn a_value_flag_with_no_value_is_a_usage_error_not_the_default() {
    let argv = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

    // Absent: the caller's default applies.
    assert!(matches!(scans_flag(&argv(&["enroll"]), "enroll"), Ok(None)));
    // Given properly: that count.
    assert!(matches!(
        scans_flag(&argv(&["enroll", "--scans", "7"]), "enroll"),
        Ok(Some(7))
    ));
    assert!(matches!(
        scans_flag(&argv(&["enroll", "--scans=7"]), "enroll"),
        Ok(Some(7))
    ));
    // Dangling, in both spellings: refused, never the default.
    assert!(scans_flag(&argv(&["enroll", "--scans"]), "enroll").is_err());
    assert!(scans_flag(&argv(&["enroll", "--scans="]), "enroll").is_err());
    // Unparseable or zero stays a usage error, as before.
    assert!(scans_flag(&argv(&["enroll", "--scans", "abc"]), "enroll").is_err());
    assert!(scans_flag(&argv(&["enroll", "--scans", "0"]), "enroll").is_err());
}

#[test]
fn ordinary_enroll_parser_rejects_dangling_name_and_conflicting_modes() {
    let argv = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

    for bad in [
        &["enroll", "--name"][..],
        &["enroll", "--name="][..],
        &["enroll", "--name", "--reset"][..],
        &["enroll", "--name", "A", "--name", "B"][..],
        &["enroll", "--reset", "--add-camera"][..],
        &["enroll", "--add-camera", "--reset"][..],
        &["enroll", "--reset=1"][..],
        &["enroll", "--add-camera=1"][..],
        &["enroll", "--bogus"][..],
        &["enroll", "extra"][..],
    ] {
        assert!(
            parse_ordinary_enroll_args(&argv(bad)).is_err(),
            "must reject {bad:?}"
        );
    }

    let parsed = parse_ordinary_enroll_args(&argv(&[
        "enroll",
        "--user",
        "alice",
        "--name=--leading-hyphen",
        "--scans=4",
        "--reset",
    ]))
    .expect("valid hyphenated equals name with reset");
    assert_eq!(parsed.name.as_deref(), Some("--leading-hyphen"));
    assert_eq!(parsed.scans, Some(4));
    assert_eq!(parsed.mode, EnrollMode::New { reset: true });

    let add = parse_ordinary_enroll_args(&argv(&["enroll", "--add-camera", "--name=-work"]))
        .expect("valid add-camera with leading single hyphen");
    assert_eq!(add.name.as_deref(), Some("-work"));
    assert_eq!(add.mode, EnrollMode::AddCamera);
}

/// `--name=value` is as standard a spelling as `--name value`, and it used to
/// parse as ABSENT. That silence is what made it dangerous: `--user=alice`
/// left the flag looking unset, so the fallback named the invoking user and a
/// destructive per-user command acted on the wrong enrollment without a word.
#[test]
fn flag_reads_the_equals_spelling_and_only_for_an_exact_name() {
    let argv = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

    assert_eq!(flag(&argv(&["--user=alice"]), "--user"), Some("alice"));
    assert_eq!(flag(&argv(&["--user", "alice"]), "--user"), Some("alice"));
    // A value that itself contains '=' survives intact.
    assert_eq!(flag(&argv(&["--user=a=b"]), "--user"), Some("a=b"));
    // Empty after the '=' is a value that is present and empty, which the
    // caller's guard turns into a usage error rather than a silent fallback.
    assert_eq!(flag(&argv(&["--user="]), "--user"), Some(""));
    // A longer flag that merely STARTS with the name must not satisfy it.
    assert_eq!(flag(&argv(&["--username=alice"]), "--user"), None);
    assert_eq!(flag(&argv(&["--users=alice"]), "--user"), None);
    // Whichever spelling comes first wins, as with the repeated-flag rule.
    assert_eq!(
        flag(&argv(&["--user=first", "--user", "second"]), "--user"),
        Some("first")
    );

    // `flag_present` answers the question the guards ask: given at all?
    assert!(flag_present(&argv(&["--user=alice"]), "--user"));
    assert!(flag_present(&argv(&["--user="]), "--user"));
    assert!(flag_present(&argv(&["--user"]), "--user"));
    assert!(!flag_present(&argv(&["--username=alice"]), "--user"));
    assert!(!flag_present(&argv(&["list"]), "--user"));
}

#[test]
fn flag_takes_the_first_occurrence() {
    let a = argv(&["--user", "a", "--user", "b"]);
    assert_eq!(flag(&a, "--user"), Some("a"));
}

/// Every capture-mode case reports a fact, never a fault: a mode is a
/// strategy, so the state is Info (or Unknown when a non-root run cannot read
/// the root-only verdict), never Warn or Fail. Each line must name the mode
/// or the reason it is not known, because a support report is where this is
/// read, and it points an unmeasured pair at `camera-tune`, the command that
/// measures it (#100).
#[test]
fn capture_mode_report_names_the_mode_and_never_warns() {
    use crate::doctor_report::State;
    use irlume_camera::CaptureMode;

    for (obs, want) in [
        (
            CaptureModeReport::Measured(CaptureMode::Sequential, None),
            "sequential",
        ),
        (
            CaptureModeReport::Measured(CaptureMode::Concurrent, None),
            "concurrent",
        ),
    ] {
        let (state, line) = capture_mode_report_line(&obs);
        assert!(
            matches!(state, State::Info),
            "a measured mode is a fact, not a fault"
        );
        assert!(line.contains(want), "the line names the mode ({want})");
        assert!(line.contains("measured"), "and that it was measured");
    }

    let (state, line) = capture_mode_report_line(&CaptureModeReport::Unmeasured);
    assert!(matches!(state, State::Info));
    assert!(
        line.contains("default"),
        "an unmeasured pair is on the default"
    );
    assert!(
        line.contains("camera-tune"),
        "and is pointed at the command that measures it"
    );

    let (state, line) = capture_mode_report_line(&CaptureModeReport::NoIrPair);
    assert!(matches!(state, State::Info));
    assert!(line.contains("RGB-only"), "{line}");
    assert!(line.contains("does not apply"), "{line}");
    assert!(!line.contains("camera-tune"), "{line}");

    let (state, line) =
        capture_mode_report_line(&CaptureModeReport::Inconclusive("dim_scene".into()));
    assert!(matches!(state, State::Info));
    assert!(line.contains("inconclusive"), "{line}");
    assert!(line.contains("dim_scene"), "{line}");

    // Daemon-reported unreadable qualification explicitly notes sequential fallback,
    // while failed/denied/malformed RPCs report unknown schedule without claiming
    // sequential fallback (R2-DIAG-BUG-006).
    let (state, line) =
        capture_mode_report_line(&CaptureModeReport::Unreadable("corrupt metadata".into()));
    assert!(
        matches!(state, State::Unknown),
        "could-not-read must not be reported as an observation: {line}"
    );
    assert!(line.contains("safe sequential"), "{line}");

    let (state, line) = capture_mode_report_line(&CaptureModeReport::QueryUnavailable(
        "permission denied".into(),
    ));
    assert!(matches!(state, State::Unknown));
    assert!(
        line.contains("Capture schedule unknown; check daemon status"),
        "{line}"
    );
    assert!(
        !line.contains("safe sequential"),
        "failed RPC must not claim sequential fallback: {line}"
    );

    // The env override decides alone, in both directions, ahead of anything
    // stored, and the status comes from the daemon environment.
    for (seq, want) in [(true, "sequential"), (false, "concurrent")] {
        let (state, line) = capture_mode_report_line(&CaptureModeReport::Overridden(seq));
        assert!(matches!(state, State::Info));
        assert!(line.starts_with(want), "{line}");
        assert!(line.contains("IRLUME_SEQUENTIAL_CAPTURE"), "{line}");
        assert!(
            line.contains("daemon environment"),
            "must report the daemon's active environment: {line}"
        );
    }

    // The sequential line quotes the range that was measured, not the
    // ASUS end of it. The ASUS keeps 102% under concurrent capture, so it
    // is measured concurrent and never reaches this line at all.
    let (_, seq_line) =
        capture_mode_report_line(&CaptureModeReport::Measured(CaptureMode::Sequential, None));
    assert!(
        !seq_line.contains("700ms"),
        "700ms is the figure for a camera that never gets this verdict: {seq_line}"
    );
    assert!(seq_line.contains("1.3s"), "{seq_line}");

    let (state, line) = capture_mode_report_line(&CaptureModeReport::RuntimeDegraded(
        "concurrent_capture_failure".into(),
    ));
    assert!(matches!(state, State::Info));
    assert!(line.contains("daemon generation"), "{line}");
    assert!(line.contains("both streams"), "{line}");
    assert!(line.contains("camera-tune"), "{line}");

    let (state, line) = capture_mode_report_line(&CaptureModeReport::ContextChanged(
        "stored authority does not match the live context".into(),
    ));
    assert!(matches!(state, State::Info));
    assert!(line.contains("stream format"), "{line}");
    assert!(line.contains("safe sequential default"), "{line}");
    assert!(line.contains("sudo irlume camera-tune"), "{line}");
    assert!(!line.contains('\u{2014}'));
}

#[test]
fn daemon_capture_mode_states_map_without_collapsing_no_ir_or_inconclusive() {
    assert!(matches!(
        capture_mode_report_from_status(
            "sequential",
            "no-ir-pair",
            "no_ir_pair",
            Some("no IR".into()),
            None,
        ),
        CaptureModeReport::NoIrPair
    ));
    assert!(matches!(
        capture_mode_report_from_status(
            "sequential",
            "default",
            "inconclusive",
            Some("dim_scene".into()),
            None,
        ),
        CaptureModeReport::Inconclusive(reason) if reason == "dim_scene"
    ));
    assert!(matches!(
        capture_mode_report_from_status(
            "sequential",
            "default",
            "unqualified_no_authority",
            Some("no authority".into()),
            None,
        ),
        CaptureModeReport::Unmeasured
    ));
    assert!(matches!(
        capture_mode_report_from_status(
            "sequential",
            "default",
            "unqualified_context_changed",
            Some("stored authority does not match the live context".into()),
            None,
        ),
        CaptureModeReport::ContextChanged(reason) if reason.contains("does not match")
    ));
    assert!(matches!(
        capture_mode_report_from_status(
            "sequential",
            "default",
            "unreadable",
            Some("permission denied".into()),
            None,
        ),
        CaptureModeReport::Unreadable(reason) if reason == "permission denied"
    ));
}

/// The on/off word is positional. Scanning argv for it meant a flag value
/// could be mistaken for the setting, so `--user on` configured an account
/// named `on` instead of reporting a usage error.
#[test]
fn a_toggle_reads_its_value_positionally_not_from_anywhere_in_argv() {
    let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        toggle_value(&argv(&["eyes-open", "on"]), "eyes-open"),
        Some(true)
    );
    assert_eq!(
        toggle_value(
            &argv(&["eyes-open", "off", "--user", "someone"]),
            "eyes-open"
        ),
        Some(false)
    );
    // The bug: a username that happens to be `on` or `off`.
    assert_eq!(
        toggle_value(&argv(&["eyes-open", "--user", "on"]), "eyes-open"),
        None,
        "a --user VALUE must never be read as the setting"
    );
    assert_eq!(
        toggle_value(&argv(&["eyes-open", "--user", "off"]), "eyes-open"),
        None
    );
    // Contradictory input stays a usage error rather than first-wins.
    assert_eq!(
        toggle_value(&argv(&["eyes-open", "on", "off"]), "eyes-open"),
        None
    );
    assert_eq!(
        toggle_value(&argv(&["eyes-open", "off", "on"]), "eyes-open"),
        None
    );
    // Missing value, and a value that is neither word.
    assert_eq!(toggle_value(&argv(&["eyes-open"]), "eyes-open"), None);
    assert_eq!(
        toggle_value(&argv(&["eyes-open", "yes"]), "eyes-open"),
        None
    );
}

#[test]
fn user_arg_prefers_the_explicit_flag() {
    assert_eq!(user_arg(&argv(&["--user", "carol"])), "carol");
}

#[test]
fn user_arg_falls_back_to_env_user_when_flag_is_empty_or_absent() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    if unsafe { libc::geteuid() } == 0 {
        return; // the SUDO_USER preference only applies to root; not this run
    }
    let old_user = std::env::var_os("USER");
    let old_sudo = std::env::var_os("SUDO_USER");
    std::env::set_var("USER", "envuser");
    // A non-root process must ignore SUDO_USER (the root-only preference).
    std::env::set_var("SUDO_USER", "someoneelse");
    assert_eq!(user_arg(&argv(&["--user", ""])), "envuser");
    assert_eq!(user_arg(&[]), "envuser");
    match old_user {
        Some(v) => std::env::set_var("USER", v),
        None => std::env::remove_var("USER"),
    }
    match old_sudo {
        Some(v) => std::env::set_var("SUDO_USER", v),
        None => std::env::remove_var("SUDO_USER"),
    }
}

#[test]
fn json_f32_maps_non_finite_to_null() {
    assert_eq!(json_f32(1.5), serde_json::json!(1.5));
    assert_eq!(json_f32(0.0), serde_json::json!(0.0));
    assert_eq!(json_f32(f32::NAN), serde_json::Value::Null);
    assert_eq!(json_f32(f32::INFINITY), serde_json::Value::Null);
}

/// The three states must stay distinguishable in the trace. Two of them
/// were one: `ir_glint` is `None` both when no IR face was found and when
/// the peak railed, so a bare `map_or` reported "railed" on frames that
/// sampled no eye at all.
///
/// The emptiness assertions are the other half. The field carried the
/// numeric spec `{:>3.0}`, and precision on a non-numeric argument is a
/// maximum width, so every value printed blank. Anything this function
/// returns has to survive being formatted as a string (#398 review).
#[test]
fn the_glint_trace_field_separates_absent_railed_and_measured() {
    assert_eq!(format_ir_glint(false, None), "n/a");
    assert_eq!(format_ir_glint(true, None), "railed");
    assert_eq!(format_ir_glint(true, Some(126.0)), "126.0");
    // A face detected but no glint recorded is NOT the same as no face.
    assert_ne!(format_ir_glint(false, None), format_ir_glint(true, None));
    for s in [
        format_ir_glint(false, None),
        format_ir_glint(true, None),
        format_ir_glint(true, Some(126.0)),
    ] {
        assert!(!s.is_empty(), "the trace field must not render empty");
        assert!(!format!("{s:>6}").trim().is_empty());
    }
}

#[test]
fn darken_chip_scales_rounds_and_clamps() {
    assert_eq!(darken_chip(&[0, 100, 200, 255], 0.5), vec![0, 50, 100, 128]);
    assert_eq!(darken_chip(&[200], 2.0), vec![255], "must clamp at 255");
}

#[test]
fn blur_chip_keeps_uniform_images_and_spreads_a_point() {
    let n = 112usize;
    let uniform = vec![7u8; n * n * 3];
    assert_eq!(blur_chip(&uniform), uniform);

    // A single bright pixel becomes the 3x3 box average around it.
    let mut chip = vec![0u8; n * n * 3];
    chip[(5 * n + 5) * 3] = 90;
    let out = blur_chip(&chip);
    assert_eq!(out[(5 * n + 5) * 3], 10, "interior: 90 / 9 neighbours");
    assert_eq!(out[(4 * n + 4) * 3], 10, "diagonal neighbour sees it too");

    // At the corner only 4 pixels are in the window.
    let mut chip = vec![0u8; n * n * 3];
    chip[0] = 80;
    assert_eq!(blur_chip(&chip)[0], 20, "corner: 80 / 4 neighbours");
}

#[test]
fn collect_images_recurses_and_filters_extensions() {
    let dir = std::env::temp_dir().join(format!("irlume-collect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    for f in [
        "a.jpg",
        "b.PNG",
        "c.txt",
        "noext",
        "sub/d.bmp",
        "sub/e.jpeg",
    ] {
        std::fs::write(dir.join(f), b"x").unwrap();
    }
    let mut out = Vec::new();
    collect_images(&dir, &mut out);
    let mut names: Vec<String> = out
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["a.jpg", "b.PNG", "d.bmp", "e.jpeg"]);
    let _ = std::fs::remove_dir_all(&dir);

    // A missing directory yields nothing rather than an error.
    let mut out = Vec::new();
    collect_images(std::path::Path::new("/nonexistent/irlume-imgs"), &mut out);
    assert!(out.is_empty());
}

#[test]
fn drift_report_names_direction_gaps_and_missing_arms() {
    use irlume_camera::measurement as m;
    let round = |deltas: u32, span: u64, gap: u64, meets: bool| m::RateRound {
        deltas,
        timestamp_span_us: span,
        wall_clock_us: None,
        max_inter_frame_gap_us: Some(gap),
        continuity_errors: 0,
        meets_floor: meets,
    };
    let evidence = |rates: &[(u32, u64)]| {
        let rounds: Vec<m::RateRound> = rates
            .iter()
            .map(|&(d, s)| round(d, s, 72_000, true))
            .collect();
        m::RateEvidence::from_rounds(&rounds, 0).expect("valid")
    };
    let record =
        |method: &str, rates: Vec<(m::MeasuredRole, m::RateEvidence)>| m::MeasurementRecord {
            schema_version: m::MEASUREMENT_SCHEMA_VERSION,
            policy: m::AcceptancePolicy {
                policy_version: 1,
                min_completed_rounds: 2,
                max_failed_rounds: 0,
                max_inter_frame_gap_us: None,
                require_all_rounds_meet_floor: true,
            },
            tool_revision: "test".into(),
            measured_at_unix: 1,
            method: method.into(),
            stages: Vec::new(),
            rates,
            arm_failed_rounds: 0,
            acceptance: m::Acceptance {
                accepted: true,
                failures: Vec::new(),
            },
        };
    let reference = vec![record(
        "sequential",
        vec![
            (
                m::MeasuredRole::Rgb,
                evidence(&[(11, 690_000), (11, 690_000)]),
            ),
            (
                m::MeasuredRole::Ir,
                evidence(&[(15, 504_000), (15, 504_000)]),
            ),
        ],
    )];
    let fresh = vec![record(
        "sequential",
        vec![
            (
                m::MeasuredRole::Rgb,
                evidence(&[(11, 800_000), (11, 800_000)]),
            ),
            (
                m::MeasuredRole::Ir,
                evidence(&[(15, 504_000), (15, 504_000)]),
            ),
        ],
    )];
    let lines = measurement_drift_report(&reference, &fresh);
    assert!(lines
        .iter()
        .any(|l| l.contains("Rgb") && l.contains("slower")));
    assert!(lines.iter().any(|l| l.contains("Ir") && l.contains("same")));
    // A reference arm missing from the fresh run is named, not silently
    // skipped.
    let fresh_empty: Vec<m::MeasurementRecord> = Vec::new();
    let lines = measurement_drift_report(&reference, &fresh_empty);
    assert!(lines
        .iter()
        .any(|l| l.contains("no fresh sequential arm ran")));
}

/// What the fake gnome-keyring does with one control connection.
#[derive(Clone, Copy, Debug)]
enum Control {
    /// Apply the CHANGE and answer it, as gnome-keyring does.
    Answer,
    /// Apply the CHANGE, then close without answering. gnome-keyring
    /// changes the keyring before it writes the answer
    /// (`control_process` in gkd-control-server.c), so an answer can be
    /// lost after the change happened.
    ApplyThenDrop,
    /// Close without reading or applying anything.
    DropUnread,
    /// Read the credentials byte, then close without applying or
    /// answering, as gnome-keyring does for a client whose uid is not
    /// its own (`control_input` in gkd-control-server.c).
    ForeignUid,
}

thread_local! {
    /// The uid `control_client_uid` reports on this thread, so a test can
    /// pose as a user other than the one the fake gnome-keyring runs as.
    pub(super) static POSE_AS_UID: std::cell::Cell<Option<libc::uid_t>> =
        const { std::cell::Cell::new(None) };
}

/// The outcome of one `finish_token_arm` against the two fakes.
struct ArmRun {
    result: Result<(), String>,
    /// Each `ForgetPassword` and `DisarmKeyring` irlumed received, as
    /// `Request account`.
    forgets: Vec<String>,
    /// The login keyring's credential afterwards.
    keyring: zeroize::Zeroizing<Vec<u8>>,
    /// Control connections on which the fake gnome-keyring received at
    /// least the credentials byte (a `DropUnread` one reads nothing, so
    /// it never counts).
    requests: usize,
}

const ARM_PASSWORD: &[u8] = b"login-password";
const ARM_TOKEN: &[u8] = b"fresh-random-token";

/// Serve one control connection: parse the CHANGE, apply it to
/// `secret` when the current secret matches, and answer or not. Returns
/// whether the client sent anything.
fn serve_control(
    mut stream: std::os::unix::net::UnixStream,
    fate: Control,
    secret: &std::sync::Mutex<zeroize::Zeroizing<Vec<u8>>>,
) -> bool {
    use std::io::{Read, Write};
    if matches!(fate, Control::DropUnread) {
        return false;
    }
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut credentials = [0u8; 1];
    if matches!(fate, Control::ForeignUid) {
        return matches!(stream.read(&mut credentials), Ok(1));
    }
    stream.read_exact(&mut credentials).unwrap();
    let mut total = [0u8; 4];
    stream.read_exact(&mut total).unwrap();
    let mut packet = zeroize::Zeroizing::new(vec![0u8; u32::from_be_bytes(total) as usize - 4]);
    stream.read_exact(&mut packet).unwrap();
    let word = |at: usize| u32::from_be_bytes(packet[at..at + 4].try_into().unwrap()) as usize;
    assert_eq!(word(0), 2, "the arm sends only CHANGE");
    let current_len = word(4);
    let current = zeroize::Zeroizing::new(packet[8..8 + current_len].to_vec());
    let new_len = word(8 + current_len);
    let new =
        zeroize::Zeroizing::new(packet[12 + current_len..12 + current_len + new_len].to_vec());
    let code: u32 = {
        let mut keyring = secret.lock().unwrap();
        if *keyring == current {
            *keyring = new;
            0 // OK
        } else {
            1 // DENIED
        }
    };
    if matches!(fate, Control::Answer) {
        let mut reply = 8u32.to_be_bytes().to_vec();
        reply.extend_from_slice(&code.to_be_bytes());
        stream.write_all(&reply).unwrap();
    }
    true
}

/// Run `finish_token_arm` against a fake gnome-keyring whose login
/// keyring is keyed to `keyring`, and a fake irlumed. Each control
/// connection follows the next `script` entry; once the script runs out
/// the control socket is gone, as when gnome-keyring exits. An empty
/// script means no gnome-keyring in the session.
fn arm_against(keyring: &[u8], script: &[Control], minted: bool) -> ArmRun {
    against(keyring, script, || {
        finish_token_arm_in("testuser", ARM_PASSWORD, ARM_TOKEN, minted, || None)
    })
}

/// Run `action` against a fake gnome-keyring whose login keyring is keyed
/// to `keyring`, and a fake irlumed; see [`arm_against`].
fn against(
    keyring: &[u8],
    script: &[Control],
    action: impl FnOnce() -> Result<(), String>,
) -> ArmRun {
    use std::io::{BufRead, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "irlume-token-arm-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("keyring")).unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let secret = Arc::new(Mutex::new(zeroize::Zeroizing::new(keyring.to_vec())));
    let keyring_thread = (!script.is_empty()).then(|| {
        let control = irlume_common::gkr_wire::control_socket_path(&dir);
        let listener = std::os::unix::net::UnixListener::bind(&control).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (secret, stop, script) = (secret.clone(), stop.clone(), script.to_vec());
        std::thread::spawn(move || {
            let mut fates = script.into_iter();
            let mut requests = 0;
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let fate = fates.next().unwrap();
                        let last = fates.len() == 0;
                        if last {
                            // Gone before this connection closes, so the
                            // next connect already fails.
                            std::fs::remove_file(&control).unwrap();
                        }
                        requests += usize::from(serve_control(stream, fate, &secret));
                        if last {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => panic!("fake gnome-keyring accept: {e}"),
                }
            }
            requests
        })
    });

    // irlumed: records every ForgetPassword and DisarmKeyring, and answers
    // the second as an irlumed that does not know it. Other requests, such
    // as a detached TUI worker from another test reading IRLUME_SOCKET, get
    // an error and are not counted.
    let forgets = Arc::new(Mutex::new(Vec::new()));
    let daemon_sock = dir.join("irlumed.sock");
    let listener = std::os::unix::net::UnixListener::bind(&daemon_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let daemon_thread = {
        let (forgets, stop) = (forgets.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                            .unwrap();
                        let mut line = String::new();
                        if std::io::BufReader::new(&stream)
                            .read_line(&mut line)
                            .is_err()
                        {
                            continue;
                        }
                        let reply = match serde_json::from_str::<irlume_common::Request>(&line) {
                            Ok(irlume_common::Request::ForgetPassword { user }) => {
                                let seen = format!("ForgetPassword {user}");
                                forgets.lock().unwrap().push(seen);
                                irlume_common::Response::PasswordForgotten
                            }
                            Ok(irlume_common::Request::DisarmKeyring { user }) => {
                                let seen = format!("DisarmKeyring {user}");
                                forgets.lock().unwrap().push(seen);
                                irlume_common::Response::Error("bad request".into())
                            }
                            _ => irlume_common::Response::Error("not in this test".into()),
                        };
                        let _ = writeln!(stream, "{}", serde_json::to_string(&reply).unwrap());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => panic!("fake irlumed accept: {e}"),
                }
            }
        })
    };

    let saved_runtime = std::env::var_os("XDG_RUNTIME_DIR");
    let saved_socket = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("XDG_RUNTIME_DIR", &dir);
    std::env::set_var("IRLUME_SOCKET", &daemon_sock);
    let result = action();
    stop.store(true, Ordering::SeqCst);
    let requests = keyring_thread.map_or(0, |t| t.join().unwrap());
    daemon_thread.join().unwrap();
    for (name, saved) in [
        ("XDG_RUNTIME_DIR", saved_runtime),
        ("IRLUME_SOCKET", saved_socket),
    ] {
        match saved {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    let forgets = forgets.lock().unwrap().clone();
    let keyring = secret.lock().unwrap().clone();
    ArmRun {
        result,
        forgets,
        keyring,
        requests,
    }
}

/// gnome-keyring re-keys the login keyring to the fresh token, the
/// answer is lost and gnome-keyring then exits. The token is now the
/// only secret that opens the keyring, so its envelope must stay.
#[test]
fn a_minted_token_is_kept_when_the_rekey_answer_is_lost() {
    let run = arm_against(ARM_PASSWORD, &[Control::ApplyThenDrop], true);
    assert_eq!(*run.keyring, ARM_TOKEN, "the re-key reached the keyring");
    let err = run.result.expect_err("an unconfirmed re-key is not an arm");
    assert!(
        run.forgets.is_empty(),
        "no ForgetPassword while the keyring may be keyed to the token: {err}"
    );
    assert!(err.contains("kept"), "{err}");
    assert!(!err.contains("rolled back"), "{err}");
    assert!(
        err.contains("token disarm is currently unavailable"),
        "{err}"
    );
}

/// Every answer is lost while gnome-keyring keeps running: the re-key,
/// the token check and the password check all go unanswered.
#[test]
fn a_minted_token_is_kept_when_every_keyring_answer_is_lost() {
    let run = arm_against(ARM_PASSWORD, &[Control::ApplyThenDrop; 3], true);
    assert_eq!(*run.keyring, ARM_TOKEN, "the re-key reached the keyring");
    let err = run.result.expect_err("an unconfirmed re-key is not an arm");
    assert!(run.forgets.is_empty(), "{err}");
    assert!(err.contains("kept"), "{err}");
}

/// gnome-keyring confirms the re-key and only the check after it is
/// lost: the keyring is keyed to the token.
#[test]
fn a_minted_token_is_kept_when_only_the_check_answer_is_lost() {
    let run = arm_against(
        ARM_PASSWORD,
        &[Control::Answer, Control::ApplyThenDrop],
        true,
    );
    assert_eq!(*run.keyring, ARM_TOKEN);
    let err = run.result.expect_err("an unverified token is not an arm");
    assert!(run.forgets.is_empty(), "{err}");
    assert!(err.contains("kept"), "{err}");
}

/// A failed arm keeps the envelope even when this session's keyring
/// never took the token.
#[test]
fn a_minted_token_is_retained_when_this_keyring_never_took_it() {
    for (case, keyring, script) in [
        ("no gnome-keyring in the session", ARM_PASSWORD, &[][..]),
        (
            "gnome-keyring refuses the password",
            b"another-password".as_slice(),
            &[Control::Answer; 3][..],
        ),
        (
            "the re-key is lost unread and the password still opens the keyring",
            ARM_PASSWORD,
            &[Control::DropUnread, Control::Answer, Control::Answer][..],
        ),
        (
            "gnome-keyring refuses the re-key and the check's answer is lost",
            b"another-password".as_slice(),
            &[Control::Answer, Control::ApplyThenDrop][..],
        ),
    ] {
        let run = arm_against(keyring, script, true);
        assert_eq!(*run.keyring, keyring, "{case}: the keyring is unchanged");
        let err = run.result.expect_err(case);
        assert!(run.forgets.is_empty(), "{case}: {err}");
        assert!(err.contains("kept"), "{case}: {err}");
    }
}

/// gnome-keyring serves only its own uid: from any other it reads the
/// credentials byte and closes without applying or answering, as when
/// root runs the arm with the user's `XDG_RUNTIME_DIR`. Nothing is sent
/// to it, and the envelope is kept.
#[test]
fn a_minted_token_is_kept_when_gnome_keyring_runs_as_another_uid() {
    // SAFETY: takes no arguments, reads only this process's own
    // credentials, and is specified as always succeeding.
    let keyring_uid = unsafe { libc::geteuid() };
    POSE_AS_UID.with(|uid| uid.set(Some(keyring_uid.wrapping_add(1))));
    let run = arm_against(ARM_PASSWORD, &[Control::ForeignUid; 3], true);
    POSE_AS_UID.with(|uid| uid.set(None));
    assert_eq!(*run.keyring, ARM_PASSWORD, "the keyring is unchanged");
    let err = run.result.expect_err("another uid's keyring is not armed");
    assert!(run.forgets.is_empty(), "{err}");
    assert_eq!(run.requests, 0, "nothing is sent to it: {err}");
    assert!(err.contains("kept"), "{err}");
    assert!(err.contains(&format!("runs as uid {keyring_uid}")), "{err}");
}

/// A reused token may be the live credential: no failure deletes it.
#[test]
fn a_reused_token_is_never_rolled_back() {
    for script in [&[][..], &[Control::ApplyThenDrop; 3][..]] {
        let run = arm_against(ARM_PASSWORD, script, false);
        let err = run.result.expect_err("an unconfirmed re-key is not an arm");
        assert!(run.forgets.is_empty(), "{script:?}: {err}");
    }
}

#[test]
fn a_confirmed_rekey_arms_the_token() {
    let run = arm_against(ARM_PASSWORD, &[Control::Answer; 2], true);
    assert_eq!(run.result, Ok(()));
    assert_eq!(*run.keyring, ARM_TOKEN);
    assert!(run.forgets.is_empty());
}

/// A token arm from a session whose gnome-keyring the login screen
/// started and nothing initialized sends gnome-keyring nothing. A fresh
/// token and an earlier one are both kept.
#[test]
fn a_token_arm_in_a_session_without_an_initialized_gnome_keyring_sends_nothing() {
    let refusal = || Some(gkr_session::NOT_A_GNOME_SESSION.to_string());
    let run = against(ARM_PASSWORD, &[Control::Answer; 2], || {
        finish_token_arm_in("testuser", ARM_PASSWORD, ARM_TOKEN, true, refusal)
    });
    let err = run.result.expect_err("not armed");
    assert!(err.contains("not a GNOME session"), "{err}");
    assert!(err.contains("kept"), "{err}");
    assert!(run.forgets.is_empty(), "{err}");
    assert_eq!(run.requests, 0, "nothing is sent: {err}");
    assert_eq!(*run.keyring, ARM_PASSWORD, "{err}");

    let run = against(ARM_PASSWORD, &[Control::Answer; 2], || {
        finish_token_arm_in("testuser", ARM_PASSWORD, ARM_TOKEN, false, refusal)
    });
    let err = run.result.expect_err("not armed");
    assert!(err.contains("left in place"), "{err}");
    assert!(run.forgets.is_empty(), "{err}");
    assert_eq!(run.requests, 0, "{err}");
}

#[test]
fn failed_first_client_keeps_token_reused_successfully_by_second_client() {
    let run = against(ARM_PASSWORD, &[Control::Answer; 2], || {
        // A second arm completes with the same token, then the first arm
        // fails: the envelope stays, whatever `minted` says.
        finish_token_arm_in("testuser", ARM_PASSWORD, ARM_TOKEN, false, || None)?;
        finish_token_arm_in("testuser", ARM_PASSWORD, ARM_TOKEN, true, || {
            Some("first client's session is unavailable".into())
        })
    });
    assert!(run.result.is_err());
    assert_eq!(*run.keyring, ARM_TOKEN);
    assert!(
        run.forgets.is_empty(),
        "the token a completed arm uses stays sealed"
    );
}

#[test]
fn disarm_request_does_not_fall_back_to_legacy_delete() {
    let run = against(ARM_PASSWORD, &[], || {
        // The fake daemon rejects the new request. It would accept and
        // record a legacy ForgetPassword, which must never be sent.
        request_keyring_disarm("testuser").map(|_| ())
    });
    let error = run.result.unwrap_err();
    assert!(error.contains("newer irlumed"), "{error}");
    assert_eq!(run.forgets, ["DisarmKeyring testuser"]);
}

#[test]
fn decode_os_args_rejects_non_utf8_and_machine_route_skips_option_values() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    // Non-UTF-8 argument returns Err with machine-output detection preserved.
    let (cmd, _lossy) = super::decode_os_args(vec![
        OsString::from("login"),
        OsString::from("status"),
        OsString::from("--json"),
        OsString::from_vec(vec![b'a', 0xff]),
    ])
    .expect_err("invalid UTF-8 must error, never panic");
    assert_eq!(cmd, Some("login.status"));

    // Option values matching subcommand names must not hijack Machine API routing.
    let args: Vec<String> = ["login", "verify", "--transaction-id", "plan", "--json"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let (cmd, _) = super::machine_route(&args).expect("should route to login.verify");
    assert_eq!(cmd, "login.verify");

    let args2: Vec<String> = ["login", "rollback", "--transaction-id", "status", "--json"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let (cmd2, _) = super::machine_route(&args2).expect("should route to login.rollback");
    assert_eq!(cmd2, "login.rollback");

    // `--json` after `--` is positional, not a Machine API flag.
    let after_dd: Vec<String> = ["status", "--", "--json"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert!(super::machine_route(&after_dd).is_none());

    // Missing value before `--json` still routes to Machine API so JSON usage-error fires.
    let missing_val: Vec<String> = ["profiles", "list", "--user", "--json"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let (cmd3, _) = super::machine_route(&missing_val).expect("should route to profiles.list");
    assert_eq!(cmd3, "profiles.list");
}

#[test]
fn doctor_arg_parser_rejects_unknown_duplicate_and_dangling_flags() {
    let args = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    assert_eq!(parse_doctor_args(&args(&[])), Ok(false));
    assert_eq!(parse_doctor_args(&args(&["doctor"])), Ok(false));
    assert_eq!(parse_doctor_args(&args(&["doctor", "--check"])), Ok(true));
    assert_eq!(
        parse_doctor_args(&args(&["doctor", "--user", "alice"])),
        Ok(false)
    );
    assert_eq!(
        parse_doctor_args(&args(&["doctor", "--user=alice", "--check"])),
        Ok(true)
    );
    assert_eq!(
        parse_doctor_args(&args(&["doctor", "--check", "--user="])),
        Ok(true)
    );

    for bad in [
        &["doctor", "--chek"][..],
        &["doctor", "--check=1"][..],
        &["doctor", "--check", "--check"][..],
        &["doctor", "--user"][..],
        &["doctor", "--user", "--check"][..],
        &["doctor", "--user", "alice", "--user", "bob"][..],
        &["doctor", "extra"][..],
    ] {
        assert!(
            parse_doctor_args(&args(bad)).is_err(),
            "expected usage error for {bad:?}"
        );
    }
}

#[test]
fn doctor_tflite_outcome_reports_winning_path_or_loaded_path_unknown() {
    use crate::doctor_report::{Mode, Report, State};
    use irlume_vision::tflite::TfliteUnavailable;
    use std::path::Path;

    let mut r = Report::new(Mode::Collect);
    report_tflite_runtime_outcome(
        &mut r,
        Ok(Some(Path::new("/usr/lib64/libtensorflowlite_c.so"))),
    );
    report_tflite_runtime_outcome(&mut r, Ok(None));
    let invalid = TfliteUnavailable::OverrideInvalid {
        path: "relative/lib.so".into(),
        reason: "must be an absolute path".into(),
    };
    report_tflite_runtime_outcome(&mut r, Err(&invalid));
    let not_found = TfliteUnavailable::NotFound {
        attempts: vec![(
            std::path::PathBuf::from("/usr/share/irlume/tflite/libtensorflowlite_c.so"),
            "missing".into(),
        )],
    };
    report_tflite_runtime_outcome(&mut r, Err(&not_found));

    let checks = r.into_checks();
    assert_eq!(checks[0].state, State::Pass);
    assert_eq!(
        checks[0].detail.as_deref(),
        Some("/usr/lib64/libtensorflowlite_c.so")
    );
    assert_eq!(checks[1].state, State::Pass);
    assert_eq!(checks[1].detail.as_deref(), Some("loaded, path unknown"));
    assert_eq!(checks[2].state, State::Fail);
    assert_eq!(checks[3].state, State::Warn);
}

#[test]
fn doctor_onnx_checks_treat_missing_assets_as_info_under_active_litert() {
    use crate::doctor_report::State;
    use irlume_common::backend::Backend;

    let missing_err = Err("not found".to_owned());
    let (litert_state, litert_detail, litert_human) = onnxruntime_check_outcome(
        "system libonnxruntime.so",
        &missing_err,
        Some(Backend::LiteRt),
    );
    assert_eq!(litert_state, State::Info);
    assert!(
        litert_detail.contains("LiteRT is confirmed active"),
        "{litert_detail}"
    );
    assert!(!litert_human.contains("UNUSABLE"), "{litert_human}");

    let (hybrid_state, _, _) = onnxruntime_check_outcome(
        "system libonnxruntime.so",
        &missing_err,
        Some(Backend::Hybrid),
    );
    assert_eq!(hybrid_state, State::Fail);

    let (unconfirmed_state, _, _) =
        onnxruntime_check_outcome("system libonnxruntime.so", &missing_err, None);
    assert_eq!(unconfirmed_state, State::Fail);

    let stage = crate::models::StageStatus {
        stage: "recognition",
        file: Some("glintr100.onnx"),
        resolved: None,
        required: true,
    };
    let (litert_stage, litert_line) =
        stage_model_check(&stage, "glintr100.onnx", Some(Backend::LiteRt));
    assert_eq!(litert_stage, State::Info);
    assert!(
        litert_line.contains("Hybrid fallback only"),
        "{litert_line}"
    );
    let (hybrid_stage, _) = stage_model_check(&stage, "glintr100.onnx", Some(Backend::Hybrid));
    assert_eq!(hybrid_stage, State::Fail);
}

#[test]
fn doctor_camera_checks_report_unknown_on_listing_failure_while_preserving_positive_evidence() {
    use crate::doctor_report::State;

    // Failed /dev listing with zero classified nodes -> Unknown (not Fail!),
    // so --check does not count a failure.
    let (state, detail) = camera_nodes_check(false, true, false, true);
    assert_eq!(state, State::Unknown);
    assert!(detail.unwrap().contains("incomplete or failed"));

    // Partial listing with RGB only (no IR seen) -> Unknown (cannot rule out IR).
    let (state, _) = camera_nodes_check(false, false, false, true);
    assert_eq!(state, State::Unknown);

    // Positive IR evidence (classified or hardened) still passes even with partial listing error.
    assert_eq!(camera_nodes_check(true, false, false, true).0, State::Pass);
    assert_eq!(camera_nodes_check(false, true, true, true).0, State::Pass);

    // Clean scan retains Fail on empty and Warn on RGB-only.
    assert_eq!(camera_nodes_check(false, true, false, false).0, State::Fail);
    assert_eq!(
        camera_nodes_check(false, false, false, false).0,
        State::Warn
    );

    // ir-node-access: listing error with empty rows must be Unknown, never negative Info.
    let (state, detail) = ir_node_access_check(&[], true);
    assert_eq!(state, State::Unknown);
    assert!(detail.contains("incomplete or failed"), "{detail}");

    // Clean empty rows still produce Info.
    let (state, _) = ir_node_access_check(&[], false);
    assert_eq!(state, State::Info);

    // Positive Warn stays Warn even if listing was partial; Pass downgrades to Unknown.
    let warn_rows = vec![(State::Warn, "5986:1141: shared".to_owned())];
    let (state, detail) = ir_node_access_check(&warn_rows, true);
    assert_eq!(state, State::Warn);
    assert!(detail.contains("incomplete"), "{detail}");
    let pass_rows = vec![(State::Pass, "5986:1141: hardened".to_owned())];
    let (state, _) = ir_node_access_check(&pass_rows, true);
    assert_eq!(state, State::Unknown);
}

#[test]
fn doctor_enrollment_and_store_errors_stay_unknown_and_sanitized() {
    use crate::doctor_report::State;
    use irlume_common::{OperationErrorCode, OutcomeCause, Response};

    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error("store metadata corrupted".into()))),
        DaemonQueryFailure::StoreError
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "failed to open store: Permission denied (os error 13)".into()
        ))),
        DaemonQueryFailure::StoreError
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "recovery_status requires root (peer uid 1000)".into()
        ))),
        DaemonQueryFailure::PermissionRefused
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "irlumed is still starting (loading models); retry, or use your password".into()
        ))),
        DaemonQueryFailure::DaemonStarting
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::OperationError {
            code: OperationErrorCode::OperationFailed,
            retryable: true,
            cause: Some(OutcomeCause::DaemonStarting),
        })),
        DaemonQueryFailure::DaemonStarting
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "daemon busy: too many open connections".into()
        ))),
        DaemonQueryFailure::DaemonBusy
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error("bad request".into()))),
        DaemonQueryFailure::DaemonUnsupported
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "not authorized to query 'alice'".into()
        ))),
        DaemonQueryFailure::PermissionRefused
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::OperationError {
            code: OperationErrorCode::NotAuthorized,
            retryable: false,
            cause: None,
        })),
        DaemonQueryFailure::PermissionRefused
    );
    assert_eq!(
        classify_daemon_query_failure(&Err(std::io::ErrorKind::PermissionDenied.into())),
        DaemonQueryFailure::SocketAccessDenied
    );
    assert_eq!(
        classify_daemon_query_failure(&Err(std::io::ErrorKind::NotFound.into())),
        DaemonQueryFailure::Unreachable
    );
    // R2-DIAG-BUG-021: daemon-side store file Permission denied must be StoreError,
    // never misclassified as caller account authorization refusal.
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "failed to read profile store: Permission denied (os error 13)".into()
        ))),
        DaemonQueryFailure::StoreError
    );
    assert_eq!(
        classify_daemon_query_failure(&Ok(Response::Error(
            "not authorized to query 'other'".into()
        ))),
        DaemonQueryFailure::PermissionRefused
    );

    for (failure, expected_phrase) in [
        (DaemonQueryFailure::DaemonStarting, "still starting"),
        (DaemonQueryFailure::DaemonBusy, "daemon is busy"),
        (DaemonQueryFailure::DaemonUnsupported, "predates this query"),
    ] {
        let (human, machine) = recovery_unknown_lines("alice", failure);
        assert!(human.contains(expected_phrase), "{failure:?}: {human}");
        assert!(
            !human.contains("store") && !human.contains("metadata"),
            "{failure:?} must not blame storage: {human}"
        );
        assert!(machine.contains(expected_phrase), "{failure:?}: {machine}");
        assert!(!machine.contains("alice"), "{failure:?}: {machine}");
        let enroll_detail = enrollment_unknown_detail(failure);
        assert!(
            enroll_detail.contains(expected_phrase)
                && !enroll_detail.contains("store")
                && !enroll_detail.contains("metadata"),
            "{failure:?}: {enroll_detail}"
        );
    }

    let (human, machine) = recovery_unknown_lines("alice", DaemonQueryFailure::StoreError);
    assert!(human.contains("store or metadata error"), "{human}");
    assert!(!human.contains("daemon not reachable"), "{human}");
    assert!(!machine.contains("alice"), "{machine}");

    let unknown_store = EnrollmentObservation::Unknown(DaemonQueryFailure::StoreError);
    let empty = EnrollmentObservation::Known {
        enrolled: false,
        ir_ratio_calibrated: false,
        camera_groups: Vec::new(),
        camera_store_error: None,
    };
    let populated_uncalibrated = EnrollmentObservation::Known {
        enrolled: true,
        ir_ratio_calibrated: false,
        camera_groups: Vec::new(),
        camera_store_error: None,
    };

    // IR calibration: unknown store on IR pair is Unknown (never Info "not applicable").
    let (state, detail) = ir_calibration_check(&unknown_store, true);
    assert_eq!(state, State::Unknown);
    assert!(detail.unwrap().contains("store or metadata error"));
    assert_eq!(ir_calibration_check(&empty, true).0, State::Info);
    assert_eq!(
        ir_calibration_check(&populated_uncalibrated, true).0,
        State::Warn
    );
    assert_eq!(ir_calibration_check(&unknown_store, false).0, State::Info);

    // Login wiring: independently established active wiring still Passes; unwired + unknown store is Unknown.
    assert_eq!(login_wiring_check(true, &unknown_store).0, State::Pass);
    assert_eq!(login_wiring_check(false, &unknown_store).0, State::Unknown);
    assert_eq!(login_wiring_check(false, &empty).0, State::Info);
    assert_eq!(
        login_wiring_check(false, &populated_uncalibrated).0,
        State::Warn
    );
}

#[test]
fn doctor_requires_admin_reason_applies_only_to_actual_privilege_refusals() {
    use crate::doctor_report::{CheckReason, State};
    use irlume_common::Response;

    // TpmReadiness privilege refusal vs timeout / absent / older daemon.
    let refused = tpm_readiness(|_| {
        Ok(Response::Error(
            "TPM readiness requires root (peer uid 1000)".into(),
        ))
    });
    assert!(refused.privilege_refused);
    for reply in [
        Ok(Response::Error("bad request".into())),
        Ok(Response::Error("TPM handle busy".into())),
        Err(std::io::ErrorKind::TimedOut.into()),
        Err(std::io::ErrorKind::NotFound.into()),
    ] {
        let report = tpm_readiness(|_| reply);
        assert!(!report.privilege_refused);
    }

    // tpm_check_report: ConfiguredUnverified carries RequiresAdmin on root refusal,
    // not on older-daemon "bad request".
    let configured_status = |_: &irlume_common::Request| {
        Ok(Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present: true,
            key_present: true,
        })
    };
    let (state, _, _, reason) = tpm_check_report(
        None,
        "alice",
        &Ok(Response::Error(
            "TPM readiness requires root (peer uid 1000)".into(),
        )),
        configured_status,
    );
    assert_eq!(state, State::Unknown);
    assert_eq!(reason, Some(CheckReason::RequiresAdmin));

    let (state, _, _, reason) = tpm_check_report(
        None,
        "alice",
        &Ok(Response::Error("bad request".into())),
        configured_status,
    );
    assert_eq!(state, State::Unknown);
    assert_eq!(reason, None);

    // Unanswered with account-naming refusal keeps account name out of machine detail.
    let (_, human, detail, reason) = tpm_check_report(
        None,
        "secret-account-name",
        &Ok(Response::Error(
            "TPM readiness requires root (peer uid 1000)".into(),
        )),
        |_| {
            Ok(Response::Error(
                "not authorized to query 'secret-account-name'".into(),
            ))
        },
    );
    assert!(human.contains("gave no TPM answer"), "{human}");
    let detail = detail.expect("sanitized detail");
    assert!(!detail.contains("secret-account-name"), "{detail}");
    assert_eq!(reason, None);

    // pcr7-binding: NotRoot -> RequiresAdmin; NoSecurityfs / Unreadable -> None.
    assert_eq!(
        pcr7_binding_check_with_reason(&EventLogRead::NotRoot).2,
        Some(CheckReason::RequiresAdmin)
    );
    assert_eq!(
        pcr7_binding_check_with_reason(&EventLogRead::NoSecurityfs).2,
        None
    );
    assert_eq!(
        pcr7_binding_check_with_reason(&EventLogRead::Unreadable("I/O error".into())).2,
        None
    );

    // Emitter stores: EACCES/EPERM -> RequiresAdmin; EIO/ENOTDIR -> None.
    assert_eq!(
        emitter_unreadable_reason(
            "/var/lib/irlume/emitter-journal: Permission denied (os error 13)"
        ),
        Some(CheckReason::RequiresAdmin)
    );
    assert_eq!(
        emitter_unreadable_reason(
            "/var/lib/irlume/emitter-journal: Operation not permitted (os error 1)"
        ),
        Some(CheckReason::RequiresAdmin)
    );
    assert_eq!(
        emitter_unreadable_reason(
            "/var/lib/irlume/emitter-journal: Input/output error (os error 5)"
        ),
        None
    );
    assert_eq!(
        emitter_unreadable_reason("/var/lib/irlume/emitter-journal: Not a directory (os error 20)"),
        None
    );
}
