// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The payload environment contract is one table with three readers: the
//! daemon's preflight, the daemon's start-up and the transaction's admission
//! of the loaded units (ADR-0043 §5).

use irlume_common::backend_env::{
    check_payload_env, contract_keys, payload_relevant, unrelated_keys, Refusal,
};
use irlume_common::backend_platform::{ARCH, DEBIAN_12};
use std::ffi::OsString;

fn environment(entries: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    entries
        .iter()
        .map(|(key, value)| (OsString::from(key), OsString::from(value)))
        .collect()
}

/// Exactly the keys of the contract are payload-relevant. A loaded unit's
/// `Environment=` entry with such a key is refused by the admission whatever
/// its value, so a key the table lacks must never be named and a key it has
/// must never be missed.
#[test]
fn backend_env_names_exactly_the_keys_of_the_contract() {
    let keys = contract_keys().collect::<Vec<_>>();
    assert_eq!(keys.len(), 13, "{keys:?}");
    assert_eq!(
        keys.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        [
            "IRLUME_BLAZE_MODEL",
            "IRLUME_CONFIG_DIR",
            "IRLUME_DET_MODEL",
            "IRLUME_IR_ADAPTER",
            "IRLUME_MESH_MODEL",
            "IRLUME_MODEL",
            "IRLUME_PAD_IR",
            "IRLUME_PAD_IR_MODEL",
            "IRLUME_PAD_VIT",
            "IRLUME_SOCKET",
            "IRLUME_TFLITE_LIB",
            "IRLUME_VIT_PAD_MODEL",
            "ORT_DYLIB_PATH",
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
    );
    for key in &keys {
        assert!(payload_relevant(key), "{key} is a row of the contract");
    }
    // Documented settings and everything else are not: the admission lets an
    // unrelated variable through to the admission's other rules.
    for key in [
        "IRLUME_LOG",
        "IRLUME_TCTI",
        "IRLUME_SRK_HANDLE",
        "IRLUME_RGB_DEVICE",
        "TPM2TOOLS_TCTI",
        "PATH",
        "LD_LIBRARY_PATH",
        "HOME",
        "IRLUME_MODEL_EXTRA",
        "irlume_model",
        "IRLUME_PAD",
        "",
    ] {
        assert!(!payload_relevant(key), "{key:?}");
    }
}

/// The readers share the behaviour the daemon was already checked against.
#[test]
fn backend_env_refuses_a_contract_row_and_names_its_subject() {
    let stock: Vec<(&str, &str)> = DEBIAN_12.stock_exec_env().to_vec();
    assert_eq!(
        check_payload_env(environment(&stock), DEBIAN_12.units),
        Ok(())
    );
    // The runtime row is the family's: Arch's stock environment is admitted
    // with Arch's units, and Debian's runtime path is not.
    assert_eq!(
        check_payload_env(environment(&ARCH.stock_exec_env()), ARCH.units),
        Ok(())
    );
    assert_eq!(
        check_payload_env(environment(&stock), ARCH.units),
        Err(Refusal::Value("ORT_DYLIB_PATH"))
    );
    assert_eq!(check_payload_env(environment(&[]), DEBIAN_12.units), Ok(()));
    for (key, value, subject) in [
        (
            "IRLUME_IR_ADAPTER",
            "/etc/irlume/ir_adapter.onnx",
            "IRLUME_IR_ADAPTER",
        ),
        ("IRLUME_MODEL", "/etc/irlume/custom.onnx", "IRLUME_MODEL"),
        ("IRLUME_PAD_IR", "off", "RGB or IR PAD disabled"),
        ("IRLUME_SOCKET", "/run/other.sock", "IRLUME_SOCKET"),
    ] {
        let mut entries = stock.clone();
        entries.extend([(key, value)]);
        assert_eq!(
            check_payload_env(environment(&entries), DEBIAN_12.units)
                .unwrap_err()
                .subject(),
            subject,
            "{key}"
        );
    }
    assert_eq!(
        unrelated_keys(environment(&[
            ("IRLUME_LOG", "debug"),
            ("PATH", "/usr/bin"),
            ("TPM2TOOLS_TCTI", "device:/dev/tpmrm0"),
            ("IRLUME_MODEL", "/etc/irlume/face.onnx"),
        ]))
        .map(|key| key.to_string_lossy().into_owned())
        .collect::<Vec<_>>(),
        ["IRLUME_LOG", "TPM2TOOLS_TCTI"]
    );
    assert_eq!(Refusal::PadOff.subject(), "RGB or IR PAD disabled");
}
