// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The payload environment contract (ADR-0043 §5).
//!
//! One table is the LiteRT payload's contract and nothing else. Three readers
//! share it: the daemon's camera-free preflight, the daemon's start-up under
//! an explicit LiteRT selection, and the transaction that admits a loaded
//! service unit before it enables LiteRT. A variable outside the table is
//! every reader's to admit.

use crate::backend_platform::StockUnits;
use crate::config::{falsy, truthy};
use std::ffi::OsString;

/// The Hybrid model variables, each with the daemon's default path and the
/// packaged file: an override may name either.
const MODEL_PATHS: [(&str, &str, &str); 6] = [
    (
        "IRLUME_DET_MODEL",
        "/etc/irlume/det.onnx",
        "/usr/share/irlume/models/face_detection_yunet_2023mar.onnx",
    ),
    (
        "IRLUME_MODEL",
        "/etc/irlume/face.onnx",
        "/usr/share/irlume/models/glintr100.onnx",
    ),
    (
        "IRLUME_MESH_MODEL",
        "/etc/irlume/face_landmarks_detector.tflite",
        "/usr/share/irlume/models/face_landmarks_detector.tflite",
    ),
    (
        "IRLUME_BLAZE_MODEL",
        "/etc/irlume/blaze_face_short_range.onnx",
        "/usr/share/irlume/models/blaze_face_short_range.onnx",
    ),
    (
        "IRLUME_VIT_PAD_MODEL",
        "/etc/irlume/liveness_vit.onnx",
        "/usr/share/irlume/models/liveness_vit.onnx",
    ),
    (
        "IRLUME_PAD_IR_MODEL",
        "/etc/irlume/flir.onnx",
        "/usr/share/irlume/models/flir.onnx",
    ),
];
/// The TFLite runtime override the preflight tolerates beside none.
const LEGACY_RUNTIME: &str = "/usr/share/irlume/tflite/libtensorflowlite_c.so";

/// One variable of the LiteRT payload's environment contract
/// (ADR-0043 §5). The contract is the preflight's and nothing else: an
/// explicit LiteRT selection refuses a value outside its row and permits
/// every other variable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Contract {
    /// A Hybrid model path: absent, the daemon's default or the packaged file.
    Model {
        key: &'static str,
        default: &'static str,
        packaged: &'static str,
    },
    /// Must be absent: the IR adapter is a Hybrid-only setting.
    Absent { key: &'static str },
    /// Absent, or exactly the admitted value.
    Admitted {
        key: &'static str,
        value: &'static str,
    },
    /// Absent, or exactly the ORT runtime path of the host's family.
    OrtRuntime { key: &'static str },
    /// A PAD kill switch: absent or affirmative, never off and never other text.
    PadSwitch { key: &'static str },
}

impl Contract {
    const fn key(self) -> &'static str {
        match self {
            Self::Model { key, .. }
            | Self::Absent { key }
            | Self::OrtRuntime { key }
            | Self::PadSwitch { key } => key,
            Self::Admitted { key, .. } => key,
        }
    }

    fn check(self, value: &std::ffi::OsStr, units: &StockUnits) -> Result<(), Refusal> {
        let admitted = |choices: &[&str]| {
            choices
                .iter()
                .any(|choice| value.as_encoded_bytes() == choice.as_bytes())
        };
        match self {
            Self::Model {
                key,
                default,
                packaged,
            } => {
                if admitted(&[default, packaged]) {
                    Ok(())
                } else {
                    Err(Refusal::Value(key))
                }
            }
            Self::Absent { key } => Err(Refusal::Present(key)),
            Self::Admitted { key, value } => {
                if admitted(&[value]) {
                    Ok(())
                } else {
                    Err(Refusal::Value(key))
                }
            }
            Self::OrtRuntime { key } => {
                if admitted(&[units.ort_dylib_path]) {
                    Ok(())
                } else {
                    Err(Refusal::Value(key))
                }
            }
            Self::PadSwitch { key } => {
                let text = value.to_string_lossy();
                match (falsy(&text), truthy(&text)) {
                    (false, true) => Ok(()),
                    (true, _) => Err(Refusal::PadOff),
                    (false, false) => Err(Refusal::Unrecognized(key)),
                }
            }
        }
    }
}

/// The payload's environment contract, the only variables an explicit
/// LiteRT selection constrains. The preflight and the daemon's start-up
/// check this one table. The socket variable belongs to it because it names
/// the path the daemon's socket watchdog checks, whichever listener is
/// served.
static PAYLOAD_ENV_CONTRACT: [Contract; 13] = [
    Contract::Model {
        key: MODEL_PATHS[0].0,
        default: MODEL_PATHS[0].1,
        packaged: MODEL_PATHS[0].2,
    },
    Contract::Model {
        key: MODEL_PATHS[1].0,
        default: MODEL_PATHS[1].1,
        packaged: MODEL_PATHS[1].2,
    },
    Contract::Model {
        key: MODEL_PATHS[2].0,
        default: MODEL_PATHS[2].1,
        packaged: MODEL_PATHS[2].2,
    },
    Contract::Model {
        key: MODEL_PATHS[3].0,
        default: MODEL_PATHS[3].1,
        packaged: MODEL_PATHS[3].2,
    },
    Contract::Model {
        key: MODEL_PATHS[4].0,
        default: MODEL_PATHS[4].1,
        packaged: MODEL_PATHS[4].2,
    },
    Contract::Model {
        key: MODEL_PATHS[5].0,
        default: MODEL_PATHS[5].1,
        packaged: MODEL_PATHS[5].2,
    },
    Contract::Absent {
        key: "IRLUME_IR_ADAPTER",
    },
    Contract::Admitted {
        key: "IRLUME_TFLITE_LIB",
        value: LEGACY_RUNTIME,
    },
    Contract::OrtRuntime {
        key: "ORT_DYLIB_PATH",
    },
    Contract::PadSwitch {
        key: "IRLUME_PAD_VIT",
    },
    Contract::PadSwitch {
        key: "IRLUME_PAD_IR",
    },
    Contract::Admitted {
        key: "IRLUME_CONFIG_DIR",
        value: "/etc/irlume",
    },
    Contract::Admitted {
        key: "IRLUME_SOCKET",
        value: crate::SOCKET_PATH,
    },
];

/// How the environment breaks a row of the contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// A value the row does not admit.
    Value(&'static str),
    /// A variable that must be absent.
    Present(&'static str),
    /// A PAD switch that is off.
    PadOff,
    /// A PAD switch with text that is neither off nor on.
    Unrecognized(&'static str),
}

impl Refusal {
    /// The subject of the refusal, in the preflight's wording.
    #[must_use]
    pub fn subject(self) -> &'static str {
        match self {
            Self::Value(key) | Self::Present(key) | Self::Unrecognized(key) => key,
            Self::PadOff => "RGB or IR PAD disabled",
        }
    }
}

/// Check an environment against the payload contract. Every variable
/// outside the table is permitted: unrelated `IRLUME_*` and TPM settings
/// included. The `ORT_DYLIB_PATH` row admits exactly the ORT runtime path
/// of `units`, the stock units of the host's family.
///
/// # Errors
/// The first row the environment breaks, naming its subject and never a value.
pub fn check_payload_env(
    environment: impl IntoIterator<Item = (OsString, OsString)>,
    units: &StockUnits,
) -> Result<(), Refusal> {
    for (key, value) in environment {
        if let Some(row) = PAYLOAD_ENV_CONTRACT.iter().find(|row| key == row.key()) {
            row.check(value.as_os_str(), units)?;
        }
    }
    Ok(())
}

/// The keys of the contract, one per row, in the table's order.
pub fn contract_keys() -> impl Iterator<Item = &'static str> {
    PAYLOAD_ENV_CONTRACT.iter().map(|row| row.key())
}

/// Whether `key` names a row of the contract, exactly and with its case.
/// The transaction's admission of a loaded unit refuses an `Environment=`
/// entry with such a key whatever its value: the entry could change what the
/// preflight validated.
#[must_use]
pub fn payload_relevant(key: &str) -> bool {
    contract_keys().any(|row| row == key)
}

/// The `IRLUME_*` and TPM variables the contract does not constrain. The
/// daemon journals these by name and never by value.
pub fn unrelated_keys(
    environment: impl IntoIterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = OsString> {
    environment.into_iter().map(|(key, _)| key).filter(|key| {
        let bytes = key.as_encoded_bytes();
        (bytes.starts_with(b"IRLUME_")
            || [b"TPM" as &[u8], b"TCTI", b"SRK"]
                .iter()
                .any(|needle| bytes.windows(needle.len()).any(|w| w == *needle)))
            && !PAYLOAD_ENV_CONTRACT.iter().any(|row| *key == *row.key())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The payload contract in the vendor unit's own environment.
    fn stock_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        crate::backend_platform::DEBIAN_12
            .stock_exec_env()
            .iter()
            .map(|(key, value)| {
                (
                    std::ffi::OsString::from(key),
                    std::ffi::OsString::from(value),
                )
            })
            .collect()
    }

    fn check(environment: &[(&str, &str)]) -> Result<(), Refusal> {
        check_payload_env(
            stock_environment()
                .into_iter()
                .chain(environment.iter().map(|(key, value)| {
                    (
                        std::ffi::OsString::from(key),
                        std::ffi::OsString::from(value),
                    )
                })),
            crate::backend_platform::DEBIAN_12.units,
        )
    }

    #[test]
    fn backend_payload_contract_admits_only_its_own_variables() {
        assert_eq!(check(&[]), Ok(()));
        // The preflight runs in an administrator's shell, where none of the
        // contract's variables need be set.
        let shell: Result<(), Refusal> = check_payload_env(
            [(std::ffi::OsString::from("PATH"), "/usr/bin".into())],
            crate::backend_platform::DEBIAN_12.units,
        );
        assert_eq!(shell, Ok(()));

        // Documented settings outside the contract are admitted: `irlume logs
        // debug on` installs the first as a drop-in, and the next two are TPM knobs.
        for admitted in [
            ("IRLUME_LOG", "debug"),
            ("IRLUME_TCTI", "device:/dev/tpmrm0"),
            ("IRLUME_SRK_HANDLE", "0x81000001"),
            ("IRLUME_RGB_DEVICE", "/dev/video9"),
            ("LD_LIBRARY_PATH", "/opt/other"),
            ("TPM2TOOLS_TCTI", "device:/dev/tpmrm0"),
        ] {
            assert_eq!(check(&[admitted]), Ok(()), "{admitted:?}");
        }
        // The contract's own variables also pass with an admitted value or
        // none at all.
        for admitted in [
            (
                "IRLUME_TFLITE_LIB",
                "/usr/share/irlume/tflite/libtensorflowlite_c.so",
            ),
            ("IRLUME_PAD_VIT", "1"),
            ("IRLUME_PAD_IR", "true"),
            ("IRLUME_MODEL", "/etc/irlume/face.onnx"),
            ("IRLUME_SOCKET", "/run/irlume.sock"),
        ] {
            assert_eq!(check(&[admitted]), Ok(()), "{admitted:?}");
        }

        // Each row refuses what it does not admit, and names its subject.
        for (key, value, subject) in [
            (
                "IRLUME_IR_ADAPTER",
                "/etc/irlume/ir_adapter.onnx",
                "IRLUME_IR_ADAPTER",
            ),
            ("IRLUME_MODEL", "/etc/irlume/custom.onnx", "IRLUME_MODEL"),
            ("IRLUME_VIT_PAD_MODEL", "", "IRLUME_VIT_PAD_MODEL"),
            (
                "IRLUME_DET_MODEL",
                "/usr/share/irlume/models/other.onnx",
                "IRLUME_DET_MODEL",
            ),
            ("IRLUME_TFLITE_LIB", "/tmp/runtime", "IRLUME_TFLITE_LIB"),
            (
                "ORT_DYLIB_PATH",
                "/opt/other/libonnxruntime.so",
                "ORT_DYLIB_PATH",
            ),
            ("IRLUME_PAD_VIT", "0", "RGB or IR PAD disabled"),
            ("IRLUME_PAD_IR", "off", "RGB or IR PAD disabled"),
            ("IRLUME_PAD_VIT", "maybe", "IRLUME_PAD_VIT"),
            ("IRLUME_CONFIG_DIR", "/fixture", "IRLUME_CONFIG_DIR"),
            // The socket variable moves the socket watchdog's path.
            ("IRLUME_SOCKET", "/tmp/other.sock", "IRLUME_SOCKET"),
        ] {
            assert_eq!(
                check(&[(key, value)]).unwrap_err().subject(),
                subject,
                "{key}={value:?}"
            );
        }
    }

    #[test]
    fn the_ort_row_admits_only_the_family_path() {
        use crate::backend_platform::{StockUnits, DEBIAN_12};
        let ort = |value: &str, units: &StockUnits| {
            check_payload_env(
                [(
                    std::ffi::OsString::from("ORT_DYLIB_PATH"),
                    std::ffi::OsString::from(value),
                )],
                units,
            )
        };
        let debian = "/opt/irlume/onnxruntime/lib/libonnxruntime.so";
        let system = "/usr/lib/libonnxruntime.so";
        assert_eq!(ort(debian, DEBIAN_12.units), Ok(()));
        assert_eq!(
            ort(system, DEBIAN_12.units),
            Err(Refusal::Value("ORT_DYLIB_PATH"))
        );

        let other = StockUnits {
            ort_dylib_path: system,
            ..*DEBIAN_12.units
        };
        assert_eq!(ort(system, &other), Ok(()));
        assert_eq!(ort(debian, &other), Err(Refusal::Value("ORT_DYLIB_PATH")));
    }

    #[test]
    fn backend_payload_contract_names_the_packaged_models() {
        use crate::backend_platform::DEBIAN_12;
        // Every stock model variable is a row of the contract, with the
        // packaged file as the override it admits.
        for (key, packaged) in DEBIAN_12.stock_exec_env().iter().take(6) {
            let admitted = PAYLOAD_ENV_CONTRACT.iter().find_map(|row| match row {
                Contract::Model {
                    key: name,
                    packaged: stock,
                    ..
                } if name == key => Some(*stock),
                _ => None,
            });
            assert_eq!(admitted, Some(*packaged), "{key}");
        }
        // The socket variable is a row too, admitting only the packaged path.
        let socket = PAYLOAD_ENV_CONTRACT
            .iter()
            .find(|row| row.key() == "IRLUME_SOCKET");
        assert!(
            matches!(
                socket,
                Some(Contract::Admitted {
                    value: "/run/irlume.sock",
                    ..
                })
            ),
            "{socket:?}"
        );
    }

    #[test]
    fn backend_payload_unrelated_keys_name_irlume_and_tpm_variables_only() {
        let names = |environment: &[(&str, &str)]| {
            unrelated_keys(environment.iter().map(|(key, value)| {
                (
                    std::ffi::OsString::from(key),
                    std::ffi::OsString::from(value),
                )
            }))
            .map(|key| key.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&[
                ("IRLUME_MODEL", "/usr/share/irlume/models/glintr100.onnx"),
                ("IRLUME_PAD_IR", "0"),
                ("PATH", "/usr/bin"),
                ("IRLUME_LOG", "debug"),
                ("TPM2TOOLS_TCTI", "device:/dev/tpmrm0"),
                ("IRLUME_TCTI", "device:/dev/tpmrm0"),
            ]),
            ["IRLUME_LOG", "TPM2TOOLS_TCTI", "IRLUME_TCTI"]
        );
        assert!(names(&[("HOME", "/root"), ("IRLUME_MODEL", "x"), ("USER", "root")]).is_empty());
    }
}
