// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Internal preflight, the factory reserved for transactional activation,
//! and the payload environment contract they share with daemon start-up.

use irlume_common::backend::{Backend, Selection};
use irlume_common::{
    config::{falsy, truthy},
    Error, Result,
};
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) type BuiltEngine = (
    irlume_auth::Engine,
    irlume_common::PadModelStatus,
    irlume_common::PadModelStatus,
);

pub(super) fn build_selected(
    config: &crate::EngineBuildConfig,
    selection: Selection,
    recognizer: Option<irlume_common::HashedModel>,
) -> Result<BuiltEngine> {
    if selection.backend == Backend::Hybrid {
        let (engine, rgb_pad, ir_pad) = match recognizer {
            Some(recognizer) => crate::build_engine_from_config(config, Some(recognizer)),
            None => crate::rebuild_engine_from_config(config),
        }?;
        return Ok((engine.with_hybrid_selection(selection)?, rgb_pad, ir_pad));
    }

    #[cfg(feature = "litert-backend")]
    {
        enabled::installed_factory(config, selection)?.build()
    }
    #[cfg(not(feature = "litert-backend"))]
    {
        let _ = (config, selection);
        Err(Error::Policy(
            "this irlumed build has no LiteRT backend".into(),
        ))
    }
}

pub(super) fn rebuild_after_panic<T>(
    selection: Selection,
    ready: &AtomicBool,
    build: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if selection.backend == Backend::LiteRt {
        ready.store(false, Ordering::Release);
        return Ok(build().unwrap_or_else(|error| {
            // The panicked request's attempt is not filed first (its worker
            // files it after this call returns). That loses no retry
            // accounting: the charge was taken when the request registered
            // (`retry_throttle::FaceAttempt::begin`), and a reservation that
            // never completes keeps it, as
            // `cumulative_reservation_survives_abandoned_requests` pins.
            // Only the attempt record's history line is lost (ADR-0030 §5).
            crate::jout_err!("irlumed: selected LiteRT engine rebuild failed ({error}); stopping face authentication");
            std::process::exit(1);
        }));
    }
    build()
}

pub(super) fn preflight(no_extra_args: bool) -> Result<()> {
    // SAFETY: geteuid takes no arguments and has no pointer or ownership effects.
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::NotAuthorized(
            "LiteRT payload check requires root".into(),
        ));
    }
    if !no_extra_args {
        return Err(Error::Policy(
            "LiteRT payload check takes no arguments".into(),
        ));
    }
    #[cfg(feature = "litert-backend")]
    {
        enabled::preflight()
    }
    #[cfg(not(feature = "litert-backend"))]
    Err(Error::Policy(
        "this irlumed build has no LiteRT backend".into(),
    ))
}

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
/// (ADR-0042 §5). The contract is the preflight's and nothing else: an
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
    /// A PAD kill switch: absent or affirmative, never off and never other text.
    PadSwitch { key: &'static str },
}

impl Contract {
    const fn key(self) -> &'static str {
        match self {
            Self::Model { key, .. } | Self::Absent { key } | Self::PadSwitch { key } => key,
            Self::Admitted { key, .. } => key,
        }
    }

    fn check(self, value: &std::ffi::OsStr) -> std::result::Result<(), Refusal> {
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
    Contract::Admitted {
        key: "ORT_DYLIB_PATH",
        value: irlume_common::backend_receipt::STOCK_EXEC_ENV[7].1,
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
        value: irlume_common::SOCKET_PATH,
    },
];

/// How the environment breaks a row of the contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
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
    pub(super) fn subject(self) -> &'static str {
        match self {
            Self::Value(key) | Self::Present(key) | Self::Unrecognized(key) => key,
            Self::PadOff => "RGB or IR PAD disabled",
        }
    }
}

/// Check an environment against the payload contract. Every variable
/// outside the table is permitted: unrelated `IRLUME_*` and TPM settings
/// included.
pub(super) fn check_payload_env(
    environment: impl IntoIterator<Item = (OsString, OsString)>,
) -> std::result::Result<(), Refusal> {
    for (key, value) in environment {
        if let Some(row) = PAYLOAD_ENV_CONTRACT.iter().find(|row| key == row.key()) {
            row.check(value.as_os_str())?;
        }
    }
    Ok(())
}

/// The `IRLUME_*` and TPM variables the contract does not constrain. The
/// daemon journals these by name and never by value.
pub(super) fn unrelated_keys(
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

#[cfg(feature = "litert-backend")]
mod enabled {
    use super::*;
    use crate::EngineBuildConfig;
    use irlume_auth::{litert::VerifiedLiteRtPayload, Engine};
    use irlume_common::PadModelStatus;
    use std::{
        fs::{self, File, OpenOptions},
        io::{ErrorKind, Read as _},
        os::{
            fd::AsRawFd as _,
            unix::fs::{MetadataExt as _, OpenOptionsExt as _},
        },
        path::Path,
    };

    const RUNTIME_ROOT: &str = "/usr/lib/irlume/litert-v1";
    const MODEL_ROOT: &str = "/usr/share/irlume/litert-v1";
    /// Where a Hybrid install may keep its IR adapter. LiteRT refuses one.
    const DEFAULT_ADAPTER: &str = "/etc/irlume/ir_adapter.onnx";

    pub(super) fn preflight() -> Result<()> {
        // Production paths are fixed. The Hybrid overrides, the PAD keys and
        // the adapter are read here only to refuse a conflicting configuration.
        check_active_model_config()?;
        verify_litert_payload(Path::new(RUNTIME_ROOT), Path::new(MODEL_ROOT))?
            .load_models()?
            .smoke()
    }

    /// The payload environment contract and the two facts that are not
    /// environment: the PAD keys of `settings.conf`, and no adapter file at
    /// the implicit location.
    pub(super) fn check_active_model_config() -> Result<()> {
        check_payload_env(std::env::vars_os()).map_err(|refused| conflict(refused.subject()))?;
        let settings = read_pad_settings()?;
        for key in ["pad_vit", "pad_ir"] {
            // The existing settings grammar uses the first nonempty assignment.
            let configured = settings
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .filter_map(|line| line.split_once('='))
                .find_map(|(name, value)| {
                    (name.trim() == key && !value.trim().is_empty()).then(|| value.trim())
                });
            match configured {
                // The environment contract has already answered for its own switches.
                Some(value) if falsy(value) => return Err(conflict("RGB or IR PAD disabled")),
                Some(value) if !truthy(value) => return Err(conflict(key)),
                _ => {}
            }
        }
        // Even an adapter installed at the old implicit location is active
        // under hybrid. Never silently remove it or feed it LiteRT embeddings.
        match fs::symlink_metadata(DEFAULT_ADAPTER) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            _ => Err(conflict("IR adapter")),
        }
    }

    fn conflict(key: &str) -> Error {
        Error::Policy(format!("LiteRT is incompatible with {key}"))
    }

    fn read_pad_settings() -> Result<String> {
        const LIMIT: u64 = 64 * 1024;
        let root = Path::new("/etc/irlume");
        if std::env::var_os("IRLUME_CONFIG_DIR").is_some_and(|path| path != root.as_os_str()) {
            return Err(conflict("IRLUME_CONFIG_DIR"));
        }
        // The two fixed ancestors are root-only. Reject an unexpected link
        // or writable config path without opening its target.
        for path in [Path::new("/etc"), root] {
            let meta = match fs::symlink_metadata(path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(String::new()),
                Err(_) => return Err(conflict("settings.conf")),
            };
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(conflict("settings.conf"));
            }
        }
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(root.join("settings.conf"))
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(String::new()),
            Err(_) => return Err(conflict("settings.conf")),
        };
        let meta = file.metadata().map_err(|_| conflict("settings.conf"))?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > LIMIT {
            return Err(conflict("settings.conf"));
        }
        let mut text = String::new();
        File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .and_then(|file| file.take(LIMIT + 1).read_to_string(&mut text))
            .map_err(|_| conflict("settings.conf"))?;
        if text.len() as u64 > LIMIT {
            return Err(conflict("settings.conf"));
        }
        Ok(text)
    }

    pub(super) fn verify_litert_payload(
        runtime_root: &Path,
        model_root: &Path,
    ) -> Result<VerifiedLiteRtPayload> {
        VerifiedLiteRtPayload::verify(runtime_root, model_root)
    }

    /// Immutable construction inputs shared by initial load and panic rebuild.
    pub(crate) struct LiteRtEngineFactory<'a> {
        config: &'a EngineBuildConfig,
        selection: Selection,
        runtime_root: &'a Path,
        model_root: &'a Path,
    }

    pub(super) fn installed_factory(
        config: &EngineBuildConfig,
        selection: Selection,
    ) -> Result<LiteRtEngineFactory<'_>> {
        LiteRtEngineFactory::new(
            config,
            selection,
            Path::new(RUNTIME_ROOT),
            Path::new(MODEL_ROOT),
        )
    }

    impl<'a> LiteRtEngineFactory<'a> {
        pub(crate) fn new(
            config: &'a EngineBuildConfig,
            selection: Selection,
            runtime_root: &'a Path,
            model_root: &'a Path,
        ) -> Result<Self> {
            if selection.backend != Backend::LiteRt || selection.generation == [0; 16] {
                return Err(conflict("an absent or non-LiteRT selection"));
            }
            Ok(Self {
                config,
                selection,
                runtime_root,
                model_root,
            })
        }

        pub(crate) fn build(&self) -> Result<(Engine, PadModelStatus, PadModelStatus)> {
            check_active_model_config()?;
            let payload = verify_litert_payload(self.runtime_root, self.model_root)?;
            self.build_litert_engine(payload)
        }

        fn build_litert_engine(
            &self,
            payload: VerifiedLiteRtPayload,
        ) -> Result<(Engine, PadModelStatus, PadModelStatus)> {
            let mut models = payload.load_models()?;
            models.smoke()?;
            let engine = Engine::from_litert_models(models, self.selection)?
                .with_devices(&self.config.rgb_dev, &self.config.ir_dev);
            Ok((engine, PadModelStatus::Loaded, PadModelStatus::Loaded))
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "litert-backend")]
    use super::enabled::{verify_litert_payload, LiteRtEngineFactory};
    use super::*;

    use crate::{build_engine_from_config, EngineBuildConfig};
    use irlume_common::{
        backend::{Backend, Selection},
        PadModelStatus,
    };

    fn stock_config() -> EngineBuildConfig {
        EngineBuildConfig {
            det: "/etc/irlume/det.onnx".into(),
            model: "/etc/irlume/face.onnx".into(),
            adapter: "/etc/irlume/ir_adapter.onnx".into(),
            adapter_required: false,
            mesh: "/etc/irlume/face_landmarks_detector.tflite".into(),
            blaze: "/etc/irlume/blaze_face_short_range.onnx".into(),
            vit_pad: "/etc/irlume/liveness_vit.onnx".into(),
            pad_ir: "/etc/irlume/flir.onnx".into(),
            rgb_dev: "/dev/irlume-test-no-rgb".into(),
            ir_dev: "/dev/irlume-test-no-ir".into(),
        }
    }

    #[test]
    fn backend_default_factory_unchanged_without_optional_payload() {
        let _guard = crate::tests::env_lock();
        let model = |name| format!("{}/../../models/{name}", env!("CARGO_MANIFEST_DIR"));
        let config = EngineBuildConfig {
            det: model("face_detection_yunet_2023mar.onnx"),
            model: model("glintr100.onnx"),
            adapter: "/dev/irlume-missing-adapter".into(),
            mesh: model("face_landmarks_detector.tflite"),
            blaze: model("blaze_face_short_range.onnx"),
            vit_pad: model("liveness_vit.onnx"),
            pad_ir: model("flir.onnx"),
            ..stock_config()
        };
        let (engine, rgb_pad, ir_pad) = build_engine_from_config(&config, None).unwrap();
        assert_eq!(engine.profile_selection().backend, Backend::Hybrid);
        assert_eq!(engine.profile_selection().generation, [0; 16]);
        assert_eq!(engine.enrollment_store().backend(), Backend::Hybrid);
        assert_eq!(
            (rgb_pad, ir_pad),
            (PadModelStatus::Loaded, PadModelStatus::Loaded)
        );
        assert!(!engine.has_ir_adapter());

        let restored = Selection {
            backend: Backend::Hybrid,
            generation: [44; 16],
        };
        let store = engine.enrollment_store();
        assert!(engine
            .with_hybrid_selection(Selection {
                backend: Backend::LiteRt,
                ..restored
            })
            .is_err());
        let verified = irlume_common::HashedModel::new(std::fs::read(&config.model).unwrap());
        for recognizer in [Some(verified), None] {
            let (active, _, _) = super::build_selected(&config, restored, recognizer).unwrap();
            assert_eq!(active.profile_selection(), restored);
            assert_eq!(active.enrollment_store(), store);
        }
    }

    /// The payload contract in the vendor unit's own environment.
    fn stock_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        irlume_common::backend_receipt::STOCK_EXEC_ENV
            .iter()
            .map(|(key, value)| {
                (
                    std::ffi::OsString::from(key),
                    std::ffi::OsString::from(value),
                )
            })
            .collect()
    }

    fn check(environment: &[(&str, &str)]) -> std::result::Result<(), super::Refusal> {
        check_payload_env(
            stock_environment()
                .into_iter()
                .chain(environment.iter().map(|(key, value)| {
                    (
                        std::ffi::OsString::from(key),
                        std::ffi::OsString::from(value),
                    )
                })),
        )
    }

    #[test]
    fn backend_payload_contract_admits_only_its_own_variables() {
        assert_eq!(check(&[]), Ok(()));
        // The preflight runs in an administrator's shell, where none of the
        // contract's variables need be set.
        let shell: std::result::Result<(), super::Refusal> =
            check_payload_env([(std::ffi::OsString::from("PATH"), "/usr/bin".into())]);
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
    fn backend_payload_contract_names_the_packaged_models() {
        use irlume_common::backend_receipt::STOCK_EXEC_ENV;
        // Every stock model variable is a row of the contract, with the
        // packaged file as the override it admits.
        for (key, packaged) in STOCK_EXEC_ENV.iter().take(6) {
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

    #[cfg(feature = "litert-backend")]
    #[test]
    fn backend_litert_requires_supported_and_pinned_assets() {
        let config = stock_config();
        assert!(
            LiteRtEngineFactory::new(
                &config,
                irlume_common::backend::Selection {
                    backend: Backend::LiteRt,
                    generation: [9; 16],
                },
                "/not-opened".as_ref(),
                "/not-opened".as_ref()
            )
            .is_ok(),
            "a LiteRT record may build; the rows it must satisfy are checked at build time"
        );
        for selection in [
            irlume_common::backend::Selection {
                backend: Backend::Hybrid,
                generation: [9; 16],
            },
            irlume_common::backend::Selection {
                backend: Backend::LiteRt,
                generation: [0; 16],
            },
        ] {
            assert!(LiteRtEngineFactory::new(
                &config,
                selection,
                "/not-opened".as_ref(),
                "/not-opened".as_ref()
            )
            .is_err());
        }
    }

    #[cfg(feature = "litert-backend")]
    #[test]
    #[ignore = "requires the private pinned payload in a root-mapped device-free sandbox"]
    fn backend_litert_rebuild_stays_in_selected_space() {
        use irlume_common::backend::Selection;
        use std::{fs, path::Path};

        let selection = Selection {
            backend: Backend::LiteRt,
            generation: [9; 16],
        };
        let config = stock_config();
        let runtime_dir = Path::new("/opt/litert-negative/rebuild");
        fs::create_dir(runtime_dir).unwrap();
        let runtime = runtime_dir.join("libtensorflowlite_c.so");
        fs::copy("/opt/litert-test/runtime/libtensorflowlite_c.so", &runtime).unwrap();
        let factory = LiteRtEngineFactory::new(
            &config,
            selection,
            runtime_dir,
            Path::new("/opt/litert-test/models"),
        )
        .unwrap();
        let (mut engine, rgb_pad, ir_pad) = factory.build().unwrap();
        assert_eq!(
            (rgb_pad, ir_pad),
            (PadModelStatus::Loaded, PadModelStatus::Loaded)
        );
        assert_eq!(engine.profile_selection(), selection);
        assert_eq!(engine.enrollment_store().backend(), Backend::LiteRt);
        assert_eq!(
            engine.embed_space(),
            "embed:dee3c724145eddcebe9593c0676a370f0621999dbc544373b18b02ec92946982"
        );
        engine.expect_profile_generation(Some([0; 16]));
        assert!(engine.validate_profile_publication().is_err());
        drop(engine);
        let (engine, rgb_pad, ir_pad) = factory.build().unwrap();
        assert_eq!(engine.profile_selection(), selection);
        assert_eq!(engine.enrollment_store().backend(), Backend::LiteRt);
        assert_eq!(
            (rgb_pad, ir_pad),
            (PadModelStatus::Loaded, PadModelStatus::Loaded)
        );
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        assert!(maps.contains("irlume-litert-runtime"));
        assert!(!maps.contains("libonnxruntime"));
        drop(engine);
        let len = fs::metadata(&runtime).unwrap().len();
        let replacement = runtime_dir.join("replacement");
        fs::File::create(&replacement)
            .unwrap()
            .set_len(len)
            .unwrap();
        fs::rename(replacement, runtime).unwrap();
        let Err(error) = factory.build() else {
            panic!("rebuild ignored replacement");
        };
        assert!(
            error.to_string().contains("runtime digest mismatch"),
            "{error}"
        );
    }

    #[cfg(feature = "litert-backend")]
    #[test]
    #[ignore = "requires the private pinned payload in a root-mapped device-free sandbox"]
    fn backend_litert_refuses_wrong_abi_runtime_and_models_before_loading() {
        use std::{
            fs,
            os::unix::fs::{symlink, MetadataExt as _, PermissionsExt as _},
            path::Path,
        };

        let scratch = Path::new("/opt/litert-negative/admission");
        let models = scratch.join("models");
        let runtime = scratch.join("runtime");
        fs::create_dir(scratch).unwrap();
        fs::create_dir(&models).unwrap();
        fs::create_dir(&runtime).unwrap();
        let expect = |runtime: &Path, models: &Path, reason: &str| {
            let Err(error) = verify_litert_payload(runtime, models) else {
                panic!("accepted {reason}");
            };
            assert!(error.to_string().contains(reason), "{error}");
        };
        let foreign_root = Path::new("/opt/litert-test/foreign");
        assert_ne!(
            fs::metadata(foreign_root.join("payload-abi"))
                .unwrap()
                .uid(),
            0
        );
        expect(&runtime, foreign_root, "not a root-owned direct path");
        let write_abi = |value: &str| fs::write(models.join("payload-abi"), value).unwrap();
        write_abi("irlume-litert-v9 0.16.0\n");
        expect(&runtime, &models, "application ABI mismatch");
        write_abi("irlume-litert-v1 0.16.0\n");

        let foreign = runtime.join("libtensorflowlite_c.so");
        fs::File::create(&foreign)
            .unwrap()
            .set_len(9_040_968)
            .unwrap();
        expect(&runtime, &models, "runtime digest mismatch");
        let actual_runtime = Path::new("/opt/litert-test/runtime");
        expect(actual_runtime, &models, "flir_float32.tflite");
        let flir = models.join("flir_float32.tflite");
        fs::File::create(&flir).unwrap().set_len(1_332_388).unwrap();
        expect(
            actual_runtime,
            &models,
            "flir_float32.tflite: digest mismatch",
        );
        fs::remove_file(&flir).unwrap();
        symlink("/opt/litert-test/models/flir_float32.tflite", &flir).unwrap();
        expect(actual_runtime, &models, "not a root-owned direct path");
        fs::remove_file(&flir).unwrap();
        fs::copy("/opt/litert-test/models/flir_float32.tflite", &flir).unwrap();
        fs::set_permissions(&flir, fs::Permissions::from_mode(0o664)).unwrap();
        expect(actual_runtime, &models, "not a root-owned direct path");
        fs::set_permissions(&flir, fs::Permissions::from_mode(0o644)).unwrap();
        expect(
            actual_runtime,
            &models,
            "face_detection_yunet_2023mar_float32.tflite",
        );
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        // The rebuild test may have already loaded the sealed runtime when
        // these tests run in the same harness process, but never ORT.
        assert!(!maps.contains("libonnxruntime"));
    }
    #[test]
    fn backend_litert_worker_rebuild_refusal_exits_instead_of_retaining_the_engine() {
        const CHILD: &str = "IRLUME_PRIVATE_BACKEND_REBUILD_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let selected = irlume_common::backend::Selection {
                backend: irlume_common::backend::Backend::LiteRt,
                generation: [45; 16],
            };
            let ready = std::sync::atomic::AtomicBool::new(true);
            let _ = super::rebuild_after_panic::<()>(selected, &ready, || {
                assert!(!ready.load(std::sync::atomic::Ordering::Acquire));
                Err(irlume_common::Error::Policy(
                    "synthetic revalidation refusal".into(),
                ))
            });
            panic!("selected worker continued after rebuilding failed");
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args([
                "--exact",
                "backend_payload::tests::backend_litert_worker_rebuild_refusal_exits_instead_of_retaining_the_engine",
                "--nocapture",
            ])
        .env(CHILD, "1");
        let output = irlume_common::process::output_until(
            &mut command,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("synthetic revalidation refusal"));
        assert!(!stderr.contains("selected worker continued"));
    }
}
