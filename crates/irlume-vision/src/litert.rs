// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Admission for the fixed LiteRT CPU payload, independent of camera and profile state.

use std::{
    ffi::{CStr, CString},
    fs::{File, Metadata, OpenOptions},
    io::{self, Read as _, Write as _},
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::{ffi::OsStrExt as _, fs::MetadataExt as _, fs::OpenOptionsExt as _},
    },
    path::{Component, Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use edgefirst_tflite::{Delegate, DelegateOptions, Library};
use irlume_common::{Error, HashedModel, Result};

use crate::{
    align::RgbView, tflite::TfliteSession, BlazeRescue, Detector, Embedder, FaceMesh, PadIr, PadVit,
};

/// The v1 application ABI receipt. Package version dependencies are a separate check.
pub const PAYLOAD_ABI: &str = concat!("irlume-litert-v1 ", env!("CARGO_PKG_VERSION"), "\n");
const RUNTIME_BYTES: usize = 9_040_968;
const RUNTIME_SHA256: &str = "8fbdab61b184bd36979c2159dac0ea9569652e37962ca0b0985c72ddda92e034";
const THREADS: i32 = 6;
const ROOT_UID: u32 = 0;

// The LiteRT 2.3.2 C interpreter uses the same ABI family as the mesh's TFLite
// runtime but not necessarily the same XNNPACK options struct.
pub(crate) struct LiteRtRuntime {
    library: Library,
    sealed: File,
}

impl LiteRtRuntime {
    fn load(runtime: &[u8]) -> Result<&'static Self> {
        static LOADED: OnceLock<LiteRtRuntime> = OnceLock::new();
        static INIT: Mutex<()> = Mutex::new(());
        let _guard = INIT
            .lock()
            .map_err(|_| hardware("runtime initialization poisoned"))?;
        if let Some(runtime) = LOADED.get() {
            return Ok(runtime);
        }
        let sealed = seal_runtime(runtime)?;
        let library = Library::from_path(fd_path(&sealed))
            .map_err(|error| hardware(format!("runtime load: {error}")))?;
        Ok(LOADED.get_or_init(|| Self { library, sealed }))
    }

    pub(crate) fn library(&self) -> &Library {
        &self.library
    }

    pub(crate) fn delegate(&self, threads: i32) -> Result<Delegate> {
        let options = DelegateOptions::new().option("num_threads", threads.to_string());
        Delegate::load_with_options(fd_path(&self.sealed), &options)
            .map_err(|error| hardware(format!("XNNPACK factory: {error}")))
    }
}

fn seal_runtime(runtime: &[u8]) -> Result<File> {
    // SAFETY: the name is a static C string; the successful call returns a new owned fd.
    let fd = unsafe {
        libc::memfd_create(
            c"irlume-litert-runtime".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    let mut file = own_fd(fd).map_err(|error| io_error("create runtime snapshot", error))?;
    file.write_all(runtime)
        .map_err(|error| io_error("copy runtime snapshot", error))?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: the file is an owned memfd and F_ADD_SEALS accepts this integer mask.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } == -1 {
        return Err(io_error(
            "seal runtime snapshot",
            io::Error::last_os_error(),
        ));
    }
    Ok(file)
}

fn own_fd(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: callers pass the result of a syscall that returned a fresh fd on success.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn open_at(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: dir stays open, name is NUL-terminated, and no creation flag needs a mode.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    own_fd(fd)
}

fn trusted(meta: &Metadata, owner: u32) -> bool {
    meta.uid() == owner && meta.mode() & 0o022 == 0
}

fn open_root(path: &Path) -> Result<File> {
    let relative = path.strip_prefix("/").map_err(|_| untrusted_path())?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open("/")
        .map_err(|error| io_error("open root directory", error))?;
    walk_root(dir, relative, ROOT_UID)
}

fn walk_root(mut dir: File, relative: &Path, owner: u32) -> Result<File> {
    if !trusted(
        &dir.metadata()
            .map_err(|error| io_error("stat root directory", error))?,
        owner,
    ) {
        return Err(untrusted_path());
    }
    for part in relative.components() {
        let Component::Normal(name) = part else {
            return Err(untrusted_path());
        };
        let name = CString::new(name.as_bytes()).map_err(|_| untrusted_path())?;
        dir = open_at(
            &dir,
            &name,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
        .map_err(|error| io_error("open payload directory", error))?;
        if !trusted(
            &dir.metadata()
                .map_err(|error| io_error("stat payload directory", error))?,
            owner,
        ) {
            return Err(untrusted_path());
        }
    }
    Ok(dir)
}

fn read_member(dir: &File, name: &str, len: usize, owner: u32) -> Result<Vec<u8>> {
    let member = CString::new(name).map_err(|_| untrusted_path())?;
    let path = open_at(dir, &member, libc::O_PATH | libc::O_NOFOLLOW)
        .map_err(|error| io_error(name, error))?;
    let meta = path.metadata().map_err(|error| io_error(name, error))?;
    if !meta.is_file() || !trusted(&meta, owner) {
        return Err(untrusted_path());
    }
    if meta.len() != len as u64 {
        return Err(Error::Policy(format!(
            "LiteRT {name}: unexpected file length"
        )));
    }
    // The O_PATH handle lets us check the type without opening devices, and
    // the procfs fd link reopens that inode, not a replaceable package path.
    let file = File::open(fd_path(&path)).map_err(|error| io_error(name, error))?;
    let mut bytes = Vec::with_capacity(len);
    file.take(len as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(name, error))?;
    if bytes.len() != len {
        return Err(Error::Policy(format!("LiteRT {name}: file length changed")));
    }
    Ok(bytes)
}

fn io_error(kind: &str, error: io::Error) -> Error {
    Error::Io(format!("LiteRT {kind}: {error}"))
}

fn untrusted_path() -> Error {
    Error::Policy("LiteRT payload is not a root-owned direct path".into())
}

pub(crate) fn hardware(reason: impl std::fmt::Display) -> Error {
    Error::Hardware(format!("LiteRT {reason}"))
}

type TensorSpec = (&'static str, &'static [usize]);

struct ModelSpec {
    file: &'static str,
    bytes: usize,
    sha256: &'static str,
    input: TensorSpec,
    outputs: &'static [TensorSpec],
}

const YUNET: ModelSpec = ModelSpec {
    file: "face_detection_yunet_2023mar_float32.tflite",
    bytes: 236_836,
    sha256: "58346c74a302f34dfcb8aa2d7db5301f71eaaa06f39d4201f794eef27968b225",
    input: ("input", &[1, 3, 640, 640]),
    outputs: &[
        ("cls_8", &[1, 6400, 1]),
        ("cls_16", &[1, 1600, 1]),
        ("cls_32", &[1, 400, 1]),
        ("obj_8", &[1, 6400, 1]),
        ("obj_16", &[1, 1600, 1]),
        ("obj_32", &[1, 400, 1]),
        ("bbox_8", &[1, 6400, 4]),
        ("bbox_16", &[1, 1600, 4]),
        ("bbox_32", &[1, 400, 4]),
        ("kps_8", &[1, 6400, 10]),
        ("kps_16", &[1, 1600, 10]),
        ("kps_32", &[1, 400, 10]),
    ],
};
const AURAFACE: ModelSpec = ModelSpec {
    file: "glintr100_float32.tflite",
    bytes: 260_629_236,
    sha256: "dee3c724145eddcebe9593c0676a370f0621999dbc544373b18b02ec92946982",
    input: ("data", &[1, 3, 112, 112]),
    outputs: &[("1333", &[1, 512])],
};
const MESH: ModelSpec = ModelSpec {
    file: "face_landmarks_detector.tflite",
    bytes: 2_553_590,
    sha256: crate::onnx::LANDMARKER_MESH_TFLITE_SHA256,
    input: ("input_12", &[1, 256, 256, 3]),
    outputs: &[
        ("Identity", &[1, 1, 1, 1434]),
        ("Identity_1", &[1, 1, 1, 1]),
        ("Identity_2", &[1, 1]),
    ],
};
const BLAZE: ModelSpec = ModelSpec {
    file: "blaze_face_short_range_float32.tflite",
    bytes: 427_728,
    sha256: "ddaa0470bbacd3f73e5bce48d7fb6d1efe96b24c4c9f6a3bb56ef631db8f687d",
    input: ("input", &[1, 128, 128, 3]),
    outputs: &[
        ("regressors", &[1, 896, 16]),
        ("classificators", &[1, 896, 1]),
    ],
};
const VIT: ModelSpec = ModelSpec {
    file: "liveness_vit_float32.tflite",
    bytes: 343_496_368,
    sha256: "3523cbd926c3070983e367810a9e82a7a2983d5ed196481165dba307967c51a1",
    input: ("pixel_values", &[1, 3, 224, 224]),
    outputs: &[("logits", &[1, 2])],
};
const FLIR: ModelSpec = ModelSpec {
    file: "flir_float32.tflite",
    bytes: 1_332_388,
    sha256: "12110a45fd323dad734667ce56702ea1b1fe3914c8c8ca01aa8ce0feb3ca4ecb",
    input: ("input.1", &[1, 3, 112, 112]),
    outputs: &[("131", &[1, 2])],
};

fn check_abi(dir: &File, owner: u32) -> Result<()> {
    let abi = read_member(dir, "payload-abi", PAYLOAD_ABI.len(), owner)?;
    if abi != PAYLOAD_ABI.as_bytes() {
        return Err(Error::Policy(
            "LiteRT payload application ABI mismatch".into(),
        ));
    }
    Ok(())
}

fn read_runtime(dir: &File, owner: u32) -> Result<Vec<u8>> {
    let runtime = read_member(dir, "libtensorflowlite_c.so", RUNTIME_BYTES, owner)?;
    if irlume_common::sha256_hex(&runtime) != RUNTIME_SHA256 {
        return Err(Error::Policy("LiteRT runtime digest mismatch".into()));
    }
    Ok(runtime)
}

fn read_model(dir: &File, spec: &ModelSpec, owner: u32) -> Result<HashedModel> {
    let model = HashedModel::new(read_member(dir, spec.file, spec.bytes, owner)?);
    if model.sha256() != spec.sha256 {
        return Err(Error::Policy(format!(
            "LiteRT {}: digest mismatch",
            spec.file
        )));
    }
    Ok(model)
}

/// Exact model and runtime bytes verified without invoking any native loader.
pub struct VerifiedLiteRtPayload {
    runtime: Vec<u8>,
    yunet: HashedModel,
    auraface: HashedModel,
    mesh: HashedModel,
    blaze: HashedModel,
    vit: HashedModel,
    flir: HashedModel,
}

impl VerifiedLiteRtPayload {
    /// Read the application ABI receipt and exact Preview 1 assets under trusted roots.
    ///
    /// # Errors
    /// Refuses non-root callers, unsupported platforms, untrusted paths,
    /// missing files and any ABI, size or digest mismatch.
    pub fn verify(runtime_root: &Path, model_root: &Path) -> Result<Self> {
        // SAFETY: geteuid takes no arguments and has no pointer or ownership effects.
        if unsafe { libc::geteuid() } != ROOT_UID {
            return Err(Error::NotAuthorized(
                "LiteRT payload check requires root".into(),
            ));
        }
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(Error::Policy(
                "no pinned LiteRT payload for this platform".into(),
            ));
        }
        let model_dir = open_root(model_root)?;
        check_abi(&model_dir, ROOT_UID)?;
        let runtime_dir = open_root(runtime_root)?;
        let runtime = read_runtime(&runtime_dir, ROOT_UID)?;
        let load = |spec: &ModelSpec| read_model(&model_dir, spec, ROOT_UID);
        // Check PAD before retaining the large recognizer buffer.
        let flir = load(&FLIR)?;
        let yunet = load(&YUNET)?;
        let mesh = load(&MESH)?;
        let blaze = load(&BLAZE)?;
        let vit = load(&VIT)?;
        let auraface = load(&AURAFACE)?;
        Ok(Self {
            runtime,
            yunet,
            auraface,
            mesh,
            blaze,
            vit,
            flir,
        })
    }

    /// Allocate every required model using only the admitted bytes.
    ///
    /// # Errors
    /// Returns a runtime, model or tensor-contract error; no partial set is returned.
    pub fn load_models(self) -> Result<LiteRtModels> {
        let runtime = LiteRtRuntime::load(&self.runtime)?;
        Ok(LiteRtModels {
            det: Detector::from_litert(ModelSession::new(self.yunet, YUNET, runtime)?),
            emb: Embedder::from_litert(ModelSession::new(self.auraface, AURAFACE, runtime)?),
            mesh: FaceMesh::from_litert(ModelSession::new(self.mesh, MESH, runtime)?),
            blaze: BlazeRescue::from_litert(ModelSession::new(self.blaze, BLAZE, runtime)?),
            vit_pad: PadVit::from_litert(ModelSession::new(self.vit, VIT, runtime)?),
            pad_ir: PadIr::from_litert(ModelSession::new(self.flir, FLIR, runtime)?),
        })
    }
}

/// The complete, allocated set of LiteRT inference roles.
pub struct LiteRtModels {
    det: Detector,
    emb: Embedder,
    mesh: FaceMesh,
    blaze: BlazeRescue,
    vit_pad: PadVit,
    pad_ir: PadIr,
}

impl LiteRtModels {
    /// The recognition space named by this payload's pinned model.
    #[must_use]
    pub fn embedding_space(&self) -> String {
        format!("embed:{}", AURAFACE.sha256)
    }

    /// Move the six roles into the engine, without any alternative loaders.
    #[must_use]
    pub fn into_roles(self) -> (Detector, Embedder, FaceMesh, BlazeRescue, PadVit, PadIr) {
        (
            self.det,
            self.emb,
            self.mesh,
            self.blaze,
            self.vit_pad,
            self.pad_ir,
        )
    }

    /// Run each role on generated non-biometric pixels. This checks the CPU
    /// and model contracts, not recognition or liveness accuracy.
    ///
    /// # Errors
    /// Returns an error if invocation fails or an output is outside the smoke contract.
    pub fn smoke(&mut self) -> Result<()> {
        let data: Vec<u8> = (0..320 * 240 * 3).map(|i| (i * 37 % 251) as u8).collect();
        let view = RgbView {
            data: &data,
            width: 320,
            height: 240,
        };
        let blank = vec![0; data.len()];
        let empty = RgbView {
            data: &blank,
            ..view
        };
        let bbox = [80.0, 40.0, 240.0, 200.0];
        if !self.det.detect(&empty)?.is_empty() || self.blaze.detect_top(&empty)?.is_some() {
            return Err(hardware("synthetic detection smoke"));
        }
        if self.mesh.landmarks(&view, &bbox, 0.25)?.len() != 478 {
            return Err(hardware("mesh smoke shape"));
        }
        for score in [
            self.vit_pad.p_spoof(&view, &bbox)?,
            self.pad_ir.p_fake(&view, &bbox)?,
        ] {
            if !(0.0..=1.0).contains(&score) {
                return Err(hardware("PAD smoke probability"));
            }
        }
        let chip = &data[..3 * crate::align::OUT_SIZE.pow(2) as usize];
        let embedding = self.emb.embed_tta(chip)?;
        let norm = embedding.iter().map(|value| value * value).sum::<f32>();
        if (norm - 1.0).abs() >= 1e-4 || !norm.is_finite() {
            return Err(hardware("recognizer smoke norm"));
        }
        Ok(())
    }
}

pub(crate) struct ModelSession {
    spec: ModelSpec,
    session: TfliteSession,
}

#[cfg(test)]
#[path = "litert/tests.rs"]
mod tests;

impl ModelSession {
    fn new(model: HashedModel, spec: ModelSpec, runtime: &'static LiteRtRuntime) -> Result<Self> {
        let session =
            TfliteSession::from_pinned_litert_model(model, spec.sha256, THREADS, runtime)?;
        session.require_named_fp32_io(spec.input, spec.outputs)?;
        Ok(Self { spec, session })
    }

    pub(crate) fn run(&mut self, input: &[f32]) -> Result<Vec<Vec<f32>>> {
        if input.iter().any(|x| !x.is_finite()) {
            return Err(hardware("nonfinite input tensor"));
        }
        let outputs = self.session.run_f32(input)?;
        if outputs.len() != self.spec.outputs.len() {
            return Err(hardware("unexpected output count"));
        }
        outputs
            .into_iter()
            .zip(self.spec.outputs)
            .map(|((shape, data), (name, expected))| {
                if shape != *expected
                    || data.len() != expected.iter().product::<usize>()
                    || data.iter().any(|x| !x.is_finite())
                {
                    return Err(hardware(format!("invalid output tensor {name}")));
                }
                Ok(data)
            })
            .collect()
    }

    pub(crate) fn run_single(&mut self, input: &[f32]) -> Result<Vec<f32>> {
        let [out] = <[_; 1]>::try_from(self.run(input)?)
            .map_err(|_| hardware("expected a single output tensor"))?;
        Ok(out)
    }
}
