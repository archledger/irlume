// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Native TFLite/LiteRT runtime plumbing (#295): run Google's `.tflite`
//! artifacts unconverted, byte-for-byte as published and sha256-pinned.
//!
//! Shape mirrors the ort integration: the C library is dlopen'd at runtime
//! from an explicit, auditable path (env override, then the packaged
//! locations), and ABSENCE IS AN ANSWER, not a failure: a caller gets a
//! typed error naming what was tried, and the stage that wanted the model
//! refuses gracefully while everything else keeps working. The crate's own
//! `discovery::discover()` is deliberately NOT used: it falls back to bare
//! soname loads that let the dynamic linker pick up whatever
//! `libtensorflow-lite.so` happens to be on the search path, and a root
//! daemon loads code only from paths it chose.
//!
//! The security boundary is unchanged from the ONNX side: TensorFlow's own
//! threat model treats an untrusted model as untrusted code, so nothing
//! here loads a model that was not pinned by sha256 first, and
//! [`TfliteSession::from_pinned_bytes`] takes the VERIFIED BYTES themselves
//! so the checked buffer and the loaded buffer can never diverge (the same
//! one-buffer rule as `Engine::load_with_recognizer_weights`).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use edgefirst_tflite::{Delegate, Interpreter, Library, Model, TensorType};

/// Retains the verified [`crate::trusted_lib::TrustedLibrary`] descriptor for
/// the lifetime of the process alongside the loaded [`Library`].
///
/// Keeping `_trusted` open pins `/proc/self/fd/<fd>` for process lifetime so
/// glibc's `link_map` never encounters a recycled FD number colliding with the
/// initial descriptor-backed `dlopen`. Note that `edgefirst-tflite` 0.11.2's
/// `Library::from_path` canonicalizes the stored path used by
/// `Delegate::xnnpack`'s `pub(crate) fn reopen()`, and that resolved path has
/// already been verified under root-owned non-writable ancestors by
/// [`crate::trusted_lib::open_trusted_library_in`].
#[derive(Debug)]
struct LoadedTflite {
    library: Library,
    _trusted: Option<crate::trusted_lib::TrustedLibrary>,
}

static LIB: OnceLock<LoadedTflite> = OnceLock::new();
static INIT: Mutex<()> = Mutex::new(());

mod model_buffer;

#[cfg(all(test, target_os = "linux", feature = "onnx"))]
mod buffer_runtime_tests;

/// Explicit runtime override for the TFLite C library path.
pub const TFLITE_LIB_ENV: &str = "IRLUME_TFLITE_LIB";

/// Locations probed in order when the env override is absent. First the
/// path irlume's packages install the bundled copy to (the Fedora spec, the
/// Arch PKGBUILD and the Debian lane all ship it under
/// `/usr/share/irlume/tflite`, built from the pinned tensorflow tag by
/// `scripts/build-tflite-runtime.sh`), then the distro-conventional
/// locations an operator might install a system copy to.
pub const PACKAGED_TFLITE_LIBS: &[&str] = &[
    "/usr/share/irlume/tflite/libtensorflowlite_c.so",
    "/usr/lib64/libtensorflowlite_c.so",
    "/usr/lib/libtensorflowlite_c.so",
    "/usr/lib/x86_64-linux-gnu/libtensorflowlite_c.so",
];

/// Why the TFLite runtime is not available, with everything a `doctor`
/// surface needs to say so usefully.
#[derive(Debug, thiserror::Error)]
pub enum TfliteUnavailable {
    /// The override was set to something this module refuses to hand to the
    /// dynamic loader. Distinct from a load failure: the fix is the value,
    /// not the library.
    #[error("IRLUME_TFLITE_LIB={path:?}: {reason}")]
    OverrideInvalid { path: PathBuf, reason: String },
    /// The explicit override was set but did not load. Named separately
    /// because the fix ("your IRLUME_TFLITE_LIB points at a bad library")
    /// differs from "install the runtime".
    #[error("IRLUME_TFLITE_LIB={path:?}: {detail}")]
    OverrideFailed {
        path: PathBuf,
        detail: String,
        #[source]
        source: edgefirst_tflite::Error,
    },
    /// No override, and no packaged candidate loaded. Each attempt keeps its
    /// own cause: "does not exist" and "exists but failed to load" send an
    /// operator to different fixes, and collapsing them cost exactly that
    /// distinction in the first cut (#296 review).
    #[error("no TFLite runtime: attempts: {attempts:?} (install the irlume tflite runtime package, or set IRLUME_TFLITE_LIB)")]
    NotFound { attempts: Vec<(PathBuf, String)> },
}

/// Is the override effectively unset? Whitespace-only counts as unset (the
/// ort resolver's rule for ORT_DYLIB_PATH=""), but a NON-UTF-8 value does
/// not: `env::var().ok()` would collapse it to "unset" and fall through to
/// a packaged library even though the operator set an override (#296
/// review), so the value is inspected losslessly.
fn override_is_unset(value: &OsStr) -> bool {
    value.to_string_lossy().trim().is_empty()
}

/// The override as a path the dynamic loader will treat as a FILE.
///
/// A value without a slash is not a filename to dlopen(3), it is a search
/// request through LD_LIBRARY_PATH and the loader cache, which is exactly
/// the "library the daemon did not choose" this module exists to refuse.
/// Requiring an absolute path closes that reading entirely.
fn explicit_library_path(value: &OsStr) -> Result<PathBuf, TfliteUnavailable> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(TfliteUnavailable::OverrideInvalid {
            path,
            reason: "must be an absolute path (a bare name would be a dynamic-loader search)"
                .into(),
        });
    }
    Ok(path)
}

/// The candidate paths the resolver will try, in order, as a VALUE: the
/// decision is a pure function of the override and which files exist, so
/// the policy is testable without ever dlopen-ing anything (and a candidate
/// list is what `doctor` prints when nothing loads).
pub fn tflite_lib_candidates(
    env_override: Option<&str>,
    exists: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    // An explicit override is the WHOLE list: falling through a broken
    // override to a packaged copy would mask the operator's mistake and run
    // a library they did not choose.
    if let Some(p) = env_override.filter(|p| !p.trim().is_empty()) {
        return vec![PathBuf::from(p)];
    }
    PACKAGED_TFLITE_LIBS
        .iter()
        .map(PathBuf::from)
        .filter(|p| exists(p))
        .collect()
}

fn load_override_in(
    root: &Path,
    path: &Path,
    expected_root_uid: Option<u32>,
) -> Result<LoadedTflite, TfliteUnavailable> {
    if let Some(expected_uid) = expected_root_uid {
        let trusted = crate::trusted_lib::open_trusted_library_in(root, path, expected_uid)
            .map_err(|err| TfliteUnavailable::OverrideInvalid {
                path: path.to_path_buf(),
                reason: err.message(),
            })?;
        let fd_path = trusted.fd_path();
        let library = Library::from_path(&fd_path).map_err(|source| {
            let detail = source
                .to_string()
                .replace(&fd_path.display().to_string(), &path.display().to_string());
            TfliteUnavailable::OverrideFailed {
                path: path.to_path_buf(),
                detail,
                source,
            }
        })?;
        return Ok(LoadedTflite {
            library,
            _trusted: Some(trusted),
        });
    }
    let library = Library::from_path(path).map_err(|source| {
        let detail = source.to_string();
        TfliteUnavailable::OverrideFailed {
            path: path.to_path_buf(),
            detail,
            source,
        }
    })?;
    Ok(LoadedTflite {
        library,
        _trusted: None,
    })
}

fn load_packaged_in(
    root: &Path,
    path: &Path,
    expected_root_uid: Option<u32>,
) -> Result<LoadedTflite, String> {
    if let Some(expected_uid) = expected_root_uid {
        let trusted = match crate::trusted_lib::open_trusted_library_in(root, path, expected_uid) {
            Ok(trusted) => trusted,
            Err(crate::trusted_lib::TrustedLibError::NotFound(_)) => {
                return Err("does not exist".into());
            }
            Err(err) => return Err(err.message()),
        };
        let fd_path = trusted.fd_path();
        let library = Library::from_path(&fd_path).map_err(|e| {
            e.to_string()
                .replace(&fd_path.display().to_string(), &path.display().to_string())
        })?;
        return Ok(LoadedTflite {
            library,
            _trusted: Some(trusted),
        });
    }
    if !path.exists() {
        return Err("does not exist".into());
    }
    let library = Library::from_path(path).map_err(|e| e.to_string())?;
    Ok(LoadedTflite {
        library,
        _trusted: None,
    })
}

/// The process-wide runtime handle, loaded once on first success.
///
/// Only SUCCESS is cached: a failed resolution re-runs on the next call, so
/// installing the runtime (or fixing the override) works without a daemon
/// restart of whatever probing surface asked first. dlopen attempts on a
/// handful of explicit paths are cheap.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn tflite_runtime() -> Result<&'static Library, TfliteUnavailable> {
    if let Some(loaded) = LIB.get() {
        return Ok(&loaded.library);
    }
    let _guard = INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(loaded) = LIB.get() {
        return Ok(&loaded.library);
    }
    let trust_uid = crate::trusted_lib::root_trust_uid();
    let fs_root = Path::new("/");
    if let Some(value) = std::env::var_os(TFLITE_LIB_ENV) {
        if !override_is_unset(&value) {
            let path = explicit_library_path(&value)?;
            let loaded = load_override_in(fs_root, &path, trust_uid)?;
            return Ok(&LIB.get_or_init(|| loaded).library);
        }
    }
    let mut attempts = Vec::new();
    for raw in PACKAGED_TFLITE_LIBS {
        let path = PathBuf::from(raw);
        match load_packaged_in(fs_root, &path, trust_uid) {
            Ok(loaded) => return Ok(&LIB.get_or_init(|| loaded).library),
            Err(reason) => attempts.push((path, reason)),
        }
    }
    Err(TfliteUnavailable::NotFound { attempts })
}

/// One loaded, allocation-ready `.tflite` model with a single input tensor.
///
/// Deliberately smoke-level for #295 stage 1: enough to load pinned bytes,
/// push one f32 tensor through, and read every output. The full-range
/// BlazeFace decoder (stage 2) builds on this rather than widening it.
///
/// FIELD ORDER IS LOAD-BEARING. The TFLite C contract
/// (`TfLiteModelCreate` docs) requires the model buffer to stay alive and
/// unmodified for the lifetime of every interpreter created from it, but
/// the crate's `InterpreterBuilder::build(&model)` returns an interpreter
/// that does NOT hold the model (an upstream soundness gap this wrapper
/// papers over). Owning both, interpreter first, gives the interpreter's
/// Drop the model it still references; reordering these fields is a
/// use-after-free.
pub struct TfliteSession {
    interp: Interpreter<'static>,
    _model: Model<'static>,
}

impl TfliteSession {
    /// Build a session from model bytes, verifying them against
    /// `expected_sha256` HERE, before anything parses them. The pin is
    /// enforced at this boundary rather than trusted to callers, because a
    /// constructor named "pinned" that does not check is a promise only its
    /// call sites keep (#296 review), and one forgetful stage-2 caller
    /// would run an unverified model. Same one-buffer rule as
    /// `Engine::load_with_recognizer_weights`: the digest and the loaded
    /// model can never diverge because they are the same bytes.
    ///
    /// `threads` caps CPU threads for the interpreter. XNNPACK is applied
    /// explicitly even though the bundled 2.19 build would lazily
    /// auto-apply it at AllocateTensors (BuiltinOpResolver registers a
    /// delegate creator; 2026-08-06 research note): the explicit delegate
    /// pins the thread count and keeps delegation independent of how a
    /// replacement shared library was built.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn from_pinned_bytes(
        bytes: &[u8],
        expected_sha256: &str,
        threads: i32,
    ) -> irlume_common::Result<Self> {
        Self::from_pinned_model(
            irlume_common::HashedModel::new(bytes.to_vec()),
            expected_sha256,
            threads,
        )
    }

    /// Consume a hashed artifact, enforcing this backend's specific pin before
    /// loading the runtime or parsing the bytes. The model retains the original
    /// allocation for the lifetime of the interpreter, with no byte clone.
    /// Offset-stored buffers are refused after the pin check and before runtime
    /// loading, so the upstream loader cannot silently repack the checked bytes.
    ///
    /// # Errors
    /// Returns an error for a pin mismatch, unsupported buffer layout,
    /// unavailable runtime, invalid model, or interpreter/delegate failure.
    pub fn from_pinned_model(
        model: irlume_common::HashedModel,
        expected_sha256: &str,
        threads: i32,
    ) -> irlume_common::Result<Self> {
        Self::from_pinned_model_with_runtime(model, expected_sha256, threads, || {
            tflite_runtime().map_err(err)
        })
    }

    fn from_pinned_model_with_runtime(
        model: irlume_common::HashedModel,
        expected_sha256: &str,
        threads: i32,
        runtime: impl FnOnce() -> irlume_common::Result<&'static Library>,
    ) -> irlume_common::Result<Self> {
        let bytes = Self::checked_model_bytes(model, expected_sha256)?;
        let lib = runtime()?;
        Self::build(bytes, lib, threads, || {
            Delegate::xnnpack(lib, threads).map_err(err)
        })
    }

    #[cfg(feature = "litert-backend")]
    pub(crate) fn from_pinned_litert_model(
        model: irlume_common::HashedModel,
        expected_sha256: &str,
        threads: i32,
        runtime: &'static crate::litert::LiteRtRuntime,
    ) -> irlume_common::Result<Self> {
        let bytes = Self::checked_model_bytes(model, expected_sha256)?;
        Self::build(bytes, runtime.library(), threads, || {
            runtime.delegate(threads)
        })
    }

    fn checked_model_bytes(
        model: irlume_common::HashedModel,
        expected_sha256: &str,
    ) -> irlume_common::Result<Vec<u8>> {
        let actual = model.sha256();
        if actual != expected_sha256 {
            return Err(err_str(format!(
                "model sha256 mismatch: expected {expected_sha256}, got {actual}"
            )));
        }
        model_buffer::require_inline_buffers(model.bytes()).map_err(err_str)?;
        Ok(model.into_bytes())
    }

    fn build(
        bytes: Vec<u8>,
        lib: &'static Library,
        threads: i32,
        delegate: impl FnOnce() -> irlume_common::Result<Delegate>,
    ) -> irlume_common::Result<Self> {
        let model = Model::from_bytes(lib, bytes).map_err(err)?;
        let xnnpack = delegate()?;
        let mut interp = Interpreter::builder(lib)
            .map_err(err)?
            .num_threads(threads)
            .delegate(xnnpack)
            .build(&model)
            .map_err(err)?;
        interp.allocate_tensors().map_err(err)?;
        Ok(Self {
            interp,
            _model: model,
        })
    }

    #[cfg(feature = "litert-backend")]
    pub(crate) fn require_named_fp32_io(
        &self,
        input: (&str, &[usize]),
        outputs: &[(&str, &[usize])],
    ) -> irlume_common::Result<()> {
        let inputs = self.interp.inputs().map_err(err)?;
        let actual_outputs = self.interp.outputs().map_err(err)?;
        if inputs.len() != 1 || actual_outputs.len() != outputs.len() {
            return Err(err_str("unexpected model tensor count"));
        }
        for (tensor, (name, dims)) in inputs
            .iter()
            .chain(&actual_outputs)
            .zip(std::iter::once(input).chain(outputs.iter().copied()))
        {
            if tensor.tensor_type() != TensorType::Float32
                || tensor.name() != name
                || tensor.shape().map_err(err)? != dims
            {
                return Err(err_str(format!("unexpected tensor contract for {name}")));
            }
        }
        Ok(())
    }

    /// Shape of the single Float32 input tensor.
    ///
    /// Exactly one input, and it must be Float32. The upstream typed views check
    /// element width and allocation size, but equal widths do not establish an
    /// equal type (Int32 and Float32 both occupy four bytes). A model with a
    /// different contract is refused by name, not reinterpreted.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn input_shape(&self) -> irlume_common::Result<Vec<usize>> {
        let inputs = self.interp.inputs().map_err(err)?;
        if inputs.len() != 1 {
            return Err(err_str(format!(
                "model has {} inputs; exactly one is required",
                inputs.len()
            )));
        }
        let t = &inputs[0];
        if t.tensor_type() != TensorType::Float32 {
            return Err(err_str(format!(
                "input tensor must be Float32, got {:?}",
                t.tensor_type()
            )));
        }
        t.shape().map_err(err)
    }

    /// Run one f32 input tensor through the model and return every output
    /// as `(shape, data)`. The input length must match the input shape's
    /// element count; refusing here beats a silent partial write.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn run_f32(&mut self, input: &[f32]) -> irlume_common::Result<Vec<(Vec<usize>, Vec<f32>)>> {
        // input_shape() carries the single-input + Float32 contract checks;
        // running them here too keeps run_f32 safe for a caller that never
        // asked for the shape.
        let _ = self.input_shape()?;
        {
            let mut inputs = self.interp.inputs_mut().map_err(err)?;
            let t = inputs
                .first_mut()
                .ok_or_else(|| err_str("model has no input tensor"))?;
            let want = t.volume().map_err(err)?;
            if want != input.len() {
                return Err(err_str(format!(
                    "input length {} does not match model input {want}",
                    input.len()
                )));
            }
            t.copy_from_slice(input).map_err(err)?;
        }
        self.interp.invoke().map_err(err)?;
        let outputs = self.interp.outputs().map_err(err)?;
        let mut out = Vec::with_capacity(outputs.len());
        for t in &outputs {
            if t.tensor_type() != TensorType::Float32 {
                return Err(err_str(format!(
                    "output tensor must be Float32, got {:?}",
                    t.tensor_type()
                )));
            }
            out.push((
                t.shape().map_err(err)?,
                t.as_slice::<f32>().map_err(err)?.to_vec(),
            ));
        }
        Ok(out)
    }
}

fn err(e: impl std::fmt::Display) -> irlume_common::Error {
    irlume_common::Error::Hardware(format!("tflite: {e}"))
}

fn err_str(s: impl Into<String>) -> irlume_common::Error {
    irlume_common::Error::Hardware(format!("tflite: {}", s.into()))
}

#[cfg(test)]
pub(crate) const FULL_RANGE_BLAZE_SHA256: &str =
    "3698b18f063835bc609069ef052228fbe86d9c9a6dc8dcb7c7c2d69aed2b181b";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_override_is_the_whole_candidate_list_even_when_it_does_not_exist() {
        // Falling through a broken override to a packaged copy would run a
        // library the operator did not choose; the override must win alone.
        let c = tflite_lib_candidates(Some("/nonexistent/lib.so"), |_| true);
        assert_eq!(c, vec![PathBuf::from("/nonexistent/lib.so")]);
        // Empty/whitespace override reads as unset (the ort resolver's rule:
        // ORT_DYLIB_PATH="" is unset, and this resolver matches it).
        let c = tflite_lib_candidates(Some("  "), |p| p == Path::new(PACKAGED_TFLITE_LIBS[1]));
        assert_eq!(c, vec![PathBuf::from(PACKAGED_TFLITE_LIBS[1])]);
    }

    /// End-to-end smoke over the REAL runtime and the REAL pinned artifact:
    /// full-range BlazeFace bytes verified against the #295 pin, loaded,
    /// invoked on a zero tensor, output shapes asserted. Self-skips (loudly)
    /// when the library or model is absent, which is every CI runner; the
    /// container/local validation lanes run it via
    /// `IRLUME_TFLITE_LIB=<libtensorflowlite_c.so>` and
    /// `IRLUME_TFLITE_TEST_MODEL=<blaze_face_full_range.tflite>`.
    #[test]
    fn pinned_full_range_blaze_runs_end_to_end() {
        let Ok(model_path) = std::env::var("IRLUME_TFLITE_TEST_MODEL") else {
            eprintln!("skipping: IRLUME_TFLITE_TEST_MODEL not set");
            return;
        };
        if std::env::var(TFLITE_LIB_ENV).is_err() {
            eprintln!("skipping: {TFLITE_LIB_ENV} not set");
            return;
        }
        let bytes = std::fs::read(&model_path).expect("read test model");
        // The pin IS the flow under test: bytes are verified, then the SAME
        // buffer is loaded.
        assert_eq!(
            irlume_common::sha256_hex(&bytes),
            FULL_RANGE_BLAZE_SHA256,
            "{model_path}: not the pinned full-range artifact"
        );
        let mut s =
            TfliteSession::from_pinned_bytes(&bytes, FULL_RANGE_BLAZE_SHA256, 2).expect("session");
        let shape = s.input_shape().expect("input shape");
        assert_eq!(shape, vec![1, 192, 192, 3], "measured contract (#295)");
        let out = s.run_f32(&vec![0.0f32; 192 * 192 * 3]).expect("invoke");
        let mut shapes: Vec<Vec<usize>> = out.iter().map(|(s, _)| s.clone()).collect();
        shapes.sort();
        assert_eq!(
            shapes,
            vec![vec![1, 2304, 1], vec![1, 2304, 16]],
            "regressor + logit tensors per the measured contract"
        );
        // A wrong-length input is refused before any write.
        assert!(s.run_f32(&[0.0f32; 7]).is_err());
    }

    #[test]
    fn a_wrong_pin_is_refused_before_anything_parses_the_bytes() {
        // The digest check precedes the runtime load, so this refusal is
        // testable on machines with no TFLite library at all, and a caller
        // cannot reach the parser with unverified bytes.
        let Err(e) = TfliteSession::from_pinned_bytes(b"not a model", "0".repeat(64).as_str(), 1)
        else {
            panic!("wrong pin must refuse");
        };
        assert!(e.to_string().contains("sha256 mismatch"), "{e}");
    }

    #[test]
    fn a_wrong_owned_pin_is_refused_before_anything_parses_the_bytes() {
        let model = irlume_common::HashedModel::new(b"not a model".to_vec());
        let Err(error) = TfliteSession::from_pinned_model(model, &"0".repeat(64), 1) else {
            panic!("wrong pin must refuse");
        };
        assert!(error.to_string().contains("sha256 mismatch"), "{error}");
    }

    #[test]
    fn offset_buffers_are_refused_before_runtime_loading() {
        let model = irlume_common::HashedModel::new(model_buffer::tests::fixture(128));
        let pin = model.sha256().to_string();
        let called = std::cell::Cell::new(false);
        let result = TfliteSession::from_pinned_model_with_runtime(model, &pin, 1, || {
            called.set(true);
            Err(err_str("synthetic runtime must not load"))
        });
        let Err(error) = result else {
            panic!("offset buffers must be refused")
        };
        assert!(!called.get(), "layout refusal must precede runtime loading");
        assert!(error.to_string().contains("offset-stored TFLite buffers"));
    }

    #[test]
    fn pin_then_layout_are_checked_before_the_runtime_provider() {
        let called = std::cell::Cell::new(false);
        for correct_pin in [false, true] {
            let model = irlume_common::HashedModel::new(b"malformed synthetic model".to_vec());
            let pin = if correct_pin {
                model.sha256().to_string()
            } else {
                "0".repeat(64)
            };
            let result = TfliteSession::from_pinned_model_with_runtime(model, &pin, 1, || {
                called.set(true);
                Err(err_str("synthetic runtime must not load"))
            });
            let Err(error) = result else {
                panic!("invalid model must be refused")
            };
            assert!(!called.get());
            assert!(error.to_string().contains(if correct_pin {
                "invalid TFLite model-buffer layout"
            } else {
                "sha256 mismatch"
            }));
        }
    }

    #[test]
    #[cfg(feature = "onnx")]
    #[ignore = "requires the packaged TFLite runtime and pinned mesh"]
    fn pinned_mesh_session_retains_the_owned_allocation() {
        let path = std::env::var("IRLUME_TFLITE_MESH_TEST_MODEL")
            .expect("IRLUME_TFLITE_MESH_TEST_MODEL must name the pinned production mesh");
        std::env::var(TFLITE_LIB_ENV).expect("IRLUME_TFLITE_LIB must name the runtime");
        let model = irlume_common::HashedModel::new(std::fs::read(path).expect("mesh bytes"));
        let original = model.bytes().as_ptr();
        let mut session =
            TfliteSession::from_pinned_model(model, crate::onnx::LANDMARKER_MESH_TFLITE_SHA256, 2)
                .expect("pinned mesh session");
        assert_eq!(
            session._model.data().as_ptr(),
            original,
            "the source view must retain the accepted allocation without a clone"
        );
        let shape = session.input_shape().expect("mesh input shape");
        let output = session
            .run_f32(&vec![0.0; shape.iter().product()])
            .expect("invoke with the original artifact moved into the session");
        assert!(!output.is_empty());
        assert!(output
            .iter()
            .all(|(_, data)| data.iter().all(|v| v.is_finite())));
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_override_is_not_collapsed_to_unset() {
        use std::os::unix::ffi::OsStrExt;
        // env::var().ok() read a non-UTF-8 override as ABSENT, which fell
        // through to a packaged library the operator did not choose (#296
        // review); the lossless reading keeps the override in force.
        let value = OsStr::from_bytes(b"/tmp/lib-\xff.so");
        assert!(!override_is_unset(value));
        assert!(explicit_library_path(value).is_ok());
    }

    #[test]
    fn a_relative_override_is_refused_as_a_loader_search() {
        // dlopen(3) treats a no-slash name as a search through
        // LD_LIBRARY_PATH and the loader cache: a library the daemon did
        // not choose. The override must name a file absolutely.
        let e = explicit_library_path(OsStr::new("libtensorflowlite_c.so")).unwrap_err();
        assert!(e.to_string().contains("absolute path"), "{e}");
        assert!(explicit_library_path(OsStr::new("/usr/lib64/libtensorflowlite_c.so")).is_ok());
    }

    #[test]
    fn without_an_override_only_existing_packaged_paths_are_candidates() {
        let c = tflite_lib_candidates(None, |p| p == Path::new(PACKAGED_TFLITE_LIBS[0]));
        assert_eq!(c, vec![PathBuf::from(PACKAGED_TFLITE_LIBS[0])]);
        let none = tflite_lib_candidates(None, |_| false);
        assert!(none.is_empty(), "no file, no candidate: {none:?}");
    }

    #[test]
    fn root_trust_gate_refuses_untrusted_tflite_override_and_packaged_paths() {
        use std::os::unix::fs::{symlink, MetadataExt as _, PermissionsExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let uid = std::fs::metadata(root).unwrap().uid();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dir = root.join("usr/share/irlume/tflite");
        for anc in [
            root.join("usr"),
            root.join("usr/share"),
            root.join("usr/share/irlume"),
            dir.clone(),
        ] {
            std::fs::create_dir_all(&anc).unwrap();
            std::fs::set_permissions(&anc, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let lib = dir.join("libtensorflowlite_c.so");
        std::fs::write(&lib, b"not-an-elf-binary").unwrap();
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o666)).unwrap();

        // 0666 file rejected as OverrideInvalid (before dlopen) under root trust.
        match load_override_in(root, &lib, Some(uid)) {
            Err(TfliteUnavailable::OverrideInvalid { reason, .. }) => {
                assert!(reason.contains("group/world-writable"), "{reason}");
            }
            other => panic!("expected OverrideInvalid for 0666 file, got {other:?}"),
        }
        let pkg_err = load_packaged_in(root, &lib, Some(uid)).unwrap_err();
        assert!(pkg_err.contains("group/world-writable"), "{pkg_err}");

        // Non-root owner rejected before dlopen.
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();
        match load_override_in(root, &lib, Some(uid.wrapping_add(1))) {
            Err(TfliteUnavailable::OverrideInvalid { reason, .. }) => {
                assert!(reason.contains("owner uid"), "{reason}");
            }
            other => panic!("expected OverrideInvalid for non-root owner, got {other:?}"),
        }

        // 0775 parent directory rejected before dlopen.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        match load_override_in(root, &lib, Some(uid)) {
            Err(TfliteUnavailable::OverrideInvalid { reason, .. }) => {
                assert!(reason.contains("group/world-writable"), "{reason}");
            }
            other => panic!("expected OverrideInvalid for 0775 dir, got {other:?}"),
        }

        // Symlink inside 0775 directory rejected before dlopen.
        let link = dir.join("link.so");
        symlink(&lib, &link).unwrap();
        match load_override_in(root, &link, Some(uid)) {
            Err(TfliteUnavailable::OverrideInvalid { reason, .. }) => {
                assert!(reason.contains("group/world-writable"), "{reason}");
            }
            other => panic!("expected OverrideInvalid for untrusted symlink, got {other:?}"),
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Clean root-owned file passes the trust gate and reaches dlopen
        // (OverrideFailed), scrubbing /proc/self/fd/<fd> back to `lib`.
        let err = load_override_in(root, &lib, Some(uid)).unwrap_err();
        assert!(matches!(err, TfliteUnavailable::OverrideFailed { .. }));
        let formatted = err.to_string();
        assert!(!formatted.contains("/proc/self/fd/"), "{formatted}");
        assert!(
            formatted.contains(&lib.display().to_string()),
            "{formatted}"
        );

        // Unprivileged callers (None) bypass the root-only check and reach dlopen.
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            load_override_in(root, &lib, None),
            Err(TfliteUnavailable::OverrideFailed { .. })
        ));
    }
}
