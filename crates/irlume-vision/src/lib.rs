// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The ML pipeline: detect -> align -> embed. CPU-first ONNX via `ort`.
//!
//! Commercially-clean, GPL-3.0-compatible bill of materials (all permissive):
//!   * Detection:   YuNet  (MIT)      `face_detection_yunet_2023mar.onnx`
//!     bbox + 5 landmarks; runs at the fixed 640x640 letterbox (INPUT_SIZE in
//!     detect.rs).
//!   * Recognition: AuraFace (Apache) `glintr100.onnx`, ResNet100/ArcFace,
//!     512-D embedding, 112x112 input, standard 5-point alignment.
//!
//! The weights ship inside the distro packages (installed to
//! /usr/share/irlume/models and loaded from disk at daemon start; a git clone
//! fetches them from the models-v2 release via scripts/fetch-models.sh). Do NOT swap
//! in InsightFace buffalo_l/antelopev2 or YuNet's bundled SCRFD: their weights
//! are non-commercial, which CONFLICTS with GPL's downstream-commercial freedom.

pub mod align;
pub mod detect;
pub mod forensics;
pub mod light;
#[cfg(feature = "litert-backend")]
pub mod litert;
pub mod moire;
#[cfg(feature = "onnx")]
pub(crate) mod onnx_patch;
pub mod photometry;
pub mod pnp;
pub mod quality;
pub mod radiometry;
pub mod relight;
#[cfg(feature = "ablation-research")]
pub mod sensor_forensics;
pub(crate) mod stats;
pub mod stereo;
pub mod swap_guards;
#[cfg(feature = "tflite")]
pub mod tflite;
#[cfg(feature = "ablation-research")]
pub mod tier2_photometry;
#[cfg(any(feature = "onnx", feature = "tflite"))]
pub(crate) mod trusted_lib;

pub use pnp::Pose3D;
pub use quality::OfiqQualityMetrics;

/// 5 facial landmarks (left eye, right eye, nose, left mouth, right mouth),
/// in pixel coordinates of the source frame. Output by the detector.
pub type Landmarks5 = [(f32, f32); 5];

/// A detected face.
#[derive(Clone)]
pub struct Detection {
    pub bbox: [f32; 4], // x1, y1, x2, y2
    pub score: f32,
    pub landmarks: Landmarks5,
}

/// A detection every consumer can do arithmetic on: finite box, score, and
/// keypoints. Model output is untrusted numerics, and Rust's saturating
/// float→int cast turns a NaN coordinate into pixel (0,0), so a NaN eye
/// landmark makes the glint cues sample the frame corner as if it were an eye
/// (measured with the historical `landmark_failure_probe` example in
/// `irlume-auth`, retired in `b10d1933` / pre-removal tree `2a195b87`,
/// archived in `docs/pad-results/2026-08-05-landmark-failure-modes.md`, where
/// it read a corner hotspot as an open eye). Dropped at the source, because guarding every
/// consumer is the pattern that misses one.
pub fn detection_is_finite(d: &Detection) -> bool {
    d.bbox.iter().all(|v| v.is_finite())
        && d.score.is_finite()
        && d.landmarks
            .iter()
            .all(|&(x, y)| x.is_finite() && y.is_finite())
}

/// Approximate head orientation from the 5 landmarks, with no 3D model: a 2D
/// heuristic for a frontality gate (Windows Hello uses a ±15° head-orientation
/// step). It rejects clearly off-angle presentations; it is *not* degree-
/// calibrated. `yaw_asym` and `pitch_frac` are scale-invariant (ratios).
#[derive(Debug, Clone, Copy)]
pub struct HeadPose {
    /// Horizontal nose asymmetry between the eyes: `|d(nose,left_eye) -
    /// d(nose,right_eye)| / (sum)`. ~0 frontal, →1 turned left/right.
    pub yaw_asym: f32,
    /// SIGNED horizontal turn, for directional enrollment guidance. Computed in
    /// pure image space (nose x vs the eye-midpoint x, normalized by half the
    /// inter-eye span), so it's independent of which landmark index is labelled
    /// "left". Negative = the nose sits toward image-LEFT; positive = image-RIGHT.
    /// On a non-mirrored camera frame (irlume never flips the capture), nose-
    /// toward-image-left means the person is looking to THEIR OWN right. ~0 frontal.
    pub yaw_signed: f32,
    /// Nose's vertical position between the eye line and mouth line. ~0.5
    /// frontal. Verified against a live camera: SMALLER when looking UP (the
    /// nose tip swings up toward the eye line), LARGER when looking DOWN (the
    /// nose tip drops toward the mouth), the opposite of the naive reading.
    pub pitch_frac: f32,
}

/// Estimate [`HeadPose`] from landmarks `[left_eye, right_eye, nose, left_mouth,
/// right_mouth]`. Defaults to frontal (0.0 / 0.5) on degenerate geometry.
pub fn head_pose(lm: &Landmarks5) -> HeadPose {
    let (le, re, nose, lmth, rmth) = (lm[0], lm[1], lm[2], lm[3], lm[4]);
    let (dl, dr) = ((nose.0 - le.0).abs(), (re.0 - nose.0).abs());
    let yaw_asym = if dl + dr > 1e-3 {
        (dl - dr).abs() / (dl + dr)
    } else {
        0.0
    };
    // Signed yaw straight from image x, label-agnostic (uses the eye midpoint,
    // not "which eye is left"). Half the inter-eye span makes it ~unit-scaled.
    let eye_mid_x = (le.0 + re.0) / 2.0;
    let half_span = ((re.0 - le.0).abs() / 2.0).max(1e-3);
    let yaw_signed = (nose.0 - eye_mid_x) / half_span;
    let eye_y = (le.1 + re.1) / 2.0;
    let span = (lmth.1 + rmth.1) / 2.0 - eye_y;
    let pitch_frac = if span.abs() > 1e-3 {
        (nose.1 - eye_y) / span
    } else {
        0.5
    };
    HeadPose {
        yaw_asym,
        yaw_signed,
        pitch_frac,
    }
}

#[cfg(test)]
mod detection_finite_tests {
    use super::*;

    #[test]
    fn one_non_finite_field_anywhere_disqualifies_a_detection() {
        let good = Detection {
            bbox: [10.0, 10.0, 60.0, 70.0],
            score: 0.9,
            landmarks: [
                (20.0, 30.0),
                (50.0, 30.0),
                (35.0, 45.0),
                (25.0, 60.0),
                (45.0, 60.0),
            ],
        };
        assert!(detection_is_finite(&good));
        let mut bad_box = good.clone();
        bad_box.bbox[2] = f32::NAN;
        assert!(!detection_is_finite(&bad_box));
        let mut bad_score = good.clone();
        bad_score.score = f32::INFINITY;
        assert!(!detection_is_finite(&bad_score));
        // The case that motivated the guard: finite box and score, one NaN
        // eye. Downstream this samples pixel (0,0) as the eye.
        let mut bad_eye = good.clone();
        bad_eye.landmarks[1] = (f32::NAN, 30.0);
        assert!(!detection_is_finite(&bad_eye));
    }
}

#[cfg(test)]
mod head_pose_tests {
    use super::*;

    #[test]
    fn frontal_face_is_centered() {
        // ARCFACE reference geometry: nose centered between eyes, mid eye-mouth.
        let lm: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (32.0, 36.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        let p = head_pose(&lm);
        assert!(p.yaw_asym < 0.05, "yaw {}", p.yaw_asym);
        assert!((p.pitch_frac - 0.5).abs() < 0.05, "pitch {}", p.pitch_frac);
    }

    #[test]
    fn turned_head_raises_yaw_asym() {
        // Nose shifted toward the left eye (head turned) -> high asymmetry.
        let lm: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (25.0, 36.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        assert!(
            head_pose(&lm).yaw_asym > 0.35,
            "{}",
            head_pose(&lm).yaw_asym
        );
    }

    #[test]
    fn yaw_signed_tracks_nose_side() {
        // Eye midpoint x = 32. Nose toward image-LEFT (x=25 < 32) -> negative.
        let left: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (25.0, 36.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        assert!(
            head_pose(&left).yaw_signed < -0.3,
            "{}",
            head_pose(&left).yaw_signed
        );
        // Nose toward image-RIGHT (x=39 > 32) -> positive.
        let right: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (39.0, 36.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        assert!(
            head_pose(&right).yaw_signed > 0.3,
            "{}",
            head_pose(&right).yaw_signed
        );
        // Frontal (nose centered) -> ~0.
        let mid: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (32.0, 36.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        assert!(
            head_pose(&mid).yaw_signed.abs() < 0.05,
            "{}",
            head_pose(&mid).yaw_signed
        );
    }

    #[test]
    fn nose_toward_eyeline_lowers_pitch_frac() {
        // Nose risen toward the eye line = looking UP -> small pitch fraction.
        // (Live-verified: looking DOWN instead drives the nose toward the mouth
        // and raises pitch_frac; this geometry is the looking-UP case.)
        let lm: Landmarks5 = [
            (20.0, 24.0),
            (44.0, 24.0),
            (32.0, 28.0),
            (24.0, 48.0),
            (40.0, 48.0),
        ];
        assert!(
            head_pose(&lm).pitch_frac < 0.30,
            "{}",
            head_pose(&lm).pitch_frac
        );
    }
}

/// L2-normalized face embedding. 512 dims for AuraFace.
pub const EMBED_DIM: usize = 512;
pub type Embedding = [f32; EMBED_DIM];

#[cfg(feature = "onnx")]
mod onnx {
    use super::{Detection, Embedding, EMBED_DIM};
    use crate::align;
    #[cfg(feature = "litert-backend")]
    use crate::litert::{hardware as litert_error, ModelSession};

    enum InferenceSession {
        Onnx(Session),
        #[cfg(feature = "litert-backend")]
        LiteRt(ModelSession),
    }

    #[cfg(feature = "litert-backend")]
    fn require_litert_frame(
        w: u32,
        h: u32,
        channels: usize,
        len: usize,
    ) -> irlume_common::Result<()> {
        let expected = (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(channels));
        if w == 0 || h == 0 || expected != Some(len) {
            return Err(litert_error("invalid frame size"));
        }
        Ok(())
    }
    use ort::session::builder::AutoDevicePolicy;
    use ort::session::{
        builder::{GraphOptimizationLevel, SessionBuilder},
        Session,
    };
    use ort::value::Tensor;

    /// Intra-op threads per ONNX session of the small models (detection,
    /// rescue, mesh, IR PAD, adapter). Keep two threads for model latency;
    /// disable idle spinning separately in `build_session` so resident
    /// sessions do not spend CPU time waiting for their next inference.
    const ORT_INTRA_THREADS: usize = 2;

    /// The largest heavy-model pool: the largest the bit-identity gate
    /// (`heavy_models_answer_bit_identically_at_every_pool`) compares, so no
    /// host runs a pool whose outputs were never checked. No host with more
    /// than ten cores was measured.
    pub(crate) const HEAVY_THREADS_MAX: usize = 16;

    /// The longest `session.intra_op_thread_affinities` value every supported
    /// ONNX Runtime accepts: a config value may hold 4096 bytes up to 1.24.2
    /// and 8192 from 1.24.3 (`config_options.h`), and 1.24 is the oldest
    /// runtime irlume loads.
    const ORT_CONFIG_VALUE_MAX: usize = 4096;

    /// The intra-op pool of one ONNX session: its thread count and, when
    /// set, the value of ONNX Runtime's `session.intra_op_thread_affinities`
    /// (one entry per pool thread beyond the caller's, 1-based CPU ids).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct IntraPool {
        threads: usize,
        affinity: Option<String>,
    }

    impl IntraPool {
        /// A pool of `threads`, confined by `affinity` when given.
        #[cfg(test)]
        pub(crate) fn new(threads: usize, affinity: Option<&str>) -> Self {
            Self {
                threads,
                affinity: affinity.map(str::to_owned),
            }
        }
    }

    /// The pool of the small models.
    const SMALL_POOL: IntraPool = IntraPool {
        threads: ORT_INTRA_THREADS,
        affinity: None,
    };

    /// The heavy models' pool, read from the building thread's CPU affinity
    /// and the CPU topology each time a heavy session is built, so a session
    /// never carries a placement older than its thread's mask.
    ///
    /// Two threads (#508) cost these models about half their speed, and the
    /// contention #508 avoided came from consent-watch capture threads that
    /// no longer exist. One thread per physical core is the count ONNX
    /// Runtime's own default picks, but that default pins each thread to a
    /// core from the whole machine's core list, ignoring the process
    /// affinity and cgroup cpusets, and pinning measured slower on a hybrid
    /// i5-1335U. Left unpinned on a Ryzen 7 5700G, eight threads measured
    /// slower than six, consistent with threads stacking on SMT siblings, so
    /// where a core holds two or more allowed CPUs every pool thread beyond
    /// the caller's may use only the first allowed CPU of each core and the
    /// scheduler still places them; elsewhere the threads stay unpinned.
    /// Outputs are bit-identical at every pool tried
    /// (docs/research/2026-10-22-heavy-model-pools.md).
    pub(crate) fn heavy_pool() -> IntraPool {
        let cores = live_cores();
        // A cgroup CPU quota (`CPUQuota=`) bounds this below the mask.
        let available = std::thread::available_parallelism()
            .map_or(ORT_INTRA_THREADS, std::num::NonZeroUsize::get);
        let pool = heavy_pool_for(cores.as_deref(), available);
        irlume_common::dlog!(
            "onnx: heavy session uses {} intra-op threads, {} (physical cores {:?}, \
             available CPUs {available})",
            pool.threads,
            if pool.affinity.is_some() {
                "one CPU per core"
            } else {
                "unpinned"
            },
            cores.as_ref().map(Vec::len)
        );
        pool
    }

    /// The calling thread's allowed CPUs grouped by physical core, from its
    /// affinity mask and each CPU's sysfs topology; `None` when either
    /// cannot be read.
    fn live_cores() -> Option<Vec<Vec<usize>>> {
        physical_cores(&thread_cpus()?, |cpu| {
            let topology = format!("/sys/devices/system/cpu/cpu{cpu}/topology");
            std::fs::read_to_string(format!("{topology}/core_cpus_list"))
                .or_else(|_| std::fs::read_to_string(format!("{topology}/thread_siblings_list")))
                .ok()
        })
    }

    /// The CPUs the calling thread may run on, which its pool threads
    /// inherit: `sched_getaffinity`, which reads no file and so needs no
    /// AppArmor rule, else the process's `Cpus_allowed_list` when the
    /// kernel's mask outgrows a `cpu_set_t` (more than 1024 CPUs).
    pub(crate) fn thread_cpus() -> Option<Vec<usize>> {
        // SAFETY: `cpu_set_t` is a plain bit array, for which all zero bits
        // is a valid (empty) set.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `set` is a live, writable `cpu_set_t` of exactly the size
        // passed, and pid 0 names the calling thread.
        let read =
            unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
        if read == 0 {
            let cpus: Vec<usize> = (0..libc::CPU_SETSIZE as usize)
                .filter(|&cpu| {
                    // SAFETY: `cpu` is below `CPU_SETSIZE`, the bit count of
                    // `set`, so the lookup stays inside it.
                    unsafe { libc::CPU_ISSET(cpu, &set) }
                })
                .collect();
            if !cpus.is_empty() {
                return Some(cpus);
            }
        }
        allowed_cpus(&std::fs::read_to_string("/proc/self/status").ok()?)
    }

    /// The heavy-model pool for `cores` (each the allowed CPUs sharing one
    /// physical core, lowest first) and `available` scheduler CPUs: one
    /// thread per core, bounded by `available` (a cgroup quota can be
    /// smaller) and [`HEAVY_THREADS_MAX`], never below the small-model
    /// count. Where some core holds two or more allowed CPUs and the pool
    /// fits the cores, every thread beyond the caller's may use only the
    /// first CPU of each core, unless that affinity outgrows what every
    /// supported runtime accepts (past about 80 cores with interleaved
    /// sibling numbering). An unreadable topology keeps the small pool.
    fn heavy_pool_for(cores: Option<&[Vec<usize>]>, available: usize) -> IntraPool {
        let Some(cores) = cores.filter(|cores| !cores.is_empty()) else {
            return SMALL_POOL;
        };
        let threads = cores
            .len()
            .min(available)
            .clamp(ORT_INTRA_THREADS, HEAVY_THREADS_MAX);
        let siblings = cores.iter().any(|core| core.len() > 1);
        let affinity = (siblings && threads <= cores.len())
            .then(|| vec![first_cpus(cores); threads - 1].join(";"))
            .filter(|affinity| affinity.len() <= ORT_CONFIG_VALUE_MAX);
        IntraPool { threads, affinity }
    }

    /// The first CPU of every core, 1-based as ONNX Runtime counts them: one
    /// `first-last` interval when they run consecutively, else a comma list
    /// (a thread's entry is one or the other, `thread_utils.cc`).
    fn first_cpus(cores: &[Vec<usize>]) -> String {
        let firsts: Vec<usize> = cores.iter().map(|core| core[0] + 1).collect();
        match firsts.as_slice() {
            [first, .., last] if firsts.windows(2).all(|pair| pair[1] == pair[0] + 1) => {
                format!("{first}-{last}")
            }
            _ => firsts
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    /// The CPUs of a kernel CPU list such as `0-3,8,10-11`, in order.
    fn cpu_list(list: &str) -> Option<Vec<usize>> {
        let mut cpus = Vec::new();
        for range in list.trim().split(',') {
            let (first, last): (usize, usize) = match range.split_once('-') {
                Some((first, last)) => (first.parse().ok()?, last.parse().ok()?),
                None => {
                    let cpu = range.parse().ok()?;
                    (cpu, cpu)
                }
            };
            if first > last || last - first > 4096 {
                return None;
            }
            cpus.extend(first..=last);
        }
        (!cpus.is_empty()).then_some(cpus)
    }

    /// The CPUs in `Cpus_allowed_list` of a `/proc/<pid>/status` text: the
    /// process affinity, which systemd's `CPUAffinity=`, cpusets and
    /// `taskset` set.
    fn allowed_cpus(status: &str) -> Option<Vec<usize>> {
        cpu_list(
            status
                .lines()
                .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?,
        )
    }

    /// The allowed CPUs grouped by physical core, each group lowest first and
    /// the groups by their lowest CPU: SMT siblings share one
    /// `core_cpus_list`. A CPU without a readable list is skipped: an offline
    /// CPU has no topology directory, and while `sched_getaffinity` names
    /// only active CPUs, the `Cpus_allowed_list` fallback also names offline
    /// ones (`nosmt`, VMs with more possible than present CPUs). `None` when
    /// no CPU's list is readable.
    fn physical_cores(
        allowed: &[usize],
        siblings: impl Fn(usize) -> Option<String>,
    ) -> Option<Vec<Vec<usize>>> {
        let mut cores: std::collections::BTreeMap<Vec<usize>, Vec<usize>> = Default::default();
        for &cpu in allowed {
            let Some(core) = siblings(cpu).as_deref().and_then(cpu_list) else {
                continue;
            };
            cores.entry(core).or_default().push(cpu);
        }
        let mut cores: Vec<Vec<usize>> = cores
            .into_values()
            .map(|mut cpus| {
                cpus.sort_unstable();
                cpus.dedup();
                cpus
            })
            .collect();
        cores.sort_unstable();
        (!cores.is_empty()).then_some(cores)
    }

    fn err<E: std::fmt::Display>(e: E) -> irlume_common::Error {
        irlume_common::Error::Hardware(format!("onnx: {e}"))
    }

    /// Where the irlume packages install onnxruntime: Fedora/Copr first,
    /// then the Debian/Ubuntu universal .deb and PPA layout (their systemd
    /// override hands the path to the daemon only, so a bare CLI run needs
    /// this list; packaging/README.md records both).
    const PACKAGED_ORTS: &[&str] = irlume_common::PACKAGED_ORT_PATHS;

    /// Standard distro library locations checked after [`PACKAGED_ORTS`] when
    /// running as root without an explicit `ORT_DYLIB_PATH`, avoiding an
    /// unguarded bare-soname `dlopen("libonnxruntime.so")` search.
    const SYSTEM_ORTS: &[&str] = &[
        "/usr/lib64/libonnxruntime.so",
        "/usr/lib/libonnxruntime.so",
        "/usr/lib/x86_64-linux-gnu/libonnxruntime.so",
    ];

    const PROC_SELF_FD_PREFIX: &str = "/proc/self/fd/";

    /// Resolve the display path of a library mapped by `dlopen`.
    ///
    /// When a library was previously loaded through `/proc/self/fd/<old_fd>`,
    /// glibc retains that string in `link_map->l_name` even after `<old_fd>`
    /// has been closed and potentially recycled for an unrelated open file.
    /// Never canonicalize a `/proc/self/fd/` path returned by `dladdr`:
    /// canonicalize the currently-live `asked_name` when it is itself a
    /// `/proc/self/fd/` path, and otherwise fall back to `asked_name` without
    /// dereferencing the stale fd.
    fn resolve_mapped_path(
        asked_name: &str,
        dli_fname: Option<&str>,
        canonicalize: impl FnOnce(&std::path::Path) -> std::io::Result<std::path::PathBuf>,
    ) -> String {
        match dli_fname {
            Some(reported) if reported.starts_with(PROC_SELF_FD_PREFIX) => {
                if asked_name.starts_with(PROC_SELF_FD_PREFIX) {
                    canonicalize(std::path::Path::new(asked_name))
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| asked_name.to_string())
                } else {
                    asked_name.to_string()
                }
            }
            Some(reported) => canonicalize(std::path::Path::new(reported))
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| reported.to_string()),
            None => {
                if asked_name.starts_with(PROC_SELF_FD_PREFIX) {
                    canonicalize(std::path::Path::new(asked_name))
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| asked_name.to_string())
                } else {
                    asked_name.to_string()
                }
            }
        }
    }

    /// The candidate the resolver would load, pure over its inputs so the
    /// selection is testable without touching the process environment: an
    /// explicit non-empty `ORT_DYLIB_PATH` wins, else the first packaged copy
    /// present. `None` means "ask the system loader". An EMPTY variable reads
    /// as unset, matching pinned ort's own treatment of it (#269 review).
    fn configured_ort(
        explicit: Option<&std::ffi::OsStr>,
        is_file: impl Fn(&std::path::Path) -> bool,
    ) -> Option<std::path::PathBuf> {
        if let Some(value) = explicit.filter(|value| !value.is_empty()) {
            return Some(value.into());
        }
        PACKAGED_ORTS
            .iter()
            .map(std::path::PathBuf::from)
            .find(|path| is_file(path))
    }

    /// Prove `name` (a path or a bare soname) is a loadable ONNX Runtime that
    /// provides the API level pinned ort will demand, with the loader's own
    /// words when it is not. On success, returns the runtime's version string.
    ///
    /// This CANNOT be delegated to `ort::init_from`: measured on 2026-08-04,
    /// a load failure inside ort parks the process in a futex exactly like
    /// the lazy path does (straced with `ORT_DYLIB_PATH=/etc/hostname`: the
    /// file opens, dlopen rejects it, then FUTEX_WAIT forever, no output), so
    /// the probe has to establish loadability first with its own dlopen. On
    /// success the handle is KEPT for the life of the process, deliberately:
    /// `ort` then reopens the same name (dlopen reference counting makes that
    /// cheap), the probed object and the used object cannot diverge, and
    /// unloading is what LeakSanitizer rightly complains about, since dlclose
    /// on a C++ runtime orphans the allocations its static initializers made
    /// (measured in CI: 80 bytes in 2 allocations from libonnxruntime's init
    /// under dlopen).
    ///
    /// The API-level floor is checked here for the same reason: handed a
    /// runtime below the floor, `ort::init_from` does not return. Measured on
    /// 2026-08-06 against onnxruntime 1.20.1 (#187): the calling thread
    /// parked in `futex_do_wait` with no output and no CPU, so the daemon
    /// answered every client "still starting" indefinitely while systemd
    /// showed it healthy. `GetApi` documents null as "this version is
    /// unsupported", so null IS the version answer, not a call failure.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct OrtIdentity {
        version: String,
        build_info: String,
        description: String,
    }

    #[derive(Debug)]
    struct ProbeFailure {
        message: String,
        still_mapped: bool,
    }

    /// Close `handle` and report whether `name` remains mapped in the dynamic
    /// linker afterward (for example because the DSO carries `DF_1_NODELETE`
    /// or was already resident in-process).
    ///
    /// # Safety
    ///
    /// `handle` must be a live non-null handle returned by `libc::dlopen` that
    /// has not yet been closed, and `name` must be a valid NUL-terminated C
    /// string.
    unsafe fn dlclose_and_check_resident(handle: *mut libc::c_void, name: &std::ffi::CStr) -> bool {
        libc::dlclose(handle);
        // POSIX/glibc dlopen(3) requires RTLD_NOW or RTLD_LAZY alongside
        // RTLD_NOLOAD; omitting both fails with EINVAL and returns NULL.
        let check = libc::dlopen(
            name.as_ptr(),
            libc::RTLD_NOW | libc::RTLD_NOLOAD | libc::RTLD_LOCAL,
        );
        if !check.is_null() {
            libc::dlclose(check);
            true
        } else {
            false
        }
    }

    fn probe_runtime(name: &std::ffi::CStr) -> Result<OrtIdentity, String> {
        probe_runtime_detailed(name).map_err(|failure| failure.message)
    }

    fn probe_runtime_detailed(name: &std::ffi::CStr) -> Result<OrtIdentity, ProbeFailure> {
        // SAFETY: dlopen/dlerror/dlsym/dlclose with valid NUL-terminated
        // strings; the handle is non-null when dlsym runs, retained on
        // success, and closed on the failures past it. The two OrtApiBase
        // calls go through `ort_sys`'s own declarations, so the signatures
        // match the ABI ort itself uses, and every returned pointer is
        // null-checked before it is read.
        unsafe {
            let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let why = libc::dlerror();
                let why = if why.is_null() {
                    "dlopen failed with no message".to_string()
                } else {
                    std::ffi::CStr::from_ptr(why).to_string_lossy().into_owned()
                };
                return Err(ProbeFailure {
                    message: why,
                    still_mapped: false,
                });
            }
            let sym = libc::dlsym(handle, c"OrtGetApiBase".as_ptr());
            if sym.is_null() {
                // Where dlclose is right: a foreign library that will not be
                // used again. A future test exercising this path under
                // LeakSanitizer will see that library's own initializer
                // allocations; that is this close, not a defect in the probe.
                let still_mapped = dlclose_and_check_resident(handle, name);
                return Err(ProbeFailure {
                    message: "the library loads but exports no OrtGetApiBase; it is not an \
                              ONNX Runtime"
                        .to_string(),
                    still_mapped,
                });
            }
            // The FILE the loader mapped, not the soname it was asked for.
            // The two diverge exactly when it matters: on the #187 reporter's
            // machine, "libonnxruntime.so" resolved to a third-party
            // /usr/lib/libonnxruntime_x64.so that no package manager owned,
            // and the mapped path in /proc was the fact that solved the
            // issue. dladdr on the symbol we already resolved answers it for
            // free; a null or absent dli_fname degrades to the asked-for
            // name rather than failing a probe that otherwise succeeded.
            let mut info: libc::Dl_info = std::mem::zeroed();
            let dli_fname = if libc::dladdr(sym, &mut info) != 0 && !info.dli_fname.is_null() {
                Some(std::ffi::CStr::from_ptr(info.dli_fname).to_string_lossy())
            } else {
                None
            };
            let asked_name = name.to_string_lossy();
            // dladdr reports the path dlopen was given, which through a
            // symlink is the symlink; canonicalize so the message names the
            // file that is actually mapped (measured: a 1.20.1 behind a
            // symlink reported the symlink until this), while never
            // dereferencing a potentially stale /proc/self/fd/<N> from a
            // previous root probe's link_map->l_name.
            let mapped = resolve_mapped_path(asked_name.as_ref(), dli_fname.as_deref(), |path| {
                std::fs::canonicalize(path)
            });
            let get_base: unsafe extern "system" fn() -> *const ort::sys::OrtApiBase =
                std::mem::transmute(sym);
            let verdict = inspect_api_base(get_base());
            match verdict {
                Ok((version, build_info)) => Ok(OrtIdentity {
                    description: describe_runtime(&version, &mapped),
                    version,
                    build_info,
                }),
                Err(why) => {
                    let still_mapped = dlclose_and_check_resident(handle, name);
                    Err(ProbeFailure {
                        message: format!("{why} (the loader mapped {mapped})"),
                        still_mapped,
                    })
                }
            }
        }
    }

    /// The verdict on an `OrtApiBase`: the runtime's `(version, build_info)`
    /// strings when it provides the API level pinned ort will demand, the
    /// refusal naming its version and the floor when it does not.
    ///
    /// Separate from [`probe_runtime`] so the floor decision is testable
    /// against an in-process fake `OrtApiBase` (#304 review): the real
    /// refusal needs a pre-1.24 libonnxruntime, which CI does not have, and
    /// both probe tests return before reaching the floor check, so a mutant
    /// deleting it would have survived them.
    ///
    /// # Safety
    ///
    /// `base` must be null or point to a live `OrtApiBase` whose function
    /// pointers are callable, and any non-null `OrtApi` returned by `GetApi`
    /// must expose a valid `GetBuildInfoString` entry; returned strings, when
    /// non-null, are copied out while the library backing them is still mapped
    /// (the caller holds the dlopen handle across this call).
    unsafe fn inspect_api_base(
        base: *const ort::sys::OrtApiBase,
    ) -> Result<(String, String), String> {
        if base.is_null() {
            return Err(
                "OrtGetApiBase returned null; the library is not a usable ONNX Runtime".to_string(),
            );
        }
        let version_ptr = ((*base).GetVersionString)();
        let version = if version_ptr.is_null() {
            "(unknown version)".to_string()
        } else {
            std::ffi::CStr::from_ptr(version_ptr)
                .to_string_lossy()
                .into_owned()
        };
        // `GetApi` documents null as "this version is unsupported", so null
        // IS the version answer, not a call failure.
        let api = ((*base).GetApi)(ort::MINOR_VERSION);
        if api.is_null() {
            return Err(format!(
                "this is ONNX Runtime {version}, which does not provide API level {api} \
                 (first shipped in ONNX Runtime 1.{api}); irlume needs 1.{api} or newer",
                api = ort::MINOR_VERSION
            ));
        }
        let build_info_ptr = ((*api).GetBuildInfoString)();
        let build_info = if build_info_ptr.is_null() {
            "(unknown build)".to_string()
        } else {
            std::ffi::CStr::from_ptr(build_info_ptr)
                .to_string_lossy()
                .into_owned()
        };
        Ok((version, build_info))
    }

    /// Probe, then hand the SAME name to pinned ort, which retains the handle
    /// in its own global. The probe has already established everything ort's
    /// own init would park on: the library loads, it is an ONNX Runtime, and
    /// it provides the pinned API level (ort re-checks that floor, but only
    /// ever against a runtime the probe passed). Measured 2026-08-06, #187:
    /// before the probe checked the floor, a below-floor runtime made this
    /// call park forever instead of returning.
    ///
    /// The environment is committed here, with telemetry disabled: the
    /// pinned binding enables the provider's events by default, and a dropped
    /// builder leaves that default in place (ADR-0044 §1). The process
    /// environment is still never written.
    fn load_ort(path: &std::path::Path) -> Result<OrtIdentity, String> {
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| format!("{} contains a NUL byte", path.display()))?;
        let identity = probe_runtime(&name)
            .map_err(|why| format!("cannot load ONNX Runtime from {}: {why}", path.display()))?;
        ort::init_from(path)
            .map(|builder| builder.with_telemetry(false).commit())
            .map_err(|e| {
                format!(
                    "cannot initialize ONNX Runtime from {}: {e}",
                    path.display()
                )
            })
            .and_then(|inserted| environment_committed(inserted, identity))
    }

    fn scrub_fd_path(
        text: String,
        fd_path: &std::path::Path,
        display_path: &std::path::Path,
    ) -> String {
        text.replace(
            &fd_path.display().to_string(),
            &display_path.display().to_string(),
        )
    }

    static RETAINED_TRUSTED_ORT_LIBS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(u64, u64), crate::trusted_lib::TrustedLibrary>>,
    > = std::sync::OnceLock::new();

    fn retained_trusted_ort_libs() -> &'static std::sync::Mutex<
        std::collections::HashMap<(u64, u64), crate::trusted_lib::TrustedLibrary>,
    > {
        RETAINED_TRUSTED_ORT_LIBS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
    }

    /// Probe a verified ONNX Runtime descriptor and retain its
    /// [`crate::trusted_lib::TrustedLibrary`] for process lifetime whenever
    /// the mapping remains resident in glibc (on success, or on a post-`dlopen`
    /// failure where `dlclose` did not unload the DSO, such as `DF_1_NODELETE`
    /// or an already-resident library).
    ///
    /// Because glibc retains the `/proc/self/fd/<N>` string in
    /// `link_map->l_name` / `l_libname` for as long as the DSO stays mapped,
    /// closing FD `N` afterward lets a later `open()` (such as
    /// `tflite_runtime()`) recycle FD `N`, causing glibc's
    /// `dlopen("/proc/self/fd/N")` name lookup to return the resident library
    /// handle instead of the newly opened library. Retaining the descriptor
    /// keyed by `(dev, ino)` pins FD `N` forever, prevents concurrent duplicate
    /// `/proc/self/fd/<N>` aliases for the same inode, reuses the pinned FD
    /// across repeated probes without leaking descriptors, and drops unmapped
    /// failing descriptors cleanly.
    fn probe_and_retain_trusted_in(
        retained: &std::sync::Mutex<
            std::collections::HashMap<(u64, u64), crate::trusted_lib::TrustedLibrary>,
        >,
        trusted: crate::trusted_lib::TrustedLibrary,
        probe: impl FnOnce(&std::ffi::CStr) -> Result<OrtIdentity, ProbeFailure>,
    ) -> Result<(std::path::PathBuf, OrtIdentity), (std::path::PathBuf, String)> {
        let key = trusted.dev_ino();
        let mut map = retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = map.get(&key) {
            let fd_path = existing.fd_path();
            let fd_cstr = match existing.fd_cstr() {
                Ok(cstr) => cstr,
                Err(why) => return Err((fd_path, why)),
            };
            // Drop the duplicate descriptor immediately and release the lock
            // before re-probing the already-retained descriptor (which is never
            // removed from `retained`).
            drop(trusted);
            drop(map);
            return match probe(&fd_cstr) {
                Ok(identity) => Ok((fd_path, identity)),
                Err(failure) => Err((fd_path, failure.message)),
            };
        }
        let fd_path = trusted.fd_path();
        let fd_cstr = match trusted.fd_cstr() {
            Ok(cstr) => cstr,
            Err(why) => return Err((fd_path, why)),
        };
        match probe(&fd_cstr) {
            Ok(identity) => {
                map.insert(key, trusted);
                Ok((fd_path, identity))
            }
            Err(failure) => {
                if failure.still_mapped {
                    map.insert(key, trusted);
                }
                Err((fd_path, failure.message))
            }
        }
    }

    fn load_ort_from_trusted_in(
        retained: &std::sync::Mutex<
            std::collections::HashMap<(u64, u64), crate::trusted_lib::TrustedLibrary>,
        >,
        path: &std::path::Path,
        trusted: crate::trusted_lib::TrustedLibrary,
        probe: impl FnOnce(&std::ffi::CStr) -> Result<OrtIdentity, ProbeFailure>,
        load: impl FnOnce(&std::path::Path) -> Result<OrtIdentity, String>,
    ) -> Result<OrtIdentity, String> {
        // Probe and retain `trusted` BEFORE calling `load` (`load_ort`) so that
        // even if `ort::init_from` or `environment_committed` fails afterward,
        // the FD whose `/proc/self/fd/<N>` name `probe_runtime` registered in
        // glibc's link_map stays pinned open for the life of the process.
        let (fd_path, _probed) =
            probe_and_retain_trusted_in(retained, trusted, probe).map_err(|(fd_path, why)| {
                scrub_fd_path(
                    format!("cannot load ONNX Runtime from {}: {why}", fd_path.display()),
                    &fd_path,
                    path,
                )
            })?;
        match load(&fd_path) {
            Ok(mut identity) => {
                identity.description = scrub_fd_path(identity.description, &fd_path, path);
                Ok(identity)
            }
            Err(why) => Err(scrub_fd_path(why, &fd_path, path)),
        }
    }

    fn load_ort_from_trusted(
        path: &std::path::Path,
        trusted: crate::trusted_lib::TrustedLibrary,
    ) -> Result<OrtIdentity, String> {
        load_ort_from_trusted_in(
            retained_trusted_ort_libs(),
            path,
            trusted,
            probe_runtime_detailed,
            load_ort,
        )
    }

    fn probe_trusted(
        path: &std::path::Path,
        trusted: crate::trusted_lib::TrustedLibrary,
    ) -> Result<OrtIdentity, String> {
        match probe_and_retain_trusted_in(
            retained_trusted_ort_libs(),
            trusted,
            probe_runtime_detailed,
        ) {
            Ok((fd_path, mut identity)) => {
                identity.description = scrub_fd_path(identity.description, &fd_path, path);
                Ok(identity)
            }
            Err((fd_path, why)) => Err(scrub_fd_path(why, &fd_path, path)),
        }
    }

    fn missing_explicit_ort_message(path: &std::path::Path) -> String {
        format!(
            "ORT_DYLIB_PATH points at {} which does not exist; the \
             irlume packages install it at {} (Fedora) or {} \
             (Debian/Ubuntu); sudo drops the variable, pass it with \
             `sudo env ORT_DYLIB_PATH=...`",
            path.display(),
            PACKAGED_ORTS[0],
            PACKAGED_ORTS[1]
        )
    }

    fn path_under_root(root: &std::path::Path, abs_path: &str) -> std::path::PathBuf {
        match abs_path.strip_prefix('/') {
            Some(rel) => root.join(rel),
            None => std::path::PathBuf::from(abs_path),
        }
    }

    enum RootOrtSelection {
        Trusted {
            path: std::path::PathBuf,
            trusted: crate::trusted_lib::TrustedLibrary,
        },
        ExplicitNotFound {
            path: std::path::PathBuf,
            message: String,
        },
        Refused {
            path: std::path::PathBuf,
            message: String,
        },
        NoneFound(String),
    }

    /// Select and pin a trusted ONNX Runtime candidate under `root` for root
    /// processes. Never pre-filters candidates with symlink-following
    /// `is_file()`, fails closed on any tampered candidate instead of skipping
    /// it, and never falls back to bare-soname `dlopen("libonnxruntime.so")`.
    fn select_root_ort_in(
        root: &std::path::Path,
        explicit: Option<&std::ffi::OsStr>,
        expected_uid: u32,
    ) -> RootOrtSelection {
        if let Some(value) = explicit.filter(|value| !value.is_empty()) {
            let path = std::path::PathBuf::from(value);
            return match crate::trusted_lib::open_trusted_library_in(root, &path, expected_uid) {
                Ok(trusted) => RootOrtSelection::Trusted { path, trusted },
                Err(crate::trusted_lib::TrustedLibError::NotFound(_)) => {
                    RootOrtSelection::ExplicitNotFound {
                        message: missing_explicit_ort_message(&path),
                        path,
                    }
                }
                Err(crate::trusted_lib::TrustedLibError::Refused(message)) => {
                    RootOrtSelection::Refused { path, message }
                }
            };
        }

        for raw in PACKAGED_ORTS.iter().chain(SYSTEM_ORTS.iter()) {
            let path = path_under_root(root, raw);
            match crate::trusted_lib::open_trusted_library_in(root, &path, expected_uid) {
                Ok(trusted) => return RootOrtSelection::Trusted { path, trusted },
                Err(crate::trusted_lib::TrustedLibError::NotFound(_)) => {}
                Err(crate::trusted_lib::TrustedLibError::Refused(message)) => {
                    return RootOrtSelection::Refused { path, message };
                }
            }
        }

        RootOrtSelection::NoneFound(format!(
            "libonnxruntime.so was not found in trusted packaged ({}, {}) or system \
             ({}, {}, {}) locations, and bare-soname dlopen(\"libonnxruntime.so\") is \
             refused as root; install the irlume package's onnxruntime or set a trusted \
             ORT_DYLIB_PATH",
            PACKAGED_ORTS[0], PACKAGED_ORTS[1], SYSTEM_ORTS[0], SYSTEM_ORTS[1], SYSTEM_ORTS[2]
        ))
    }

    #[cfg(test)]
    fn load_ort_with_trust(
        root: &std::path::Path,
        path: &std::path::Path,
        expected_root_uid: Option<u32>,
    ) -> Result<OrtIdentity, String> {
        if let Some(expected_uid) = expected_root_uid {
            let trusted = crate::trusted_lib::open_trusted_library_in(root, path, expected_uid)
                .map_err(crate::trusted_lib::TrustedLibError::message)?;
            return load_ort_from_trusted(path, trusted);
        }
        load_ort(path)
    }

    fn probe_candidate_path_in(
        root: &std::path::Path,
        path: &std::path::Path,
        expected_root_uid: Option<u32>,
    ) -> Result<OrtIdentity, String> {
        if let Some(expected_uid) = expected_root_uid {
            let trusted = crate::trusted_lib::open_trusted_library_in(root, path, expected_uid)
                .map_err(crate::trusted_lib::TrustedLibError::message)?;
            return probe_trusted(path, trusted);
        }
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| format!("{} contains a NUL byte", path.display()))?;
        probe_runtime(&name)
    }

    fn resolve_and_load_ort_in(
        root: &std::path::Path,
        explicit: Option<&std::ffi::OsStr>,
        expected_root_uid: Option<u32>,
        load_trusted: impl FnOnce(
            &std::path::Path,
            crate::trusted_lib::TrustedLibrary,
        ) -> Result<OrtIdentity, String>,
        load_plain: impl FnOnce(&std::path::Path) -> Result<OrtIdentity, String>,
    ) -> Result<OrtIdentity, String> {
        if let Some(expected_uid) = expected_root_uid {
            return match select_root_ort_in(root, explicit, expected_uid) {
                RootOrtSelection::Trusted { path, trusted } => load_trusted(&path, trusted)
                    .inspect(|identity| {
                        irlume_common::dlog!(
                            "onnxruntime {} loaded from {}",
                            identity.description,
                            path.display()
                        );
                    }),
                RootOrtSelection::ExplicitNotFound { message, .. }
                | RootOrtSelection::Refused { message, .. }
                | RootOrtSelection::NoneFound(message) => Err(message),
            };
        }
        if let Some(path) = configured_ort(explicit, |p| p.is_file()) {
            // An explicit path that is not a file gets the actionable
            // message rather than a load error about a missing file.
            if !path.is_file() {
                return Err(missing_explicit_ort_message(&path));
            }
            return load_plain(&path).inspect(|identity| {
                irlume_common::dlog!(
                    "onnxruntime {} loaded from {}",
                    identity.description,
                    path.display()
                );
            });
        }
        // No explicit path, no packaged copy (unprivileged caller): ask the
        // system loader, through ort so acceptance and retention still apply.
        load_plain(std::path::Path::new("libonnxruntime.so"))
            .inspect(|identity| {
                irlume_common::dlog!(
                    "onnxruntime {} loaded via the system loader",
                    identity.description
                );
            })
            .map_err(|system_error| {
                format!(
                    "libonnxruntime.so was not loadable (no ORT_DYLIB_PATH, nothing \
                     at {} or {}, and the system loader failed: {system_error}); \
                     install the irlume package's onnxruntime or set ORT_DYLIB_PATH",
                    PACKAGED_ORTS[0], PACKAGED_ORTS[1]
                )
            })
    }

    fn runtime_resolution_in(
        root: &std::path::Path,
        explicit: Option<&std::ffi::OsStr>,
        expected_root_uid: Option<u32>,
    ) -> (Option<std::path::PathBuf>, Result<String, String>) {
        if let Some(expected_uid) = expected_root_uid {
            return match select_root_ort_in(root, explicit, expected_uid) {
                RootOrtSelection::Trusted { path, trusted } => {
                    let verdict =
                        probe_trusted(&path, trusted).map(|identity| identity.description);
                    (Some(path), verdict)
                }
                RootOrtSelection::ExplicitNotFound { path, message }
                | RootOrtSelection::Refused { path, message } => (Some(path), Err(message)),
                RootOrtSelection::NoneFound(message) => (None, Err(message)),
            };
        }
        let candidate = configured_ort(explicit, |p| p.is_file());
        let verdict = match candidate.as_deref() {
            Some(path) => {
                probe_candidate_path_in(root, path, None).map(|identity| identity.description)
            }
            None => probe_runtime(c"libonnxruntime.so").map(|identity| identity.description),
        };
        (candidate, verdict)
    }

    /// The verdict on the environment builder's `commit`: `Ok(value)` when
    /// irlume's builder is the one the crate took. Otherwise another
    /// environment was configured before the loader ran, and nothing says
    /// its telemetry is off, so the runtime is refused.
    fn environment_committed<T>(inserted: bool, value: T) -> Result<T, String> {
        if inserted {
            Ok(value)
        } else {
            Err(
                "an ONNX Runtime environment was configured before irlume could disable its \
                 telemetry; load models through irlume_vision, which commits the environment \
                 itself"
                    .to_string(),
            )
        }
    }

    static ORT_VERDICT: std::sync::OnceLock<Result<OrtIdentity, String>> =
        std::sync::OnceLock::new();

    /// Settle the onnxruntime library BEFORE ort's lazy default path can park
    /// on it, and return the cached runtime identity.
    ///
    /// `load-dynamic`'s failure mode for an unresolvable library is not an
    /// error: the loader walks its paths and the process parks forever in a
    /// futex with no output (straced on 2026-08-04, #266; sudo scrubbing
    /// `ORT_DYLIB_PATH` is the easy trigger, and the CLI's model commands hit
    /// it where the daemon's unit file does not). Loading explicitly through
    /// [`load_ort`] turns every failure into an error naming the fix. The
    /// environment is never written: mutating it here would be unsound once
    /// any other thread exists, and this crate's constructors are public API
    /// with no single-threaded guarantee.
    fn ensure_ort_identity() -> irlume_common::Result<&'static OrtIdentity> {
        ORT_VERDICT
            .get_or_init(|| {
                let explicit = std::env::var_os("ORT_DYLIB_PATH");
                resolve_and_load_ort_in(
                    std::path::Path::new("/"),
                    explicit.as_deref(),
                    crate::trusted_lib::root_trust_uid(),
                    load_ort_from_trusted,
                    load_ort,
                )
            })
            .as_ref()
            .map_err(|e| irlume_common::Error::Hardware(e.clone()))
    }

    fn ensure_ort_resolvable() -> irlume_common::Result<()> {
        ensure_ort_identity().map(|_| ())
    }

    /// The resolved ONNX Runtime `(version, build_info)` identity.
    ///
    /// Settles the ONNX Runtime probe on first call and returns the runtime's
    /// `GetVersionString()` and `GetBuildInfoString()` values for host-local
    /// prepacked cache keying (ADR-0047).
    ///
    /// # Errors
    ///
    /// Returns an error if ONNX Runtime cannot be resolved, fails the API
    /// floor check, or fails environment initialization.
    pub fn ort_runtime_identity() -> irlume_common::Result<(&'static str, &'static str)> {
        let identity = ensure_ort_identity()?;
        Ok((identity.version.as_str(), identity.build_info.as_str()))
    }

    /// The text `runtime_resolution` reports for a runtime of `version`
    /// mapped from `mapped`.
    fn describe_runtime(version: &str, mapped: &str) -> String {
        format!("{version}{RUNTIME_MAPPED_FROM}{mapped}")
    }

    /// The separator between the version and the mapped path in that text.
    const RUNTIME_MAPPED_FROM: &str = ", mapped from ";

    /// What the onnxruntime resolver would use in this process, for `irlume
    /// doctor`: the candidate (an explicit or packaged path, or the system
    /// loader when `None`) plus the probe's verdict on it, `Ok` carrying the
    /// runtime's own version string.
    ///
    /// A dlopen probe, not a full `ort` init: doctor must be able to report a
    /// broken runtime and move on, and `ort`'s global init is the code whose
    /// failure mode is a silent park (#187). dlopen of a runtime already
    /// loaded by this process is a reference-count bump, so calling this
    /// after models loaded costs nothing new.
    pub fn runtime_resolution() -> (Option<std::path::PathBuf>, Result<String, String>) {
        let explicit = std::env::var_os("ORT_DYLIB_PATH");
        runtime_resolution_in(
            std::path::Path::new("/"),
            explicit.as_deref(),
            crate::trusted_lib::root_trust_uid(),
        )
    }

    /// Pin the session to the exact default CPU execution provider: register
    /// the environment's Microsoft CPU device explicitly. Explicit
    /// registration is the only suppression of the automatic
    /// device-selection policy the builder arms (upstream has no API to
    /// disarm it; the policy otherwise ranks any other CPU-type EP ahead of
    /// the default, which the CPU-session warnings must not silently rely
    /// on), with the CPU preference policy as
    /// the fallback.
    fn pin_default_cpu_ep(b: SessionBuilder) -> irlume_common::Result<SessionBuilder> {
        let Ok(env) = ort::environment::Environment::current() else {
            return b.with_auto_device(AutoDevicePolicy::PreferCPU).map_err(err);
        };
        let mut default_cpus = env.devices().filter(|device| {
            // The exact reference CPU EP: name, vendor and hardware type all
            // checked, so another CPU-type device (even a Microsoft-vendor
            // one) can never substitute for the CPU session.
            device.ep().is_ok_and(|ep| ep == "CPUExecutionProvider")
                && device.ep_vendor().is_ok_and(|vendor| vendor == "Microsoft")
                && matches!(device.hardware_device().ty(), ort::memory::DeviceType::CPU)
        });
        match default_cpus.next() {
            Some(device) => b.with_devices([device], None).map_err(err),
            None => b.with_auto_device(AutoDevicePolicy::PreferCPU).map_err(err),
        }
    }

    /// [`build_session`] at `pool`, else at the small models' pool: a heavy
    /// pool is a speed choice and must never take face authentication down,
    /// and the outputs are the same at either. A pool the runtime cannot set
    /// up (an affinity it refuses, threads a task limit will not start)
    /// loads as every model did before (#508); a failure the small pool
    /// shares returns the first error, without a warning.
    fn build(model: &[u8], pool: &IntraPool) -> irlume_common::Result<Session> {
        build_or_small_pool(pool, |pool| build_session(model, pool))
    }

    #[cfg(all(test, feature = "litert-backend"))]
    pub(super) fn comparison_session(model: &[u8], heavy: bool) -> irlume_common::Result<Session> {
        let pool = if heavy { heavy_pool() } else { SMALL_POOL };
        build(model, &pool)
    }

    /// The fallback of [`build`] over any session constructor.
    fn build_or_small_pool<T>(
        pool: &IntraPool,
        mut build: impl FnMut(&IntraPool) -> irlume_common::Result<T>,
    ) -> irlume_common::Result<T> {
        match build(pool) {
            Err(error) if *pool != SMALL_POOL => match build(&SMALL_POOL) {
                Ok(session) => {
                    irlume_common::jout_warn!(
                        "irlume: an ONNX session failed to build with {} intra-op threads \
                         ({error}); it runs on {ORT_INTRA_THREADS}",
                        pool.threads
                    );
                    Ok(session)
                }
                Err(_) => Err(error),
            },
            result => result,
        }
    }

    fn build_session(model: &[u8], pool: &IntraPool) -> irlume_common::Result<Session> {
        ensure_ort_resolvable()?;
        session_options(pool)?
            .commit_from_memory(model)
            .map_err(err)
    }

    /// The same session configuration for production commits and C API tests.
    fn session_options(pool: &IntraPool) -> irlume_common::Result<SessionBuilder> {
        // Never inherit execution providers a custom host registered on the
        // process `ort::Environment`: they would place this build's sessions
        // outside the exact CPU provider (ADR-0039 section 2). The crate arms
        // an accelerator-preferring device policy on every builder, so
        // the exact CPU provider is pinned as well.
        let b = Session::builder()
            .map_err(err)?
            .with_no_environment_execution_providers()
            .map_err(err)?;
        let b = pin_default_cpu_ep(b)?;
        // Each resident model has its own pool. Let idle workers block while
        // another model runs, retaining the pool's threads for each active
        // inference.
        let mut b = b.with_intra_threads(pool.threads).map_err(err)?;
        if let Some(affinity) = &pool.affinity {
            b = b
                .with_config_entry("session.intra_op_thread_affinities", affinity)
                .map_err(err)?;
        }
        b.with_intra_op_spinning(false)
            .map_err(err)?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(err)
    }

    const PREPACK_EXT_MIN_BYTES: &str = "1024";

    fn validate_ext_data_filename(ext_data_filename: &str) -> irlume_common::Result<()> {
        if ext_data_filename.is_empty()
            || ext_data_filename == "."
            || ext_data_filename == ".."
            || ext_data_filename.contains(['/', '\\', '\0'])
        {
            return Err(irlume_common::Error::Io(format!(
                "external data filename must be a single path component: {ext_data_filename:?}"
            )));
        }
        Ok(())
    }

    fn build_session_from_file(
        model_path: &std::path::Path,
        pool: &IntraPool,
    ) -> irlume_common::Result<Session> {
        ensure_ort_resolvable()?;
        session_options(pool)?
            .commit_from_file(model_path)
            .map_err(err)
    }

    fn build_heavy_from_prepacked_file(
        model_path: &std::path::Path,
    ) -> irlume_common::Result<Session> {
        let pool = heavy_pool();
        build_or_small_pool(&pool, |pool| build_session_from_file(model_path, pool))
    }

    fn export_session_prepacked(
        model: &[u8],
        out_model_path: &std::path::Path,
        ext_data_filename: &str,
        pool: &IntraPool,
    ) -> irlume_common::Result<()> {
        ensure_ort_resolvable()?;
        let _session = session_options(pool)?
            .with_optimized_model_path(out_model_path)
            .map_err(err)?
            .with_config_entry(
                "session.optimized_model_external_initializers_file_name",
                ext_data_filename,
            )
            .map_err(err)?
            .with_config_entry(
                "session.optimized_model_external_initializers_min_size_in_bytes",
                PREPACK_EXT_MIN_BYTES,
            )
            .map_err(err)?
            .with_config_entry("session.save_external_prepacked_constant_initializers", "1")
            .map_err(err)?
            .commit_from_memory(model)
            .map_err(err)?;
        Ok(())
    }

    fn remove_partial_export(out_model_path: &std::path::Path, ext_data_filename: &str) {
        let _ = std::fs::remove_file(out_model_path);
        if let Some(parent) = out_model_path.parent() {
            let _ = std::fs::remove_file(parent.join(ext_data_filename));
        }
    }

    fn export_heavy_prepacked_model(
        model: &[u8],
        out_model_path: &std::path::Path,
        ext_data_filename: &str,
    ) -> irlume_common::Result<()> {
        validate_ext_data_filename(ext_data_filename)?;
        let pool = heavy_pool();
        let mut attempt = 0usize;
        build_or_small_pool(&pool, |pool| {
            if attempt > 0 {
                remove_partial_export(out_model_path, ext_data_filename);
            }
            attempt += 1;
            export_session_prepacked(model, out_model_path, ext_data_filename, pool)
        })
    }

    /// AuraFace embedder (ONNX). Loaded once in the daemon.
    pub struct Embedder {
        session: InferenceSession,
    }

    impl Embedder {
        #[cfg(feature = "litert-backend")]
        pub(crate) fn from_litert(session: ModelSession) -> Self {
            Self {
                session: InferenceSession::LiteRt(session),
            }
        }

        /// Each embedder session owns its thread pool and defaults to the
        /// shared settings for heavy models.
        ///
        /// # Errors
        ///
        /// Returns an error if the runtime cannot initialize or load the model.
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build(model, &heavy_pool())?),
            })
        }

        /// Export a pre-optimized ONNX graph and external prepacked constant
        /// initializers for host-local `mmap` loading (ADR-0047).
        ///
        /// # Errors
        ///
        /// Returns an error if `ext_data_filename` is not a single filename,
        /// or if ONNX Runtime fails to build or write the optimized artifacts.
        pub fn export_prepacked_model(
            model: &[u8],
            out_model_path: &std::path::Path,
            ext_data_filename: &str,
        ) -> irlume_common::Result<()> {
            export_heavy_prepacked_model(model, out_model_path, ext_data_filename)
        }

        /// Load an embedder session from a verified pre-optimized ONNX graph
        /// whose external prepacked initializers sit beside `model_path`
        /// (ADR-0047).
        ///
        /// # Errors
        ///
        /// Returns an error if ONNX Runtime cannot initialize or load the
        /// prepacked session from `model_path`.
        pub fn load_from_prepacked_file(
            model_path: &std::path::Path,
        ) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build_heavy_from_prepacked_file(model_path)?),
            })
        }

        /// [`Self::load_from_memory`] with an explicit pool and without the
        /// small-pool fallback, for the gate that the pool never changes an
        /// output bit.
        #[cfg(test)]
        pub(crate) fn load_with_pool(
            model: &[u8],
            pool: &IntraPool,
        ) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build_session(model, pool)?),
            })
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            Self::load_from_memory(&bytes)
        }

        /// Embed an already-aligned 112x112 RGB chip -> L2-normalized 512-D vector.
        ///
        /// Preprocessing is FROZEN: channel order per [`align::INPUT_IS_RGB`],
        /// (px-127.5)/128.0, NCHW; output L2-normalized. Note the divisor is
        /// /128.0, while the InsightFace reference for graphs WITHOUT baked
        /// Sub/Mul nodes (this artifact; first nodes are raw Conv/PRelu)
        /// computes /127.5. The divergence is measured and accepted: on
        /// 19,526 genuine pairs (suncal corpus, ORT 1.28.0, 2026-08-20;
        /// the `norm_ab_bench` example in `irlume-auth`) the mean cosine shift is +0.00028 with +0.0005 on
        /// cross-scene pairs — under 0.2% of the ~0.18 match-threshold margin,
        /// and uniform on both sides. Thresholds and every stored template are
        /// coherent with /128.0; do NOT "correct" the constant without
        /// re-baselining thresholds and re-enrolling.
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn embed(&mut self, chip_rgb: &[u8]) -> irlume_common::Result<Embedding> {
            Ok(self.embed_with_norm(chip_rgb)?.0)
        }

        /// Test-time augmentation: embed the chip + its horizontal mirror, average,
        /// renormalize. Benchmarked on LFW to cut RGB false-rejects (~27% relative
        /// at thr 0.50; FRR@0.55 13.6%->9.5%) with FAR unchanged (<=1e-4). RGB PATH
        /// ONLY: on NIR it over-smooths the low-texture embedding (no EER gain,
        /// slightly worse at low FAR), so the IR path keeps plain `embed`.
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn embed_tta(&mut self, chip_rgb: &[u8]) -> irlume_common::Result<Embedding> {
            Ok(self.embed_tta_with_norm(chip_rgb)?.0)
        }

        /// Test-time augmentation returning both the L2-normalized embedding
        /// and the mean pre-normalization L2 norm (`0.5 * (norm_orig + norm_flip)`),
        /// matching [`Self::embed_tta`] bit-for-bit on the embedding.
        ///
        /// # Errors
        ///
        /// Returns an error if the chip cannot be preprocessed or the runtime
        /// fails to execute or decode the output embeddings.
        pub fn embed_tta_with_norm(
            &mut self,
            chip_rgb: &[u8],
        ) -> irlume_common::Result<(Embedding, f32)> {
            let flipped = crate::align::flip_h(chip_rgb);
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let session = match &mut self.session {
                InferenceSession::Onnx(session) => session,
                InferenceSession::LiteRt(_) => {
                    let (a, norm_a) = self.embed_with_norm(chip_rgb)?;
                    let (b, norm_b) = self.embed_with_norm(&flipped)?;
                    let fused: Embedding = std::array::from_fn(|i| a[i] + b[i]);
                    let (embedding, _) = litert_embedding(&fused)?;
                    return Ok((embedding, mean_norm(norm_a, norm_b)));
                }
            };
            let [(a, norm_a), (b, norm_b)] =
                embed_batch_onnx_with_norms(session, [chip_rgb, &flipped])?;
            Ok((tta_mean(&a, &b)?, mean_norm(norm_a, norm_b)))
        }

        /// Embed an RGB chip (with flip test-time augmentation) and an IR chip
        /// together. On ONNX Runtime, all three `[112, 112]` chips run in a
        /// single `[3, 3, 112, 112]` forward pass, matching serial `embed_tta`
        /// plus `embed` bit-for-bit; LiteRT keeps its single-chip calls.
        ///
        /// # Errors
        ///
        /// Returns an error if either chip cannot be preprocessed or the
        /// runtime fails to execute or decode the output embeddings.
        pub fn embed_pair_with_rgb_tta(
            &mut self,
            rgb_chip: &[u8],
            ir_chip: &[u8],
        ) -> irlume_common::Result<(Embedding, Embedding)> {
            let (rgb, _rgb_norm, ir, _ir_norm) =
                self.embed_pair_with_rgb_tta_with_norms(rgb_chip, ir_chip)?;
            Ok((rgb, ir))
        }

        /// Embed an RGB chip (with flip test-time augmentation) and an IR chip
        /// together, returning `(rgb_emb, rgb_pre_norm, ir_emb, ir_pre_norm)`.
        ///
        /// `rgb_pre_norm` is `0.5 * (norm_orig + norm_flip)` and `ir_pre_norm`
        /// is the raw IR pre-normalization L2 norm. Both embeddings match
        /// [`Self::embed_pair_with_rgb_tta`] bit-for-bit across ONNX and
        /// LiteRT backends.
        ///
        /// # Errors
        ///
        /// Returns an error if either chip cannot be preprocessed or the
        /// runtime fails to execute or decode the output embeddings.
        pub fn embed_pair_with_rgb_tta_with_norms(
            &mut self,
            rgb_chip: &[u8],
            ir_chip: &[u8],
        ) -> irlume_common::Result<(Embedding, f32, Embedding, f32)> {
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let session = match &mut self.session {
                InferenceSession::Onnx(session) => session,
                InferenceSession::LiteRt(_) => {
                    let (rgb, rgb_norm) = self.embed_tta_with_norm(rgb_chip)?;
                    let (ir, ir_norm) = self.embed_with_norm(ir_chip)?;
                    return Ok((rgb, rgb_norm, ir, ir_norm));
                }
            };
            let flipped = crate::align::flip_h(rgb_chip);
            let [(rgb_a, norm_a), (rgb_b, norm_b), (ir, norm_ir)] =
                embed_batch_onnx_with_norms(session, [rgb_chip, &flipped, ir_chip])?;
            Ok((
                tta_mean(&rgb_a, &rgb_b)?,
                mean_norm(norm_a, norm_b),
                ir,
                norm_ir,
            ))
        }

        /// Embed AND return the PRE-normalization L2 norm of the raw feature: an
        /// AdaFace/MagFace-style quality proxy (clearer faces tend to produce
        /// larger feature norms; degraded/low-light faces smaller). The returned
        /// embedding is still L2-normalized; the norm is the quality signal for
        /// fusion weighting / low-quality gating. (AuraFace is ArcFace-trained, not
        /// AdaFace, so the norm↔quality correlation must be validated empirically.)
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn embed_with_norm(
            &mut self,
            chip_rgb: &[u8],
        ) -> irlume_common::Result<(Embedding, f32)> {
            #[cfg(feature = "litert-backend")]
            if matches!(self.session, InferenceSession::LiteRt(_))
                && chip_rgb.len() != 3 * align::OUT_SIZE.pow(2) as usize
            {
                return Err(litert_error("invalid aligned chip length"));
            }
            let data = align::preprocess_arcface(chip_rgb);
            self.embed_preprocessed_with_norm(&data)
        }

        /// Embed an ALREADY-preprocessed NCHW f32 tensor (the shape produced by
        /// [`align::preprocess_arcface`]). A seam for benches that vary the
        /// preprocessing constants deliberately; production paths always go
        /// through [`Self::embed`]/[`Self::embed_tta`].
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn embed_preprocessed(&mut self, data: &[f32]) -> irlume_common::Result<Embedding> {
            Ok(self.embed_preprocessed_with_norm(data)?.0)
        }

        fn embed_preprocessed_with_norm(
            &mut self,
            data: &[f32],
        ) -> irlume_common::Result<(Embedding, f32)> {
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let session = match &mut self.session {
                InferenceSession::Onnx(session) => session,
                InferenceSession::LiteRt(session) => {
                    return litert_embedding(&session.run_single(data)?)
                }
            };
            let n = align::OUT_SIZE as i64;
            let expected = (3 * n * n) as usize;
            if data.len() != expected {
                return Err(err(format!(
                    "preprocessed tensor len {} != expected {expected}",
                    data.len()
                )));
            }
            let tensor = Tensor::from_array(([1i64, 3, n, n], data.to_vec())).map_err(err)?;
            // Positional input (single-input model); avoids needing the input name.
            let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
            let (_shape, raw) = outputs[0].try_extract_tensor::<f32>().map_err(err)?;
            embedding_and_norm(raw)
        }
    }

    #[cfg(feature = "litert-backend")]
    fn litert_embedding(raw: &[f32]) -> irlume_common::Result<(Embedding, f32)> {
        let (embedding, norm) = embedding_and_norm(raw)?;
        if !norm.is_finite() || norm <= 1e-12 {
            return Err(litert_error("invalid embedding norm"));
        }
        Ok((embedding, norm))
    }

    /// The flip test-time augmentation: the renormalized sum of an embedding
    /// and its mirror's, checked with the same norm rule as single-row output.
    pub(crate) fn tta_mean(a: &Embedding, b: &Embedding) -> irlume_common::Result<Embedding> {
        let fused: Embedding = std::array::from_fn(|k| a[k] + b[k]);
        let (embedding, _) = embedding_and_norm(&fused)?;
        Ok(embedding)
    }

    /// Overflow-safe mean of two pre-normalization L2 norms.
    ///
    /// Halving each operand before adding avoids `f32` overflow when both
    /// norms exceed `f32::MAX / 2` (for example `2e38`) while preserving exact
    /// rounding for normal norms whose sum fits in `f32`.
    pub(crate) fn mean_norm(norm_a: f32, norm_b: f32) -> f32 {
        norm_a * 0.5 + norm_b * 0.5
    }

    /// The recognizer's raw output as an L2-normalized embedding and the
    /// pre-normalization norm; the decoder for its output.
    pub(crate) fn embedding_and_norm(raw: &[f32]) -> irlume_common::Result<(Embedding, f32)> {
        if raw.len() != EMBED_DIM {
            return Err(err(format!("expected {EMBED_DIM}-D, got {}", raw.len())));
        }
        if raw.iter().any(|x| !x.is_finite()) {
            return Err(err("embedding output contains non-finite values"));
        }
        let mut out = [0.0f32; EMBED_DIM];
        out.copy_from_slice(raw);
        let norm = out.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm.is_finite() && norm > 1e-12 {
            // Preserve exact f32 arithmetic and rounding for normal embeddings.
            for x in &mut out {
                *x /= norm;
            }
            if out.iter().any(|x| !x.is_finite()) {
                return Err(err("invalid embedding norm"));
            }
            return Ok((out, norm));
        }
        if norm.is_infinite() {
            // Finite components whose squares overflow f32 (for example 1e20):
            // compute the L2 norm in f64 so valid finite vectors are normalized
            // instead of dividing by infinity and returning zeros.
            let norm_f64 = out
                .iter()
                .map(|&x| {
                    let v = f64::from(x);
                    v * v
                })
                .sum::<f64>()
                .sqrt();
            let norm_f32 = norm_f64 as f32;
            if !norm_f64.is_finite() || !norm_f32.is_finite() || norm_f32 <= 1e-12 {
                return Err(err("invalid embedding norm"));
            }
            for x in &mut out {
                *x = (f64::from(*x) / norm_f64) as f32;
            }
            if out.iter().any(|x| !x.is_finite()) {
                return Err(err("invalid embedding norm"));
            }
            return Ok((out, norm_f32));
        }
        Err(err("invalid embedding norm"))
    }

    pub(crate) fn decode_batch_embeddings_with_norms<const N: usize>(
        raw: &[f32],
    ) -> irlume_common::Result<[(Embedding, f32); N]> {
        let expected = N * EMBED_DIM;
        if raw.len() != expected {
            return Err(err(format!(
                "expected {expected}-D batch, got {}",
                raw.len()
            )));
        }
        let mut out = [([0.0f32; EMBED_DIM], 0.0f32); N];
        for (dst, chunk) in out.iter_mut().zip(raw.chunks_exact(EMBED_DIM)) {
            *dst = embedding_and_norm(chunk)?;
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn decode_batch_embeddings<const N: usize>(
        raw: &[f32],
    ) -> irlume_common::Result<[Embedding; N]> {
        Ok(decode_batch_embeddings_with_norms::<N>(raw)?.map(|(emb, _)| emb))
    }

    fn embed_batch_onnx_with_norms<const N: usize>(
        session: &mut Session,
        chips: [&[u8]; N],
    ) -> irlume_common::Result<[(Embedding, f32); N]> {
        let side = align::OUT_SIZE as i64;
        let per_chip = (3 * side * side) as usize;
        let mut batch = Vec::with_capacity(N * per_chip);
        for chip in chips {
            let data = align::preprocess_arcface(chip);
            if data.len() != per_chip {
                return Err(err(format!(
                    "preprocessed tensor len {} != expected {per_chip}",
                    data.len()
                )));
            }
            batch.extend_from_slice(&data);
        }
        let tensor = Tensor::from_array(([N as i64, 3, side, side], batch)).map_err(err)?;
        let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
        let (_shape, raw) = outputs[0].try_extract_tensor::<f32>().map_err(err)?;
        decode_batch_embeddings_with_norms::<N>(raw)
    }

    /// Optional IR embedding adapter (512→512) applied to AuraFace IR embeddings
    /// in the dark path; output is L2-normalized. NONE ships by default since
    /// ADR-0004 (the former CBSR+Oulu-trained adapter carried research-only
    /// training data and worsened unseen identities); the default IR path is raw
    /// AuraFace + per-enrollment calibration. This loads only when a user supplies
    /// their own adapter via `--adapter` / `IRLUME_IR_ADAPTER`, and a residual
    /// form (out = x + k·A(x)) is the expected shape.
    pub struct Adapter {
        session: Session,
    }

    impl Adapter {
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            Ok(Self {
                session: build(model, &SMALL_POOL)?,
            })
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            Self::load_from_memory(&bytes)
        }

        /// Adapt one finite, nonzero 512-D IR embedding into a normalized vector.
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn apply(&mut self, emb: &[f32]) -> irlume_common::Result<Vec<f32>> {
            validate_adapter_embedding(emb)?;
            let tensor =
                Tensor::from_array(([1i64, emb.len() as i64], emb.to_vec())).map_err(err)?;
            let outputs = self.session.run(ort::inputs![tensor]).map_err(err)?;
            let (_shape, raw) = outputs[0].try_extract_tensor::<f32>().map_err(err)?;
            adapter_output(raw)
        }
    }

    fn adapter_output(raw: &[f32]) -> irlume_common::Result<Vec<f32>> {
        validate_adapter_embedding(raw)?;
        crate::align::normalize_embedding(raw).ok_or_else(|| err("invalid adapter embedding"))
    }

    fn validate_adapter_embedding(values: &[f32]) -> irlume_common::Result<()> {
        if values.len() != EMBED_DIM
            || values.iter().any(|v| !v.is_finite())
            || values.iter().all(|&v| v == 0.0)
        {
            return Err(err("adapter requires a finite, nonzero 512-D embedding"));
        }
        Ok(())
    }

    #[cfg(test)]
    mod heavy_pool_tests {
        use super::*;

        #[test]
        fn cpu_lists_and_the_status_affinity_line_parse_in_order() {
            let status = "Name:\tirlumed\nCpus_allowed:\tffff\nCpus_allowed_list:\t0-3,8,10-11\n";
            assert_eq!(allowed_cpus(status), Some(vec![0, 1, 2, 3, 8, 10, 11]));
            assert_eq!(allowed_cpus("Cpus_allowed_list:\t5\n"), Some(vec![5]));
            assert_eq!(cpu_list("0,8\n"), Some(vec![0, 8]));
            assert_eq!(cpu_list("2-3"), Some(vec![2, 3]));
            for broken in [
                "Name:\tirlumed\n",
                "Cpus_allowed_list:\t\n",
                "Cpus_allowed_list:\t3-1\n",
                "Cpus_allowed_list:\t0-x\n",
                "Cpus_allowed_list:\t0-99999\n",
            ] {
                assert_eq!(allowed_cpus(broken), None, "{broken:?}");
            }
        }

        /// A 5700G (eight cores, siblings n and n+8), a 1335U (two P-cores
        /// with siblings, eight E-cores without) and an N100 (four cores).
        fn smt(cpu: usize) -> Option<String> {
            Some(format!("{},{}\n", cpu % 8, cpu % 8 + 8))
        }

        fn hybrid(cpu: usize) -> Option<String> {
            Some(match cpu {
                0 | 1 => "0-1\n".to_owned(),
                2 | 3 => "2-3\n".to_owned(),
                _ => format!("{cpu}\n"),
            })
        }

        #[test]
        fn physical_cores_group_the_allowed_siblings() {
            let all: Vec<usize> = (0..16).collect();
            let cores = physical_cores(&all, smt).unwrap();
            assert_eq!(cores.len(), 8);
            assert_eq!(cores[0], [0, 8]);
            assert_eq!(cores[7], [7, 15]);
            let cores = physical_cores(&(0..12).collect::<Vec<_>>(), hybrid).unwrap();
            assert_eq!(cores.len(), 10);
            assert_eq!(
                (&cores[0], &cores[1], &cores[2]),
                (&vec![0, 1], &vec![2, 3], &vec![4])
            );
            // One allowed thread of each SMT core still names every core once,
            // holding only the allowed CPU.
            let cores = physical_cores(&[8, 1, 2, 3], smt).unwrap();
            assert_eq!(cores, [vec![1], vec![2], vec![3], vec![8]]);
            // An offline CPU (no topology) is skipped, not fatal; nothing
            // readable at all is unknown topology.
            assert_eq!(
                physical_cores(&[0, 1], |cpu| (cpu == 0).then(|| "0".into())),
                Some(vec![vec![0]])
            );
            assert_eq!(physical_cores(&[0], |_| Some("x".into())), None);
            assert_eq!(physical_cores(&[0, 1], |_| None), None);
            assert_eq!(physical_cores(&[], smt), None);
        }

        #[test]
        fn smt_cores_confine_the_pool_to_one_cpu_per_core() {
            let cores = physical_cores(&(0..16).collect::<Vec<_>>(), smt).unwrap();
            let pool = heavy_pool_for(Some(&cores), 16);
            assert_eq!(pool.threads, 8);
            assert_eq!(
                pool.affinity.as_deref(),
                Some(["1-8"; 7].join(";").as_str())
            );
            // A hybrid part with some SMT cores: every core's first CPU.
            let cores = physical_cores(&(0..12).collect::<Vec<_>>(), hybrid).unwrap();
            let pool = heavy_pool_for(Some(&cores), 12);
            assert_eq!(pool.threads, 10);
            assert_eq!(
                pool.affinity.as_deref(),
                Some(["1,3,5,6,7,8,9,10,11,12"; 9].join(";").as_str())
            );
            // A cgroup quota bounds the threads, not the CPUs they may use.
            let pool = heavy_pool_for(Some(&cores), 3);
            assert_eq!(pool.threads, 3);
            assert_eq!(
                pool.affinity.as_deref(),
                Some(["1,3,5,6,7,8,9,10,11,12"; 2].join(";").as_str())
            );
        }

        #[test]
        fn cores_without_siblings_and_unknown_topology_stay_unpinned() {
            let n100: Vec<Vec<usize>> = (0..4).map(|cpu| vec![cpu]).collect();
            assert_eq!(
                heavy_pool_for(Some(&n100), 4),
                IntraPool {
                    threads: 4,
                    affinity: None
                }
            );
            // An affinity holding one thread per SMT core has no siblings left.
            let cores = physical_cores(&(0..8).collect::<Vec<_>>(), smt).unwrap();
            assert_eq!(heavy_pool_for(Some(&cores), 8).affinity, None);
            // The floor of two on one SMT core would not fit one CPU per core.
            assert_eq!(heavy_pool_for(Some(&[vec![0, 1]]), 2).affinity, None);
            assert_eq!(
                heavy_pool_for(Some(&[vec![0]]), 1).threads,
                ORT_INTRA_THREADS
            );
            assert_eq!(heavy_pool_for(None, 16), SMALL_POOL);
            assert_eq!(heavy_pool_for(Some(&[]), 16), SMALL_POOL);
        }

        /// Past sixteen cores the pool stops at the largest size the
        /// bit-identity gate checks, and an affinity longer than the oldest
        /// supported runtime accepts is left out rather than refused.
        #[test]
        fn large_hosts_cap_the_pool_and_bound_the_affinity() {
            // Siblings n and n + cores (AMD, most Intel desktops): one interval.
            let split: Vec<Vec<usize>> = (0..64).map(|core| vec![core, core + 64]).collect();
            let pool = heavy_pool_for(Some(&split), 128);
            assert_eq!(pool.threads, HEAVY_THREADS_MAX);
            assert_eq!(
                pool.affinity.as_deref(),
                Some(["1-64"; 15].join(";").as_str())
            );
            // Siblings 2k and 2k + 1: a comma list, which grows with the cores.
            let interleaved = |cores: usize| -> Vec<Vec<usize>> {
                (0..cores).map(|k| vec![2 * k, 2 * k + 1]).collect()
            };
            let pool = heavy_pool_for(Some(&interleaved(64)), 128);
            assert_eq!(pool.threads, HEAVY_THREADS_MAX);
            let affinity = pool.affinity.expect("64 interleaved cores fit");
            assert_eq!(affinity.split(';').count(), 15);
            assert!(affinity.starts_with("1,3,5,") && affinity.ends_with(",125,127"));
            let longest = heavy_pool_for(Some(&interleaved(82)), 164).affinity;
            assert!(longest.is_some_and(|affinity| affinity.len() <= ORT_CONFIG_VALUE_MAX));
            let pool = heavy_pool_for(Some(&interleaved(83)), 166);
            assert_eq!(
                pool,
                IntraPool {
                    threads: HEAVY_THREADS_MAX,
                    affinity: None
                }
            );
            // Without siblings the cap alone applies.
            let flat: Vec<Vec<usize>> = (0..24).map(|cpu| vec![cpu]).collect();
            assert_eq!(heavy_pool_for(Some(&flat), 24).threads, HEAVY_THREADS_MAX);
        }

        /// The live reads behind `heavy_pool` work on this host: a mistyped
        /// path or a misread mask would leave every host on two threads
        /// while the other tests pass.
        #[test]
        fn this_hosts_affinity_and_topology_read() {
            // sched_getaffinity answers the thread's mask limited to active
            // CPUs; the status line prints the mask itself, which can still
            // name offline CPUs, so compare it limited to the online ones.
            let status =
                std::fs::read_to_string("/proc/thread-self/status").expect("this thread's status");
            let mask = allowed_cpus(&status).expect("this thread's Cpus_allowed_list");
            let expected: Vec<usize> =
                match std::fs::read_to_string("/sys/devices/system/cpu/online") {
                    Ok(online) => {
                        let online = cpu_list(&online).expect("the online CPU list");
                        mask.into_iter()
                            .filter(|cpu| online.contains(cpu))
                            .collect()
                    }
                    Err(_) => mask,
                };
            assert_eq!(thread_cpus(), Some(expected), "sched_getaffinity's mask");
            if std::path::Path::new("/sys/devices/system/cpu/cpu0/topology").exists() {
                let cpus = thread_cpus().unwrap();
                let cores = live_cores().expect("this host's CPU topology");
                let mut grouped: Vec<usize> = cores.concat();
                grouped.sort_unstable();
                assert_eq!(grouped, cpus, "every allowed CPU sits in exactly one core");
            }
        }

        /// The mask is the building thread's own, not the process leader's:
        /// a thread confined to one CPU reads that CPU alone.
        #[test]
        fn a_confined_thread_reads_its_own_mask() {
            let cpu = thread_cpus().expect("this thread's CPU affinity")[0];
            let confined = std::thread::spawn(move || {
                // SAFETY: as in `thread_cpus`, an all-zero `cpu_set_t` is
                // the empty set.
                let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
                // SAFETY: `cpu` comes from this process's mask, so it is
                // below `CPU_SETSIZE`, and `set` is a live `cpu_set_t`.
                unsafe { libc::CPU_SET(cpu, &mut set) };
                // SAFETY: `set` is a live `cpu_set_t` of exactly the size
                // passed, and pid 0 names this spawned thread alone.
                let set_rc = unsafe {
                    libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set)
                };
                assert_eq!(set_rc, 0, "confine the spawned thread");
                (thread_cpus(), heavy_pool())
            })
            .join()
            .expect("the confined thread");
            assert_eq!(confined.0, Some(vec![cpu]));
            assert_eq!(confined.1, SMALL_POOL);
        }

        /// A pool that fails to build loads at the small models' pool, and
        /// a failure the small pool shares keeps its first error.
        #[test]
        fn a_pool_that_fails_to_build_loads_at_the_small_pool() {
            let heavy = IntraPool::new(8, Some("1-8;1-8;1-8;1-8;1-8;1-8;1-8"));
            let mut tried = Vec::new();
            let loaded = build_or_small_pool(&heavy, |pool| {
                tried.push(pool.clone());
                match pool.threads {
                    8 => Err(irlume_common::Error::Hardware("no threads".into())),
                    threads => Ok(threads),
                }
            });
            assert_eq!(loaded.ok(), Some(ORT_INTRA_THREADS));
            assert_eq!(tried, [heavy.clone(), SMALL_POOL]);
            // A two-core SMT host's pool differs from the small one only in
            // its affinity, and falls back all the same.
            let two_cores = heavy_pool_for(Some(&[vec![0, 2], vec![1, 3]]), 4);
            assert_eq!(two_cores, IntraPool::new(2, Some("1-2")));
            let mut tried = Vec::new();
            let loaded = build_or_small_pool(&two_cores, |pool| {
                tried.push(pool.clone());
                if pool.affinity.is_some() {
                    Err(irlume_common::Error::Hardware("refused".into()))
                } else {
                    Ok(pool.threads)
                }
            });
            assert_eq!(loaded.ok(), Some(ORT_INTRA_THREADS));
            assert_eq!(tried, [two_cores, SMALL_POOL]);
            let mut tried = 0;
            let failed = build_or_small_pool(&heavy, |pool| {
                tried += 1;
                Err::<(), _>(irlume_common::Error::Hardware(format!(
                    "{} threads",
                    pool.threads
                )))
            });
            assert_eq!(
                failed.err().map(|error| error.to_string()),
                Some("hardware: 8 threads".to_owned())
            );
            assert_eq!(tried, 2);
            // The small pool itself has nothing to fall back to.
            let mut tried = 0;
            let failed = build_or_small_pool(&SMALL_POOL, |_| {
                tried += 1;
                Err::<(), _>(irlume_common::Error::Hardware("model".into()))
            });
            assert!(failed.is_err());
            assert_eq!(tried, 1);
        }

        /// An affinity ONNX Runtime refuses loads at the small pool instead
        /// of failing the model load.
        #[test]
        fn a_refused_affinity_loads_at_the_small_pool() {
            // The helper first, as for every model the tests load: this test
            // initializes the runtime by itself.
            crate::model_tests::ort_init();
            let path = format!(
                "{}/../../models/face_detection_yunet_2023mar.onnx",
                env!("CARGO_MANIFEST_DIR")
            );
            let model = std::fs::read(&path).expect("models/face_detection_yunet_2023mar.onnx");
            let refused = IntraPool::new(3, Some("x;y"));
            assert!(
                build_session(&model, &refused).is_err(),
                "the runtime refuses it"
            );
            assert!(build(&model, &refused).is_ok(), "the small pool loads");
        }

        /// The ViT and the recognizer load on the per-host pool, every other
        /// model on two threads, and a session takes its pool's threads and
        /// affinity. No output shows any of this, so the source is checked.
        #[test]
        fn only_the_vit_and_the_recognizer_build_on_the_heavy_pool() {
            let source = include_str!("lib.rs");
            let block = |header: &str| {
                let start = source.find(header).expect(header);
                let end = source[start..].find("\n    }\n").expect("impl end");
                &source[start..start + end]
            };
            // Split so this test's own text never matches.
            let heavy = concat!("&heavy", "_pool())?");
            assert_eq!(block("\n    impl Embedder {\n").matches(heavy).count(), 1);
            assert_eq!(block("\n    impl PadVit {\n").matches(heavy).count(), 1);
            assert_eq!(source.matches(heavy).count(), 2, "no other model");
            let session = source
                .split("fn session_options(pool: &IntraPool)")
                .nth(1)
                .and_then(|rest| rest.split("\n    fn ").next())
                .expect("session build");
            assert!(session.contains(".with_intra_threads(pool.threads)"));
            assert!(session.contains("(\"session.intra_op_thread_affinities\", affinity)"));
        }

        /// The runtime reads the telemetry switch when it initializes, and the
        /// test helper sets it. A test that builds a session without a model
        /// loader has to call the helper first, or it can be the one that
        /// initializes the runtime, before the switch is there. No output
        /// shows the order, so the source is checked: in every file of the
        /// crate, since a test outside this one builds a session too.
        #[test]
        fn a_session_is_not_built_before_the_test_helper_ran() {
            // Split so this test's own text never matches.
            let session = [
                concat!("build_sess", "ion(&"),
                concat!("bui", "ld(&"),
                concat!("comparison_", "session("),
            ];
            let helper = concat!("ort_", "init()");
            let mut checked = 0;
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
            for file in rust_files_below(&root) {
                let source = std::fs::read_to_string(&file).expect("the source of this crate");
                for (function, body) in test_functions_of(&source) {
                    if let Some((at, _)) = session
                        .iter()
                        .filter_map(|n| body.find(n).map(|at| (at, *n)))
                        .min()
                    {
                        checked += 1;
                        let first = body.find(helper).unwrap_or(usize::MAX);
                        assert!(
                            first < at,
                            "{} in {} builds a session before the test helper ran",
                            function,
                            file.strip_prefix(&root).unwrap_or(&file).display()
                        );
                    }
                }
            }
            assert!(
                checked >= 1,
                "no test builds a session without a model loader any more"
            );
        }

        /// Every Rust file below `dir`, in a stable order.
        fn rust_files_below(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
            fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
                for entry in std::fs::read_dir(dir).expect("a directory of this crate") {
                    let path = entry.expect("an entry of this crate").path();
                    if path.is_dir() {
                        walk(&path, out);
                    } else if path.extension().is_some_and(|e| e == "rs") {
                        out.push(path);
                    }
                }
            }
            let mut out = Vec::new();
            walk(dir, &mut out);
            out.sort();
            out
        }

        /// The name and the body of every test function in `source`, from the
        /// line after its first to the brace that closes it.
        fn test_functions_of(source: &str) -> Vec<(&str, String)> {
            let mut found = Vec::new();
            let mut depth = 0usize;
            let lines: Vec<&str> = source.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                match line.trim() {
                    "#[test]" => depth = 1,
                    _ if depth == 1 && line.starts_with("#[") => {}
                    _ if depth == 1
                        && line.trim_start().starts_with("fn ")
                        && line.ends_with("() {") =>
                    {
                        depth = 2;
                        let indent = line.len() - line.trim_start().len();
                        let body: Vec<&str> = lines[i + 1..]
                            .iter()
                            .copied()
                            .take_while(|l| {
                                !(l.trim() == "}" && l.len() - l.trim_start().len() == indent)
                            })
                            .collect();
                        found.push((line.trim(), body.join("\n")));
                    }
                    _ if depth == 2 => {}
                    _ => depth = 0,
                }
            }
            found
        }
    }

    #[cfg(test)]
    mod adapter_contract_tests {
        use super::*;

        /// ADR-0038 section 2: every session cuts off environment providers,
        /// then pins the exact default CPU provider, which names the reference
        /// CPU provider and suppresses the crate's automatic device selection.
        /// No provider is registered in any other way.
        #[test]
        fn sessions_cut_off_environment_providers_and_pin_the_cpu_provider() {
            let source = include_str!("lib.rs");
            let build = source
                .split("fn session_options(pool: &IntraPool)")
                .nth(1)
                .and_then(|rest| rest.split("\n    }\n").next())
                .expect("session build");
            let no_env = build
                .find("with_no_environment_execution_providers()")
                .expect("environment providers are never inherited");
            let pin = build
                .find("pin_default_cpu_ep(b)?")
                .expect("every session pins the default CPU provider");
            assert!(no_env < pin, "the environment cutoff precedes the pin");
            assert_eq!(build.matches("pin_default_cpu_ep(b)?").count(), 1);
            for registration in [
                "with_execution_providers",
                "with_disable_cpu_fallback",
                "ort::ep::",
                "cfg(feature",
            ] {
                assert!(
                    !build.contains(registration),
                    "{registration}: sessions register nothing else"
                );
            }
            let helper = source
                .split("fn pin_default_cpu_ep(")
                .nth(1)
                .and_then(|rest| {
                    rest.split(
                        "
    fn ",
                    )
                    .next()
                })
                .expect("the exact-CPU helper");
            assert!(
                helper.contains("with_devices([device], None)")
                    && helper.contains(r#""CPUExecutionProvider""#)
                    && helper.contains(r#""Microsoft""#),
                "the helper matches the EP name, vendor and type before registering"
            );
            assert!(
                helper.contains("AutoDevicePolicy::PreferCPU"),
                "the helper falls back to the CPU preference policy"
            );
        }

        #[test]
        fn adapter_output_is_normalized_without_changing_direction() {
            let mut raw = vec![0.0; EMBED_DIM];
            raw[0] = 3.0;
            raw[1] = 4.0;
            let output = adapter_output(&raw).unwrap();
            assert_eq!(output.len(), EMBED_DIM);
            assert!((output[0] - 0.6).abs() < 1e-6);
            assert!((output[1] - 0.8).abs() < 1e-6);
        }

        #[test]
        fn adapter_output_rejects_invalid_dimension_and_values() {
            for raw in [
                vec![],
                vec![1.0; EMBED_DIM - 1],
                vec![1.0; EMBED_DIM + 1],
                vec![0.0; EMBED_DIM],
                vec![f32::NAN; EMBED_DIM],
                vec![f32::INFINITY; EMBED_DIM],
                vec![f32::NEG_INFINITY; EMBED_DIM],
            ] {
                assert!(adapter_output(&raw).is_err());
                assert!(validate_adapter_embedding(&raw).is_err());
            }
        }

        #[test]
        fn adapter_input_validation_preserves_valid_custom_input() {
            let input = vec![2.0; EMBED_DIM];
            assert!(validate_adapter_embedding(&input).is_ok());
            let output = adapter_output(&input).unwrap();
            let norm = output.iter().map(|v| v * v).sum::<f32>();
            assert!((norm - 1.0).abs() < 1e-6);
        }
    }

    /// MediaPipe FaceMesh (`face_landmark.onnx`, Apache-2.0): dense facial
    /// landmarks used to refine a BlazeFace rescue box into 5 alignment points,
    /// never recognition. The shipped model is the 478-point (468 + iris)
    /// FaceLandmarker mesh at NHWC `[1,256,256,3]` (unlike the NCHW recognizer);
    /// the loader reads the input side from the model and accepts either
    /// generation (468 legacy or 478), returning landmarks in the input space
    /// plus a face-probability flag. RGB-trained; IR-grey performance is
    /// validated empirically (that's the open question the diagnostic answers).
    /// Both mesh backends accept the same NHWC `[0, 1]` tensor and
    /// return the same landmark layout, proven equivalent by the historical
    /// `mesh_parity` gate (retired in `b10d1933`, pre-removal tree `2a195b87`,
    /// archived in `docs/pad-results/2026-08-06-mesh-parity.md`; mean NME
    /// 6.9e-7 over all 478 points, iris tail included).
    enum MeshBackend {
        Onnx(Session),
        Tflite(crate::tflite::TfliteSession),
        #[cfg(feature = "litert-backend")]
        LiteRt(ModelSession),
    }

    /// The published face_landmarker.task's mesh: the ONLY `.tflite` the
    /// mesh loader accepts, pin-enforced BEFORE parsing. The landmarks stage
    /// is closed to user-supplied models, so the native path exists solely
    /// to run Google's own artifact unconverted (#315); an unpinned loader
    /// here would quietly reopen the stage through the back door.
    pub const LANDMARKER_MESH_TFLITE_SHA256: &str =
        "c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5";
    /// Native-mesh thread count: the FullRangeBlaze precedent, and the knee
    /// of the measured latency curve (5.79ms at 2 threads vs 8.28 at 1).
    const TFLITE_MESH_THREADS: i32 = 2;

    pub struct FaceMesh {
        backend: MeshBackend,
        /// Square input side, read from the model: 192 for the legacy
        /// face_landmark, 256 for the face_landmarker-generation mesh.
        input: u32,
    }

    /// Legacy FaceMesh square input side (fallback when the model does not
    /// declare static input dims).
    pub const MESH_INPUT: u32 = 192;
    /// Number of dense landmarks in the legacy topology. The newer mesh emits
    /// 478 (the same 468 plus 10 iris points); both are accepted and the
    /// shared nose and mouth-corner indices are identical.
    pub const MESH_N: usize = 468;
    /// Landmark count of the face_landmarker-generation mesh.
    pub const MESH_N_IRIS: usize = 478;

    impl FaceMesh {
        #[cfg(feature = "litert-backend")]
        pub(crate) fn from_litert(session: ModelSession) -> Self {
            Self {
                backend: MeshBackend::LiteRt(session),
                input: 256,
            }
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            // TFLite flatbuffers carry the "TFL3" identifier at offset 4;
            // everything else goes to the ONNX loader, whose own parser
            // rejects non-ONNX bytes.
            if model.len() >= 8 && &model[4..8] == b"TFL3" {
                let session = crate::tflite::TfliteSession::from_pinned_bytes(
                    model,
                    LANDMARKER_MESH_TFLITE_SHA256,
                    TFLITE_MESH_THREADS,
                )?;
                return Self::from_tflite_session(session);
            }
            let session = build(model, &SMALL_POOL)?;
            // NHWC [1, side, side, 3]: take the declared H when static.
            let input = session
                .inputs()
                .first()
                .and_then(|i| match i.dtype() {
                    ort::value::ValueType::Tensor { shape, .. } => {
                        shape.get(1).copied().filter(|&d| d > 0)
                    }
                    _ => None,
                })
                .map(|d| d as u32)
                .unwrap_or(MESH_INPUT);
            Ok(Self {
                backend: MeshBackend::Onnx(session),
                input,
            })
        }
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            if bytes.len() >= 8 && &bytes[4..8] == b"TFL3" {
                return Self::load_from_model(irlume_common::HashedModel::new(bytes));
            }
            Self::load_from_memory(&bytes)
        }

        /// Transfer the original allocation to TFLite, retaining its independent pin.
        ///
        /// # Errors
        /// Returns an error on pin mismatch, invalid weights or runtime failure.
        pub fn load_from_model(model: irlume_common::HashedModel) -> irlume_common::Result<Self> {
            if model.bytes().get(4..8) == Some(b"TFL3") {
                let session = crate::tflite::TfliteSession::from_pinned_model(
                    model,
                    LANDMARKER_MESH_TFLITE_SHA256,
                    TFLITE_MESH_THREADS,
                )?;
                return Self::from_tflite_session(session);
            }
            Self::load_from_memory(model.bytes())
        }

        fn from_tflite_session(
            session: crate::tflite::TfliteSession,
        ) -> irlume_common::Result<Self> {
            let shape = session.input_shape()?;
            if shape.len() != 4 || shape[1] != shape[2] || shape[3] != 3 {
                return Err(err(format!(
                    "tflite mesh: unexpected input shape {shape:?}"
                )));
            }
            Ok(Self {
                backend: MeshBackend::Tflite(session),
                input: shape[1] as u32,
            })
        }

        /// Run FaceMesh on the face at `bbox` (frame pixel coords) with `margin`
        /// (fraction of the box size added on each side; MediaPipe uses ~0.25).
        /// Returns the model's landmarks as `(x, y)` in ORIGINAL FRAME pixel
        /// coords: [`MESH_N`] of them from a legacy mesh, [`MESH_N_IRIS`] from
        /// the shipped face_landmarker one, so a caller must read the length
        /// rather than assume it.
        /// The crop is square and centered so aspect ratio is preserved.
        ///
        /// Errors when the box is not a meaningful face region
        /// ([`mesh_box_valid`]) or the model's output fails the geometric
        /// plausibility check ([`mesh_output_plausible`]). Rescue alignment
        /// treats a refusal as absent landmarks through `.ok()`.
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn landmarks(
            &mut self,
            frame: &align::RgbView,
            bbox: &[f32; 4],
            margin: f32,
        ) -> irlume_common::Result<Vec<(f32, f32)>> {
            #[cfg(feature = "litert-backend")]
            if matches!(self.backend, MeshBackend::LiteRt(_)) {
                require_litert_frame(frame.width, frame.height, 3, frame.data.len())?;
                if !margin.is_finite() || margin < 0.0 {
                    return Err(litert_error("invalid mesh margin"));
                }
            }
            mesh_box_valid(bbox, frame.width, frame.height)
                .map_err(|why| err(format!("mesh refused detector box {bbox:?}: {why}")))?;
            // Square crop centered on the box, expanded by `margin` on each side.
            let (cx, cy) = ((bbox[0] + bbox[2]) * 0.5, (bbox[1] + bbox[3]) * 0.5);
            let half = 0.5 * (bbox[2] - bbox[0]).max(bbox[3] - bbox[1]) * (1.0 + 2.0 * margin);
            let (x0, y0) = (cx - half, cy - half);
            let side = 2.0 * half;
            #[cfg(feature = "litert-backend")]
            if matches!(self.backend, MeshBackend::LiteRt(_))
                && (!side.is_finite() || !x0.is_finite() || !y0.is_finite() || side <= 0.0)
            {
                return Err(litert_error("invalid mesh crop extent"));
            }
            let n = self.input as usize;
            // NHWC, normalized to [0,1] (MediaPipe face_landmark expects [0,1]; flip
            // to (px/127.5−1) if landmarks come out garbage; the first thing to try).
            let mut data = vec![0.0f32; n * n * 3];
            for oy in 0..n {
                for ox in 0..n {
                    let sx = x0 + (ox as f32 + 0.5) / n as f32 * side;
                    let sy = y0 + (oy as f32 + 0.5) / n as f32 * side;
                    let p = frame.sample_bilinear(sx, sy);
                    let i = (oy * n + ox) * 3;
                    data[i] = p[0] / 255.0;
                    data[i + 1] = p[1] / 255.0;
                    data[i + 2] = p[2] / 255.0;
                }
            }
            // Find the landmark tensor by length (order-agnostic): 468x3
            // legacy or 478x3 iris-generation. Same rule on both backends.
            let is_lm = |d: &[f32]| d.len() == MESH_N * 3 || d.len() == MESH_N_IRIS * 3;
            let raw = match &mut self.backend {
                MeshBackend::Onnx(session) => {
                    let s = self.input as i64;
                    let tensor = Tensor::from_array(([1i64, s, s, 3], data)).map_err(err)?;
                    let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
                    let mut lm_raw: Option<Vec<f32>> = None;
                    for i in 0..outputs.len() {
                        let (_shape, raw) = outputs[i].try_extract_tensor::<f32>().map_err(err)?;
                        if is_lm(raw) {
                            lm_raw = Some(raw.to_vec());
                        }
                    }
                    lm_raw
                }
                MeshBackend::Tflite(session) => session
                    .run_f32(&data)?
                    .into_iter()
                    .map(|(_, d)| d)
                    .find(|d| is_lm(d)),
                #[cfg(feature = "litert-backend")]
                MeshBackend::LiteRt(session) => {
                    let [landmarks, _, _] = <[_; 3]>::try_from(session.run(&data)?)
                        .map_err(|_| litert_error("unexpected mesh outputs"))?;
                    Some(landmarks)
                }
            };
            let raw =
                raw.ok_or_else(|| err(format!("no {MESH_N}/{MESH_N_IRIS}-landmark output")))?;
            map_checked_mesh_output(&raw, self.input as f32, x0, y0, side)
                .map_err(|why| err(format!("mesh output refused: {why}")))
        }
    }

    /// Map raw mesh output (x,y,z triples in the model's input space) into
    /// frame coordinates, refusing output that fails
    /// [`mesh_output_plausible`]. One function on purpose: the mapping is the
    /// only way `landmarks()` gets its result, so the plausibility check
    /// cannot be skipped without losing the coordinates themselves (the
    /// pattern where a validation bolted on beside the data path quietly
    /// stops being called).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn map_checked_mesh_output(
        raw: &[f32],
        input: f32,
        x0: f32,
        y0: f32,
        side: f32,
    ) -> Result<Vec<(f32, f32)>, String> {
        let count = raw.len() / 3;
        // Map input-space (0..side) coords back to the frame crop.
        let mut out = Vec::with_capacity(count);
        for k in 0..count {
            let lx = raw[3 * k] / input * side + x0;
            let ly = raw[3 * k + 1] / input * side + y0;
            out.push((lx, ly));
        }
        mesh_output_plausible(&out, x0, y0, side)?;
        Ok(out)
    }

    /// Is `bbox` a face region the mesh can meaningfully run on?
    ///
    /// These are validity bounds (is the request geometrically a region at
    /// all), not tuned thresholds. Measured with the historical
    /// `examples/landmark_failure_probe.rs` (retired in `b10d1933`,
    /// pre-removal tree `2a195b87`, archived in
    /// `docs/pad-results/2026-08-05-landmark-failure-modes.md`) before this
    /// gate existed: a
    /// zero-area box returned 478 identical "landmarks", a NaN box returned
    /// 478 NaN points, an inverted box placed every point outside its own
    /// crop, and an off-frame box returned a full mesh of pure edge-clamp
    /// smear; every one came back `Ok`. Each is a broken or hostile DETECTOR,
    /// the stage #276 wants to open to third-party models, and the mesh
    /// output built on one feeds the liveness cues as confident numbers.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn mesh_box_valid(bbox: &[f32; 4], frame_w: u32, frame_h: u32) -> Result<(), String> {
        if !bbox.iter().all(|v| v.is_finite()) {
            return Err("non-finite coordinates".into());
        }
        let (w, h) = (bbox[2] - bbox[0], bbox[3] - bbox[1]);
        if w <= 0.0 || h <= 0.0 {
            return Err("not a positive-area region".into());
        }
        if bbox[2] <= 0.0
            || bbox[3] <= 0.0
            || bbox[0] >= frame_w as f32
            || bbox[1] >= frame_h as f32
        {
            return Err("no overlap with the frame".into());
        }
        // A face reported larger than the frame that contains it is a broken
        // detector, not a face. 4x leaves room for a face partly out of frame
        // plus the crop margins.
        if w * h > 4.0 * frame_w as f32 * frame_h as f32 {
            return Err("area exceeds 4x the frame".into());
        }
        Ok(())
    }

    /// Does the mesh's mapped output describe a face-shaped point set?
    ///
    /// The mesh emits coordinates in its own input space, which the caller
    /// maps into the sampled square (`x0..x0+side`), so a healthy model
    /// CANNOT leave that square: out-of-crop points mean the model is not
    /// honoring its own input contract (a broken conversion, or a swapped-in
    /// model with a different output convention). The 25% slop absorbs
    /// benign overshoot at the crop border without admitting a set that
    /// mostly lives elsewhere. Non-finite output is a broken op in a
    /// converted model, and a collapsed extent is a stuck output head; both
    /// were observed as `Ok` before this gate (see the probe example).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn mesh_output_plausible(
        lm: &[(f32, f32)],
        x0: f32,
        y0: f32,
        side: f32,
    ) -> Result<(), String> {
        // Past i32 the sampler's floor saturates and its weights cancel, so
        // the model saw no faithful sample of the frame (#1452).
        let range = -(i32::MAX as f32)..=i32::MAX as f32;
        if ![x0, y0, x0 + side, y0 + side]
            .iter()
            .all(|v| range.contains(v))
        {
            return Err("sampled crop exceeds the sampler's range".into());
        }
        if !lm.iter().all(|&(x, y)| x.is_finite() && y.is_finite()) {
            return Err("non-finite landmarks".into());
        }
        let slop = side * 0.25;
        let inside = lm
            .iter()
            .filter(|&&(x, y)| {
                (x0 - slop..=x0 + side + slop).contains(&x)
                    && (y0 - slop..=y0 + side + slop).contains(&y)
            })
            .count();
        if inside * 2 < lm.len() {
            return Err(format!(
                "only {inside}/{} landmarks inside the sampled crop",
                lm.len()
            ));
        }
        // Collapse is judged on the CENTRAL 80% span, not the extrema: with
        // min/max, one stray point vouches for 477 stuck ones, and "a stuck
        // output head plus one corrupt value" is a realistic combination of
        // the pathologies this gate exists for (#293 review). Requiring the
        // bulk of the points to spread keeps a single outlier from carrying
        // the check. The 2px floor is unchanged: validity, not a tuned
        // threshold, and far below any genuine face (the shipped mesh spans
        // >100px on a face-sized crop).
        let central_span = |mut v: Vec<f32>| -> f32 {
            v.sort_by(f32::total_cmp);
            let lo = v.len() / 10;
            let hi = v.len().saturating_sub(1 + lo);
            if hi <= lo {
                return 0.0;
            }
            v[hi] - v[lo]
        };
        let xs: Vec<f32> = lm.iter().map(|&(x, _)| x).collect();
        let ys: Vec<f32> = lm.iter().map(|&(_, y)| y).collect();
        if central_span(xs) < 2.0 || central_span(ys) < 2.0 {
            return Err("landmarks collapsed to a point".into());
        }
        Ok(())
    }

    /// YuNet detector (ONNX). Loaded once in the daemon.
    pub struct Detector {
        session: InferenceSession,
        /// Reused letterbox scratch (~4.9 MB at INPUT_SIZE 640). Every
        /// `detect_any` call clears and re-fills the whole buffer
        /// (letterbox bars included), so the allocation is reused but the
        /// zero-fill is not incremental.
        input_scratch: Vec<f32>,
        /// Whether the loaded ONNX session accepts dynamic spatial `(H, W)`
        /// input shapes (`H, W >= 64`, multiples of 32). Always `false` for
        /// fixed-shape LiteRT sessions or static-shape fallback loads.
        dynamic_shapes: bool,
    }

    impl Detector {
        #[cfg(feature = "litert-backend")]
        pub(crate) fn from_litert(session: ModelSession) -> Self {
            Self {
                session: InferenceSession::LiteRt(session),
                input_scratch: Vec::new(),
                dynamic_shapes: false,
            }
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            let (session, dynamic_shapes) =
                match crate::onnx_patch::onnx_dynamic_yunet_shapes(model) {
                    Some(patched) => match build(&patched, &SMALL_POOL).and_then(|mut session| {
                        probe_dynamic_yunet_session(&mut session)?;
                        Ok(session)
                    }) {
                        Ok(session) => (session, true),
                        Err(e) => {
                            irlume_common::dlog!(
                                "onnx: dynamic-shape YuNet session fallback to static model ({e})"
                            );
                            (build(model, &SMALL_POOL)?, false)
                        }
                    },
                    None => (build(model, &SMALL_POOL)?, false),
                };
            Ok(Self {
                session: InferenceSession::Onnx(session),
                input_scratch: Vec::new(),
                dynamic_shapes,
            })
        }
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            Self::load_from_memory(&bytes)
        }

        /// Whether this detector supports dynamic-shape ROI inference.
        #[inline]
        pub fn dynamic_shapes(&self) -> bool {
            self.dynamic_shapes
        }

        /// Detect faces in an RGB frame. Letterboxes to YuNet's square input,
        /// runs the net, groups outputs by tensor shape (cls/obj=1ch, bbox=4ch,
        /// kps=10ch) per stride, decodes, NMS, and maps coords back to the frame.
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn detect(&mut self, frame: &align::RgbView) -> irlume_common::Result<Vec<Detection>> {
            self.detect_any(&align::FrameView::Rgb(align::RgbView {
                data: frame.data,
                width: frame.width,
                height: frame.height,
            }))
        }

        /// Detect faces inside an RGB sub-frame region `roi`, mapping detections
        /// back to full-frame pixel coordinates.
        ///
        /// Falls back transparently to full-frame [`Self::detect`] when the
        /// loaded backend does not support dynamic spatial shapes (such as
        /// LiteRT), when `roi` does not fit within `frame`, or when the scaled
        /// ROI tensor is as large as the full `640x640` input.
        ///
        /// # Errors
        ///
        /// Returns an error if ONNX Runtime or LiteRT fails to validate or
        /// execute the detection session on `frame`.
        pub fn detect_roi(
            &mut self,
            frame: &align::RgbView,
            roi: crate::detect::RoiRect,
        ) -> irlume_common::Result<Vec<Detection>> {
            self.detect_any_roi(
                &align::FrameView::Rgb(align::RgbView {
                    data: frame.data,
                    width: frame.width,
                    height: frame.height,
                }),
                roi,
            )
        }

        /// [`Self::detect`] over either frame layout; a grey (IR) frame skips
        /// the `grey_to_rgb` full-frame expansion and samples luma directly.
        /// The letterbox tensor reuses a scratch buffer across calls and the
        /// SSD heads are decoded from borrowed output slices (no per-tensor
        /// copies).
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn detect_any(
            &mut self,
            frame: &align::FrameView<'_>,
        ) -> irlume_common::Result<Vec<Detection>> {
            #[cfg(feature = "litert-backend")]
            use crate::detect::{decode_stride, SCORE_THRESHOLD, STRIDES};
            use crate::detect::{letterbox_scale, INPUT_SIZE};
            #[cfg(feature = "litert-backend")]
            if matches!(self.session, InferenceSession::LiteRt(_)) {
                match frame {
                    align::FrameView::Rgb(view) => {
                        require_litert_frame(view.width, view.height, 3, view.data.len())?
                    }
                    align::FrameView::Grey(view) => {
                        require_litert_frame(view.width, view.height, 1, view.data.len())?
                    }
                }
            }
            let scale = letterbox_scale(frame.width(), frame.height());
            let n = INPUT_SIZE;
            self.input_scratch.clear();
            self.input_scratch.resize(3 * n * n, 0.0);
            letterbox_bgr_into(frame, scale, n, &mut self.input_scratch);
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let session = match &mut self.session {
                InferenceSession::Onnx(session) => session,
                InferenceSession::LiteRt(session) => {
                    let heads = <[_; 12]>::try_from(session.run(&self.input_scratch)?)
                        .map_err(|_| litert_error("unexpected YuNet outputs"))?;
                    let mut dets = Vec::new();
                    for (i, stride) in STRIDES.into_iter().enumerate() {
                        dets.extend(decode_stride(
                            &heads[i],
                            &heads[3 + i],
                            &heads[6 + i],
                            &heads[9 + i],
                            stride,
                            INPUT_SIZE / stride,
                            SCORE_THRESHOLD,
                        ));
                    }
                    return Ok(finish_yunet(dets, scale));
                }
            };
            let dets = run_onnx_yunet(session, &self.input_scratch, n, n)?;
            Ok(finish_yunet(dets, scale))
        }

        /// [`Self::detect_roi`] over either RGB or Grey8 frame layout.
        ///
        /// Zeroes only `3 * tw * th` elements of the reused letterbox scratch
        /// buffer, runs dynamic-shape ONNX YuNet at `[1, 3, th, tw]`, and maps
        /// decoded detections back into full-frame coordinates. Falls back
        /// transparently to full-frame [`Self::detect_any`] when dynamic shapes
        /// are unavailable (including LiteRT), when `roi` is outside `frame`,
        /// or when the ROI tensor would not be smaller than `640x640`.
        ///
        /// # Errors
        ///
        /// Returns an error if ONNX Runtime or LiteRT fails to validate or
        /// execute the detection session on `frame`.
        pub fn detect_any_roi(
            &mut self,
            frame: &align::FrameView<'_>,
            roi: crate::detect::RoiRect,
        ) -> irlume_common::Result<Vec<Detection>> {
            use crate::detect::{roi_letterbox_dims, INPUT_SIZE};
            if !self.dynamic_shapes || !roi.fits_in(frame.width(), frame.height()) {
                return self.detect_any(frame);
            }
            let Some((scale, tw, th)) = roi_letterbox_dims(roi) else {
                return self.detect_any(frame);
            };
            if tw >= INPUT_SIZE && th >= INPUT_SIZE {
                return self.detect_any(frame);
            }
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let InferenceSession::Onnx(session) = &mut self.session
            else {
                return self.detect_any(frame);
            };
            self.input_scratch.clear();
            self.input_scratch.resize(3 * tw * th, 0.0);
            letterbox_bgr_rect_into(frame, roi, scale, tw, th, &mut self.input_scratch);
            let dets = run_onnx_yunet(session, &self.input_scratch, tw, th)?;
            Ok(finish_yunet_with_offset(
                dets,
                scale,
                roi.x as f32,
                roi.y as f32,
            ))
        }
    }

    /// One-time `64x64` forward probe run at load time on patched YuNet bytes
    /// to prove every internal op (including Reshape/Resize nodes) executes
    /// dynamically and emits YuNet's exact 12-head output multiset before
    /// advertising `dynamic_shapes() == true`.
    fn probe_dynamic_yunet_session(session: &mut Session) -> irlume_common::Result<()> {
        use crate::detect::{ROI_MIN_SIDE, STRIDES};
        let n = ROI_MIN_SIDE;
        let zeros = vec![0.0f32; 3 * n * n];
        let tensor = ort::value::TensorRef::<f32>::from_array_view((
            [1i64, 3, n as i64, n as i64],
            zeros.as_slice(),
        ))
        .map_err(err)?;
        let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
        if outputs.len() != 12 {
            return Err(err(format!(
                "dynamic YuNet 64x64 probe expected 12 outputs, got {}",
                outputs.len()
            )));
        }
        let mut counts = [[0u8; 3]; 3];
        for i in 0..outputs.len() {
            let (shape, raw) = outputs[i].try_extract_tensor::<f32>().map_err(err)?;
            if shape.len() != 3 || shape[0] != 1 {
                return Err(err(
                    "dynamic YuNet 64x64 probe unexpected output rank/batch",
                ));
            }
            let ch = usize::try_from(shape[2]).map_err(err)?;
            let count = raw.len().checked_div(ch).unwrap_or(0);
            let Some(s_idx) = STRIDES.iter().position(|&s| (n / s) * (n / s) == count) else {
                return Err(err("dynamic YuNet 64x64 probe output cell count mismatch"));
            };
            let ch_idx = match ch {
                1 => 0,
                4 => 1,
                10 => 2,
                _ => return Err(err("dynamic YuNet 64x64 probe unexpected channel count")),
            };
            counts[s_idx][ch_idx] = counts[s_idx][ch_idx].saturating_add(1);
        }
        if counts != [[2, 1, 1]; 3] {
            return Err(err("dynamic YuNet 64x64 probe head multiset mismatch"));
        }
        Ok(())
    }

    fn run_onnx_yunet(
        session: &mut Session,
        input_scratch: &[f32],
        tw: usize,
        th: usize,
    ) -> irlume_common::Result<Vec<Detection>> {
        use crate::detect::{decode_stride, SCORE_THRESHOLD, STRIDES};
        let tensor = ort::value::TensorRef::<f32>::from_array_view((
            [1i64, 3, th as i64, tw as i64],
            input_scratch,
        ))
        .map_err(err)?;
        let outputs = session.run(ort::inputs![tensor]).map_err(err)?;

        // Group output tensors by (channels, stride) using shape; decode from
        // the borrowed slices in place. For any tw, th >= 64 multiples of 32,
        // the three stride cell counts stand in ratio 16:4:1 so matching is
        // unambiguous.
        let mut by: std::collections::HashMap<(usize, usize), Vec<&[f32]>> =
            std::collections::HashMap::new();
        for i in 0..outputs.len() {
            let (shape, raw) = outputs[i].try_extract_tensor::<f32>().map_err(err)?;
            let dims: Vec<usize> = shape.iter().map(|&d| d as usize).collect();
            let ch = *dims.last().unwrap_or(&1);
            let count = raw.len().checked_div(ch).unwrap_or(0);
            let stride = STRIDES
                .iter()
                .copied()
                .find(|&s| (tw / s) * (th / s) == count);
            if let Some(stride) = stride {
                by.entry((ch, stride)).or_default().push(raw);
            }
        }

        let mut dets = Vec::new();
        for &stride in &STRIDES {
            let feat_w = tw / stride;
            let ones = by.get(&(1, stride));
            let (Some(ones), Some(bbox), Some(kps)) =
                (ones, by.get(&(4, stride)), by.get(&(10, stride)))
            else {
                continue;
            };
            if ones.len() < 2 {
                continue;
            }
            // score = sqrt(cls*obj); the two 1-channel tensors are symmetric.
            dets.extend(decode_stride(
                ones[0],
                ones[1],
                bbox[0],
                kps[0],
                stride,
                feat_w,
                SCORE_THRESHOLD,
            ));
        }
        Ok(dets)
    }

    fn finish_yunet(dets: Vec<Detection>, scale: f32) -> Vec<Detection> {
        use crate::detect::{nms, unletterbox, NMS_IOU};
        let mut dets = nms(dets, NMS_IOU);
        for d in &mut dets {
            unletterbox(d, scale);
        }
        // A NaN score fails the threshold comparison, but a NaN coordinate
        // with a finite score must not reach the downstream cues.
        dets.retain(crate::detection_is_finite);
        dets
    }

    fn finish_yunet_with_offset(
        dets: Vec<Detection>,
        scale: f32,
        offset_x: f32,
        offset_y: f32,
    ) -> Vec<Detection> {
        use crate::detect::{nms, unletterbox_with_offset, NMS_IOU};
        let mut dets = nms(dets, NMS_IOU);
        for d in &mut dets {
            unletterbox_with_offset(d, scale, offset_x, offset_y);
        }
        dets.retain(crate::detection_is_finite);
        dets
    }

    #[cfg(test)]
    pub(crate) fn load_static_detector_for_test(model: &[u8]) -> irlume_common::Result<Detector> {
        Ok(Detector {
            session: InferenceSession::Onnx(build(model, &SMALL_POOL)?),
            input_scratch: Vec::new(),
            dynamic_shapes: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn probe_dynamic_yunet_for_test(session: &mut Session) -> irlume_common::Result<()> {
        probe_dynamic_yunet_session(session)
    }

    #[cfg(test)]
    pub(crate) fn build_small_session_for_test(model: &[u8]) -> irlume_common::Result<Session> {
        build(model, &SMALL_POOL)
    }

    #[cfg(test)]
    pub(crate) fn letterbox_bgr_into_for_test(
        t_view: &align::FrameView<'_>,
        scale: f32,
        size: usize,
        t: &mut [f32],
    ) {
        letterbox_bgr_into(t_view, scale, size, t);
    }

    #[cfg(test)]
    pub(crate) fn letterbox_bgr_rect_into_for_test(
        t_view: &align::FrameView<'_>,
        roi: crate::detect::RoiRect,
        scale: f32,
        tw: usize,
        th: usize,
        t: &mut [f32],
    ) {
        letterbox_bgr_rect_into(t_view, roi, scale, tw, th, t);
    }

    #[cfg(test)]
    pub(crate) fn run_raw_yunet_for_test(
        session: &mut Session,
        input_scratch: &[f32],
        tw: usize,
        th: usize,
    ) -> irlume_common::Result<Vec<(Vec<i64>, Vec<f32>)>> {
        let tensor = ort::value::TensorRef::<f32>::from_array_view((
            [1i64, 3, th as i64, tw as i64],
            input_scratch,
        ))
        .map_err(err)?;
        let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
        let mut raw_outs = Vec::with_capacity(outputs.len());
        for i in 0..outputs.len() {
            let (shape, raw) = outputs[i].try_extract_tensor::<f32>().map_err(err)?;
            raw_outs.push((shape.to_vec(), raw.to_vec()));
        }
        Ok(raw_outs)
    }

    /// BlazeFace short-range (Apache-2.0, Google MediaPipe): RESCUE detector
    /// for frames YuNet loses. Benchmarked 2026-07-15 on the sunlight field
    /// bursts: 96.9% detection on saturated outdoor-walking frames where
    /// YuNet manages 76.9%, but only 40% on shaded faces where YuNet holds
    /// 99%, and its eye keypoints are coarser (NME 0.087 vs 0.053). It
    /// therefore NEVER replaces YuNet: it runs only when YuNet returns no
    /// face, and its box must be refined by FaceMesh before alignment.
    ///
    /// Contract (decode parity-tested against the official MediaPipe
    /// runtime: 0.94 mean IoU, eyes within ~5px): input 128x128x3 RGB NHWC
    /// in `[-1,1]` from a zero-padded square letterbox; outputs 896 SSD
    /// anchors x 16 regressors (cx,cy,w,h + 6 keypoints, all /128 relative
    /// to anchor centers) + 896 logits (sigmoid, clipped +/-100). Anchors:
    /// 16x16 cells x2 (stride 8) then 8x8 x6 (stride 16), sizes 1.0.
    pub struct BlazeRescue {
        session: InferenceSession,
        anchors: Vec<(f32, f32)>,
    }

    /// BlazeFace square input side.
    pub const BLAZE_INPUT: usize = 128;
    /// Rescue-path detection threshold (same operating point as the bench).
    pub const BLAZE_SCORE_THRESHOLD: f32 = 0.5;

    pub fn blaze_anchors() -> Vec<(f32, f32)> {
        let mut a = Vec::with_capacity(896);
        for (cells, per_cell) in [(16usize, 2usize), (8, 6)] {
            for r in 0..cells {
                for c in 0..cells {
                    for _ in 0..per_cell {
                        a.push((
                            (c as f32 + 0.5) / cells as f32,
                            (r as f32 + 0.5) / cells as f32,
                        ));
                    }
                }
            }
        }
        a
    }

    impl BlazeRescue {
        #[cfg(feature = "litert-backend")]
        pub(crate) fn from_litert(session: ModelSession) -> Self {
            Self {
                session: InferenceSession::LiteRt(session),
                anchors: blaze_anchors(),
            }
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build(model, &SMALL_POOL)?),
                anchors: blaze_anchors(),
            })
        }
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            Self::load_from_memory(&bytes)
        }

        /// Top-scoring face, or `None` below threshold. Returns the bbox in
        /// frame pixels (x1,y1,x2,y2) and the score. No keypoints: they are
        /// too coarse for alignment; refine with [`FaceMesh::landmarks`].
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn detect_top(
            &mut self,
            frame: &align::RgbView,
        ) -> irlume_common::Result<Option<([f32; 4], f32)>> {
            self.detect_top_at(frame, BLAZE_SCORE_THRESHOLD)
        }

        /// Like [`Self::detect_top`], also reporting whether a distinct
        /// non-overlapping second face candidate cleared the score floor
        /// (ADR-0048 INV-3 ambiguity check).
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn detect_top_with_ambiguity(
            &mut self,
            frame: &align::RgbView,
        ) -> irlume_common::Result<Option<([f32; 4], f32, bool)>> {
            self.detect_top_at_with_ambiguity(frame, BLAZE_SCORE_THRESHOLD)
        }

        /// Same decode at an explicit floor, for measurement harnesses that
        /// need sub-threshold scores (the `FullRangeBlaze::detect_top_at`
        /// pattern). Production callers use [`Self::detect_top`].
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn detect_top_at(
            &mut self,
            frame: &align::RgbView,
            floor: f32,
        ) -> irlume_common::Result<Option<([f32; 4], f32)>> {
            Ok(self
                .detect_top_at_with_ambiguity(frame, floor)?
                .map(|(bbox, score, _)| (bbox, score)))
        }

        /// Like [`Self::detect_top_at`], also returning whether a distinct
        /// second candidate box above `floor` did not overlap the best box.
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn detect_top_at_with_ambiguity(
            &mut self,
            frame: &align::RgbView,
            floor: f32,
        ) -> irlume_common::Result<Option<([f32; 4], f32, bool)>> {
            #[cfg(feature = "litert-backend")]
            if matches!(self.session, InferenceSession::LiteRt(_)) {
                require_litert_frame(frame.width, frame.height, 3, frame.data.len())?;
            }
            let side = frame.width.max(frame.height) as f32;
            let data = blaze_letterbox_input(frame);
            let (reg, cls) = match &mut self.session {
                InferenceSession::Onnx(session) => {
                    let s = BLAZE_INPUT as i64;
                    let tensor = Tensor::from_array(([1i64, s, s, 3], data)).map_err(err)?;
                    let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
                    // Identify the two heads by length (order-agnostic).
                    let (mut reg, mut cls): (Option<Vec<f32>>, Option<Vec<f32>>) = (None, None);
                    for i in 0..outputs.len() {
                        let (_shape, raw) = outputs[i].try_extract_tensor::<f32>().map_err(err)?;
                        match raw.len() {
                            l if l == 896 * 16 => reg = Some(raw.to_vec()),
                            896 => cls = Some(raw.to_vec()),
                            _ => {}
                        }
                    }
                    let (Some(reg), Some(cls)) = (reg, cls) else {
                        return Err(err("blaze: unexpected output tensors"));
                    };
                    (reg, cls)
                }
                #[cfg(feature = "litert-backend")]
                InferenceSession::LiteRt(session) => {
                    let [reg, cls] = <[_; 2]>::try_from(session.run(&data)?)
                        .map_err(|_| litert_error("unexpected BlazeFace outputs"))?;
                    (reg, cls)
                }
            };
            let Some((unit, score, ambiguous)) =
                decode_short_range_best_with_ambiguity(&reg, &cls, &self.anchors, floor)
            else {
                return Ok(None);
            };
            Ok(Some((
                [
                    unit[0] * side,
                    unit[1] * side,
                    unit[2] * side,
                    unit[3] * side,
                ],
                score,
                ambiguous,
            )))
        }
    }

    /// Resize+letterbox an RGB frame into the BlazeFace 128x128x3 RGB NHWC
    /// `[-1,1]` input tensor (zero-padded square). Pure and shared with the
    /// native-runtime parity harness so both runtimes eat the IDENTICAL
    /// tensor: any disagreement left is the weights', not the preprocessing's.
    pub fn blaze_letterbox_input(frame: &align::RgbView) -> Vec<f32> {
        let side = frame.width.max(frame.height) as f32;
        let n = BLAZE_INPUT;
        let mut data = vec![0.0f32; n * n * 3];
        for oy in 0..n {
            for ox in 0..n {
                let sx = (ox as f32 + 0.5) / n as f32 * side;
                let sy = (oy as f32 + 0.5) / n as f32 * side;
                // Zero-pad outside the frame (letterbox), matching the
                // parity reference exactly.
                if sx >= frame.width as f32 || sy >= frame.height as f32 {
                    continue;
                }
                let p = frame.sample_bilinear(sx, sy);
                let i = (oy * n + ox) * 3;
                data[i] = (p[0] - 127.5) / 127.5;
                data[i + 1] = (p[1] - 127.5) / 127.5;
                data[i + 2] = (p[2] - 127.5) / 127.5;
            }
        }
        data
    }

    /// NMS overlap threshold distinguishing adjacent SSD anchors on the same
    /// face from a second distinct face in [`decode_short_range_best_with_ambiguity`].
    const BLAZE_AMBIGUITY_IOU_THRESHOLD: f32 = 0.30;

    fn unit_bbox_iou(a: [f32; 4], b: [f32; 4]) -> f32 {
        let ix0 = a[0].max(b[0]);
        let iy0 = a[1].max(b[1]);
        let ix1 = a[2].min(b[2]);
        let iy1 = a[3].min(b[3]);
        let inter = (ix1 - ix0).max(0.0) * (iy1 - iy0).max(0.0);
        let area_a = (a[2] - a[0]).max(0.0) * (a[3] - a[1]).max(0.0);
        let area_b = (b[2] - b[0]).max(0.0) * (b[3] - b[1]).max(0.0);
        let union = area_a + area_b - inter;
        if union > 0.0 && union.is_finite() {
            inter / union
        } else {
            0.0
        }
    }

    /// Best short-range SSD anchor above `floor`, decoded to a unit-letterbox
    /// bbox (multiply by the letterbox side for frame pixels). Pure over the
    /// two output heads so the ONNX path and the native-runtime parity
    /// harness share ONE decode. A NaN regressor with a finite logit decodes
    /// to `None`: no face beats a non-face, the `detection_is_finite` rule.
    pub fn decode_short_range_best(
        reg: &[f32],
        cls: &[f32],
        anchors: &[(f32, f32)],
        floor: f32,
    ) -> Option<([f32; 4], f32)> {
        decode_short_range_best_with_ambiguity(reg, cls, anchors, floor)
            .map(|(bbox, score, _)| (bbox, score))
    }

    /// Like [`decode_short_range_best`], also returning `true` in the third
    /// tuple element when another finite above-floor anchor decodes to a
    /// non-overlapping box (`IoU < 0.30`), indicating an ambiguous multi-face
    /// scene rather than adjacent SSD anchors firing on the same face.
    pub fn decode_short_range_best_with_ambiguity(
        reg: &[f32],
        cls: &[f32],
        anchors: &[(f32, f32)],
        floor: f32,
    ) -> Option<([f32; 4], f32, bool)> {
        // A public pure function cannot rely on its callers' tensor-length
        // checks: mismatched heads decode to nothing, not to a panic (and a
        // non-finite floor would compare as always-passing below).
        if !floor.is_finite() || cls.is_empty() || cls.len() != anchors.len() {
            return None;
        }
        if reg.len() != cls.len().checked_mul(16)? {
            return None;
        }
        let (mut best_i, mut best_s) = (0usize, f32::NEG_INFINITY);
        for (i, &logit) in cls.iter().enumerate() {
            let sc = 1.0 / (1.0 + (-logit.clamp(-100.0, 100.0)).exp());
            if sc > best_s {
                best_s = sc;
                best_i = i;
            }
        }
        if best_s < floor {
            return None;
        }
        let decode_anchor = |idx: usize| -> Option<[f32; 4]> {
            let r = &reg[idx * 16..idx * 16 + 16];
            let (ax, ay) = anchors[idx];
            let scale = BLAZE_INPUT as f32;
            let (cx, cy) = (ax + r[0] / scale, ay + r[1] / scale);
            let (bw, bh) = (r[2] / scale, r[3] / scale);
            let bbox = [cx - bw / 2.0, cy - bh / 2.0, cx + bw / 2.0, cy + bh / 2.0];
            bbox.iter().all(|v| v.is_finite()).then_some(bbox)
        };
        let bbox = decode_anchor(best_i)?;
        let mut ambiguous = false;
        for (i, &logit) in cls.iter().enumerate() {
            if i == best_i {
                continue;
            }
            let sc = 1.0 / (1.0 + (-logit.clamp(-100.0, 100.0)).exp());
            if !sc.is_finite() || sc < floor {
                continue;
            }
            if let Some(other) = decode_anchor(i) {
                if other[2] > other[0]
                    && other[3] > other[1]
                    && unit_bbox_iou(bbox, other) < BLAZE_AMBIGUITY_IOU_THRESHOLD
                {
                    ambiguous = true;
                    break;
                }
            }
        }
        Some((bbox, best_s, ambiguous))
    }

    /// Resize+letterbox an RGB or Grey8 frame into a BGR, raw 0-255, NCHW input
    /// tensor for YuNet (top-left aligned; remainder zero-padded).
    ///
    /// Precomputes horizontal neighbor coordinates and weights once per frame
    /// (zero cross-request state) and uses a direct copy fast path when
    /// `scale == 1.0`. Every output element matches [`align::FrameView::sample_bilinear`]
    /// bit-for-bit in IEEE-754.
    fn letterbox_bgr_into(t_view: &align::FrameView<'_>, scale: f32, size: usize, t: &mut [f32]) {
        let Some(plane) = size.checked_mul(size) else {
            return;
        };
        let Some(total) = plane.checked_mul(3) else {
            return;
        };
        let (sw, sh) = (
            ((t_view.width() as f32 * scale) as usize).min(size),
            ((t_view.height() as f32 * scale) as usize).min(size),
        );
        if sw == 0 || sh == 0 {
            return;
        }
        let w = t_view.width() as usize;
        let h = t_view.height() as usize;
        let channels = match t_view {
            align::FrameView::Rgb(_) => 3usize,
            align::FrameView::Grey(_) => 1usize,
        };
        let expected_len = w
            .checked_mul(h)
            .and_then(|pixels| pixels.checked_mul(channels));
        let data = match t_view {
            align::FrameView::Rgb(v) => v.data,
            align::FrameView::Grey(v) => v.data,
        };
        let valid_fast = t.len() >= total
            && w > 0
            && h > 0
            && scale.is_finite()
            && scale > 0.0
            && i32::try_from(t_view.width()).is_ok()
            && i32::try_from(t_view.height()).is_ok()
            && expected_len.is_some_and(|need| data.len() >= need);
        if !valid_fast {
            letterbox_bgr_fallback(t_view, scale, size, t);
            return;
        }

        let (b_plane, rest) = t[..total].split_at_mut(plane);
        let (g_plane, r_plane) = rest.split_at_mut(plane);

        if scale == 1.0 && sw <= w && sh <= h {
            match t_view {
                align::FrameView::Rgb(v) => {
                    let row_stride = w * 3;
                    for y in 0..sh {
                        let src = &v.data[y * row_stride..y * row_stride + sw * 3];
                        let dst_off = y * size;
                        let b_row = &mut b_plane[dst_off..dst_off + sw];
                        let g_row = &mut g_plane[dst_off..dst_off + sw];
                        let r_row = &mut r_plane[dst_off..dst_off + sw];
                        for (x, px) in src.chunks_exact(3).enumerate() {
                            b_row[x] = px[2] as f32;
                            g_row[x] = px[1] as f32;
                            r_row[x] = px[0] as f32;
                        }
                    }
                }
                align::FrameView::Grey(v) => {
                    for y in 0..sh {
                        let src = &v.data[y * w..y * w + sw];
                        let dst_off = y * size;
                        let b_row = &mut b_plane[dst_off..dst_off + sw];
                        let g_row = &mut g_plane[dst_off..dst_off + sw];
                        let r_row = &mut r_plane[dst_off..dst_off + sw];
                        for (x, &luma) in src.iter().enumerate() {
                            let val = luma as f32;
                            b_row[x] = val;
                            g_row[x] = val;
                            r_row[x] = val;
                        }
                    }
                }
            }
            return;
        }

        let max_x = (t_view.width() as i32) - 1;
        let max_y = (t_view.height() as i32) - 1;
        let x_samples: Vec<(usize, usize, f32, f32)> = (0..sw)
            .map(|x| {
                let sx = x as f32 / scale;
                let x0_i = sx.floor() as i32;
                let dx = sx - x0_i as f32;
                let x0 = x0_i.clamp(0, max_x) as usize * channels;
                let x1 = x0_i.saturating_add(1).clamp(0, max_x) as usize * channels;
                (x0, x1, 1.0 - dx, dx)
            })
            .collect();

        match t_view {
            align::FrameView::Rgb(v) => {
                let row_stride = w * 3;
                for y in 0..sh {
                    let sy = y as f32 / scale;
                    let y0_i = sy.floor() as i32;
                    let dy = sy - y0_i as f32;
                    let wy0 = 1.0 - dy;
                    let wy1 = dy;
                    let y0 = y0_i.clamp(0, max_y) as usize;
                    let y1 = y0_i.saturating_add(1).clamp(0, max_y) as usize;
                    let row0 = &v.data[y0 * row_stride..(y0 + 1) * row_stride];
                    let row1 = &v.data[y1 * row_stride..(y1 + 1) * row_stride];
                    let dst_off = y * size;
                    let b_row = &mut b_plane[dst_off..dst_off + sw];
                    let g_row = &mut g_plane[dst_off..dst_off + sw];
                    let r_row = &mut r_plane[dst_off..dst_off + sw];
                    for (x, &(x0, x1, wx0, wx1)) in x_samples.iter().enumerate() {
                        let top_r = row0[x0] as f32 * wx0 + row0[x1] as f32 * wx1;
                        let bot_r = row1[x0] as f32 * wx0 + row1[x1] as f32 * wx1;
                        r_row[x] = top_r * wy0 + bot_r * wy1;

                        let top_g = row0[x0 + 1] as f32 * wx0 + row0[x1 + 1] as f32 * wx1;
                        let bot_g = row1[x0 + 1] as f32 * wx0 + row1[x1 + 1] as f32 * wx1;
                        g_row[x] = top_g * wy0 + bot_g * wy1;

                        let top_b = row0[x0 + 2] as f32 * wx0 + row0[x1 + 2] as f32 * wx1;
                        let bot_b = row1[x0 + 2] as f32 * wx0 + row1[x1 + 2] as f32 * wx1;
                        b_row[x] = top_b * wy0 + bot_b * wy1;
                    }
                }
            }
            align::FrameView::Grey(v) => {
                for y in 0..sh {
                    let sy = y as f32 / scale;
                    let y0_i = sy.floor() as i32;
                    let dy = sy - y0_i as f32;
                    let wy0 = 1.0 - dy;
                    let wy1 = dy;
                    let y0 = y0_i.clamp(0, max_y) as usize;
                    let y1 = y0_i.saturating_add(1).clamp(0, max_y) as usize;
                    let row0 = &v.data[y0 * w..(y0 + 1) * w];
                    let row1 = &v.data[y1 * w..(y1 + 1) * w];
                    let dst_off = y * size;
                    let b_row = &mut b_plane[dst_off..dst_off + sw];
                    let g_row = &mut g_plane[dst_off..dst_off + sw];
                    let r_row = &mut r_plane[dst_off..dst_off + sw];
                    for (x, &(x0, x1, wx0, wx1)) in x_samples.iter().enumerate() {
                        let top = row0[x0] as f32 * wx0 + row0[x1] as f32 * wx1;
                        let bot = row1[x0] as f32 * wx0 + row1[x1] as f32 * wx1;
                        let val = top * wy0 + bot * wy1;
                        b_row[x] = val;
                        g_row[x] = val;
                        r_row[x] = val;
                    }
                }
            }
        }
    }

    fn letterbox_bgr_fallback(
        t_view: &align::FrameView<'_>,
        scale: f32,
        size: usize,
        t: &mut [f32],
    ) {
        let plane = size * size;
        let (sw, sh) = (
            (t_view.width() as f32 * scale) as usize,
            (t_view.height() as f32 * scale) as usize,
        );
        for y in 0..sh.min(size) {
            for x in 0..sw.min(size) {
                let p = t_view.sample_bilinear(x as f32 / scale, y as f32 / scale);
                let o = y * size + x;
                t[o] = p[2]; // B
                t[plane + o] = p[1]; // G
                t[2 * plane + o] = p[0]; // R
            }
        }
    }

    /// Resize+letterbox a sub-frame rectangle `roi` of an RGB or Grey8 frame
    /// into a BGR, raw 0-255, NCHW `[1, 3, th, tw]` tensor (top-left aligned;
    /// remainder left zero-padded).
    ///
    /// Preserves the `scale == 1.0` direct-copy fast path and matches
    /// [`align::FrameView::sample_bilinear`] at `(roi.x + x/scale, roi.y + y/scale)`
    /// bit-for-bit in IEEE-754.
    fn letterbox_bgr_rect_into(
        t_view: &align::FrameView<'_>,
        roi: crate::detect::RoiRect,
        scale: f32,
        tw: usize,
        th: usize,
        t: &mut [f32],
    ) {
        let Some(plane) = tw.checked_mul(th) else {
            return;
        };
        let Some(total) = plane.checked_mul(3) else {
            return;
        };
        if !roi.fits_in(t_view.width(), t_view.height()) {
            return;
        }
        let sw = ((roi.width as f32 * scale) as usize).min(tw);
        let sh = ((roi.height as f32 * scale) as usize).min(th);
        if sw == 0 || sh == 0 {
            return;
        }
        let w = t_view.width() as usize;
        let h = t_view.height() as usize;
        let channels = match t_view {
            align::FrameView::Rgb(_) => 3usize,
            align::FrameView::Grey(_) => 1usize,
        };
        let expected_len = w
            .checked_mul(h)
            .and_then(|pixels| pixels.checked_mul(channels));
        let data = match t_view {
            align::FrameView::Rgb(v) => v.data,
            align::FrameView::Grey(v) => v.data,
        };
        let valid_fast = t.len() >= total
            && w > 0
            && h > 0
            && scale.is_finite()
            && scale > 0.0
            && i32::try_from(t_view.width()).is_ok()
            && i32::try_from(t_view.height()).is_ok()
            && expected_len.is_some_and(|need| data.len() >= need);
        if !valid_fast {
            letterbox_bgr_rect_fallback(t_view, roi, scale, tw, th, t);
            return;
        }

        let (b_plane, rest) = t[..total].split_at_mut(plane);
        let (g_plane, r_plane) = rest.split_at_mut(plane);
        let rx = roi.x as usize;
        let ry = roi.y as usize;

        if scale == 1.0
            && sw <= roi.width as usize
            && sh <= roi.height as usize
            && w <= (1 << 24)
            && h <= (1 << 24)
        {
            match t_view {
                align::FrameView::Rgb(v) => {
                    let row_stride = w * 3;
                    let src_x_off = rx * 3;
                    for y in 0..sh {
                        let row_start = (ry + y) * row_stride + src_x_off;
                        let src = &v.data[row_start..row_start + sw * 3];
                        let dst_off = y * tw;
                        let b_row = &mut b_plane[dst_off..dst_off + sw];
                        let g_row = &mut g_plane[dst_off..dst_off + sw];
                        let r_row = &mut r_plane[dst_off..dst_off + sw];
                        for (x, px) in src.chunks_exact(3).enumerate() {
                            b_row[x] = px[2] as f32;
                            g_row[x] = px[1] as f32;
                            r_row[x] = px[0] as f32;
                        }
                    }
                }
                align::FrameView::Grey(v) => {
                    for y in 0..sh {
                        let row_start = (ry + y) * w + rx;
                        let src = &v.data[row_start..row_start + sw];
                        let dst_off = y * tw;
                        let b_row = &mut b_plane[dst_off..dst_off + sw];
                        let g_row = &mut g_plane[dst_off..dst_off + sw];
                        let r_row = &mut r_plane[dst_off..dst_off + sw];
                        for (x, &luma) in src.iter().enumerate() {
                            let val = luma as f32;
                            b_row[x] = val;
                            g_row[x] = val;
                            r_row[x] = val;
                        }
                    }
                }
            }
            return;
        }

        let max_x = (t_view.width() as i32) - 1;
        let max_y = (t_view.height() as i32) - 1;
        let rx_f = roi.x as f32;
        let ry_f = roi.y as f32;
        let x_samples: Vec<(usize, usize, f32, f32)> = (0..sw)
            .map(|x| {
                let sx = rx_f + x as f32 / scale;
                let x0_i = sx.floor() as i32;
                let dx = sx - x0_i as f32;
                let x0 = x0_i.clamp(0, max_x) as usize * channels;
                let x1 = x0_i.saturating_add(1).clamp(0, max_x) as usize * channels;
                (x0, x1, 1.0 - dx, dx)
            })
            .collect();

        match t_view {
            align::FrameView::Rgb(v) => {
                let row_stride = w * 3;
                for y in 0..sh {
                    let sy = ry_f + y as f32 / scale;
                    let y0_i = sy.floor() as i32;
                    let dy = sy - y0_i as f32;
                    let wy0 = 1.0 - dy;
                    let wy1 = dy;
                    let y0 = y0_i.clamp(0, max_y) as usize;
                    let y1 = y0_i.saturating_add(1).clamp(0, max_y) as usize;
                    let row0 = &v.data[y0 * row_stride..(y0 + 1) * row_stride];
                    let row1 = &v.data[y1 * row_stride..(y1 + 1) * row_stride];
                    let dst_off = y * tw;
                    let b_row = &mut b_plane[dst_off..dst_off + sw];
                    let g_row = &mut g_plane[dst_off..dst_off + sw];
                    let r_row = &mut r_plane[dst_off..dst_off + sw];
                    for (x, &(x0, x1, wx0, wx1)) in x_samples.iter().enumerate() {
                        let top_r = row0[x0] as f32 * wx0 + row0[x1] as f32 * wx1;
                        let bot_r = row1[x0] as f32 * wx0 + row1[x1] as f32 * wx1;
                        r_row[x] = top_r * wy0 + bot_r * wy1;

                        let top_g = row0[x0 + 1] as f32 * wx0 + row0[x1 + 1] as f32 * wx1;
                        let bot_g = row1[x0 + 1] as f32 * wx0 + row1[x1 + 1] as f32 * wx1;
                        g_row[x] = top_g * wy0 + bot_g * wy1;

                        let top_b = row0[x0 + 2] as f32 * wx0 + row0[x1 + 2] as f32 * wx1;
                        let bot_b = row1[x0 + 2] as f32 * wx0 + row1[x1 + 2] as f32 * wx1;
                        b_row[x] = top_b * wy0 + bot_b * wy1;
                    }
                }
            }
            align::FrameView::Grey(v) => {
                for y in 0..sh {
                    let sy = ry_f + y as f32 / scale;
                    let y0_i = sy.floor() as i32;
                    let dy = sy - y0_i as f32;
                    let wy0 = 1.0 - dy;
                    let wy1 = dy;
                    let y0 = y0_i.clamp(0, max_y) as usize;
                    let y1 = y0_i.saturating_add(1).clamp(0, max_y) as usize;
                    let row0 = &v.data[y0 * w..(y0 + 1) * w];
                    let row1 = &v.data[y1 * w..(y1 + 1) * w];
                    let dst_off = y * tw;
                    let b_row = &mut b_plane[dst_off..dst_off + sw];
                    let g_row = &mut g_plane[dst_off..dst_off + sw];
                    let r_row = &mut r_plane[dst_off..dst_off + sw];
                    for (x, &(x0, x1, wx0, wx1)) in x_samples.iter().enumerate() {
                        let top = row0[x0] as f32 * wx0 + row0[x1] as f32 * wx1;
                        let bot = row1[x0] as f32 * wx0 + row1[x1] as f32 * wx1;
                        let val = top * wy0 + bot * wy1;
                        b_row[x] = val;
                        g_row[x] = val;
                        r_row[x] = val;
                    }
                }
            }
        }
    }

    fn letterbox_bgr_rect_fallback(
        t_view: &align::FrameView<'_>,
        roi: crate::detect::RoiRect,
        scale: f32,
        tw: usize,
        th: usize,
        t: &mut [f32],
    ) {
        let Some(plane) = tw.checked_mul(th) else {
            return;
        };
        let Some(total) = plane.checked_mul(3) else {
            return;
        };
        if t.len() < total || !roi.fits_in(t_view.width(), t_view.height()) {
            return;
        }
        let sw = ((roi.width as f32 * scale) as usize).min(tw);
        let sh = ((roi.height as f32 * scale) as usize).min(th);
        let rx_f = roi.x as f32;
        let ry_f = roi.y as f32;
        for y in 0..sh {
            for x in 0..sw {
                let p = t_view.sample_bilinear(rx_f + x as f32 / scale, ry_f + y as f32 / scale);
                let o = y * tw + x;
                t[o] = p[2]; // B
                t[plane + o] = p[1]; // G
                t[2 * plane + o] = p[0]; // R
            }
        }
    }

    #[cfg(test)]
    mod letterbox_tests {
        use super::*;

        fn synth_bytes(len: usize, seed: u8) -> Vec<u8> {
            (0..len)
                .map(|i| ((i.wrapping_mul(37).wrapping_add(usize::from(seed) * 13)) % 256) as u8)
                .collect()
        }

        fn assert_bit_exact(view: &align::FrameView<'_>, scale: f32, size: usize, label: &str) {
            let mut actual = vec![0.0f32; 3 * size * size];
            let mut expected = vec![0.0f32; 3 * size * size];
            letterbox_bgr_into(view, scale, size, &mut actual);
            letterbox_bgr_fallback(view, scale, size, &mut expected);
            for (idx, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
                assert_eq!(
                    a.to_bits(),
                    e.to_bits(),
                    "{label}: bit mismatch at index {idx} (actual={a}, expected={e})"
                );
            }
        }

        #[test]
        fn axis_separated_letterbox_is_bit_exact_for_rgb_and_grey_frames() {
            let size = crate::detect::INPUT_SIZE;
            for (w, h) in [
                (640u32, 480u32),
                (800, 600),
                (340, 340),
                (640, 400),
                (640, 360),
                (1280, 720),
                (480, 640),
                (13, 7),
                (1, 1),
            ] {
                let scale = crate::detect::letterbox_scale(w, h);
                let rgb = synth_bytes(w as usize * h as usize * 3, 7);
                let grey = synth_bytes(w as usize * h as usize, 19);
                assert_bit_exact(
                    &align::FrameView::Rgb(align::RgbView {
                        data: &rgb,
                        width: w,
                        height: h,
                    }),
                    scale,
                    size,
                    &format!("rgb {w}x{h}"),
                );
                assert_bit_exact(
                    &align::FrameView::Grey(align::Grey8View {
                        data: &grey,
                        width: w,
                        height: h,
                    }),
                    scale,
                    size,
                    &format!("grey {w}x{h}"),
                );
            }
        }

        #[test]
        fn axis_separated_letterbox_handles_degenerate_and_truncated_frames() {
            let size = crate::detect::INPUT_SIZE;
            // Zero dimensions must remain all zeros with no panic.
            assert_bit_exact(
                &align::FrameView::Rgb(align::RgbView {
                    data: &[],
                    width: 0,
                    height: 0,
                }),
                1.0,
                size,
                "rgb 0x0",
            );
            assert_bit_exact(
                &align::FrameView::Grey(align::Grey8View {
                    data: &[],
                    width: 0,
                    height: 0,
                }),
                1.0,
                size,
                "grey 0x0",
            );
            // Truncated V4L2 buffers must fall back bit-identically without panicking.
            let short_rgb = synth_bytes(64 * 48 * 3 - 5, 3);
            let scale = crate::detect::letterbox_scale(64, 48);
            assert_bit_exact(
                &align::FrameView::Rgb(align::RgbView {
                    data: &short_rgb,
                    width: 64,
                    height: 48,
                }),
                scale,
                size,
                "truncated rgb",
            );
            let short_grey = synth_bytes(64 * 48 - 3, 5);
            assert_bit_exact(
                &align::FrameView::Grey(align::Grey8View {
                    data: &short_grey,
                    width: 64,
                    height: 48,
                }),
                scale,
                size,
                "truncated grey",
            );
            // Degenerate scale values and size == 0 must match the reference bit-for-bit.
            let sample_rgb = synth_bytes(64 * 48 * 3, 11);
            let sample_grey = synth_bytes(64 * 48, 13);
            let rgb_view = align::FrameView::Rgb(align::RgbView {
                data: &sample_rgb,
                width: 64,
                height: 48,
            });
            let grey_view = align::FrameView::Grey(align::Grey8View {
                data: &sample_grey,
                width: 64,
                height: 48,
            });
            for (bad_scale, label) in [
                (0.0f32, "scale 0"),
                (-1.0f32, "scale -1"),
                (f32::NAN, "scale NaN"),
                (f32::INFINITY, "scale +inf"),
                (f32::MAX, "scale MAX"),
            ] {
                assert_bit_exact(&rgb_view, bad_scale, size, &format!("rgb {label}"));
                assert_bit_exact(&grey_view, bad_scale, size, &format!("grey {label}"));
            }
            assert_bit_exact(&rgb_view, 1.0, 0, "rgb size 0");
            assert_bit_exact(&grey_view, 1.0, 0, "grey size 0");
            // scale == 1.0 when input exceeds output size (800x600 into 640x640).
            let large_rgb = synth_bytes(800 * 600 * 3, 17);
            let large_grey = synth_bytes(800 * 600, 19);
            assert_bit_exact(
                &align::FrameView::Rgb(align::RgbView {
                    data: &large_rgb,
                    width: 800,
                    height: 600,
                }),
                1.0,
                size,
                "rgb 800x600 scale 1.0",
            );
            assert_bit_exact(
                &align::FrameView::Grey(align::Grey8View {
                    data: &large_grey,
                    width: 800,
                    height: 600,
                }),
                1.0,
                size,
                "grey 800x600 scale 1.0",
            );
        }

        fn assert_rect_bit_exact(
            view: &align::FrameView<'_>,
            roi: crate::detect::RoiRect,
            scale: f32,
            tw: usize,
            th: usize,
            label: &str,
        ) {
            let mut actual = vec![0.0f32; 3 * tw * th];
            let mut expected = vec![0.0f32; 3 * tw * th];
            letterbox_bgr_rect_into(view, roi, scale, tw, th, &mut actual);
            letterbox_bgr_rect_fallback(view, roi, scale, tw, th, &mut expected);
            for (idx, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
                assert_eq!(
                    a.to_bits(),
                    e.to_bits(),
                    "{label}: bit mismatch at index {idx} (actual={a}, expected={e})"
                );
            }
        }

        #[test]
        fn subrect_letterbox_is_bit_exact_for_rgb_and_grey_frames() {
            let rgb_640 = synth_bytes(640 * 480 * 3, 23);
            let grey_640 = synth_bytes(640 * 480, 29);
            let rgb_view = align::FrameView::Rgb(align::RgbView {
                data: &rgb_640,
                width: 640,
                height: 480,
            });
            let grey_view = align::FrameView::Grey(align::Grey8View {
                data: &grey_640,
                width: 640,
                height: 480,
            });
            for roi in [
                // scale == 1.0 direct-copy interior non-square
                crate::detect::RoiRect {
                    x: 113,
                    y: 77,
                    width: 201,
                    height: 155,
                },
                // scale == 1.0 corner tiny (padded to 64x64)
                crate::detect::RoiRect {
                    x: 0,
                    y: 0,
                    width: 45,
                    height: 33,
                },
                // scale == 1.0 exact 256x256
                crate::detect::RoiRect {
                    x: 100,
                    y: 80,
                    width: 256,
                    height: 256,
                },
                // scale < 1.0 square 400x400 -> 320x320
                crate::detect::RoiRect {
                    x: 120,
                    y: 40,
                    width: 400,
                    height: 400,
                },
                // scale < 1.0 non-square landscape 480x360 -> 320x256
                crate::detect::RoiRect {
                    x: 80,
                    y: 60,
                    width: 480,
                    height: 360,
                },
                // scale < 1.0 non-square portrait 260x420 -> 224x320
                crate::detect::RoiRect {
                    x: 190,
                    y: 30,
                    width: 260,
                    height: 420,
                },
                // full-frame ROI 640x480 -> 320x256
                crate::detect::RoiRect {
                    x: 0,
                    y: 0,
                    width: 640,
                    height: 480,
                },
            ] {
                let (scale, tw, th) = crate::detect::roi_letterbox_dims(roi).expect("dims");
                assert_rect_bit_exact(&rgb_view, roi, scale, tw, th, &format!("rgb {roi:?}"));
                assert_rect_bit_exact(&grey_view, roi, scale, tw, th, &format!("grey {roi:?}"));
            }
            // Truncated buffer falls back bit-identically without panicking.
            let short_rgb = synth_bytes(64 * 48 * 3 - 7, 31);
            let short_view = align::FrameView::Rgb(align::RgbView {
                data: &short_rgb,
                width: 64,
                height: 48,
            });
            let roi = crate::detect::RoiRect {
                x: 8,
                y: 8,
                width: 40,
                height: 32,
            };
            let (scale, tw, th) = crate::detect::roi_letterbox_dims(roi).expect("dims");
            assert_rect_bit_exact(&short_view, roi, scale, tw, th, "truncated rgb roi");
        }
    }

    /// Shipped ViT RGB PAD classifier (`liveness_vit.onnx`, default-on in the
    /// daemon; see ADR-0013). Vision-Transformer-base, 224x224x3 RGB input
    /// normalized `(px/255 - 0.5)/0.5`, two output LOGITS where softmax index
    /// 1 is P(spoof) per the graph's own `id2label {"0": "real", "1":
    /// "spoof"}` metadata. Preprocessing is the measured m96 convention from
    /// the 2026-08-21/-22 qualification: expand the detection bbox by 96/112
    /// of its width/height per side, CLAMP to the frame (no fill — the margin
    /// sweep in docs/research/2026-08-21-vit-liveness-pad-evaluation.md showed
    /// the crop margin is part of the operating point; tight and m25 overlap
    /// genuine), resize to 224. Since the issue-#795 conformance patch the
    /// crop and resize reproduce the recorded scorer exactly (integer ROI,
    /// RGB8 fixed-point `INTER_LINEAR`); the qualification gates for that
    /// preprocessing change are in
    /// docs/research/2026-10-06-pad-preprocessing-qualification-plan.md.
    pub struct PadVit {
        session: InferenceSession,
    }

    impl PadVit {
        #[cfg(feature = "litert-backend")]
        pub(crate) fn from_litert(session: ModelSession) -> Self {
            Self {
                session: InferenceSession::LiteRt(session),
            }
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build(model, &heavy_pool())?),
            })
        }

        /// Export a pre-optimized ViT RGB PAD ONNX graph and external
        /// prepacked constant initializers for host-local `mmap` loading
        /// (ADR-0047).
        ///
        /// # Errors
        ///
        /// Returns an error if `ext_data_filename` is not a single filename,
        /// or if ONNX Runtime fails to build or write the optimized artifacts.
        pub fn export_prepacked_model(
            model: &[u8],
            out_model_path: &std::path::Path,
            ext_data_filename: &str,
        ) -> irlume_common::Result<()> {
            export_heavy_prepacked_model(model, out_model_path, ext_data_filename)
        }

        /// Load a ViT RGB PAD session from a verified pre-optimized ONNX graph
        /// whose external prepacked initializers sit beside `model_path`
        /// (ADR-0047).
        ///
        /// Callers publishing a freshly exported cache entry should follow this
        /// with [`Self::verify_prepacked_output`] before promoting the staging
        /// directory so runtime prepack-reload corruption is rejected prior to
        /// publication without faulting weight pages on warm cache hits.
        ///
        /// # Errors
        ///
        /// Returns an error if ONNX Runtime cannot initialize or load the
        /// prepacked session from `model_path`.
        pub fn load_from_prepacked_file(
            model_path: &std::path::Path,
        ) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build_heavy_from_prepacked_file(model_path)?),
            })
        }

        /// Probe a freshly loaded prepacked session on a small deterministic
        /// textured frame so runtime prepack-reload corruption (for example,
        /// non-finite outputs on older ONNX Runtime builds) rejects the staged
        /// cache entry before publication and triggers clean in-memory fallback
        /// (ADR-0047 amendment 2026-12-23).
        ///
        /// # Errors
        ///
        /// Returns an error if inference fails or produces a non-finite or
        /// out-of-range score outside `[0.0, 1.0]`.
        pub fn verify_prepacked_output(&mut self) -> irlume_common::Result<()> {
            const PROBE_W: u32 = 64;
            const PROBE_H: u32 = 64;
            const PROBE_BBOX: [f32; 4] = [16.0, 12.0, 48.0, 52.0];
            let mut rgb = vec![0u8; (PROBE_W * PROBE_H * 3) as usize];
            for (i, px) in rgb.iter_mut().enumerate() {
                *px = ((i.wrapping_mul(5).wrapping_add(i / 11)) % 256) as u8;
            }
            let view = align::RgbView {
                data: &rgb,
                width: PROBE_W,
                height: PROBE_H,
            };
            let score = self.p_spoof(&view, &PROBE_BBOX).map_err(|e| {
                irlume_common::Error::Hardware(format!("ViT PAD prepacked self-test failed: {e}"))
            })?;
            if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                return Err(irlume_common::Error::Hardware(format!(
                    "ViT PAD prepacked self-test produced invalid score: {score}"
                )));
            }
            Ok(())
        }

        /// [`Self::load_from_memory`] with an explicit pool and without the
        /// small-pool fallback, for the gate that the pool never changes an
        /// output bit.
        #[cfg(test)]
        pub(crate) fn load_with_pool(
            model: &[u8],
            pool: &IntraPool,
        ) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build_session(model, pool)?),
            })
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            Self::load_from_memory(&bytes)
        }

        /// P(spoof) for the face at `bbox` (frame pixel coords, `[x1,y1,x2,y2]`).
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn p_spoof(
            &mut self,
            frame: &align::RgbView,
            bbox: &[f32; 4],
        ) -> irlume_common::Result<f32> {
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let session = match &mut self.session {
                InferenceSession::Onnx(session) => session,
                InferenceSession::LiteRt(session) => {
                    require_litert_pad_crop(frame, bbox)?;
                    if pad_vit_crop(bbox, frame.width, frame.height).is_none() {
                        return Err(litert_error("empty ViT crop"));
                    }
                    return vit_p_spoof(&session.run_single(&pad_vit_input(frame, bbox, 224))?);
                }
            };
            let t = pad_vit_input(frame, bbox, 224);
            let tensor = Tensor::from_array(([1i64, 3, 224, 224], t)).map_err(err)?;
            let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
            let (_shape, raw) = outputs[0].try_extract_tensor::<f32>().map_err(err)?;
            vit_p_spoof(raw)
        }
    }

    /// P(spoof) from the ViT PAD logits; rejects non-finite logits or scores so
    /// runtime corruption fails closed as an inference error rather than
    /// propagating `NaN`.
    pub(crate) fn vit_p_spoof(raw: &[f32]) -> irlume_common::Result<f32> {
        if raw.len() != 2 {
            return Err(err("ViT PAD model: expected 2 output logits"));
        }
        // id2label: 0 = real, 1 = spoof.
        let (a, b) = (raw[0], raw[1]);
        if !a.is_finite() || !b.is_finite() {
            return Err(err("ViT PAD model: non-finite output logits"));
        }
        let m = a.max(b);
        let (ea, eb) = ((a - m).exp(), (b - m).exp());
        let p = eb / (ea + eb);
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err(err("ViT PAD model: non-finite or out-of-range score"));
        }
        Ok(p)
    }

    /// Independently generated regression fixtures for [`pad_vit_input`]
    /// (generated file; regenerate with
    /// `benchmarks/preprocessing-conformance/gen_pad_vit_fixtures.py`).
    #[cfg(test)]
    mod pad_vit_fixtures {
        include!("pad_vit_fixtures.rs");
    }

    /// Build the ViT PAD input tensor under the recorded-scorer
    /// preprocessing contract (issue #795): m96 integer ROI expansion
    /// (truncation toward zero, half-open, clipped to the frame, no fill),
    /// RGB8 fixed-point `INTER_LINEAR` resize to `size` (an exact 2x
    /// downsample uses the matching area average), RGB,
    /// `(px/255 - 0.5)/0.5`, CHW. Pure and separate so the preprocessing
    /// arithmetic is testable without weights.
    fn pad_vit_input(frame: &align::RgbView, bbox: &[f32; 4], size: usize) -> Vec<f32> {
        let mut t = vec![0.0f32; 3 * size * size];
        if size == 0 {
            return t;
        }
        // Degenerate inputs share one bounded fail-safe: a uniform zero
        // tensor (the cue reads no signal). A 0-dimension frame comes from a
        // misbehaving V4L2 driver. Non-finite boxes cannot pass
        // decode_short_range_best's finiteness check, but non-positive-area
        // and fully clipped boxes CAN occur when a regression head yields
        // negative extents or large offsets, so this branch is live and
        // pinned by tests. A short buffer keeps its old per-pixel black
        // fallback below.
        let (fw, fh) = (frame.width, frame.height);
        let Some([x1, y1, x2, y2]) = pad_vit_crop(bbox, fw, fh) else {
            return t;
        };
        let (rw, rh) = ((x2 - x1) as usize, (y2 - y1) as usize);
        let mut roi = vec![0u8; rw * rh * 3];
        for ry in 0..rh {
            for rx in 0..rw {
                let i = ((y1 as usize + ry) * fw as usize + x1 as usize + rx) * 3;
                let o = (ry * rw + rx) * 3;
                // A short buffer keeps the old black fallback.
                if let Some(px) = frame.data.get(i..i + 3) {
                    roi[o..o + 3].copy_from_slice(px);
                }
            }
        }
        let bytes = pad_vit_resize_rgb8(&roi, rw, rh, size);
        let plane = size * size;
        for o in 0..plane {
            for (c, plane_off) in (0..3).map(|c| (c, c * plane)) {
                t[plane_off + o] = (f32::from(bytes[o * 3 + c]) / 255.0 - 0.5) / 0.5;
            }
        }
        t
    }

    /// The recorded scorer's m96 integer ROI: bbox width/height
    /// reconstructed from float32 xyxy, expanded by 96/112 of the box per
    /// side in float32 (the scorer's `crop`, benchmarks/pad-candidates/
    /// vit_liveness_score.py), bounds truncated toward zero and clipped to
    /// a half-open frame rectangle. `None` for non-finite, non-positive-area
    /// or fully clipped bboxes. The scorer's slice is empty for most of
    /// these, but NumPy counts a negative x2/y2 stop from the end of the
    /// axis (`W + x2`), so bbox [-300,100,-200,200] on a 640x480 frame gives
    /// the scorer a non-empty 526x271 chip from the frame's left side. This
    /// helper deliberately diverges there and answers `None` (the zero
    /// tensor) rather than reproducing the wrapped chip; the generated
    /// `SCORER_WRAP_CASES` pin the divergence.
    fn pad_vit_crop(bbox: &[f32; 4], fw: u32, fh: u32) -> Option<[i32; 4]> {
        if !bbox.iter().all(|v| v.is_finite()) || fw == 0 || fh == 0 {
            return None;
        }
        let (bw, bh) = (bbox[2] - bbox[0], bbox[3] - bbox[1]);
        // Finite inputs are guaranteed above, so `<=` is the NaN-safe
        // `!(v > 0.0)` guard without the negated comparison.
        if bw <= 0.0 || bh <= 0.0 {
            return None;
        }
        const MARGIN: f32 = 96.0 / 112.0;
        let (mx, my) = (bw * MARGIN, bh * MARGIN);
        // `as i32` truncates toward zero exactly like the scorer's `int()`;
        // the saturating cast only differs out of i32 range, where the
        // min/max below clip to the same frame bounds.
        let x1 = ((bbox[0] - mx) as i32).max(0);
        let y1 = ((bbox[1] - my) as i32).max(0);
        let x2 = ((bbox[0] + bw + mx) as i32).min(fw as i32);
        let y2 = ((bbox[1] + bh + my) as i32).min(fh as i32);
        if x2 <= x1 || y2 <= y1 {
            return None;
        }
        Some([x1, y1, x2, y2])
    }

    /// RGB8 resize matching the recorded scorer's
    /// `cv2.resize(..., (224, 224), interpolation=cv2.INTER_LINEAR)` byte
    /// contract (OpenCV 5.0 `modules/imgproc/src/resize.cpp`): half-pixel
    /// centers with edge replication, source coordinates computed in f64
    /// and then rounded to f32 (`(float)((dx + 0.5) * scale - 0.5)`; f32
    /// coordinate math changes bytes of the 640- and 521-wide fixtures),
    /// 11-bit fixed-point coefficients (round-to-nearest-even), horizontal
    /// integer accumulation and the staged 32s8u output (int32 rows to
    /// uint8) `(((b0*(h0>>4))>>16) + ((b1*(h1>>4))>>16) + 2) >> 2`.
    /// An exact 2x downsample dispatches to OpenCV's area-fast average
    /// `(sum + 2) >> 2`. Coefficient ties cannot occur for ROI sides under
    /// roughly 585 at `size == 224`: the exact-rational coefficient sits at
    /// least 1/14 away from a half-integer, while f32 rounding of the
    /// half-pixel coordinate moves it at most about rw*2^-13 (2^-5 at the
    /// 336/448 scales). The 521- and 640-wide fixtures lie beyond that bound
    /// and are pinned against the oracle directly; any tie would resolve
    /// ties-even like x86 `cvRound`.
    fn pad_vit_resize_rgb8(roi: &[u8], rw: usize, rh: usize, size: usize) -> Vec<u8> {
        let mut out = vec![0u8; size * size * 3];
        if rw == 0 || rh == 0 || size == 0 {
            return out;
        }
        if rw == size * 2 && rh == size * 2 {
            for oy in 0..size {
                for ox in 0..size {
                    for c in 0..3 {
                        let mut sum = 0u32;
                        for sy in 0..2usize {
                            for sx in 0..2usize {
                                let i = ((oy * 2 + sy) * rw + ox * 2 + sx) * 3 + c;
                                sum += u32::from(roi[i]);
                            }
                        }
                        out[(oy * size + ox) * 3 + c] = ((sum + 2) >> 2) as u8;
                    }
                }
            }
            return out;
        }
        fn coef(v: f32) -> i16 {
            (v * 2048.0).round_ties_even() as i16
        }
        let scale_x = 1.0 / (size as f64 / rw as f64);
        let scale_y = 1.0 / (size as f64 / rh as f64);
        let mut xofs = vec![0usize; size];
        let mut ax = vec![[0i16; 2]; size];
        // Dst columns at/after the first right-clamped sample copy one
        // source sample scaled by the coefficient base (OpenCV's xmax).
        let mut xmax = size;
        for dx in 0..size {
            let mut fx = ((dx as f64 + 0.5) * scale_x - 0.5) as f32;
            let mut sx = fx.floor() as i32;
            fx -= sx as f32;
            if sx < 0 {
                fx = 0.0;
                sx = 0;
            }
            if sx + 1 >= rw as i32 {
                xmax = xmax.min(dx);
                if sx >= rw as i32 - 1 {
                    fx = 0.0;
                    sx = rw as i32 - 1;
                }
            }
            xofs[dx] = sx as usize;
            ax[dx] = [coef(1.0 - fx), coef(fx)];
        }
        let mut rows = [vec![0i32; size * 3], vec![0i32; size * 3]];
        for oy in 0..size {
            let fy0 = ((oy as f64 + 0.5) * scale_y - 0.5) as f32;
            let sy = fy0.floor() as i32;
            let fy = fy0 - sy as f32;
            let b = [coef(1.0 - fy), coef(fy)];
            // Rows clamp at the ROI border (OpenCV clips to [0, rh-1]);
            // beta still comes from the unclamped fraction.
            let src_rows = [
                (sy.max(0) as usize).min(rh - 1),
                ((sy + 1).max(0) as usize).min(rh - 1),
            ];
            for (k, &r) in src_rows.iter().enumerate() {
                let base = r * rw * 3;
                for dx in 0..size {
                    let s = xofs[dx] * 3;
                    for c in 0..3 {
                        rows[k][dx * 3 + c] = if dx < xmax {
                            i32::from(roi[base + s + c]) * i32::from(ax[dx][0])
                                + i32::from(roi[base + s + 3 + c]) * i32::from(ax[dx][1])
                        } else {
                            i32::from(roi[base + s + c]) * 2048
                        };
                    }
                }
            }
            for ox in 0..size {
                for c in 0..3 {
                    let e = ox * 3 + c;
                    let t0 = (i32::from(b[0]) * (rows[0][e] >> 4)) >> 16;
                    let t1 = (i32::from(b[1]) * (rows[1][e] >> 4)) >> 16;
                    out[(oy * size + ox) * 3 + c] = ((t0 + t1 + 2) >> 2) as u8;
                }
            }
        }
        out
    }

    /// Preprocessing arithmetic tests for [`pad_vit_input`]: the recorded
    /// m96 integer-ROI contract and the RGB8 fixed-point `INTER_LINEAR`
    /// resize contract, pinned by independently generated fixtures (see
    /// `benchmarks/preprocessing-conformance/gen_pad_vit_fixtures.py`).
    /// The crop margin IS part of the measured operating point
    /// (docs/research/2026-08-21-vit-liveness-pad-evaluation.md:
    /// tight/m25 overlap genuine; m96 separates), so a preprocessing drift
    /// is a threshold drift and these pin it.
    #[cfg(test)]
    pub(crate) mod pad_vit_input_tests {
        use super::{pad_vit_crop, pad_vit_input, pad_vit_resize_rgb8};
        use crate::align::RgbView;

        struct Frame {
            data: Vec<u8>,
            width: u32,
            height: u32,
        }

        impl Frame {
            fn new(w: u32, h: u32, fill: impl Fn(u32, u32) -> [u8; 3]) -> Self {
                let mut data = vec![0u8; (w * h * 3) as usize];
                for y in 0..h {
                    for x in 0..w {
                        let i = ((y * w + x) * 3) as usize;
                        data[i..i + 3].copy_from_slice(&fill(x, y));
                    }
                }
                Self {
                    data,
                    width: w,
                    height: h,
                }
            }

            fn view(&self) -> RgbView<'_> {
                RgbView {
                    data: &self.data,
                    width: self.width,
                    height: self.height,
                }
            }
        }

        /// Deterministic fixture frame recipes, mirrored exactly in
        /// `gen_pad_vit_fixtures.py`; the fixture hashes bind the two.
        #[derive(Clone, Copy)]
        pub(super) enum Recipe {
            Ramp32,
            Wide,
            Steps,
            Grid48x40,
            White64BlackRoi,
            Pattern448,
            Pattern224,
            Pattern336,
            Camera640,
        }

        impl Recipe {
            fn wh(self) -> (u32, u32) {
                match self {
                    Recipe::Ramp32 => (32, 32),
                    Recipe::Wide => (256, 128),
                    Recipe::Steps => (512, 384),
                    Recipe::Grid48x40 => (48, 40),
                    Recipe::White64BlackRoi => (64, 64),
                    Recipe::Pattern448 => (448, 448),
                    Recipe::Pattern224 => (224, 224),
                    Recipe::Pattern336 => (336, 336),
                    Recipe::Camera640 => (640, 480),
                }
            }

            fn pixel(self, x: u32, y: u32) -> [u8; 3] {
                match self {
                    Recipe::Ramp32 => [
                        ((x * 8) & 0xff) as u8,
                        ((y * 8) & 0xff) as u8,
                        (((x + y) * 4) & 0xff) as u8,
                    ],
                    Recipe::Wide => [
                        (x & 0xff) as u8,
                        ((y * 2) & 0xff) as u8,
                        ((x + y) & 0xff) as u8,
                    ],
                    Recipe::Steps => [
                        (((x / 16) % 2) * 255) as u8,
                        (((y / 16) % 2) * 255) as u8,
                        ((((x + y) / 16) % 2) * 255) as u8,
                    ],
                    Recipe::Grid48x40 => {
                        [(x & 0xff) as u8, (y & 0xff) as u8, ((x + y) & 0xff) as u8]
                    }
                    Recipe::White64BlackRoi => {
                        if (18..37).contains(&x) && (18..37).contains(&y) {
                            [0, 0, 0]
                        } else {
                            [255, 255, 255]
                        }
                    }
                    Recipe::Pattern448 => [
                        ((x * 73 + y * 151) & 0xff) as u8,
                        ((x * 151 + y * 73) & 0xff) as u8,
                        ((x ^ y) & 0xff) as u8,
                    ],
                    Recipe::Pattern224 => [
                        ((x * 5) & 0xff) as u8,
                        ((y * 7) & 0xff) as u8,
                        ((x * y) & 0xff) as u8,
                    ],
                    Recipe::Pattern336 => [
                        ((x * 11 + y * 23) & 0xff) as u8,
                        ((x * 23 + y * 11) & 0xff) as u8,
                        (((x * 3) ^ (y * 5)) & 0xff) as u8,
                    ],
                    Recipe::Camera640 => [
                        ((x * 13 + y * 7) & 0xff) as u8,
                        (((x * y) >> 3) & 0xff) as u8,
                        ((x * 3 + (y ^ x)) & 0xff) as u8,
                    ],
                }
            }

            fn frame(self) -> Frame {
                let (w, h) = self.wh();
                Frame::new(w, h, |x, y| self.pixel(x, y))
            }
        }

        /// A generated fixture's frame (RGB bytes, width, height) and bbox,
        /// for the real-model test in `model_tests`.
        pub(crate) fn fixture_frame(name: &str) -> (Vec<u8>, u32, u32, [f32; 4]) {
            let fx = super::pad_vit_fixtures::FIXTURES
                .iter()
                .find(|f| f.name == name)
                .expect("fixture present");
            let f = fx.recipe.frame();
            (f.data, f.width, f.height, fx.bbox)
        }

        const S: usize = 224;
        const PLANE: usize = S * S;

        fn normalized(byte: u8) -> f32 {
            (f32::from(byte) / 255.0 - 0.5) / 0.5
        }

        #[test]
        fn uniform_gray_normalizes_to_its_own_value() {
            // px=128 -> (128/255 - 0.5)/0.5 ≈ +0.004; the m96 crop of a
            // uniform frame is uniform, so EVERY element sits there.
            let f = Frame::new(64, 48, |_, _| [128, 128, 128]);
            let t = pad_vit_input(&f.view(), &[16.0, 8.0, 48.0, 40.0], S);
            let want = normalized(128);
            assert!(t.iter().all(|&v| (v - want).abs() < 1e-6));
        }

        #[test]
        fn channel_order_is_rgb_not_bgr() {
            // R=255 everywhere: plane 0 ≈ +0.996, planes 1/2 = −1.0. A BGR
            // swap fails this.
            let f = Frame::new(16, 16, |_, _| [255, 0, 0]);
            let t = pad_vit_input(&f.view(), &[2.0, 2.0, 12.0, 12.0], S);
            let (hi, lo) = (normalized(255), normalized(0));
            assert!(t[..PLANE].iter().all(|&v| (v - hi).abs() < 1e-6));
            assert!(t[PLANE..2 * PLANE].iter().all(|&v| (v - lo).abs() < 1e-6));
            assert!(t[2 * PLANE..].iter().all(|&v| (v - lo).abs() < 1e-6));
        }

        /// ROI isolation (wave-3 gate: must fail on the original helper,
        /// which leaked the white surround into the chip).
        #[test]
        fn black_roi_white_outside_isolates_the_roi() {
            let f = Recipe::White64BlackRoi.frame();
            let t = pad_vit_input(&f.view(), &[24.0, 24.0, 31.0, 31.0], S);
            let want = normalized(0);
            assert!(
                t.iter().all(|&v| v == want),
                "first element {} (want {want}): the chip must be exactly the black ROI",
                t[0]
            );
        }

        /// Crop extent (wave-3 gate: must fail on the original helper, which
        /// clamped the extent to width-1/height-1 and under-weighted the last
        /// row and column).
        #[test]
        fn full_frame_extent_includes_the_last_row_and_column() {
            let f = Recipe::Grid48x40.frame();
            let t = pad_vit_input(&f.view(), &[0.0, 0.0, 48.0, 40.0], S);
            let fx = super::pad_vit_fixtures::FIXTURES
                .iter()
                .find(|f| f.name == "full_frame_last_row_col")
                .expect("fixture present");
            for &(p, y, x, want) in fx.tensor_probes {
                let got = t[p as usize * PLANE + y as usize * S + x as usize];
                assert!(
                    (got - want).abs() < 1e-6,
                    "plane {p} ({x},{y}): got {got} want {want}"
                );
            }
        }

        /// The wave-3 rounding counterexample: RGB8 fixed-point
        /// `INTER_LINEAR` answers byte 0 at (x=4,y=0,B) where a float
        /// pipeline plus `round()` answers 1.
        #[test]
        fn ramp_rounding_matches_rgb8_fixed_point_inter_linear() {
            let f = Recipe::Ramp32.frame();
            let t = pad_vit_input(&f.view(), &[0.0, 0.0, 32.0, 32.0], S);
            assert_eq!(t[2 * PLANE + 4], normalized(0), "B(4,0) must be byte 0");
            assert_eq!(t[4], normalized(1), "R(4,0) must be byte 1");
        }

        /// End to end: every element of `pad_vit_input`'s float32 CHW
        /// tensor (FNV-1a-64 of its little-endian bytes) equals the scorer
        /// oracle's, so the ROI copy, resize and normalization are pinned
        /// together on every fixture.
        #[test]
        fn fixture_tensors_match_the_recorded_scorer_contract() {
            for fx in super::pad_vit_fixtures::FIXTURES {
                let f = fx.recipe.frame();
                let t = pad_vit_input(&f.view(), &fx.bbox, S);
                assert_eq!(t.len(), 3 * PLANE, "{}", fx.name);
                let le: Vec<u8> = t.iter().flat_map(|v| v.to_le_bytes()).collect();
                assert_eq!(
                    fnv1a64(&le),
                    fx.tensor_fnv1a64,
                    "full float32 tensor: {}",
                    fx.name
                );
                for &(p, y, x, want) in fx.tensor_probes {
                    let got = t[p as usize * PLANE + y as usize * S + x as usize];
                    assert!(
                        (got - want).abs() < 1e-6,
                        "{} plane {p} ({x},{y}): got {got} want {want}",
                        fx.name
                    );
                }
            }
        }

        #[test]
        fn identity_224_tensor_is_the_exact_normalized_copy() {
            let f = Recipe::Pattern224.frame();
            let t = pad_vit_input(&f.view(), &[0.0, 0.0, 224.0, 224.0], S);
            for y in 0..S {
                for x in 0..S {
                    let p = Recipe::Pattern224.pixel(x as u32, y as u32);
                    for (c, &b) in p.iter().enumerate() {
                        assert_eq!(
                            t[c * PLANE + y * S + x],
                            normalized(b),
                            "channel {c} ({x},{y})"
                        );
                    }
                }
            }
        }

        #[test]
        fn malformed_bboxes_fail_safe_to_zero_tensors() {
            let f = Recipe::Grid48x40.frame();
            let v = f.view();
            for bbox in [
                [f32::NAN, 0.0, 4.0, 4.0],
                [0.0, 0.0, f32::INFINITY, 4.0],
                [4.0, 4.0, 2.0, 8.0],
                [4.0, 4.0, 8.0, 2.0],
                [4.0, 4.0, 4.0, 8.0],
                [100.0, 100.0, 120.0, 120.0],
            ] {
                let t = pad_vit_input(&v, &bbox, S);
                assert_eq!(t.len(), 3 * PLANE);
                assert!(t.iter().all(|&x| x == 0.0), "bbox {bbox:?}");
            }
        }

        /// Negative x2/y2 stops: the scorer's NumPy slice counts them from
        /// the end of the axis and crops a non-empty chip (`scorer_chip_wh`,
        /// recorded from the scorer), while this helper deliberately answers
        /// `None` and the zero tensor instead of a chip from the far side
        /// of the frame.
        #[test]
        fn scorer_wrapping_boxes_deliberately_fail_safe_to_the_zero_tensor() {
            for wc in super::pad_vit_fixtures::SCORER_WRAP_CASES {
                let f = wc.recipe.frame();
                let [cw, ch] = wc.scorer_chip_wh;
                assert_eq!(
                    pad_vit_crop(&wc.bbox, f.width, f.height),
                    None,
                    "{}: the scorer crops {cw}x{ch} here",
                    wc.name
                );
                let t = pad_vit_input(&f.view(), &wc.bbox, S);
                assert!(
                    t.iter().all(|&v| v == 0.0),
                    "{}: the zero tensor, not the scorer's wrapped {cw}x{ch} chip",
                    wc.name
                );
            }
        }

        #[test]
        fn degenerate_frames_fail_safe_without_panicking() {
            let empty = Frame {
                data: vec![],
                width: 0,
                height: 0,
            };
            let t = pad_vit_input(&empty.view(), &[0.0, 0.0, 4.0, 4.0], S);
            assert!(t.iter().all(|&x| x == 0.0));

            // A short buffer (misbehaving V4L2 driver) samples black, the
            // same bounded fallback as before this change.
            let short = Frame {
                data: vec![0u8; 3],
                width: 4,
                height: 4,
            };
            let t = pad_vit_input(&short.view(), &[0.0, 0.0, 4.0, 4.0], S);
            assert!(t.iter().all(|&x| x == normalized(0)));
        }

        fn fnv1a64(data: &[u8]) -> u64 {
            let mut h: u64 = 0xCBF2_9CE4_8422_2325;
            for &b in data {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
            }
            h
        }

        fn fixture_roi(fx: &super::pad_vit_fixtures::Fixture) -> Vec<u8> {
            let [x1, y1, x2, y2] = fx.crop;
            let (rw, rh) = ((x2 - x1) as u32, (y2 - y1) as u32);
            let mut roi = vec![0u8; (rw * rh * 3) as usize];
            for ry in 0..rh {
                for rx in 0..rw {
                    let p = fx.recipe.pixel(x1 as u32 + rx, y1 as u32 + ry);
                    let i = ((ry * rw + rx) * 3) as usize;
                    roi[i..i + 3].copy_from_slice(&p);
                }
            }
            roi
        }

        #[test]
        fn fixture_crop_bounds_match_the_scorer_contract() {
            for fx in super::pad_vit_fixtures::FIXTURES {
                let (w, h) = fx.recipe.wh();
                assert_eq!(
                    pad_vit_crop(&fx.bbox, w, h),
                    Some(fx.crop),
                    "crop bounds: {}",
                    fx.name
                );
            }
        }

        #[test]
        fn fixture_resize_bytes_match_the_rgb8_linear_contract() {
            for fx in super::pad_vit_fixtures::FIXTURES {
                let [x1, y1, x2, y2] = fx.crop;
                let (rw, rh) = ((x2 - x1) as usize, (y2 - y1) as usize);
                let roi = fixture_roi(fx);
                let bytes = pad_vit_resize_rgb8(&roi, rw, rh, S);
                assert_eq!(bytes.len(), 3 * PLANE, "{}", fx.name);
                assert_eq!(fnv1a64(&bytes), fx.rgb8_fnv1a64, "rgb8 bytes: {}", fx.name);
                for &(x, y, rgb) in fx.probes {
                    let i = (y as usize * S + x as usize) * 3;
                    assert_eq!(&bytes[i..i + 3], &rgb, "probe ({x},{y}): {}", fx.name);
                }
            }
        }

        /// The m96 expansion is float32 arithmetic: each case's expanded
        /// bound lands within float32 rounding of an integer, where float64
        /// arithmetic truncates to the neighbor (`crop_float64`).
        #[test]
        fn crop_fixtures_pin_the_float32_margin_arithmetic() {
            for cf in super::pad_vit_fixtures::CROP_FIXTURES {
                let (w, h) = cf.frame;
                assert_ne!(
                    cf.crop, cf.crop_float64,
                    "{}: must separate f32 and f64",
                    cf.name
                );
                assert_eq!(
                    pad_vit_crop(&cf.bbox, w, h),
                    Some(cf.crop),
                    "{}: float32 bounds (float64 gives {:?})",
                    cf.name,
                    cf.crop_float64
                );
            }
        }

        #[test]
        fn crop_bounds_truncate_at_integer_transitions() {
            // The expansion lands just above/below 18.0: truncation toward
            // zero answers 18 and 17, where rounding would answer 18 twice.
            assert_eq!(
                pad_vit_crop(&[19.0, 8.0, 20.1666, 9.0], 64, 64),
                Some([18, 7, 21, 9])
            );
            assert_eq!(
                pad_vit_crop(&[19.0, 8.0, 20.1668, 9.0], 64, 64),
                Some([17, 7, 21, 9])
            );
            // Sub-integer expansion and the half-open right/bottom clip.
            assert_eq!(
                pad_vit_crop(&[18.0, 8.0, 18.001, 8.001], 64, 64),
                Some([17, 7, 18, 8])
            );
            assert_eq!(
                pad_vit_crop(&[61.0, 5.0, 63.5, 6.0], 64, 64),
                Some([58, 4, 64, 6])
            );
        }

        #[test]
        fn exact_2x_downsample_averages_round_half_up() {
            // 2x2 -> 1x1 with sum 2: the area-fast dispatch answers
            // (2 + 2) >> 2 = 1; round-half-even would answer 0.
            let roi = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(pad_vit_resize_rgb8(&roi, 2, 2, 1), vec![1, 0, 0]);
            // Sum 10 answers (10 + 2) >> 2 = 3; round-half-even would
            // answer 2. (The 448 fixture pins the same rule over 50,176
            // tie blocks.)
            let roi = [4u8, 4, 0, 3, 3, 0, 3, 3, 0, 0, 0, 0];
            assert_eq!(pad_vit_resize_rgb8(&roi, 2, 2, 1), vec![3, 3, 0]);
        }

        #[test]
        fn identity_resize_is_byte_exact() {
            let f = Recipe::Pattern224.frame();
            assert_eq!(pad_vit_resize_rgb8(&f.data, 224, 224, 224), f.data);
        }

        #[test]
        fn one_pixel_roi_resizes_by_passthrough() {
            // A 1x1 ROI (and a 1-wide strip) must replicate, not vanish.
            assert_eq!(pad_vit_resize_rgb8(&[9u8, 8, 7], 1, 1, S), {
                let mut v = vec![0u8; 3 * PLANE];
                for px in v.chunks_exact_mut(3) {
                    px.copy_from_slice(&[9, 8, 7]);
                }
                v
            });
        }
    }
    /// IR PAD classifier (the SHIPPED FLIR liveness model, ADR-0013).
    /// Built for the DAMO FLIR IR liveness model: 112x112x3, (px-127.5)/128,
    /// NCHW, two output LOGITS where softmax index 0 is P(fake). Preprocessing
    /// replicates ModelScope's `FaceLivenessIrPipeline.align_face_padding`
    /// exactly (validated against 1,175 field frames + the live sessions in
    /// docs/pad-results/2026-07-17-third-party-pad-candidates.md): expand the
    /// detection bbox by 16/112 per side, clamp to the frame, square the crop
    /// about its center, fill out-of-crop with 127 gray, resize to 128, take
    /// the center 112.
    pub struct PadIr {
        session: InferenceSession,
    }

    impl PadIr {
        #[cfg(feature = "litert-backend")]
        pub(crate) fn from_litert(session: ModelSession) -> Self {
            Self {
                session: InferenceSession::LiteRt(session),
            }
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_memory(model: &[u8]) -> irlume_common::Result<Self> {
            Ok(Self {
                session: InferenceSession::Onnx(build(model, &SMALL_POOL)?),
            })
        }

        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn load_from_file(path: &str) -> irlume_common::Result<Self> {
            let bytes = std::fs::read(path).map_err(|e| irlume_common::Error::Io(e.to_string()))?;
            Self::load_from_memory(&bytes)
        }

        /// P(fake) for the face at `bbox` (frame pixel coords, `[x1,y1,x2,y2]`).
        #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
        pub fn p_fake(
            &mut self,
            frame: &align::RgbView,
            bbox: &[f32; 4],
        ) -> irlume_common::Result<f32> {
            #[cfg(feature = "litert-backend")]
            if matches!(self.session, InferenceSession::LiteRt(_)) {
                require_litert_pad_crop(frame, bbox)?;
            }
            const PAD: i64 = 16;
            let (fw, fh) = (frame.width as i64, frame.height as i64);
            let mut b = [
                bbox[0] as i64,
                bbox[1] as i64,
                bbox[2] as i64,
                bbox[3] as i64,
            ];
            let px = (b[2] - b[0] + 1) * PAD / 112;
            let py = (b[3] - b[1] + 1) * PAD / 112;
            b = [
                (b[0] - px).max(0),
                (b[1] - py).max(0),
                (b[2] + px).min(fw - 1),
                (b[3] + py).min(fh - 1),
            ];
            let (ph, pw) = (b[3] - b[1] + 1, b[2] - b[0] + 1);
            let dst_size = if pw > ph {
                let off = (pw - ph) / 2;
                b[1] = (b[1] - off).max(0);
                b[3] = (b[1] + pw - 1).min(fh - 1);
                pw
            } else {
                let off = (ph - pw) / 2;
                b[0] = (b[0] - off).max(0);
                b[2] = (b[0] + ph - 1).min(fw - 1);
                ph
            } as f32;
            // Crop offsets center the (possibly clamped) region in the square.
            let xo = (dst_size as i64 - (b[2] - b[0] + 1)) / 2;
            let yo = (dst_size as i64 - (b[3] - b[1] + 1)) / 2;
            // Sample the 112 center of the virtual 128 square directly:
            // dst pixel (ox,oy) in 0..112 maps to square coord via the cv2
            // INTER_LINEAR convention, offset by the 8px center-crop margin.
            let scale = dst_size / 128.0;
            let mut t = vec![0.0f32; 3 * 112 * 112];
            let plane = 112 * 112;
            for oy in 0..112usize {
                for ox in 0..112usize {
                    let sqx = ((ox + 8) as f32 + 0.5) * scale - 0.5;
                    let sqy = ((oy + 8) as f32 + 0.5) * scale - 0.5;
                    // Square coords -> frame coords (127 gray outside the crop).
                    let fx = sqx - xo as f32 + b[0] as f32;
                    let fy = sqy - yo as f32 + b[1] as f32;
                    let p = if fx < b[0] as f32 - 0.5
                        || fy < b[1] as f32 - 0.5
                        || fx > b[2] as f32 + 0.5
                        || fy > b[3] as f32 + 0.5
                    {
                        [127.0, 127.0, 127.0]
                    } else {
                        frame.sample_bilinear(fx, fy)
                    };
                    let o = oy * 112 + ox;
                    // Grayscale IR: channels are equal, order irrelevant.
                    t[o] = (p[0] - 127.5) * 0.007_812_5;
                    t[plane + o] = (p[1] - 127.5) * 0.007_812_5;
                    t[2 * plane + o] = (p[2] - 127.5) * 0.007_812_5;
                }
            }
            #[cfg(not(feature = "litert-backend"))]
            let InferenceSession::Onnx(session) = &mut self.session;
            #[cfg(feature = "litert-backend")]
            let session = match &mut self.session {
                InferenceSession::Onnx(session) => session,
                InferenceSession::LiteRt(session) => return ir_p_fake(&session.run_single(&t)?),
            };
            let tensor = Tensor::from_array(([1i64, 3, 112, 112], t)).map_err(err)?;
            let outputs = session.run(ort::inputs![tensor]).map_err(err)?;
            let (_shape, raw) = outputs[0].try_extract_tensor::<f32>().map_err(err)?;
            ir_p_fake(raw)
        }
    }

    #[cfg(feature = "litert-backend")]
    fn require_litert_pad_crop(
        frame: &align::RgbView,
        bbox: &[f32; 4],
    ) -> irlume_common::Result<()> {
        require_litert_frame(frame.width, frame.height, 3, frame.data.len())?;
        if bbox.iter().any(|value| value.abs() > i32::MAX as f32) {
            return Err(litert_error("invalid PAD crop bounds"));
        }
        mesh_box_valid(bbox, frame.width, frame.height).map_err(litert_error)
    }

    /// P(fake) from the FLIR PAD logits; rejects wrong arity, non-finite
    /// logits, or non-finite/out-of-range scores so runtime corruption fails
    /// closed as an inference error rather than propagating `NaN`.
    pub(crate) fn ir_p_fake(raw: &[f32]) -> irlume_common::Result<f32> {
        if raw.len() != 2 {
            return Err(err("PAD model: expected 2 output logits"));
        }
        // Class index 0 = fake, 1 = real.
        let (a, b2) = (raw[0], raw[1]);
        if !a.is_finite() || !b2.is_finite() {
            return Err(err("PAD model: non-finite output logits"));
        }
        let m = a.max(b2);
        let (ea, eb) = ((a - m).exp(), (b2 - m).exp());
        let p = ea / (ea + eb); // softmax index 0 = P(fake)
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err(err("PAD model: non-finite or out-of-range score"));
        }
        Ok(p)
    }

    /// Phase-1 gate: embed the SAME aligned chip twice; cosine MUST be ~= 1.0.
    /// Validates that the ONNX path is deterministic and the preprocessing is
    /// wired correctly before any matching logic is trusted. Returns (passed,
    /// detail). A synthetic chip is sufficient; this checks the pipeline, not
    /// recognition accuracy (that needs real faces, a later step).
    pub fn selftest_alignment_identity(embedder: &mut Embedder) -> (bool, String) {
        let n = (align::OUT_SIZE * align::OUT_SIZE) as usize;
        let mut chip = vec![0u8; n * 3];
        for (i, px) in chip.iter_mut().enumerate() {
            *px = ((i * 37 + 11) % 256) as u8; // deterministic pseudo-texture
        }
        let a = match embedder.embed(&chip) {
            Ok(e) => e,
            Err(e) => return (false, format!("embed failed: {e}")),
        };
        let b = match embedder.embed(&chip) {
            Ok(e) => e,
            Err(e) => return (false, format!("embed failed: {e}")),
        };
        let cos = align::cosine(&a, &b);
        let passed = (cos - 1.0).abs() < 1e-4;
        (
            passed,
            format!("cosine(same chip, twice) = {cos:.6} (want ~1.0)"),
        )
    }

    #[cfg(test)]
    mod landmark_sanity_tests {
        use super::*;

        #[test]
        fn mesh_box_valid_refuses_each_pathology_by_its_own_reason() {
            // Asserting the REASON, not just rejection: a later guard refusing
            // the same input for a different reason must not silently take
            // over a case (the #183 lesson).
            let ok = [100.0, 80.0, 220.0, 240.0];
            assert_eq!(mesh_box_valid(&ok, 400, 300), Ok(()));
            // A face partly out of frame, box bigger than the frame: legal.
            assert_eq!(
                mesh_box_valid(&[-50.0, -50.0, 420.0, 330.0], 400, 300),
                Ok(())
            );
            let reason = |b: &[f32; 4]| mesh_box_valid(b, 400, 300).unwrap_err();
            assert_eq!(reason(&[f32::NAN; 4]), "non-finite coordinates");
            assert_eq!(
                reason(&[100.0, 80.0, f32::INFINITY, 240.0]),
                "non-finite coordinates"
            );
            assert_eq!(
                reason(&[160.0, 160.0, 160.0, 160.0]),
                "not a positive-area region"
            );
            assert_eq!(
                reason(&[220.0, 240.0, 100.0, 80.0]),
                "not a positive-area region"
            );
            assert_eq!(
                reason(&[-900.0, -900.0, -700.0, -700.0]),
                "no overlap with the frame"
            );
            assert_eq!(
                reason(&[500.0, 100.0, 600.0, 200.0]),
                "no overlap with the frame"
            );
            assert_eq!(reason(&[-1e6, -1e6, 1e6, 1e6]), "area exceeds 4x the frame");
        }

        #[test]
        fn mesh_output_plausible_separates_face_shapes_from_garbage() {
            // A face-ish spread inside the (0,0)+200 crop.
            let face: Vec<(f32, f32)> = (0..468)
                .map(|i| (40.0 + (i % 24) as f32 * 5.0, 30.0 + (i / 24) as f32 * 7.0))
                .collect();
            assert_eq!(mesh_output_plausible(&face, 0.0, 0.0, 200.0), Ok(()));
            let reason =
                |lm: &[(f32, f32)]| mesh_output_plausible(lm, 0.0, 0.0, 200.0).unwrap_err();
            let mut one_nan = face.clone();
            one_nan[7] = (f32::NAN, 50.0);
            assert_eq!(reason(&one_nan), "non-finite landmarks");
            assert_eq!(
                reason(&vec![(100.0, 100.0); 468]),
                "landmarks collapsed to a point"
            );
            // One stray point must not vouch for 467 stuck ones: extrema-based
            // extent accepted exactly this (#293 review), which is a stuck
            // output head plus one corrupt value, and lets a model supply
            // arbitrary values at the few indices the cues read.
            let mut one_outlier = vec![(100.0, 100.0); 468];
            one_outlier[0] = (103.0, 103.0);
            assert_eq!(reason(&one_outlier), "landmarks collapsed to a point");
            // Most points far outside the sampled square: the model is not
            // honoring its own input space.
            let outside: Vec<(f32, f32)> = (0..468)
                .map(|i| (900.0 + (i % 24) as f32 * 5.0, 800.0 + (i / 24) as f32 * 7.0))
                .collect();
            assert!(reason(&outside).contains("inside the sampled crop"));
            // Benign border overshoot within the 25% slop is NOT refused: a
            // tilted chin can land just past the crop edge.
            let mut overshoot = face.clone();
            for p in overshoot.iter_mut().take(60) {
                p.1 = 240.0; // past side=200, inside the 50px slop
            }
            assert_eq!(mesh_output_plausible(&overshoot, 0.0, 0.0, 200.0), Ok(()));
            // A crop past the sampler's integer range is refused whatever
            // the points look like (#1452).
            let huge = 1.6e10f32;
            let scaled: Vec<(f32, f32)> = face
                .iter()
                .map(|&(x, y)| (x / 200.0 * huge - huge / 2.0, y / 200.0 * huge - huge / 2.0))
                .collect();
            assert_eq!(
                mesh_output_plausible(&scaled, -huge / 2.0, -huge / 2.0, huge),
                Err("sampled crop exceeds the sampler's range".into())
            );
            assert_eq!(
                mesh_output_plausible(&face, 0.0, 0.0, f32::INFINITY),
                Err("sampled crop exceeds the sampler's range".into())
            );
        }

        #[test]
        fn raw_mesh_output_maps_or_refuses_as_one_operation() {
            // 468 triples spread over the model's own input space map to a
            // face-shaped set inside the crop.
            let mut raw = Vec::with_capacity(468 * 3);
            for i in 0..468 {
                raw.extend([
                    40.0 + (i % 24) as f32 * 5.0,
                    30.0 + (i / 24) as f32 * 7.0,
                    0.0,
                ]);
            }
            let out = map_checked_mesh_output(&raw, 192.0, 10.0, 20.0, 300.0).expect("maps");
            assert_eq!(out.len(), 468);
            // First point: 40/192*300+10, 30/192*300+20.
            assert!((out[0].0 - 72.5).abs() < 1e-3 && (out[0].1 - 66.875).abs() < 1e-3);
            // A NaN raw value is refused by the same call that maps, so the
            // check cannot be skipped without losing the mapping.
            raw[9] = f32::NAN;
            assert_eq!(
                map_checked_mesh_output(&raw, 192.0, 10.0, 20.0, 300.0),
                Err("non-finite landmarks".into())
            );
            // A model ignoring its input space (values far beyond `input`)
            // lands outside the crop and is refused.
            let wild: Vec<f32> = (0..468 * 3).map(|_| 1e5f32).collect();
            assert!(map_checked_mesh_output(&wild, 192.0, 10.0, 20.0, 300.0)
                .unwrap_err()
                .contains("inside the sampled crop"));
        }
    }

    #[cfg(test)]
    mod resolver_tests {
        use super::*;
        use std::ffi::OsStr;
        use std::path::{Path, PathBuf};

        #[test]
        fn an_empty_environment_variable_reads_as_unset() {
            // Pinned ort treats ORT_DYLIB_PATH="" as unset; treating it as an
            // explicit path would error on a configuration ort itself accepts.
            assert_eq!(configured_ort(Some(OsStr::new("")), |_| false), None);
        }

        #[test]
        fn an_explicit_path_wins_even_over_a_present_package() {
            assert_eq!(
                configured_ort(Some(OsStr::new("/custom/libonnxruntime.so")), |_| true),
                Some(PathBuf::from("/custom/libonnxruntime.so"))
            );
        }

        #[test]
        fn each_package_layout_is_found() {
            // Fedora/Copr and the Debian/Ubuntu /opt layout (#269 review: the
            // first version knew only Fedora's path, so a bare CLI run on a
            // .deb install errored with the library installed).
            for packaged in PACKAGED_ORTS {
                assert_eq!(
                    configured_ort(None, |p| p == Path::new(packaged)),
                    Some(PathBuf::from(*packaged))
                );
            }
        }

        #[test]
        fn nothing_found_defers_to_the_system_loader() {
            assert_eq!(configured_ort(None, |_| false), None);
        }

        // The version-floor refusal itself (a runtime that loads, is an ONNX
        // Runtime, and answers null for API level 24) needs a pre-1.24
        // libonnxruntime, which CI does not have; it was validated against
        // onnxruntime 1.20.1 in a container (#187), where the unpatched
        // probe let the process park forever and this one returns the
        // version-naming error. The two refusal classes below are the ones a
        // stock Linux runner can produce deterministically.

        #[test]
        fn an_unloadable_path_reports_the_loaders_words() {
            let err = probe_runtime(c"/nonexistent/libonnxruntime.so").unwrap_err();
            assert!(
                err.contains("cannot open shared object file"),
                "expected the loader's own message, got: {err}"
            );
        }

        #[test]
        fn a_library_without_ortgetapibase_is_not_an_onnx_runtime() {
            // libc is loadable on every supported platform and exports no
            // OrtGetApiBase, so it exercises the loads-but-is-not-ort branch.
            let err = probe_runtime(c"libc.so.6").unwrap_err();
            assert!(
                err.contains("exports no OrtGetApiBase"),
                "expected the not-an-ONNX-Runtime refusal, got: {err}"
            );
        }

        #[test]
        fn root_trust_gate_refuses_untrusted_ort_paths_before_dlopen() {
            use std::os::unix::fs::{symlink, MetadataExt as _, PermissionsExt as _};

            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let uid = std::fs::metadata(root).unwrap().uid();
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();

            let parent = root.join("opt/ort");
            std::fs::create_dir_all(&parent).unwrap();
            std::fs::set_permissions(root.join("opt"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();

            let lib = parent.join("libonnxruntime.so");
            std::fs::write(&lib, b"not-an-elf-binary").unwrap();
            std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o666)).unwrap();

            // As root (expected_root_uid = Some(uid)), 0666 file is refused
            // before dlopen runs on both the probe and load paths.
            let err = probe_candidate_path_in(root, &lib, Some(uid)).unwrap_err();
            assert!(err.contains("group/world-writable"), "{err}");
            let err = load_ort_with_trust(root, &lib, Some(uid)).unwrap_err();
            assert!(err.contains("group/world-writable"), "{err}");

            // As root, a non-root owner is refused before dlopen runs.
            std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = probe_candidate_path_in(root, &lib, Some(uid.wrapping_add(1))).unwrap_err();
            assert!(err.contains("owner uid"), "{err}");

            // As root, a 0775 parent directory is refused before dlopen runs.
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
            let err = probe_candidate_path_in(root, &lib, Some(uid)).unwrap_err();
            assert!(err.contains("group/world-writable"), "{err}");

            // As root, a symlink inside a writable directory is refused before dlopen.
            let link = parent.join("link.so");
            symlink(&lib, &link).unwrap();
            let err = probe_candidate_path_in(root, &link, Some(uid)).unwrap_err();
            assert!(err.contains("group/world-writable"), "{err}");
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Clean root-owned file passes the trust gate and reaches dlopen
            // (which rejects the stub bytes as invalid ELF), and the error
            // scrubs /proc/self/fd/<N> back to the requested path.
            let err = probe_candidate_path_in(root, &lib, Some(uid)).unwrap_err();
            assert!(!err.contains("refusing to dlopen"), "{err}");
            assert!(!err.contains("/proc/self/fd/"), "{err}");
            assert!(err.contains(&lib.display().to_string()), "{err}");

            // Unprivileged callers (expected_root_uid = None) bypass the
            // root-only gate and reach dlopen even on a 0666 file.
            std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o666)).unwrap();
            let err = probe_candidate_path_in(root, &lib, None).unwrap_err();
            assert!(!err.contains("refusing to dlopen"), "{err}");
        }

        #[test]
        fn resolve_mapped_path_never_canonicalizes_stale_proc_fd() {
            // Stale /proc/self/fd/7 from an earlier probe in glibc's link_map
            // must NEVER be canonicalized: when asked_name is a live
            // /proc/self/fd/11, canonicalize only /proc/self/fd/11.
            let mut seen = Vec::new();
            let mapped = resolve_mapped_path("/proc/self/fd/11", Some("/proc/self/fd/7"), |p| {
                seen.push(p.to_path_buf());
                Ok(PathBuf::from("/usr/lib/libonnxruntime.so.1.32.0"))
            });
            assert_eq!(seen, vec![PathBuf::from("/proc/self/fd/11")]);
            assert_eq!(mapped, "/usr/lib/libonnxruntime.so.1.32.0");

            // When asked_name is NOT a /proc/self/fd/ path, a stale
            // /proc/self/fd/7 in dli_fname must not be dereferenced at all.
            let mut called = false;
            let mapped = resolve_mapped_path("libonnxruntime.so", Some("/proc/self/fd/7"), |_| {
                called = true;
                Ok(PathBuf::from("/etc/shadow"))
            });
            assert!(!called, "must never canonicalize stale /proc/self/fd/7");
            assert_eq!(mapped, "libonnxruntime.so");

            // Normal non-/proc/self/fd symlink path in dli_fname still
            // canonicalizes normally.
            let mut seen_normal = Vec::new();
            let mapped = resolve_mapped_path(
                "libonnxruntime.so",
                Some("/usr/lib/libonnxruntime.so"),
                |p| {
                    seen_normal.push(p.to_path_buf());
                    Ok(PathBuf::from("/usr/lib/libonnxruntime.so.1.32.0"))
                },
            );
            assert_eq!(
                seen_normal,
                vec![PathBuf::from("/usr/lib/libonnxruntime.so")]
            );
            assert_eq!(mapped, "/usr/lib/libonnxruntime.so.1.32.0");
        }

        #[test]
        fn root_ort_selection_refuses_tampered_packaged_path_and_bare_soname_fallback() {
            use std::os::unix::fs::{symlink, MetadataExt as _, PermissionsExt as _};

            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let uid = std::fs::metadata(root).unwrap().uid();
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();

            // 1. With no packaged or system ORT present under root, root trust
            // mode refuses bare-soname dlopen("libonnxruntime.so") and never
            // invokes either loader.
            let (cand, verdict) = runtime_resolution_in(root, None, Some(uid));
            assert_eq!(cand, None);
            let err = verdict.unwrap_err();
            assert!(err.contains("bare-soname"), "{err}");

            let load_err = resolve_and_load_ort_in(
                root,
                None,
                Some(uid),
                |_, _| panic!("must not invoke load_trusted when nothing found"),
                |_| panic!("must not fall back to bare-soname load_plain as root"),
            )
            .unwrap_err();
            assert!(load_err.contains("bare-soname"), "{load_err}");

            // 2. Create a clean system library at /usr/lib/libonnxruntime.so
            // (via soname symlink) AND a tampered 0666 packaged library at
            // PACKAGED_ORTS[0]. Root trust mode must fail closed on the
            // tampered packaged path instead of skipping it.
            let sys_lib_dir = root.join("usr/lib");
            for dir in [root.join("usr"), sys_lib_dir.clone()] {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let sys_real = sys_lib_dir.join("libonnxruntime.so.1.32.0");
            std::fs::write(&sys_real, b"not-an-elf-binary").unwrap();
            std::fs::set_permissions(&sys_real, std::fs::Permissions::from_mode(0o755)).unwrap();
            let sys_link = sys_lib_dir.join("libonnxruntime.so");
            symlink("libonnxruntime.so.1.32.0", &sys_link).unwrap();

            let pkg_path = path_under_root(root, PACKAGED_ORTS[0]);
            for anc in [
                root.join("usr/share"),
                root.join("usr/share/irlume"),
                root.join("usr/share/irlume/onnxruntime"),
                root.join("usr/share/irlume/onnxruntime/lib"),
            ] {
                std::fs::create_dir_all(&anc).unwrap();
                std::fs::set_permissions(&anc, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::write(&pkg_path, b"tampered-ort").unwrap();
            std::fs::set_permissions(&pkg_path, std::fs::Permissions::from_mode(0o666)).unwrap();

            let (cand, verdict) = runtime_resolution_in(root, None, Some(uid));
            assert_eq!(cand.as_deref(), Some(pkg_path.as_path()));
            let err = verdict.unwrap_err();
            assert!(err.contains("group/world-writable"), "{err}");

            let load_err = resolve_and_load_ort_in(
                root,
                None,
                Some(uid),
                |_, _| panic!("must not load when tampered packaged path present"),
                |_| panic!("must not call load_plain as root"),
            )
            .unwrap_err();
            assert!(load_err.contains("group/world-writable"), "{load_err}");

            // 3. Removing the tampered packaged path lets root trust mode
            // select the clean /usr/lib/libonnxruntime.so symlink chain and
            // pass a pinned TrustedLibrary to the loader (and scrub /proc/self/fd/
            // in runtime_resolution_in's dlopen failure).
            std::fs::remove_file(&pkg_path).unwrap();
            let (cand, verdict) = runtime_resolution_in(root, None, Some(uid));
            assert_eq!(cand.as_deref(), Some(sys_link.as_path()));
            let err = verdict.unwrap_err();
            assert!(!err.contains("refusing to dlopen"), "{err}");
            assert!(!err.contains("/proc/self/fd/"), "{err}");
            assert!(err.contains(&sys_link.display().to_string()), "{err}");

            let mut loaded_path = None;
            let ok = resolve_and_load_ort_in(
                root,
                None,
                Some(uid),
                |path, trusted| {
                    loaded_path = Some(path.to_path_buf());
                    assert!(trusted.fd_path().starts_with(PROC_SELF_FD_PREFIX));
                    Ok(OrtIdentity {
                        version: "1.32.0".to_string(),
                        build_info: "test".to_string(),
                        description: "1.32.0".to_string(),
                    })
                },
                |_| panic!("must not call load_plain as root"),
            )
            .expect("clean system library passes root trust gate");
            assert_eq!(loaded_path.as_deref(), Some(sys_link.as_path()));
            assert_eq!(ok.version, "1.32.0");
        }

        #[test]
        fn root_explicit_missing_ort_preserves_guidance_without_following_untrusted_dirs() {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let uid = std::fs::metadata(root).unwrap().uid();
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Missing explicit path under trusted root preserves actionable guidance.
            let missing = root.join("usr/share/missing/libonnxruntime.so");
            let (cand, verdict) = runtime_resolution_in(root, Some(missing.as_os_str()), Some(uid));
            assert_eq!(cand.as_deref(), Some(missing.as_path()));
            let err = verdict.unwrap_err();
            assert!(err.contains("which does not exist"), "{err}");
            assert!(err.contains(PACKAGED_ORTS[0]), "{err}");

            let load_err = resolve_and_load_ort_in(
                root,
                Some(missing.as_os_str()),
                Some(uid),
                |_, _| panic!("must not load missing explicit ORT"),
                |_| panic!("must not call load_plain as root"),
            )
            .unwrap_err();
            assert!(load_err.contains("which does not exist"), "{load_err}");
            assert!(load_err.contains(PACKAGED_ORTS[0]), "{load_err}");

            // Missing explicit path inside an untrusted 0775 directory is
            // refused for trust violation rather than probing inside it.
            let writable = root.join("writable");
            std::fs::create_dir_all(&writable).unwrap();
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).unwrap();
            let under_writable = writable.join("missing.so");
            let (_, verdict) =
                runtime_resolution_in(root, Some(under_writable.as_os_str()), Some(uid));
            let err = verdict.unwrap_err();
            assert!(err.contains("group/world-writable"), "{err}");
        }

        #[test]
        fn trusted_ort_retention_pins_fd_reuses_same_fd_and_drops_on_failure() {
            use std::collections::HashMap;
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            use std::sync::Mutex;

            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let uid = std::fs::metadata(root).unwrap().uid();
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();

            let lib_dir = root.join("usr/lib");
            for dir in [root.join("usr"), lib_dir.clone()] {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let lib = lib_dir.join("libonnxruntime.so");
            std::fs::write(&lib, b"\x7fELFstub-ort").unwrap();
            std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();

            let fake_identity = || OrtIdentity {
                version: "1.32.0".to_string(),
                build_info: "test".to_string(),
                description: "1.32.0, mapped from /usr/lib/libonnxruntime.so".to_string(),
            };

            let cache = Mutex::new(HashMap::new());

            // 1. An unmapped failed probe (dlopen failed or dlclose unloaded
            // the DSO) must NOT retain the descriptor in the cache.
            let trusted_fail =
                crate::trusted_lib::open_trusted_library_in(root, &lib, uid).unwrap();
            let (_, fail_msg) = probe_and_retain_trusted_in(&cache, trusted_fail, |_| {
                Err(ProbeFailure {
                    message: "invalid ELF header".to_string(),
                    still_mapped: false,
                })
            })
            .unwrap_err();
            assert_eq!(fail_msg, "invalid ELF header");
            assert!(
                cache.lock().unwrap().is_empty(),
                "unmapped failed probe must drop TrustedLibrary instead of leaking into cache"
            );

            // 1b. A failed probe whose DSO stayed resident after dlclose (e.g.
            // DF_1_NODELETE or an already-resident library) MUST retain the
            // descriptor so `/proc/self/fd/<N>` cannot be recycled.
            let resident_cache = Mutex::new(HashMap::new());
            let trusted_resident =
                crate::trusted_lib::open_trusted_library_in(root, &lib, uid).unwrap();
            let resident_fd = trusted_resident.raw_fd();
            let resident_key = trusted_resident.dev_ino();
            let (_, resident_msg) =
                probe_and_retain_trusted_in(&resident_cache, trusted_resident, |_| {
                    Err(ProbeFailure {
                        message: "exports no OrtGetApiBase".to_string(),
                        still_mapped: true,
                    })
                })
                .unwrap_err();
            assert_eq!(resident_msg, "exports no OrtGetApiBase");
            assert_eq!(resident_cache.lock().unwrap().len(), 1);
            assert_eq!(
                resident_cache.lock().unwrap()[&resident_key].raw_fd(),
                resident_fd
            );
            // SAFETY: F_GETFD reads descriptor flags without modifying state.
            assert!(unsafe { libc::fcntl(resident_fd, libc::F_GETFD) } >= 0);
            let probe_after_resident = std::fs::File::open(&lib).unwrap();
            assert_ne!(
                probe_after_resident.as_raw_fd(),
                resident_fd,
                "FD retained after resident dlclose must not be recyclable"
            );
            drop(probe_after_resident);

            // 2. A successful probe retains the descriptor so its FD stays open
            // and cannot be recycled by a subsequent open().
            let trusted_ok = crate::trusted_lib::open_trusted_library_in(root, &lib, uid).unwrap();
            let key = trusted_ok.dev_ino();
            let pinned_fd = trusted_ok.raw_fd();
            let expected_fd_path = PathBuf::from(format!("{PROC_SELF_FD_PREFIX}{pinned_fd}"));
            let (returned_path, _) = probe_and_retain_trusted_in(&cache, trusted_ok, |cstr| {
                assert_eq!(cstr.to_str().unwrap(), expected_fd_path.to_str().unwrap());
                Ok(fake_identity())
            })
            .expect("successful probe");
            assert_eq!(returned_path, expected_fd_path);
            assert_eq!(cache.lock().unwrap().len(), 1);

            // Verify pinned_fd is still open and refers to the exact same inode.
            // SAFETY: F_GETFD reads descriptor flags without modifying state.
            assert!(unsafe { libc::fcntl(pinned_fd, libc::F_GETFD) } >= 0);
            let mut st: libc::stat =
                // SAFETY: `libc::stat` is plain-old-data and overwritten by `fstat`.
                unsafe { std::mem::zeroed() };
            // SAFETY: `pinned_fd` is owned by `cache` and `st` is writable.
            assert_eq!(unsafe { libc::fstat(pinned_fd, &mut st) }, 0);
            assert_eq!((st.st_dev, st.st_ino), key);
            let fresh_open = std::fs::File::open(&lib).unwrap();
            assert_ne!(
                fresh_open.as_raw_fd(),
                pinned_fd,
                "retained FD must not be recyclable by subsequent open()"
            );
            drop(fresh_open);

            // 3. Repeated probes of the same (dev, ino) reuse the already-pinned
            // FD and drop the newly opened duplicate without growing the cache.
            let trusted_dup = crate::trusted_lib::open_trusted_library_in(root, &lib, uid).unwrap();
            assert_ne!(trusted_dup.raw_fd(), pinned_fd);
            let mut seen_on_repeat = None;
            let (repeat_path, _) = probe_and_retain_trusted_in(&cache, trusted_dup, |cstr| {
                seen_on_repeat = Some(cstr.to_str().unwrap().to_owned());
                Ok(fake_identity())
            })
            .expect("repeated probe");
            assert_eq!(
                seen_on_repeat.as_deref(),
                Some(expected_fd_path.to_str().unwrap())
            );
            assert_eq!(repeat_path, expected_fd_path);
            {
                let guard = cache.lock().unwrap();
                assert_eq!(guard.len(), 1);
                assert_eq!(guard[&key].raw_fd(), pinned_fd);
            }

            // 4. `load_ort_from_trusted_in` retains the FD on probe success even
            // when the subsequent `load_ort` step fails (for example
            // `environment_committed` rejecting an already-initialized env),
            // and scrubs `/proc/self/fd/<N>` from the returned error.
            let load_cache = Mutex::new(HashMap::new());
            let trusted_load =
                crate::trusted_lib::open_trusted_library_in(root, &lib, uid).unwrap();
            let load_fd = trusted_load.raw_fd();
            let err = load_ort_from_trusted_in(
                &load_cache,
                &lib,
                trusted_load,
                |_| Ok(fake_identity()),
                |fd_path| {
                    Err(format!(
                        "cannot initialize ONNX Runtime from {}: env taken",
                        fd_path.display()
                    ))
                },
            )
            .unwrap_err();
            assert!(!err.contains(PROC_SELF_FD_PREFIX), "{err}");
            assert!(err.contains(&lib.display().to_string()), "{err}");
            assert_eq!(load_cache.lock().unwrap().len(), 1);
            // SAFETY: F_GETFD reads descriptor flags without modifying state.
            assert!(unsafe { libc::fcntl(load_fd, libc::F_GETFD) } >= 0);
        }

        #[test]
        fn dlclose_and_check_resident_detects_resident_vs_absent_libraries() {
            // Exercise glibc dlopen(RTLD_NOW | RTLD_NOLOAD | RTLD_LOCAL)
            // directly: libc.so.6 is always resident in this process so
            // dlclose leaves it mapped, whereas an absent/unloaded path is not.
            // SAFETY: c"libc.so.6" is a valid NUL-terminated C string.
            let handle =
                unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            assert!(!handle.is_null(), "libc.so.6 must open");
            // SAFETY: `handle` is a live non-null handle from `dlopen` above.
            let still_resident = unsafe { dlclose_and_check_resident(handle, c"libc.so.6") };
            assert!(
                still_resident,
                "resident libc.so.6 must report still_mapped = true after dlclose"
            );

            // SAFETY: c"libc.so.6" is a valid NUL-terminated C string.
            let handle2 =
                unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            assert!(!handle2.is_null(), "libc.so.6 must open");
            // SAFETY: `handle2` is a live non-null handle from `dlopen` above.
            let absent_resident =
                unsafe { dlclose_and_check_resident(handle2, c"/nonexistent/not-loaded.so") };
            assert!(
                !absent_resident,
                "absent library must report still_mapped = false"
            );

            let resident_err = probe_runtime_detailed(c"libc.so.6").unwrap_err();
            assert!(
                resident_err.still_mapped,
                "probe_runtime_detailed must report still_mapped = true for resident libc.so.6"
            );
            let absent_err = probe_runtime_detailed(c"/nonexistent/libonnxruntime.so").unwrap_err();
            assert!(
                !absent_err.still_mapped,
                "probe_runtime_detailed must report still_mapped = false on dlopen failure"
            );
        }

        #[test]
        fn a_runtime_below_the_pinned_api_floor_is_refused() {
            // An in-process fake of a pre-1.24 runtime: GetApi answers null
            // for every level, exactly the upstream contract for "this
            // version is unsupported". The exact-string assertion is what
            // discriminates: a wrong API number, a reversed null check, or a
            // deleted floor check each produce a different value here.
            unsafe extern "system" fn get_api(_version: u32) -> *const ort::sys::OrtApi {
                std::ptr::null()
            }
            unsafe extern "system" fn get_version() -> *const std::ffi::c_char {
                c"1.20.1".as_ptr()
            }
            let base = ort::sys::OrtApiBase {
                GetApi: get_api,
                GetVersionString: get_version,
            };
            #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
            let err = unsafe { inspect_api_base(&base) }.unwrap_err();
            assert_eq!(
                err,
                "this is ONNX Runtime 1.20.1, which does not provide API level 24 \
                 (first shipped in ONNX Runtime 1.24); irlume needs 1.24 or newer"
            );
        }

        #[test]
        fn a_null_api_base_is_refused() {
            #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
            let err = unsafe { inspect_api_base(std::ptr::null()) }.unwrap_err();
            assert!(
                err.contains("OrtGetApiBase returned null"),
                "expected the null-base refusal, got: {err}"
            );
        }

        #[test]
        fn only_a_builder_irlume_committed_is_accepted() {
            assert_eq!(
                environment_committed(true, String::from("1.32.0")).unwrap(),
                "1.32.0"
            );
            let error = environment_committed(false, String::from("1.32.0")).unwrap_err();
            assert!(error.contains("telemetry"), "{error}");
        }

        #[test]
        fn load_ort_commits_the_environment_with_telemetry_disabled() {
            let source = include_str!("lib.rs");
            let start = source
                .find("fn load_ort(path: &std::path::Path)")
                .expect("fn load_ort");
            let body = &source[start..];
            let end = body.find("\n    }\n").expect("the end of load_ort");
            let body = &body[..end];
            let commit = body
                .find(".with_telemetry(false).commit()")
                .expect("telemetry off before the commit");
            assert!(
                !body.contains(".map(|_| version)"),
                "the builder must not be dropped"
            );
            assert!(
                body[commit..].contains("environment_committed("),
                "the commit's verdict is checked"
            );
        }
    }
}

#[cfg(feature = "onnx")]
pub use onnx::{
    blaze_anchors, blaze_letterbox_input, decode_short_range_best,
    decode_short_range_best_with_ambiguity, map_checked_mesh_output, mesh_box_valid,
    mesh_output_plausible, ort_runtime_identity, runtime_resolution, selftest_alignment_identity,
    Adapter, BlazeRescue, Detector, Embedder, FaceMesh, PadIr, PadVit, BLAZE_INPUT,
    BLAZE_SCORE_THRESHOLD, MESH_INPUT, MESH_N, MESH_N_IRIS,
};

/// Pure decode tests for the short-range head: the reject half (floor, NaN)
/// and the apply half (known regressors decode to the arithmetic's bbox)
/// each get their own observation, so a mutant that ignores one half cannot
/// pass on the other's assertions.
#[cfg(test)]
#[cfg(feature = "onnx")]
mod short_range_decode_tests {
    use super::{blaze_anchors, decode_short_range_best, decode_short_range_best_with_ambiguity};

    fn heads_with(best: usize, logit: f32, reg4: [f32; 4]) -> (Vec<f32>, Vec<f32>) {
        let mut cls = vec![-100.0f32; 896];
        cls[best] = logit;
        let mut reg = vec![0.0f32; 896 * 16];
        reg[best * 16..best * 16 + 4].copy_from_slice(&reg4);
        (reg, cls)
    }

    #[test]
    fn above_floor_decodes_the_best_anchor_to_the_expected_unit_bbox() {
        let anchors = blaze_anchors();
        // Nonzero index so a decode that hardcodes anchor 0 fails.
        let (reg, cls) = heads_with(17, 2.0, [16.0, 16.0, 32.0, 32.0]);
        let (bbox, score) =
            decode_short_range_best(&reg, &cls, &anchors, 0.5).expect("above floor");
        let sigmoid2 = 1.0 / (1.0 + (-2.0f32).exp());
        assert!((score - sigmoid2).abs() < 1e-6, "score {score}");
        let (ax, ay) = anchors[17];
        let want = [ax + 0.125 - 0.125, ay + 0.125 - 0.125, ax + 0.25, ay + 0.25];
        for (got, want) in bbox.iter().zip(want) {
            assert!((got - want).abs() < 1e-6, "bbox {bbox:?}");
        }
    }

    #[test]
    fn floor_above_the_best_score_rejects() {
        let anchors = blaze_anchors();
        let (reg, cls) = heads_with(17, 2.0, [16.0, 16.0, 32.0, 32.0]);
        assert!(decode_short_range_best(&reg, &cls, &anchors, 0.9).is_none());
    }

    #[test]
    fn nan_regressor_with_finite_logit_rejects() {
        let anchors = blaze_anchors();
        let (reg, cls) = heads_with(17, 2.0, [f32::NAN, 16.0, 32.0, 32.0]);
        assert!(decode_short_range_best(&reg, &cls, &anchors, 0.5).is_none());
    }

    /// The public decode must reject malformed tensor contracts instead of
    /// panicking (#314 review): each guard gets the input that would have
    /// indexed out of bounds or made the floor vacuous.
    #[test]
    fn malformed_contracts_reject_instead_of_panicking() {
        let anchors = blaze_anchors();
        let (reg, cls) = heads_with(17, 2.0, [16.0, 16.0, 32.0, 32.0]);
        assert!(decode_short_range_best(&reg, &[], &anchors, 0.5).is_none());
        assert!(decode_short_range_best(&reg[..16 * 100], &cls, &anchors, 0.5).is_none());
        assert!(decode_short_range_best(&reg, &cls[..100], &anchors, 0.5).is_none());
        assert!(decode_short_range_best(&reg, &cls, &anchors, f32::NAN).is_none());
        assert!(decode_short_range_best(&reg, &cls, &anchors, 0.5).is_some());
    }

    #[test]
    fn short_range_ambiguity_flags_distinct_second_face_but_allows_overlapping_anchors() {
        let anchors = blaze_anchors();
        let (mut reg, mut cls) = heads_with(17, 2.5, [16.0, 16.0, 32.0, 32.0]);
        // Second anchor at index 18 sits on the same grid cell (overlapping box):
        // must remain unambiguous for a single face.
        cls[18] = 2.0;
        reg[18 * 16..18 * 16 + 4].copy_from_slice(&[16.0, 16.0, 32.0, 32.0]);
        let (_, _, overlapping_ambiguous) =
            decode_short_range_best_with_ambiguity(&reg, &cls, &anchors, 0.5).expect("detects");
        assert!(
            !overlapping_ambiguous,
            "overlapping SSD anchors on the same face must stay unambiguous"
        );

        // Add a distant anchor far across the frame: genuinely distinct 2nd face.
        let far = anchors.len() - 1;
        cls[far] = 1.5;
        reg[far * 16..far * 16 + 4].copy_from_slice(&[0.0, 0.0, 24.0, 24.0]);
        let (_, _, distinct_ambiguous) =
            decode_short_range_best_with_ambiguity(&reg, &cls, &anchors, 0.5).expect("detects");
        assert!(
            distinct_ambiguous,
            "distinct non-overlapping second face above floor must flag ambiguity"
        );
    }
}

/// Mesh backend dispatch: the loader must route TFL3-magic bytes to the
/// pinned TFLite path and everything else to the ONNX parser. The pin is
/// checked before the runtime loads, so the wrong-bytes case runs on every
/// machine, tflite runtime present or not.
#[cfg(test)]
#[cfg(feature = "onnx")]
mod mesh_backend_tests {
    use super::FaceMesh;

    #[test]
    fn tfl3_magic_routes_to_the_pinned_tflite_path() {
        let mut bytes = vec![0u8; 64];
        bytes[4..8].copy_from_slice(b"TFL3");
        let Err(e) = FaceMesh::load_from_memory(&bytes) else {
            panic!("wrong bytes must refuse");
        };
        // The sha mismatch proves the TFLite pin ran, not the ONNX parser.
        assert!(
            e.to_string().contains("sha256 mismatch"),
            "expected the pin refusal, got: {e}"
        );
    }

    #[test]
    fn file_tfl3_magic_preserves_the_specific_mesh_pin() {
        let path = std::env::temp_dir().join(format!(
            "irlume-unverified-mesh-{}.tflite",
            std::process::id()
        ));
        let mut bytes = vec![0u8; 64];
        bytes[4..8].copy_from_slice(b"TFL3");
        std::fs::write(&path, bytes).unwrap();
        let result = FaceMesh::load_from_file(path.to_str().unwrap());
        std::fs::remove_file(path).unwrap();
        let Err(error) = result else {
            panic!("unverified mesh must refuse before parsing");
        };
        assert!(error.to_string().contains("sha256 mismatch"), "{error}");
        assert!(
            error
                .to_string()
                .contains(super::onnx::LANDMARKER_MESH_TFLITE_SHA256),
            "the file loader must enforce the mesh-specific pin: {error}"
        );
    }

    #[test]
    fn non_tflite_bytes_route_to_the_onnx_parser() {
        let Err(e) = FaceMesh::load_from_memory(&[0u8; 64]) else {
            panic!("garbage must refuse");
        };
        assert!(
            !e.to_string().contains("sha256 mismatch"),
            "ONNX-path bytes must not hit the tflite pin: {e}"
        );
    }

    /// End-to-end over the REAL runtime and the REAL pinned mesh. Ignored
    /// by default and ENFORCED in CI via run-tests-guarded --require with
    /// both env vars set (MR !3 review: the self-skipping version executed
    /// no backend anywhere, and its refusal arm accepted unusable output;
    /// the synthetic frame is measured to SERVE a full set on the pinned
    /// model, so anything less is a failure).
    #[test]
    #[ignore = "requires the packaged TFLite runtime and pinned mesh; CI runs it explicitly"]
    fn pinned_landmarker_mesh_serves_landmarks_via_facemesh() {
        let model_path = std::env::var("IRLUME_TFLITE_MESH_TEST_MODEL")
            .expect("IRLUME_TFLITE_MESH_TEST_MODEL must name the pinned production mesh");
        std::env::var("IRLUME_TFLITE_LIB")
            .expect("IRLUME_TFLITE_LIB must name the production TFLite runtime");
        let mut mesh = FaceMesh::load_from_file(&model_path).expect("load pinned TFLite mesh");
        let (w, h) = (320u32, 240u32);
        let data: Vec<u8> = (0..(w * h * 3)).map(|i| (i * 37 % 251) as u8).collect();
        let view = super::align::RgbView {
            data: &data,
            width: w,
            height: h,
        };
        let lm = mesh
            .landmarks(&view, &[80.0, 40.0, 240.0, 200.0], 0.25)
            .expect("the production backend must return a usable landmark set");
        assert_eq!(lm.len(), super::MESH_N_IRIS);
        assert!(lm.iter().all(|(x, y)| x.is_finite() && y.is_finite()));
    }
}

/// Model-backed pipeline tests: run the REAL shipped ONNX models (fetched to
/// `models/` at the repo root by scripts/fetch-models.sh) on synthetic frames, asserting output
/// dimensions, value ranges, and determinism. Session creation is expensive, so
/// each model is built once per test binary and shared behind a `OnceLock`.
#[cfg(all(test, feature = "onnx"))]
mod model_tests {
    use super::*;
    use crate::align;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    fn model_path(name: &str) -> String {
        format!("{}/../../models/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    /// Set the telemetry switch, then point `ort` (load-dynamic) at the
    /// packaged onnxruntime when the test env doesn't already provide
    /// `ORT_DYLIB_PATH`.
    pub(crate) fn ort_init() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // A test against a runtime that has the telemetry provider must
            // not send its initialization event, whichever library the
            // environment names and whatever the switch held (ADR-0044 §1):
            // it is set before anything loads, through the function the
            // programs use. That function's rule, "before any thread exists",
            // does not hold in a test binary; the write of the library path
            // below has always had the same caveat.
            irlume_common::process::deny_third_party_telemetry();
            if std::env::var_os("ORT_DYLIB_PATH").is_some() {
                return;
            }
            for cand in [
                "/usr/share/irlume/onnxruntime/lib/libonnxruntime.so",
                "/usr/lib64/libonnxruntime.so",
                "/usr/lib/libonnxruntime.so",
                "/usr/lib/x86_64-linux-gnu/libonnxruntime.so",
            ] {
                if std::path::Path::new(cand).exists() {
                    std::env::set_var("ORT_DYLIB_PATH", cand);
                    return;
                }
            }
        });
    }

    #[test]
    fn the_test_helper_sets_the_telemetry_switch_before_any_load() {
        let source = include_str!("lib.rs");
        let start = source.find("fn ort_init()").expect("fn ort_init");
        let body = &source[start..];
        let set = body
            .find("irlume_common::process::deny_third_party_telemetry();")
            .expect("the switch is set through the one function that overwrites it");
        let dylib = body
            .find("std::env::var_os(\"ORT_DYLIB_PATH\")")
            .expect("the library path check");
        assert!(
            set < dylib,
            "the switch comes first, whatever ORT_DYLIB_PATH holds"
        );
    }

    fn embedder() -> MutexGuard<'static, Embedder> {
        static S: OnceLock<Mutex<Embedder>> = OnceLock::new();
        S.get_or_init(|| {
            ort_init();
            Mutex::new(Embedder::load_from_file(&model_path("glintr100.onnx")).expect("embedder"))
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    fn detector() -> MutexGuard<'static, Detector> {
        static S: OnceLock<Mutex<Detector>> = OnceLock::new();
        S.get_or_init(|| {
            ort_init();
            Mutex::new(
                Detector::load_from_file(&model_path("face_detection_yunet_2023mar.onnx"))
                    .expect("detector"),
            )
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    fn facemesh() -> MutexGuard<'static, FaceMesh> {
        static S: OnceLock<Mutex<FaceMesh>> = OnceLock::new();
        S.get_or_init(|| {
            ort_init();
            Mutex::new(FaceMesh::load_from_file(&model_path("face_landmark.onnx")).expect("mesh"))
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    fn blaze() -> MutexGuard<'static, BlazeRescue> {
        static S: OnceLock<Mutex<BlazeRescue>> = OnceLock::new();
        S.get_or_init(|| {
            ort_init();
            Mutex::new(
                BlazeRescue::load_from_file(&model_path("blaze_face_short_range.onnx"))
                    .expect("blaze"),
            )
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    /// Shipped ViT PAD session (models/liveness_vit.onnx via fetch-models.sh).
    fn pad_vit() -> MutexGuard<'static, PadVit> {
        static S: OnceLock<Mutex<PadVit>> = OnceLock::new();
        S.get_or_init(|| {
            ort_init();
            Mutex::new(PadVit::load_from_file(&model_path("liveness_vit.onnx")).expect("vit pad"))
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    /// The 2026-08-21 measured operating point (docs/research/
    /// 2026-08-21-vit-liveness-pad-evaluation.md + the live session): the
    /// deterministic synthetic chip must score the same value twice (pipeline
    /// determinism, the property 5-frame median voting relies on) and a
    /// uniform frame must land in the genuine band observed across 180 live
    /// genuine frames (max 0.551 live, offline corpus). A uniform frame is
    /// not a face; the assertion is only that the preprocessing produces a
    /// stable, low-spoof input, not that it mimics a face.
    #[test]
    fn pad_vit_deterministic_and_uniform_frame_is_low_spoof() {
        let mut pad = pad_vit();
        let data = vec![140u8; 160 * 120 * 3];
        let view = align::RgbView {
            data: &data,
            width: 160,
            height: 120,
        };
        let bbox = [40.0, 30.0, 120.0, 90.0];
        let a = pad.p_spoof(&view, &bbox).expect("score");
        let b = pad.p_spoof(&view, &bbox).expect("score");
        assert!((a - b).abs() < 1e-6, "nondeterministic: {a} vs {b}");
        assert!(
            a < 0.7,
            "uniform frame scored {a}; the measured genuine band tops at 0.551"
        );
    }

    /// Textured frames through the whole `p_spoof` path (crop, resize,
    /// normalization, inference) must reproduce the scores recorded for
    /// them. Their input tensors are pinned bit-exact to the scorer oracle
    /// by `fixture_tensors_match_the_recorded_scorer_contract`, so these are
    /// the recorded scorer pipeline's scores on the shipped `models-v2`
    /// quantized weights (`hybrid_qint8_60_nbits8_12fc2`, recorded under ONNX
    /// Runtime 1.32.0, bit-exact across non-VNNI AVX2 and AVX-VNNI CPUs per
    /// ADR-0013 amendment 2026-12-23).
    ///
    /// On AVX-512 hosts, ONNX Runtime MLAS dispatches 16-wide `__m512` kernels
    /// (`MlasQ8Int8GemmKernelBlkLen128Avx512`, `QuantizeARow_CompInt8_avx512`,
    /// `MlasGeluErfKernelAvx512F`) instead of 8-wide `__m256` AVX2 kernels;
    /// across 72 dynamic int8 activation boundaries (60 `DynamicQuantizeLinear`
    /// and 12 `MatMulNBits` `CompInt8`), FP32 reduction-order ties shift the
    /// final score by ~2.6e-3 (observed `0.5004564` vs `0.497843` on
    /// `face_roi_300x260`) while remaining bit-exact across thread pools and
    /// prepacked reloads within each ISA family. `SCORE_TOL = 8e-3` absorbs
    /// that cross-ISA kernel drift while staying 3x-9x below channel-order
    /// (`>= 0.025`), missing-crop (`0.036`), normalization (`0.042`), and
    /// inverted-logit (`0.073`) regressions. `SHIFT_MIN = 2e-4` compares the
    /// shifted crop against `p` in the same host session, keeping the
    /// one-pixel crop sensitivity check unchanged.
    #[test]
    fn pad_vit_textured_fixture_frames_reproduce_recorded_scores() {
        const SCORE_TOL: f32 = 8e-3;
        const SHIFT_MIN: f32 = 2e-4;
        let mut pad = pad_vit();
        for (name, recorded) in [
            ("face_roi_300x260", 0.497_843_f32),
            ("clipped_roi_521x463", 0.463_419_f32),
        ] {
            let (data, width, height, bbox) = crate::onnx::pad_vit_input_tests::fixture_frame(name);
            let view = align::RgbView {
                data: &data,
                width,
                height,
            };
            let p = pad.p_spoof(&view, &bbox).expect("score");
            let again = pad.p_spoof(&view, &bbox).expect("score");
            assert!(
                (p - again).abs() < 1e-6,
                "{name}: nondeterministic {p} vs {again}"
            );
            assert!(
                (p - recorded).abs() < SCORE_TOL,
                "{name}: p_spoof {p}, recorded {recorded}"
            );
            let shifted = [bbox[0] + 1.0, bbox[1], bbox[2] + 1.0, bbox[3]];
            let moved = pad.p_spoof(&view, &shifted).expect("score");
            assert!(
                (moved - p).abs() > SHIFT_MIN,
                "{name}: a one-pixel crop shift moved p_spoof only {p} -> {moved}"
            );
        }
    }

    /// The ViT PAD cue and the recognizer run with a per-host pool
    /// (`heavy_pool`), so the pool must never move an output bit: templates
    /// enrolled under one pool are matched against probes under another
    /// after an upgrade or a CPU change, and the five-score PAD median is
    /// compared against a fixed threshold. The 2026-10-22 measurements found
    /// every pool tried bit-identical on Zen 3, Gracemont, Raptor Lake and
    /// Lunar Lake; this gate holds every CI runner to it at every pool size
    /// production can pick (2 to `HEAVY_THREADS_MAX`, whatever the runner's
    /// own count), at the pool this host uses, and with an explicit CPU
    /// affinity in both of the runtime's notations, built without the
    /// small-pool fallback, so the affinity path runs on every host, SMT or
    /// not.
    #[test]
    fn heavy_models_answer_bit_identically_at_every_pool() {
        use crate::onnx::{heavy_pool, thread_cpus, IntraPool, HEAVY_THREADS_MAX};
        ort_init();
        let vit = std::fs::read(model_path("liveness_vit.onnx")).expect("vit pad weights");
        let recognizer = std::fs::read(model_path("glintr100.onnx")).expect("recognizer weights");
        let frames = ["face_roi_300x260", "clipped_roi_521x463"]
            .map(crate::onnx::pad_vit_input_tests::fixture_frame);
        let chips = [chip(PINNED_EMBEDDING_INPUT_SEED), chip(1)];
        let outputs = |pool: &IntraPool| -> Vec<u32> {
            let mut pad = PadVit::load_with_pool(&vit, pool).expect("vit pad");
            let mut bits: Vec<u32> = frames
                .iter()
                .map(|(data, width, height, bbox)| {
                    let view = align::RgbView {
                        data,
                        width: *width,
                        height: *height,
                    };
                    pad.p_spoof(&view, bbox).expect("score").to_bits()
                })
                .collect();
            drop(pad);
            let mut embedder = Embedder::load_with_pool(&recognizer, pool).expect("embedder");
            for chip in &chips {
                bits.extend(embedder.embed(chip).expect("embed").map(f32::to_bits));
                bits.extend(
                    embedder
                        .embed_tta(chip)
                        .expect("embed tta")
                        .map(f32::to_bits),
                );
            }
            bits
        };
        let reference = outputs(&IntraPool::new(2, None));
        // ONNX Runtime's affinity ids count from 1; the first CPU this thread
        // may use, as an interval for one extra thread and a list for the
        // other.
        let first = thread_cpus().expect("this thread's CPU affinity")[0] + 1;
        let pinned = format!("{first}-{first};{first}");
        let pools = (3..=HEAVY_THREADS_MAX)
            .map(|threads| IntraPool::new(threads, None))
            .chain([IntraPool::new(3, Some(&pinned)), heavy_pool()]);
        for pool in pools {
            let got = outputs(&pool);
            let differing = got.iter().zip(&reference).filter(|(a, b)| a != b).count();
            assert_eq!(
                differing,
                0,
                "{differing} of {} output values differ between 2 threads and {pool:?}; \
                 a pool must not change what the models answer",
                reference.len()
            );
        }
    }

    #[test]
    fn vit_p_spoof_rejects_non_finite_and_bounds_valid_logits() {
        assert!(crate::onnx::vit_p_spoof(&[]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[0.0]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[0.0, 0.0, 0.0]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[f32::NAN, 0.0]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[0.0, f32::NAN]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[f32::NAN, f32::NAN]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[f32::INFINITY, 0.0]).is_err());
        assert!(crate::onnx::vit_p_spoof(&[0.0, f32::NEG_INFINITY]).is_err());

        let half = crate::onnx::vit_p_spoof(&[0.0, 0.0]).expect("equal logits");
        assert!((half - 0.5).abs() < 1e-6, "expected 0.5, got {half}");
        let real = crate::onnx::vit_p_spoof(&[1000.0, -1000.0]).expect("real extreme");
        assert_eq!(real, 0.0);
        let spoof = crate::onnx::vit_p_spoof(&[-1000.0, 1000.0]).expect("spoof extreme");
        assert_eq!(spoof, 1.0);
        let max_real = crate::onnx::vit_p_spoof(&[f32::MAX, -f32::MAX]).expect("max real");
        assert_eq!(max_real, 0.0);
        let max_spoof = crate::onnx::vit_p_spoof(&[-f32::MAX, f32::MAX]).expect("max spoof");
        assert_eq!(max_spoof, 1.0);
        let subnormal =
            crate::onnx::vit_p_spoof(&[f32::MIN_POSITIVE * 0.5, 0.0]).expect("subnormal logits");
        assert!(
            (subnormal - 0.5).abs() < 1e-6,
            "expected ~0.5, got {subnormal}"
        );
    }

    #[test]
    fn ir_p_fake_rejects_wrong_arity_non_finite_and_preserves_fake_index() {
        assert!(crate::onnx::ir_p_fake(&[]).is_err());
        assert!(crate::onnx::ir_p_fake(&[0.0]).is_err());
        assert!(crate::onnx::ir_p_fake(&[0.0, 0.0, 0.0]).is_err());
        assert!(crate::onnx::ir_p_fake(&[f32::NAN, 0.0]).is_err());
        assert!(crate::onnx::ir_p_fake(&[0.0, f32::NAN]).is_err());
        assert!(crate::onnx::ir_p_fake(&[f32::NAN, f32::NAN]).is_err());
        assert!(crate::onnx::ir_p_fake(&[f32::INFINITY, 0.0]).is_err());
        assert!(crate::onnx::ir_p_fake(&[0.0, f32::INFINITY]).is_err());
        assert!(crate::onnx::ir_p_fake(&[f32::NEG_INFINITY, 0.0]).is_err());
        assert!(crate::onnx::ir_p_fake(&[0.0, f32::NEG_INFINITY]).is_err());

        let half = crate::onnx::ir_p_fake(&[0.0, 0.0]).expect("equal logits");
        assert!((half - 0.5).abs() < 1e-6, "expected 0.5, got {half}");
        // Class index 0 = P(fake), opposite of ViT's index 1.
        let fake = crate::onnx::ir_p_fake(&[1000.0, -1000.0]).expect("fake extreme");
        assert_eq!(fake, 1.0);
        let real = crate::onnx::ir_p_fake(&[-1000.0, 1000.0]).expect("real extreme");
        assert_eq!(real, 0.0);
        let max_fake = crate::onnx::ir_p_fake(&[f32::MAX, -f32::MAX]).expect("max fake");
        assert_eq!(max_fake, 1.0);
        let max_real = crate::onnx::ir_p_fake(&[-f32::MAX, f32::MAX]).expect("max real");
        assert_eq!(max_real, 0.0);
        let subnormal =
            crate::onnx::ir_p_fake(&[f32::MIN_POSITIVE * 0.5, 0.0]).expect("subnormal logits");
        assert!(
            (subnormal - 0.5).abs() < 1e-6,
            "expected ~0.5, got {subnormal}"
        );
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

    fn pb_varint_field(field: u32, val: u64, out: &mut Vec<u8>) {
        pb_varint(u64::from(field) << 3, out);
        pb_varint(val, out);
    }

    fn pb_bytes_field(field: u32, payload: &[u8], out: &mut Vec<u8>) {
        pb_varint((u64::from(field) << 3) | 2, out);
        pb_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    /// Minimal valid ONNX `ModelProto` taking `[1, 3, 224, 224]` `f32` and
    /// emitting constant `[1, logits.len()]` `f32` via an `Identity` node over
    /// an inline initializer (mutation guard for `PadVit::verify_prepacked_output`).
    fn synthetic_constant_vit_onnx(logits: &[f32]) -> Vec<u8> {
        let value_info = |name: &str, dims: &[u64]| -> Vec<u8> {
            let mut shape = Vec::new();
            for &d in dims {
                let mut dim = Vec::new();
                pb_varint_field(1, d, &mut dim);
                pb_bytes_field(1, &dim, &mut shape);
            }
            let mut tensor_type = Vec::new();
            pb_varint_field(1, 1, &mut tensor_type); // FLOAT = 1
            pb_bytes_field(2, &shape, &mut tensor_type);
            let mut type_proto = Vec::new();
            pb_bytes_field(1, &tensor_type, &mut type_proto);
            let mut vi = Vec::new();
            pb_bytes_field(1, name.as_bytes(), &mut vi);
            pb_bytes_field(2, &type_proto, &mut vi);
            vi
        };

        let mut raw_data = Vec::with_capacity(logits.len() * 4);
        for &v in logits {
            raw_data.extend_from_slice(&v.to_le_bytes());
        }
        let mut init = Vec::new();
        pb_varint_field(1, 1, &mut init);
        pb_varint_field(1, logits.len() as u64, &mut init);
        pb_varint_field(2, 1, &mut init); // FLOAT = 1
        pb_bytes_field(8, b"c", &mut init);
        pb_bytes_field(9, &raw_data, &mut init);

        let mut node = Vec::new();
        pb_bytes_field(1, b"c", &mut node);
        pb_bytes_field(2, b"y", &mut node);
        pb_bytes_field(4, b"Identity", &mut node);

        let mut graph = Vec::new();
        pb_bytes_field(1, &node, &mut graph);
        pb_bytes_field(2, b"synthetic_vit_probe", &mut graph);
        pb_bytes_field(5, &init, &mut graph);
        pb_bytes_field(11, &value_info("x", &[1, 3, 224, 224]), &mut graph);
        pb_bytes_field(12, &value_info("y", &[1, logits.len() as u64]), &mut graph);

        let mut opset = Vec::new();
        pb_bytes_field(1, b"", &mut opset);
        pb_varint_field(2, 13, &mut opset);

        let mut model = Vec::new();
        pb_varint_field(1, 7, &mut model); // ir_version = 7
        pb_bytes_field(7, &graph, &mut model);
        pb_bytes_field(8, &opset, &mut model);
        model
    }

    #[test]
    fn pad_vit_verify_prepacked_output_accepts_finite_and_rejects_corrupt_logits() {
        ort_init();
        let dir = tempfile::tempdir().expect("tempdir");

        let ok_path = dir.path().join("ok.onnx");
        std::fs::write(&ok_path, synthetic_constant_vit_onnx(&[0.0, 0.0])).expect("write ok");
        let mut ok_vit = PadVit::load_from_prepacked_file(&ok_path).expect("load healthy fixture");
        ok_vit
            .verify_prepacked_output()
            .expect("finite 2-logit prepacked fixture must pass self-test");

        for (label, bad_logits, expected_substr) in [
            ("nan", &[f32::NAN, 0.0][..], "non-finite"),
            ("inf", &[0.0, f32::INFINITY][..], "non-finite"),
            ("short", &[0.0][..], "expected 2 output logits"),
            ("extra", &[0.0, 0.0, 0.0][..], "expected 2 output logits"),
        ] {
            let bad_path = dir.path().join(format!("bad_{label}.onnx"));
            std::fs::write(&bad_path, synthetic_constant_vit_onnx(bad_logits)).expect("write bad");
            let mut bad_vit =
                PadVit::load_from_prepacked_file(&bad_path).expect("load corrupt fixture");
            let err = bad_vit
                .verify_prepacked_output()
                .expect_err("corrupt prepacked fixture must fail self-test");
            let msg = err.to_string();
            assert!(
                msg.contains("ViT PAD prepacked self-test failed") && msg.contains(expected_substr),
                "case {label}: unexpected error: {msg}"
            );
        }
    }

    #[test]
    fn ort_runtime_identity_returns_non_empty_version_and_build_info() {
        ort_init();
        let (version, build_info) = ort_runtime_identity().expect("ort runtime identity");
        assert!(!version.is_empty(), "version must be non-empty");
        assert!(!build_info.is_empty(), "build_info must be non-empty");
        assert_eq!(
            ort_runtime_identity().expect("cached identity"),
            (version, build_info)
        );
    }

    #[test]
    fn prepacked_export_rejects_path_traversal_external_data_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_model = dir.path().join("model.onnx");
        for bad in ["", ".", "..", "../escape.data", "sub/model.data", "a\0b"] {
            assert!(
                Embedder::export_prepacked_model(&[], &out_model, bad).is_err(),
                "Embedder must reject invalid ext_data_filename {bad:?}"
            );
            assert!(
                PadVit::export_prepacked_model(&[], &out_model, bad).is_err(),
                "PadVit must reject invalid ext_data_filename {bad:?}"
            );
        }
    }

    /// Return `true` when `ort_version` is a release at or above `1.32.0`
    /// (matching ADR-0047's `MatMulNBits` prepack floor in `irlume-daemon`).
    fn ort_version_at_least_1_32(ort_version: &str) -> bool {
        let trimmed = ort_version.trim();
        let before_build = trimmed.split_once('+').map_or(trimmed, |(b, _)| b);
        let (core, has_pre) = match before_build.split_once('-') {
            Some((c, _)) => (c, true),
            None => (before_build, false),
        };
        let mut parts = core.split('.');
        let (Some(maj), Some(min)) = (parts.next(), parts.next()) else {
            return false;
        };
        let patch_str = parts.next();
        if parts.next().is_some() {
            return false;
        }
        let (Ok(maj), Ok(min)) = (maj.parse::<u32>(), min.parse::<u32>()) else {
            return false;
        };
        let patch = match patch_str {
            Some(p) => match p.parse::<u32>() {
                Ok(v) => v,
                Err(_) => return false,
            },
            None => 0,
        };
        if (maj, min) > (1, 32) {
            return true;
        }
        if (maj, min) < (1, 32) {
            return false;
        }
        patch > 0 || !has_pre
    }

    #[test]
    fn prepacked_heavy_models_match_memory_load_bit_for_bit() {
        ort_init();
        let rec_path = model_path("glintr100.onnx");
        let vit_path = model_path("liveness_vit.onnx");
        if !std::path::Path::new(&rec_path).is_file() || !std::path::Path::new(&vit_path).is_file()
        {
            return;
        }

        let dir = tempfile::tempdir().expect("tempdir");

        let rec_bytes = std::fs::read(&rec_path).expect("recognizer weights");
        let rec_out = dir.path().join("recognizer.onnx");
        Embedder::export_prepacked_model(&rec_bytes, &rec_out, "recognizer.onnx.data")
            .expect("export prepacked recognizer");
        let mut mem_emb = Embedder::load_from_memory(&rec_bytes).expect("memory recognizer");
        let mut pre_emb =
            Embedder::load_from_prepacked_file(&rec_out).expect("prepacked recognizer");
        for seed in [PINNED_EMBEDDING_INPUT_SEED, 1] {
            let input = chip(seed);
            let mem_e = mem_emb.embed(&input).expect("mem embed");
            let pre_e = pre_emb.embed(&input).expect("pre embed");
            assert_eq!(
                mem_e.map(f32::to_bits),
                pre_e.map(f32::to_bits),
                "prepacked Embedder::embed must be bit-identical to memory load"
            );
            let mem_tta = mem_emb.embed_tta(&input).expect("mem embed_tta");
            let pre_tta = pre_emb.embed_tta(&input).expect("pre embed_tta");
            assert_eq!(
                mem_tta.map(f32::to_bits),
                pre_tta.map(f32::to_bits),
                "prepacked Embedder::embed_tta must be bit-identical to memory load"
            );
        }
        drop(mem_emb);
        drop(pre_emb);

        let vit_bytes = std::fs::read(&vit_path).expect("vit weights");
        let mut mem_vit = PadVit::load_from_memory(&vit_bytes).expect("memory vit");
        let (ort_ver, _) = ort_runtime_identity().expect("ort runtime identity");
        if ort_version_at_least_1_32(ort_ver) {
            let vit_out = dir.path().join("vit.onnx");
            PadVit::export_prepacked_model(&vit_bytes, &vit_out, "vit.onnx.data")
                .expect("export prepacked vit");
            let mut pre_vit = PadVit::load_from_prepacked_file(&vit_out).expect("prepacked vit");
            pre_vit
                .verify_prepacked_output()
                .expect("prepacked real vit self-test");
            for name in ["face_roi_300x260", "clipped_roi_521x463"] {
                let (data, width, height, bbox) =
                    crate::onnx::pad_vit_input_tests::fixture_frame(name);
                let view = align::RgbView {
                    data: &data,
                    width,
                    height,
                };
                let mem_s = mem_vit.p_spoof(&view, &bbox).expect("mem vit p_spoof");
                let pre_s = pre_vit.p_spoof(&view, &bbox).expect("pre vit p_spoof");
                assert_eq!(
                    mem_s.to_bits(),
                    pre_s.to_bits(),
                    "prepacked PadVit::p_spoof must be bit-identical to memory load for {name}"
                );
            }
        } else {
            // ADR-0047 amendment 2026-12-23: ORT < 1.32.0 falls back to
            // in-memory loading for MatMulNBits graphs (models-v2 ViT); verify
            // in-memory scoring stays valid on both fixture frames.
            for name in ["face_roi_300x260", "clipped_roi_521x463"] {
                let (data, width, height, bbox) =
                    crate::onnx::pad_vit_input_tests::fixture_frame(name);
                let view = align::RgbView {
                    data: &data,
                    width,
                    height,
                };
                let mem_s = mem_vit.p_spoof(&view, &bbox).expect("mem vit p_spoof");
                assert!(
                    mem_s.is_finite() && (0.0..=1.0).contains(&mem_s),
                    "in-memory PadVit::p_spoof produced invalid score {mem_s} for {name}"
                );
            }
        }
    }

    /// Deterministic pseudo-textured 112x112 chip (the embedder's input shape).
    fn chip(seed: usize) -> Vec<u8> {
        let n = (align::OUT_SIZE * align::OUT_SIZE) as usize * 3;
        (0..n)
            .map(|i| ((i * 37 + seed * 101 + 11) % 256) as u8)
            .collect()
    }

    /// Deterministic gradient frame of arbitrary size.
    fn gradient_frame(w: u32, h: u32) -> Vec<u8> {
        let mut data = vec![0u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) * 3) as usize;
                data[i] = (x * 255 / w.max(1)) as u8;
                data[i + 1] = (y * 255 / h.max(1)) as u8;
                data[i + 2] = ((x + y) % 256) as u8;
            }
        }
        data
    }

    fn l2(v: &[f32]) -> f32 {
        v.iter().map(|x| x * x).sum::<f32>().sqrt()
    }

    #[test]
    fn embed_is_512d_unit_norm_and_deterministic() {
        let mut e = embedder();
        let c = chip(1);
        let a = e.embed(&c).expect("embed");
        let b = e.embed(&c).expect("embed again");
        // Contract: 512-D (by type), L2-normalized, bitwise-stable inference.
        assert!((l2(&a) - 1.0).abs() < 1e-4, "norm {}", l2(&a));
        assert!(
            align::cosine(&a, &b) > 0.9999,
            "non-deterministic embedding"
        );
        // A different input must land somewhere else on the hypersphere.
        let other = e.embed(&chip(2)).expect("embed other");
        assert!(
            align::cosine(&a, &other) < 0.999,
            "distinct chips collapsed to one embedding: {}",
            align::cosine(&a, &other)
        );
    }

    #[test]
    fn embed_with_norm_returns_positive_quality_norm() {
        let mut e = embedder();
        let (emb, norm) = e.embed_with_norm(&chip(3)).expect("embed_with_norm");
        assert!(
            norm > 0.0,
            "pre-normalization norm must be positive: {norm}"
        );
        assert!((l2(&emb) - 1.0).abs() < 1e-4);
        // The returned embedding is the plain embed() of the same chip.
        let plain = e.embed(&chip(3)).expect("embed");
        assert!(align::cosine(&emb, &plain) > 0.9999);
    }

    #[test]
    fn embed_tta_is_normalized_deterministic_and_near_plain() {
        let mut e = embedder();
        let c = chip(4);
        let t1 = e.embed_tta(&c).expect("tta");
        let t2 = e.embed_tta(&c).expect("tta again");
        assert!((l2(&t1) - 1.0).abs() < 1e-4);
        assert!(align::cosine(&t1, &t2) > 0.9999);
        // The flip-average stays close to the un-augmented embedding (it is an
        // average containing it), but is not bit-identical.
        let plain = e.embed(&c).expect("embed");
        let cos = align::cosine(&t1, &plain);
        assert!(cos > 0.5, "tta drifted implausibly far: {cos}");
    }

    #[test]
    fn embed_tta_and_pair_batch_match_serial_calls_bit_for_bit() {
        let mut e = embedder();
        let rgb = chip(5);
        let ir = chip(6);
        let serial_a = e.embed(&rgb).expect("serial rgb");
        let serial_b = e.embed(&align::flip_h(&rgb)).expect("serial rgb flip");
        let serial_ir = e.embed(&ir).expect("serial ir");
        let expected_tta = onnx::tta_mean(&serial_a, &serial_b).expect("tta_mean");

        let batched_tta = e.embed_tta(&rgb).expect("batched tta");
        assert_eq!(batched_tta, expected_tta);

        let (pair_rgb, pair_ir) = e.embed_pair_with_rgb_tta(&rgb, &ir).expect("batched pair");
        assert_eq!(pair_rgb, expected_tta);
        assert_eq!(pair_ir, serial_ir);
    }

    #[test]
    fn embed_tta_and_pair_with_norms_match_legacy_bit_for_bit() {
        let mut e = embedder();
        let rgb = chip(5);
        let ir = chip(6);

        let legacy_tta = e.embed_tta(&rgb).expect("legacy embed_tta");
        let (tta_emb, tta_norm) = e.embed_tta_with_norm(&rgb).expect("embed_tta_with_norm");
        assert_eq!(
            tta_emb.map(f32::to_bits),
            legacy_tta.map(f32::to_bits),
            "embed_tta_with_norm embedding must match embed_tta bit-for-bit"
        );

        let (legacy_pair_rgb, legacy_pair_ir) = e
            .embed_pair_with_rgb_tta(&rgb, &ir)
            .expect("legacy embed_pair_with_rgb_tta");
        let (pair_rgb, pair_rgb_norm, pair_ir, pair_ir_norm) = e
            .embed_pair_with_rgb_tta_with_norms(&rgb, &ir)
            .expect("embed_pair_with_rgb_tta_with_norms");

        assert_eq!(
            pair_rgb.map(f32::to_bits),
            legacy_pair_rgb.map(f32::to_bits),
            "pair rgb embedding must match legacy bit-for-bit"
        );
        assert_eq!(
            pair_ir.map(f32::to_bits),
            legacy_pair_ir.map(f32::to_bits),
            "pair ir embedding must match legacy bit-for-bit"
        );

        let (_orig_emb, norm_orig) = e.embed_with_norm(&rgb).expect("embed_with_norm rgb");
        let (_flip_emb, norm_flip) = e
            .embed_with_norm(&align::flip_h(&rgb))
            .expect("embed_with_norm rgb flip");
        let (_ir_emb, norm_ir) = e.embed_with_norm(&ir).expect("embed_with_norm ir");
        let expected_rgb_norm = 0.5 * (norm_orig + norm_flip);

        assert!(
            tta_norm.is_finite() && tta_norm > 0.0,
            "tta_norm={tta_norm}"
        );
        assert!(
            pair_rgb_norm.is_finite() && pair_rgb_norm > 0.0,
            "pair_rgb_norm={pair_rgb_norm}"
        );
        assert!(
            pair_ir_norm.is_finite() && pair_ir_norm > 0.0,
            "pair_ir_norm={pair_ir_norm}"
        );
        assert!(
            (tta_norm - expected_rgb_norm).abs() <= 1e-5,
            "tta_norm={tta_norm} vs expected={expected_rgb_norm}"
        );
        assert!(
            (pair_rgb_norm - expected_rgb_norm).abs() <= 1e-5,
            "pair_rgb_norm={pair_rgb_norm} vs expected={expected_rgb_norm}"
        );
        assert!(
            (pair_ir_norm - norm_ir).abs() <= 1e-5,
            "pair_ir_norm={pair_ir_norm} vs norm_ir={norm_ir}"
        );
    }

    #[test]
    fn tta_mean_and_mean_norm_validate_boundaries_and_preserve_normal_parity() {
        // Opposite unit basis vectors cancel to zero and must fail rather than
        // returning an unnormalized zero vector.
        let mut a = [0.0f32; EMBED_DIM];
        a[0] = 1.0;
        let mut b = [0.0f32; EMBED_DIM];
        b[0] = -1.0;
        assert!(
            onnx::tta_mean(&a, &b).is_err(),
            "opposite unit vectors must be rejected by tta_mean"
        );

        // Near-cancellation below the 1e-12 norm threshold must also fail.
        let mut near_cancel = b;
        near_cancel[1] = 5e-13;
        assert!(
            onnx::tta_mean(&a, &near_cancel).is_err(),
            "near-cancelling vectors (norm <= 1e-12) must be rejected"
        );

        // Non-finite inputs must be rejected.
        let mut bad = a;
        bad[3] = f32::NAN;
        assert!(onnx::tta_mean(&bad, &a).is_err());

        // Large finite pre-norms (2e38 each) overflow `0.5 * (a + b)` to +inf,
        // while `mean_norm` stays finite and exact.
        let large = onnx::mean_norm(2e38, 2e38);
        assert!(
            large.is_finite(),
            "mean_norm(2e38, 2e38) must be finite, got {large}"
        );
        assert_eq!(large, 2e38);
        let max_pair = onnx::mean_norm(f32::MAX, f32::MAX);
        assert!(max_pair.is_finite());
        assert_eq!(max_pair, f32::MAX);

        // Normal-output bit-for-bit parity for both tta_mean and mean_norm.
        for (na, nb) in [(12.5f32, 14.25), (1.0, 2.0), (19.375, 21.625), (1e-6, 3e-6)] {
            assert_eq!(
                onnx::mean_norm(na, nb).to_bits(),
                (0.5 * (na + nb)).to_bits(),
                "normal mean_norm must match 0.5 * (a + b) bit-for-bit for ({na}, {nb})"
            );
        }

        let mut u = [0.0f32; EMBED_DIM];
        let mut v = [0.0f32; EMBED_DIM];
        for i in 0..EMBED_DIM {
            u[i] = ((i as f32 * 0.13).sin()) * 0.25 + 0.05;
            v[i] = ((i as f32 * 0.17).cos()) * 0.25 + 0.03;
        }
        let (u_norm, _) = onnx::embedding_and_norm(&u).expect("normalize u");
        let (v_norm, _) = onnx::embedding_and_norm(&v).expect("normalize v");
        let fused = onnx::tta_mean(&u_norm, &v_norm).expect("normal tta_mean");
        let mut legacy = [0.0f32; EMBED_DIM];
        for k in 0..EMBED_DIM {
            legacy[k] = u_norm[k] + v_norm[k];
        }
        let norm = legacy.iter().map(|x| x * x).sum::<f32>().sqrt();
        for x in &mut legacy {
            *x /= norm;
        }
        assert_eq!(
            fused.map(f32::to_bits),
            legacy.map(f32::to_bits),
            "normal tta_mean must preserve exact legacy rounding bit-for-bit"
        );
    }

    #[test]
    fn decode_batch_embeddings_with_norms_matches_single_decoder_bit_for_bit() {
        let make_raw = |rows: usize| -> Vec<f32> {
            (0..rows * EMBED_DIM)
                .map(|i| {
                    let row = (i / EMBED_DIM) as f32 + 1.0;
                    let col = (i % EMBED_DIM) as f32;
                    let sign = if i % 3 == 0 { -1.0 } else { 1.0 };
                    sign * (row * 0.125 + ((col * 17.0) % 29.0) * 0.03125)
                })
                .collect()
        };

        let raw2 = make_raw(2);
        let decoded2 = onnx::decode_batch_embeddings_with_norms::<2>(&raw2)
            .expect("exact 2-row output with norms");
        for (idx, (emb, norm)) in decoded2.iter().enumerate() {
            let (exp_emb, exp_norm) =
                onnx::embedding_and_norm(&raw2[idx * EMBED_DIM..(idx + 1) * EMBED_DIM])
                    .expect("single decoder row");
            assert_eq!(emb.map(f32::to_bits), exp_emb.map(f32::to_bits));
            assert_eq!(norm.to_bits(), exp_norm.to_bits());
        }

        let raw3 = make_raw(3);
        let decoded3 = onnx::decode_batch_embeddings_with_norms::<3>(&raw3)
            .expect("exact 3-row output with norms");
        for (idx, (emb, norm)) in decoded3.iter().enumerate() {
            let (exp_emb, exp_norm) =
                onnx::embedding_and_norm(&raw3[idx * EMBED_DIM..(idx + 1) * EMBED_DIM])
                    .expect("single decoder row");
            assert_eq!(emb.map(f32::to_bits), exp_emb.map(f32::to_bits));
            assert_eq!(norm.to_bits(), exp_norm.to_bits());
        }

        assert!(onnx::decode_batch_embeddings_with_norms::<2>(&raw2[..2 * EMBED_DIM - 1]).is_err());
        assert!(onnx::decode_batch_embeddings_with_norms::<2>(&raw3).is_err());
        assert!(onnx::decode_batch_embeddings_with_norms::<3>(&raw2).is_err());
        assert!(onnx::decode_batch_embeddings_with_norms::<2>(&[]).is_err());
    }

    #[test]
    fn decode_batch_embeddings_validates_exact_length_and_normalizes_each_row() {
        let mut raw = vec![0.0f32; 3 * EMBED_DIM];
        raw[0] = 3.0;
        raw[1] = 4.0;
        raw[EMBED_DIM + 2] = 5.0;
        raw[2 * EMBED_DIM + 3] = 2.0;
        let decoded = onnx::decode_batch_embeddings::<3>(&raw).expect("exact 3-row output");
        assert_eq!(
            decoded[0],
            onnx::embedding_and_norm(&raw[..EMBED_DIM])
                .expect("row 0")
                .0
        );
        assert_eq!(
            decoded[1],
            onnx::embedding_and_norm(&raw[EMBED_DIM..2 * EMBED_DIM])
                .expect("row 1")
                .0
        );
        assert_eq!(
            decoded[2],
            onnx::embedding_and_norm(&raw[2 * EMBED_DIM..])
                .expect("row 2")
                .0
        );
        assert!(onnx::decode_batch_embeddings::<3>(&raw[..3 * EMBED_DIM - 1]).is_err());
        assert!(onnx::decode_batch_embeddings::<2>(&raw).is_err());
    }

    #[test]
    fn embedding_and_norm_rejects_invalid_rows_and_handles_large_finite_vectors() {
        // Zero, NaN, and Inf rows must never decode as Ok.
        let zeros = vec![0.0f32; EMBED_DIM];
        assert!(onnx::embedding_and_norm(&zeros).is_err());

        let mut with_nan = vec![0.0f32; EMBED_DIM];
        with_nan[0] = 1.0;
        with_nan[17] = f32::NAN;
        assert!(onnx::embedding_and_norm(&with_nan).is_err());

        let mut with_pos_inf = vec![0.0f32; EMBED_DIM];
        with_pos_inf[0] = f32::INFINITY;
        assert!(onnx::embedding_and_norm(&with_pos_inf).is_err());

        let mut with_neg_inf = vec![0.0f32; EMBED_DIM];
        with_neg_inf[5] = f32::NEG_INFINITY;
        assert!(onnx::embedding_and_norm(&with_neg_inf).is_err());

        // A finite vector whose true L2 norm exceeds f32::MAX must also fail cleanly.
        let all_max = vec![f32::MAX; EMBED_DIM];
        assert!(onnx::embedding_and_norm(&all_max).is_err());

        // A large finite vector whose components square past f32::MAX must normalize
        // to the true unit axis rather than overflowing norm to inf and zeroing output.
        let mut large_axis = vec![0.0f32; EMBED_DIM];
        large_axis[0] = 1e20f32;
        let (emb, norm) =
            onnx::embedding_and_norm(&large_axis).expect("1e20 finite vector has finite true norm");
        assert!(norm.is_finite(), "expected finite norm, got {norm}");
        assert!(
            ((norm - 1e20f32) / 1e20f32).abs() < 1e-6,
            "expected norm ~1e20, got {norm}"
        );
        assert_eq!(emb[0], 1.0);
        assert!(emb[1..].iter().all(|&v| v == 0.0));

        let mut large_345 = vec![0.0f32; EMBED_DIM];
        large_345[0] = 3e20f32;
        large_345[1] = 4e20f32;
        let (emb345, norm345) =
            onnx::embedding_and_norm(&large_345).expect("3e20/4e20 finite vector");
        assert!(norm345.is_finite());
        assert!(((norm345 - 5e20f32) / 5e20f32).abs() < 1e-6);
        assert!((emb345[0] - 0.6).abs() < 1e-6, "emb345[0]={}", emb345[0]);
        assert!((emb345[1] - 0.8).abs() < 1e-6, "emb345[1]={}", emb345[1]);

        // A single bad row inside a batch must reject the entire batch.
        let mut good_row = vec![0.0f32; EMBED_DIM];
        good_row[0] = 3.0;
        good_row[1] = 4.0;
        for bad_row in [&zeros, &with_nan, &with_pos_inf] {
            let mut batch_bad_second = good_row.clone();
            batch_bad_second.extend_from_slice(bad_row);
            assert!(onnx::decode_batch_embeddings_with_norms::<2>(&batch_bad_second).is_err());

            let mut batch_bad_first = bad_row.clone();
            batch_bad_first.extend_from_slice(&good_row);
            assert!(onnx::decode_batch_embeddings_with_norms::<2>(&batch_bad_first).is_err());
        }

        // Normal rows keep exact f32 bitwise parity with direct f32 L2 normalization.
        let normal: Vec<f32> = (0..EMBED_DIM)
            .map(|i| {
                let sign = if i % 2 == 0 { 1.0 } else { -1.0 };
                sign * (0.25 + ((i * 13) % 31) as f32 * 0.03125)
            })
            .collect();
        let expected_norm = normal.iter().map(|x| x * x).sum::<f32>().sqrt();
        let mut expected_emb = [0.0f32; EMBED_DIM];
        for (dst, &src) in expected_emb.iter_mut().zip(&normal) {
            *dst = src / expected_norm;
        }
        let (got_emb, got_norm) = onnx::embedding_and_norm(&normal).expect("normal row");
        assert_eq!(got_norm.to_bits(), expected_norm.to_bits());
        assert_eq!(got_emb.map(f32::to_bits), expected_emb.map(f32::to_bits));
    }

    #[test]
    fn alignment_identity_selftest_passes_on_the_real_model() {
        let mut e = embedder();
        let (passed, detail) = selftest_alignment_identity(&mut e);
        assert!(passed, "{detail}");
    }

    #[test]
    fn detector_finds_no_face_in_synthetic_frames_and_is_deterministic() {
        let mut d = detector();
        let (w, h) = (640u32, 480u32);
        let grad = gradient_frame(w, h);
        let view = align::RgbView {
            data: &grad,
            width: w,
            height: h,
        };
        let dets = d.detect(&view).expect("detect");
        assert!(
            dets.is_empty(),
            "a faceless gradient must yield no detections, got {}",
            dets.len()
        );
        // Full pipeline determinism (letterbox -> session -> decode -> NMS).
        assert_eq!(d.detect(&view).expect("detect again").len(), 0);
        // Flat mid-grey behaves the same.
        let flat = vec![128u8; (w * h * 3) as usize];
        let view = align::RgbView {
            data: &flat,
            width: w,
            height: h,
        };
        assert!(d.detect(&view).expect("detect flat").is_empty());
    }

    #[test]
    fn yunet_dynamic_patch_matches_static_640x640_bit_for_bit() {
        ort_init();
        let raw_bytes =
            std::fs::read(model_path("face_detection_yunet_2023mar.onnx")).expect("yunet weights");
        let patched_bytes =
            crate::onnx_patch::onnx_dynamic_yunet_shapes(&raw_bytes).expect("yunet dynamic patch");
        let mut static_session = onnx::build_small_session_for_test(&raw_bytes).expect("static");
        let mut dynamic_session =
            onnx::build_small_session_for_test(&patched_bytes).expect("dynamic");

        let (w, h) = (640u32, 480u32);
        let grad = gradient_frame(w, h);
        let grey: Vec<u8> = (0..(w * h) as usize)
            .map(|i| ((i * 29 + 17) % 256) as u8)
            .collect();
        let (fixture_rgb, fw, fh, _) =
            crate::onnx::pad_vit_input_tests::fixture_frame("face_roi_300x260");

        let views = [
            align::FrameView::Rgb(align::RgbView {
                data: &grad,
                width: w,
                height: h,
            }),
            align::FrameView::Grey(align::Grey8View {
                data: &grey,
                width: w,
                height: h,
            }),
            align::FrameView::Rgb(align::RgbView {
                data: &fixture_rgb,
                width: fw,
                height: fh,
            }),
        ];
        let n = crate::detect::INPUT_SIZE;
        let mut scratch = vec![0.0f32; 3 * n * n];
        for (idx, view) in views.iter().enumerate() {
            scratch.fill(0.0);
            let scale = crate::detect::letterbox_scale(view.width(), view.height());
            onnx::letterbox_bgr_into_for_test(view, scale, n, &mut scratch);
            let static_outs =
                onnx::run_raw_yunet_for_test(&mut static_session, &scratch, n, n).expect("static");
            let dynamic_outs = onnx::run_raw_yunet_for_test(&mut dynamic_session, &scratch, n, n)
                .expect("dynamic");
            assert_eq!(
                static_outs.len(),
                12,
                "frame {idx}: expected 12 YuNet output tensors"
            );
            assert_eq!(static_outs.len(), dynamic_outs.len());
            for (t_idx, ((s_shape, s_vals), (d_shape, d_vals))) in
                static_outs.iter().zip(dynamic_outs.iter()).enumerate()
            {
                assert_eq!(
                    s_shape, d_shape,
                    "frame {idx} tensor {t_idx}: shape mismatch"
                );
                assert_eq!(
                    s_vals.len(),
                    d_vals.len(),
                    "frame {idx} tensor {t_idx}: length mismatch"
                );
                let differing = s_vals
                    .iter()
                    .zip(d_vals.iter())
                    .filter(|(a, b)| a.to_bits() != b.to_bits())
                    .count();
                assert_eq!(
                    differing, 0,
                    "frame {idx} tensor {t_idx}: {differing} output floats differed from static 640x640"
                );
            }
        }
    }

    #[test]
    fn detector_dynamic_roi_runs_cleanly_at_square_and_nonsquare_sizes() {
        let mut d = detector();
        assert!(
            d.dynamic_shapes(),
            "shipped YuNet must load with dynamic spatial shapes enabled"
        );
        let (w, h) = (640u32, 480u32);
        let grad = gradient_frame(w, h);
        let grey: Vec<u8> = (0..(w * h) as usize)
            .map(|i| ((i * 19 + 5) % 256) as u8)
            .collect();
        let rgb_view = align::RgbView {
            data: &grad,
            width: w,
            height: h,
        };
        let grey_view = align::FrameView::Grey(align::Grey8View {
            data: &grey,
            width: w,
            height: h,
        });

        for roi in [
            // 320x320 (400x400 downscaled to 320x320)
            crate::detect::RoiRect {
                x: 120,
                y: 40,
                width: 400,
                height: 400,
            },
            // 256x256 (scale 1.0)
            crate::detect::RoiRect {
                x: 100,
                y: 80,
                width: 256,
                height: 256,
            },
            // Non-square 320x256
            crate::detect::RoiRect {
                x: 80,
                y: 60,
                width: 480,
                height: 360,
            },
            // Non-square portrait 224x320
            crate::detect::RoiRect {
                x: 190,
                y: 30,
                width: 260,
                height: 420,
            },
            // Tiny ROI -> 64x64
            crate::detect::RoiRect {
                x: 50,
                y: 50,
                width: 40,
                height: 40,
            },
            // Out-of-bounds ROI falls back cleanly to full-frame without error.
            crate::detect::RoiRect {
                x: 500,
                y: 400,
                width: 300,
                height: 300,
            },
        ] {
            let rgb_dets = d.detect_roi(&rgb_view, roi).expect("rgb roi detect");
            assert!(rgb_dets.iter().all(detection_is_finite));
            let grey_dets = d.detect_any_roi(&grey_view, roi).expect("grey roi detect");
            assert!(grey_dets.iter().all(detection_is_finite));
        }

        // Translation-invariance check at scale == 1.0 (256x256): raw head
        // outputs for a standalone 256x256 patch equal those of the same patch
        // embedded at (120, 80) in a 640x480 frame, proving ROI crop slicing
        // and non-zero offset back-mapping preserve exact coordinates.
        let patch_w = 256u32;
        let patch_h = 256u32;
        let patch = gradient_frame(patch_w, patch_h);
        let mut embedded = vec![0u8; (w * h * 3) as usize];
        let off_x = 120u32;
        let off_y = 80u32;
        for y in 0..patch_h {
            let src_start = (y * patch_w * 3) as usize;
            let dst_start = (((off_y + y) * w + off_x) * 3) as usize;
            embedded[dst_start..dst_start + (patch_w * 3) as usize]
                .copy_from_slice(&patch[src_start..src_start + (patch_w * 3) as usize]);
        }
        let standalone_view = align::FrameView::Rgb(align::RgbView {
            data: &patch,
            width: patch_w,
            height: patch_h,
        });
        let embedded_view = align::FrameView::Rgb(align::RgbView {
            data: &embedded,
            width: w,
            height: h,
        });
        let mut buf_a = vec![0.0f32; 3 * 256 * 256];
        let mut buf_b = vec![0.0f32; 3 * 256 * 256];
        onnx::letterbox_bgr_rect_into_for_test(
            &standalone_view,
            crate::detect::RoiRect {
                x: 0,
                y: 0,
                width: patch_w,
                height: patch_h,
            },
            1.0,
            256,
            256,
            &mut buf_a,
        );
        onnx::letterbox_bgr_rect_into_for_test(
            &embedded_view,
            crate::detect::RoiRect {
                x: off_x,
                y: off_y,
                width: patch_w,
                height: patch_h,
            },
            1.0,
            256,
            256,
            &mut buf_b,
        );
        assert_eq!(
            buf_a, buf_b,
            "embedded ROI tensor must match standalone patch bit-for-bit"
        );

        // Run the real dynamic-patched ORT session on both 256x256 inputs and
        // confirm all 12 output tensors match bit-for-bit with exact stride
        // cell counts (1024, 256, 64 for 256x256).
        let raw_bytes =
            std::fs::read(model_path("face_detection_yunet_2023mar.onnx")).expect("yunet weights");
        let patched_bytes =
            crate::onnx_patch::onnx_dynamic_yunet_shapes(&raw_bytes).expect("yunet dynamic patch");
        let mut dyn_session =
            onnx::build_small_session_for_test(&patched_bytes).expect("dynamic session");
        let outs_a = onnx::run_raw_yunet_for_test(&mut dyn_session, &buf_a, 256, 256)
            .expect("standalone 256x256 run");
        let outs_b = onnx::run_raw_yunet_for_test(&mut dyn_session, &buf_b, 256, 256)
            .expect("embedded 256x256 run");
        assert_eq!(outs_a.len(), 12);
        assert_eq!(outs_a, outs_b);
        let cell_counts: Vec<i64> = outs_a.iter().map(|(shape, _)| shape[1]).collect();
        for expected_cells in [1024i64, 256, 64] {
            assert_eq!(
                cell_counts.iter().filter(|&&c| c == expected_cells).count(),
                4,
                "expected 4 heads (cls/obj/bbox/kps) with {expected_cells} cells at 256x256"
            );
        }

        // Dynamic 64x64 load-time probe must pass on patched YuNet and fail
        // cleanly on an unmodified static-shape YuNet session (forcing fallback).
        assert!(
            onnx::probe_dynamic_yunet_for_test(&mut dyn_session).is_ok(),
            "patched YuNet must pass 64x64 dynamic probe"
        );
        let mut static_raw_session =
            onnx::build_small_session_for_test(&raw_bytes).expect("static raw session");
        assert!(
            onnx::probe_dynamic_yunet_for_test(&mut static_raw_session).is_err(),
            "unmodified static 640x640 YuNet must fail 64x64 dynamic probe"
        );

        // Static-fallback Detector (`dynamic_shapes == false`) transparently
        // falls back to full-frame 640x640 on detect_roi / detect_any_roi.
        let mut static_det =
            onnx::load_static_detector_for_test(&raw_bytes).expect("static fallback detector");
        assert!(!static_det.dynamic_shapes());
        let static_roi_dets = static_det
            .detect_roi(
                &rgb_view,
                crate::detect::RoiRect {
                    x: 100,
                    y: 80,
                    width: 256,
                    height: 256,
                },
            )
            .expect("static detector detect_roi fallback");
        assert!(static_roi_dets.is_empty());
    }

    #[test]
    fn facemesh_emits_full_point_set_in_crop_space() {
        let mut m = facemesh();
        let (w, h) = (256u32, 256u32);
        let frame = gradient_frame(w, h);
        let view = align::RgbView {
            data: &frame,
            width: w,
            height: h,
        };
        let bbox = [64.0, 64.0, 192.0, 192.0];
        let lm = m.landmarks(&view, &bbox, 0.25).expect("landmarks");
        // Either mesh generation is acceptable; both carry the private eye-ring
        // indices used to derive alignment points for BlazeFace rescue boxes.
        assert!(
            lm.len() == MESH_N || lm.len() == MESH_N_IRIS,
            "unexpected landmark count {}",
            lm.len()
        );
        // Points come back mapped to the frame-space crop: finite, and within
        // the expanded crop square plus slack (the model may overshoot a bit on
        // a faceless input, but not by orders of magnitude).
        for &(x, y) in &lm {
            assert!(x.is_finite() && y.is_finite());
            assert!((-256.0..512.0).contains(&x), "x out of range: {x}");
            assert!((-256.0..512.0).contains(&y), "y out of range: {y}");
        }
        // Determinism: same crop, same points.
        let again = m.landmarks(&view, &bbox, 0.25).expect("landmarks again");
        assert_eq!(lm, again);
        // Headroom over the collapse gate's 2px central-span floor: even on a
        // faceless gradient the real mesh spreads its central 80% far above
        // it, so the validity bound cannot cost a genuine capture.
        let mut xs: Vec<f32> = lm.iter().map(|&(x, _)| x).collect();
        xs.sort_by(f32::total_cmp);
        let span = xs[xs.len() - 1 - xs.len() / 10] - xs[xs.len() / 10];
        assert!(span > 20.0, "central x-span {span} too close to the floor");
    }

    #[test]
    fn facemesh_refuses_garbage_detector_boxes_through_the_real_model() {
        // The pure gates have their own unit tests; this pins the BOX-gate
        // WIRING, so a refactor that drops that call from `landmarks()`
        // fails here even though the gate functions still pass alone. (The
        // OUTPUT gate's wiring is not pinned by a model test: the real mesh
        // never emits implausible output. It is structural instead: the
        // check lives inside `map_checked_mesh_output`, the only mapping
        // implementation, so skipping it means reimplementing the mapping.)
        let mut m = facemesh();
        let (w, h) = (256u32, 256u32);
        let frame = gradient_frame(w, h);
        let view = align::RgbView {
            data: &frame,
            width: w,
            height: h,
        };
        for bbox in [
            [f32::NAN; 4],
            [128.0, 128.0, 128.0, 128.0],
            [-900.0, -900.0, -700.0, -700.0],
        ] {
            let e = m
                .landmarks(&view, &bbox, 0.25)
                .expect_err("garbage box must be refused");
            assert!(
                e.to_string().contains("mesh refused detector box"),
                "wrong refusal for {bbox:?}: {e}"
            );
        }
    }

    #[test]
    fn facemesh_huge_margin_crop_does_not_overflow_the_sampler() {
        // #1452: a finite margin this large puts samples past i32::MAX, where
        // the sampler's `x0 + 1` overflowed (a debug-build panic).
        let mut m = facemesh();
        let (w, h) = (320u32, 240u32);
        let frame = gradient_frame(w, h);
        let view = align::RgbView {
            data: &frame,
            width: w,
            height: h,
        };
        let e = m
            .landmarks(&view, &[80.0, 40.0, 240.0, 200.0], 100_000_000.0)
            .expect_err("a crop the frame barely occupies must be refused");
        assert!(
            e.to_string()
                .contains("mesh output refused: sampled crop exceeds the sampler's range"),
            "wrong refusal: {e}"
        );
    }

    #[test]
    fn blaze_rescue_is_deterministic_and_unconfident_on_synthetic_frames() {
        let mut b = blaze();
        let (w, h) = (640u32, 400u32);
        let frame = gradient_frame(w, h);
        let view = align::RgbView {
            data: &frame,
            width: w,
            height: h,
        };
        let r1 = b.detect_top(&view).expect("blaze");
        let r2 = b.detect_top(&view).expect("blaze again");
        // Determinism of the full decode (letterbox, sigmoid, anchor mapping).
        match (&r1, &r2) {
            (None, None) => {}
            (Some((bb1, s1)), Some((bb2, s2))) => {
                assert_eq!(bb1, bb2);
                assert_eq!(s1, s2);
            }
            _ => panic!("blaze non-deterministic on identical input"),
        }
        // A faceless gradient must not produce a confident face.
        assert!(
            r1.is_none(),
            "blaze hallucinated a face on a gradient: {r1:?}"
        );
        // Flat grey likewise.
        let flat = vec![127u8; (w * h * 3) as usize];
        let view = align::RgbView {
            data: &flat,
            width: w,
            height: h,
        };
        assert!(b.detect_top(&view).expect("blaze flat").is_none());
    }

    /// The recognizer's output for one fixed input, pinned so a runtime bump
    /// cannot move it silently (#407).
    ///
    /// Every bump of `ort` or of the system libonnxruntime raises the same
    /// question: did the embedding move? If it moves, stored templates stop
    /// matching and face login breaks for everyone. #400 sat held across two
    /// sessions on exactly that question with nothing in CI able to answer it.
    ///
    /// This is NOT a model-identity check. `verify_models` hashes the
    /// recognizer at startup: under `IRLUME_MODELS_STRICT=1` an unmanifested
    /// digest refuses the start, and without it the mismatch warns and carries
    /// on. Either way that digest becomes the `embed:<sha256>` space tag
    /// `recognizer_space_matches` filters stored scans by, so substituted
    /// weights cannot be matched against templates from the old ones. What has
    /// no check is the same weights producing different numbers because the
    /// code around them changed.
    ///
    /// What it does NOT cover is the runtime it runs against. The required
    /// lanes download the version hardcoded in ci.yml's required-lane setup,
    /// while Nix, Fedora,
    /// Debian and the PPA each pin their own copy and Arch takes the rolling
    /// system package. Nothing makes those agree (#411), so a packaging lane
    /// moving to a newer runtime does not turn this test red. It also runs on
    /// hosted runners only: `hardware-checks.yml` selects two named test sets
    /// rather than the workspace, and the nightly hardware suite runs on the
    /// default branch, so no self-hosted machine executes this on a PR.
    ///
    /// The input is generated from source, so there is no fixture to be
    /// missing. The reference below was produced through this exact call,
    /// `Embedder::embed`, and each literal is the shortest decimal that recovers
    /// the produced f32 exactly (checked: 0 of 512 bit patterns differ after a
    /// parse round trip).
    ///
    /// To regenerate after a DELIBERATE model change: embed `chip(407)` through
    /// `Embedder::load_from_file(models/glintr100.onnx)` and print each value
    /// with `{x}`, which is the shortest form that round-trips. Regenerating it to make a red build green is the one thing
    /// this test exists to stop; a moved embedding means every stored template
    /// needs rebuilding, which is a release decision, not a test fix.
    const PINNED_EMBEDDING_INPUT_SEED: usize = 407;

    #[rustfmt::skip]
    const PINNED_EMBEDDING: [f32; 512] = [
        0.029995121, 0.0014166719, 0.0020402235, 0.014254528,
        0.011926355, -0.036213387, 0.044169907, -0.024813965,
        0.022162063, 0.046369597, 0.024424369, -0.016525274,
        0.03849447, -0.096233934, 0.07937545, 0.067336634,
        -0.053351287, -0.0043647788, 0.0051694303, 0.020206273,
        -0.015928295, 0.037002437, 0.05370502, -0.020274255,
        0.04762521, -0.040475655, 0.0040398226, -0.03137684,
        0.07121896, -0.047310084, 0.036222853, 0.04307064,
        0.08602117, -0.09514317, 0.04309357, 0.032947503,
        0.0540207, -0.039501533, 0.015859777, 0.012577115,
        -0.04054659, 0.023756629, 0.005816215, 0.07307888,
        0.07079278, -0.016155552, -0.0227572, -0.017830571,
        0.03363676, 0.03196359, 0.04036348, -0.07874168,
        -0.089575864, -0.0028569822, -0.031764433, 0.047308303,
        -0.01766336, 0.062314928, 0.03508153, 0.03512136,
        0.06157159, 0.020451771, 0.03210424, 0.025157899,
        0.053755764, -0.00065568404, -0.014167831, -0.06953798,
        -0.064944424, 0.1122318, 0.0069501544, -0.08314379,
        0.06111449, 0.009454692, 0.069554135, 0.064254165,
        -0.004926724, -0.020213386, 0.018369516, 0.010499094,
        -0.04219804, 0.03278748, 0.037654955, 0.07099966,
        0.02731853, 0.0005481255, -0.010560577, 0.022787753,
        0.011686196, -0.038329825, 0.051674422, -0.016532348,
        -0.038124114, -0.041709226, 0.015981551, 0.053457506,
        -0.054123078, 0.08355059, 0.041692104, 0.034547962,
        0.06327536, -0.034453746, -0.0015290545, 0.070491,
        0.041506633, -0.048917074, -0.057771243, 0.014395404,
        -0.05335476, 0.031386796, 0.09405001, 0.05391051,
        0.03973691, 0.006925951, -0.019593082, -0.054839034,
        -0.03976173, 0.004442516, -0.08442578, -0.08004597,
        0.005890937, -0.06430008, -0.08777003, 0.030459959,
        0.0067805075, -0.037434995, -0.065670796, 0.044200324,
        0.07962629, -0.0412307, -0.048132613, -0.03468675,
        0.0089764735, 0.032313943, 0.030249655, -0.033929303,
        -0.04291338, 0.035822757, -0.062125344, 0.010396728,
        -0.005591359, 0.020371215, -0.01146664, -0.01985034,
        0.019709282, -0.12048209, -0.0008376113, -0.058092177,
        -0.06732625, 0.037971944, 0.020402422, -0.094012305,
        -0.113028206, -0.07724785, 0.016864931, 0.0023048394,
        0.008175025, -0.02658455, -0.019402573, -0.05312908,
        -0.0003552251, 0.05567776, -0.041984074, 0.0105409445,
        0.046553608, -0.021151334, 0.012289747, 0.00043715193,
        0.008469857, -0.0073228455, 0.033006452, -0.116647504,
        0.039269354, 0.0071769874, -0.027033756, -0.038385548,
        0.008482665, -0.0743461, -0.046226416, -0.005535116,
        0.03913644, 0.07788077, -0.0014398039, -0.019475762,
        -0.029636044, -0.015861718, -0.018677903, -0.09848652,
        -0.035407297, -0.056273505, 0.029353442, -0.007670897,
        0.047211703, 0.07537073, 0.010195655, -0.09893418,
        -0.023627436, 0.05362179, -0.022168322, 0.04821656,
        0.006940184, -0.018224979, 0.0016539426, 0.0374971,
        -0.05726897, -0.055189807, -0.028260823, -0.05005094,
        0.001970012, -0.0023274536, 0.0052474593, 0.033491407,
        0.0007445749, 0.062082205, 0.01302158, -0.03595406,
        0.029813975, 0.021377258, -0.0030084536, -0.035755917,
        0.04651066, -0.0072153993, -0.038368367, -0.08486164,
        -0.03418869, -0.025674729, 0.03019814, -0.047547054,
        0.015668098, -0.039265838, 0.03839465, -0.006413219,
        -0.014875994, 0.026912363, 0.06524671, 0.022029433,
        -0.0042617815, -0.065602005, 0.06438596, 0.04757148,
        0.017477661, 0.04821321, 0.015742544, 0.003198886,
        -0.004948055, 0.023277516, -0.07057149, 0.06614567,
        0.0033475268, 0.059136167, 0.02861264, 0.04750015,
        0.015854942, 0.06569421, 0.054818235, -0.015289793,
        0.0065297233, 0.06097916, 0.039001312, -0.05915306,
        0.004535168, 0.012569357, 0.036376618, -0.011379976,
        0.003721676, 0.019682031, -0.055980593, 0.008417797,
        0.00043694393, -0.003268377, 0.0077152885, -0.06693971,
        -0.057957508, -0.00045101187, -0.024090452, -0.036998995,
        0.005169454, 0.08990616, 0.03277955, 0.093449906,
        -0.020684492, 0.039875172, 0.06463166, 0.050216857,
        0.019143794, -0.036567573, -0.011057957, -0.0147665115,
        0.024982447, -0.009663402, 0.008762217, 0.02258722,
        0.051427953, 0.0060220268, 0.038549975, 0.055775724,
        -0.04096853, 0.06137033, 0.00022905042, -0.06756909,
        -0.048562214, -0.082015306, -0.04214249, 0.033497512,
        0.028546182, 0.06318826, 0.007077028, 0.018804356,
        0.027513072, -0.013862382, -0.0898142, -0.0047879545,
        0.0073032444, -0.06327748, -0.015553002, -0.064446084,
        0.014829904, -0.0378258, 0.028030988, -0.017138215,
        0.006445099, -0.022937652, -0.01595658, -0.0060417284,
        0.017101761, 0.033595897, -0.025956837, -0.055961803,
        0.036868222, -0.028057002, -0.04787499, -0.03572514,
        0.00660318, 0.051220655, -0.010776498, -0.0033353288,
        0.07171235, -0.0022088941, -0.00084178936, 0.008463577,
        -0.050021872, -0.0148207275, 0.009977487, 0.048792496,
        0.0021765467, 0.008420294, 0.018199082, -0.011468738,
        -0.09843892, 0.034041718, 0.031157123, 0.035626657,
        0.012101083, -0.012440692, 0.060084876, -0.0014965989,
        -0.06225861, -0.026717385, -0.049237784, 0.06923268,
        0.035126466, 0.01488954, -0.039162397, 0.018537981,
        -0.06956496, -0.03425779, 0.04573646, 0.07888888,
        0.07765283, 0.079706885, 0.032712985, -0.013319591,
        -0.004507918, 0.059254486, -0.0015158748, 0.024816018,
        -0.06885232, 0.021429347, 0.051219985, 0.046289153,
        -0.056514762, -0.03094389, -0.090222284, 0.06912247,
        0.015735686, -0.05678229, -0.06396115, -0.011889195,
        0.07139506, -0.058049534, -0.034142558, -0.00578488,
        0.031156639, -0.007880553, -0.017080659, -0.003923248,
        -0.047255382, 0.0013203785, 0.10919495, 0.02676319,
        -0.06627377, 0.01418484, -0.0141885, 0.042260516,
        -0.044351254, 0.03725843, -0.039528884, 0.011184534,
        0.031878468, 0.009580645, 0.066129826, 0.00635088,
        0.08513904, -0.05516454, -0.032080844, -0.0002681059,
        -0.013004969, -0.007917587, -0.018299233, -0.018449623,
        -0.040079936, -0.09550881, 0.00673156, -0.003017997,
        -0.036891825, -0.06264093, 0.015325745, 0.013034053,
        -0.0687447, 0.036927868, -0.068100065, 0.035950433,
        0.026464768, 0.0140524, -0.035220604, 0.044109594,
        0.04929371, -0.0032532164, -0.04743611, -0.0011073439,
        -0.048087783, -0.0018122109, -0.031735886, 0.081561014,
        -0.028926082, -0.008528965, -0.034322303, -0.02821908,
        0.0427432, 0.036655594, 0.052136, -0.048378058,
        -0.11095038, 0.058948766, 0.027479464, 0.0008392436,
        -0.010474043, -0.018060707, -0.022299528, 0.06362306,
        -0.07847769, -0.012682946, 0.019808872, 0.06342296,
        -0.08643963, -0.09386584, 0.045855936, 0.02614116,
        -0.046560317, -0.0016023838, 0.05482824, -0.0026462707,
        0.02828732, 0.094368316, 0.03333053, -0.0035935564,
        -0.005006819, -0.020800004, 0.015053923, 0.062174212,
        -0.005102557, -0.004403445, 0.06648165, 0.03559785,
        -0.0023784845, 0.07042685, -0.020621859, 0.012918192,
        0.0073931483, -0.076741114, 0.025736488, 0.013970392,
        -0.08476668, 0.008396308, 0.024548313, -0.05660866,
        0.008646235, -0.00008671607, 0.055388905, 0.03178783,
        0.021187669, 0.019238811, -0.054686036, -0.052129336,
        0.004563334, 0.028938062, -0.010730265, 0.038116764,
        -0.013360291, -0.088038795, -0.060998444, -0.052077238,
    ];

    /// How far the embedding may move before the gate fails, as `1 - cosine`.
    ///
    /// Measured on this repo's own recognizer rather than chosen: perturbing the
    /// pipeline in the ways two machines differ moved it by at most 1.5e-12
    /// (graph optimization Level3 against Level1, Level2 and off; intra-op
    /// thread counts 1, 2, 4 and 8 were bit-identical), while embedding a
    /// DIFFERENT input scored 2.7e-1. The floor sits six orders above the
    /// largest perturbation that could be produced and five below a change that
    /// would mean anything. In per-element terms it trips when the average
    /// element moves more than about 6e-5, which is six times the 1e-5
    /// element-wise band ONNX Runtime maintainers state as expected variation.
    ///
    /// It is deliberately NOT a sha256 of the output bytes. ONNX Runtime
    /// publishes no reproducibility guarantee, its MLAS layer picks a different
    /// GEMM kernel per CPUID, `GraphOptimizationLevel::Level3` enables layout
    /// optimization whose NCHWc block size depends on AVX-512 availability, and
    /// `load-dynamic` means the libonnxruntime under this crate is whatever the
    /// host installed. A byte gate would go red on a runner swap and teach
    /// everyone to ignore it.
    const PINNED_EMBEDDING_MAX_COSINE_DRIFT: f64 = 1e-6;

    #[test]
    fn the_recognizer_embedding_of_a_fixed_input_has_not_moved() {
        let mut e = embedder();
        let got = e
            .embed(&chip(PINNED_EMBEDDING_INPUT_SEED))
            .expect("embed the pinned chip");

        // Accumulated in f64 on purpose. `align::cosine` returns f32, whose
        // spacing near 1.0 is about 6e-8, so it cannot resolve a drift of 1e-6
        // from one of 1e-12 and the assertion would be reporting its own
        // precision rather than the model's.
        let dot: f64 = got
            .iter()
            .zip(PINNED_EMBEDDING.iter())
            .map(|(a, b)| f64::from(*a) * f64::from(*b))
            .sum();
        let norm = |v: &[f32]| -> f64 {
            v.iter()
                .map(|x| f64::from(*x) * f64::from(*x))
                .sum::<f64>()
                .sqrt()
        };
        let drift = 1.0 - dot / (norm(&got) * norm(&PINNED_EMBEDDING));

        // Spelled `drift <= limit` rather than `!(drift > limit)`: a zero
        // vector or a NaN anywhere makes `drift` NaN, NaN compares false to
        // everything, and only this direction turns that into a failure. The
        // negated form would pass on NaN, which is this guard's own permissive
        // default.
        assert!(
            drift <= PINNED_EMBEDDING_MAX_COSINE_DRIFT,
            "the recognizer's embedding moved: 1-cos = {drift:e} against a limit of \
             {PINNED_EMBEDDING_MAX_COSINE_DRIFT:e}. \
             Stored templates are matched against embeddings from this model, so a real \
             shift breaks face login for every enrolled user. Do not widen this limit to \
             make the build green; find what changed (ort version, libonnxruntime version, \
             session options) and decide whether enrollments must be rebuilt."
        );
    }
}

#[cfg(test)]
mod tflite_dependency_graph_tests {
    //! Guards the reviewed registry release that replaces the temporary
    //! tflite zip-9 Git pin (#1103). The application lockfile must retain
    //! the reviewed version, registry source and package checksums, without
    //! restoring an older ZIP dependency; the fuzz lockfile must not resolve
    //! irlume-vision, either tflite crate or zip (#1339). See
    //! docs/research/tflite-0.11.2-audit.md.

    use toml::Value;

    const ROOT_LOCK: &str = include_str!("../../../Cargo.lock");
    const FUZZ_LOCK: &str = include_str!("../../../fuzz/Cargo.lock");

    const TFLITE_VERSION: &str = "0.11.2";
    const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";
    const TFLITE_PACKAGES: [(&str, &str); 2] = [
        (
            "edgefirst-tflite",
            "ed0d4d671158bc464ce314e7776b4353128971944084caff4442490c7dccefe8",
        ),
        (
            "edgefirst-tflite-sys",
            "bdb6766e6c972f39299529f70eaea8233985d5c67a2dee11debea02426e60bad",
        ),
    ];

    /// Every zip advisory tracked on this path is closed at or before this
    /// version: RUSTSEC-2026-0367/0368/0369 and RUSTSEC-2026-0429 are
    /// patched in 9.0.0, and GHSA-m665-v7pm-7grj (Zip Cloaking, no RustSec
    /// id, tracked in #1103) in 9.0.5. cargo-deny with a current advisory
    /// database stays the authoritative audit; this floor keeps the
    /// resolved graph honest between audits.
    const ZIP_FLOOR: (u64, u64, u64) = (9, 0, 5);

    fn packages(lock: &str) -> Vec<toml::map::Map<String, Value>> {
        let parsed: toml::map::Map<String, Value> =
            lock.parse().expect("Cargo.lock must parse as TOML");
        parsed
            .get("package")
            .and_then(Value::as_array)
            .expect("Cargo.lock must carry a [[package]] array")
            .iter()
            .map(|entry| {
                entry
                    .as_table()
                    .expect("each [[package]] is a table")
                    .clone()
            })
            .collect()
    }

    fn version_of(entry: &toml::map::Map<String, Value>) -> &str {
        entry
            .get("version")
            .and_then(Value::as_str)
            .expect("version string")
    }

    fn source_of(entry: &toml::map::Map<String, Value>) -> Option<&str> {
        entry.get("source").and_then(Value::as_str)
    }

    fn version_tuple(version: &str) -> (u64, u64, u64) {
        // A lockfile version is plain `major.minor.patch` here; anything
        // else is a parsing bug worth failing on, not papering over.
        let mut parts = version.split('.');
        let major = parts.next().expect("major").parse().expect("numeric major");
        let minor = parts.next().expect("minor").parse().expect("numeric minor");
        let patch = parts.next().expect("patch").parse().expect("numeric patch");
        (major, minor, patch)
    }

    fn assert_zip_above_floor(lock: &str, label: &str) {
        let zips: Vec<_> = packages(lock)
            .into_iter()
            .filter(|entry| entry.get("name").and_then(Value::as_str) == Some("zip"))
            .collect();
        assert!(
            !zips.is_empty(),
            "{label}: no zip package in the lock; the tflite build dependency \
             that pulls it is gone, which this guard was not updated for"
        );
        for entry in zips {
            let version = version_of(&entry);
            assert!(
                version_tuple(version) >= ZIP_FLOOR,
                "{label}: zip {version} is below the advisory floor \
                 {ZIP_FLOOR:?}; review the resolved dependency graph \
                 (see docs/research/tflite-0.11.2-audit.md)"
            );
        }
    }

    fn assert_tflite_pinned(lock: &str, label: &str) {
        for (name, checksum) in TFLITE_PACKAGES {
            let matches: Vec<_> = packages(lock)
                .into_iter()
                .filter(|entry| entry.get("name").and_then(Value::as_str) == Some(name))
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "{label}: expected exactly one {name} entry"
            );
            let entry = &matches[0];
            assert_eq!(
                version_of(entry),
                TFLITE_VERSION,
                "{label}: {name} is not the reviewed release"
            );
            assert_eq!(
                source_of(entry),
                Some(CRATES_IO_SOURCE),
                "{label}: {name} does not resolve from the reviewed registry"
            );
            assert_eq!(
                entry.get("checksum").and_then(Value::as_str),
                Some(checksum),
                "{label}: {name} does not match the reviewed package checksum"
            );
        }
    }

    /// Packages the fuzz workspace must not resolve. It builds irlume-common,
    /// irlume-core and irlume-camera, and none of them depends on this crate
    /// (#1339), so fuzz/Cargo.lock holds neither the tflite pair nor the zip
    /// build dependency the pair pulls.
    const FUZZ_ABSENT: [&str; 4] = [
        "irlume-vision",
        "edgefirst-tflite",
        "edgefirst-tflite-sys",
        "zip",
    ];

    fn assert_fuzz_lock_free_of_vision(lock: &str, label: &str) {
        let names: Vec<String> = packages(lock)
            .iter()
            .filter_map(|entry| entry.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        assert!(
            names.iter().any(|name| name == "irlume-core"),
            "{label}: no irlume-core entry, so this is not the fuzz workspace's lockfile"
        );
        let present: Vec<&String> = names
            .iter()
            .filter(|name| FUZZ_ABSENT.contains(&name.as_str()))
            .collect();
        assert!(
            present.is_empty(),
            "{label}: {present:?} entered the fuzz graph; give {label} the \
             reviewed-release and advisory-floor checks Cargo.lock has \
             (docs/research/tflite-0.11.2-audit.md) before accepting them"
        );
    }

    fn reviewed_lock_fixture() -> Value {
        let text = TFLITE_PACKAGES
            .iter()
            .map(|(name, checksum)| {
                format!(
                    "[[package]]\nname = {name:?}\nversion = {TFLITE_VERSION:?}\n\
                     source = {CRATES_IO_SOURCE:?}\nchecksum = {checksum:?}\n"
                )
            })
            .collect::<String>();
        Value::Table(text.parse().expect("valid registry lock fixture"))
    }

    fn assert_rejected_fixture(lock: &Value, label: &str) {
        let text = toml::to_string(lock).expect("fixture serializes");
        assert!(
            std::panic::catch_unwind(|| assert_tflite_pinned(&text, label)).is_err(),
            "accepted invalid registry identity: {label}"
        );
    }

    #[test]
    fn reviewed_release_guard_rejects_identity_drift() {
        let valid = reviewed_lock_fixture();
        assert_tflite_pinned(&toml::to_string(&valid).unwrap(), "valid fixture");
        for index in 0..TFLITE_PACKAGES.len() {
            for (field, wrong) in [
                ("version", "0.10.3"),
                (
                    "source",
                    "git+https://github.com/EdgeFirstAI/tflite-rs#unreviewed",
                ),
                (
                    "checksum",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                ),
            ] {
                let mut invalid = valid.clone();
                invalid["package"][index][field] = Value::String(wrong.into());
                assert_rejected_fixture(&invalid, field);
            }
        }
    }

    #[test]
    fn reviewed_release_guard_requires_identity_fields_and_unique_packages() {
        let valid = reviewed_lock_fixture();
        for index in 0..TFLITE_PACKAGES.len() {
            for field in ["source", "version", "checksum"] {
                let mut invalid = valid.clone();
                invalid["package"][index]
                    .as_table_mut()
                    .unwrap()
                    .remove(field);
                assert_rejected_fixture(&invalid, field);
            }
            let mut missing = valid.clone();
            missing["package"].as_array_mut().unwrap().remove(index);
            assert_rejected_fixture(&missing, "missing package");
            let mut duplicate = valid.clone();
            let entry = duplicate["package"][index].clone();
            duplicate["package"].as_array_mut().unwrap().push(entry);
            assert_rejected_fixture(&duplicate, "duplicate package");
        }
    }

    #[test]
    fn zip_guard_rejects_versions_below_the_advisory_floor() {
        for version in ["8.6.0", "9.0.4"] {
            let lock = format!("[[package]]\nname = \"zip\"\nversion = {version:?}\n");
            assert!(std::panic::catch_unwind(|| assert_zip_above_floor(&lock, "fixture")).is_err());
        }
    }

    #[test]
    fn root_lock_zip_is_at_or_above_the_advisory_floor() {
        assert_zip_above_floor(ROOT_LOCK, "Cargo.lock");
    }

    #[test]
    fn fuzz_lock_guard_rejects_each_listed_package_and_a_lock_without_core() {
        let core = "[[package]]\nname = \"irlume-core\"\nversion = \"0.16.0\"\n";
        assert_fuzz_lock_free_of_vision(core, "fixture");
        for name in FUZZ_ABSENT {
            let lock = format!("{core}\n[[package]]\nname = {name:?}\nversion = \"9.2.2\"\n");
            assert!(
                std::panic::catch_unwind(|| assert_fuzz_lock_free_of_vision(&lock, "fixture"))
                    .is_err(),
                "accepted {name}"
            );
        }
        let without_core = "[[package]]\nname = \"libc\"\nversion = \"0.2.191\"\n";
        assert!(std::panic::catch_unwind(|| {
            assert_fuzz_lock_free_of_vision(without_core, "fixture")
        })
        .is_err());
    }

    #[test]
    fn root_lock_resolves_both_tflite_crates_from_the_reviewed_release() {
        assert_tflite_pinned(ROOT_LOCK, "Cargo.lock");
    }

    #[test]
    fn fuzz_lock_resolves_neither_irlume_vision_nor_tflite_nor_zip() {
        assert_fuzz_lock_free_of_vision(FUZZ_LOCK, "fuzz/Cargo.lock");
    }
}
