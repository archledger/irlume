// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared authentication orchestration: the one place the security-critical
//! pipeline lives. Both the CLI and the `irlumed` daemon drive this.
//!
//! Flow: capture RGB + IR (firing the IR emitter) → detect → align → embed (RGB)
//! and run the liveness gate on the cross-spectrum signals → on Live, match the
//! embedding against the user's enrolled templates at the fixed threshold.

mod ae_convergence;
mod ir_assessment;
pub use ir_assessment::{IrOnlyPreflight, IrOnlyRefusal};
mod request_preparation;
pub use request_preparation::CameraRequestScope;
mod account_selection;
mod camera_diagnostics;
pub use camera_diagnostics::{camera_diagnostics, camera_diagnostics_with_options};
mod split_runtime;

/// Current-thread assessment fixtures for downstream tests; absent by default.
#[cfg(feature = "test-support")]
pub mod test_support;

/// Non-granting developer IR evaluation; absent from normal builds.
#[cfg(feature = "ir-only-evaluation")]
pub mod ir_only_evaluation;

/// Non-granting measurements of a whole IR verification request.
#[cfg(feature = "ir-only-evaluation")]
pub mod ir_request_evaluation;

use irlume_liveness::{LivenessGate, Signals, Verdict};
use irlume_vision::{align, Adapter, Detection, Landmarks5, EMBED_DIM};

/// Model-only LiteRT payload admission and CPU preflight.
#[cfg(feature = "litert-backend")]
pub use irlume_vision::litert;

pub use irlume_camera::capture_qualification::{
    AttemptOutcome, CaptureQualificationRecord, InconclusiveReason, QualificationAttempt,
    QualificationMismatch, QualificationResolution, QualificationStore, QualificationStoreError,
    SequentialReason,
};
pub use irlume_camera::lease;
/// The machine owner's experimental split opt-in (ADR-0032, amendment
/// 2026-10-13), re-exported so the daemon can latch it once at startup and
/// report it in `Health` without depending on the camera crate directly.
pub use irlume_camera::lease::{experimental_split_trust, latch_experimental_split_trust};
/// The evidence-grade measurement types (ADR-0023), re-exported for the
/// daemon's artifact writer (the contention report is already re-exported
/// through the capture-qualification group above).
pub use irlume_camera::measurement;
/// Every USB identity currently present among the machine's video nodes
/// (sysfs only, no device opens) - re-exported for the daemon's
/// camera-group status rows.
pub use irlume_camera::present_device_identities;
pub use irlume_camera::profiles;
pub use irlume_camera::with_camera_inventory_publication;
pub use irlume_camera::with_selected_camera_publication;
pub use irlume_camera::IrRateRenewal;
/// The role-bearing publication facts a split mutation validates its guard
/// against (ADR-0032 §4). Re-exported so the daemon never depends on the
/// camera crate directly.
pub use irlume_camera::{camera_inventory_publication, ClassifiedEndpoint, Role as CameraRole};
pub use irlume_camera::{camera_inventory_snapshot, initialize_camera_monitor};
/// Enumerate the Hello camera pairs. Re-exported for the daemon's
/// camera-class `ListCameras` arm: clients must not enumerate for themselves
/// (#187), so this is the only path to a listing.
pub use irlume_camera::{
    camera_location, camera_rate_diagnostics, connected_camera_locations, list_pairs,
    privacy_engaged, set_forbid_external_cameras, CameraLocation, CameraPair,
};
/// Auto-select the RGB+IR camera pair (built-in or external Hello webcam), plus
/// the stable per-device identity the daemon records alongside a persisted pair
/// so select_pair can survive a udev renumber. Re-exported so the daemon can pick
/// devices without depending on the camera crate directly. See
/// [`irlume_camera::select_pair`]. `nodes_share_usb_device` lets `set-cameras`
/// warn about a pin whose RGB and IR nodes are on two USB devices (#887).
pub use irlume_camera::{
    capabilities, device_identity, nodes_share_usb_device, select_pair, select_rgb,
};
/// The camera-free pairing view, whose unclassified cameras the daemon's
/// background role classification acts on, and the targeted scan it runs on
/// the camera worker (ADR-0029 §1).
pub use irlume_camera::{classify_endpoints, connected_pairs, ConnectedPairs};
/// IR-emitter auto-setup (integrated linux-enable-ir-emitter), re-exported for
/// the daemon. See [`irlume_camera::setup_ir_emitter`].
pub use irlume_camera::{
    collect_qualification_context_in_operation, current_capture_qualification_context,
    list_ir_controls, measure_capture_qualification_in_operation,
    measure_capture_qualification_with_progress, measure_contention,
    measure_contention_with_progress, no_progress, setup_ir_emitter, store_capture_mode,
    store_capture_mode_if_absent, stored_capture_mode, stored_capture_qualification, CaptureMode,
    CaptureModeOrigin, CaptureQualificationMeasurement, ContentionReport, MeasurementSource,
    PairSample, Progress, StoreIfAbsent,
};
/// Resolve explicitly configured devices without camera discovery or image opens.
pub use irlume_camera::{configured_ir_target, configured_pair_no_probe};
/// Observed laptop lid posture scoped onto [`Engine`] via [`Engine::with_lid_state`].
pub use irlume_core::multi_camera::selection::LidState;
/// Whether a split preparation failed on an external-camera rule the owner
/// can act on (ADR-0032, amendment 2026-10-13, section 3).
pub use request_preparation::is_split_external_refusal;

/// Loaded models + camera device selection. Build once, reuse per request.
pub struct Engine {
    enrollment_store: irlume_core::backend_enrollment::EnrollmentStore,
    enrollment_generation: [u8; 16],
    expected_profile_generation: Option<[u8; 16]>,
    #[cfg(feature = "ir-only-evaluation")]
    request_evaluation: Option<ir_request_evaluation::SharedContext>,
    #[cfg(all(test, feature = "ir-only-evaluation"))]
    ir_request_assessor: Option<Box<ir_request_evaluation::TestAssessor>>,
    camera_selection: Option<request_preparation::PreparedSelection>,
    det: Detector,
    emb: Embedder,
    /// Optional IR domain-adaptation MLP (applied to IR embeddings in the dark).
    ir_adapter: Option<Adapter>,
    ir_adapter_required: bool,
    /// Embedding space IR probes (and new IR scans) live in: `"raw"` without an
    /// adapter, else `"adapter:<sha256 prefix>"` of the loaded adapter file.
    /// Stored on every new scan and matched against at verify, so an adapter
    /// swap/removal degrades to "re-enroll" instead of scoring across spaces.
    ir_space: String,
    /// The recognizer's own embedding space, `"embed:<sha256 prefix>"` of its
    /// weights. Stamped onto every scan enrolled and required to match at
    /// verification: cosine scores are only meaningful inside one space.
    embed_space: String,
    /// The RGB match threshold for THIS recognizer. Always the shipped
    /// constant for the shipped model (the third-party recognizer lane was
    /// removed by ADR-0015); a threshold is a property of one model's cosine
    /// scale, so it is never transplanted from another model.
    rgb_threshold: f32,
    /// Optional MediaPipe FaceMesh: dense landmarks used to refine a BlazeFace
    /// rescue box into alignment points. Loaded iff the model file is present.
    mesh: Option<irlume_vision::FaceMesh>,
    /// Optional BlazeFace short-range RESCUE detector: runs only when YuNet
    /// finds no face (saturated outdoor backgrounds; 2026-07-15 bench: 96.9%
    /// vs YuNet's 76.9% on the sunlight walking bursts). Needs `mesh` to
    /// refine its coarse box into alignment landmarks.
    blaze: Option<Rescue>,
    /// Shipped ViT RGB PAD cue (`liveness_vit.onnx`, ADR-0013, default-on
    /// with the daemon's password-only switch): scores the RGB face chip whenever the
    /// gate verdicted Live and downgrades to Spoof when the rolling median of
    /// the last `VIT_PAD_VOTE_N` scores clears `VIT_PAD_THRESHOLD`. DENY-ONLY.
    vit_pad: Option<irlume_vision::PadVit>,
    /// Rolling per-request ViT scores for the 5-frame-median vote. Reset at
    /// the start of each authentication (`authenticate_for`), because voting
    /// across requests would mix presentations.
    vit_scores: Vec<f32>,
    /// Shipped IR PAD cue (`flir.onnx`, ADR-0013, default-on with the
    /// daemon's password-only switch): the FLIR classifier at its measured 0.9
    /// threshold, lit-phase IR frames, DENY-ONLY. This is the same weights
    /// and operating point as the opt-in catalog entry; shipping it removes
    /// the enablement step the 2026-07-17 qualification asked operators to run.
    pad_ir: Option<irlume_vision::PadIr>,
    gate: LivenessGate,
    rgb_dev: String,
    ir_dev: String,
    /// Smart-Auto: true when a real RGB+IR Hello camera is present. False = an
    /// RGB-only device → face runs in CONVENIENCE tier (lock-screen unlock only,
    /// RGB-only liveness, never releases credentials / logs in / elevates).
    ir_available: bool,
    /// The pinned secondary-camera context for the CURRENT attempt only
    /// (ADR-0024 §5): set by `resolve_attempt_enrollment` when the live pair
    /// resolves to an active secondary group, reset by `begin_attempt` at
    /// every attempt entry. Read solely at the grant-decision boundary in
    /// `authenticate_qualified_assessment` - primary attempts never touch
    /// it, and a value here can only belong to the attempt in flight.
    secondary_attempt: Option<irlume_core::multi_camera::coordinator::SecondaryAuthContext>,
    primary_attempt: Option<ir_assessment::IrOnlyScope>,
    /// The facts snapshot of the most recent authentication attempt's
    /// assessment. Set where the assessment binds in `authenticate_once`,
    /// read by the retry loop to write the situation line of a FAILED
    /// attempt (#616 step 2); every attempt refreshes it before any Outcome
    /// exists, so it can never be read stale.
    last_attempt_facts: AttemptFacts,
    /// Face-present RGB and raw-IR brightness from the most recent paired
    /// sample, consumed by the managed concurrent AE-oscillation tracker.
    last_sample_brightness: Option<ae_convergence::SampleFaceBrightness>,
    /// The classified situation of the most recent FAILED attempt (#616
    /// step 3): stored under the same `!out.granted` guard that journals
    /// the situation line, cleared by a granted final attempt, and exposed
    /// read-only as the label the daemon wires onto `AuthResult` for
    /// pam_irlume's prompt wording. Reporting only: it gates nothing.
    last_attempt_situation: Option<AttemptSituation>,
    /// The costliest deferred pair release this request has measured
    /// (ADR-0027), the retry estimator's allowance for a teardown that has
    /// not run yet. Reset at request entry.
    last_release_cost: Option<std::time::Duration>,
    /// Start of the `CaptureSetup` interval: taken once the enrollment has
    /// resolved and consumed by the first capture route to start streaming.
    capture_setup_started: Option<std::time::Instant>,
    /// The request's template key (ADR-0025): adopted from the enrollment
    /// load or unsealed once on the first encrypted read, lent to the
    /// secondary pin and the grant boundary, cleared when the request ends.
    request_key: std::sync::Arc<std::sync::Mutex<irlume_core::template_key::RequestTemplateKey>>,
    /// Start of the `Finalization` interval: armed once the owned streaming
    /// sessions have been released, reported by the guard that outlives the
    /// request's camera handles and lease.
    finalization_started: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// Asked between whole captures: "should this long operation stop now?".
    ///
    /// The daemon points this at its arbiter so an enrolment yields the camera
    /// to an authentication. `None` (the CLI, tests) never stops. It is polled
    /// only at a boundary where nothing is half-written, never mid-capture and
    /// never mid-inference: stopping an operation is a scheduling decision, not
    /// a way to abandon a device or a session.
    stop_requested: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    /// This request was abandoned, independently of higher-priority queued work.
    request_cancelled: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    authentication_deadline: Option<std::time::Instant>,
    /// Scoped camera-specific IR-to-RGB affine registration active during a
    /// calibrated verification call (`authenticate`, `verify_test`,
    /// `identify_within`), always restored to its previous value on scope exit
    /// by [`Engine::with_active_registration`].
    active_registration: Option<irlume_core::calib::IrToRgbRegistration>,
    #[cfg(test)]
    test_binding_override: Option<irlume_core::storage::CameraBinding>,
    /// Observed laptop lid posture for the active request (`OpenOrUnknown` by
    /// default; scoped via [`Engine::with_lid_state`]).
    lid_state: LidState,
    #[cfg(test)]
    standing_built_in_override: Option<bool>,
}

/// RAII guard scoping [`LidState`] on an [`Engine`] for a single request.
/// Restores the prior lid posture on drop, including across panic unwinds.
pub struct LidStateScope<'a> {
    engine: &'a mut Engine,
    previous: LidState,
}

impl std::ops::Deref for LidStateScope<'_> {
    type Target = Engine;
    fn deref(&self) -> &Engine {
        self.engine
    }
}

impl std::ops::DerefMut for LidStateScope<'_> {
    fn deref_mut(&mut self) -> &mut Engine {
        self.engine
    }
}

impl Drop for LidStateScope<'_> {
    fn drop(&mut self) {
        self.engine.lid_state = self.previous;
    }
}

/// Pure classification of whether a standing camera configuration is built in.
///
/// Returns `true` iff every active side's `node_removable_class` reports
/// `"fixed"`. `"removable"` or `"unknown"` returns `false` so desktops and
/// untagged USB bridges never suffer false refusals.
fn standing_nodes_are_built_in(rgb_class: &str, ir_class: Option<&str>) -> bool {
    rgb_class == "fixed" && ir_class.is_none_or(|class| class == "fixed")
}

/// The rescue-slot detector (cascade stage 2): the shipped short-range
/// BlazeFace on ONNX. The third-party full-range variant was removed with the
/// BYOM lane (ADR-0015); the type stays a newtype rather than collapsing to
/// the bare BlazeRescue so the cascade-stage vocabulary and its one-slot
/// invariant keep their name.
struct Rescue(irlume_vision::BlazeRescue);

impl Rescue {
    fn detect_top_with_ambiguity(
        &mut self,
        view: &align::RgbView<'_>,
    ) -> irlume_common::Result<Option<([f32; 4], f32, bool)>> {
        self.0.detect_top_with_ambiguity(view)
    }
}

/// Assurance tier of this engine, derived from the available camera hardware.
pub use irlume_core::biopolicy::Tier;
/// The vision detector, heavy session types, and ORT runtime identity,
/// re-exported for the daemon's enrollment preflight closure signature (#613)
/// and host-local prepacked ONNX cache (ADR-0047).
pub use irlume_vision::{ort_runtime_identity, Detector, Embedder, PadVit};

/// What one capture+assessment produced.
pub struct Assessment {
    pub verdict: Verdict,
    pub reason: String,
    /// Typed origin of the liveness refusal, from the gate that produced it.
    /// Overrides that replace `verdict`/`reason` after the gate (stale-pair
    /// refusal, PAD downgrades) reset this to
    /// [`irlume_liveness::DenyCause::Other`], so classification can never see
    /// a cause the recorded verdict did not produce.
    pub deny_cause: irlume_liveness::DenyCause,
    /// RGB-face embedding (visible light), the primary identity.
    pub embedding: Option<[f32; EMBED_DIM]>,
    /// IR-face embedding (for dark operation), if a face was found in IR:
    /// adapter-transformed when the IR adapter is loaded (the deployed adapter
    /// contract is 512→512, see [`Engine::ir_dim`]), else raw 512-D.
    pub ir_embedding: Option<Vec<f32>>,
    pub signals: Signals,
    pub ir_center_edge_ratio: f32,
    pub ir_brightness: f32,
    /// Mean RGB face luma inside at least one valid in-frame integer pixel of
    /// the detected RGB face box, or `None` when no RGB face was detected, the
    /// box was degenerate/off-frame/non-finite, or the buffer was truncated.
    /// Never uses a `0.0` absent/degenerate sentinel.
    pub raw_rgb_face_brightness: Option<f32>,
    /// Mean raw unsubtracted IR luma inside at least one valid in-frame integer
    /// pixel of the detected IR face box, or `None` when no IR face was
    /// detected, the box was degenerate/off-frame/non-finite, or the buffer was
    /// truncated. Never populated from ambient-subtracted pixels and never uses
    /// a `0.0` absent/degenerate sentinel.
    pub raw_ir_face_brightness: Option<f32>,
    /// How much of the IR burst's lit-frame brightness the ROOM supplied:
    /// `ambient_mean / lit_mean` from the same burst. `None` when nothing
    /// OBSERVED an emitter-off frame (no camera-classified dark frame, or
    /// the RGB-only path): the fallback ambient is just the burst minimum,
    /// which converges toward the lit mean on a steady emitter and would
    /// read as "the room did it" in a pitch-dark room (#312 review). Near 0
    /// means the emitter's proven contribution lit the face; near 1 means
    /// the scene did, and such scans have never proven they work without
    /// that scene light.
    pub ir_ambient_share: Option<f32>,
    /// Mean of every byte in the RGB frame, whole-frame rather than the face
    /// region: the enrolment starvation probe needs a reading from a frame where
    /// no face was found, which is exactly when `signals.rgb_face_brightness` is
    /// 0.0 by construction. Computed with `irlume_camera::frame_mean`, the same
    /// statistic `CONCLUSIVE_SCENE_BRIGHTNESS` and `CONCURRENT_SIGNAL_FLOOR` were
    /// measured against (#389).
    pub rgb_frame_mean: f32,
    /// Signed horizontal head yaw from [`irlume_vision::HeadPose::yaw_signed`]
    /// in non-mirrored image space when an RGB face was detected (negative =
    /// nose toward image-left / person turned right, positive = nose toward
    /// image-right / person turned left). Recorded on committed enrollment
    /// scans as coverage metadata only; never a matching input.
    pub head_yaw_signed: Option<f32>,
    /// Variance of the 3x3 discrete Laplacian on luma inside the detected RGB
    /// face bounding box, or `None` when no eligible RGB face was present.
    /// Telemetry-only on authentication; gates severely blurred frames during
    /// enrollment unless disabled via `IRLUME_ENROLL_BLUR_GATE=0`.
    pub rgb_sharpness: Option<f32>,
    /// p90 - p10 luma spread inside the detected RGB face bounding box, or
    /// `None` when no eligible RGB face was present. Telemetry-only.
    pub rgb_contrast: Option<f32>,
    /// P(fake) from the SHIPPED IR PAD cue (ADR-0013, `flir.onnx`), when
    /// loaded and an IR face was present. Deny-only: consulted by both the
    /// cross-spectrum verdict (in `assess_full`) and the dark path.
    pub shipped_ir_fake: Option<f32>,
    rgb_pad: PadEvidence,
    ir_pad: PadEvidence,
    /// True when the RGB/IR pair this assessment rests on was admitted only
    /// under the sequential pairing budget (`SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW`,
    /// ADR-0014): the frames were captured as two temporally separated one-shot
    /// bursts, not concurrently. The lit path then defers its RGB-primary grant
    /// to the IR-identity-verified arms (fusion / IR fallback / centroid); see
    /// `rgb_primary_grant_admissible` and ADR-0014.
    pub sequential_pair: bool,
    /// True when this assessment rests on two distinct physical USB devices
    /// (ADR-0032 §5): a split pair is admitted under the sequential posture
    /// whatever the measured skew, because a short gap does not make two
    /// physical devices a concurrent pair. Provenance carried from the
    /// capture; never inferred from elapsed time alone.
    pub split_pair: bool,
    /// In-memory normalized 5-point `(ir_norm, rgb_norm)` landmark pairs from
    /// this paired capture, retained only to fit camera-scoped
    /// `IrToRgbRegistration` during enrollment commit and never persisted.
    paired_landmarks: Option<PairedNormLandmarks>,
    /// True when the RGB face box is dimly lit against a much brighter outer
    /// border (`guidance::is_rgb_backlit`). Reporting-only for
    /// `AttemptSituation::HighBacklighting` on `OutcomeKind::Uncertain`;
    /// never gates, scores, or fires on spoof/mismatch verdicts.
    pub(crate) high_backlighting: bool,
}

#[derive(Clone, Copy, Debug)]
struct PairedNormLandmarks {
    ir_landmarks: [(f32, f32); 5],
    rgb_landmarks: [(f32, f32); 5],
    bboxes: Option<([f32; 4], [f32; 4])>,
}

impl Assessment {
    /// The admission posture every grant arm keys on: sequential for any
    /// split evidence and for sequential-schedule pairs (ADR-0014,
    /// ADR-0032 §5). The RGB-primary and fusion arms stay refused when this
    /// is true; only the IR-identity-verified arms may grant.
    #[must_use]
    pub fn sequential_posture(&self) -> bool {
        self.sequential_pair || self.split_pair
    }
}

// An unfinished assessment cannot enter the public identity-admission boundary.
// Its identity inputs carry actual detected faces, not placeholder embeddings.
mod authentication_window;
mod identity_arms;
pub use authentication_window::AuthenticationWindow;
use identity_arms::{ir_match_in, IrMatch};
mod grouped_auth;
mod guidance;
mod ir_washout_roi;
mod managed_pad;

struct DeferredAssessment<I> {
    assessment: Assessment,
    identity: I,
    /// Private, non-serialized washout ROI candidate populated strictly when
    /// ADR-0048 INV-1/2/3/8 hold; never serialized or exposed in diagnostics.
    ir_washout_roi: Option<ir_washout_roi::IrWashoutCandidate>,
}

struct IdentityImage {
    data: Vec<u8>,
    width: u32,
    height: u32,
    face: Detection,
}

type PairIdentity = (Option<IdentityImage>, Option<IdentityImage>);

enum PairCapture {
    Ordinary(
        irlume_camera::Frame,
        irlume_camera::Frame,
        irlume_camera::IrCaptureStats,
    ),
    Split(irlume_camera::SplitPairCapture),
}

/// The selected split's two sides as this Engine's endpoints for one
/// liveness self-test. A Current split pair has its IR side, so only the
/// IR-off policy, checked before the lease, disables IR. The standing
/// endpoints and IR availability come back on drop, including on unwind.
struct SplitSelfTestEndpoints<'a> {
    engine: &'a mut Engine,
    previous: (String, String, bool),
}

impl<'a> SplitSelfTestEndpoints<'a> {
    fn enter(engine: &'a mut Engine, rgb: &str, ir: &str) -> Self {
        let previous = (
            std::mem::replace(&mut engine.rgb_dev, rgb.into()),
            std::mem::replace(&mut engine.ir_dev, ir.into()),
            std::mem::replace(&mut engine.ir_available, true),
        );
        Self { engine, previous }
    }
}

impl Drop for SplitSelfTestEndpoints<'_> {
    fn drop(&mut self) {
        let (rgb, ir, available) = std::mem::take(&mut self.previous);
        self.engine.rgb_dev = rgb;
        self.engine.ir_dev = ir;
        self.engine.ir_available = available;
    }
}

struct SplitDiagnosticState<'a> {
    engine: &'a mut Engine,
}

impl Drop for SplitDiagnosticState<'_> {
    fn drop(&mut self) {
        // Admission required empty/unprepared state. Only this diagnostic's
        // votes and setup accounting can exist here, even during unwinding.
        self.engine.vit_scores.clear();
        self.engine.capture_setup_started = None;
    }
}

enum PreparedPairAuthentication {
    // Already qualified once; final admission must not reset a pending vote by
    // entering the qualifying eager wrapper again.
    Ready(Box<Assessment>),
    Refused(Outcome),
    // Pure presence-retryable non-Live sample (framing/washout or missing-face
    // Uncertain, or lit SpoofNoIrFace, with no recorded PAD execution failure)
    // that deferred identity materialization (ADR-0020 amendment 2026-12-18).
    // Retries directly inside the held concurrent collector; if the collector
    // settles on it, final admission checks enrollment boundaries and returns
    // the exact liveness refusal without running identity inference.
    PresenceRefused {
        assessment: Box<Assessment>,
        kind: OutcomeKind,
        ir_washout_roi: Option<ir_washout_roi::IrWashoutCandidate>,
    },
}

struct PairAssessmentContext<'a> {
    operation: &'a irlume_camera::lease::CameraOperationSession,
    // Retained ordinary selection for diagnostic re-announcements. Split
    // captures have no ordinary selection and cannot run the self-heal.
    capture_mode: Option<&'a CaptureModeSelection>,
    sequential: bool,
    pair_sequential_retried: bool,
    rgb_hard_retried: bool,
    held_sessions: bool,
    ir_ms: Option<u128>,
    /// The ViT RGB PAD answer the grouped route computed for this sample's
    /// top RGB face while the IR session captured; used only for that same
    /// unreplaced frame and that exact box.
    rgb_pad_score: Option<grouped_auth::RgbPadScore>,
    /// Camera-scoped persisted IR-to-RGB affine registration for calibrated
    /// `GetAreaOfOverlap` cross-spectrum verification; `None` on enrollment,
    /// multi-user identify, liveness self-test, support probe, and uncalibrated
    /// pairs.
    ir_to_rgb_registration: Option<irlume_core::calib::IrToRgbRegistration>,
    diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
}

/// The authentication decision for a user.
// Debug is diagnostic-only (tests, dlog); derives add no behavior.
pub use irlume_common::OutcomeCause;

#[derive(Debug)]
pub struct Outcome {
    pub granted: bool,
    pub live: bool,
    pub score: f32,
    pub reason: String,
    /// Typed class of this outcome, set where the outcome is built, so
    /// [`presence_retryable`] branches on a field instead of parsing the
    /// `reason` prose. Engine-internal: the daemon maps `Outcome` to the wire
    /// `Response` field by field, and `kind` never crosses the socket.
    pub kind: OutcomeKind,
    /// Why the attempt did not grant, in the wire vocabulary (ADR-0030
    /// §5): decided where the outcome is built, defaulting to the class
    /// `kind` implies and overridden where `kind` is coarser than the
    /// cause (a binding mismatch is `OtherDeny` but "not enrolled on this
    /// camera"). `None` on a grant. This one does cross the socket.
    pub cause: Option<OutcomeCause>,
}

impl OutcomeKind {
    /// The cause an outcome of this kind carries unless the site that
    /// built it knows better.
    fn default_cause(self) -> Option<OutcomeCause> {
        Some(match self {
            OutcomeKind::Granted => return None,
            OutcomeKind::NoFace => OutcomeCause::NoFace,
            OutcomeKind::Uncertain
            | OutcomeKind::RgbPadPending
            | OutcomeKind::SpoofNoIrFace
            | OutcomeKind::Spoof => OutcomeCause::LivenessRefused,
            OutcomeKind::BelowThreshold => OutcomeCause::BelowThreshold,
            OutcomeKind::SetupUnavailable => OutcomeCause::SetupUnavailable,
            OutcomeKind::DeadlineExpired => OutcomeCause::TimedOut,
            OutcomeKind::RuntimeUnavailable | OutcomeKind::OtherDeny => OutcomeCause::Other,
        })
    }
}

/// Grant/failure class of an [`Outcome`]. The
/// `grace_retries_only_presence_failures` test pins the kind assigned to every
/// reason shape the engine produces against the legacy prefix contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeKind {
    /// Access granted.
    Granted,
    /// No usable face in frame (nobody there, or the detector missed).
    NoFace,
    /// Liveness gate returned Uncertain (framing/quality, not an attack).
    Uncertain,
    /// The live RGB presentation needs more samples for its required PAD vote.
    /// Retains the retry and account-history semantics of liveness Uncertain.
    RgbPadPending,
    /// Spoof verdict raised only because RGB saw a face and IR did not. Both a
    /// screen attack and a genuine user mid-settle produce it, so it is the
    /// one Spoof class the grace window may retry (see [`presence_retryable`]).
    SpoofNoIrFace,
    /// Any other Spoof verdict (flat/2D, PAD cue): a caught attack.
    Spoof,
    /// A real match verdict landed below the threshold.
    BelowThreshold,
    /// Missing, empty or recognizer-incompatible enrollment, or retired/invalid settings.
    /// Terminal (not presence-retryable), but preserves account retry history.
    SetupUnavailable,
    /// The authentication deadline expired before complete evidence could be
    /// accepted. Terminal and non-retryable, with password fallback guidance.
    DeadlineExpired,
    /// Required PAD evidence could not be evaluated, or the IR format cannot
    /// support exposure measurement. Terminal; keeps existing retry accounting.
    RuntimeUnavailable,
    /// Every other refusal: pre-camera policy/state denials, camera-binding
    /// mismatches and other runtime refusals.
    OtherDeny,
}

impl Outcome {
    /// Refusal with no live face: `live: false, score: 0.0`.
    fn deny(kind: OutcomeKind, reason: impl Into<String>) -> Self {
        Self {
            granted: false,
            live: false,
            score: 0.0,
            reason: reason.into(),
            kind,
            cause: kind.default_cause(),
        }
    }

    /// Refusal whose cause is finer than its kind (ADR-0030 §5).
    fn deny_because(kind: OutcomeKind, cause: OutcomeCause, reason: impl Into<String>) -> Self {
        Self {
            cause: Some(cause),
            ..Self::deny(kind, reason)
        }
    }

    /// Refusal of a live face that produced a real match score.
    fn deny_live(kind: OutcomeKind, score: f32, reason: impl Into<String>) -> Self {
        Self {
            granted: false,
            live: true,
            score,
            reason: reason.into(),
            kind,
            cause: kind.default_cause(),
        }
    }

    /// Grant: always live, kind [`OutcomeKind::Granted`].
    fn grant(score: f32, reason: impl Into<String>) -> Self {
        Self {
            granted: true,
            live: true,
            score,
            reason: reason.into(),
            kind: OutcomeKind::Granted,
            cause: None,
        }
    }
}

/// The result of a 1:N identification ("who is this?"). `user`/`profile` are set
/// only on a live, above-threshold match against some enrolled face.
// Debug is diagnostic-only (tests, dlog); derives add no behavior.
#[derive(Debug)]
pub struct IdentifyOutcome {
    pub user: Option<String>,
    pub profile: Option<String>,
    pub score: f32,
    pub live: bool,
    pub reason: String,
    /// Why no match was found (ADR-0030 §5); `None` on a match.
    pub cause: Option<OutcomeCause>,
}

/// One live enrollment scan, as captured by [`Engine::capture_scans_observed`].
struct CapturedScan {
    /// RGB-face embedding, the primary identity template.
    rgb: Vec<f32>,
    /// IR-face embedding, when an IR face was captured (engine `ir_space`).
    ir: Option<Vec<f32>>,
    /// IR center/edge brightness ratio at capture (feeds the per-user floor).
    center_edge_ratio: f32,
    /// Mean IR face brightness at capture (0-255 grey).
    brightness: f32,
    /// Head pitch fraction at capture (calibrates this user's pitch neutral).
    pitch: f32,
    /// Room's share of the IR lit-frame brightness at capture
    /// ([`Assessment::ir_ambient_share`]); `None` = no emitter-off frame
    /// was observed, which never counts as ambient-lit.
    ambient_share: Option<f32>,
    /// Signed horizontal yaw (`HeadPose::yaw_signed`) at capture.
    yaw: Option<f32>,
    /// Mean 8-bit RGB frame brightness (`0.0..=255.0`) at capture.
    rgb_brightness: Option<f32>,
    /// Normalized 5-point `(ir_norm, rgb_norm)` landmark pairs retained in
    /// memory during enrollment to fit `IrToRgbRegistration` on commit.
    paired_landmarks: Option<PairedNormLandmarks>,
    /// Verified camera binding captured while the capture operation lease held,
    /// so commit/publication refuses if another camera replaces the path later.
    capture_binding: Option<irlume_core::storage::CameraBinding>,
}

fn normalized_paired_landmarks(
    rgb_top: Option<&Detection>,
    rgb_dims: (u32, u32),
    ir_top: Option<&Detection>,
    ir_dims: (u32, u32),
) -> Option<PairedNormLandmarks> {
    let rgb = rgb_top?;
    let ir = ir_top?;
    let (rw, rh) = rgb_dims;
    let (iw, ih) = ir_dims;
    if rw == 0 || rh == 0 || iw == 0 || ih == 0 {
        return None;
    }
    let (rwf, rhf) = (rw as f32, rh as f32);
    let (iwf, ihf) = (iw as f32, ih as f32);
    let mut ir_norm = [(0.0f32, 0.0f32); 5];
    let mut rgb_norm = [(0.0f32, 0.0f32); 5];
    for i in 0..5 {
        let (ix, iy) = ir.landmarks[i];
        let (rx, ry) = rgb.landmarks[i];
        if !(ix.is_finite() && iy.is_finite() && rx.is_finite() && ry.is_finite()) {
            return None;
        }
        ir_norm[i] = (ix / iwf, iy / ihf);
        rgb_norm[i] = (rx / rwf, ry / rhf);
    }
    let norm_bbox = |b: [f32; 4], wf: f32, hf: f32| -> Option<[f32; 4]> {
        let nb = [b[0] / wf, b[1] / hf, b[2] / wf, b[3] / hf];
        let coord_ok = |v: f32| v.is_finite() && (-1.0..=2.0).contains(&v);
        let area = (f64::from(nb[2]) - f64::from(nb[0])) * (f64::from(nb[3]) - f64::from(nb[1]));
        if !nb.iter().all(|&v| coord_ok(v))
            || nb[0] >= nb[2]
            || nb[1] >= nb[3]
            || !area.is_finite()
            || area <= 0.0
        {
            return None;
        }
        Some(nb)
    };
    let bboxes = norm_bbox(ir.bbox, iwf, ihf).zip(norm_bbox(rgb.bbox, rwf, rhf));
    Some(PairedNormLandmarks {
        ir_landmarks: ir_norm,
        rgb_landmarks: rgb_norm,
        bboxes,
    })
}

fn fit_registration_from_scans(
    scans: &[CapturedScan],
) -> Option<irlume_core::calib::IrToRgbRegistration> {
    let mut ir_pts = Vec::new();
    let mut rgb_pts = Vec::new();
    let mut consensus_pairs = Vec::new();
    let mut all_have_bboxes = true;
    for scan in scans {
        if let Some(obs) = scan.paired_landmarks {
            ir_pts.extend(obs.ir_landmarks);
            rgb_pts.extend(obs.rgb_landmarks);
            if let Some((ir_bbox, rgb_bbox)) = obs.bboxes {
                consensus_pairs.push(align::ScanRegistrationPair {
                    ir_landmarks: obs.ir_landmarks,
                    rgb_landmarks: obs.rgb_landmarks,
                    ir_bbox,
                    rgb_bbox,
                });
            } else {
                all_have_bboxes = false;
            }
        }
    }
    let fit = if all_have_bboxes && !consensus_pairs.is_empty() {
        align::fit_ir_to_rgb_registration_consensus(&consensus_pairs)?
    } else {
        align::fit_ir_to_rgb_registration(&ir_pts, &rgb_pts)?
    };
    let reg = irlume_core::calib::IrToRgbRegistration {
        matrix: fit.matrix,
        point_pairs: fit.point_pairs,
        rms_error: fit.rms_error,
    };
    reg.is_valid().then_some(reg)
}

pub(crate) fn calibrated_registration_for_live_pair<'a>(
    enr: &'a irlume_core::storage::Enrollment,
    live: &irlume_core::storage::CameraBinding,
) -> Option<&'a irlume_core::calib::IrToRgbRegistration> {
    let live_key = live.complete_key()?;
    let bound_key = enr.camera_binding.as_ref()?.complete_key()?;
    if bound_key != live_key {
        return None;
    }
    enr.ir_to_rgb_registration
        .as_ref()
        .filter(|reg| reg.is_valid())
}

fn registration_update_allowed(
    enr: &irlume_core::storage::Enrollment,
    live_binding: &irlume_core::storage::CameraBinding,
) -> bool {
    let Some(live_key) = live_binding.complete_key() else {
        return false;
    };
    match &enr.camera_binding {
        None => true,
        Some(bound) => bound.complete_key().as_ref() == Some(&live_key),
    }
}

fn update_enrollment_registration(
    enr: &mut irlume_core::storage::Enrollment,
    scans: &[CapturedScan],
    fresh_enrollment: bool,
    live_binding: &irlume_core::storage::CameraBinding,
) {
    if !registration_update_allowed(enr, live_binding) {
        if fresh_enrollment && enr.camera_binding.is_none() {
            enr.ir_to_rgb_registration = None;
        }
        return;
    }
    if let Some(reg) = fit_registration_from_scans(scans) {
        enr.ir_to_rgb_registration = Some(reg);
    } else if fresh_enrollment {
        enr.ir_to_rgb_registration = None;
    }
}

fn calibrated_geometry_for_pair(
    registration: Option<&irlume_core::calib::IrToRgbRegistration>,
    rgb_top: Option<&Detection>,
    rgb_dims: (u32, u32),
    ir_top: Option<&Detection>,
    ir_dims: (u32, u32),
) -> Option<irlume_liveness::CrossSpectrumGeometry> {
    let reg = registration.filter(|r| r.is_valid())?;
    let rgb = rgb_top?;
    let ir = ir_top?;
    let (rw, rh) = rgb_dims;
    let (iw, ih) = ir_dims;
    if rw == 0 || rh == 0 || iw == 0 || ih == 0 {
        return None;
    }
    let (rwf, rhf) = (rw as f32, rh as f32);
    let (iwf, ihf) = (iw as f32, ih as f32);
    Some(irlume_liveness::CrossSpectrumGeometry {
        rgb_bbox: [
            rgb.bbox[0] / rwf,
            rgb.bbox[1] / rhf,
            rgb.bbox[2] / rwf,
            rgb.bbox[3] / rhf,
        ],
        ir_bbox: [
            ir.bbox[0] / iwf,
            ir.bbox[1] / ihf,
            ir.bbox[2] / iwf,
            ir.bbox[3] / ihf,
        ],
        ir_to_rgb_affine: reg.matrix,
    })
}

fn ambient_subtract_enabled() -> bool {
    std::env::var("IRLUME_IR_AMBIENT_SUBTRACT").is_ok_and(|v| v.trim() == "1")
}

fn should_attempt_motion_compensated_ambient_subtract(
    enabled: bool,
    raw_lit: &[u8],
    ambient: &[u8],
    stats: &irlume_camera::IrCaptureStats,
) -> bool {
    if !enabled || !stats.ambient_observed {
        return false;
    }
    let amb_mean = irlume_camera::ir_probe::mean(ambient);
    let lit_mean = irlume_camera::ir_probe::mean(raw_lit);
    amb_mean >= irlume_camera::ir_probe::LOW_AMBIENT_SKIP
        && (lit_mean - amb_mean) > irlume_camera::ir_probe::STROBE_MIN_GAP
}

fn maybe_apply_motion_compensated_ambient_subtract(
    enabled: bool,
    ir_data: &mut Vec<u8>,
    width: u32,
    height: u32,
    ir_stats: &mut irlume_camera::IrCaptureStats,
    ir_top: Option<&Detection>,
    detect_ambient: impl FnOnce(&align::RgbView<'_>) -> irlume_common::Result<Option<Detection>>,
) -> irlume_common::Result<bool> {
    let Some(lit_face) = ir_top else {
        return Ok(false);
    };
    let Some(plane_len) = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .filter(|&n| n > 0)
    else {
        return Ok(false);
    };
    let Some(raw_lit) = ir_stats
        .saturation_frame
        .as_deref()
        .unwrap_or(ir_data)
        .get(..plane_len)
    else {
        return Ok(false);
    };
    let Some(ambient) = ir_stats
        .ambient_partner_frame
        .as_deref()
        .and_then(|buf| buf.get(..plane_len))
    else {
        return Ok(false);
    };
    if !should_attempt_motion_compensated_ambient_subtract(enabled, raw_lit, ambient, ir_stats) {
        return Ok(false);
    }
    let amb_rgb = irlume_camera::grey_to_rgb(ambient);
    let amb_view = align::RgbView {
        data: &amb_rgb,
        width,
        height,
    };
    let Some(amb_face) = detect_ambient(&amb_view)? else {
        return Ok(false);
    };
    let Some(res) = align::motion_compensated_ambient_subtract(
        raw_lit,
        ambient,
        width,
        height,
        &lit_face.landmarks,
        &amb_face.landmarks,
        irlume_camera::ir_probe::SUBTRACT_MIN_RESULT as f32,
    ) else {
        return Ok(false);
    };
    if ir_stats.saturation_frame.is_none() {
        ir_stats.saturation_frame = Some(ir_data.clone());
    }
    *ir_data = res.frame;
    irlume_common::dlog!(
        "[ir] motion-compensated ambient-subtract applied: shift={:.1}px rot={:.1}deg mean={:.1}",
        res.shift_px,
        res.rotation_deg,
        res.mean
    );
    Ok(true)
}

/// Enrollment may deliberately use the convenience-tier RGB path after a
/// user-present emitter preflight measured this request's IR stream as dark.
/// Physical IR presence alone must not undo that request-scoped decision.
/// The cross-store publication transaction of an added camera group
/// (ADR-0024 §4.1): revalidation, then atomic publication through the
/// intent-journal commit protocol. Free of engine state so the
/// transaction is testable without cameras.
///
/// Revalidates, in order: the authorization (exact scope and freshness),
/// the pair's freedom (no concurrent add took it, and the derived id
/// still matches the authorized one), and the primary's unchanged bytes
/// since capture (source revision). Only then builds the next store -
/// generation bumped, digest bound to the CURRENT primary bytes - and
/// publishes. Failure at any step publishes nothing.
#[cfg(test)]
fn publish_camera_group(
    user: &str,
    pair: &irlume_core::multi_camera::GroupPair,
    group_id: &str,
    profile: &irlume_core::multi_camera::SecondaryProfileScans,
    start_enr: &irlume_core::storage::Enrollment,
    authorization: &irlume_core::multi_camera::authz::EnrollmentAuthorization,
    now_unix: u64,
) -> irlume_common::Result<String> {
    let primary_bytes = std::fs::read(irlume_core::multi_camera::primary_enrollment_path(user))
        .map_err(|error| irlume_common::Error::Io(error.to_string()))?;
    let primary_digest = irlume_common::sha256_hex(&primary_bytes);
    publish_camera_group_with(
        CameraGroupPublication {
            namespace: irlume_core::backend_enrollment::EnrollmentStore::HYBRID,
            user,
            pair,
            group_id,
            profile,
            ir_to_rgb_registration: None,
            start_enr,
            start_primary_sha256: &primary_digest,
            authorization,
            now_unix,
        },
        |prepared| prepared.publish(),
        || now_unix,
    )
}

struct CameraGroupPublication<'a> {
    namespace: irlume_core::backend_enrollment::EnrollmentStore,
    user: &'a str,
    pair: &'a irlume_core::multi_camera::GroupPair,
    group_id: &'a str,
    profile: &'a irlume_core::multi_camera::SecondaryProfileScans,
    ir_to_rgb_registration: Option<irlume_core::calib::IrToRgbRegistration>,
    start_enr: &'a irlume_core::storage::Enrollment,
    start_primary_sha256: &'a str,
    authorization: &'a irlume_core::multi_camera::authz::EnrollmentAuthorization,
    now_unix: u64,
}

/// Persistence payload plus account authority, checked only when the caller
/// consumes it inside its final camera/config publication boundary.
struct PreparedCameraGroupCommit<'a> {
    commit: irlume_core::multi_camera::commit::AccountSecondaryPublication<'a>,
    primary_path: std::path::PathBuf,
    primary_digest: String,
    secondary_path: std::path::PathBuf,
    secondary_digest: Option<String>,
    account: irlume_core::account::Resolution,
    user: &'a str,
    authorization: &'a irlume_core::multi_camera::authz::EnrollmentAuthorization,
    operation: irlume_core::multi_camera::authz::EnrollmentOperation,
    now: &'a dyn Fn() -> u64,
}

impl PreparedCameraGroupCommit<'_> {
    fn publish(self) -> irlume_common::Result<()> {
        let current = std::fs::read(&self.primary_path)
            .map(irlume_common::SecretBytes::new)
            .map_err(|error| irlume_common::Error::Io(error.to_string()))?;
        if irlume_common::sha256_hex(current.expose()) != self.primary_digest {
            return Err(irlume_common::Error::Protocol("the primary enrollment changed during capture or publication preparation; retry the addition".into()));
        }
        if optional_file_digest(&self.secondary_path)? != self.secondary_digest {
            return Err(irlume_common::Error::Protocol(
                "the secondary store changed during publication preparation; retry the addition"
                    .into(),
            ));
        }
        if irlume_core::account::resolve(self.user) != self.account {
            return Err(irlume_common::Error::Policy(
                "the account changed during publication preparation".into(),
            ));
        }
        self.authorization
            .validate_for(self.user, &self.operation, (self.now)())
            .map_err(|error| irlume_common::Error::Policy(error.to_string()))?;
        // All account and camera admission precedes the first recoverable intent.
        self.commit
            .publish()
            .map_err(|error| irlume_common::Error::Protocol(error.to_string()))
    }
}

fn optional_file_digest(path: &std::path::Path) -> irlume_common::Result<Option<String>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let bytes = irlume_common::SecretBytes::new(bytes);
            Ok(Some(irlume_common::sha256_hex(bytes.expose())))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(irlume_common::Error::Io(error.to_string())),
    }
}

fn publish_camera_group_with(
    input: CameraGroupPublication<'_>,
    publish: impl FnOnce(PreparedCameraGroupCommit<'_>) -> irlume_common::Result<()>,
    now: impl Fn() -> u64,
) -> irlume_common::Result<String> {
    let namespace = input.namespace;
    publish_camera_group_preparing_with(
        input,
        |path, store, digest| {
            irlume_core::multi_camera::commit::prepare_in(namespace, path, store, digest)
        },
        publish,
        now,
    )
}

fn publish_camera_group_preparing_with(
    input: CameraGroupPublication<'_>,
    prepare: impl FnOnce(
        &std::path::Path,
        &irlume_core::multi_camera::SecondaryStore,
        &str,
    ) -> Result<
        irlume_core::multi_camera::commit::PreparedSecondaryCommit,
        irlume_core::multi_camera::commit::CommitError,
    >,
    publish: impl FnOnce(PreparedCameraGroupCommit<'_>) -> irlume_common::Result<()>,
    now: impl Fn() -> u64,
) -> irlume_common::Result<String> {
    let CameraGroupPublication {
        namespace,
        user,
        pair,
        group_id,
        profile,
        ir_to_rgb_registration,
        start_enr,
        start_primary_sha256,
        authorization,
        now_unix,
    } = input;
    use irlume_core::multi_camera::authz::{ensure_not_consumed, EnrollmentOperation};
    let operation = EnrollmentOperation::add_group(group_id.into(), pair);
    authorization
        .validate_for(user, &operation, now_unix)
        .map_err(|error| irlume_common::Error::Policy(error.to_string()))?;
    let secondary_path = namespace.secondary_path(user);
    let secondary_digest = optional_file_digest(&secondary_path)?;
    let account = irlume_core::account::resolve(user);
    let store = namespace
        .load_secondary(user)
        .map_err(|error| irlume_common::Error::Protocol(error.to_string()))?
        .unwrap_or(irlume_core::multi_camera::SecondaryStore {
            format_version: irlume_core::multi_camera::SECONDARY_STORE_VERSION,
            owner: user.into(),
            generation: 0,
            primary_snapshot_sha256: String::new(),
            groups: Vec::new(),
        });
    if let Some(existing) = store.group_for_binding(pair) {
        return Err(irlume_common::Error::Protocol(format!(
            "this camera pair is already enrolled as group '{}'; remove it first",
            existing.id.as_str()
        )));
    }
    // Identity getters supply only the opaque ID stem. Credential authority
    // remains the class-aware operation and whole binding above.
    let derived =
        irlume_core::multi_camera::derive_group_id(&store, pair.rgb_identity(), pair.ir_identity());
    if derived.as_str() != group_id {
        return Err(irlume_common::Error::Protocol(
            "the secondary store changed during capture so the authorized group id no longer applies; retry".into(),
        ));
    }
    // Source revision: the primary must be byte-for-byte the enrollment the
    // capture validated its profile against. A legacy rewrite mid-capture
    // publishes nothing (§4.1: a conflicting mutation never partially
    // activates a group).
    let primary_path = namespace.primary_path(user);
    let primary_bytes = std::fs::read(&primary_path)
        .map_err(|error| irlume_common::Error::Io(error.to_string()))?;
    if irlume_common::sha256_hex(&primary_bytes) != start_primary_sha256 {
        return Err(irlume_common::Error::Protocol(
            "the primary enrollment changed during capture; retry the addition".into(),
        ));
    }
    inactive_store_write_refusal(&store, &primary_bytes)?;
    let current_enr = namespace
        .load_unmoved(user)
        .map_err(|error| irlume_common::Error::Protocol(error.to_string()))?
        .ok_or_else(|| {
            irlume_common::Error::Protocol("the primary enrollment vanished during capture".into())
        })?;
    let changed = match (
        serde_json::to_vec(start_enr),
        serde_json::to_vec(&current_enr),
    ) {
        (Ok(start), Ok(current)) => start != current,
        // A store that can no longer serialize is not "unchanged".
        _ => true,
    };
    if changed {
        return Err(irlume_common::Error::Protocol(
            "the primary enrollment changed during capture; retry the addition".into(),
        ));
    }
    let mut next = store.clone();
    next.generation += 1;
    next.primary_snapshot_sha256 = irlume_common::sha256_hex(&primary_bytes);
    next.groups.push(irlume_core::multi_camera::SecondaryGroup {
        id: derived,
        pair: pair.clone(),
        profiles: vec![profile.clone()],
        ir_to_rgb_registration: ir_to_rgb_registration.filter(|r| r.is_valid()),
    });
    ensure_not_consumed(authorization, next.generation, None)
        .map_err(|error| irlume_common::Error::Policy(error.to_string()))?;
    if optional_file_digest(&secondary_path)? != secondary_digest {
        return Err(irlume_common::Error::Protocol(
            "the secondary store changed while loading; retry the addition".into(),
        ));
    }
    let prepared = prepare(&secondary_path, &next, &next.primary_snapshot_sha256)
        .map_err(|error| irlume_common::Error::Protocol(error.to_string()))?;
    // Key preparation is finished. Core owns the stable account transaction
    // before this callback may enter inventory -> cameras.conf. The borrowed
    // one-shot token cannot escape that lock, including on error or unwind.
    prepared.with_account_publication(user, |commit| {
        publish(PreparedCameraGroupCommit {
            commit,
            primary_path,
            primary_digest: start_primary_sha256.to_owned(),
            secondary_path,
            secondary_digest,
            account,
            user,
            authorization,
            operation,
            now: &now,
        })
    })?;
    Ok(group_id.to_owned())
}

/// ADR-0028 §3 writer guard. The store carries ONE primary snapshot digest
/// and an addition rewrites it for the whole store, so publishing into a
/// store whose retained groups are inactive (the primary changed since they
/// were authorized) would silently reactivate all of them under an
/// authorization that covered only this addition, which ADR-0024 forbids.
/// Those groups are removed first, then each wanted one is added back on
/// its own; an empty store has nothing to reactivate.
fn inactive_store_write_refusal(
    store: &irlume_core::multi_camera::SecondaryStore,
    primary_bytes: &[u8],
) -> irlume_common::Result<()> {
    if !store.groups.is_empty()
        && store.activation_against(Some(primary_bytes))
            != irlume_core::multi_camera::Activation::Active
    {
        return Err(irlume_common::Error::Protocol(
            "the other added cameras are inactive since the primary enrollment changed; remove them first, then add back the ones you use".into(),
        ));
    }
    Ok(())
}

fn enrollment_ir_enabled(ir_available: bool, force_rgb_only: bool) -> bool {
    ir_available && !force_rgb_only
}

/// The anti-swap binding check over caller-supplied live identities (the
/// engine method resolves the same identities from its devices; the
/// attempt-resolution path passes its own so pin and binding check agree).
fn binding_mismatch_for(
    bind: &irlume_core::storage::CameraBinding,
    live: &(Option<String>, Option<String>),
) -> Option<String> {
    let (rgb, ir) = match bind {
        irlume_core::storage::CameraBinding::Ordinary { rgb, ir } => (rgb, ir),
        irlume_core::storage::CameraBinding::Split(_) => {
            return Some(
                "split camera authentication is disabled on the identity-only path; use your password"
                    .into(),
            );
        }
    };
    if let Some(want) = rgb {
        if live.0.as_ref() != Some(want) {
            return Some("camera changed since enrollment (RGB device identity differs); re-enroll on this camera".into());
        }
    }
    if let Some(want) = ir {
        if live.1.as_ref() != Some(want) {
            return Some(
                "IR camera changed or absent since enrollment; re-enroll on this camera".into(),
            );
        }
    }
    None
}

/// One failed authentication attempt's situation, in the stable vocabulary a
/// person reads in `irlume logs` (#616 step 2). Reporting only: derived from
/// the outcome and facts the attempt already measured, it gates nothing,
/// scores nothing, and moves no bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptSituation {
    TimedOut,
    Unavailable,
    NoFace,
    TooFar,
    OffCenter,
    LookingAway,
    IrSource,
    HighBacklighting,
    TooDark,
    GlintBelow,
    BelowScore,
    Spoof,
    Other,
}

/// The situation label exactly as it appears in the journal: one stable
/// string each, so `irlume logs` greps by situation.
const fn attempt_situation_label(situation: AttemptSituation) -> &'static str {
    match situation {
        AttemptSituation::TimedOut => "timed out",
        AttemptSituation::Unavailable => "unavailable",
        AttemptSituation::NoFace => "no face",
        AttemptSituation::TooFar => "too far",
        AttemptSituation::OffCenter => "off-center",
        AttemptSituation::LookingAway => "looking away",
        AttemptSituation::IrSource => "IR source",
        AttemptSituation::HighBacklighting => "high backlighting",
        AttemptSituation::TooDark => "too dark",
        AttemptSituation::GlintBelow => "glint below",
        AttemptSituation::BelowScore => "below score",
        AttemptSituation::Spoof => "spoof",
        AttemptSituation::Other => "other",
    }
}

/// The measured facts one attempt's situation is read from: a Copy snapshot
/// of the [`Assessment`] the attempt produced. The RGB face center is
/// normalized (0..1), exactly as the liveness `FaceBox` carries it.
#[derive(Debug, Clone, Copy, Default)]
struct AttemptFacts {
    rgb_face: Option<(f32, f32)>,
    face_frac: f32,
    yaw_asym: f32,
    rgb_face_brightness: f32,
    glint: Option<f32>,
    ir_bright: f32,
    persistent_ir_source_overwhelms: bool,
    pub(crate) high_backlighting: bool,
    ir_only: bool,
}

impl AttemptFacts {
    fn from_ir_signals(signals: Option<&Signals>) -> Self {
        signals.map_or(
            Self {
                ir_only: true,
                ..Self::default()
            },
            |signals| Self {
                ir_only: true,
                face_frac: signals.face_frac,
                glint: signals.ir_eye_glint,
                ir_bright: signals.ir_face_brightness,
                persistent_ir_source_overwhelms: signals.persistent_ir_source_overwhelms(),
                ..Self::default()
            },
        )
    }

    fn from_assessment(a: &Assessment) -> Self {
        Self {
            ir_only: false,
            rgb_face: a.signals.rgb_face.map(|f| (f.cx, f.cy)),
            face_frac: a.signals.face_frac,
            yaw_asym: a.signals.head_yaw_asym,
            rgb_face_brightness: a.signals.rgb_face_brightness,
            glint: a.signals.ir_eye_glint,
            ir_bright: a.ir_brightness,
            persistent_ir_source_overwhelms: a.signals.persistent_ir_source_overwhelms(),
            high_backlighting: a.high_backlighting,
        }
    }
}

/// Classify one failed attempt. Deadlines and unavailable evidence take
/// precedence over framing facts, which remain in the debug line. Otherwise,
/// precedence mirrors the framing guide's
/// severity order, usability situations first, so a genuine user's #617
/// shape (a Spoof verdict on a turned head) reads `looking away` rather
/// than the attack label. Dark-path attempts enter with no RGB face by
/// design and fall through to the IR facts and the outcome kind.
fn auth_attempt_situation(kind: OutcomeKind, f: &AttemptFacts) -> AttemptSituation {
    if kind == OutcomeKind::DeadlineExpired {
        return AttemptSituation::TimedOut;
    }
    if kind == OutcomeKind::RuntimeUnavailable {
        return AttemptSituation::Unavailable;
    }
    // No detection in either spectrum: face_frac is the IR face's share on
    // the pair path and the RGB face's on the RGB-only path, so zero with no
    // RGB face means nothing was seen anywhere.
    if kind == OutcomeKind::NoFace || (f.rgb_face.is_none() && f.face_frac <= 0.0) {
        return AttemptSituation::NoFace;
    }
    if f.face_frac > 0.0 && f.face_frac < MIN_FRAC {
        return AttemptSituation::TooFar;
    }
    if let Some((cx, cy)) = f.rgb_face {
        if (cx - 0.5).abs() > CENTER_TOL || (cy - 0.5).abs() > CENTER_TOL {
            return AttemptSituation::OffCenter;
        }
    }
    if f.yaw_asym > FRAME_YAW_ASYM_MAX {
        return AttemptSituation::LookingAway;
    }
    if f.persistent_ir_source_overwhelms {
        return AttemptSituation::IrSource;
    }
    // Checked before TooDark because DIM (55.0) < RGB_BACKLIGHT_FACE_MAX (65.0),
    // and strictly gated on Uncertain so lighting never becomes an anti-spoof
    // or match-score oracle.
    if kind == OutcomeKind::Uncertain && f.high_backlighting {
        return AttemptSituation::HighBacklighting;
    }
    if f.rgb_face.is_some() && f.rgb_face_brightness < DIM {
        return AttemptSituation::TooDark;
    }
    if f.glint.is_some_and(|g| g < irlume_liveness::GLINT_MIN) {
        return AttemptSituation::GlintBelow;
    }
    if kind == OutcomeKind::BelowThreshold {
        return AttemptSituation::BelowScore;
    }
    if matches!(kind, OutcomeKind::Spoof | OutcomeKind::SpoofNoIrFace) {
        return AttemptSituation::Spoof;
    }
    AttemptSituation::Other
}

/// One journal line per failed attempt (#616 step 2): the situation label,
/// then the measured numbers in a fixed order. Numbers only; no threshold
/// values (those stay in the verdict lines). A glint that railed or was
/// never measured prints `n/a`, the #222 rule: a maximum nobody could
/// measure must not appear as one that was.
fn attempt_situation_line(kind: OutcomeKind, score: f32, f: &AttemptFacts) -> String {
    format!(
        "attempt: {}; face_frac={:.2} yaw={} glint={} ir_bright={:.0} rgb_bright={} \
         score={:.2}",
        attempt_situation_label(auth_attempt_situation(kind, f)),
        f.face_frac,
        if f.ir_only {
            "n/a".into()
        } else {
            format!("{:.2}", f.yaw_asym)
        },
        f.glint
            .map(|g| format!("{g:.2}"))
            .unwrap_or_else(|| "n/a".into()),
        f.ir_bright,
        if f.ir_only {
            "n/a".into()
        } else {
            format!("{:.0}", f.rgb_face_brightness)
        },
        score,
    )
}

/// A dark IR preflight would store an RGB-only enrollment. On a pair that
/// does not authorize concurrent capture, identity requires an IR-verified
/// match (ADR-0014), so such a profile could never grant: refuse it up front
/// instead of storing an enrollment that will be refused at every later
/// attempt (#618). `pair_qualifies_concurrent` is only consulted when the
/// preflight measured dark, so a lit enrollment never pays a store read.
fn dark_ir_rgb_only_enrollment_refusal(
    pair_qualifies_concurrent: impl FnOnce() -> bool,
) -> irlume_common::Result<()> {
    if pair_qualifies_concurrent() {
        return Ok(());
    }
    Err(irlume_common::Error::Protocol(
        "the IR stream measured dark, and this camera pair authenticates by IR: \
         an RGB-only profile could never unlock it. Check the lighting and the \
         emitter (`sudo irlume ir-setup`), then enroll again"
            .into(),
    ))
}

/// Mean of the GREY bytes inside a pixel bbox (x1, y1, x2, y2), clamped to
/// the frame. Zero for a degenerate box: an empty region measures nothing
/// and must not read as dark-by-arithmetic. Pure, so the #613 semantics
/// (measure the subject, not the frame) are testable without a camera.
fn grey_mean_in_bbox(data: &[u8], width: u32, height: u32, bbox: &[f32; 4]) -> f32 {
    let (w, h) = (width as usize, height as usize);
    if w == 0 || h == 0 || data.len() < w * h {
        return 0.0;
    }
    let clamp = |v: f32, max: usize| v.clamp(0.0, max as f32) as usize;
    let (x1, y1, x2, y2) = (
        clamp(bbox[0], w),
        clamp(bbox[1], h),
        clamp(bbox[2], w),
        clamp(bbox[3], h),
    );
    let count = (x2.saturating_sub(x1)) * (y2.saturating_sub(y1));
    if count == 0 {
        return 0.0;
    }
    let sum: u64 = (y1..y2)
        .flat_map(|y| (x1..x2).map(move |x| y * w + x))
        .map(|i| data[i] as u64)
        .sum();
    sum as f32 / count as f32
}

/// The enrollment preflight's verdict from the detected face's region mean:
/// lit when the subject is lit, dark only when a PRESENT face is unlit
/// (#613/#618). `None` (no face in the frame) is inconclusive, never dark:
/// an empty frame cannot testify about the emitter, and the dark refusal
/// must not fire on it. Pure over the measured mean.
fn ir_preflight_subject_lit(face_mean: Option<f32>) -> irlume_common::Result<bool> {
    match face_mean {
        Some(mean) => Ok(mean >= irlume_camera::ir_emitter::IR_LIT_MEAN),
        None => Err(irlume_common::Error::Hardware(
            "no face in the IR preflight frame; the emitter check is inconclusive".into(),
        )),
    }
}

/// Apply the KNOWN emitter control, capture one IR frame, and measure the
/// SUBJECT: the mean inside the detected face's region (#613). An emitter
/// lights the person, not the frame: on a camera whose working emitter
/// lights only the face centre, the whole-frame mean reads ~20 while the
/// face reads 137-158, which is what made the preflight call a working
/// camera dark and store dead RGB-only profiles (#618).
///
/// This never searches for an unknown control: capture applies only the
/// env override, persisted conf, or built-in table (#159's rule). A face
/// the emitter does not light is the honest dark verdict; no face at all
/// is inconclusive (`ir_preflight_subject_lit`).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn apply_known_ir_emitter_subject_region(
    device: &str,
    det: &mut irlume_vision::Detector,
) -> irlume_common::Result<bool> {
    let frame = irlume_camera::capture_ir(device)?;
    let grey_rgb = irlume_camera::grey_to_rgb(&frame.data);
    let faces = det.detect(&align::RgbView {
        data: &grey_rgb,
        width: frame.width,
        height: frame.height,
    })?;
    let face_mean = top_detection(&faces)
        .map(|top| grey_mean_in_bbox(&frame.data, frame.width, frame.height, &top.bbox));
    let verdict = ir_preflight_subject_lit(face_mean)?;
    irlume_common::dlog!(
        "preflight(ir subject): face_mean={:.0} lit={verdict}",
        face_mean.unwrap_or(0.0)
    );
    Ok(verdict)
}

/// Demand and reporting confined to one live framing connection. Implementors
/// must never block the camera worker on socket input or output.
pub trait PositionObserver {
    /// Check for one command without waiting. `None` keeps draining the camera.
    ///
    /// # Errors
    /// Returns disconnect, cancellation or protocol errors.
    fn next(&self) -> irlume_common::Result<Option<irlume_common::PositionSessionControl>>;
    /// Publish the one report requested by the connection.
    ///
    /// # Errors
    /// Returns cancellation or delivery errors instead of blocking capture.
    fn report(&self, report: irlume_common::PositionReport) -> irlume_common::Result<()>;
}

/// Interaction confined to one authorized enrollment operation.
pub trait EnrollmentObserver {
    /// Whether this authorized enrollment asked for display-only feedback.
    fn wants_framing(&self) -> bool {
        false
    }
    /// Optional framing observation. It cannot fail capture or admit a scan.
    fn framing(&self, _position: Option<irlume_common::FramingPosition>) {}
    /// # Errors
    /// Returns an error when this operation must stop before further work.
    fn check(&self) -> irlume_common::Result<()> {
        Ok(())
    }
    /// # Errors
    /// Returns an error when progress cannot be delivered or capture is cancelled.
    fn progress(&self, _captured: usize, _target: usize) -> irlume_common::Result<()> {
        self.check()
    }
    /// # Errors
    /// Returns an error on decline, cancellation or failure to obtain permission.
    fn confirm_merge(&self, _profile: &str, _remaining: usize) -> irlume_common::Result<()> {
        self.check()
    }
}
impl EnrollmentObserver for () {}

struct EnrollmentPublication<'a> {
    replace: bool,
    observer: &'a dyn EnrollmentObserver,
}

/// One capture loop of the declared split enrollment entry: `count` scans
/// for this pitch neutral, folded into the enrollment's one tally.
type SplitScanLoop<'a> = dyn FnMut(
        &mut Engine,
        usize,
        Option<f32>,
        &mut CaptureShape,
        &dyn EnrollmentObserver,
    ) -> irlume_common::Result<Vec<CapturedScan>>
    + 'a;

/// How a prepared enrollment reaches the camera. The Engine entry chooses
/// it; nothing below derives it from engine or selection state.
enum EnrollmentRoute<'a, P> {
    /// A user-present IR preflight may downgrade the request to RGB-only
    /// capture, then held or per-frame capture on the ordinary pair.
    Ordinary(P),
    /// The declared split trust entry: no preflight, both original sides,
    /// one split lease per capture loop (`split_runtime`, ADR-0032).
    Split(&'a mut SplitScanLoop<'a>),
}

impl<'a> EnrollmentRoute<'a, fn(&mut irlume_vision::Detector) -> bool> {
    fn split(scans: &'a mut SplitScanLoop<'a>) -> Self {
        Self::Split(scans)
    }
}

/// The capture a prepared enrollment admitted before any camera work.
enum EnrollmentCapture<'a> {
    Ordinary { force_rgb_only: bool },
    Split(&'a mut SplitScanLoop<'a>),
}

#[derive(Clone, Copy)]
struct EnrollmentScanTarget {
    count: usize,
    /// Preserve the old one-scan probe's attempt cap inside a single pass.
    probe_first: bool,
}

struct EnrollmentAttemptBudget {
    remaining: usize,
    probe_remaining: Option<usize>,
    after_probe: usize,
}

impl EnrollmentAttemptBudget {
    fn new(target: EnrollmentScanTarget) -> Self {
        Self {
            remaining: target.count * 10,
            probe_remaining: target.probe_first.then_some(10),
            after_probe: target.count.saturating_sub(1) * 10,
        }
    }

    fn take_attempt(&mut self) -> bool {
        if self.remaining == 0 || self.probe_remaining == Some(0) {
            return false;
        }
        self.remaining -= 1;
        if let Some(remaining) = self.probe_remaining.as_mut() {
            *remaining -= 1;
        }
        true
    }

    fn admitted(&mut self) {
        if self.probe_remaining.take().is_some() {
            self.remaining = self.after_probe;
        }
    }
}

impl EnrollmentCapture<'_> {
    /// One bounded capture loop on the admitted route.
    fn scans(
        &mut self,
        engine: &mut Engine,
        target: EnrollmentScanTarget,
        pitch_neutral: Option<f32>,
        observed: &mut CaptureShape,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<Vec<CapturedScan>> {
        match self {
            Self::Ordinary { force_rgb_only } => engine.capture_scans_observed(
                target,
                pitch_neutral,
                observed,
                *force_rgb_only,
                diagnostics,
                observer,
            ),
            Self::Split(scans) => scans(engine, target.count, pitch_neutral, observed, observer),
        }
    }
}

struct EnrollmentProgress<'a> {
    observer: &'a dyn EnrollmentObserver,
    base: usize,
    target: usize,
}
impl EnrollmentObserver for EnrollmentProgress<'_> {
    fn wants_framing(&self) -> bool {
        self.observer.wants_framing()
    }
    fn framing(&self, position: Option<irlume_common::FramingPosition>) {
        self.observer.framing(position);
    }
    fn check(&self) -> irlume_common::Result<()> {
        self.observer.check()
    }
    fn progress(&self, captured: usize, _target: usize) -> irlume_common::Result<()> {
        self.observer.progress(self.base + captured, self.target)
    }
}

struct EnrollmentCapturePolicy<'a> {
    mode: &'a CaptureModeSelection,
    use_ir: bool,
    diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    observer: &'a dyn EnrollmentObserver,
    probe_first: bool,
}

/// What one add-scan capture stored, with everything the daemon's reply
/// needs: the appended scan names (undo target), the per-recognizer counts,
/// and the ambient-lit count the completion note is built from (#312).
#[derive(Debug)]
pub struct AddScanOutcome {
    pub added_scans: Vec<String>,
    pub total: usize,
    /// Remaining scans allowed in the LOADED recognizer's space.
    pub room: usize,
    /// Scans among `added_scans` whose IR burst the room at least half lit.
    pub ambient_lit: usize,
    /// Pose and lighting bucket coverage for this profile after the add-scan.
    pub coverage: irlume_common::ProfileCoverage,
}

/// A scan whose IR burst the ROOM at least half lit counts as ambient-lit:
/// the emitter's own proven contribution was the minority, so the scan has
/// never demonstrated it works without that scene light (#312). Anchors,
/// measured: a working emitter in a dark or indoor room reads a share near 0
/// (NexiGo ambient 0; Zenbook night bursts 0.5 ambient against 35-70 lit);
/// the #187 lockout enrolled on an emitterless USB2 Brio under daylight,
/// share near 1, and the next dark identify was denied every time.
pub const AMBIENT_LIT_SHARE: f32 = 0.5;

/// Shipped ViT RGB PAD deny threshold (ADR-0013), set from two cameras: 0.60
/// came from the 2026-08-21 offline window on the Zenbook (genuine frames
/// ≤ 0.551, attack floor 0.604) and the 2026-08-22 qualification ran at it,
/// but the PR #516 fleet run scored the NexiGo banner at 0.576-0.607 at login
/// distance and 0.516-0.603 close, one score per assessment call (no NexiGo
/// median was recorded), which set 0.55. At 0.55 with 5-frame-median voting:
/// the Zenbook qualification's banner medians are 0.656 at login distance and
/// 0.594 close, and every five-frame window of both reaches the line; the
/// genuine medians there (desk/dim/close/glasses) are 0.368-0.465 (margin
/// 0.085), and the fleet's genuine per-call scores on four hosts 0.27-0.428
/// (ADR-0013 amendment 2026-10-22). Offline on LFW stills, each identity's
/// images taken in fives: 4 of 1,072 groups have a median at or above 0.55,
/// every group of one identity, against 131 groups from 83 identities at
/// 0.50 (ADR-0013 amendment 2026-10-21). Do NOT raise toward 0.60 (the
/// NexiGo banner scored 0.516-0.607) or lower toward 0.50 (reaches far more
/// of the LFW tail and more than halves the genuine margin). Evidence: docs/research/2026-08-22-vit-live-
/// qualification.md + the fleet run recorded in PR #516.
pub const VIT_PAD_THRESHOLD: f32 = 0.55;

/// ViT PAD vote window: the median of the last N scores decides. On LFW
/// stills, each identity's images taken in fives, 1.74% of the images but 4
/// of the 1,072 group medians score at or above 0.55 (ADR-0013 amendment
/// 2026-10-21), so single-frame firing would trade measured genuine
/// stability away.
pub const VIT_PAD_VOTE_N: usize = 5;

/// Shipped IR PAD deny threshold (ADR-0013): the FLIR cue's measured
/// operating point. 2026-07-17 qualification + the 2026-07-27 re-measure:
/// highest genuine 0.702, banner attack floor 0.941, so 0.9 is inside the
/// usable window with margin on both sides. Do NOT move without re-running
/// both legs (see docs/pad-results/2026-07-17-third-party-pad-candidates.md
/// addendum).
pub const IR_PAD_THRESHOLD: f32 = 0.9;

/// Minimum 3x3 Laplacian variance on luma inside the detected RGB face
/// bounding box required to admit an enrollment scan.
///
/// Conservative floor targeting severely defocused or motion-smeared frames
/// while admitting ordinary indoor webcam captures. Disable with
/// `IRLUME_ENROLL_BLUR_GATE=0`.
pub const ENROLL_MIN_LAPLACIAN_VAR: f32 = 15.0;

fn enroll_blur_gate_enabled() -> bool {
    !matches!(
        std::env::var("IRLUME_ENROLL_BLUR_GATE"),
        Ok(v) if v.trim() == "0"
    )
}

pub(crate) fn enroll_sharpness_rejected(rgb_sharpness: Option<f32>, gate_enabled: bool) -> bool {
    gate_enabled && rgb_sharpness.is_some_and(|v| !v.is_finite() || v < ENROLL_MIN_LAPLACIAN_VAR)
}

/// Presence grace window after the PAM confirmation, milliseconds, for the
/// login and lock-screen path. The user pressed Enter (usually already in
/// frame), so this is a "keep looking" window that tolerates walking up /
/// settling before it gives up to the password (~15s, roughly 10 capture
/// attempts at ~1.1-1.5s each). It retries ONLY presence failures (no matcher
/// ran), so a longer window costs no false-accept resistance. Override with
/// `IRLUME_GRACE_MS` (0 = legacy one-shot; maximum 60,000 ms).
pub const GRACE_WINDOW_MS: u64 = 15000;
// Bound development overrides so a typo cannot defer password fallback for
// an effectively unlimited presence window. This is an operator policy bound,
// not a latency target; ordinary service defaults remain substantially shorter.
const MAX_GRACE_OVERRIDE_MS: u64 = 60_000;
/// Shorter window for `sudo`, `su`, `doas` and polkit: the user typed `yes` at
/// the prompt and is looking at the screen, so a refused attempt should drop to
/// the password prompt sooner than a greeter does. Ten seconds, not the earlier
/// five: a concurrent pair that needs about 4 s to establish its stream rates
/// (NexiGo N930W, 2026-09-26) granted the lock screen in 6.7 to 8.1 s and could
/// never finish inside five. A grant still returns as soon as it is decided.
pub const SUDO_GRACE_WINDOW_MS: u64 = 10_000;

/// The longest a capture path wired through [`irlume_camera::Progress`] can go
/// without reporting watchdog progress (#336), against ANY defined camera
/// failure, a frameless device included.
///
/// The warm-up heartbeats after every completed silent window, so the silent
/// pieces left are the windows nothing reports: a post-warm-up burst dequeue
/// errors out on its FIRST timeout (one unreported window), the seam to the
/// retry then runs detection or a reopen, and the retry's own first warm-up
/// window ends with the next heartbeat. Two windows plus one seam; no code
/// path stacks a third unreported window, because every warm-up window
/// heartbeats and every burst loop propagates its first timeout.
///
/// The window term is PROVEN arithmetic (the poll timeout the camera crate
/// sets). The seam term is an ALLOWANCE, stated as such: detection and
/// embedding inference and device re-open ioctls have no deadline in code, so
/// no constant can bound them; 10s is over double the slowest full sequential
/// RGB+IR pair measured on hardware here (~3.6s, NexiGo N930W, the
/// `MAX_CROSS_SPECTRUM_SKEW` record), and the daemon test's margin sits on
/// top of it.
///
/// An `irlume-daemon` test holds this constant against the `WatchdogSec` in
/// `packaging/systemd/irlumed.service`, so lengthening a dequeue window (or
/// shrinking the watchdog) past what the other tolerates fails the suite.
pub const CAPTURE_MAX_SILENT_STRETCH_MS: u64 =
    2 * irlume_camera::CAPTURE_SILENT_WINDOW_WORST_MS + RETRY_SEAM_ALLOWANCE_MS;

/// The seam term of [`CAPTURE_MAX_SILENT_STRETCH_MS`]; see there.
const RETRY_SEAM_ALLOWANCE_MS: u64 = 10_000;

/// How far apart the RGB and IR frames of ONE decision may be captured, under
/// the CONCURRENT capture schedule.
///
/// The cross-spectrum cues treat the two frames as one scene: the face must sit
/// in the same place in both, and the RGB head pose is used to judge a decision
/// made largely on the IR frame. Nothing else bounds the distance between them,
/// so this does. It is a ceiling on the pathological case, not a tuning knob:
/// under the CONCURRENT schedule the captures OVERLAP (gap zero), so the
/// distance only grows when captures stack up: a hard retry of one side, or
/// the dimming self-heal recapturing RGB after IR finished. Measured worst
/// single capture on the hardware we have is the NexiGo N930W at ~3.6s for a
/// full sequential pair, so 3s of GAP between two concurrent windows means
/// something went wrong rather than slow.
///
/// Exceeding it is never accepted as a pair: stale RGB evidence is discarded.
/// A valid IR face may continue through the separately gated IR-only path;
/// otherwise the capture is [`Verdict::Uncertain`], never Spoof, because stale
/// frames say nothing about the person in front of the camera.
const MAX_CROSS_SPECTRUM_SKEW: std::time::Duration = std::time::Duration::from_secs(3);

/// SecureDark scene gate (ADR-0016): is the RGB frame's own brightness
/// CONCLUSIVE evidence of a lit scene?
///
/// The dark (IR-only) path's legitimacy rests on an ENVIRONMENTAL fact — the
/// room is too dark for RGB identity — not on a presentation-controllable
/// one. "RGB found no face" alone is presentation-controllable: an artifact
/// crafted to reflect 850nm while absorbing visible light (or simply a black
/// visor over the presentation) produces exactly no-RGB-face + IR-face in a
/// fully lit room, routing a lit-room attack onto the path with the least
/// evidence. The gate reuses [`irlume_camera::CONCLUSIVE_SCENE_BRIGHTNESS`],
/// the repo's existing measured lit/dark boundary: pitch-dark reads ~17,
/// a dark room ~62 (NexiGo, 2026-07-25), the fault-visible lit arm 117-143;
/// 100.0 sits between with anchors on both sides. At or above it, the scene
/// is lit enough that the absence of an RGB face is SUSPICIOUS rather than
/// environmental, and the dark path refuses: the user still has the RGB path
/// (a face visible to IR in a conclusively lit scene is nearly always
/// visible to RGB) and the password below everything.
///
/// Uncertain (not Spoof): a genuine user walking up to a lit machine also
/// produces this shape transiently, and the grace window's retry lets RGB
/// find them; the refusal is a routing decision, not an attack verdict.
#[must_use]
pub fn scene_conclusively_lit(rgb_frame_mean: f32) -> bool {
    rgb_frame_mean >= irlume_camera::CONCLUSIVE_SCENE_BRIGHTNESS
}
/// The same ceiling under the SEQUENTIAL capture schedule, where a machinery
/// gap between the two windows is NORMAL, not pathological: the second
/// stream's one-shot capture pays open/negotiate plus its delivered-rate
/// evidence (startup flush + a 30-delta window) between the two bursts.
///
/// The bound is derived, not chosen: the rate gate guarantees a delivered IR
/// floor, so the machinery gap is bounded by construction at
/// ~open(0.3s) + 40 dequeues at the floor. At the measured fleet floors
/// (14.7-15 fps) that is a ~3.1s gap (ASUS measured 3050ms after the
/// role-aware flush), and a slower camera that still passes its floor
/// (e.g. 14.55 fps at the widened IR tolerance) lands at ~3.05s — the flush
/// and window counts are constants, so the gap cannot exceed ~3.1s while the
/// gate passes. A single hard retry or self-heal recapture REPLACES one
/// window and re-pays one open+fill (~3.1s), and both can occur in one
/// decision, so the pathological stacking case reaches ~6.2s. 8s bounds that
/// with margin while staying under the login grace window (15s) — a pair
/// older than the grace window can never use a decision this stale anyway.
///
/// Security posture (ADR-0014): the alternative to accepting the pair is not
/// a stricter check — the IR-only path GRANTS with no RGB evidence at all.
/// Discarding the pair removes cues (RGB co-location, RGB recognition, the
/// ViT RGB PAD) from an already-granting decision; accepting it only adds
/// them, and both paths still hinge on the same independently gated IR
/// evidence. Stale RGB cannot manufacture a grant; it can only deny (a real
/// user moving between captures), which is the same false-denial cost the
/// retry loop already carries.
const SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW: std::time::Duration = std::time::Duration::from_secs(8);

/// Cost of ONE sequential two-stream attempt: open + negotiate + flush +
/// rate window per stream (~3.1 s each, ADR-0014's derivation), paid serially
/// ≈ 7 s with recovery headroom. Used only to decide whether a sequential
/// fallback can still finish inside the remaining window before it starts
/// re-opening cameras.
const SEQUENTIAL_PAIR_ATTEMPT_COST: std::time::Duration = std::time::Duration::from_secs(7);

/// What a deferred pair release is assumed to cost before this request has
/// measured one (ADR-0027): above the 1.0–1.2 s measured on the NexiGo N930W,
/// so the retry estimator never admits a retry the teardown would push past
/// the window.
const RELEASE_ALLOWANCE_FLOOR: std::time::Duration = std::time::Duration::from_millis(1500);

#[derive(Debug, Eq, PartialEq)]
enum EligiblePairEvidence<T> {
    Paired(Option<T>),
    IrOnly,
    Reject,
}

fn eligible_pair_evidence<T>(
    skew: std::time::Duration,
    limit: std::time::Duration,
    rgb_evidence: Option<T>,
    has_ir_face: bool,
) -> EligiblePairEvidence<T> {
    if skew <= limit {
        EligiblePairEvidence::Paired(rgb_evidence)
    } else if has_ir_face {
        EligiblePairEvidence::IrOnly
    } else {
        EligiblePairEvidence::Reject
    }
}

/// ADR-0014 security posture: on a pair captured under the sequential
/// schedule the RGB and IR bursts are separated by the capture machinery gap
/// (~3.05 s measured), which is a physical swap window. The lit path's
/// IR-side gates (cross-spectrum co-location, FLIR IR PAD, the per-user IR
/// center/edge floor) pass for ANY live face — they prove presence and
/// liveness, not identity — so an RGB recognition hit must not carry the
/// grant alone across that gap. Such pairs grant only through arms that
/// carry IR identity thresholds (IR fallback, calibrated centroid).
/// Concurrent pairs (skew <= `MAX_CROSS_SPECTRUM_SKEW`) interleave the two
/// spectra and keep the RGB-primary arm.
fn rgb_primary_grant_admissible(score: f32, threshold: f32, sequential_pair: bool) -> bool {
    score >= threshold && !sequential_pair
}

/// Whether a PAIRED assessment's frames were admitted only under the
/// sequential budget: a pair exists AND the frames sit beyond the concurrent
/// ceiling, i.e. they were captured as separated one-shot bursts (ADR-0014).
/// The budget that admitted the pair (`pairing_limit`) is schedule-aware, so
/// a concurrent capture can never pair beyond `MAX_CROSS_SPECTRUM_SKEW`
/// (`eligible_pair_evidence` demotes it to IrOnly first).
fn pair_admitted_sequentially(skew: std::time::Duration, paired: bool) -> bool {
    paired && skew > MAX_CROSS_SPECTRUM_SKEW
}

/// Grace window for a given PAM service. `IRLUME_GRACE_MS` overrides everything
/// (testing, 0..=60,000 ms); otherwise sudo/su and polkit get the short window (the user is
/// already at the machine, and the KDE polkit agent re-runs the stack up to 3
/// times on failure, so a long window would just hold its dialog busy) and
/// every login/lock service (and an unknown/absent service) gets the full
/// login window.
fn grace_window_ms(service: Option<&str>) -> u64 {
    if let Some(v) = grace_window_override_ms() {
        return v;
    }
    default_grace_window_ms(service)
}

fn default_grace_window_ms(service: Option<&str>) -> u64 {
    // From the shared table, not a local list. The list this replaced was
    // missing `doas`, which is Elevation for the policy, so a doas prompt held
    // the camera for the 15s login window instead of the 5s one (#362).
    match service.and_then(irlume_common::pam_service::classify) {
        Some(kind) if kind.wants_short_grace() => SUDO_GRACE_WINDOW_MS,
        _ => GRACE_WINDOW_MS,
    }
}

/// The privileged budget a request actually needs, once its capture route is
/// known: `Some(ms)` to replace a short privileged window, `None` to keep it.
///
/// The short window is kept short because a refused attempt holds the camera
/// and the worker before the password prompt (#362). An ordinary attempt casts
/// one ViT vote, though, so a privileged request only closes the five-vote
/// window through one of the two bounded collections the greeter and lock
/// screen use: grouped sequential on a measured sequential pair, managed
/// concurrent (ADR-0020) on a qualified concurrent one. Both collectors are
/// gated on `window >= GRACE_WINDOW_MS`, so `privileged_grouped_pad_evidence`
/// (on by default) would change nothing without this.
///
/// `candidate` contains the inexpensive policy/model checks. The metadata-only
/// hint is lazy: excluded requests never read camera metadata or stored records.
/// A true hint reserves time only, not capture or grant authority. Stale stream
/// contracts or later runtime degradation can still prevent either collection.
///
/// Only the DEFAULT short window is replaced. An explicit `IRLUME_GRACE_MS`
/// still decides the budget on its own, including a smaller one and the legacy
/// one-shot zero, because an operator who names a number has named it for every
/// service.
///
/// The caller anchors the resulting window before these reads. Capture and
/// response admission retain that same window; routing does not reset its origin.
fn privileged_budget_for_route(
    window_ms: u64,
    explicit_override: bool,
    candidate: bool,
    hint: impl FnOnce() -> bool,
) -> Option<u64> {
    (!explicit_override && window_ms == SUDO_GRACE_WINDOW_MS && candidate && hint())
        .then_some(GRACE_WINDOW_MS)
}

/// The route decision itself, as a value: testable without a qualification
/// store, a models directory or a process-wide config file.
///
/// `stored_route` says the pair's stored qualification selects one of the two
/// bounded PAD collections: grouped sequential for a measured sequential pair,
/// managed concurrent (ADR-0020) for a qualified concurrent one. Both need the
/// login window, and the privileged opt-in admits the same services to both.
///
/// IR-only is excluded because it returns on its own route before either
/// collection is ever consulted, and credential release because its scope is
/// the recognized local login and lock services either way.
fn grouped_route_possible_from(
    service: Option<&str>,
    purpose: AuthenticationPurpose,
    policy: irlume_common::config::FaceSensorPolicy,
    models_ready: bool,
    stored_route: bool,
    opt_in: bool,
) -> bool {
    use irlume_common::pam_service::ServiceKind;
    opt_in
        && policy != irlume_common::config::FaceSensorPolicy::IrOnlyExperimental
        && !matches!(purpose, AuthenticationPurpose::CredentialRelease)
        && matches!(
            service.and_then(irlume_common::pam_service::classify),
            Some(ServiceKind::Elevation | ServiceKind::AppConsent)
        )
        && models_ready
        && stored_route
}

/// The operator's explicit window, when set and within bounds.
fn grace_window_override_ms() -> Option<u64> {
    std::env::var("IRLUME_GRACE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v <= MAX_GRACE_OVERRIDE_MS)
}

/// What this authentication is FOR, which decides what has to happen on top of
/// the face match before the outcome is granted.
///
/// The caller states the purpose; the engine never infers "this is a credential
/// release" from a service name. A service string is PAM wiring (a misconfigured
/// or hostile stack can claim any name), whereas the request kind that reached
/// the daemon is structural: `UnsealPassword` releases a credential, `Authenticate`
/// does not, and nothing in between can blur the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationPurpose {
    /// Prove identity for a session (login, lock screen, sudo).
    Verify,
    /// Approve one application request after conventional PAM confirmation.
    AppConsent,
    /// Authenticate before releasing the TPM-sealed login-keyring password.
    CredentialRelease,
}

impl AuthenticationPurpose {
    /// The purpose a plain [`Engine::authenticate`] runs under: consent-class
    /// services (polkit) get [`Self::AppConsent`], everything else [`Self::Verify`].
    /// Use app consent for privileged services and verification otherwise.
    pub fn for_service(service: Option<&str>) -> Self {
        if matches!(
            service.and_then(irlume_common::pam_service::classify),
            Some(irlume_common::pam_service::ServiceKind::AppConsent)
        ) {
            Self::AppConsent
        } else {
            Self::Verify
        }
    }
}

/// One owned enrollment-loader reply. Production sensor routes send an exact
/// [`irlume_core::storage::PrimarySnapshot`] before camera acquisition; generic
/// tests also exercise the legacy enrollment/key reply through these helpers.
type EnrollmentLoad<
    T = (
        irlume_core::storage::Enrollment,
        Option<irlume_core::template_key::UnsealedKey>,
    ),
> = irlume_common::Result<Option<T>>;

/// Own an in-flight enrollment helper until resolution consumes its result.
/// Production loaders drain on early exit while no camera owner exists.
struct PendingEnrollmentLoad<
    T = (
        irlume_core::storage::Enrollment,
        Option<irlume_core::template_key::UnsealedKey>,
    ),
> {
    receiver: Option<std::sync::mpsc::Receiver<EnrollmentLoad<T>>>,
}

impl<T> Drop for PendingEnrollmentLoad<T> {
    fn drop(&mut self) {
        finish_loader(&mut self.receiver);
    }
}

/// Wait out a still-running deferred enrollment load on an early exit, so the
/// user-state flock and the TPM are free before this request returns. A receiver
/// timeout/cancellation does not stop the producer. Keeping drain ownership
/// prevents the next request from overlapping orphaned load/lock work.
fn finish_loader<T>(loader: &mut Option<std::sync::mpsc::Receiver<EnrollmentLoad<T>>>) {
    if let Some(rx) = loader.take() {
        // The loader always sends or drops its sender (a panic drops it), so
        // this returns as soon as the load — not the whole thread — is done.
        let _ = rx.recv();
    }
}

/// How a deferred enrollment load ended when it did not produce an
/// enrollment the request can use.
/// A camera lease that could not be taken or kept is the camera being
/// unavailable to this attempt (ADR-0030 §5): held by another operation,
/// an endpoint that is not usable, or a stale lifecycle reference. Same
/// prose as before, the camera's own class.
fn lease_unavailable(error: irlume_camera::lease::CameraLeaseError) -> irlume_common::Error {
    irlume_common::Error::CameraUnavailable(error.to_string())
}

/// An enrollment that exists but cannot be read or decoded is a setup
/// failure (ADR-0030 §5): no biometric comparison happened. The storage
/// error's own text is kept, so the prose reply is unchanged; the typed
/// budget, pre-emption and camera errors pass through untouched.
fn enrollment_unreadable(error: irlume_common::Error) -> irlume_common::Error {
    match error {
        irlume_common::Error::DeadlineExpired
        | irlume_common::Error::Preempted(_)
        | irlume_common::Error::CameraBusy(_)
        | irlume_common::Error::CameraUnavailable(_)
        | irlume_common::Error::StartupTimedOut(_)
        | irlume_common::Error::IrIlluminationUnreported(_)
        | irlume_common::Error::PrivacyShutter(_)
        | irlume_common::Error::Enrollment(_) => error,
        other => irlume_common::Error::Enrollment(other.to_string()),
    }
}

#[derive(Debug)]
enum LoaderExit {
    /// The store vanished between the pre-check and the read: the same
    /// "not enrolled" deny as the pre-check.
    NotEnrolled,
    /// The request must fail closed to the password: the load errored, the
    /// deadline expired before it finished, or the loader panicked.
    Fallback(irlume_common::Error),
}

/// Resolve the owned loader's channel result into the enrollment (or the
/// request-ending fallback). Pure, so every arm of the fail-closed mapping
/// is unit-testable without camera hardware; the guarded snapshot receiver
/// uses this mapping before camera acquisition.
fn resolve_loader<T>(
    recv: Result<EnrollmentLoad<T>, std::sync::mpsc::RecvTimeoutError>,
) -> Result<T, LoaderExit> {
    match recv {
        Ok(Ok(Some(loaded))) => Ok(loaded),
        Ok(Ok(None)) => Err(LoaderExit::NotEnrolled),
        Ok(Err(e)) => Err(LoaderExit::Fallback(enrollment_unreadable(e))),
        // The load outlived the authentication window: the budget ended,
        // which is the typed deadline every other expiry path reports.
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(LoaderExit::Fallback(irlume_common::Error::DeadlineExpired))
        }
        // The sender is gone without a result: the loader panicked.
        // Contained by the thread boundary; the request fails closed rather
        // than crashing the daemon over an enrollment read.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(LoaderExit::Fallback(irlume_common::Error::Protocol(
                "enrollment loader failed; falling back to password".into(),
            )))
        }
    }
}

fn legacy_eye_policy(enrollment: &irlume_core::storage::Enrollment) -> Result<(), &'static str> {
    if enrollment.require_eyes_open {
        Err(
            "legacy require-eyes-open is retired; run `irlume profiles eyes-open off`; \
             use your password or fingerprint until it is cleared",
        )
    } else {
        Ok(())
    }
}

/// True for a presence-class failure: the attempt never reached a match
/// verdict because no usable face was in frame (absent, off-angle, or missing
/// in one spectrum), or because the required PAD vote is still incomplete.
///
/// These are the ONLY outcomes the grace window may retry: they are
/// FAR-neutral (no matcher ran) and give an attacker nothing. When returned
/// as final outcomes, they do not add short-cooldown strikes. Retry admission
/// still reserves one durable charge per request, shared by its internal
/// grace retries; a failed request retains that charge. A real rejection
/// (wrong person, a caught spoof that produced a live face) is NOT
/// presence-retryable, and a below-threshold MATCH is never retried (that
/// would multiply FAR).
///
/// The `no face in IR` Spoof ([`OutcomeKind::SpoofNoIrFace`]) is included
/// deliberately. It fires when RGB sees a face but IR does not: BOTH a
/// screen/print attack (no 850nm return) AND a genuine user mid-settle (IR
/// field/timing hasn't caught them yet). Retrying is safe against the attack:
/// a real screen never grows an IR face, so it keeps producing this Spoof
/// until the window expires and the denial stands; a genuine user's IR
/// catches up within a retry or two. Live-found 2026-07-15: without this,
/// settling into frame can be denied on the transient mismatch. Other Spoof
/// reasons (a flat-reading face region) are NOT retried.
pub fn presence_retryable(o: &Outcome) -> bool {
    matches!(
        o.kind,
        OutcomeKind::NoFace
            | OutcomeKind::Uncertain
            | OutcomeKind::RgbPadPending
            | OutcomeKind::SpoofNoIrFace
    )
}

/// Kind of a non-Live cross-spectrum gate verdict on the RGB primary path.
/// The retryable RGB-yes/IR-no transient and the unmeasurable-exposure
/// refusal arrive as typed causes from irlume-liveness (see
/// [`irlume_liveness::DenyCause`]), produced where the gate produces its
/// refusal; the reason strings stay human-facing only. Parity with the
/// prefix matching this replaced is pinned by
/// `typed_cause_classification_matches_the_prefix_contract`.
fn liveness_deny_kind(verdict: Verdict, cause: irlume_liveness::DenyCause) -> OutcomeKind {
    use irlume_liveness::DenyCause;
    match (verdict, cause) {
        // Uncertain normally means framing or quality, which the grace window
        // retries. An unmeasurable IR format is neither: it is a property of
        // the camera that will hold for every frame, so retrying spends the
        // whole window to reach the same answer while telling the user to
        // adjust something that cannot help (#358). Report unavailable,
        // preserving terminal fallback and the existing account strike.
        (Verdict::Uncertain, DenyCause::ExposureUnmeasurable) => OutcomeKind::RuntimeUnavailable,
        (Verdict::Uncertain, _) => OutcomeKind::Uncertain,
        // `no face in IR` is the retryable RGB-yes/IR-no transient; the typed
        // cause carries it, so the reason prose below stays free to evolve.
        (Verdict::Spoof, DenyCause::NoIrFace) => OutcomeKind::SpoofNoIrFace,
        (Verdict::Spoof, _) => OutcomeKind::Spoof,
        // Callers only classify rejections; a Live verdict never reaches here.
        (Verdict::Live, _) => OutcomeKind::OtherDeny,
    }
}

fn emit_trace_stage_ms(
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    stage: irlume_common::diagnostics::TraceStage,
    elapsed_ms: u128,
) {
    diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
        stage,
        elapsed_us: u64::try_from(elapsed_ms)
            .unwrap_or(u64::MAX)
            .saturating_mul(1_000),
    });
}

/// Report how each stream's delivered-rate window was established (the
/// schema 6 `RateEvidence` records), RGB then IR, for every stream whose
/// fill established one. Telemetry only: it changes no decision.
fn emit_rate_evidence(
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    evidence: [Option<irlume_common::diagnostics::TraceEventKind>; 2],
) {
    for evidence in evidence.into_iter().flatten() {
        diagnostics.emit_trace(evidence);
    }
}

/// Measure work through early returns and unwinding without recording its data
/// or error text. The scope chooses the exact work included in this interval.
struct TraceStageTimer<'a> {
    diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    stage: irlume_common::diagnostics::TraceStage,
    started: std::time::Instant,
}

impl<'a> TraceStageTimer<'a> {
    fn new(
        diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
        stage: irlume_common::diagnostics::TraceStage,
    ) -> Self {
        Self {
            diagnostics,
            stage,
            started: std::time::Instant::now(),
        }
    }
}

impl Drop for TraceStageTimer<'_> {
    fn drop(&mut self) {
        self.diagnostics
            .emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
                stage: self.stage,
                elapsed_us: u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX),
            });
    }
}

/// Reports the `Finalization` interval when dropped, if a release armed it.
/// Declared before the request's camera handles and lease so their drops
/// fall inside the interval.
struct FinalizationTimer<'a> {
    diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    started: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
}

impl Drop for FinalizationTimer<'_> {
    fn drop(&mut self) {
        let started = self
            .started
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(started) = started {
            self.diagnostics
                .emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
                    stage: irlume_common::diagnostics::TraceStage::Finalization,
                    elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                });
        }
    }
}

/// Clears the request's template key when dropped, on every return path
/// and while unwinding: the daemon may retain the engine after a caught
/// panic, so a held key must not depend on a normal return (ADR-0025 §3).
struct RequestKeyGuard(
    std::sync::Arc<std::sync::Mutex<irlume_core::template_key::RequestTemplateKey>>,
);

impl Drop for RequestKeyGuard {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}

impl Engine {
    /// The request's template key source, for the readers that borrow it.
    fn request_key(
        &self,
    ) -> std::sync::MutexGuard<'_, irlume_core::template_key::RequestTemplateKey> {
        self.request_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The enrollment loaded: everything until a capture route starts
    /// streaming (attempt enrollment resolution, schedule dispatch,
    /// per-attempt admission) is attempt preparation.
    fn begin_capture_setup(&mut self) {
        self.capture_setup_started = Some(std::time::Instant::now());
    }

    /// Report the `CaptureSetup` interval once, from the route that first
    /// starts capture. Later routes and retries find nothing to report.
    fn emit_capture_setup(&mut self, diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink) {
        if let Some(started) = self.capture_setup_started.take() {
            emit_trace_stage_ms(
                diagnostics,
                irlume_common::diagnostics::TraceStage::CaptureSetup,
                started.elapsed().as_millis(),
            );
        }
    }

    /// The owned streaming sessions are released: the `Finalization` interval
    /// runs from here to the engine return.
    fn arm_finalization(&mut self) {
        *self
            .finalization_started
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(std::time::Instant::now());
    }

    fn finalization_timer<'a>(
        &mut self,
        diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> FinalizationTimer<'a> {
        *self
            .finalization_started
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.capture_setup_started = None;
        FinalizationTimer {
            diagnostics,
            started: std::sync::Arc::clone(&self.finalization_started),
        }
    }
}

fn emit_authentication_refusal(
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    outcome: &Outcome,
) {
    if outcome.granted {
        return;
    }
    emit_authentication_refusal_kind(diagnostics, outcome.kind);
}

fn emit_authentication_refusal_kind(
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    kind: OutcomeKind,
) {
    use irlume_common::diagnostics::{TraceEventKind, TraceRefusalReason};
    let reason = match kind {
        OutcomeKind::Granted => return,
        OutcomeKind::RgbPadPending => TraceRefusalReason::RgbPadPending,
        OutcomeKind::NoFace => TraceRefusalReason::NoFace,
        OutcomeKind::Uncertain => TraceRefusalReason::Uncertain,
        OutcomeKind::SpoofNoIrFace => TraceRefusalReason::SpoofNoIrFace,
        OutcomeKind::Spoof => TraceRefusalReason::Spoof,
        OutcomeKind::BelowThreshold => TraceRefusalReason::BelowThreshold,
        OutcomeKind::SetupUnavailable => TraceRefusalReason::SetupUnavailable,
        OutcomeKind::DeadlineExpired => TraceRefusalReason::DeadlineExpired,
        OutcomeKind::RuntimeUnavailable => TraceRefusalReason::RuntimeUnavailable,
        OutcomeKind::OtherDeny => TraceRefusalReason::OtherDeny,
    };
    diagnostics.emit_trace(TraceEventKind::AuthenticationRefusal { reason });
}

fn emit_trace_match(
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    metric: irlume_common::diagnostics::TraceMetric,
    score: f32,
    threshold: f32,
    matched: bool,
) {
    use irlume_common::diagnostics::{TraceEventKind, TraceMeasurement, TraceVerdict};
    let measurements = TraceMeasurement::new(metric, f64::from(score), Some(f64::from(threshold)))
        .into_iter()
        .collect();
    diagnostics.emit_trace(TraceEventKind::Decision {
        verdict: if matched {
            TraceVerdict::Match
        } else {
            TraceVerdict::NoMatch
        },
        measurements,
    });
}

#[cfg(test)]
mod adapter_match_tests {
    use super::*;
    use irlume_core::storage::{Enrollment, FaceProfile, FaceScan, LEGACY_RECOGNIZER_SPACE};

    fn enrollment(template: Vec<f32>) -> Enrollment {
        let mut enr = Enrollment::new("synthetic");
        enr.profiles.push(FaceProfile {
            name: "synthetic".into(),
            scans: vec![FaceScan {
                name: "synthetic".into(),
                rgb: vec![],
                ir: Some(template),
                ir_space: Some("adapter-test".into()),
                embed_space: None,
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.0,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
            }],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        enr
    }

    fn match_adapted(enr: &Enrollment, probe: &[f32]) -> IrMatch {
        ir_match_in("adapter-test", LEGACY_RECOGNIZER_SPACE, true, enr, probe)
    }

    fn direction(cosine: f32, scale: f32) -> Vec<f32> {
        let mut v = vec![0.0; EMBED_DIM];
        v[0] = cosine * scale;
        v[1] = (1.0 - cosine * cosine).sqrt() * scale;
        v
    }

    #[test]
    fn adapter_match_historical_scaling_cannot_inflate_similarity() {
        for template_scale in [1.0, 10.0] {
            for probe_scale in [1.0, 10.0] {
                let enr = enrollment(direction(0.2, template_scale));
                let result = match_adapted(&enr, &direction(1.0, probe_scale));
                assert!((result.best - 0.2).abs() < 1e-6);
                assert_eq!(result.n_templates, 1);
                assert!(result.centroid.is_none());
            }
        }
    }

    #[test]
    fn adapter_match_invalid_probe_retains_preflight_count_without_scores() {
        let enr = enrollment(direction(1.0, 1.0));
        for invalid in [0.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let result = match_adapted(&enr, &vec![invalid; EMBED_DIM]);
            assert_eq!(result.n_templates, 1);
            assert_eq!(result.best, f32::NEG_INFINITY);
            assert!(result.best_who.is_empty());
            assert!(result.centroid.is_none());
        }
    }

    #[test]
    fn adapter_match_invalid_templates_are_not_eligible() {
        let probe = direction(1.0, 1.0);
        for invalid in [0.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let result = match_adapted(&enrollment(vec![invalid; EMBED_DIM]), &probe);
            assert_eq!(result.n_templates, 0);
            assert_eq!(result.best, f32::NEG_INFINITY);
        }
    }

    #[test]
    fn adapter_match_unit_vectors_preserve_threshold_neighborhood() {
        // Numerical compatibility near the policy boundary, not qualification.
        let threshold = irlume_core::IR_ADAPTED_MATCH_THRESHOLD;
        for expected in [threshold - 2e-5, threshold + 2e-5] {
            let result = match_adapted(&enrollment(direction(expected, 1.0)), &direction(1.0, 1.0));
            assert!((result.best - expected).abs() < 1e-6);
            assert_eq!(result.best >= threshold, expected >= threshold);
        }
    }

    #[test]
    fn adapter_match_retains_dimension_and_space_filters() {
        let probe = direction(1.0, 1.0);
        let mut enr = enrollment(probe.clone());
        enr.profiles[0].scans[0].ir_space = Some("different-adapter".into());
        assert_eq!(match_adapted(&enr, &probe).n_templates, 0);
        enr.profiles[0].scans[0].ir_space = Some("adapter-test".into());
        enr.profiles[0].scans[0].embed_space = Some("different-recognizer".into());
        assert_eq!(match_adapted(&enr, &probe).n_templates, 0);
        enr.profiles[0].scans[0].embed_space = None;
        enr.profiles[0].scans[0].ir.as_mut().unwrap().pop();
        assert_eq!(match_adapted(&enr, &probe).n_templates, 0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum PadEvidence {
    NotApplicable,
    Unavailable,
    InferenceFailed,
    Pending,
    Score(f32),
}

/// The ViT RGB PAD evidence of one assessed pair: a score only for a frame
/// the verdict still calls Live, from `precomputed` when the grouped route's
/// overlap worker made the same call on this unreplaced frame for this exact
/// box (the same call on the same inputs), else from `score`, which is `None`
/// when no ViT session is loaded.
fn vit_pad_evidence(
    verdict: Verdict,
    rgb_top: Option<&Detection>,
    score: Option<impl FnOnce(&[f32; 4]) -> Result<f32, String>>,
    precomputed: Option<grouped_auth::RgbPadScore>,
    frame_replaced: bool,
) -> PadEvidence {
    match (verdict, rgb_top, score) {
        (Verdict::Live, Some(_), None) => PadEvidence::Unavailable,
        (Verdict::Live, Some(face), Some(score)) => {
            match grouped_auth::rgb_pad_answer(precomputed, frame_replaced, &face.bbox, || {
                score(&face.bbox)
            }) {
                Ok(p) if p.is_finite() => PadEvidence::Score(p),
                Ok(_) => PadEvidence::InferenceFailed,
                Err(e) => {
                    irlume_common::dlog!("pad-vit: inference failed ({e})");
                    PadEvidence::InferenceFailed
                }
            }
        }
        _ => PadEvidence::NotApplicable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PadModality {
    Rgb,
    Ir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PadRequirements {
    RgbOnly,
    RgbAndIr,
    IrOnly,
}

fn pad_evidence_refusal(modality: PadModality, evidence: PadEvidence) -> Option<Outcome> {
    let pending_kind = match modality {
        PadModality::Rgb => OutcomeKind::RgbPadPending,
        PadModality::Ir => OutcomeKind::Uncertain,
    };
    let modality = match modality {
        PadModality::Rgb => "RGB",
        PadModality::Ir => "IR",
    };
    let reason = match evidence {
        PadEvidence::Pending => {
            return Some(Outcome::deny(
                pending_kind,
                format!("collecting {modality} PAD evidence"),
            ));
        }
        PadEvidence::Unavailable => {
            format!("{modality} PAD is unavailable; use your password")
        }
        PadEvidence::InferenceFailed => {
            format!("{modality} PAD inference failed; use your password")
        }
        PadEvidence::NotApplicable => {
            format!("{modality} PAD was not evaluated; use your password")
        }
        PadEvidence::Score(_) => return None,
    };
    Some(Outcome::deny(OutcomeKind::RuntimeUnavailable, reason))
}

fn pad_policy_refusal(
    requirements: PadRequirements,
    rgb: PadEvidence,
    ir: PadEvidence,
) -> Option<Outcome> {
    match requirements {
        PadRequirements::RgbOnly => pad_evidence_refusal(PadModality::Rgb, rgb),
        PadRequirements::RgbAndIr => {
            // An incomplete RGB vote must not hide a permanent IR refusal.
            if rgb == PadEvidence::Pending {
                pad_evidence_refusal(PadModality::Ir, ir)
                    .or_else(|| pad_evidence_refusal(PadModality::Rgb, rgb))
            } else {
                pad_evidence_refusal(PadModality::Rgb, rgb)
                    .or_else(|| pad_evidence_refusal(PadModality::Ir, ir))
            }
        }
        PadRequirements::IrOnly => pad_evidence_refusal(PadModality::Ir, ir),
    }
}

/// Only a recorded execution failure replaces an otherwise-retryable result.
/// Producers already normalize nonfinite model answers to InferenceFailed;
/// Pending, NotApplicable and raw scores are not new execution failures here.
fn required_pad_execution_refusal(
    requirements: PadRequirements,
    rgb: PadEvidence,
    ir: PadEvidence,
) -> Option<Outcome> {
    let failed = |modality, evidence| match evidence {
        PadEvidence::Unavailable | PadEvidence::InferenceFailed => {
            pad_evidence_refusal(modality, evidence)
        }
        _ => None,
    };
    match requirements {
        PadRequirements::RgbOnly => failed(PadModality::Rgb, rgb),
        PadRequirements::RgbAndIr => {
            failed(PadModality::Rgb, rgb).or_else(|| failed(PadModality::Ir, ir))
        }
        PadRequirements::IrOnly => failed(PadModality::Ir, ir),
    }
}

/// Deny-only rule for the shipped PAD cues: fires (downgrades to
/// Spoof) ONLY when the built-in gate already said Live AND the cue's P(fake)
/// clears the threshold. A non-Live verdict is never touched, and an absent
/// score never fires, so the cue cannot rescue an attack or mask a gate
/// rejection; a loaded cue can only tighten.
pub fn pad_downgrades(verdict: Verdict, p_fake: Option<f32>, threshold: f32) -> bool {
    verdict == Verdict::Live && p_fake.is_some_and(|p| p >= threshold)
}

/// Settle the scored IR cue without changing any non-Live gate decision.
fn settle_ir_pad(
    verdict: Verdict,
    reason: String,
    deny_cause: irlume_liveness::DenyCause,
    shipped_ir_fake: Option<f32>,
) -> (Verdict, String, irlume_liveness::DenyCause) {
    if pad_downgrades(verdict, shipped_ir_fake, IR_PAD_THRESHOLD) {
        let pf = shipped_ir_fake.unwrap_or(1.0);
        irlume_common::dlog!(
            "pad-ir: p_fake {pf:.3} >= {IR_PAD_THRESHOLD:.2}; downgrading Live to Spoof"
        );
        (
            Verdict::Spoof,
            "IR PAD cue flags a spoof; use your password".into(),
            irlume_liveness::DenyCause::Other,
        )
    } else {
        (verdict, reason, deny_cause)
    }
}

/// The shipped ViT PAD 5-frame-median vote (ADR-0013). Pure decision core of
/// [`Engine`]'s `vit_pad_votes_deny`: appends `score` to `scores`, then denies
/// only when the last [`VIT_PAD_VOTE_N`] scores have a median at or above
/// [`VIT_PAD_THRESHOLD`]. Fewer than N scores abstain (a presentation denied
/// in <N frames never had its vote), and the window SLIDES: the 6th score
/// drops the 1st, so a sustained attack denies on every full window while a
/// single outlier frame can never carry a denial alone.
pub fn vit_vote_denies(scores: &[f32]) -> bool {
    let skip = scores.len().saturating_sub(VIT_PAD_VOTE_N);
    let window = &scores[skip..];
    if window.len() < VIT_PAD_VOTE_N {
        return false;
    }
    let mut sorted = window.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    sorted[VIT_PAD_VOTE_N / 2] >= VIT_PAD_THRESHOLD
}

/// IR availability for a caller-selected IR device path.
///
/// The path half answers #281 (the selection, not a racy probe, is the truth);
/// the forced-off half preserves `IRLUME_FORCE_NO_IR=1`, the documented
/// drop-to-convenience override, which must outrank the selection exactly as
/// it outranks `capabilities()` — the first cut of #282 overwrote it and
/// silently re-secured a forced-convenience machine whose IR node existed.
fn selected_ir_available(ir: &str) -> bool {
    ir_selection_available(
        std::path::Path::new(ir).exists(),
        irlume_camera::ir_forced_off(),
    )
}

/// The decision itself, as a value: testable without touching the
/// process-wide override the engine test suite keeps set.
fn ir_selection_available(ir_exists: bool, forced_off: bool) -> bool {
    ir_exists && !forced_off
}

/// Should a top-level Uncertain verdict deny before either matching path?
///
/// Yes for every Uncertain EXCEPT the dark-login shape: no RGB embedding
/// while an IR embedding exists. The cross-spectrum gate cannot say Live
/// without an RGB face, so that shape always arrives as Uncertain, and
/// short-circuiting it made the dark IR-only path unreachable in the exact
/// condition it exists for (#284; observed live 2026-08-05: rgb faces=0, ir
/// faces=1 at 0.92, emitter lit, denied "no face in RGB"). The dark branch
/// re-derives its own verdict via evaluate_ir_only, so nothing is granted on
/// the strength of the Uncertain that fell through.
fn uncertain_short_circuits(
    verdict: Verdict,
    has_rgb_embedding: bool,
    has_ir_embedding: bool,
) -> bool {
    let dark_login_shape = has_ir_embedding && !has_rgb_embedding;
    verdict == Verdict::Uncertain && !dark_login_shape
}

/// Highest-scoring detection: the face every pipeline stage keys on when a
/// frame holds more than one.
fn top_detection(faces: &[Detection]) -> Option<&Detection> {
    faces.iter().max_by(|a, b| a.score.total_cmp(&b.score))
}

/// Whether captures on this RGB+IR pair should run one stream at a time, and
/// where that answer came from. Order of authority: the explicit env
/// override, then a context-bound v2 qualification for THIS exact pairing,
/// stream tuple, and USB connection, then the sequential default.
///
/// One resolver for every consumer, because the two halves of the answer must
/// agree: the ASSESS path uses it to order its reads, and the ENROLL path
/// uses it to decide whether both streams may be armed at once. When they
/// disagreed, "sequential" ordered the reads of two streams that were both
/// live anyway, which on a bandwidth-starved camera is indistinguishable
/// from concurrent (#187).
#[derive(Clone, Debug, PartialEq, Eq)]
struct CaptureModeSelection {
    sequential: bool,
    source: &'static str,
    runtime_key: Option<String>,
    runtime_contract: Option<irlume_camera::RuntimePairContract>,
    qualification_state: irlume_common::diagnostics::QualificationState,
    qualification_reason: Option<irlume_common::diagnostics::QualificationReason>,
    authoritative_rate_shortfalls: Option<irlume_common::diagnostics::RateShortfallsByArm>,
    latest_attempt_rate_shortfalls: Option<irlume_common::diagnostics::RateShortfallsByArm>,
    operation_demoted: std::cell::Cell<bool>,
}

impl CaptureModeSelection {
    fn is_sequential(&self) -> bool {
        self.sequential || self.operation_demoted.get()
    }

    fn active_source(&self) -> &'static str {
        if self.operation_demoted.get() {
            RUNTIME_CAPTURE_MODE_SOURCE
        } else {
            self.source
        }
    }

    fn demote_operation(&self) {
        self.operation_demoted.set(true);
    }
}

/// Daemon-facing active scheduling status for one exact open camera pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureModeStatus {
    pub mode: CaptureMode,
    pub source: &'static str,
    pub runtime_context: Option<String>,
    pub qualification_state: String,
    pub qualification_reason: Option<String>,
    pub qualification_context: Option<serde_json::Value>,
    pub runtime_degradation: Option<String>,
}

/// Resolve the same exact-open-pair policy authentication and enrollment use.
#[must_use]
pub fn capture_mode_status_from_cameras(
    rgb: &irlume_camera::RgbCamera,
    ir: &irlume_camera::IrCamera,
) -> CaptureModeStatus {
    let selection = capture_mode_selection(rgb, ir);
    let stored = irlume_camera::stored_capture_qualification_state_from_cameras(rgb, ir);
    let (qualification_state, qualification_reason) = match stored {
        Ok(state) => match state.resolution {
            QualificationResolution::ConcurrentQualified => ("qualified_concurrent", None),
            QualificationResolution::SequentialRequired(reason) => (
                "measured_sequential",
                Some(
                    match reason {
                        SequentialReason::ConcurrentUnavailable => "concurrent_unavailable",
                        SequentialReason::DeliveredRateShortfall => "delivered_rate_shortfall",
                        SequentialReason::SignalLoss => "signal_loss",
                        SequentialReason::InvalidProvenance => "invalid_provenance",
                    }
                    .into(),
                ),
            ),
            QualificationResolution::Unqualified(
                irlume_camera::capture_qualification::QualificationMismatch::NoAuthority,
            ) => match state.last_attempt_outcome {
                Some(AttemptOutcome::Inconclusive(reason)) => (
                    "inconclusive",
                    Some(
                        match reason {
                            InconclusiveReason::IncompleteRounds => "incomplete_rounds",
                            InconclusiveReason::DimScene => "dim_scene",
                            InconclusiveReason::ContractDrift => "contract_drift",
                            InconclusiveReason::MissingProvenance => "missing_provenance",
                        }
                        .into(),
                    ),
                ),
                _ => (
                    "unqualified_no_authority",
                    Some("no stored authority".into()),
                ),
            },
            QualificationResolution::Unqualified(
                irlume_camera::capture_qualification::QualificationMismatch::ContextChanged,
            ) => (
                "unqualified_context_changed",
                Some("stored authority does not match the live context".into()),
            ),
        },
        Err(error) => ("unreadable", Some(error.to_string())),
    };
    let qualification_context = selection
        .runtime_contract
        .as_ref()
        .and_then(|contract| serde_json::to_value(contract.context()).ok());
    let runtime_degradation = selection.runtime_key.as_deref().and_then(|key| {
        with_runtime_capture_health(|health| health.degradation(key))
            .map(|reason| reason.as_str().to_owned())
    });
    CaptureModeStatus {
        mode: if selection.is_sequential() {
            CaptureMode::Sequential
        } else {
            CaptureMode::Concurrent
        },
        source: selection.source,
        runtime_context: selection.runtime_key,
        qualification_state: qualification_state.into(),
        qualification_reason,
        qualification_context,
        runtime_degradation,
    }
}

struct AuthenticationCaptureContext<'a> {
    mode: Option<&'a CaptureModeSelection>,
    operation: Option<&'a irlume_camera::lease::CameraOperationSession>,
    held_pair_failed: Option<&'a mut bool>,
    diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
}

enum CapturePathError {
    ConcurrentPair(irlume_common::Error),
    Other(irlume_common::Error),
}

impl CapturePathError {
    fn into_inner(self) -> irlume_common::Error {
        match self {
            Self::ConcurrentPair(error) | Self::Other(error) => error,
        }
    }

    fn cause(&self) -> irlume_common::OutcomeCause {
        match self {
            Self::ConcurrentPair(error) | Self::Other(error) => error.cause(),
        }
    }
}

impl From<irlume_common::Error> for CapturePathError {
    fn from(error: irlume_common::Error) -> Self {
        Self::Other(error)
    }
}

fn concurrent_setup_error(
    mode: Option<&CaptureModeSelection>,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    reason: RuntimeDegradation,
    error: irlume_common::Error,
) -> CapturePathError {
    if matches!(
        error,
        irlume_common::Error::Preempted(_) | irlume_common::Error::DeadlineExpired
    ) {
        return CapturePathError::Other(error);
    }
    irlume_common::dlog!("concurrent assessment setup failed ({reason:?}): {error}");
    emit_capture_fallback(reason, diagnostics);
    if let Some(selection) = mode {
        if pair_rate_failure_is_degradation(selection) {
            if let Some(key) = selection.runtime_key.as_deref() {
                trip_runtime_capture_health(key, reason);
            }
        }
    }
    CapturePathError::ConcurrentPair(error)
}

fn unavailable_capture_mode_selection() -> CaptureModeSelection {
    let (requested_sequential, requested_source) = capture_mode_decision(
        std::env::var("IRLUME_SEQUENTIAL_CAPTURE").ok().as_deref(),
        None,
    );
    let source = if requested_sequential {
        requested_source
    } else {
        RUNTIME_CAPTURE_MODE_SOURCE
    };
    CaptureModeSelection {
        sequential: true,
        source,
        runtime_key: None,
        runtime_contract: None,
        qualification_state: irlume_common::diagnostics::QualificationState::Unreadable,
        qualification_reason: Some(
            irlume_common::diagnostics::QualificationReason::StoreUnreadable,
        ),
        authoritative_rate_shortfalls: None,
        latest_attempt_rate_shortfalls: None,
        operation_demoted: std::cell::Cell::new(false),
    }
}

/// The capture selection for a DELIBERATE RGB-only enrollment: sequential by
/// construction (one camera, one stream), labeled so it can never be misread
/// as "no stored qualification decided this" the way `unavailable_capture_mode_selection`'s
/// `from default` was (#618). This is a choice, not an availability failure.
fn rgb_only_enrollment_capture_mode_selection() -> CaptureModeSelection {
    CaptureModeSelection {
        sequential: true,
        source: RGB_ONLY_ENROLLMENT_CAPTURE_MODE_SOURCE,
        runtime_key: None,
        runtime_contract: None,
        // The share-safe vocabulary has no "IR skipped by request" state; the
        // operation genuinely runs RGB-only, which is what NoIrPair names.
        qualification_state: irlume_common::diagnostics::QualificationState::NoIrPair,
        qualification_reason: None,
        authoritative_rate_shortfalls: None,
        latest_attempt_rate_shortfalls: None,
        operation_demoted: std::cell::Cell::new(false),
    }
}

fn capture_mode_selection(
    rgb_camera: &irlume_camera::RgbCamera,
    ir_camera: &irlume_camera::IrCamera,
) -> CaptureModeSelection {
    capture_mode_selection_with_diagnostics(rgb_camera, ir_camera, &())
}

fn capture_mode_selection_with_diagnostics(
    rgb_camera: &irlume_camera::RgbCamera,
    ir_camera: &irlume_camera::IrCamera,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) -> CaptureModeSelection {
    let runtime_contract =
        match irlume_camera::runtime_pair_contract_from_cameras(rgb_camera, ir_camera) {
            Ok(contract) => contract,
            Err(error) => {
                irlume_common::dlog!(
                    "live pair contract unavailable ({error}); selecting one-at-a-time capture"
                );
                return unavailable_capture_mode_selection();
            }
        };
    let (
        stored,
        runtime_key,
        qualification_state,
        qualification_reason,
        authoritative_rate_shortfalls,
        latest_attempt_rate_shortfalls,
    ) = match irlume_camera::stored_capture_qualification_state_from_cameras(rgb_camera, ir_camera)
    {
        Ok(state) => {
            diagnostics.emit_share_safe(diagnostic_qualification_event(&state));
            let (qualification_state, qualification_reason) =
                diagnostic_qualification_state(&state);
            let stored = match state.resolution {
                    irlume_camera::capture_qualification::QualificationResolution::ConcurrentQualified => {
                        Some(irlume_camera::CaptureMode::Concurrent)
                    }
                    irlume_camera::capture_qualification::QualificationResolution::SequentialRequired(
                        _,
                    ) => Some(irlume_camera::CaptureMode::Sequential),
                    irlume_camera::capture_qualification::QualificationResolution::Unqualified(
                        _,
                    ) => None,
                };
            (
                stored,
                Some(state.runtime_key),
                qualification_state,
                qualification_reason,
                state.authoritative_rate_shortfalls,
                state.latest_attempt_rate_shortfalls,
            )
        }
        Err(error) => {
            diagnostics.emit_share_safe(
                irlume_common::diagnostics::ShareSafeEventKind::QualificationChanged {
                    state: irlume_common::diagnostics::QualificationState::Unreadable,
                    reason: Some(irlume_common::diagnostics::QualificationReason::StoreUnreadable),
                },
            );
            irlume_common::dlog!(
                "capture qualification unreadable ({error}); selecting one-at-a-time capture"
            );
            (
                None,
                None,
                irlume_common::diagnostics::QualificationState::Unreadable,
                Some(irlume_common::diagnostics::QualificationReason::StoreUnreadable),
                None,
                None,
            )
        }
    };
    let env = std::env::var("IRLUME_SEQUENTIAL_CAPTURE").ok();
    let selected = capture_mode_decision(env.as_deref(), stored);
    let selected = with_runtime_capture_health(|health| {
        apply_runtime_capture_health(selected, runtime_key.as_deref(), health)
    });
    CaptureModeSelection {
        sequential: selected.0,
        source: selected.1,
        runtime_key,
        runtime_contract: Some(runtime_contract),
        qualification_state,
        qualification_reason,
        authoritative_rate_shortfalls,
        latest_attempt_rate_shortfalls,
        operation_demoted: std::cell::Cell::new(false),
    }
}

fn standalone_capture_mode_selection(rgb_dev: &str, ir_dev: &str) -> CaptureModeSelection {
    let operation = match irlume_camera::lease::acquire_camera_operation(
        &[rgb_dev, ir_dev],
        irlume_camera::lease::CameraOperationKind::Diagnostics,
        std::time::Duration::from_secs(2),
    ) {
        Ok(operation) => operation,
        Err(error) => {
            irlume_common::dlog!(
                "capture qualification operation unavailable ({error}); selecting one-at-a-time capture"
            );
            return unavailable_capture_mode_selection();
        }
    };
    match (operation.open_rgb(rgb_dev), operation.open_ir(ir_dev)) {
        (Ok(rgb), Ok(ir)) => capture_mode_selection(&rgb, &ir),
        _ => unavailable_capture_mode_selection(),
    }
}

/// The decision itself, pure over its two observations so every arm is
/// testable without a camera or an environment mutation: a set env var
/// decides alone (even when it says concurrent, because setting it is an
/// explicit instruction and the stored answer must not outrank it), then the
/// stored per-camera measurement, then the sequential default.
///
/// Sequential is the unmeasured fallback because the wrong-direction costs
/// are lopsided (camera-stack research, 2026-08-07). A wrong concurrent
/// default broke an enrollment outright on the Brio (#308: STREAMON
/// succeeds, no RGB frame ever arrives, the queue dies with QBUF EINVAL)
/// and dims the NexiGo's RGB to 42-56% of its real brightness in a lit
/// room without any error at all. A wrong sequential default costs 0.7 s
/// (ASUS) to 1.3 s (NexiGo) of capture latency, and only until a measured
/// verdict is stored; enrollment now probes an unmeasured pair, so most
/// installs leave this arm at their first enrollment (#340).
fn capture_mode_decision(
    env: Option<&str>,
    stored: Option<irlume_camera::CaptureMode>,
) -> (bool, &'static str) {
    match env {
        Some(v) => (v.trim() == "1", ENV_CAPTURE_MODE_SOURCE),
        None => match stored {
            Some(m) => (
                m == irlume_camera::CaptureMode::Sequential,
                STORED_CAPTURE_MODE_SOURCE,
            ),
            None => (true, "default"),
        },
    }
}

/// May the cross-spectrum self-heal recapture RGB on its own?
///
/// Pure over its five observations, so the one clause that keeps costing
/// people their enrolment is testable without a camera.
///
/// The first four are the degradation signature: the overlapped RGB frame lost
/// the face, IR kept it (so the user is present), the capture was concurrent,
/// and RGB has not already been re-fetched.
///
/// `held_sessions` is the clause this function exists for. The recapture is a
/// STANDALONE reopen of the RGB node. Paired assessments hold both streams
/// through inference, so under held sessions it opens a device this very
/// process is already streaming. Most UVC modules permit that second open and
/// nothing is visible; a module that answers EBUSY fails the enrolment outright,
/// which is #187: a Chicony 04f2:b874 that never completed one capture cycle and
/// reported the camera busy. The hard retry a hundred lines above already
/// refuses a standalone reopen for exactly this reason and says so; this path
/// was written later and did not inherit the rule.
///
/// Skipping the recovery when sessions are held costs little: the caller is a
/// loop that captures repeatedly, so the next scan gets a fresh pair of frames
/// anyway. Per-capture assessments can still use the standalone recovery.
fn self_heal_may_recapture(
    rgb_lost_the_face: bool,
    ir_kept_the_face: bool,
    sequential: bool,
    rgb_hard_retried: bool,
    held_sessions: bool,
) -> bool {
    rgb_lost_the_face && ir_kept_the_face && !sequential && !rgb_hard_retried && !held_sessions
}

/// The `mode_source` string [`capture_mode_decision`] returns when the operator
/// set the env var. Named once so the guard that refuses to LEARN from an
/// operator-forced mode binds to the same spelling that produces it, instead of
/// two string literals that a rename would silently separate.
const ENV_CAPTURE_MODE_SOURCE: &str = "IRLUME_SEQUENTIAL_CAPTURE";
const STORED_CAPTURE_MODE_SOURCE: &str = "qualification-v2";
const RUNTIME_CAPTURE_MODE_SOURCE: &str = "runtime-health";
/// The `mode_source` the deliberate RGB-only enrollment selection carries, so
/// the enroll journal can never read it as the unmeasured default (#618: the
/// `from default` line was read as the stored qualification failing to load).
const RGB_ONLY_ENROLLMENT_CAPTURE_MODE_SOURCE: &str = "rgb-only-enrollment";

/// Evidence that makes this daemon process stop attempting concurrent capture
/// for one exact qualification context. This is deliberately not serialized:
/// a live authentication failure is useful immediate safety evidence, but it
/// is not a controlled A/B qualification and therefore must not rewrite the
/// durable hardware verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimeDegradation {
    ConcurrentCaptureFailure,
    PairArmFailure,
    PairRateEstablishmentFailure,
    MissingRuntimeContract,
    CameraGenerationChanged,
    StreamContractMismatch,
    DeliveredRateShortfall,
    ContinuityLoss,
    ActiveIrMissing,
    ConfirmedSignalLoss,
}

#[derive(Debug, Default)]
struct RuntimeCaptureHealth {
    demoted: std::collections::HashMap<String, RuntimeDegradation>,
}

impl RuntimeCaptureHealth {
    fn trip(&mut self, context_key: &str, reason: RuntimeDegradation) -> bool {
        match self.demoted.entry(context_key.to_owned()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(reason);
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => false,
        }
    }

    fn requires_sequential(&self, context_key: &str) -> bool {
        self.demoted.contains_key(context_key)
    }

    fn degradation(&self, context_key: &str) -> Option<RuntimeDegradation> {
        self.demoted.get(context_key).copied()
    }

    fn reset(&mut self, context_key: &str) -> bool {
        self.demoted.remove(context_key).is_some()
    }

    fn clear(&mut self) -> usize {
        let cleared = self.demoted.len();
        self.demoted.clear();
        cleared
    }
}

impl RuntimeDegradation {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrentCaptureFailure => "concurrent_capture_failure",
            Self::PairArmFailure => "pair_arm_failure",
            Self::PairRateEstablishmentFailure => "pair_rate_establishment_failure",
            Self::MissingRuntimeContract => "missing_runtime_contract",
            Self::CameraGenerationChanged => "camera_generation_changed",
            Self::StreamContractMismatch => "stream_contract_mismatch",
            Self::DeliveredRateShortfall => "delivered_rate_shortfall",
            Self::ContinuityLoss => "continuity_loss",
            Self::ActiveIrMissing => "active_ir_missing",
            Self::ConfirmedSignalLoss => "confirmed_signal_loss",
        }
    }
}

/// Apply process-local health after the explicit/stored/default authority
/// decision. An explicit environment override remains authoritative; health
/// only narrows an otherwise-qualified concurrent schedule to the safe one.
fn apply_runtime_capture_health(
    selected: (bool, &'static str),
    context_key: Option<&str>,
    health: &RuntimeCaptureHealth,
) -> (bool, &'static str) {
    if selected.0 || selected.1 == ENV_CAPTURE_MODE_SOURCE {
        return selected;
    }
    match context_key {
        Some(key) if health.requires_sequential(key) => (true, RUNTIME_CAPTURE_MODE_SOURCE),
        _ => selected,
    }
}

static RUNTIME_CAPTURE_HEALTH: std::sync::OnceLock<std::sync::Mutex<RuntimeCaptureHealth>> =
    std::sync::OnceLock::new();

/// Trips and resets of process-local capture health that changed it.
static RUNTIME_CAPTURE_HEALTH_CHANGES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// How many times process-local capture health has changed since this
/// process started: a first trip for a camera context, or a reset that
/// cleared one. The capture schedule every account reads may have changed
/// when this moves, so irlumed tells its readers to refresh.
#[must_use]
pub fn runtime_capture_health_changes() -> u64 {
    RUNTIME_CAPTURE_HEALTH_CHANGES.load(std::sync::atomic::Ordering::Relaxed)
}

fn with_runtime_capture_health<T>(use_health: impl FnOnce(&RuntimeCaptureHealth) -> T) -> T {
    let health = RUNTIME_CAPTURE_HEALTH
        .get_or_init(|| std::sync::Mutex::new(RuntimeCaptureHealth::default()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    use_health(&health)
}

fn trip_runtime_capture_health(context_key: &str, reason: RuntimeDegradation) {
    let first = {
        let mut health = RUNTIME_CAPTURE_HEALTH
            .get_or_init(|| std::sync::Mutex::new(RuntimeCaptureHealth::default()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        health.trip(context_key, reason)
    };
    if first {
        RUNTIME_CAPTURE_HEALTH_CHANGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        eprintln!(
            "irlumed: concurrent capture degraded for this exact camera context; using \
             one-at-a-time RGB then IR capture until this daemon restarts or the context changes"
        );
    }
}

/// Clear process-local degradation after a controlled tune publishes fresh
/// durable evidence. This never changes qualification records.
pub fn reset_runtime_capture_health(context_key: &str) {
    let mut health = RUNTIME_CAPTURE_HEALTH
        .get_or_init(|| std::sync::Mutex::new(RuntimeCaptureHealth::default()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if health.reset(context_key) {
        RUNTIME_CAPTURE_HEALTH_CHANGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Clear every process-local runtime capture degradation entry.
///
/// Returns the number of entries cleared and bumps
/// [`runtime_capture_health_changes`] whenever at least one entry was cleared
/// so `irlumed` refreshes cached capture schedules.
pub fn clear_runtime_capture_health() -> usize {
    let cleared = {
        let mut health = RUNTIME_CAPTURE_HEALTH
            .get_or_init(|| std::sync::Mutex::new(RuntimeCaptureHealth::default()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        health.clear()
    };
    if cleared > 0 {
        RUNTIME_CAPTURE_HEALTH_CHANGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    cleared
}

/// Bounded window after host suspend-resume during which transient camera-open
/// errors (`ENODEV`/`EIO`/etc.) retry with exponential backoff before failing.
pub(crate) const RESUME_BACKOFF_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);

const RESUME_BACKOFF_STEPS_MS: [u64; 4] = [50, 100, 200, 250];
const RESUME_BACKOFF_SLEEP_SLICE: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostResumeWindow {
    started_at: std::time::Instant,
    suspend_offset: Option<std::time::Duration>,
}

fn last_host_resume_slot() -> &'static std::sync::Mutex<Option<HostResumeWindow>> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<Option<HostResumeWindow>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(None))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_LAST_HOST_RESUME_AT: std::cell::Cell<Option<HostResumeWindow>> =
        const { std::cell::Cell::new(None) };
}

pub(crate) fn record_host_resume_at(
    slot: &std::sync::Mutex<Option<HostResumeWindow>>,
    now: std::time::Instant,
    suspend_offset: Option<std::time::Duration>,
    is_explicit: bool,
) {
    let mut guard = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !is_explicit {
        if let Some(prev) = *guard {
            if now.saturating_duration_since(prev.started_at) < RESUME_BACKOFF_WINDOW {
                // Only re-arm inside an active monotonic-time window when the
                // boottime-minus-monotonic clock offset proves a distinct new
                // suspend cycle occurred (monotonic pauses during sleep).
                let distinct_cycle = matches!(
                    (prev.suspend_offset, suspend_offset),
                    (Some(prev_off), Some(new_off))
                        if new_off.saturating_sub(prev_off) >= irlume_camera::SUSPEND_GAP_THRESHOLD
                );
                if !distinct_cycle {
                    return;
                }
            }
        }
    }
    *guard = Some(HostResumeWindow {
        started_at: now,
        suspend_offset,
    });
}

pub(crate) fn resume_backoff_deadline_at(
    slot: &std::sync::Mutex<Option<HostResumeWindow>>,
    now: std::time::Instant,
) -> Option<std::time::Instant> {
    let resumed = *slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    resumed
        .and_then(|w| w.started_at.checked_add(RESUME_BACKOFF_WINDOW))
        .filter(|&end| now < end)
}

fn resume_backoff_deadline(now: std::time::Instant) -> Option<std::time::Instant> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(end) = TEST_LAST_HOST_RESUME_AT.with(|cell| {
        cell.get()
            .and_then(|w| w.started_at.checked_add(RESUME_BACKOFF_WINDOW))
            .filter(|&end| now < end)
    }) {
        return Some(end);
    }
    resume_backoff_deadline_at(last_host_resume_slot(), now)
}

fn resume_open_backoff_enabled() -> bool {
    !matches!(
        std::env::var("IRLUME_RESUME_OPEN_BACKOFF"),
        Ok(v) if v.trim() == "0"
    )
}

pub(crate) fn is_transient_resume_open_error(error: &irlume_common::Error) -> bool {
    irlume_camera::is_transient_resume_open_error(error)
}

fn should_retry_pair_resume_open<R, I>(
    rgb: &irlume_common::Result<R>,
    ir: &irlume_common::Result<I>,
) -> bool {
    match (rgb, ir) {
        (Ok(_), Ok(_)) => false,
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => is_transient_resume_open_error(err),
        (Err(rgb_err), Err(ir_err)) => {
            is_transient_resume_open_error(rgb_err) && is_transient_resume_open_error(ir_err)
        }
    }
}

pub(crate) fn open_pair_with_resume_backoff<R, I>(
    resume_deadline: Option<std::time::Instant>,
    auth_deadline: Option<std::time::Instant>,
    enabled: bool,
    mut attempt: impl FnMut() -> (irlume_common::Result<R>, irlume_common::Result<I>),
    mut now: impl FnMut() -> std::time::Instant,
    mut sleep: impl FnMut(std::time::Duration),
    mut check_active: impl FnMut() -> irlume_common::Result<()>,
) -> irlume_common::Result<(irlume_common::Result<R>, irlume_common::Result<I>)> {
    if !enabled {
        return Ok(attempt());
    }
    let Some(resume_end) = resume_deadline else {
        return Ok(attempt());
    };
    let started = now();
    let cap = started
        .checked_add(RESUME_BACKOFF_WINDOW)
        .map_or(resume_end, |hard| resume_end.min(hard));
    let cap = auth_deadline.map_or(cap, |end| cap.min(end));
    let mut step = 0usize;
    loop {
        let (rgb, ir) = attempt();
        if !should_retry_pair_resume_open(&rgb, &ir) {
            return Ok((rgb, ir));
        }
        check_active()?;
        let remaining = cap.saturating_duration_since(now());
        if remaining.is_zero() {
            return Ok((rgb, ir));
        }
        // Release any half-opened handle before waiting so no camera fd is held
        // across backoff sleeps.
        drop(rgb);
        drop(ir);
        let delay_ms = RESUME_BACKOFF_STEPS_MS[step.min(RESUME_BACKOFF_STEPS_MS.len() - 1)];
        step = step.saturating_add(1);
        let delay = std::time::Duration::from_millis(delay_ms).min(remaining);
        sleep(delay);
        check_active()?;
    }
}

pub(crate) fn open_rgb_with_resume_backoff<R>(
    resume_deadline: Option<std::time::Instant>,
    auth_deadline: Option<std::time::Instant>,
    enabled: bool,
    mut attempt: impl FnMut() -> irlume_common::Result<R>,
    mut now: impl FnMut() -> std::time::Instant,
    mut sleep: impl FnMut(std::time::Duration),
    mut check_active: impl FnMut() -> irlume_common::Result<()>,
) -> irlume_common::Result<irlume_common::Result<R>> {
    if !enabled {
        return Ok(attempt());
    }
    let Some(resume_end) = resume_deadline else {
        return Ok(attempt());
    };
    let started = now();
    let cap = started
        .checked_add(RESUME_BACKOFF_WINDOW)
        .map_or(resume_end, |hard| resume_end.min(hard));
    let cap = auth_deadline.map_or(cap, |end| cap.min(end));
    let mut step = 0usize;
    loop {
        let res = attempt();
        let Err(ref err) = res else {
            return Ok(res);
        };
        if !is_transient_resume_open_error(err) {
            return Ok(res);
        }
        check_active()?;
        let remaining = cap.saturating_duration_since(now());
        if remaining.is_zero() {
            return Ok(res);
        }
        drop(res);
        let delay_ms = RESUME_BACKOFF_STEPS_MS[step.min(RESUME_BACKOFF_STEPS_MS.len() - 1)];
        step = step.saturating_add(1);
        let delay = std::time::Duration::from_millis(delay_ms).min(remaining);
        sleep(delay);
        check_active()?;
    }
}

fn sleep_cancellable(
    delay: std::time::Duration,
    cancelled: Option<&std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    deadline: std::time::Instant,
) {
    let end = std::time::Instant::now()
        .checked_add(delay)
        .map_or(deadline, |t| t.min(deadline));
    loop {
        if cancelled.is_some_and(|signal| signal()) {
            return;
        }
        let remaining = end.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        std::thread::sleep(remaining.min(RESUME_BACKOFF_SLEEP_SLICE));
    }
}

pub(crate) fn resolve_resume_backoff_sleep_cap(
    started: std::time::Instant,
    resume_deadline: Option<std::time::Instant>,
    auth_deadline: Option<std::time::Instant>,
) -> std::time::Instant {
    let bounded_resume = resume_deadline.map(|end| {
        started
            .checked_add(RESUME_BACKOFF_WINDOW)
            .map_or(end, |hard| end.min(hard))
    });
    match (bounded_resume, auth_deadline) {
        (Some(r), Some(a)) => r.min(a),
        (Some(r), None) => r,
        (None, Some(a)) => a,
        (None, None) => started,
    }
}

/// Record an explicit host suspend-resume notification (e.g. `logind`
/// `PrepareForSleep(false)`), arming the bounded 10 s post-resume camera-open
/// backoff window before advancing `SuspendTracker` so concurrent auth calls
/// never observe a gapless no-backoff race, and clearing stale camera and
/// capture-health caches without opening any camera device (#603).
pub fn notify_host_resumed() {
    let offset = irlume_camera::suspend_clock_offset();
    record_host_resume_at(
        last_host_resume_slot(),
        std::time::Instant::now(),
        offset,
        true,
    );
    irlume_camera::mark_suspend_resumed();
    let cleared = clear_runtime_capture_health();
    irlume_common::dlog!(
        "suspend: host resume notified; cleared camera caches and {} runtime capture health entry(s)",
        cleared
    );
}

#[cfg(any(test, feature = "test-support"))]
fn record_thread_local_resume_if_distinct(
    now: std::time::Instant,
    suspend_offset: Option<std::time::Duration>,
) {
    if resume_backoff_deadline_at(last_host_resume_slot(), now).is_some() {
        return;
    }
    TEST_LAST_HOST_RESUME_AT.with(|cell| {
        let keep_existing = cell.get().is_some_and(|prev| {
            now.saturating_duration_since(prev.started_at) < RESUME_BACKOFF_WINDOW
                && !matches!(
                    (prev.suspend_offset, suspend_offset),
                    (Some(prev_off), Some(new_off))
                        if new_off.saturating_sub(prev_off) >= irlume_camera::SUSPEND_GAP_THRESHOLD
                )
        });
        if !keep_existing {
            cell.set(Some(HostResumeWindow {
                started_at: now,
                suspend_offset,
            }));
        }
    });
}

fn handle_suspend_resume_inner(
    detect: impl FnOnce() -> Option<std::time::Duration>,
    #[cfg(any(test, feature = "test-support"))] thread_local_only: bool,
) -> Option<std::time::Duration> {
    let slept = detect()?;
    let cleared = clear_runtime_capture_health();
    let now = std::time::Instant::now();
    let offset = irlume_camera::suspend_clock_offset();
    #[cfg(any(test, feature = "test-support"))]
    if thread_local_only {
        record_thread_local_resume_if_distinct(now, offset);
    } else {
        record_host_resume_at(last_host_resume_slot(), now, offset, false);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    record_host_resume_at(last_host_resume_slot(), now, offset, false);
    irlume_common::dlog!(
        "suspend: detected {} s sleep gap; cleared camera caches and {} runtime capture health entry(s)",
        slept.as_secs(),
        cleared
    );
    Some(slept)
}

fn handle_suspend_resume_with(
    detect: impl FnOnce() -> Option<std::time::Duration>,
) -> Option<std::time::Duration> {
    #[cfg(any(test, feature = "test-support"))]
    {
        handle_suspend_resume_inner(detect, cfg!(test))
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        handle_suspend_resume_inner(detect)
    }
}

/// Lazily detect a host suspend-resume clock gap and invalidate stale
/// process-local camera and runtime capture-health caches.
pub fn handle_suspend_resume_if_needed() -> Option<std::time::Duration> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(slept) = TEST_SUSPEND_GAP.with(std::cell::Cell::take) {
        return handle_suspend_resume_inner(|| Some(slept), true);
    }
    handle_suspend_resume_with(irlume_camera::check_suspend_and_invalidate)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_SUSPEND_GAP: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// RAII guard that arms a single synthetic suspend-resume gap on the current
/// thread and restores both the gap and thread-local resume-backoff state on
/// drop so tests never leak a live 10 s backoff window onto subsequent tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct SyntheticSuspendGapGuard {
    previous: Option<std::time::Duration>,
    previous_resume_at: Option<HostResumeWindow>,
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for SyntheticSuspendGapGuard {
    fn drop(&mut self) {
        TEST_SUSPEND_GAP.with(|cell| cell.set(self.previous));
        TEST_LAST_HOST_RESUME_AT.with(|cell| cell.set(self.previous_resume_at));
    }
}

/// Arm a one-shot synthetic suspend-resume gap on the current thread for tests
/// verifying that camera entrypoints trigger [`handle_suspend_resume_if_needed`].
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[must_use]
pub fn arm_synthetic_suspend_gap_for_test(slept: std::time::Duration) -> SyntheticSuspendGapGuard {
    let previous = TEST_SUSPEND_GAP.with(|cell| cell.replace(Some(slept)));
    let previous_resume_at = TEST_LAST_HOST_RESUME_AT.with(std::cell::Cell::get);
    SyntheticSuspendGapGuard {
        previous,
        previous_resume_at,
    }
}

/// Trip a synthetic runtime capture degradation entry for downstream tests
/// verifying post-suspend cache invalidation.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn trip_runtime_capture_health_for_test(context_key: &str) {
    trip_runtime_capture_health(context_key, RuntimeDegradation::PairArmFailure);
}

#[cfg(test)]
pub(crate) fn runtime_capture_health_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a SUCCESSFUL concurrent capture's provenance evidence carries
/// early warning signs that the next one will fail (#586 proactive
/// degradation). Pure over the three observable warning facts, so the
/// decision is testable without a camera.
///
/// The threshold is deliberately any-single-sign: the #586 testbed showed
/// that once sequence gaps start under concurrent USB isochronous load,
/// they compound (rounds 1-3 clean, then every round fails). Waiting for
/// two or three warning captures means the user eats a failure that could
/// have been avoided. The CURRENT auth completes normally (the frame was
/// usable); the NEXT one goes sequential.
fn successful_capture_shows_degradation_signs(
    rgb_sequence_gap: bool,
    ir_sequence_gap: bool,
    timestamp_discontinuity: bool,
) -> bool {
    rgb_sequence_gap || ir_sequence_gap || timestamp_discontinuity
}

fn concurrent_pair_requires_fallback(
    sequential: bool,
    rgb_failed: bool,
    ir_failed: bool,
    invalid_runtime_contract: bool,
) -> bool {
    !sequential && (rgb_failed || ir_failed || invalid_runtime_contract)
}

fn capture_pair_sequentially<R, I>(
    rgb_capture: impl FnOnce() -> irlume_common::Result<R>,
    ir_capture: impl FnOnce() -> irlume_common::Result<I>,
) -> (irlume_common::Result<R>, irlume_common::Result<Option<I>>) {
    let rgb = rgb_capture();
    if rgb.is_err() {
        return (rgb, Ok(None));
    }
    (rgb, ir_capture().map(Some))
}

fn arm_pair_transactionally<R, I, E>(
    rgb_arm: impl FnOnce() -> Result<R, E>,
    ir_arm: impl FnOnce() -> Result<I, E>,
) -> Result<(R, I), E> {
    let rgb = rgb_arm()?;
    match ir_arm() {
        Ok(ir) => Ok((rgb, ir)),
        Err(error) => {
            drop(rgb);
            Err(error)
        }
    }
}

fn pair_rate_failure_is_degradation(selection: &CaptureModeSelection) -> bool {
    !selection.is_sequential()
        && selection.source != ENV_CAPTURE_MODE_SOURCE
        && selection.runtime_key.is_some()
}

fn demote_after_pair_rate_failure(selection: &mut CaptureModeSelection) {
    demote_after_concurrent_setup_failure(
        selection,
        RuntimeDegradation::PairRateEstablishmentFailure,
    );
}

fn demote_after_pair_arm_failure(selection: &mut CaptureModeSelection) {
    demote_after_concurrent_setup_failure(selection, RuntimeDegradation::PairArmFailure);
}

fn demote_after_concurrent_setup_failure(
    selection: &mut CaptureModeSelection,
    reason: RuntimeDegradation,
) {
    if selection.is_sequential() {
        return;
    }
    if pair_rate_failure_is_degradation(selection) {
        if let Some(context_key) = selection.runtime_key.as_deref() {
            trip_runtime_capture_health(context_key, reason);
        }
    }
    selection.sequential = true;
    selection.operation_demoted.set(true);
    selection.source = RUNTIME_CAPTURE_MODE_SOURCE;
}

fn demote_after_concurrent_capture_failure(selection: &mut CaptureModeSelection) {
    demote_after_concurrent_setup_failure(selection, RuntimeDegradation::ConcurrentCaptureFailure);
}

fn runtime_violation_degradation(
    violation: irlume_camera::RuntimePairViolation,
) -> RuntimeDegradation {
    match violation {
        irlume_camera::RuntimePairViolation::CameraGeneration => {
            RuntimeDegradation::CameraGenerationChanged
        }
        irlume_camera::RuntimePairViolation::StreamContract => {
            RuntimeDegradation::StreamContractMismatch
        }
        irlume_camera::RuntimePairViolation::DeliveredRate => {
            RuntimeDegradation::DeliveredRateShortfall
        }
        irlume_camera::RuntimePairViolation::Continuity => RuntimeDegradation::ContinuityLoss,
        irlume_camera::RuntimePairViolation::ActiveIr => RuntimeDegradation::ActiveIrMissing,
    }
}

fn concurrent_pair_degradation(
    violation: Option<irlume_camera::RuntimePairViolation>,
    missing_runtime_contract: bool,
) -> RuntimeDegradation {
    violation.map_or_else(
        || {
            if missing_runtime_contract {
                RuntimeDegradation::MissingRuntimeContract
            } else {
                RuntimeDegradation::ConcurrentCaptureFailure
            }
        },
        runtime_violation_degradation,
    )
}

/// The error a failed held pair returns to its owner: the winning side's
/// ORIGINAL error (message, typed payload and class preserved, ADR-0030 §5),
/// matching the managed collector's transport. When both sides failed the
/// most specific class wins: `PrivacyShutter` > `CameraBusy` >
/// `CameraUnavailable` / `StartupTimedOut` > everything else. On equal rank
/// the RGB side wins.
fn held_pair_side_error(
    rgb_error: Option<irlume_common::Error>,
    ir_error: Option<irlume_common::Error>,
) -> Option<irlume_common::Error> {
    fn class_rank(error: &irlume_common::Error) -> u8 {
        match error {
            irlume_common::Error::PrivacyShutter(_) => 3,
            irlume_common::Error::CameraBusy(_) => 2,
            irlume_common::Error::CameraUnavailable(_)
            | irlume_common::Error::StartupTimedOut(_) => 1,
            _ => 0,
        }
    }
    match (rgb_error, ir_error) {
        (Some(rgb), Some(ir)) => {
            if class_rank(&ir) > class_rank(&rgb) {
                Some(ir)
            } else {
                Some(rgb)
            }
        }
        (rgb_error, ir_error) => rgb_error.or(ir_error),
    }
}

fn diagnostic_runtime_violation(
    degradation: RuntimeDegradation,
) -> irlume_common::diagnostics::RuntimeViolationLabel {
    use irlume_common::diagnostics::RuntimeViolationLabel as Label;
    match degradation {
        RuntimeDegradation::ConcurrentCaptureFailure => Label::ConcurrentCaptureFailure,
        RuntimeDegradation::PairArmFailure => Label::PairArmFailure,
        RuntimeDegradation::PairRateEstablishmentFailure => Label::PairRateEstablishmentFailure,
        RuntimeDegradation::MissingRuntimeContract => Label::MissingRuntimeContract,
        RuntimeDegradation::CameraGenerationChanged => Label::CameraGenerationChanged,
        RuntimeDegradation::StreamContractMismatch => Label::StreamContractMismatch,
        RuntimeDegradation::DeliveredRateShortfall => Label::DeliveredRateShortfall,
        RuntimeDegradation::ContinuityLoss => Label::ContinuityLoss,
        RuntimeDegradation::ActiveIrMissing => Label::ActiveIrMissing,
        RuntimeDegradation::ConfirmedSignalLoss => Label::ConfirmedSignalLoss,
    }
}

fn emit_capture_schedule(
    selection: &CaptureModeSelection,
    ir_available: bool,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) {
    use irlume_common::diagnostics::ShareSafeEventKind;
    let (schedule, source) = diagnostic_capture_schedule(selection, ir_available);
    diagnostics.emit_share_safe(ShareSafeEventKind::CaptureScheduleSelected { schedule, source });
}

/// Re-announce the unchanged schedule at each grace-window attempt: the
/// attempt loop runs several captures under one selection, and offline
/// segment classification needs a marker per attempt so a self-heal
/// fallback's boundary ends at the next attempt rather than at the
/// operation's end (#1147).
fn emit_attempt_schedule(
    selection: &CaptureModeSelection,
    ir_available: bool,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) {
    emit_capture_schedule(selection, ir_available, diagnostics);
}

fn diagnostic_capture_schedule(
    selection: &CaptureModeSelection,
    ir_available: bool,
) -> (
    irlume_common::diagnostics::CaptureSchedule,
    irlume_common::diagnostics::CaptureScheduleSource,
) {
    use irlume_common::diagnostics::{CaptureSchedule, CaptureScheduleSource};
    let schedule = if selection.is_sequential() {
        CaptureSchedule::Sequential
    } else {
        CaptureSchedule::Concurrent
    };
    let source = if !ir_available {
        CaptureScheduleSource::NoIrPair
    } else {
        match selection.active_source() {
            ENV_CAPTURE_MODE_SOURCE => CaptureScheduleSource::EnvironmentOverride,
            STORED_CAPTURE_MODE_SOURCE => CaptureScheduleSource::StoredQualification,
            RUNTIME_CAPTURE_MODE_SOURCE => CaptureScheduleSource::RuntimeHealth,
            _ => CaptureScheduleSource::SequentialDefault,
        }
    };
    (schedule, source)
}

fn diagnostic_capture_status(
    selection: &CaptureModeSelection,
    ir_available: bool,
    runtime_context: Option<irlume_common::diagnostics::DigestToken>,
    qualification_context: Option<irlume_common::diagnostics::DigestToken>,
    runtime_degradation: Option<irlume_common::diagnostics::RuntimeViolationLabel>,
) -> irlume_common::diagnostics::CaptureStatus {
    let (schedule, source) = diagnostic_capture_schedule(selection, ir_available);
    irlume_common::diagnostics::CaptureStatus {
        schedule,
        source,
        runtime_context,
        qualification_state: selection.qualification_state,
        qualification_reason: selection.qualification_reason,
        qualification_context,
        runtime_degradation,
        authoritative_rate_shortfalls: selection.authoritative_rate_shortfalls.clone(),
        latest_attempt_rate_shortfalls: selection.latest_attempt_rate_shortfalls.clone(),
    }
}

fn diagnostic_qualification_event(
    state: &irlume_camera::StoredCaptureQualificationState,
) -> irlume_common::diagnostics::ShareSafeEventKind {
    let (state_label, reason) = diagnostic_qualification_state(state);
    irlume_common::diagnostics::ShareSafeEventKind::QualificationChanged {
        state: state_label,
        reason,
    }
}

fn diagnostic_qualification_state(
    state: &irlume_camera::StoredCaptureQualificationState,
) -> (
    irlume_common::diagnostics::QualificationState,
    Option<irlume_common::diagnostics::QualificationReason>,
) {
    use irlume_camera::capture_qualification::QualificationMismatch;
    use irlume_common::diagnostics::{QualificationReason as Reason, QualificationState as State};
    match state.resolution {
        QualificationResolution::ConcurrentQualified => (State::QualifiedConcurrent, None),
        QualificationResolution::SequentialRequired(reason) => (
            State::MeasuredSequential,
            Some(match reason {
                SequentialReason::ConcurrentUnavailable => Reason::ConcurrentUnavailable,
                SequentialReason::DeliveredRateShortfall => Reason::DeliveredRateShortfall,
                SequentialReason::SignalLoss => Reason::SignalLoss,
                SequentialReason::InvalidProvenance => Reason::InvalidProvenance,
            }),
        ),
        QualificationResolution::Unqualified(QualificationMismatch::ContextChanged) => (
            State::UnqualifiedContextChanged,
            Some(Reason::ContextChanged),
        ),
        QualificationResolution::Unqualified(QualificationMismatch::NoAuthority) => {
            match state.last_attempt_outcome {
                Some(AttemptOutcome::Inconclusive(reason)) => (
                    State::Inconclusive,
                    Some(match reason {
                        InconclusiveReason::IncompleteRounds => Reason::IncompleteRounds,
                        InconclusiveReason::DimScene => Reason::DimScene,
                        InconclusiveReason::ContractDrift => Reason::ContractDrift,
                        InconclusiveReason::MissingProvenance => Reason::MissingProvenance,
                    }),
                ),
                _ => (
                    State::UnqualifiedNoAuthority,
                    Some(Reason::NoStoredAuthority),
                ),
            }
        }
    }
}

fn emit_capture_context(
    selection: &CaptureModeSelection,
    ir_available: bool,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) {
    use irlume_common::diagnostics::{
        CameraRoleLabel, DigestToken, QualificationState, ShareSafeEventKind,
    };
    emit_capture_schedule(selection, ir_available, diagnostics);
    if let Some(contract) = selection.runtime_contract.as_ref() {
        if let (Ok(cameras), Ok(runtime_context)) = (
            contract.diagnostic_camera_contexts(),
            DigestToken::from_sha256_hex(contract.runtime_key()),
        ) {
            let qualification_context = cameras[0].qualification_token;
            let runtime_degradation = selection.runtime_key.as_deref().and_then(|key| {
                with_runtime_capture_health(|health| health.degradation(key))
                    .map(diagnostic_runtime_violation)
            });
            diagnostics.publish_support_context(
                diagnostic_capture_status(
                    selection,
                    ir_available,
                    Some(runtime_context),
                    qualification_context,
                    runtime_degradation,
                ),
                cameras.into(),
            );
        }
        diagnostics.emit_share_safe(ShareSafeEventKind::LifecycleChanged {
            role: CameraRoleLabel::Rgb,
            generation: contract.rgb_generation(),
        });
        diagnostics.emit_share_safe(ShareSafeEventKind::LifecycleChanged {
            role: CameraRoleLabel::Ir,
            generation: contract.ir_generation(),
        });
    }
    if !ir_available {
        diagnostics.emit_share_safe(ShareSafeEventKind::QualificationChanged {
            state: QualificationState::NoIrPair,
            reason: None,
        });
    }
}

fn publish_rgb_only_support_context(
    camera: irlume_common::diagnostics::SanitizedCameraContext,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) {
    use irlume_common::diagnostics::{
        CaptureSchedule, CaptureScheduleSource, CaptureStatus, QualificationState,
    };
    diagnostics.publish_support_context(
        CaptureStatus {
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::NoIrPair,
            runtime_context: None,
            qualification_state: QualificationState::NoIrPair,
            qualification_reason: None,
            qualification_context: None,
            runtime_degradation: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
        },
        vec![camera],
    );
}

fn emit_capture_fallback(
    degradation: RuntimeDegradation,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) {
    diagnostics.emit_share_safe(
        irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
            reason: diagnostic_runtime_violation(degradation),
        },
    );
}

struct SupportProbeSink<'a> {
    upstream: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    fallback: std::sync::Mutex<Option<irlume_common::diagnostics::RuntimeViolationLabel>>,
}

impl<'a> SupportProbeSink<'a> {
    fn new(upstream: &'a dyn irlume_common::diagnostics::DiagnosticSink) -> Self {
        Self {
            upstream,
            fallback: std::sync::Mutex::new(None),
        }
    }

    fn fallback(&self) -> Option<irlume_common::diagnostics::RuntimeViolationLabel> {
        *self
            .fallback
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl irlume_common::diagnostics::DiagnosticSink for SupportProbeSink<'_> {
    fn emit_share_safe(&self, kind: irlume_common::diagnostics::ShareSafeEventKind) {
        if let irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback { reason } = &kind {
            let mut fallback = self
                .fallback
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if fallback.is_none() {
                *fallback = Some(*reason);
            }
            drop(fallback);
        }
        self.upstream.emit_share_safe(kind);
    }

    fn emit_trace(&self, kind: irlume_common::diagnostics::TraceEventKind) {
        self.upstream.emit_trace(kind);
    }

    fn publish_support_context(
        &self,
        capture: irlume_common::diagnostics::CaptureStatus,
        cameras: Vec<irlume_common::diagnostics::SanitizedCameraContext>,
    ) {
        self.upstream.publish_support_context(capture, cameras);
    }
}

fn support_probe_result(
    schedule: irlume_common::diagnostics::CaptureSchedule,
    source: irlume_common::diagnostics::CaptureScheduleSource,
    outcome: irlume_common::diagnostics::ProbeOutcome,
    fallback_reason: Option<irlume_common::diagnostics::RuntimeViolationLabel>,
    rgb: irlume_common::diagnostics::ProbeRoleOutcome,
    ir: irlume_common::diagnostics::ProbeRoleOutcome,
) -> irlume_common::diagnostics::SupportProbeResult {
    irlume_common::diagnostics::SupportProbeResult {
        snapshot: irlume_common::diagnostics::SupportSnapshot::bounded(
            0,
            0,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
        schedule,
        source,
        outcome,
        fallback_reason,
        rgb,
        ir,
    }
}

/// Consecutive IR-only enrollment attempts before a confirmed solo probe may
/// trigger the A/B/A check. Chosen by the repository owner in #100, not fitted
/// from hardware measurements. Only confirmed signal loss can demote the live
/// capture context; the count alone never changes capture policy.
const SELF_HEAL_SWITCH_AFTER: u32 = 3;

#[cfg(test)]
mod capture_mode_decision_tests {
    use super::{
        cameras_for_held_pair, capture_mode_decision, ENV_CAPTURE_MODE_SOURCE,
        STORED_CAPTURE_MODE_SOURCE,
    };
    use irlume_camera::CaptureMode;

    struct DropProbe(std::rc::Rc<std::cell::Cell<bool>>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn a_set_env_var_decides_alone_in_both_directions() {
        assert_eq!(
            capture_mode_decision(Some("1"), None),
            (true, ENV_CAPTURE_MODE_SOURCE)
        );
        // Explicit concurrent outranks a stored sequential: setting the var
        // is an instruction, and a mutant that consults `stored` here would
        // sequentialize a run the operator forced concurrent.
        assert_eq!(
            capture_mode_decision(Some("0"), Some(CaptureMode::Sequential)),
            (false, ENV_CAPTURE_MODE_SOURCE)
        );
        assert_eq!(
            capture_mode_decision(Some(" 1 "), Some(CaptureMode::Concurrent)),
            (true, ENV_CAPTURE_MODE_SOURCE)
        );
    }

    #[test]
    fn the_stored_measurement_decides_when_no_env_is_set() {
        // Both directions, because a mutant flipping the comparison passes
        // any test that only checks one of them.
        assert_eq!(
            capture_mode_decision(None, Some(CaptureMode::Sequential)),
            (true, STORED_CAPTURE_MODE_SOURCE)
        );
        assert_eq!(
            capture_mode_decision(None, Some(CaptureMode::Concurrent)),
            (false, STORED_CAPTURE_MODE_SOURCE)
        );
    }

    #[test]
    fn nothing_stored_defaults_to_sequential() {
        // The unmeasured fallback is the safe direction (#340): a wrong
        // sequential answer costs at most 1.3 s per capture, while the old
        // concurrent fallback broke an enrollment on hardware that cannot
        // stream both nodes (#308).
        assert_eq!(capture_mode_decision(None, None), (true, "default"));
    }

    #[test]
    fn sequential_selection_releases_preflight_camera_handles_immediately() {
        let dropped = std::rc::Rc::new(std::cell::Cell::new(false));
        let cameras = Some(DropProbe(std::rc::Rc::clone(&dropped)));

        let held = cameras_for_held_pair(true, cameras);

        assert!(held.is_none());
        assert!(
            dropped.get(),
            "the one-shot capture must be able to reopen the camera before auth continues"
        );
    }

    #[test]
    fn concurrent_selection_keeps_preflight_camera_handles() {
        let dropped = std::rc::Rc::new(std::cell::Cell::new(false));
        let cameras = Some(DropProbe(std::rc::Rc::clone(&dropped)));

        let held = cameras_for_held_pair(false, cameras);

        assert!(held.is_some());
        assert!(!dropped.get());
        drop(held);
        assert!(dropped.get());
    }

    #[test]
    fn the_self_heal_never_reopens_a_camera_the_caller_is_streaming() {
        use super::self_heal_may_recapture;
        // The degradation signature, on the one-shot path the self-heal was
        // written for: RGB lost the face, IR kept it, captured concurrently,
        // nothing re-fetched yet.
        assert!(self_heal_may_recapture(true, true, false, false, false));
        // The same signature during a paired assessment, which holds both
        // streams through inference. Recapturing here opens a device this
        // process is already streaming, and a module that answers EBUSY to the
        // second open fails the enrolment outright (#187). The hard retry
        // above refuses for exactly this reason; so must this.
        assert!(!self_heal_may_recapture(true, true, false, false, true));
        // The rest of the signature still has to hold.
        assert!(!self_heal_may_recapture(false, true, false, false, false));
        assert!(!self_heal_may_recapture(true, false, false, false, false));
        assert!(!self_heal_may_recapture(true, true, true, false, false));
        assert!(!self_heal_may_recapture(true, true, false, true, false));
    }

    #[test]
    fn a_stored_concurrent_verdict_outranks_the_sequential_default() {
        // Fail-closed check for the #340 flip in isolation: flipping the
        // unmeasured default must not touch what a MEASURED concurrent
        // camera does, or the flip would tax every healthy tuned install.
        assert_eq!(
            capture_mode_decision(None, Some(CaptureMode::Concurrent)),
            (false, STORED_CAPTURE_MODE_SOURCE)
        );
    }
}

#[cfg(test)]
mod capture_mode_switch_tests {
    use super::*;
    use irlume_camera::CaptureMode;
    use irlume_common::diagnostics::{
        CaptureSchedule, CaptureScheduleSource, DiagnosticSink, QualificationReason,
        QualificationState, RuntimeViolationLabel, ShareSafeEventKind, TraceEventKind, TraceMetric,
        TraceVerdict,
    };
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<ShareSafeEventKind>>);

    impl DiagnosticSink for RecordingSink {
        fn emit_share_safe(&self, kind: ShareSafeEventKind) {
            self.0.lock().unwrap().push(kind);
        }
    }

    impl RecordingSink {
        fn events(&self) -> Vec<ShareSafeEventKind> {
            self.0.lock().unwrap().clone()
        }
    }

    #[derive(Default)]
    struct TraceRecordingSink(Mutex<Vec<TraceEventKind>>);

    impl DiagnosticSink for TraceRecordingSink {
        fn emit_trace(&self, kind: TraceEventKind) {
            self.0.lock().unwrap().push(kind);
        }
    }

    #[test]
    fn capture_cancellation_does_not_emit_or_record_camera_degradation() {
        let _health_lock = runtime_capture_health_test_lock();
        let sink = RecordingSink::default();
        let mut mode = unavailable_capture_mode_selection();
        mode.sequential = false;
        mode.source = STORED_CAPTURE_MODE_SOURCE;
        mode.runtime_key = Some("cancelled-setup-regression".into());
        reset_runtime_capture_health("cancelled-setup-regression");
        for reason in [
            RuntimeDegradation::PairArmFailure,
            RuntimeDegradation::PairRateEstablishmentFailure,
        ] {
            let error = concurrent_setup_error(
                Some(&mode),
                &sink,
                reason,
                irlume_common::Error::Preempted("cancelled".into()),
            );
            assert!(matches!(
                error,
                CapturePathError::Other(irlume_common::Error::Preempted(_))
            ));
            assert!(sink.events().is_empty());
            assert!(with_runtime_capture_health(
                |health| health.degradation("cancelled-setup-regression")
            )
            .is_none());
            assert!(!mode.is_sequential());
        }
        let error = concurrent_setup_error(
            Some(&mode),
            &sink,
            RuntimeDegradation::PairArmFailure,
            irlume_common::Error::Hardware("genuine camera failure".into()),
        );
        assert!(matches!(error, CapturePathError::ConcurrentPair(_)));
        assert!(
            !sink.events().is_empty(),
            "real hardware failures retain fallback reporting"
        );
        assert!(with_runtime_capture_health(
            |health| health.degradation("cancelled-setup-regression")
        )
        .is_some());
        reset_runtime_capture_health("cancelled-setup-regression");
    }

    /// A first trip for a context, and a reset that clears it, change
    /// process-local capture health, and the count irlumed reads to tell
    /// its readers so moves with each. (Other tests trip and reset their own
    /// contexts meanwhile, so only the least it moved by is checked.)
    #[test]
    fn a_trip_and_a_clearing_reset_each_count_as_a_capture_health_change() {
        let _health_lock = runtime_capture_health_test_lock();
        let key = "counted-capture-health-context";
        reset_runtime_capture_health(key);
        let before = runtime_capture_health_changes();
        trip_runtime_capture_health(key, RuntimeDegradation::PairArmFailure);
        let tripped = runtime_capture_health_changes();
        assert!(tripped > before, "{before} then {tripped}");
        reset_runtime_capture_health(key);
        assert!(runtime_capture_health_changes() > tripped);
    }

    #[test]
    fn runtime_degradation_is_process_local_and_exact_context_scoped() {
        let mut health = RuntimeCaptureHealth::default();
        let qualified = (false, STORED_CAPTURE_MODE_SOURCE);

        assert_eq!(
            apply_runtime_capture_health(qualified, Some("dock-a"), &health),
            qualified
        );

        health.trip("dock-a", RuntimeDegradation::ConcurrentCaptureFailure);

        assert_eq!(
            apply_runtime_capture_health(qualified, Some("dock-a"), &health),
            (true, RUNTIME_CAPTURE_MODE_SOURCE)
        );
        assert_eq!(
            apply_runtime_capture_health(qualified, Some("dock-b"), &health),
            qualified,
            "a failure on one exact USB context must not demote another"
        );
    }

    #[test]
    fn match_trace_uses_the_exact_score_threshold_and_authoritative_verdict() {
        let sink = TraceRecordingSink::default();
        emit_trace_match(&sink, TraceMetric::MatchCosine, 0.61, 0.64, false);
        let events = sink.0.lock().unwrap();
        assert!(matches!(
            &events[..],
            [TraceEventKind::Decision {
                verdict: TraceVerdict::NoMatch,
                measurements,
            }] if measurements.len() == 1
                && measurements[0].metric == TraceMetric::MatchCosine
                && measurements[0].value == 0.61_f32 as f64
                && measurements[0].threshold == Some(0.64_f32 as f64)
        ));
    }

    #[test]
    fn runtime_health_preserves_the_first_concrete_cause() {
        let mut health = RuntimeCaptureHealth::default();
        assert!(health.trip("dock-a", RuntimeDegradation::ActiveIrMissing));
        assert!(!health.trip("dock-a", RuntimeDegradation::ConcurrentCaptureFailure));
        assert_eq!(
            health.degradation("dock-a"),
            Some(RuntimeDegradation::ActiveIrMissing)
        );
    }

    #[test]
    fn successful_tune_reset_only_clears_the_qualified_context() {
        let mut health = RuntimeCaptureHealth::default();
        health.trip("dock-a", RuntimeDegradation::ConcurrentCaptureFailure);
        health.trip("dock-b", RuntimeDegradation::ConfirmedSignalLoss);

        assert!(health.reset("dock-a"));

        assert!(!health.requires_sequential("dock-a"));
        assert!(health.requires_sequential("dock-b"));
    }

    #[test]
    fn runtime_health_never_overrides_an_explicit_operator_mode() {
        let mut health = RuntimeCaptureHealth::default();
        health.trip("dock-a", RuntimeDegradation::ConfirmedSignalLoss);

        assert_eq!(
            apply_runtime_capture_health((false, ENV_CAPTURE_MODE_SOURCE), Some("dock-a"), &health,),
            (false, ENV_CAPTURE_MODE_SOURCE)
        );
    }

    #[test]
    fn schedule_event_uses_the_resolved_operation_snapshot() {
        let sink = RecordingSink::default();
        let selection = CaptureModeSelection {
            sequential: false,
            source: STORED_CAPTURE_MODE_SOURCE,
            runtime_key: Some("dock-a".into()),
            runtime_contract: None,
            qualification_state: QualificationState::QualifiedConcurrent,
            qualification_reason: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
            operation_demoted: std::cell::Cell::new(false),
        };

        emit_capture_schedule(&selection, true, &sink);

        assert_eq!(
            sink.events(),
            vec![ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            }]
        );
    }

    #[test]
    fn issue1150_self_heal_closing_marker_reuses_the_selected_schedule_source() {
        // The recapture needs a segment boundary, not a new mode-selection
        // claim. Exercise the canonical emitter and pin its production caller.
        for (source, expected) in [
            (
                ENV_CAPTURE_MODE_SOURCE,
                CaptureScheduleSource::EnvironmentOverride,
            ),
            (
                STORED_CAPTURE_MODE_SOURCE,
                CaptureScheduleSource::StoredQualification,
            ),
        ] {
            let selection = CaptureModeSelection {
                sequential: false,
                source,
                runtime_key: None,
                runtime_contract: None,
                qualification_state: QualificationState::QualifiedConcurrent,
                qualification_reason: None,
                authoritative_rate_shortfalls: None,
                latest_attempt_rate_shortfalls: None,
                operation_demoted: std::cell::Cell::new(false),
            };
            let sink = RecordingSink::default();

            emit_capture_schedule(&selection, true, &sink);

            assert_eq!(
                sink.events(),
                vec![ShareSafeEventKind::CaptureScheduleSelected {
                    schedule: CaptureSchedule::Concurrent,
                    source: expected,
                }]
            );
        }
        let source = include_str!("lib.rs");
        let closing_marker = source
            .split(concat!("// Close the self-heal ", "fallback's window"))
            .nth(1)
            .unwrap()
            .split("diagnostics.emit_trace(")
            .next()
            .unwrap();
        assert!(
            closing_marker.contains("emit_capture_schedule("),
            "self-heal must re-emit its retained selection through the canonical emitter"
        );
        assert!(closing_marker.contains("capture_mode"));
        assert!(!closing_marker.contains("CaptureScheduleSource::RuntimeHealth"));
    }

    #[test]
    fn rate_shortfall_support_context_preserves_authoritative_and_latest_attempt() {
        use irlume_common::diagnostics::{
            CameraRoleLabel, DigestToken, RateShortfallEvidence, RateShortfallsByArm,
            RateShortfallsByRole,
        };

        let evidence = |role, failure_count| RateShortfallEvidence {
            role,
            failure_count,
            delivered_num: 10,
            delivered_den: 1,
            floor_num: 15,
            floor_den: 1,
            tolerance_percent: 98,
            window_count: 30,
            window_span_us: 3_000_000,
        };
        let authoritative = RateShortfallsByArm {
            sequential: Some(RateShortfallsByRole::default()),
            concurrent: Some(RateShortfallsByRole {
                rgb: Some(evidence(CameraRoleLabel::Rgb, 4)),
                ir: None,
            }),
        };
        let latest = RateShortfallsByArm {
            sequential: Some(RateShortfallsByRole::default()),
            concurrent: Some(RateShortfallsByRole {
                rgb: None,
                ir: Some(evidence(CameraRoleLabel::Ir, 1)),
            }),
        };
        let selection = CaptureModeSelection {
            sequential: true,
            source: STORED_CAPTURE_MODE_SOURCE,
            runtime_key: Some("dock-a".into()),
            runtime_contract: None,
            qualification_state: QualificationState::MeasuredSequential,
            qualification_reason: Some(QualificationReason::DeliveredRateShortfall),
            authoritative_rate_shortfalls: Some(authoritative.clone()),
            latest_attempt_rate_shortfalls: Some(latest.clone()),
            operation_demoted: std::cell::Cell::new(false),
        };

        let status = diagnostic_capture_status(
            &selection,
            true,
            Some(DigestToken::from_sha256_hex(&"a".repeat(64)).unwrap()),
            Some(DigestToken::from_sha256_hex(&"b".repeat(64)).unwrap()),
            None,
        );

        assert_eq!(status.authoritative_rate_shortfalls, Some(authoritative));
        assert_eq!(status.latest_attempt_rate_shortfalls, Some(latest));
    }

    #[test]
    fn runtime_violation_event_preserves_the_exact_validator_cause() {
        let sink = RecordingSink::default();

        emit_capture_fallback(RuntimeDegradation::DeliveredRateShortfall, &sink);

        assert_eq!(
            sink.events(),
            vec![ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::DeliveredRateShortfall,
            }]
        );
    }

    #[test]
    fn qualification_mismatch_event_preserves_context_change() {
        let stored = irlume_camera::StoredCaptureQualificationState {
            resolution: QualificationResolution::Unqualified(
                irlume_camera::capture_qualification::QualificationMismatch::ContextChanged,
            ),
            runtime_key: "context".into(),
            last_attempt_outcome: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
        };

        assert_eq!(
            diagnostic_qualification_event(&stored),
            ShareSafeEventKind::QualificationChanged {
                state: QualificationState::UnqualifiedContextChanged,
                reason: Some(QualificationReason::ContextChanged),
            }
        );
    }

    #[test]
    fn support_probe_preserves_the_first_pair_wide_fallback_cause() {
        let upstream = RecordingSink::default();
        let probe = SupportProbeSink::new(&upstream);

        emit_capture_fallback(RuntimeDegradation::DeliveredRateShortfall, &probe);
        emit_capture_fallback(RuntimeDegradation::ConcurrentCaptureFailure, &probe);

        assert_eq!(
            probe.fallback(),
            Some(RuntimeViolationLabel::DeliveredRateShortfall)
        );
        assert_eq!(upstream.events().len(), 2);
    }

    #[test]
    fn support_probe_forwards_trace_only_events_to_the_daemon_sink() {
        let upstream = TraceRecordingSink::default();
        let probe = SupportProbeSink::new(&upstream);
        let event = TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::Detection,
            elapsed_us: 42,
        };

        probe.emit_trace(event.clone());

        assert_eq!(&*upstream.0.lock().unwrap(), &[event]);
    }

    #[test]
    fn support_probe_result_is_categorical_and_starts_without_history() {
        use irlume_common::diagnostics::{ProbeOutcome, ProbeRoleOutcome};
        let result = support_probe_result(
            CaptureSchedule::Sequential,
            CaptureScheduleSource::RuntimeHealth,
            ProbeOutcome::FallbackCaptured,
            Some(RuntimeViolationLabel::ContinuityLoss),
            ProbeRoleOutcome::Captured,
            ProbeRoleOutcome::Captured,
        );

        assert_eq!(result.outcome, ProbeOutcome::FallbackCaptured);
        assert_eq!(
            result.fallback_reason,
            Some(RuntimeViolationLabel::ContinuityLoss)
        );
        assert!(result.snapshot.events().is_empty());
    }

    #[test]
    fn support_probe_capture_path_error_preserves_typed_cause() {
        use irlume_common::{Error, OutcomeCause};
        assert_eq!(
            CapturePathError::Other(Error::CameraUnavailable("open failed".into())).cause(),
            OutcomeCause::CameraUnavailable
        );
        assert_eq!(
            CapturePathError::ConcurrentPair(Error::CameraBusy("stream busy".into())).cause(),
            OutcomeCause::CameraInUse
        );
        assert_eq!(
            CapturePathError::ConcurrentPair(Error::StartupTimedOut("first frame".into())).cause(),
            OutcomeCause::StartupTimedOut
        );
        assert_eq!(
            CapturePathError::Other(Error::Hardware("inference fault".into())).cause(),
            OutcomeCause::Other
        );
        assert_eq!(
            CapturePathError::Other(Error::Preempted("cancelled".into())).cause(),
            OutcomeCause::Cancelled
        );
        assert_eq!(
            CapturePathError::Other(Error::DeadlineExpired).cause(),
            OutcomeCause::TimedOut
        );
    }

    #[test]
    fn only_a_one_shot_concurrent_hard_failure_trips_runtime_health() {
        assert!(concurrent_pair_requires_fallback(false, true, false, false));
        assert!(concurrent_pair_requires_fallback(false, false, true, false));
        assert!(concurrent_pair_requires_fallback(false, false, false, true));
        assert!(!concurrent_pair_requires_fallback(true, true, true, true));
        assert!(!concurrent_pair_requires_fallback(
            false, false, false, false
        ));
    }

    #[test]
    fn held_side_faults_label_concurrent_capture_failure() {
        use irlume_camera::RuntimePairViolation as Violation;
        // A held-side fault with no pair-contract violation fails over as a
        // concurrent capture failure; a missing contract says so; a validator
        // violation keeps its own label. Continuity is no longer relabelled
        // to stream recovery (#1033 removed in-place recovery).
        assert_eq!(
            concurrent_pair_degradation(None, false),
            RuntimeDegradation::ConcurrentCaptureFailure
        );
        assert_eq!(
            concurrent_pair_degradation(None, true),
            RuntimeDegradation::MissingRuntimeContract
        );
        assert_eq!(
            concurrent_pair_degradation(Some(Violation::Continuity), false),
            RuntimeDegradation::ContinuityLoss
        );
        assert_eq!(
            concurrent_pair_degradation(Some(Violation::ActiveIr), false),
            RuntimeDegradation::ActiveIrMissing
        );
        assert_eq!(
            concurrent_pair_degradation(Some(Violation::CameraGeneration), false),
            RuntimeDegradation::CameraGenerationChanged
        );
        assert_eq!(
            concurrent_pair_degradation(Some(Violation::StreamContract), false),
            RuntimeDegradation::StreamContractMismatch
        );
        assert_eq!(
            concurrent_pair_degradation(Some(Violation::DeliveredRate), false),
            RuntimeDegradation::DeliveredRateShortfall
        );
    }

    #[test]
    fn held_pair_side_error_keeps_each_sides_original_error_and_class() {
        use irlume_common::{CameraStreamRateEvidence, Error};
        let evidence = |role: &str| {
            Box::new(CameraStreamRateEvidence {
                role: role.into(),
                requested_num: 1,
                requested_den: 30,
                accepted_num: 1,
                accepted_den: 15,
                floor_num: 15,
                floor_den: 1,
                tolerance_percent: 98,
                window_count: 30,
                window_span_us: 2_000_000,
                delivered_num: 10,
                delivered_den: 1,
                meets_floor: false,
                sequence_gap: 0,
                cumulative_drops: 0,
                clock: "monotonic".into(),
                source: "end_of_frame".into(),
                latest_timestamp_us: 7,
                stream_epoch: 1,
                fourcc: None,
                width: None,
                height: None,
                parked_startup_buffers: None,
            })
        };
        // One side failed: that side's ORIGINAL error object is returned
        // unchanged (variant, message and typed payload, ADR-0030 §5).
        match held_pair_side_error(Some(Error::PrivacyShutter("shutter".into())), None) {
            Some(Error::PrivacyShutter(message)) => assert_eq!(message, "shutter"),
            other => panic!("the rgb shutter error must win unchanged: {other:?}"),
        }
        match held_pair_side_error(None, Some(Error::DeliveredRate(evidence("ir")))) {
            Some(Error::DeliveredRate(got)) => assert_eq!(*got, *evidence("ir")),
            other => panic!("the ir rate evidence must win unchanged: {other:?}"),
        }
        // Both sides failed: the most specific class wins and ITS side's
        // original error is returned. Class precedence: PrivacyShutter >
        // CameraBusy > CameraUnavailable > everything else.
        for (rgb, ir, rgb_wins) in [
            (
                Error::PrivacyShutter("rgb shutter".into()),
                Error::CameraBusy("ir busy".into()),
                true,
            ),
            (
                Error::CameraBusy("rgb busy".into()),
                Error::PrivacyShutter("ir shutter".into()),
                false,
            ),
            (
                Error::CameraBusy("rgb busy".into()),
                Error::CameraUnavailable("ir unavailable".into()),
                true,
            ),
            (
                Error::CameraUnavailable("rgb unavailable".into()),
                Error::CameraBusy("ir busy".into()),
                false,
            ),
            (
                Error::CameraUnavailable("rgb unavailable".into()),
                Error::Hardware("ir boom".into()),
                true,
            ),
            (
                Error::Hardware("rgb boom".into()),
                Error::CameraUnavailable("ir unavailable".into()),
                false,
            ),
            (
                Error::CameraBusy("rgb busy".into()),
                Error::StartupTimedOut("ir startup timeout".into()),
                true,
            ),
            (
                Error::StartupTimedOut("rgb startup timeout".into()),
                Error::CameraBusy("ir busy".into()),
                false,
            ),
            (
                Error::StartupTimedOut("rgb startup timeout".into()),
                Error::Hardware("ir boom".into()),
                true,
            ),
            (
                Error::Hardware("rgb boom".into()),
                Error::StartupTimedOut("ir startup timeout".into()),
                false,
            ),
            // Equal rank: the RGB side wins.
            (
                Error::StartupTimedOut("rgb startup timeout".into()),
                Error::CameraUnavailable("ir unavailable".into()),
                true,
            ),
            (
                Error::CameraUnavailable("rgb unavailable".into()),
                Error::StartupTimedOut("ir startup timeout".into()),
                true,
            ),
            (
                Error::Hardware("rgb boom".into()),
                Error::Hardware("ir boom".into()),
                true,
            ),
            (
                Error::PrivacyShutter("rgb shutter".into()),
                Error::PrivacyShutter("ir shutter".into()),
                true,
            ),
        ] {
            let expected = if rgb_wins {
                format!("{rgb:?}")
            } else {
                format!("{ir:?}")
            };
            let got = held_pair_side_error(Some(rgb), Some(ir)).expect("one side wins");
            assert_eq!(format!("{got:?}"), expected);
        }
        assert!(held_pair_side_error(None, None).is_none());
    }

    #[test]
    fn a_held_fault_label_and_first_trip_are_preserved() {
        let degradation = concurrent_pair_degradation(None, false);
        assert_eq!(degradation, RuntimeDegradation::ConcurrentCaptureFailure);
        let sink = RecordingSink::default();
        emit_capture_fallback(degradation, &sink);
        assert_eq!(
            sink.events(),
            vec![ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::ConcurrentCaptureFailure,
            }]
        );
        let mut health = RuntimeCaptureHealth::default();
        assert!(health.trip("dock-a", degradation));
        assert!(!health.trip("dock-a", RuntimeDegradation::ContinuityLoss));
        assert_eq!(
            health.degradation("dock-a"),
            Some(RuntimeDegradation::ConcurrentCaptureFailure),
            "the first trip's reason wins"
        );
    }

    /// #586 proactive degradation: a concurrent capture that SUCCEEDED but
    /// carried provenance warning signs should trip runtime degradation so
    /// the NEXT capture goes sequential, not wait for a hard failure.
    #[test]
    fn successful_capture_degradation_signs() {
        use super::successful_capture_shows_degradation_signs;
        // Clean capture: no signs, no proactive degradation.
        assert!(!successful_capture_shows_degradation_signs(
            false, false, false
        ));
        // Any single sign is enough (the #586 evidence: gaps compound).
        assert!(successful_capture_shows_degradation_signs(
            true, false, false
        ));
        assert!(successful_capture_shows_degradation_signs(
            false, true, false
        ));
        assert!(successful_capture_shows_degradation_signs(
            false, false, true
        ));
        // Multiple signs: still just true.
        assert!(successful_capture_shows_degradation_signs(true, true, true));
    }

    #[test]
    fn a_qualified_pair_rate_failure_demotes_but_other_schedules_do_not() {
        let qualified = CaptureModeSelection {
            sequential: false,
            source: STORED_CAPTURE_MODE_SOURCE,
            runtime_key: Some("dock-a".into()),
            runtime_contract: None,
            qualification_state: QualificationState::QualifiedConcurrent,
            qualification_reason: None,
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
            operation_demoted: std::cell::Cell::new(false),
        };
        assert!(pair_rate_failure_is_degradation(&qualified));

        let mut sequential = qualified.clone();
        sequential.sequential = true;
        assert!(!pair_rate_failure_is_degradation(&sequential));

        let mut forced = qualified;
        forced.source = ENV_CAPTURE_MODE_SOURCE;
        forced.runtime_key = None;
        assert!(!pair_rate_failure_is_degradation(&forced));

        demote_after_pair_rate_failure(&mut forced);
        assert!(forced.sequential);
        assert_eq!(forced.source, RUNTIME_CAPTURE_MODE_SOURCE);
    }

    #[test]
    fn pair_arming_is_transactional() {
        struct Held<'a>(&'a std::cell::Cell<bool>);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let rgb_dropped = std::cell::Cell::new(false);
        let result = arm_pair_transactionally(
            || Ok::<_, &'static str>(Held(&rgb_dropped)),
            || Err::<Held<'_>, _>("IR arm failed"),
        );
        assert!(result.is_err());
        assert!(rgb_dropped.get(), "a partial RGB arm must be released");

        let ir_called = std::cell::Cell::new(false);
        let result = arm_pair_transactionally(
            || Err::<Held<'_>, _>("RGB arm failed"),
            || {
                ir_called.set(true);
                Ok(Held(&rgb_dropped))
            },
        );
        assert!(result.is_err());
        assert!(!ir_called.get(), "IR must not arm after RGB failed");
    }

    #[test]
    fn concurrent_failure_retry_replaces_both_sides_and_short_circuits_ir() {
        let (rgb, ir) = capture_pair_sequentially(|| Ok("fresh-rgb"), || Ok("fresh-ir"));
        assert_eq!(rgb.unwrap(), "fresh-rgb");
        assert_eq!(ir.unwrap(), Some("fresh-ir"));

        let ir_called = std::cell::Cell::new(false);
        let (rgb, ir) = capture_pair_sequentially(
            || Err::<(), _>(irlume_common::Error::Hardware("rgb failed".into())),
            || {
                ir_called.set(true);
                Ok(())
            },
        );
        assert!(rgb.is_err());
        assert!(ir.unwrap().is_none());
        assert!(
            !ir_called.get(),
            "IR must not fire after the RGB retry failed"
        );
    }

    /// Both boundaries in both directions, so a mutant that relaxes `<` to `<=`
    /// or `>=` to `>` dies, and the constants stay the camera crate's rather
    /// than drifting local copies.
    #[test]
    fn solo_probe_uses_the_probes_rule_at_both_boundaries() {
        // The scene-brightness floor: a solo arm at the floor can be judged, one
        // just under it cannot.
        assert!(solo_probe_confirms_starvation(79.9, 100.0, true));
        assert!(!solo_probe_confirms_starvation(79.9, 99.9, true));
        // The retention floor: exactly 80% retained is not a loss; a hair under is.
        assert!(!solo_probe_confirms_starvation(80.0, 100.0, true));
        assert!(solo_probe_confirms_starvation(79.99, 100.0, true));
    }

    /// The threshold itself, pinned in both directions so a mutant that changes
    /// the constant OR moves the comparison dies.
    #[test]
    fn the_switch_lands_on_the_third_consecutive_event_and_not_before() {
        assert_eq!(
            SELF_HEAL_SWITCH_AFTER, 3,
            "three was chosen by the repo owner in #100; nothing here measures it"
        );
        assert_eq!(
            (0..=4)
                .map(|n| n >= SELF_HEAL_SWITCH_AFTER)
                .collect::<Vec<_>>(),
            vec![false, false, false, true, true]
        );
        // The premise that makes the self-heal reachable at all: an unmeasured
        // pair already captures sequentially, so only a stored concurrent verdict
        // (or the env override) can put a camera where this rule applies. If that
        // default is ever flipped back, this rule needs rethinking, and this
        // assertion is where that surfaces.
        assert!(
            capture_mode_decision(None, None).0,
            "the unmeasured default is sequential"
        );
    }

    /// A mode the operator forced is never narrowed by runtime learning.
    #[test]
    fn an_operator_forced_mode_is_never_learned_from() {
        // Bind the guard to the one place that produces the string, so a rename
        // breaks this test instead of silently disabling the guard.
        assert_eq!(
            capture_mode_decision(Some("0"), Some(CaptureMode::Concurrent)).1,
            ENV_CAPTURE_MODE_SOURCE
        );
        // And the one mode the switch may act on.
        assert_eq!(
            capture_mode_decision(None, Some(CaptureMode::Concurrent)),
            (false, STORED_CAPTURE_MODE_SOURCE)
        );
    }
}

/// The two streaming owners of a concurrent attempt, kept alive past the
/// decision so the decision can be delivered first (ADR-0027). No frames are
/// dequeued after collection; the handle only chooses WHEN the
/// teardown (STREAMOFF, buffer release, emitter and control restore) runs,
/// and its drop measures it as `stream_owner_release` exactly as the
/// immediate path does. RGB is released first, then IR: the tuple order,
/// which is where the NexiGo N930W's per-cycle stall is deterministic
/// (`release_probe`); releasing IR first moved that stall onto the next
/// stream start and was measured worse in the daemon.
pub(crate) struct DeferredPairRelease<'d, R, I> {
    pair: Option<(R, I)>,
    diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
}

/// A retry drops its transport observation with the sessions that measured it.
struct DeferredSessionRelease<'c, 'd> {
    owners: DeferredPairRelease<'d, irlume_camera::RgbSession<'c>, irlume_camera::IrSession<'c>>,
    renewal: Option<IrRateRenewal>,
}

impl<R, I> Drop for DeferredPairRelease<'_, R, I> {
    fn drop(&mut self) {
        let _timing = TraceStageTimer::new(
            self.diagnostics,
            irlume_common::diagnostics::TraceStage::StreamOwnerRelease,
        );
        drop(self.pair.take());
    }
}

/// The decision hook of ADR-0027: called with the final outcome of a request
/// after every engine-side admission check, while the concurrent pair (if
/// any) is still held, so the daemon can hand the reply to its connection
/// thread before the camera teardown. It cannot change the outcome.
pub type DecisionDelivery<'a> = &'a mut dyn FnMut(&Engine, &Outcome);

/// Caller policy admission after protected selection, before any camera work.
/// The supplied window has already been clipped to the original caller cap.
pub type PreparationAdmission<'a> =
    &'a mut dyn FnMut(&Engine, AuthenticationWindow) -> irlume_common::Result<()>;

/// Own streaming queues only for one assessment. The result cannot borrow
/// either session, so both drop before matching, consent or another attempt.
fn with_owned_pair<R, I, T>(
    pair: (R, I),
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    assess: impl FnOnce(&mut R, &mut I) -> T,
) -> T {
    struct Owners<'a, R, I> {
        pair: Option<(R, I)>,
        diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    }

    impl<R, I> Drop for Owners<'_, R, I> {
        fn drop(&mut self) {
            // This interval covers only the two attempt streaming owners. The
            // camera objects and request lease are owned by the caller.
            let _timing = TraceStageTimer::new(
                self.diagnostics,
                irlume_common::diagnostics::TraceStage::StreamOwnerRelease,
            );
            drop(self.pair.take());
        }
    }

    let mut owners = Owners {
        pair: Some(pair),
        diagnostics,
    };
    let pair = owners
        .pair
        .as_mut()
        .expect("owners hold the assessment pair");
    assess(&mut pair.0, &mut pair.1)
}

/// Keep camera objects only when this operation will arm a held pair.
///
/// This must consume and explicitly drop the preflight opens on the sequential
/// path. A conditional move such as `if sequential { None } else { cameras }`
/// leaves the unselected value alive until the surrounding scope exits. The
/// following one-shot capture then reopens the same nodes while those handles
/// still exist, which is `EBUSY` on single-consumer drivers and v4l2loopback.
fn cameras_for_held_pair<T>(sequential: bool, cameras: Option<T>) -> Option<T> {
    if sequential {
        drop(cameras);
        None
    } else {
        cameras
    }
}

impl Engine {
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn load(det_path: &str, model_path: &str) -> irlume_common::Result<Self> {
        // Identify the recognizer by its weights, not its path: a file swapped
        // in place under the same name is a different embedding space and must
        // not silently score against templates from the old one. Read the file
        // ONCE and hand those bytes to the weights loader below.
        let model_bytes = std::fs::read(model_path)
            .map_err(|e| irlume_common::Error::Io(format!("{model_path}: {e}")))?;
        Self::load_with_recognizer_weights(det_path, &irlume_common::HashedModel::new(model_bytes))
    }

    /// [`Self::load`], from recognizer weights the CALLER already holds.
    ///
    /// For callers that verified those weights against a pin: re-reading a path
    /// here would let a swap between their check and this load pair the new
    /// weights with a threshold measured for the old ones. The digest below
    /// would honestly tag the new space, but the POLICY attached to the engine
    /// would belong to a different artifact. One
    /// [`irlume_common::HashedModel`] flows from the caller's checksum through
    /// the embedding-space tag into the ONNX session, so the three can never
    /// disagree, and the 260MB hash happens once per start rather than once
    /// here and once at the caller (#346).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn load_with_recognizer_weights(
        det_path: &str,
        model: &irlume_common::HashedModel,
    ) -> irlume_common::Result<Self> {
        Self::load_recognition(Detector::load_from_file(det_path)?, model)
    }

    /// Construct both Hybrid sessions from the caller's checked artifacts.
    ///
    /// # Errors
    /// Returns the session error if either model cannot be loaded.
    pub fn load_with_weights(
        detector: &irlume_common::HashedModel,
        model: &irlume_common::HashedModel,
    ) -> irlume_common::Result<Self> {
        Self::load_recognition(Detector::load_from_memory(detector.bytes())?, model)
    }

    /// Construct the Hybrid engine from a checked detector and a pre-built
    /// recognizer session (such as one loaded from a verified host-local
    /// prepacked ONNX cache, ADR-0047).
    ///
    /// `embed_space` must identify the verified recognizer weights that
    /// produced `emb` (`embed:<source_sha256>`).
    ///
    /// # Errors
    /// Returns the session error if the detector model cannot be loaded.
    pub fn load_with_embedder(
        detector: &irlume_common::HashedModel,
        emb: Embedder,
        embed_space: String,
    ) -> irlume_common::Result<Self> {
        let det = Detector::load_from_memory(detector.bytes())?;
        Ok(Self::from_recognition(
            det,
            emb,
            embed_space,
            irlume_common::backend::Selection {
                backend: irlume_common::backend::Backend::Hybrid,
                generation: [0; 16],
            },
            selected_ir_available(irlume_camera::DEFAULT_IR_DEVICE),
        ))
    }

    fn load_recognition(
        det: Detector,
        model: &irlume_common::HashedModel,
    ) -> irlume_common::Result<Self> {
        // Full digest: the tag resists an adversarial model, and truncation
        // halves its strength per dropped character.
        let embed_space = format!("embed:{}", model.sha256());
        let emb = Embedder::load_from_memory(model.bytes())?;
        Ok(Self::from_recognition(
            det,
            emb,
            embed_space,
            irlume_common::backend::Selection {
                backend: irlume_common::backend::Backend::Hybrid,
                generation: [0; 16],
            },
            // No detection/probe: the selection's existence is enough.
            selected_ir_available(irlume_camera::DEFAULT_IR_DEVICE),
        ))
    }

    fn from_recognition(
        det: Detector,
        emb: Embedder,
        embed_space: String,
        selection: irlume_common::backend::Selection,
        ir_available: bool,
    ) -> Self {
        let enrollment_store =
            irlume_core::backend_enrollment::EnrollmentStore::for_backend(selection.backend);
        Self {
            enrollment_store,
            enrollment_generation: selection.generation,
            expected_profile_generation: None,
            camera_selection: None,
            det,
            emb,
            ir_adapter: None,
            ir_adapter_required: false,
            ir_space: "raw".into(),
            embed_space,
            rgb_threshold: irlume_core::RGB_MATCH_THRESHOLD,
            mesh: None,
            blaze: None,
            vit_pad: None,
            vit_scores: Vec::new(),
            pad_ir: None,
            gate: LivenessGate::new(),
            rgb_dev: irlume_camera::DEFAULT_RGB_DEVICE.into(),
            ir_dev: irlume_camera::DEFAULT_IR_DEVICE.into(),
            ir_available,
            secondary_attempt: None,
            #[cfg(feature = "ir-only-evaluation")]
            request_evaluation: None,
            #[cfg(all(test, feature = "ir-only-evaluation"))]
            ir_request_assessor: None,
            primary_attempt: None,
            stop_requested: None,
            request_cancelled: None,
            authentication_deadline: None,
            active_registration: None,
            #[cfg(test)]
            test_binding_override: None,
            lid_state: LidState::OpenOrUnknown,
            #[cfg(test)]
            standing_built_in_override: None,
            last_attempt_facts: AttemptFacts::default(),
            last_sample_brightness: None,
            last_attempt_situation: None,
            last_release_cost: None,
            capture_setup_started: None,
            request_key: std::sync::Arc::new(std::sync::Mutex::new(
                irlume_core::template_key::RequestTemplateKey::for_store(enrollment_store),
            )),
            finalization_started: std::sync::Arc::default(),
        }
    }

    /// Bind the complete LiteRT model set and its enrollment space to the
    /// daemon's applied selection. This does not discover devices or open profiles.
    ///
    /// # Errors
    /// Refuses a hybrid or generation-zero selection.
    #[cfg(feature = "litert-backend")]
    #[doc(hidden)]
    pub fn from_litert_models(
        models: litert::LiteRtModels,
        selection: irlume_common::backend::Selection,
    ) -> irlume_common::Result<Self> {
        if selection.backend != irlume_common::backend::Backend::LiteRt
            || selection.generation == [0; 16]
        {
            return Err(irlume_common::Error::Policy(
                "LiteRT requires an explicit applied selection".into(),
            ));
        }
        let space = models.embedding_space();
        let (det, emb, mesh, blaze, vit_pad, pad_ir) = models.into_roles();
        let mut engine = Self::from_recognition(det, emb, space, selection, false);
        engine.mesh = Some(mesh);
        engine.blaze = Some(Rescue(blaze));
        engine.vit_pad = Some(vit_pad);
        engine.pad_ir = Some(pad_ir);
        Ok(engine)
    }

    /// Face data namespace for this engine.
    #[must_use]
    pub fn enrollment_store(&self) -> irlume_core::backend_enrollment::EnrollmentStore {
        self.enrollment_store
    }

    /// Scope the observed laptop lid posture for one request and restore the
    /// prior posture when the returned guard drops.
    pub fn with_lid_state(&mut self, state: LidState) -> LidStateScope<'_> {
        let previous = std::mem::replace(&mut self.lid_state, state);
        LidStateScope {
            engine: self,
            previous,
        }
    }

    /// The active laptop lid posture on this engine.
    #[must_use]
    pub fn lid_state(&self) -> LidState {
        self.lid_state
    }

    /// Whether the standing camera devices (`self.rgb_dev`, plus `self.ir_dev`
    /// when IR is available) all report `removable=fixed`.
    ///
    /// Resolves pinned symlink aliases (`/dev/v4l/by-id/...`,
    /// `/dev/v4l/by-path/...`) through [`irlume_camera::node_removable_class`]
    /// before checking sysfs. Returns `false` when any active side reports
    /// `"removable"` or `"unknown"`, so desktops and untagged USB bridges never
    /// suffer false closed-lid refusals.
    pub(crate) fn standing_camera_is_built_in(&self) -> bool {
        self.pair_nodes_are_built_in(
            &self.rgb_dev,
            self.ir_available.then_some(self.ir_dev.as_str()),
        )
    }

    /// Whether the specified camera endpoints all report `removable=fixed`.
    ///
    /// Used both for standing engine endpoints and for resolved
    /// `configured_ir_target()` endpoints so external `IRLUME_RGB_DEVICE` /
    /// `IRLUME_IR_DEVICE` overrides are classified by their own endpoints
    /// rather than stale built-in standing engine state.
    pub(crate) fn pair_nodes_are_built_in(&self, rgb_dev: &str, ir_dev: Option<&str>) -> bool {
        #[cfg(test)]
        if let Some(override_val) = self.standing_built_in_override {
            let standing_ir = self.ir_available.then_some(self.ir_dev.as_str());
            if rgb_dev == self.rgb_dev && ir_dev == standing_ir {
                return override_val;
            }
        }
        standing_nodes_are_built_in(
            irlume_camera::node_removable_class(rgb_dev),
            ir_dev.map(irlume_camera::node_removable_class),
        )
    }

    /// The selection attached to this engine's lifetime, not a client choice.
    #[must_use]
    pub fn profile_selection(&self) -> irlume_common::backend::Selection {
        irlume_common::backend::Selection {
            backend: self.enrollment_store.backend(),
            generation: self.enrollment_generation,
        }
    }

    /// Apply a generation to an already-built Hybrid engine without changing
    /// its model, profile namespace or template-key source.
    ///
    /// # Errors
    /// Refuses a LiteRT engine or selection.
    #[doc(hidden)]
    pub fn with_hybrid_selection(
        mut self,
        selection: irlume_common::backend::Selection,
    ) -> irlume_common::Result<Self> {
        use irlume_common::backend::Backend;
        if selection.backend != Backend::Hybrid
            || self.enrollment_store.backend() != Backend::Hybrid
        {
            return Err(irlume_common::Error::Policy(
                "Hybrid selection cannot change the model or enrollment namespace".into(),
            ));
        }
        self.enrollment_generation = selection.generation;
        Ok(self)
    }

    /// Retain the accepted generation for this worker operation only.
    pub fn expect_profile_generation(&mut self, generation: Option<[u8; 16]>) {
        self.expected_profile_generation = generation;
    }

    /// Check the accepted generation at the final store publication boundary.
    /// This compares to the applied in-memory selection, not a new disk read.
    ///
    /// # Errors
    /// Returns a policy refusal if the active generation no longer matches.
    pub fn validate_profile_publication(&self) -> irlume_common::Result<()> {
        if self
            .expected_profile_generation
            .is_some_and(|generation| generation != self.profile_selection().generation)
        {
            return Err(irlume_common::Error::Policy(
                "the inference backend changed; refresh face profiles before confirming again"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Publish a mutation without bypassing its backend-generation check.
    ///
    /// # Errors
    /// Returns the backend admission, ownership or persistence error.
    pub fn save_profile(
        &self,
        enrollment: &irlume_core::storage::Enrollment,
    ) -> irlume_common::Result<()> {
        self.enrollment_store
            .save_with_publisher(enrollment, |path, bytes| {
                self.validate_profile_publication()?;
                irlume_common::write_atomic_reporting(path, bytes, 0o600)
                    .map_err(|error| irlume_common::Error::Io(error.to_string()))
            })
    }

    /// Inject an active backend and generation in a device-free fixture.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_fixture_profile_selection(&mut self, selection: irlume_common::backend::Selection) {
        self.enrollment_generation = selection.generation;
        self.enrollment_store =
            irlume_core::backend_enrollment::EnrollmentStore::for_backend(selection.backend);
        self.request_key = std::sync::Arc::new(std::sync::Mutex::new(
            irlume_core::template_key::RequestTemplateKey::for_store(self.enrollment_store),
        ));
    }

    /// Point the engine at a signal asked between whole captures, so a long
    /// operation can yield the camera to an authentication.
    ///
    /// Only the daemon sets this. It is a request, not a kill: the check happens
    /// at boundaries where nothing is half-written, so a stopped operation
    /// persists nothing and the caller retries.
    pub fn set_stop_signal(&mut self, signal: std::sync::Arc<dyn Fn() -> bool + Send + Sync>) {
        self.stop_requested = Some(signal);
    }

    /// Supply cancellation of the current request, separately from scheduler
    /// preemption. Authentication ignores queued work but honors its own client
    /// leaving at safe boundaries; no driver or inference call is interrupted.
    pub fn set_request_cancel_signal(
        &mut self,
        signal: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    ) {
        self.request_cancelled = Some(signal);
    }

    /// Check the retained authentication window and the current client's signal
    /// after the engine has returned, including around credential preparation.
    ///
    /// # Errors
    /// Returns cancellation or expiry without admitting a response.
    pub fn check_authentication_completion(
        &self,
        window: AuthenticationWindow,
    ) -> irlume_common::Result<()> {
        if self
            .request_cancelled
            .as_ref()
            .is_some_and(|signal| signal())
        {
            return Err(irlume_common::Error::Preempted(
                "authentication cancelled".into(),
            ));
        }
        window.check()
    }

    fn check_request_cancelled(&mut self) -> irlume_common::Result<()> {
        if self
            .request_cancelled
            .as_ref()
            .is_some_and(|signal| signal())
        {
            self.vit_scores.clear();
            self.last_attempt_situation = None;
            return Err(irlume_common::Error::Preempted(
                "authentication cancelled".into(),
            ));
        }
        Ok(())
    }

    fn check_request_active(&mut self) -> irlume_common::Result<()> {
        self.check_request_cancelled()?;
        if self
            .authentication_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            self.vit_scores.clear();
            self.last_attempt_situation = Some(AttemptSituation::TimedOut);
            return Err(irlume_common::Error::DeadlineExpired);
        }
        Ok(())
    }

    /// Completed refusals retain their established accounting classification.
    /// Expiry prevents granting, not recording evidence already obtained.
    /// Release a deferred pair now (ADR-0027, the non-final paths: a retried
    /// round, an error, an expired grant). Arms finalization after the drop
    /// exactly as the immediate release used to, so the trace keeps its
    /// shape, and reports how long the release took for the retry estimator.
    fn release_deferred<D>(
        &mut self,
        deferred: Option<D>,
        now: &impl Fn() -> std::time::Instant,
    ) -> Option<std::time::Duration> {
        let deferred = deferred?;
        let started = now();
        drop(deferred);
        self.arm_finalization();
        let cost = now().duration_since(started);
        self.last_release_cost = Some(self.last_release_cost.map_or(cost, |c| c.max(cost)));
        Some(cost)
    }

    /// ADR-0027, the final step of a request whose decision is in hand: hand
    /// the outcome over, then release what the attempt deferred, then arm the
    /// finalization interval. The completion check mirrors the one the public
    /// entry runs afterwards, so a request cancelled or expired by now is not
    /// delivered as a grant. The release measures `stream_owner_release`
    /// (RGB first, as always), and finalization starts only after it, which
    /// is the schema 4 meaning of that stage. An error result is returned
    /// untouched, after the same release.
    fn deliver_then_release<R, I>(
        &mut self,
        result: irlume_common::Result<Outcome>,
        deferred: Option<DeferredPairRelease<'_, R, I>>,
        deliver: DecisionDelivery<'_>,
    ) -> irlume_common::Result<Outcome> {
        if let Ok(outcome) = &result {
            if self.check_completed_attempt(&result).is_ok() {
                deliver(&*self, outcome);
            }
        }
        let released = deferred.is_some();
        drop(deferred);
        if released {
            self.arm_finalization();
        }
        result
    }

    fn check_completed_attempt(
        &mut self,
        result: &irlume_common::Result<Outcome>,
    ) -> irlume_common::Result<()> {
        if result.as_ref().is_ok_and(|outcome| !outcome.granted) {
            self.check_request_cancelled()?;
            if self
                .authentication_deadline
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
            {
                self.vit_scores.clear();
            }
            Ok(())
        } else {
            self.check_request_active()
        }
    }

    /// True when something has asked this operation to stop.
    fn should_stop(&self) -> bool {
        self.stop_requested.as_ref().is_some_and(|f| f())
    }

    /// Report a between-captures boundary without acting on the yield request.
    ///
    /// Polling the stop signal is what marks watchdog progress in the daemon
    /// (#141: its closure notes progress, then answers), and the grace loop
    /// needs that mark between attempts: `IRLUME_GRACE_MS` can stretch the
    /// window arbitrarily, and a window of healthy no-face captures followed
    /// by one frameless capture chain summed past `WatchdogSec` with no
    /// progress reported anywhere between (#336). The answer itself is
    /// deliberately dropped: a queued authentication also raises it, and
    /// cutting a RUNNING authentication's grace window for a queued one would
    /// hand the first user a password prompt whenever a polkit verify races
    /// the lock screen. Enrolment keeps honoring it via [`Self::should_stop`].
    /// Authentication checks its separate request-cancellation signal instead.
    fn note_capture_boundary(&self) {
        let _ = self.should_stop();
    }

    /// The per-window heartbeat handed into camera captures (#336).
    ///
    /// Polls the same daemon closure [`Self::note_capture_boundary`] does, for
    /// the same effect: the daemon marks watchdog progress on every poll, so a
    /// frameless camera reporting each returned dequeue window never looks
    /// wedged, while a driver call that never returns still does. The yield
    /// answer is dropped for the boundary's reason too, and one more: this
    /// fires inside a capture. Request cancellation is checked separately by
    /// `CaptureControl` at returned-frame boundaries. Owned
    /// (`Arc`) so the concurrent capture pair can carry it across scoped
    /// threads without borrowing the engine.
    fn capture_progress(&self) -> irlume_camera::Progress {
        match &self.stop_requested {
            Some(f) => {
                let f = std::sync::Arc::clone(f);
                std::sync::Arc::new(move || {
                    let _ = f();
                })
            }
            None => irlume_camera::no_progress(),
        }
    }

    fn capture_control(&self) -> irlume_camera::CaptureControl {
        let progress = self.capture_progress();
        let control = match &self.request_cancelled {
            Some(cancelled) => irlume_camera::CaptureControl::new(progress, cancelled.clone()),
            None => irlume_camera::CaptureControl::with_progress(progress),
        };
        control.with_deadline(self.authentication_deadline)
    }

    /// Run delivered-rate camera diagnostics under the engine's configured
    /// devices, cooperative cancellation/preemption signals, watchdog progress
    /// heartbeat, and bounded total budget (90 s single-pass, 240 s compare).
    ///
    /// # Errors
    /// Propagates option validation, policy, cancellation, and deadline errors
    /// from [`camera_diagnostics_with_options`].
    pub fn camera_diagnostics_with_options(
        &self,
        options: &irlume_common::CameraDiagnosticsOptions,
    ) -> irlume_common::Result<irlume_common::CameraDiagnosticsReport> {
        let rgb = self.rgb_device();
        let ir = self.ir_available().then(|| self.ir_device());
        let control = build_diagnostics_capture_control(
            self.capture_progress(),
            self.request_cancelled.clone(),
            self.stop_requested.clone(),
            options.compare_formats,
        );
        camera_diagnostics_with_options(rgb, ir, options, &control)
    }

    /// Assurance tier from the hardware: `Secure` with a real RGB+IR camera,
    /// `Convenience` on an RGB-only device.
    pub fn tier(&self) -> Tier {
        if self.ir_available {
            Tier::Secure
        } else {
            Tier::Convenience
        }
    }

    /// Whether a real IR+RGB Hello camera is present (full face auth available).
    pub fn ir_available(&self) -> bool {
        self.ir_available
    }

    pub fn with_devices(mut self, rgb: &str, ir: &str) -> Self {
        self.rgb_dev = rgb.into();
        self.ir_dev = ir.into();
        // The caller's selection is the truth about IR availability (#281).
        // Engine::load's one-shot capabilities() probe can lose a startup race
        // against the emitter setup holding the IR node, and then the engine
        // sits in convenience tier for its whole life while the daemon logs
        // secure tier from ITS selection. The daemon already defines "usable"
        // as the selected path existing (its tier log uses exactly that), so
        // the engine adopts the same definition when devices are handed to it;
        // the NO_IR test sentinel is a nonexistent path and keeps reading as
        // unavailable, and the operator's forced-convenience override outranks
        // the selection exactly as it outranks the probe (#282 review).
        self.ir_available = selected_ir_available(ir);
        self
    }

    /// The selected IR camera device path (for emitter auto-setup).
    pub fn ir_device(&self) -> &str {
        &self.ir_dev
    }

    /// The selected RGB camera device path.
    pub fn rgb_device(&self) -> &str {
        &self.rgb_dev
    }

    /// Switch the active camera pair at runtime (TUI camera picker). The next
    /// capture uses the new devices.
    pub fn set_devices(&mut self, rgb: &str, ir: &str) {
        self.rgb_dev = rgb.into();
        self.ir_dev = ir.into();
        // Same rule as with_devices: the selection carries IR availability, so
        // a runtime camera switch to (or from) an IR-less pair retiers the
        // engine instead of trusting the load-time snapshot (#281).
        self.ir_available = selected_ir_available(ir);
    }

    /// Load the IR domain-adaptation adapter (improves dark recognition). If the
    /// file is absent this is a no-op (raw IR embeddings are used).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn with_ir_adapter(self, path: &str) -> irlume_common::Result<Self> {
        if std::path::Path::new(path).exists() {
            let bytes = std::fs::read(path)
                .map_err(|e| irlume_common::Error::Io(format!("{path}: {e}")))?;
            return self.with_ir_adapter_weights(&irlume_common::HashedModel::new(bytes));
        }
        Ok(self)
    }

    /// Load the adapter and derive its enrollment-space tag from the same bytes.
    ///
    /// # Errors
    /// Returns the session error if the adapter cannot be loaded.
    pub fn with_ir_adapter_weights(
        mut self,
        model: &irlume_common::HashedModel,
    ) -> irlume_common::Result<Self> {
        self.ir_adapter = Some(Adapter::load_from_memory(model.bytes())?);
        // Existing enrollments carry this 12-hex prefix.
        self.ir_space = format!("adapter:{}", &model.sha256()[..12]);
        Ok(self)
    }

    pub fn has_ir_adapter(&self) -> bool {
        self.ir_adapter.is_some()
    }

    /// The IR embedding space this engine produces and matches in.
    pub fn ir_space(&self) -> &str {
        &self.ir_space
    }

    /// The recognizer embedding space this engine produces and matches in.
    pub fn embed_space(&self) -> &str {
        &self.embed_space
    }

    /// The RGB grant threshold for a comparison against `n_templates`
    /// templates: this recognizer's measured base, scaled for best-of-N FAR
    /// inflation. The ONE place both RGB match paths get their bar, so the
    /// threshold cannot reach one path and miss the other.
    fn rgb_grant_threshold(&self, n_templates: usize) -> f32 {
        identity_arms::arm_threshold(
            identity_arms::ThresholdArm::Rgb {
                base: self.rgb_threshold,
            },
            n_templates,
        )
    }

    /// Dimensionality of the IR embeddings this engine emits. The recognizer
    /// emits 512-D and the deployed adapter contract is 512→512; an adapter
    /// with a different output width must change this too (the per-scan dim
    /// check in `ir_scans_for` quarantines templates either way).
    pub fn ir_dim(&self) -> usize {
        irlume_vision::EMBED_DIM
    }

    /// Fit (or refresh) a profile's per-enrollment IR calibration (ADR-0004)
    /// from its own scan pairs. Raw space only: with a global adapter loaded
    /// the stored IR embeddings are adapter-space, and the calibration stays
    /// `None` (matching then behaves exactly as before the feature).
    fn refit_profile_calib(&self, prof: &mut irlume_core::storage::FaceProfile) {
        if self.ir_adapter.is_some() {
            return;
        }
        let dim = self.ir_dim();
        let (mut ir_rows, mut rgb_rows) = (Vec::new(), Vec::new());
        for s in &prof.scans {
            // A pair from another recognizer would fit one calibration across
            // incompatible embedding spaces; skip it like matching does.
            if !irlume_core::storage::recognizer_space_matches(
                s.embed_space.as_deref(),
                &self.embed_space,
            ) {
                continue;
            }
            let Some(ir) = &s.ir else { continue };
            if ir.len() != dim || s.rgb.len() != dim {
                continue;
            }
            if s.ir_space.as_deref() != Some(self.ir_space.as_str()) {
                continue;
            }
            ir_rows.push(ir.clone());
            rgb_rows.push(s.rgb.clone());
        }
        // Recorded against THIS recognizer only: a single slot was overwritten
        // by whichever model happened to be loaded at refit, which silently
        // replaced the calibration of the model the user switched away from
        // (#288).
        let fitted = irlume_core::calib::fit(&ir_rows, &rgb_rows);
        if let Some(c) = &fitted {
            irlume_common::dlog!(
                "calib: fitted '{}' from {} scan pairs (space {})",
                prof.name,
                c.fitted_pairs,
                self.embed_space
            );
        }
        prof.set_calib_for(&self.embed_space, fitted);
    }

    fn decision_context(&self) -> identity_arms::DecisionContext<'_> {
        identity_arms::DecisionContext {
            embed_space: &self.embed_space,
            ir_space: &self.ir_space,
            adapter: self.ir_adapter.is_some(),
            rgb_base: self.rgb_threshold,
        }
    }

    /// Method wrapper over [`ir_match_in`], bound to the engine's space and
    /// adapter state.
    fn ir_match(&self, enr: &irlume_core::storage::Enrollment, probe: &[f32]) -> IrMatch {
        ir_match_in(
            &self.ir_space,
            &self.embed_space,
            self.ir_adapter.is_some(),
            enr,
            probe,
        )
    }

    /// Load MediaPipe FaceMesh for detection-rescue alignment. If the file is absent this is a no-op; the
    /// mesh-dependent rescue path is skipped, so face auth keeps working.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn with_mesh(mut self, path: &str) -> irlume_common::Result<Self> {
        if std::path::Path::new(path).exists() {
            self.mesh = Some(irlume_vision::FaceMesh::load_from_file(path)?);
        }
        Ok(self)
    }

    /// [`Self::with_mesh`], except a LOAD failure leaves the mesh off and
    /// hands the error back beside the engine instead of consuming it, so the
    /// caller can apply its own policy (the daemon degrades outside strict
    /// mode: killing the daemon over an optional
    /// rescue model would turn "rescue off" into "face auth dead").
    #[must_use]
    pub fn with_mesh_degraded(mut self, path: &str) -> (Self, Option<irlume_common::Error>) {
        if std::path::Path::new(path).exists() {
            match irlume_vision::FaceMesh::load_from_file(path) {
                Ok(m) => self.mesh = Some(m),
                Err(e) => return (self, Some(e)),
            }
        }
        (self, None)
    }

    /// Load the checked mesh, returning the engine on failure so the caller
    /// can enforce strict refusal or allow degraded rescue.
    #[must_use]
    pub fn with_mesh_weights_degraded(
        mut self,
        model: irlume_common::HashedModel,
    ) -> (Self, Option<irlume_common::Error>) {
        match irlume_vision::FaceMesh::load_from_model(model) {
            Ok(mesh) => self.mesh = Some(mesh),
            Err(e) => return (self, Some(e)),
        }
        (self, None)
    }

    /// Load the BlazeFace short-range rescue detector (improves detection on
    /// saturated outdoor frames). No-op if the file is absent.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn with_blaze_rescue(mut self, path: &str) -> irlume_common::Result<Self> {
        // Shipped short-range rescue (ONNX).
        if std::path::Path::new(path).exists() {
            self.blaze = Some(Rescue(irlume_vision::BlazeRescue::load_from_file(path)?));
        }
        Ok(self)
    }

    /// Load the rescue detector from the caller's checked bytes.
    ///
    /// # Errors
    /// Returns the session error if the detector cannot be loaded.
    pub fn with_blaze_rescue_weights(mut self, bytes: &[u8]) -> irlume_common::Result<Self> {
        self.blaze = Some(Rescue(irlume_vision::BlazeRescue::load_from_memory(bytes)?));
        Ok(self)
    }

    pub fn has_blaze_rescue(&self) -> bool {
        self.blaze.is_some()
    }

    /// Load the shipped ViT RGB PAD classifier (`liveness_vit.onnx`,
    /// ADR-0013). No-op if the file is absent; ADR-0019 makes the resulting
    /// unavailable evidence a password-fallback denial without turning model
    /// absence into a daemon startup failure.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn with_vit_pad(mut self, path: &str) -> irlume_common::Result<Self> {
        if std::path::Path::new(path).exists() {
            self.vit_pad = Some(irlume_vision::PadVit::load_from_file(path)?);
        }
        Ok(self)
    }

    #[must_use]
    pub fn with_vit_pad_degraded(mut self, path: &str) -> (Self, Option<irlume_common::Error>) {
        if std::path::Path::new(path).exists() {
            match irlume_vision::PadVit::load_from_file(path) {
                Ok(pad) => self.vit_pad = Some(pad),
                Err(e) => return (self, Some(e)),
            }
        }
        (self, None)
    }

    /// Attach the RGB PAD bytes already accepted by the caller's model policy.
    /// Parsing failures return the unchanged engine and the error. The ONNX
    /// session owns its parsed state when this returns; the bytes can be freed.
    #[must_use]
    pub fn with_vit_pad_weights_degraded(
        mut self,
        bytes: &[u8],
    ) -> (Self, Option<irlume_common::Error>) {
        match irlume_vision::PadVit::load_from_memory(bytes) {
            Ok(pad) => self.vit_pad = Some(pad),
            Err(error) => return (self, Some(error)),
        }
        (self, None)
    }

    /// Attach a pre-built ViT RGB PAD session (such as one loaded from a
    /// verified host-local prepacked ONNX cache, ADR-0047).
    #[must_use]
    pub fn with_vit_pad_session(mut self, pad: PadVit) -> Self {
        self.vit_pad = Some(pad);
        self
    }

    pub fn has_vit_pad(&self) -> bool {
        self.vit_pad.is_some()
    }

    /// Load the shipped IR PAD classifier (`flir.onnx`, ADR-0013): same
    /// weights/threshold as the opt-in catalog entry, default-on. Absent
    /// files retain unavailable evidence and therefore force password fallback
    /// on IR-requiring face paths (ADR-0019).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn with_pad_ir(mut self, path: &str) -> irlume_common::Result<Self> {
        if std::path::Path::new(path).exists() {
            self.pad_ir = Some(irlume_vision::PadIr::load_from_file(path)?);
        }
        Ok(self)
    }

    #[must_use]
    pub fn with_pad_ir_degraded(mut self, path: &str) -> (Self, Option<irlume_common::Error>) {
        if std::path::Path::new(path).exists() {
            match irlume_vision::PadIr::load_from_file(path) {
                Ok(pad) => self.pad_ir = Some(pad),
                Err(e) => return (self, Some(e)),
            }
        }
        (self, None)
    }

    /// Attach the IR PAD bytes already accepted by the caller's model policy.
    /// Parsing failures return the unchanged engine and the error. The ONNX
    /// session owns its parsed state when this returns; the bytes can be freed.
    #[must_use]
    pub fn with_pad_ir_weights_degraded(
        mut self,
        bytes: &[u8],
    ) -> (Self, Option<irlume_common::Error>) {
        match irlume_vision::PadIr::load_from_memory(bytes) {
            Ok(pad) => self.pad_ir = Some(pad),
            Err(error) => return (self, Some(error)),
        }
        (self, None)
    }

    pub fn has_pad_ir(&self) -> bool {
        self.pad_ir.is_some()
    }

    /// Record one ViT PAD score and answer whether the 5-frame-median vote
    /// DENIES. Median (not mean) per the qualification protocol, which
    /// measured presentation medians (ADR-0013 section 4). The ring
    /// keeps the last [`VIT_PAD_VOTE_N`] scores of THIS authentication only
    /// (`authenticate_for` clears it).
    fn vit_pad_votes_deny(&mut self, score: f32) -> bool {
        if !score.is_finite() {
            return false; // inference garbage abstains, deny-only cannot fire on it
        }
        self.vit_scores.push(score);
        vit_vote_denies(&self.vit_scores)
    }

    /// Settle one raw RGB cue through the existing request-local vote ring.
    fn settle_rgb_pad(
        &mut self,
        verdict: Verdict,
        reason: String,
        deny_cause: irlume_liveness::DenyCause,
        rgb_pad: PadEvidence,
    ) -> (Verdict, String, irlume_liveness::DenyCause) {
        match rgb_pad {
            PadEvidence::Score(p) => {
                irlume_common::dlog!("pad-vit: p_spoof {p:.3}");
                if self.vit_pad_votes_deny(p) {
                    irlume_common::dlog!(
                        "pad-vit: 5-frame median >= {VIT_PAD_THRESHOLD:.2}; downgrading Live to Spoof"
                    );
                    (
                        Verdict::Spoof,
                        "RGB PAD cue flags a spoof; use your password".into(),
                        irlume_liveness::DenyCause::Other,
                    )
                } else {
                    (verdict, reason, deny_cause)
                }
            }
            _ => (verdict, reason, deny_cause),
        }
    }

    /// A produced score is not yet a completed five-score PAD decision.
    /// Both credential and enrollment admission must wait for that decision.
    /// A break in usable evidence invalidates the partial presentation window.
    fn qualify_rgb_pad_evidence(&mut self, a: &mut Assessment) {
        match a.rgb_pad {
            PadEvidence::Score(p) if p.is_finite() && a.verdict == Verdict::Live => {
                if self.vit_scores.len() < VIT_PAD_VOTE_N {
                    a.rgb_pad = PadEvidence::Pending;
                }
            }
            _ => {
                self.vit_scores.clear();
                if matches!(a.rgb_pad, PadEvidence::Score(p) if !p.is_finite()) {
                    a.rgb_pad = PadEvidence::InferenceFailed;
                }
            }
        }
    }

    /// Detection rescue (cascade stage 2): when YuNet returns no face, try
    /// BlazeFace and refine its coarse box into the 5 alignment landmarks
    /// with FaceMesh (BlazeFace has no mouth corners and its eyes measured
    /// 0.087 NME vs YuNet's 0.053; never align from its own keypoints).
    /// Returns a Detection shaped exactly like YuNet's, or None when either
    /// optional model is absent or no face clears the threshold.
    fn rescue_detect(&mut self, view: &align::RgbView<'_>, tag: &str) -> Option<Detection> {
        self.rescue_detect_with_ambiguity(view, tag)
            .map(|(det, _)| det)
    }

    fn rescue_detect_with_ambiguity(
        &mut self,
        view: &align::RgbView<'_>,
        tag: &str,
    ) -> Option<(Detection, bool)> {
        let blaze = self.blaze.as_mut()?;
        let mesh = self.mesh.as_mut()?;
        let (bbox, score, ambiguous) = blaze.detect_top_with_ambiguity(view).ok().flatten()?;
        // (both rescue variants return the same coarse-box contract; the
        // mesh refine below is what turns either into alignment landmarks)
        let lm = mesh.landmarks(view, &bbox, 0.25).ok()?;
        if lm.len() < irlume_vision::MESH_N {
            return None;
        }
        const RESCUE_LEFT_EYE_RING: [usize; 6] = [33, 160, 158, 133, 153, 144];
        const RESCUE_RIGHT_EYE_RING: [usize; 6] = [362, 385, 387, 263, 373, 380];
        let center = |idx: &[usize; 6]| {
            let (mut x, mut y) = (0.0f32, 0.0f32);
            for &i in idx {
                x += lm[i].0;
                y += lm[i].1;
            }
            (x / 6.0, y / 6.0)
        };
        let e1 = center(&RESCUE_LEFT_EYE_RING);
        let e2 = center(&RESCUE_RIGHT_EYE_RING);
        let (le, re) = if e1.0 <= e2.0 { (e1, e2) } else { (e2, e1) };
        let (m1, m2) = (lm[61], lm[291]);
        let (ml, mr) = if m1.0 <= m2.0 { (m1, m2) } else { (m2, m1) };
        irlume_common::dlog!(
            "detect({tag}): blaze rescue fired (score {score:.2}, ambiguous={ambiguous})"
        );
        Some((
            Detection {
                bbox,
                score,
                landmarks: [le, re, lm[1], ml, mr],
            },
            ambiguous,
        ))
    }

    pub fn has_mesh(&self) -> bool {
        self.mesh.is_some()
    }

    fn run_camera_operation<T>(
        operation: &irlume_camera::lease::CameraOperationSession,
        task: impl FnOnce() -> irlume_common::Result<T>,
    ) -> irlume_common::Result<T> {
        operation.run(task).map_err(lease_unavailable)?
    }

    /// One capture: RGB+IR → liveness verdict + (if a face) its embedding.
    /// Capture + assess, choosing the path from the hardware: full cross-spectrum
    /// (RGB+IR) when an IR camera is present, else RGB-only (convenience).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn assess(&mut self) -> irlume_common::Result<Assessment> {
        self.assess_with_diagnostics(&())
    }

    fn with_active_registration<T>(
        &mut self,
        registration: Option<irlume_core::calib::IrToRgbRegistration>,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        struct RegistrationScope<'a> {
            engine: &'a mut Engine,
            previous: Option<irlume_core::calib::IrToRgbRegistration>,
        }
        impl Drop for RegistrationScope<'_> {
            fn drop(&mut self) {
                self.engine.active_registration = self.previous.take();
            }
        }
        let previous = std::mem::replace(
            &mut self.active_registration,
            registration.filter(|r| r.is_valid()),
        );
        let scope = RegistrationScope {
            engine: self,
            previous,
        };
        f(scope.engine)
    }

    /// [`Self::assess`] reporting its capture stages to `diagnostics`, so
    /// the caller's operation scope sees the camera the capture reached.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn assess_with_diagnostics(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Assessment> {
        let mut request = self.prepare_camera_request()?;
        request.assess_prepared(diagnostics)
    }

    fn assess_prepared(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Assessment> {
        // One-shot entry: no authenticate_for/capture_scans ran to clear the
        // ViT vote ring, so repeated assess() calls must not accumulate a
        // cross-presentation vote (GLM review finding 2).
        self.vit_scores.clear();
        // The setup interval runs from here to the start of the capture
        // route; a caller's scope learns the camera was reached from that
        // mark even when the capture is cancelled before a stage reports.
        self.begin_capture_setup();
        // Resolve the capture-mode selection through the qualification store
        // BEFORE acquiring the streaming operation, exactly as
        // authenticate_for does at its own entry: without this the one-shot
        // path silently runs the sequential default and a stored
        // qualified_concurrent verdict never applies (#719). The diagnostic
        // open inside standalone_capture_mode_selection closes fully before
        // the streaming operation below acquires the pair.
        let mut selection = if self.ir_available {
            standalone_capture_mode_selection(&self.rgb_dev, &self.ir_dev)
        } else {
            unavailable_capture_mode_selection()
        };
        let endpoints: Vec<&str> = if self.ir_available {
            vec![self.rgb_dev.as_str(), self.ir_dev.as_str()]
        } else {
            vec![self.rgb_dev.as_str()]
        };
        let operation = irlume_camera::lease::acquire_camera_operation(
            &endpoints,
            irlume_camera::lease::CameraOperationKind::Authentication,
            std::time::Duration::from_secs(2),
        )
        .map_err(lease_unavailable)?;
        self.emit_capture_setup(diagnostics);
        // Announce the selection this one-shot path resolved without the
        // sink: identify's trace carries rgb_capture/ir_capture stages, and
        // without the marker a schedule-aware reader cannot tell a
        // sequential pair from a concurrent one (found on the #856 BRIO
        // acceptance trace). Every other capture route emits the same
        // context after its selection.
        emit_capture_context(&selection, self.ir_available, diagnostics);
        operation
            .run(|| {
                if !self.ir_available {
                    return self.assess_rgb_only_with_diagnostics(diagnostics);
                }
                if !selection.is_sequential() {
                    let held_cams = match operation.open_pair(&self.rgb_dev, &self.ir_dev) {
                        (Ok(rgb), Ok(ir)) => Some((rgb, ir)),
                        _ => None,
                    };
                    if let Some((rgb, ir)) = held_cams.as_ref() {
                        match self.assess_with_fresh_pair(
                            rgb,
                            ir,
                            Some(&selection),
                            &operation,
                            diagnostics,
                            &(),
                            None,
                        ) {
                            Ok(assessment) => {
                                drop(held_cams);
                                self.check_request_cancelled()?;
                                if assessment.embedding.is_none()
                                    && assessment.ir_embedding.is_some()
                                    && assessment.verdict != Verdict::Spoof
                                {
                                    irlume_common::dlog!(
                                        "assess: fresh pair saw an IR face without RGB; \
                                         retrying sequentially after releasing held handles"
                                    );
                                    diagnostics.emit_share_safe(
                                        irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                                            reason: irlume_common::diagnostics::RuntimeViolationLabel::ConcurrentCaptureFailure,
                                        },
                                    );
                                    self.vit_scores.clear();
                                    selection.demote_operation();
                                } else {
                                    return Ok(assessment);
                                }
                            }
                            Err(CapturePathError::ConcurrentPair(_)) => {
                                drop(held_cams);
                                demote_after_concurrent_capture_failure(&mut selection);
                            }
                            Err(CapturePathError::Other(error)) => return Err(error),
                        }
                    } else {
                        drop(held_cams);
                        diagnostics.emit_share_safe(
                            irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                                reason:
                                    irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure,
                            },
                        );
                        selection.demote_operation();
                    }
                }
                self.assess_full(&selection, &operation, diagnostics)
            })
            .map_err(lease_unavailable)?
    }

    /// Assess a selected split capture for diagnostics under its original lease.
    ///
    /// This produces evidence only: it loads no enrollment, matches no account,
    /// releases no credential and enables no split authentication entry point.
    /// The caller supplies a Diagnostics capability and the Engine's endpoints
    /// must match both selected sides. IR-off policy remains authoritative.
    ///
    /// # Errors
    /// Refuses an ordinary/non-diagnostic or stale operation, disabled IR,
    /// cancellation/deadline, capture/provenance failure or inference failure.
    pub fn assess_split_in_operation(
        &mut self,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Assessment> {
        self.with_split_diagnostic_state(operation, diagnostics, |engine| {
            engine.assess_full(
                &unavailable_capture_mode_selection(),
                operation,
                diagnostics,
            )
        })
    }

    fn with_split_diagnostic_state<T>(
        &mut self,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        assess: impl FnOnce(&mut Self) -> irlume_common::Result<T>,
    ) -> irlume_common::Result<T> {
        if !operation.lease().is_split_pair()
            || operation.lease().operation()
                != irlume_camera::lease::CameraOperationKind::Diagnostics
            || !self.ir_available
        {
            return Err(irlume_common::Error::Hardware(
                "split assessment requires a diagnostic operation with IR enabled".into(),
            ));
        }
        if self.camera_selection.is_some()
            || self.primary_attempt.is_some()
            || self.secondary_attempt.is_some()
            || !self.vit_scores.is_empty()
            || self.capture_setup_started.is_some()
        {
            return Err(irlume_common::Error::Hardware(
                "split diagnostics cannot enter a pending Engine request".into(),
            ));
        }
        operation
            .lease()
            .frame_binding(&self.rgb_dev, irlume_camera::contracts::StreamRole::Rgb)
            .map_err(lease_unavailable)?;
        operation
            .lease()
            .frame_binding(&self.ir_dev, irlume_camera::contracts::StreamRole::Ir)
            .map_err(lease_unavailable)?;
        self.check_request_active()?;
        let state = SplitDiagnosticState { engine: self };
        state.engine.begin_capture_setup();
        state.engine.emit_capture_setup(diagnostics);
        Self::run_camera_operation(operation, || assess(state.engine))
    }

    /// Perform one bounded, production-shaped camera capture for a support
    /// report. This publishes no enrollment or qualification state and never
    /// discovers emitter controls; IR session creation uses only the ordinary
    /// already-authorized emitter path.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn support_probe(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<irlume_common::diagnostics::SupportProbeResult> {
        self.support_probe_with_cause(diagnostics)
            .map(|(result, _)| result)
    }

    /// Execute a bounded support probe and return its share-safe wire result
    /// together with the typed [`irlume_common::OutcomeCause`] of any
    /// underlying capture error when `outcome == ProbeOutcome::Failed`.
    ///
    /// # Errors
    ///
    /// Returns any camera request preparation error before the probe runs.
    pub fn support_probe_with_cause(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<(
        irlume_common::diagnostics::SupportProbeResult,
        Option<irlume_common::OutcomeCause>,
    )> {
        let mut request = self.prepare_camera_request()?;
        request.support_probe_prepared(diagnostics)
    }

    fn support_probe_prepared(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<(
        irlume_common::diagnostics::SupportProbeResult,
        Option<irlume_common::OutcomeCause>,
    )> {
        use irlume_common::diagnostics::{DiagnosticSink as _, ProbeOutcome, ProbeRoleOutcome};

        let probe_sink = SupportProbeSink::new(diagnostics);
        let (rgb_dev, ir_dev) = (self.rgb_dev.clone(), self.ir_dev.clone());
        let endpoints: Vec<&str> = if self.ir_available {
            vec![rgb_dev.as_str(), ir_dev.as_str()]
        } else {
            vec![rgb_dev.as_str()]
        };
        let operation = match irlume_camera::lease::acquire_camera_operation(
            &endpoints,
            irlume_camera::lease::CameraOperationKind::Diagnostics,
            std::time::Duration::from_secs(2),
        ) {
            Ok(operation) => operation,
            Err(_) => {
                let selection = unavailable_capture_mode_selection();
                emit_capture_context(&selection, self.ir_available, &probe_sink);
                probe_sink.emit_share_safe(
                    irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                        reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure,
                    },
                );
                let (schedule, source) = diagnostic_capture_schedule(&selection, self.ir_available);
                return Ok((
                    support_probe_result(
                        schedule,
                        source,
                        ProbeOutcome::Unavailable,
                        probe_sink.fallback(),
                        ProbeRoleOutcome::Missing,
                        ProbeRoleOutcome::Missing,
                    ),
                    None,
                ));
            }
        };

        if !self.ir_available {
            let selection = unavailable_capture_mode_selection();
            emit_capture_context(&selection, false, &probe_sink);
            let (schedule, source) = diagnostic_capture_schedule(&selection, false);
            if let Ok(rgb) = operation.open_rgb(&rgb_dev) {
                if let Ok(camera) = rgb.diagnostic_camera_context() {
                    probe_sink.emit_trace(
                        irlume_common::diagnostics::TraceEventKind::StreamContract {
                            role: irlume_common::diagnostics::CameraRoleLabel::Rgb,
                            requested: camera.requested.clone(),
                            accepted: camera.accepted.clone(),
                        },
                    );
                    publish_rgb_only_support_context(camera, &probe_sink);
                }
            }
            let captured = Self::run_camera_operation(&operation, || {
                self.assess_rgb_only_with_diagnostics(&probe_sink)
                    .map(|_| ())
            });
            let failure_cause = captured.as_ref().err().map(irlume_common::Error::cause);
            return Ok((
                support_probe_result(
                    schedule,
                    source,
                    if captured.is_ok() {
                        ProbeOutcome::RgbOnlyCaptured
                    } else {
                        ProbeOutcome::Failed
                    },
                    None,
                    if captured.is_ok() {
                        ProbeRoleOutcome::Captured
                    } else {
                        ProbeRoleOutcome::Failed
                    },
                    ProbeRoleOutcome::Missing,
                ),
                failure_cause,
            ));
        }

        let resolved_cams = match operation.open_pair(&rgb_dev, &ir_dev) {
            (Ok(rgb), Ok(ir)) => Some((rgb, ir)),
            _ => None,
        };
        let mut selection = resolved_cams
            .as_ref()
            .map_or_else(unavailable_capture_mode_selection, |(rgb, ir)| {
                capture_mode_selection_with_diagnostics(rgb, ir, &probe_sink)
            });
        emit_capture_context(&selection, true, &probe_sink);
        if resolved_cams.is_none() {
            probe_sink.emit_share_safe(
                irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                    reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure,
                },
            );
        }
        let (selected_schedule, selected_source) = diagnostic_capture_schedule(&selection, true);
        let sequential = selection.is_sequential();
        let held_cams = cameras_for_held_pair(sequential, resolved_cams);

        if let (Some((rgb, ir)), false) = (&held_cams, sequential) {
            let progress = self.capture_progress();
            match arm_pair_transactionally(
                || rgb.session_with_progress(&progress),
                || ir.session_for_pair_with_progress(&progress),
            ) {
                Ok((mut rgb_session, mut ir_session)) => {
                    match irlume_camera::establish_pair_rate(&mut rgb_session, &mut ir_session) {
                        Ok(()) => match self.assess_full_with_operation(
                            Some((&mut rgb_session, &mut ir_session)),
                            Some(&selection),
                            &operation,
                            &probe_sink,
                        ) {
                            Ok(_) => {
                                return Ok((
                                    support_probe_result(
                                        selected_schedule,
                                        selected_source,
                                        ProbeOutcome::Captured,
                                        probe_sink.fallback(),
                                        ProbeRoleOutcome::Captured,
                                        ProbeRoleOutcome::Captured,
                                    ),
                                    None,
                                ));
                            }
                            Err(CapturePathError::ConcurrentPair(_)) => {
                                drop(rgb_session);
                                drop(ir_session);
                                demote_after_concurrent_capture_failure(&mut selection);
                            }
                            Err(CapturePathError::Other(error)) => {
                                return Ok((
                                    support_probe_result(
                                        selected_schedule,
                                        selected_source,
                                        ProbeOutcome::Failed,
                                        probe_sink.fallback(),
                                        ProbeRoleOutcome::Failed,
                                        ProbeRoleOutcome::Failed,
                                    ),
                                    Some(error.cause()),
                                ));
                            }
                        },
                        Err(_) => {
                            emit_capture_fallback(
                                RuntimeDegradation::PairRateEstablishmentFailure,
                                &probe_sink,
                            );
                            demote_after_pair_rate_failure(&mut selection);
                        }
                    }
                }
                Err(_) => {
                    emit_capture_fallback(RuntimeDegradation::PairArmFailure, &probe_sink);
                    demote_after_pair_arm_failure(&mut selection);
                }
            }
        }

        drop(held_cams);
        let captured =
            self.assess_full_with_operation(None, Some(&selection), &operation, &probe_sink);
        let failure_cause = captured.as_ref().err().map(CapturePathError::cause);
        let fallback_reason = probe_sink.fallback();
        Ok((
            support_probe_result(
                selected_schedule,
                selected_source,
                if captured.is_ok() {
                    if fallback_reason.is_some() {
                        ProbeOutcome::FallbackCaptured
                    } else {
                        ProbeOutcome::Captured
                    }
                } else {
                    ProbeOutcome::Failed
                },
                fallback_reason,
                if captured.is_ok() {
                    ProbeRoleOutcome::Captured
                } else {
                    ProbeRoleOutcome::Failed
                },
                if captured.is_ok() {
                    ProbeRoleOutcome::Captured
                } else {
                    ProbeRoleOutcome::Failed
                },
            ),
            failure_cause,
        ))
    }

    /// RGB-only capture + algorithmic (no-IR) liveness, the convenience-tier
    /// path for devices without an IR camera. Anti-spoof here is DETERRENT-grade
    /// (well-lit + frontal + screen/glare heuristic), which is why this tier is
    /// limited to lock-screen unlock and never releases credentials.
    fn assess_rgb_only_with_diagnostics(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Assessment> {
        self.assess_rgb_only_observed(diagnostics, &())
    }

    fn assess_rgb_only_observed(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<Assessment> {
        self.check_request_active()?;
        let capture_started = std::time::Instant::now();
        let rgb = match irlume_camera::capture_rgb_denoised_with_control(
            &self.rgb_dev,
            &self.capture_control(),
        ) {
            Ok(frame) => frame,
            Err(error) => {
                // A failed capture still spent its wall time; the timing is
                // emitted before the error propagates (#1147 review
                // round 18).
                diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
                    stage: irlume_common::diagnostics::TraceStage::RgbCapture,
                    elapsed_us: u64::try_from(capture_started.elapsed().as_micros())
                        .unwrap_or(u64::MAX),
                });
                return Err(error);
            }
        };
        if let Some(event) = irlume_camera::diagnostic_stream_evidence(&rgb) {
            diagnostics.emit_trace(event);
        }
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::RgbCapture,
            elapsed_us: u64::try_from(capture_started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
        let DeferredAssessment {
            mut assessment,
            identity: (rgb_image, _),
            ..
        } = self.assess_rgb_only_frame_deferred(rgb, diagnostics)?;
        self.check_request_active()?;
        report_existing_rgb(observer, rgb_image.as_ref());
        let embedding = match rgb_image {
            Some(image) => {
                let view = align::RgbView {
                    data: &image.data,
                    width: image.width,
                    height: image.height,
                };
                Some(
                    self.emb
                        .embed_tta(&align::align_to_arcface(&view, &image.face.landmarks)?)?,
                )
            }
            None => None,
        };
        self.check_request_active()?;
        assessment.embedding = embedding;
        Ok(assessment)
    }

    /// Frame-level RGB-only assessment with the identity input DEFERRED: the
    /// convenience tier's grouped collector assesses every sample's liveness
    /// and PAD evidence before any identity inference, mirroring the pair
    /// group's deferral contract. The eager single-attempt path materializes
    /// immediately above. Liveness, PAD vote arithmetic and diagnostics are
    /// byte-identical to the former inline body.
    fn assess_rgb_only_frame_deferred(
        &mut self,
        rgb: irlume_camera::Frame,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<DeferredAssessment<PairIdentity>> {
        let rgb_view = align::RgbView {
            data: &rgb.data,
            width: rgb.width,
            height: rgb.height,
        };
        self.check_request_active()?;
        let detection_started = std::time::Instant::now();
        let rgb_faces = self.det.detect(&rgb_view)?;
        let rgb_top = top_detection(&rgb_faces).cloned();
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::Detection,
            elapsed_us: u64::try_from(detection_started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::DetectorCount {
            role: irlume_common::diagnostics::CameraRoleLabel::Rgb,
            count: u32::try_from(rgb_faces.len()).unwrap_or(u32::MAX),
        });
        let rgb_luma_opt = rgb_top
            .as_ref()
            .and_then(|f| rgb_luma_stats_opt(&rgb.data, rgb.width, rgb.height, &f.bbox));
        let (rgb_brightness, rgb_specular) = rgb_luma_opt.unwrap_or((0.0, 0.0));
        let raw_rgb_face_brightness = rgb_luma_opt.map(|(mean, _)| mean);
        let rgb_sharpness = rgb_top.as_ref().map(|f| {
            irlume_vision::quality::laplacian_var_bbox(&rgb.data, rgb.width, rgb.height, 3, &f.bbox)
        });
        let rgb_contrast = rgb_top.as_ref().map(|f| {
            irlume_vision::quality::contrast_bbox(&rgb.data, rgb.width, rgb.height, 3, &f.bbox)
        });
        // 2D-FFT moiré / pixel-grid cue (screen-replay deterrent).
        let rgb_moire = rgb_top
            .as_ref()
            .map(|f| {
                irlume_vision::moire::moire_score(&irlume_vision::moire::face_gray_n(
                    &rgb.data, rgb.width, rgb.height, &f.bbox,
                ))
            })
            .unwrap_or(0.0);
        let pose = rgb_top
            .as_ref()
            .map(|f| irlume_vision::head_pose(&f.landmarks));
        let signals = Signals {
            rgb_face: rgb_top.as_ref().map(|f| irlume_liveness::FaceBox {
                cx: (f.bbox[0] + f.bbox[2]) / 2.0 / rgb.width as f32,
                cy: (f.bbox[1] + f.bbox[3]) / 2.0 / rgb.height as f32,
                score: f.score,
            }),
            ir_face: None,
            ir_face_brightness: 0.0,
            ir_center_edge_ratio: 0.0,
            // RGB-only path: no IR frame exists to glint.
            ir_eye_glint: None,
            head_yaw_asym: pose.map(|p| p.yaw_asym).unwrap_or(0.0),
            head_pitch_frac: pose.map(|p| p.pitch_frac).unwrap_or(0.5),
            ir_ambient: 0.0, // RGB-only path: no IR burst to measure
            face_frac: face_frac_of(rgb_top.as_ref().map(|f| &f.bbox), rgb.width),
            // RGB-only path: no IR frame exists to clip.
            ir_saturated_frac: None,
            ir_persistent_saturated_frac: None,
            ir_ceiling_known: false,
            rgb_face_brightness: rgb_brightness,
            rgb_specular_frac: rgb_specular,
            rgb_moire_score: rgb_moire,
        };
        let liveness_started = std::time::Instant::now();
        let (verdict, cues, reason) = self.gate.evaluate_rgb_only(&signals);
        let deny_cause = cues.deny_cause;
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::Liveness,
            elapsed_us: u64::try_from(liveness_started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
        diagnostics.emit_trace(irlume_liveness::diagnostic_trace_decision(
            verdict, &signals,
        ));
        irlume_common::dlog!(
            "liveness(rgb-only): {verdict:?} ({reason}); bright={:.0} specular={:.2} moire={:.0} face_frac={:.3} sharp={} contrast={} (recorded for #174, gates nothing)",
            signals.rgb_face_brightness,
            signals.rgb_specular_frac,
            signals.rgb_moire_score,
            signals.face_frac,
            rgb_sharpness
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "n/a".into()),
            rgb_contrast
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| "n/a".into())
        );
        // Shipped ViT RGB PAD cue (ADR-0013): on the RGB-ONLY tier this is
        // the one measured defence against the life-size print (the 2026-06-30
        // breach species; IR face-presence does not exist here). Same deny-only
        // 5-median contract as the cross-spectrum path.
        self.check_request_active()?;
        let rgb_pad = match (verdict, rgb_top.as_ref(), self.vit_pad.as_mut()) {
            (Verdict::Live, Some(_), None) => PadEvidence::Unavailable,
            (Verdict::Live, Some(f), Some(pad)) => match pad.p_spoof(&rgb_view, &f.bbox) {
                Ok(p) if p.is_finite() => PadEvidence::Score(p),
                Ok(_) => PadEvidence::InferenceFailed,
                Err(e) => {
                    irlume_common::dlog!("pad-vit: inference failed ({e})");
                    PadEvidence::InferenceFailed
                }
            },
            _ => PadEvidence::NotApplicable,
        };
        self.check_request_active()?;
        let (verdict, reason, deny_cause) = match rgb_pad {
            PadEvidence::Score(p) => {
                irlume_common::dlog!("pad-vit(rgb-only): p_spoof {p:.3}");
                if self.vit_pad_votes_deny(p) {
                    irlume_common::dlog!(
                        "pad-vit: 5-frame median >= {VIT_PAD_THRESHOLD:.2}; downgrading Live to Spoof"
                    );
                    (
                        Verdict::Spoof,
                        "RGB PAD cue flags a spoof; use your password".into(),
                        irlume_liveness::DenyCause::Other,
                    )
                } else {
                    (verdict, reason, deny_cause)
                }
            }
            _ => (verdict, reason, deny_cause),
        };
        self.check_request_active()?;
        let rgb_frame_mean = irlume_camera::frame_mean(&rgb.data);
        let rgb_backlight_contrast = rgb_backlight_contrast_for_guidance(
            &rgb.data,
            rgb.width,
            rgb.height,
            rgb_top.as_ref(),
            rgb_brightness,
        );
        let high_backlighting = guidance::is_rgb_backlit(rgb_backlight_contrast);
        let assessment = Assessment {
            verdict,
            reason,
            deny_cause,
            embedding: None,
            rgb_frame_mean,
            head_yaw_signed: pose.map(|p| p.yaw_signed).filter(|v| v.is_finite()),
            rgb_sharpness,
            rgb_contrast,
            ir_embedding: None,
            signals,
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            raw_rgb_face_brightness,
            raw_ir_face_brightness: None,
            ir_ambient_share: None, // RGB-only path: no IR burst to measure
            shipped_ir_fake: None,  // RGB-only path: no IR frame exists
            rgb_pad,
            ir_pad: PadEvidence::NotApplicable,
            sequential_pair: false, // RGB-only path: no pair exists
            split_pair: false,
            paired_landmarks: None,
            high_backlighting,
        };
        Ok(DeferredAssessment {
            assessment,
            identity: (
                rgb_top.map(|face| IdentityImage {
                    data: rgb.data,
                    width: rgb.width,
                    height: rgb.height,
                    face,
                }),
                None,
            ),
            ir_washout_roi: None,
        })
    }

    /// Assess one pair using the selected per-capture strategy.
    fn assess_full(
        &mut self,
        selection: &CaptureModeSelection,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Assessment> {
        self.assess_full_with(None, Some(selection), operation, diagnostics)
            .map_err(CapturePathError::into_inner)
    }

    /// Fresh streams for every assessment: caller work between attempts must
    /// never leave a reusable mmap queue overflowing while nobody drains it.
    #[allow(clippy::too_many_arguments)]
    fn assess_with_fresh_pair(
        &mut self,
        rgb: &irlume_camera::RgbCamera,
        ir: &irlume_camera::IrCamera,
        mode: Option<&CaptureModeSelection>,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
        roi_retry: Option<ir_washout_roi::FreshPairRoiBudget<'_>>,
    ) -> Result<Assessment, CapturePathError> {
        self.assess_with_fresh_pair_finish(
            rgb,
            ir,
            mode,
            operation,
            diagnostics,
            roi_retry,
            |engine, evidence| {
                report_existing_rgb(observer, evidence.identity.0.as_ref());
                engine
                    .materialize_pair_identity(evidence, diagnostics)
                    .map_err(CapturePathError::from)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assess_with_fresh_pair_finish<T>(
        &mut self,
        rgb: &irlume_camera::RgbCamera,
        ir: &irlume_camera::IrCamera,
        mode: Option<&CaptureModeSelection>,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        roi_retry: Option<ir_washout_roi::FreshPairRoiBudget<'_>>,
        finish: impl FnOnce(&mut Self, DeferredAssessment<PairIdentity>) -> Result<T, CapturePathError>,
    ) -> Result<T, CapturePathError> {
        let setup_error = |reason, error| concurrent_setup_error(mode, diagnostics, reason, error);
        let control = self.capture_control();
        let started = std::time::Instant::now();
        let pair = arm_pair_transactionally(
            || rgb.session_with_control(&control),
            || ir.session_for_pair_with_control(&control),
        );
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::StreamArm,
            elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
        let pair = pair.map_err(|error| setup_error(RuntimeDegradation::PairArmFailure, error))?;
        let result = with_owned_pair(pair, diagnostics, |rgb, ir| {
            rgb.enable_retained_probe_burst();
            ir.enable_retained_probe_burst();
            let started = std::time::Instant::now();
            let rate = irlume_camera::establish_pair_rate(rgb, ir);
            diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
                stage: irlume_common::diagnostics::TraceStage::RateEstablishment,
                elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            });
            emit_rate_evidence(
                diagnostics,
                [
                    rgb.diagnostic_rate_evidence(),
                    ir.diagnostic_rate_evidence(),
                ],
            );
            rate.map_err(|error| {
                setup_error(RuntimeDegradation::PairRateEstablishmentFailure, error)
            })?;
            if let Some(budget) = roi_retry {
                let sample_started = std::time::Instant::now();
                let evidence = self.assess_full_with_finish(
                    Some((rgb, ir)),
                    mode,
                    operation,
                    diagnostics,
                    |_, evidence| Ok(evidence),
                )?;
                let sample_cost = sample_started.elapsed();
                let mut roi_applied = false;
                if let Some(cand) = evidence.ir_washout_roi {
                    if let Some(observer) = budget.observer {
                        observer.check().map_err(CapturePathError::Other)?;
                    }
                    if budget.preempt_on_stop && self.should_stop() {
                        return Err(CapturePathError::Other(irlume_common::Error::Preempted(
                            "an authentication needed the camera; nothing was saved, please retry"
                                .into(),
                        )));
                    }
                    self.check_request_active()
                        .map_err(CapturePathError::Other)?;
                    let remaining = budget
                        .deadline
                        .saturating_duration_since(std::time::Instant::now());
                    if let Some(settle_cap) = ir_washout_roi::roi_settle_cap(remaining, sample_cost)
                    {
                        if ir.apply_face_roi(cand.norm_bbox)
                            == irlume_camera::ir_roi::RoiApplyOutcome::Applied
                        {
                            rgb.clear_retained_probe_frames();
                            ir.clear_retained_probe_frames();
                            self.vit_scores.clear();
                            let settle_deadline = std::time::Instant::now() + settle_cap;
                            irlume_camera::drain_pair_for_roi_settle(rgb, ir, settle_deadline)
                                .map_err(|error| {
                                    if matches!(
                                        error,
                                        irlume_common::Error::Preempted(_)
                                            | irlume_common::Error::DeadlineExpired
                                    ) {
                                        CapturePathError::Other(error)
                                    } else {
                                        setup_error(
                                            RuntimeDegradation::ConcurrentCaptureFailure,
                                            error,
                                        )
                                    }
                                })?;
                            if let Some(observer) = budget.observer {
                                observer.check().map_err(CapturePathError::Other)?;
                            }
                            if budget.preempt_on_stop && self.should_stop() {
                                return Err(CapturePathError::Other(
                                    irlume_common::Error::Preempted(
                                        "an authentication needed the camera; nothing was saved, please retry"
                                            .into(),
                                    ),
                                ));
                            }
                            self.check_request_active()
                                .map_err(CapturePathError::Other)?;
                            // Recheck caller-supplied budget deadline (for example
                            // enrollment's separate inactivity budget) before
                            // launching a second full assessment; returning the
                            // first evidence preserves the outer enrollment loop's
                            // short-capture inactivity handling.
                            if std::time::Instant::now() >= budget.deadline {
                                return finish(self, evidence);
                            }
                            roi_applied = true;
                        }
                    }
                }
                if !roi_applied {
                    return finish(self, evidence);
                }
            }
            self.assess_full_with_finish(Some((rgb, ir)), mode, operation, diagnostics, finish)
        });
        self.arm_finalization();
        result
    }

    fn assess_full_with_operation(
        &mut self,
        held: Option<(
            &mut irlume_camera::RgbSession<'_>,
            &mut irlume_camera::IrSession<'_>,
        )>,
        capture_mode: Option<&CaptureModeSelection>,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> Result<Assessment, CapturePathError> {
        operation
            .run(|| self.assess_full_with(held, capture_mode, operation, diagnostics))
            .map_err(|error| CapturePathError::Other(lease_unavailable(error)))?
    }

    /// [`Self::assess_full`], optionally reusing already-streaming cameras.
    fn assess_full_with(
        &mut self,
        held: Option<(
            &mut irlume_camera::RgbSession<'_>,
            &mut irlume_camera::IrSession<'_>,
        )>,
        capture_mode: Option<&CaptureModeSelection>,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> Result<Assessment, CapturePathError> {
        self.assess_full_observed(held, capture_mode, operation, diagnostics, &())
    }

    fn assess_full_observed(
        &mut self,
        held: Option<(
            &mut irlume_camera::RgbSession<'_>,
            &mut irlume_camera::IrSession<'_>,
        )>,
        capture_mode: Option<&CaptureModeSelection>,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> Result<Assessment, CapturePathError> {
        #[cfg(feature = "test-support")]
        if held.is_none()
            && operation.lease().is_split_pair()
            && operation.lease().operation()
                == irlume_camera::lease::CameraOperationKind::Enrollment
        {
            if let Some(assessment) = self.fixture_assessment(operation)? {
                return Ok(assessment);
            }
        }
        self.assess_full_with_finish(
            held,
            capture_mode,
            operation,
            diagnostics,
            |engine, evidence| {
                report_existing_rgb(observer, evidence.identity.0.as_ref());
                engine
                    .materialize_pair_identity(evidence, diagnostics)
                    .map_err(CapturePathError::from)
            },
        )
    }

    fn assess_full_with_finish<T>(
        &mut self,
        held: Option<(
            &mut irlume_camera::RgbSession<'_>,
            &mut irlume_camera::IrSession<'_>,
        )>,
        capture_mode: Option<&CaptureModeSelection>,
        operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        finish: impl FnOnce(&mut Self, DeferredAssessment<PairIdentity>) -> Result<T, CapturePathError>,
    ) -> Result<T, CapturePathError> {
        let ir_to_rgb_registration = self.active_registration.clone();
        if operation.lease().is_split_pair() {
            if held.is_some() {
                return Err(irlume_common::Error::Hardware(
                    "split capture cannot use a held concurrent pair".into(),
                )
                .into());
            }
            // A split capability reserves both devices, never a concurrent
            // qualification. Every attempt pays complete sequential one-shots
            // under the original capability; no single-side recovery survives.
            let captured = irlume_camera::capture_split_pair_observed(
                &self.rgb_dev,
                &self.ir_dev,
                operation,
                &self.capture_control(),
                &|role, elapsed| {
                    let stage = match role {
                        irlume_camera::contracts::StreamRole::Rgb => {
                            Some(irlume_common::diagnostics::TraceStage::RgbCapture)
                        }
                        irlume_camera::contracts::StreamRole::Ir => {
                            Some(irlume_common::diagnostics::TraceStage::IrCapture)
                        }
                        _ => None,
                    };
                    if let Some(stage) = stage {
                        emit_trace_stage_ms(diagnostics, stage, elapsed.as_millis());
                    }
                },
            )?;
            captured.revalidate(operation)?;
            let detection = self.detect_rgb_assessment(captured.rgb(), None, diagnostics)?;
            let evidence = self.assess_captured_pair(
                PairCapture::Split(captured),
                detection,
                PairAssessmentContext {
                    operation,
                    capture_mode,
                    sequential: true,
                    pair_sequential_retried: false,
                    rgb_hard_retried: false,
                    held_sessions: false,
                    ir_ms: None,
                    rgb_pad_score: None,
                    ir_to_rgb_registration,
                    diagnostics,
                },
            )?;
            operation.lease().validate().map_err(lease_unavailable)?;
            let result = finish(self, evidence)?;
            operation.lease().validate().map_err(lease_unavailable)?;
            return Ok(result);
        }
        // Median-denoise the RGB frame so a single blurry/over-exposed frame
        // can't false-reject a genuine user (IR is already brightest-of-burst).
        //
        // The two captures OVERLAP on separate threads: measured on the ASUS
        // built-in and the NexiGo N930W (examples/concurrency_probe.rs in
        // irlume-camera), both deliver frames concurrently, ~0.7 s (ASUS) to
        // ~1.3 s (NexiGo) faster than back-to-back. Two degradation modes are
        // handled: a HARD capture failure is retried alone just below; a
        // SILENT one (the NexiGo's RGB returns Ok but too dim for detection,
        // measured mean ~71 vs ~120 sequential, so YuNet finds no face) is
        // caught after detection by the cross-spectrum self-heal further down
        // (IR-has-a-face while RGB-does-not => recapture RGB alone). The ASUS
        // never triggers either path. `IRLUME_SEQUENTIAL_CAPTURE=1` forces
        // strict back-to-back capture (RGB, then IR only if RGB succeeded) to
        // isolate a suspected concurrency problem.
        // Order of authority: an explicit env override, then what the
        // capture-mode probe measured for THIS exact endpoint pair, negotiated
        // stream tuple, controller and link speed (`irlume camera-tune`), then
        // the sequential default. The probe exists because the dimming above
        // is a property of the whole live hardware context, not just a camera
        // model: the NexiGo N930W keeps 56% of its RGB brightness when both of
        // its interfaces stream, the ASUS built-in keeps all of it, and only a
        // measurement on the actual connection can tell which schedule works.
        // The caller supplies one snapshot when sessions are HELD; a one-shot
        // call resolves once before opening either stream. Re-resolving after
        // both streams are live would be a check-to-act window and can collide
        // with cameras that reject a second open (#187, #313).
        let fresh_selection;
        let capture_mode = match capture_mode {
            Some(selection) => selection,
            None => {
                fresh_selection = unavailable_capture_mode_selection();
                &fresh_selection
            }
        };
        let sequential = capture_mode.is_sequential();
        let mode_source = capture_mode.active_source();
        // Name the mode AND where it came from. Without this the only way to
        // tell which path ran is to infer it from timings, which is exactly the
        // guessing this measurement work exists to remove.
        irlume_common::dlog!(
            "assess: capture mode {} (from {mode_source})",
            if sequential {
                "sequential"
            } else {
                "concurrent"
            }
        );
        // With held sessions the streams are already running, so a capture is
        // just the frames. Every RETRY below deliberately stays on the one-shot
        // path: a retry exists because something went wrong with this capture,
        // and re-opening is what makes a broken stream recoverable.
        // One denoised capture from a HELD session. A mid-stream fault never
        // recovers in place (#1033): the faulted role's ADR-0021 rate-evidence
        // entry is invalidated explicitly and the pair fails over at once,
        // before anything reopens. The device queue belongs to the caller's
        // stream, so a reopen before the failover's release would answer EBUSY
        // from our own handle and surface as "camera busy, close that app" with
        // nothing to close (#187 history: Brio QBUF EINVAL at .266366, retry's
        // S_FMT EBUSY at .269393, no close between).
        fn held_rgb_capture(
            rgb_s: &mut irlume_camera::RgbSession<'_>,
        ) -> irlume_common::Result<irlume_camera::Frame> {
            match rgb_s.denoised() {
                Ok(f) => Ok(f),
                Err(
                    e
                    @ (irlume_common::Error::Preempted(_) | irlume_common::Error::DeadlineExpired),
                ) => Err(e),
                Err(e) => {
                    rgb_s.invalidate_rate_evidence();
                    irlume_common::dlog!(
                        "assess: held rgb capture failed ({e}); failing the pair over"
                    );
                    Err(e)
                }
            }
        }
        // One IR capture from a HELD session. Mirrors held_rgb_capture: a
        // mid-stream fault invalidates the IR role's rate-evidence entry and
        // fails the pair over; no reopen ever meets the session's own fd.
        fn held_ir_capture(
            ir_s: &mut irlume_camera::IrSession<'_>,
        ) -> irlume_common::Result<(irlume_camera::Frame, irlume_camera::IrCaptureStats)> {
            match ir_s.capture_with_stats() {
                Ok(f) => Ok(f),
                Err(
                    e
                    @ (irlume_common::Error::Preempted(_) | irlume_common::Error::DeadlineExpired),
                ) => Err(e),
                Err(e) => {
                    ir_s.invalidate_rate_evidence();
                    irlume_common::dlog!(
                        "assess: held ir capture failed ({e}); failing the pair over"
                    );
                    Err(e)
                }
            }
        }
        let held_sessions = held.is_some();
        // Every one-shot capture below carries the per-window heartbeat
        // (#336); held sessions already carry theirs from `capture_scans`.
        let control = self.capture_control();
        // Sequential roles report their timing as each finishes, so a trace
        // consumer reconstructing the capture span adds them instead of
        // overlapping two stages that were emitted together at the end.
        let (mut rgb_res, mut rgb_ms, mut ir_res, mut ir_ms) = if let Some((rgb_s, ir_s)) = held {
            if sequential {
                // Held sessions exist only on the concurrent schedule
                // (`cameras_for_held_pair` drops them when sequential); a held
                // pair must never hand frames to the sequential assessment
                // (#1033).
                return Err(irlume_common::Error::Hardware(
                    "held pair capture requires the concurrent schedule".into(),
                )
                .into());
            }
            let (mut rgb_ms, mut ir_ms) = (0, 0);
            let (rgb, ir) = irlume_camera::capture_pair_with(
                rgb_s,
                ir_s,
                |session| {
                    let t = std::time::Instant::now();
                    let capture = held_rgb_capture(session);
                    let elapsed = t.elapsed().as_millis();
                    // Held or fresh, every capture side reports at its own
                    // endpoint, whether or not it succeeded (#1147).
                    emit_trace_stage_ms(
                        diagnostics,
                        irlume_common::diagnostics::TraceStage::RgbCapture,
                        elapsed,
                    );
                    rgb_ms = elapsed;
                    capture
                },
                |session| {
                    let t = std::time::Instant::now();
                    let capture = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        Self::run_camera_operation(operation, || held_ir_capture(session))
                    }))
                    .unwrap_or_else(|_| {
                        Err(irlume_common::Error::Hardware(
                            "IR capture thread panicked".into(),
                        ))
                    });
                    let elapsed = t.elapsed().as_millis();
                    emit_trace_stage_ms(
                        diagnostics,
                        irlume_common::diagnostics::TraceStage::IrCapture,
                        elapsed,
                    );
                    ir_ms = elapsed;
                    capture
                },
            );
            (rgb, rgb_ms, ir.map(Some), ir_ms)
        } else if sequential {
            let t = std::time::Instant::now();
            let rgb = irlume_camera::capture_rgb_denoised_with_control(&self.rgb_dev, &control);
            let rgb_ms = t.elapsed().as_millis();
            // A failed capture still spent its wall time: report at its
            // endpoint whether or not it succeeded (#1147).
            emit_trace_stage_ms(
                diagnostics,
                irlume_common::diagnostics::TraceStage::RgbCapture,
                rgb_ms,
            );
            // Match the old short-circuit: don't fire the IR emitter after an
            // RGB fault (privacy switch, missing node); the shared retry below
            // surfaces the RGB error.
            if rgb.is_err() {
                (rgb, rgb_ms, Ok(None), 0)
            } else {
                let t = std::time::Instant::now();
                let ir = irlume_camera::capture_ir_sequential_with_stats_and_control(
                    &self.ir_dev,
                    &control,
                );
                let ir_ms = t.elapsed().as_millis();
                emit_trace_stage_ms(
                    diagnostics,
                    irlume_common::diagnostics::TraceStage::IrCapture,
                    ir_ms,
                );
                (rgb, rgb_ms, ir.map(Some), ir_ms)
            }
        } else {
            std::thread::scope(|s| {
                let ir_dev = self.ir_dev.clone();
                let ir_control = control.clone();
                let ir_thread = s.spawn(move || {
                    let t = std::time::Instant::now();
                    let captured = Self::run_camera_operation(operation, || {
                        irlume_camera::capture_ir_with_stats_and_control(&ir_dev, &ir_control)
                    });
                    let elapsed = t.elapsed().as_millis();
                    // Emitted inside the capture thread, at the IR side's
                    // own endpoint: join() returns only when the main
                    // thread reaches it, so an emission after the join
                    // would timestamp IR at the later RGB endpoint whenever
                    // IR finished first (#1147 review round 14).
                    emit_trace_stage_ms(
                        diagnostics,
                        irlume_common::diagnostics::TraceStage::IrCapture,
                        elapsed,
                    );
                    (captured, elapsed)
                });
                let t = std::time::Instant::now();
                let rgb = irlume_camera::capture_rgb_denoised_with_control(&self.rgb_dev, &control);
                let rgb_ms = t.elapsed().as_millis();
                // Each side reports at its own endpoint: RGB here, on the
                // main thread, the moment its capture ends - even while the
                // IR thread is still running - and IR below, where the join
                // returns at the IR capture's end. Batching both after the
                // join gave the earlier side the later side's endpoint,
                // inflating the intervals' overlap in offline analysis
                // (#1147 review round 10).
                emit_trace_stage_ms(
                    diagnostics,
                    irlume_common::diagnostics::TraceStage::RgbCapture,
                    rgb_ms,
                );
                let (ir, ir_ms) = ir_thread.join().unwrap_or_else(|_| {
                    (
                        Err(irlume_common::Error::Hardware(
                            "IR capture thread panicked".into(),
                        )),
                        0,
                    )
                });
                (rgb, rgb_ms, ir.map(Some), ir_ms)
            })
        };
        // The deadline check follows the captures: a capture that crossed
        // the authentication deadline still spent its wall time, and the
        // operation can complete later with OperationFinished - a missing
        // record there would leave the offline envelope silently omitting
        // the capture (#1147 review round 8). The emissions above precede
        // it at each capture's own endpoint.
        self.check_request_active()?;
        for error in [rgb_res.as_ref().err(), ir_res.as_ref().err()]
            .into_iter()
            .flatten()
        {
            if matches!(
                error,
                irlume_common::Error::Preempted(_) | irlume_common::Error::DeadlineExpired
            ) {
                self.vit_scores.clear();
                self.last_attempt_situation = None;
                return Err(if matches!(error, irlume_common::Error::DeadlineExpired) {
                    irlume_common::Error::DeadlineExpired
                } else {
                    irlume_common::Error::Preempted("camera capture cancelled".into())
                }
                .into());
            }
        }
        let observed_runtime_violation =
            match (&rgb_res, &ir_res, capture_mode.runtime_contract.as_ref()) {
                (Ok(rgb), Ok(Some((ir, _))), Some(contract)) => {
                    match contract.diagnostic_trace_events(rgb, ir) {
                        Ok(events) => {
                            for event in events {
                                diagnostics.emit_trace(event);
                            }
                            None
                        }
                        Err(violation) => Some(violation),
                    }
                }
                _ => None,
            };
        // Sequential capture does not depend on the concurrent license, but a
        // valid pair still contributes exact trace evidence. Only concurrent
        // violations participate in the bounded safety fallback decision.
        let runtime_violation = (!sequential)
            .then_some(observed_runtime_violation)
            .flatten();
        let missing_runtime_contract = !sequential
            && rgb_res.is_ok()
            && matches!(ir_res, Ok(Some(_)))
            && capture_mode.runtime_contract.is_none();
        let pair_requires_fallback = concurrent_pair_requires_fallback(
            sequential,
            rgb_res.is_err(),
            ir_res.is_err(),
            runtime_violation.is_some() || missing_runtime_contract,
        );
        if held_sessions && pair_requires_fallback {
            let degradation =
                concurrent_pair_degradation(runtime_violation, missing_runtime_contract);
            emit_capture_fallback(degradation, diagnostics);
            if let Some(context_key) = capture_mode.runtime_key.as_deref() {
                trip_runtime_capture_health(context_key, degradation);
            }
            let rgb_error = rgb_res.err();
            let ir_error = ir_res.err();
            let rgb_note = rgb_error
                .as_ref()
                .map_or("ok".to_owned(), ToString::to_string);
            let ir_note = ir_error
                .as_ref()
                .map_or("ok".to_owned(), ToString::to_string);
            let runtime_note = runtime_violation.map_or_else(
                || {
                    if missing_runtime_contract {
                        "missing contract".to_owned()
                    } else {
                        "ok".to_owned()
                    }
                },
                |error| error.to_string(),
            );
            // Both sides stay visible in the log before the losing error is
            // discarded.
            irlume_common::dlog!(
                "assess: held pair failing over (rgb: {rgb_note}; ir: {ir_note}; runtime: {runtime_note})"
            );
            if let Some(side_error) = held_pair_side_error(rgb_error, ir_error) {
                // The pair-failure error is the failing side's original error
                // (ADR-0030 §5 class preserved); when both sides fail the most
                // specific class wins and its side's original error is returned.
                return Err(CapturePathError::ConcurrentPair(side_error));
            }
            // Neither side failed: both captures succeeded but the pair's
            // runtime contract is violated or missing, so both results must
            // still be discarded and there is no side error to carry.
            let message = format!(
                "held concurrent pair became unusable (rgb: {rgb_note}; ir: {ir_note}; runtime: {runtime_note}); both results must be discarded"
            );
            return Err(CapturePathError::ConcurrentPair(
                irlume_common::Error::Hardware(message),
            ));
        }
        let mut pair_sequential_retried = false;
        if pair_requires_fallback {
            let degradation =
                concurrent_pair_degradation(runtime_violation, missing_runtime_contract);
            emit_capture_fallback(degradation, diagnostics);
            if let Some(context_key) = capture_mode.runtime_key.as_deref() {
                trip_runtime_capture_health(context_key, degradation);
            }
            capture_mode.demote_operation();
            irlume_common::dlog!(
                "assess: concurrent pair failed; discarding both frames and retrying RGB then IR"
            );
            let (fresh_rgb, fresh_ir) = capture_pair_sequentially(
                || {
                    // Reported at the stage's real end boundary: interval
                    // reconstruction offline subtracts elapsed_us from this
                    // record's timestamp, so a deferred report after the IR
                    // side would place the RGB stage beside the IR one.
                    let started = std::time::Instant::now();
                    match irlume_camera::capture_rgb_denoised_with_control(&self.rgb_dev, &control)
                    {
                        Ok(frame) => {
                            let elapsed = started.elapsed().as_millis();
                            emit_trace_stage_ms(
                                diagnostics,
                                irlume_common::diagnostics::TraceStage::RgbCapture,
                                elapsed,
                            );
                            Ok((frame, elapsed))
                        }
                        Err(error) => {
                            // A failed capture still spent its wall time, and
                            // the stage is reported when it ends whether or
                            // not it succeeded.
                            let elapsed = started.elapsed().as_millis();
                            emit_trace_stage_ms(
                                diagnostics,
                                irlume_common::diagnostics::TraceStage::RgbCapture,
                                elapsed,
                            );
                            Err(error)
                        }
                    }
                },
                || {
                    let started = std::time::Instant::now();
                    match irlume_camera::capture_ir_sequential_with_stats_and_control(
                        &self.ir_dev,
                        &control,
                    ) {
                        Ok(frame) => {
                            let elapsed = started.elapsed().as_millis();
                            emit_trace_stage_ms(
                                diagnostics,
                                irlume_common::diagnostics::TraceStage::IrCapture,
                                elapsed,
                            );
                            Ok((frame, elapsed))
                        }
                        Err(error) => {
                            let elapsed = started.elapsed().as_millis();
                            emit_trace_stage_ms(
                                diagnostics,
                                irlume_common::diagnostics::TraceStage::IrCapture,
                                elapsed,
                            );
                            Err(error)
                        }
                    }
                },
            );
            match fresh_rgb {
                Ok((frame, elapsed)) => {
                    rgb_res = Ok(frame);
                    rgb_ms = elapsed;
                }
                Err(error) => {
                    rgb_res = Err(error);
                    rgb_ms = 0;
                }
            }
            match fresh_ir {
                Ok(Some((fresh_ir, fresh_ir_ms))) => {
                    ir_res = Ok(Some(fresh_ir));
                    ir_ms = fresh_ir_ms;
                }
                Ok(None) => {
                    ir_res = Ok(None);
                    ir_ms = 0;
                }
                Err(error) => {
                    ir_res = Err(error);
                    ir_ms = 0;
                }
            }
            pair_sequential_retried = true;
        }
        // The retried pair's RgbCapture and IrCapture timings were emitted
        // inside their closures at each stage's real end boundary above; a
        // batched report here would timestamp the RGB stage beside the IR
        // one and misplace its reconstructed interval.
        // Proactive degradation (#586): a concurrent capture that SUCCEEDED
        // but carried provenance warning signs (sequence gaps, timestamp
        // discontinuity) is the leading indicator the next one will fail
        // outright. The #586 testbed showed gaps compound under USB
        // isochronous load (rounds 1-3 clean, then every round fails). The
        // current auth completes normally (the frame was usable); the NEXT
        // one goes sequential via runtime degradation. Post-capture check,
        // zero streaming overhead.
        if !sequential && !pair_sequential_retried {
            if let (Ok(rgb), Ok(Some((ir, _)))) = (&rgb_res, &ir_res) {
                let rgb_gap = rgb.provenance().rate_evidence().sequence_gap() > 0;
                let ir_gap = ir.provenance().rate_evidence().sequence_gap() > 0;
                let ts_disc = !rgb.provenance().is_continuous() || !ir.provenance().is_continuous();
                if successful_capture_shows_degradation_signs(rgb_gap, ir_gap, ts_disc) {
                    if let Some(context_key) = capture_mode.runtime_key.as_deref() {
                        trip_runtime_capture_health(
                            context_key,
                            RuntimeDegradation::ContinuityLoss,
                        );
                    }
                    irlume_common::dlog!(
                        "assess: proactive degradation: concurrent capture succeeded \
                         but showed warning signs (rgb_gap={rgb_gap}, ir_gap={ir_gap}, \
                         ts_discontinuity={ts_disc}); subsequent captures go sequential"
                    );
                }
            }
        }
        // Retry a hard-failed side alone: with the other stream stopped, a
        // bandwidth-starved capture succeeds; a genuine fault (privacy
        // switch, missing node) fails again with the same error. Logged so a
        // silent retry can't make the timing lines below lie about a slow login.
        let mut rgb_hard_retried = pair_sequential_retried;
        let rgb = match rgb_res {
            Ok(f) => f,
            // Standalone reopen is only safe when THIS call opened one-shot.
            // With held sessions the device queue belongs to the caller's
            // stream, and the pair failover drops both sessions and handles
            // before any reopen, so a reopen here never meets our own handle
            // (the #187 history: EBUSY from our own fd on a double-open
            // rejecting camera).
            Err(e) if !held_sessions && !pair_sequential_retried => {
                irlume_common::dlog!(
                    "assess: rgb capture retry ({} capture failed: {e})",
                    if sequential {
                        "sequential"
                    } else {
                        "concurrent"
                    }
                );
                rgb_hard_retried = true;
                // The retry is the capture that produced the assessed frame:
                // it reports its own timing, and the detection line below
                // carries it. A failed retry still spent its wall time, and
                // the stage is reported when it ends whether or not it
                // succeeded.
                let t = std::time::Instant::now();
                let frame =
                    match irlume_camera::capture_rgb_denoised_with_control(&self.rgb_dev, &control)
                    {
                        Ok(frame) => frame,
                        Err(error) => {
                            emit_trace_stage_ms(
                                diagnostics,
                                irlume_common::diagnostics::TraceStage::RgbCapture,
                                t.elapsed().as_millis(),
                            );
                            return Err(error.into());
                        }
                    };
                rgb_ms = t.elapsed().as_millis();
                emit_trace_stage_ms(
                    diagnostics,
                    irlume_common::diagnostics::TraceStage::RgbCapture,
                    rgb_ms,
                );
                frame
            }
            Err(e) => return Err(e.into()),
        };
        let (rgb_faces, rgb_top) = self.detect_rgb_assessment(&rgb, Some(rgb_ms), diagnostics)?;

        // `None` = sequential mode skipped IR after an RGB fault; the RGB `?`
        // above already returned, so reaching here with `None` is unreachable,
        // but capture alone rather than unwrap to stay panic-free.
        let timed_ir_capture = |diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink| {
            let t = std::time::Instant::now();
            let captured = irlume_camera::capture_ir_with_stats_and_control(&self.ir_dev, &control);
            // Reported when it ends whether or not it succeeded: a failed
            // capture still spent its wall time, and the caller's `?`
            // returns only after this emission.
            let elapsed_ms = t.elapsed().as_millis();
            emit_trace_stage_ms(
                diagnostics,
                irlume_common::diagnostics::TraceStage::IrCapture,
                elapsed_ms,
            );
            captured
        };
        let (ir, ir_stats) = match ir_res {
            Ok(Some(f)) => f,
            Ok(None) => timed_ir_capture(diagnostics)?,
            Err(e) if !held_sessions && !pair_sequential_retried => {
                irlume_common::dlog!("assess: ir capture retry (concurrent failed: {e})");
                timed_ir_capture(diagnostics)?
            }
            Err(e) => return Err(e.into()),
        };
        let evidence = self.assess_captured_pair(
            PairCapture::Ordinary(rgb, ir, ir_stats),
            (rgb_faces, rgb_top),
            PairAssessmentContext {
                operation,
                capture_mode: Some(capture_mode),
                sequential,
                pair_sequential_retried,
                rgb_hard_retried,
                held_sessions,
                ir_ms: Some(ir_ms),
                rgb_pad_score: None,
                ir_to_rgb_registration,
                diagnostics,
            },
        )?;
        finish(self, evidence)
    }

    fn detect_rgb_assessment(
        &mut self,
        rgb: &irlume_camera::Frame,
        rgb_ms: Option<u128>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<(Vec<Detection>, Option<Detection>)> {
        self.detect_rgb_assessment_view(
            &align::RgbView {
                data: &rgb.data,
                width: rgb.width,
                height: rgb.height,
            },
            rgb_ms,
            diagnostics,
        )
    }

    fn detect_rgb_assessment_view(
        &mut self,
        rgb: &align::RgbView<'_>,
        rgb_ms: Option<u128>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<(Vec<Detection>, Option<Detection>)> {
        self.check_request_active()?;
        let rgb_detection_started = std::time::Instant::now();
        let rgb_faces = self.det.detect(rgb)?;
        self.check_request_active()?;
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::Detection,
            elapsed_us: u64::try_from(rgb_detection_started.elapsed().as_micros())
                .unwrap_or(u64::MAX),
        });
        self.finish_rgb_detection(rgb, rgb_ms, rgb_faces)
    }

    /// [`Self::detect_rgb_assessment`] for a frame whose detector answer was
    /// computed while the IR session captured (`grouped_auth::RgbHalf`): the
    /// same checks, error, log lines and rescue at the same points, without
    /// running the detector again. Its `Detection` timing was reported when
    /// the detector ran.
    fn adopt_rgb_detection(
        &mut self,
        rgb: &align::RgbView<'_>,
        rgb_faces: irlume_common::Result<Vec<Detection>>,
    ) -> irlume_common::Result<(Vec<Detection>, Option<Detection>)> {
        self.check_request_active()?;
        let rgb_faces = rgb_faces?;
        self.check_request_active()?;
        self.finish_rgb_detection(rgb, None, rgb_faces)
    }

    /// The part of an RGB detection after the detector answered: the top
    /// face, its log line, the rescue when there is none.
    fn finish_rgb_detection(
        &mut self,
        rgb: &align::RgbView<'_>,
        rgb_ms: Option<u128>,
        rgb_faces: Vec<Detection>,
    ) -> irlume_common::Result<(Vec<Detection>, Option<Detection>)> {
        let mut rgb_top = top_detection(&rgb_faces).cloned();
        let capture_timing =
            rgb_ms.map_or_else(|| "from grouped capture".into(), |ms| format!("in {ms}ms"));
        irlume_common::dlog!(
            "assess: rgb {}x{} {capture_timing}, faces={} top-det={:.2}",
            rgb.width,
            rgb.height,
            rgb_faces.len(),
            rgb_top.as_ref().map(|f| f.score).unwrap_or(0.0)
        );
        if rgb_top.is_none() {
            rgb_top = self.rescue_detect(rgb, "rgb");
        }

        self.check_request_active()?;
        Ok((rgb_faces, rgb_top))
    }

    fn assess_captured_pair(
        &mut self,
        capture: PairCapture,
        detections: (Vec<Detection>, Option<Detection>),
        context: PairAssessmentContext<'_>,
    ) -> Result<DeferredAssessment<PairIdentity>, CapturePathError> {
        self.assess_pair_with_guidance(capture, detections, context, None)
    }

    fn assess_pair_with_guidance(
        &mut self,
        capture: PairCapture,
        (mut rgb_faces, mut rgb_top): (Vec<Detection>, Option<Detection>),
        context: PairAssessmentContext<'_>,
        hint: Option<guidance::GuidanceSlot<'_>>,
    ) -> Result<DeferredAssessment<PairIdentity>, CapturePathError> {
        self.check_request_active()?;
        let PairAssessmentContext {
            operation,
            capture_mode,
            sequential,
            pair_sequential_retried,
            rgb_hard_retried,
            held_sessions,
            ir_ms,
            rgb_pad_score,
            ir_to_rgb_registration,
            diagnostics,
        } = context;
        // Whether the self-heal below replaced the RGB frame the grouped
        // route's overlap worker scored.
        let mut rgb_recaptured = false;
        let (mut rgb, mut ir, mut ir_stats, split_pair) = match capture {
            PairCapture::Split(captured) => {
                let (rgb, ir, stats) = captured.into_parts(operation)?;
                (rgb, ir, stats, operation.lease().is_split_pair())
            }
            PairCapture::Ordinary(rgb, ir, stats) => {
                if operation.lease().is_split_pair() {
                    return Err(irlume_common::Error::Hardware(
                        "split assessment requires its complete capture receipt".into(),
                    )
                    .into());
                }
                (rgb, ir, stats, false)
            }
        };
        let sequential = sequential || split_pair;
        let control = self.capture_control();
        let ir_faces = {
            let ir_view = align::FrameView::Grey(align::Grey8View {
                data: &ir.data,
                width: ir.width,
                height: ir.height,
            });
            let ir_detection_started = std::time::Instant::now();
            let faces = self.det.detect_any(&ir_view)?;
            self.check_request_active()?;
            diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
                stage: irlume_common::diagnostics::TraceStage::Detection,
                elapsed_us: u64::try_from(ir_detection_started.elapsed().as_micros())
                    .unwrap_or(u64::MAX),
            });
            faces
        };
        let mut ir_grey_rgb = irlume_camera::grey_to_rgb(&ir.data);
        let mut ir_top = top_detection(&ir_faces).cloned();
        let capture_timing =
            ir_ms.map_or_else(|| "from grouped capture".into(), |ms| format!("in {ms}ms"));
        irlume_common::dlog!(
            "assess: ir {}x{} {capture_timing}, faces={} top-det={:.2}",
            ir.width,
            ir.height,
            ir_faces.len(),
            ir_top.as_ref().map(|f| f.score).unwrap_or(0.0)
        );
        let mut ir_rescue_ambiguous = false;
        if ir_top.is_none() {
            // rescue_detect needs the mesh path over RGB-shaped data; reuse
            // the expanded buffer already prepared for IR PAD / alignment.
            let iv = align::RgbView {
                data: &ir_grey_rgb,
                width: ir.width,
                height: ir.height,
            };
            if let Some((det, ambiguous)) = self.rescue_detect_with_ambiguity(&iv, "ir") {
                ir_top = Some(det);
                ir_rescue_ambiguous = ambiguous;
            }
        }
        self.check_request_active()?;

        // Unified opt-in motion-compensated D1 ambient subtraction. Runs only
        // when IRLUME_IR_AMBIENT_SUBTRACT=1, D1 observed a real strobe gap
        // above indoor levels, an adjacent dark partner frame exists, and
        // ir_top landmarks succeeded. Keeps saturation_frame strictly raw lit
        // while updating ir.data and ir_grey_rgb consistently for PAD and
        // downstream IdentityImage.
        let ambient_subtract_applied = maybe_apply_motion_compensated_ambient_subtract(
            ambient_subtract_enabled(),
            &mut ir.data,
            ir.width,
            ir.height,
            &mut ir_stats,
            ir_top.as_ref(),
            |amb_view| {
                let faces = self.det.detect(amb_view)?;
                Ok(top_detection(&faces).cloned())
            },
        )?;
        if ambient_subtract_applied {
            ir_grey_rgb = irlume_camera::grey_to_rgb(&ir.data);
        }
        self.check_request_active()?;

        // Cross-spectrum self-heal for overlapped-capture RGB dimming. Some
        // Hello modules (measured: NexiGo N930W) starve the RGB stream when
        // both are read at once: the frame arrives without error but too dim
        // for YuNet to find the face, which would silently deny to password.
        // IR is unaffected, so IR-has-a-face while RGB-does-not is the
        // degradation signature (a genuinely absent user shows no face in
        // either, so this does not fire). Recapture RGB alone on the idle
        // link. Skipped in sequential mode and if RGB was already re-fetched.
        if self_heal_may_recapture(
            rgb_top.is_none(),
            ir_top.is_some(),
            sequential,
            rgb_hard_retried,
            held_sessions,
        ) {
            irlume_common::dlog!(
                "assess: RGB has no face but IR does; recapturing RGB alone (dim overlapped frame?)"
            );
            // The standalone recapture is sequential work inside a
            // concurrent-schedule operation: a fallback marker after the
            // pair lets offline analysis attribute this RgbCapture to the
            // sequential envelope without folding the earlier concurrent
            // pair into it (#1147). The concurrent pair produced no usable
            // RGB face, which is the generic concurrent-capture failure.
            diagnostics.emit_share_safe(
                irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                    reason:
                        irlume_common::diagnostics::RuntimeViolationLabel::ConcurrentCaptureFailure,
                },
            );
            let heal_started = std::time::Instant::now();
            // A failed recapture still spent its wall time; the timing is
            // emitted before the error propagates (#1147 review round 15).
            rgb = match irlume_camera::capture_rgb_denoised_with_control(&self.rgb_dev, &control) {
                Ok(frame) => frame,
                Err(error) => {
                    emit_trace_stage_ms(
                        diagnostics,
                        irlume_common::diagnostics::TraceStage::RgbCapture,
                        heal_started.elapsed().as_millis(),
                    );
                    return Err(error.into());
                }
            };
            emit_trace_stage_ms(
                diagnostics,
                irlume_common::diagnostics::TraceStage::RgbCapture,
                heal_started.elapsed().as_millis(),
            );
            rgb_recaptured = true;
            rgb_faces = self.det.detect(&align::RgbView {
                data: &rgb.data,
                width: rgb.width,
                height: rgb.height,
            })?;
            rgb_top = top_detection(&rgb_faces).cloned();
            irlume_common::dlog!(
                "assess: rgb (recaptured) {}x{}, faces={} top-det={:.2}",
                rgb.width,
                rgb.height,
                rgb_faces.len(),
                rgb_top.as_ref().map(|f| f.score).unwrap_or(0.0)
            );
            // Close the self-heal fallback's window after its one
            // recapture: the capture mode was never demoted, so the next
            // scan or attempt is concurrent again. Without this closing
            // marker, every later capture in the same segment would ride
            // the fallback boundary into the sequential envelope
            // (#1147 review round 18).
            if let Some(selection) = capture_mode {
                emit_capture_schedule(selection, self.ir_available, diagnostics);
            }
        }
        // Rescue can select a face even when the primary list was empty.
        let count = |selected: &Option<Detection>, n| {
            if selected.is_some() {
                u32::try_from(n).unwrap_or(u32::MAX).max(1)
            } else {
                0
            }
        };
        let rgb_count = count(&rgb_top, rgb_faces.len());
        let ir_count = count(&ir_top, ir_faces.len());
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::DetectorCount {
            role: irlume_common::diagnostics::CameraRoleLabel::Rgb,
            count: rgb_count,
        });
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::DetectorCount {
            role: irlume_common::diagnostics::CameraRoleLabel::Ir,
            count: ir_count,
        });

        // How far apart in time the two frames are. The cross-spectrum cues
        // (same face co-located in RGB and IR, RGB pose judged against the IR
        // face) only mean something if both frames show the SAME moment, and
        // nothing upstream bounds that: the two captures race on separate
        // threads, either side can retry alone, and the dimming self-heal above
        // recaptures RGB after IR is long finished. Measure it, then refuse a
        // pair too stale to compare.
        let skew = rgb.captured.gap_to(ir.captured);
        irlume_common::dlog!(
            "assess: rgb/ir capture skew {}ms (rgb span {}ms, ir span {}ms)",
            skew.as_millis(),
            rgb.captured
                .end
                .duration_since(rgb.captured.start)
                .as_millis(),
            ir.captured
                .end
                .duration_since(ir.captured.start)
                .as_millis()
        );
        // Move the RGB detection into the eligibility decision. The IR-only
        // variant has no field in which stale RGB evidence could survive, so
        // all later signal and embedding code can consume only eligible data.
        // The pairing budget is schedule-aware: concurrent captures overlap,
        // so 3s of gap still means something went wrong there. The sequential
        // budget applies whenever the captures ACTUALLY ran as sequential
        // one-shots — the qualified sequential schedule, or a concurrent
        // attempt that degraded to the sequential retry (`pair_sequential_retried`),
        // which re-pays the same one-shot machinery between the bursts. See
        // [`SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW`] for the derivation and
        // ADR-0014 for the security posture.
        let pairing_limit = if sequential || pair_sequential_retried {
            SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW
        } else {
            MAX_CROSS_SPECTRUM_SKEW
        };
        let eligible_pair = eligible_pair_evidence(skew, pairing_limit, rgb_top, ir_top.is_some());
        let (rgb_top, stale_pair_reason) = match eligible_pair {
            EligiblePairEvidence::Paired(rgb_top) => (rgb_top, None),
            EligiblePairEvidence::IrOnly => {
                // Keep the actual detector count above for capture provenance,
                // but make the stale RGB face structurally unavailable before
                // any liveness signal or embedding is derived. Authentication
                // can then enter only the independently gated IR-only path;
                // identify and enrollment remain RGB-primary and cannot consume
                // this frame.
                let reason = format!(
                    "RGB and IR frames are {}ms apart (limit {}ms); discarded stale RGB and using IR-only authentication",
                    skew.as_millis(),
                    pairing_limit.as_millis()
                );
                irlume_common::dlog!("assess: {reason}");
                (None, Some(reason))
            }
            EligiblePairEvidence::Reject => {
                // Uncertain, not Spoof: a stale pair is a capture-quality
                // problem and says nothing about the person. With no usable IR
                // face there is no independent modality to salvage.
                if let Some(slot) = hint {
                    *slot.prev_center = None;
                }
                let measurements = irlume_common::diagnostics::TraceMeasurement::new(
                    irlume_common::diagnostics::TraceMetric::CaptureSkewMilliseconds,
                    skew.as_secs_f64() * 1_000.0,
                    Some(pairing_limit.as_secs_f64() * 1_000.0),
                )
                .into_iter()
                .collect();
                diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::Decision {
                    verdict: irlume_common::diagnostics::TraceVerdict::Uncertain,
                    measurements,
                });
                return Ok(DeferredAssessment { assessment: Assessment {
                    verdict: Verdict::Uncertain,
                    // Never reached the gate; the default cause classifies the
                    // custom reason exactly as the prefix rule did.
                    deny_cause: irlume_liveness::DenyCause::Other,
                    rgb_frame_mean: irlume_camera::frame_mean(&rgb.data),
                    head_yaw_signed: None,
                    rgb_sharpness: None,
                    rgb_contrast: None,
                    reason: format!(
                        "RGB and IR frames are {}ms apart (limit {}ms); they may not show the same moment",
                        skew.as_millis(),
                        pairing_limit.as_millis()
                    ),
                    embedding: None,
                    ir_embedding: None,
                    signals: Default::default(),
                    ir_center_edge_ratio: 0.0,
                    ir_brightness: 0.0,
                    raw_rgb_face_brightness: None,
                    raw_ir_face_brightness: None,
                    ir_ambient_share: None,
                    shipped_ir_fake: None,
                    rgb_pad: PadEvidence::NotApplicable,
                    ir_pad: PadEvidence::NotApplicable,
                    sequential_pair: false, // rejected pair: no pair survives
                    split_pair,
                    paired_landmarks: None,
                    high_backlighting: false,
                }, identity: (None, None), ir_washout_roi: None });
            }
        };
        if stale_pair_reason.is_some() {
            let measurements = irlume_common::diagnostics::TraceMeasurement::new(
                irlume_common::diagnostics::TraceMetric::CaptureSkewMilliseconds,
                skew.as_secs_f64() * 1_000.0,
                Some(pairing_limit.as_secs_f64() * 1_000.0),
            )
            .into_iter()
            .collect();
            diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::Decision {
                verdict: irlume_common::diagnostics::TraceVerdict::Uncertain,
                measurements,
            });
        }

        let fbox = |f: &Detection, w: u32, h: u32| irlume_liveness::FaceBox {
            cx: (f.bbox[0] + f.bbox[2]) / 2.0 / w as f32,
            cy: (f.bbox[1] + f.bbox[3]) / 2.0 / h as f32,
            score: f.score,
        };
        let ir_brightness = ir_top
            .as_ref()
            .map(|f| mean_in_bbox(&ir.data, ir.width, ir.height, &f.bbox))
            .unwrap_or(0.0);
        let ir_center_edge_ratio = ir_top
            .as_ref()
            .map(|f| center_edge_ratio(&ir.data, ir.width, ir.height, &f.bbox))
            .unwrap_or(0.0);
        // Head orientation from the RGB face landmarks (Windows-Hello-style
        // frontality gate). Defaults to frontal when there's no RGB face.
        let pose = rgb_top
            .as_ref()
            .map(|f| irlume_vision::head_pose(&f.landmarks));
        // Real RGB face luma: the cross-spectrum liveness gate does not read it,
        // but stage-2 fusion's `rgb_quality_weight` does. Hardcoding 0.0 here
        // made fusion always treat the RGB modality as pitch-dark (minimal
        // weight), collapsing the fused score toward IR regardless of actual
        // ambient light and weakening the "must fool both modalities" bound.
        // Measure it exactly as the RGB-only path does. The PAD-specific
        // moiré/specular cues stay 0.0 (the IR gate doesn't use them).
        let raw_rgb_face_brightness = rgb_top
            .as_ref()
            .and_then(|f| rgb_luma_stats_opt(&rgb.data, rgb.width, rgb.height, &f.bbox))
            .map(|(mean, _)| mean);
        let rgb_brightness = raw_rgb_face_brightness.unwrap_or(0.0);
        let rgb_sharpness = rgb_top.as_ref().map(|f| {
            irlume_vision::quality::laplacian_var_bbox(&rgb.data, rgb.width, rgb.height, 3, &f.bbox)
        });
        let rgb_contrast = rgb_top.as_ref().map(|f| {
            irlume_vision::quality::contrast_bbox(&rgb.data, rgb.width, rgb.height, 3, &f.bbox)
        });
        let signals = Signals {
            rgb_face: rgb_top.as_ref().map(|f| fbox(f, rgb.width, rgb.height)),
            ir_face: ir_top.as_ref().map(|f| fbox(f, ir.width, ir.height)),
            ir_face_brightness: ir_brightness,
            ir_center_edge_ratio,
            // Same RAW-frame rule as `ir_saturated_frac` below, for the same
            // reason: the ceiling test has to see the samples that actually
            // railed, and subtraction moves a 255 to 254 (#238 review).
            ir_eye_glint: eye_glint_of(
                ir_stats.saturation_frame.as_deref().unwrap_or(&ir.data),
                ir.width,
                ir.height,
                ir_top.as_ref().map(|f| &f.landmarks),
                ir_stats.white_level,
            ),
            head_yaw_asym: pose.map(|p| p.yaw_asym).unwrap_or(0.0),
            head_pitch_frac: pose.map(|p| p.pitch_frac).unwrap_or(0.5),
            ir_ambient: ir_stats.ambient_mean,
            // From the IR frame, because the IR cues are measured there.
            face_frac: face_frac_of(ir_top.as_ref().map(|f| &f.bbox), ir.width),
            // Measured on the RAW gate frame. `ir.data` is the subtracted image
            // when ambient subtraction is on, and subtraction drops every
            // ceiling sample below the ceiling, so a 25%-clipped face would
            // report 0% and the exposure gate would pass a frame carrying
            // nothing (#238 review).
            ir_saturated_frac: saturated_frac_of(
                ir_stats.saturation_frame.as_deref().unwrap_or(&ir.data),
                ir.width,
                ir.height,
                ir_top.as_ref().map(|f| &f.bbox),
                ir_stats.white_level,
            ),
            ir_persistent_saturated_frac: ir_stats.persistent_saturated_frac,
            // Whether the FORMAT could be measured, which is not the same
            // question as whether this capture produced a number: the call
            // above also yields None when no face was found (#358).
            ir_ceiling_known: ir_stats.white_level.is_some(),
            rgb_face_brightness: rgb_brightness,
            rgb_moire_score: 0.0,
            rgb_specular_frac: 0.0,
        };
        let liveness_started = std::time::Instant::now();
        let calibrated_geometry = calibrated_geometry_for_pair(
            ir_to_rgb_registration.as_ref(),
            rgb_top.as_ref(),
            (rgb.width, rgb.height),
            ir_top.as_ref(),
            (ir.width, ir.height),
        );
        let stale_pair = stale_pair_reason.is_some();
        let (verdict, cues, reason) = match stale_pair_reason {
            // A stale pair never reached the gate; the default cues carry no
            // typed cause, which is the correct classification for it.
            Some(reason) => (Verdict::Uncertain, Default::default(), reason),
            None => self
                .gate
                .evaluate_calibrated(&signals, calibrated_geometry.as_ref()),
        };
        let deny_cause = cues.deny_cause;
        // Log the cue values on PASS too; a near-miss on a genuine user is
        // invisible in the outcome line but obvious here.
        let strobe_diff = if irlume_common::dbglog::on() {
            match (ir_top.as_ref(), ir_stats.ambient_partner_frame.as_deref()) {
                (Some(face), Some(dark)) => strobe_differential_in_bbox(
                    ir_stats.saturation_frame.as_deref().unwrap_or(&ir.data),
                    dark,
                    ir.width,
                    ir.height,
                    &face.bbox,
                ),
                _ => None,
            }
        } else {
            None
        };
        let flat_cross = if irlume_common::dbglog::on() && !stale_pair {
            let reading = flat_cross_of(ir_stats.raw_frame_snapshot.as_ref(), ir_top.as_ref());
            if let Some(ref r) = reading {
                irlume_camera::flat_cross::record_shadow_telemetry(r);
            }
            reading
        } else {
            None
        };
        irlume_common::dlog!(
            "liveness(cross-spectrum): {verdict:?} ({reason}); ir_bright={:.0} ir_center_edge_ratio={:.2} glint={} ambient={:.0} yaw_asym={:.2} pitch={:.2} face_frac={:.3} sharp={} contrast={} ir_clipped={} flat_cross={} strobe_diff={} (face_frac #174, sharp/contrast, flat_cross shadow, and strobe_diff recorded only; clipped #237, refused past the limit)",
            signals.ir_face_brightness, signals.ir_center_edge_ratio,
            // Same "n/a" rule as ir_clipped: a peak that railed measured
            // nothing, and printing a number would claim otherwise (#222).
            signals
                .ir_eye_glint
                .map(|g| format!("{g:.2}"))
                .unwrap_or_else(|| "n/a".into()),
            signals.ir_ambient, signals.head_yaw_asym, signals.head_pitch_frac,
            signals.face_frac,
            rgb_sharpness
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "n/a".into()),
            rgb_contrast
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| "n/a".into()),
            // "n/a" is a real answer: this format cannot say where its ceiling
            // is, so no percentage printed here would mean anything.
            signals
                .ir_saturated_frac
                .map(|f| format!("{:.1}%", f * 100.0))
                .unwrap_or_else(|| "n/a".into()),
            flat_cross
                .map(|fc| format!(
                    "tight:{:.1}%/dark:{:.1}%/ext:{:.1}%/wash={}/bl={}",
                    fc.tight_bright_frac * 100.0,
                    fc.tight_dark_frac * 100.0,
                    fc.extended_bright_frac * 100.0,
                    fc.tight_washout_flagged,
                    fc.extended_backlight_flagged
                ))
                .unwrap_or_else(|| "n/a".into()),
            strobe_diff
                .map(|d| format!(
                    "mean={:.1}/std={:.1}/lit_std={:.1}/keep={:.2}",
                    d.diff_mean, d.diff_std, d.lit_std, d.contrast_keep
                ))
                .unwrap_or_else(|| "n/a".into()));
        // Shipped IR PAD cue (ADR-0013, default-on), deny-only on the lit IR
        // frame. Scored even when the gate did not say Live so the dark path
        // can reuse it below.
        self.check_request_active()?;
        let ir_pad_view = align::RgbView {
            data: &ir_grey_rgb,
            width: ir.width,
            height: ir.height,
        };
        let ir_pad = match (ir_top.as_ref(), self.pad_ir.as_mut()) {
            (Some(_), None) => PadEvidence::Unavailable,
            (Some(f), Some(pad)) => match pad.p_fake(&ir_pad_view, &f.bbox) {
                Ok(p) if p.is_finite() => PadEvidence::Score(p),
                Ok(_) => PadEvidence::InferenceFailed,
                Err(e) => {
                    irlume_common::dlog!("pad-ir: inference failed ({e})");
                    PadEvidence::InferenceFailed
                }
            },
            (None, _) => PadEvidence::NotApplicable,
        };
        self.check_request_active()?;
        let shipped_ir_fake = match ir_pad {
            PadEvidence::Score(p) => Some(p),
            _ => None,
        };
        let (verdict, reason, deny_cause) =
            settle_ir_pad(verdict, reason, deny_cause, shipped_ir_fake);
        // Shipped ViT RGB PAD cue (ADR-0013, default-on): only frames the
        // (already post-IR-PAD) verdict still calls Live take a score, since
        // deny-only cues never need to run on frames that already deny. On
        // the grouped sequential route the overlap worker scores the top face
        // of each sample it reaches while IR captures; only a Live frame
        // consumes that score, and anything it did not reach (or a rescue
        // box) is scored here.
        self.check_request_active()?;
        let rgb_pad = vit_pad_evidence(
            verdict,
            rgb_top.as_ref(),
            self.vit_pad.as_mut().map(|pad| {
                // Fresh view against the FINAL RGB frame: the self-heal
                // above may have recaptured it after the view built for
                // detection.
                let rgb = &rgb;
                move |bbox: &[f32; 4]| {
                    let view = align::RgbView {
                        data: &rgb.data,
                        width: rgb.width,
                        height: rgb.height,
                    };
                    pad.p_spoof(&view, bbox).map_err(|e| e.to_string())
                }
            }),
            rgb_pad_score,
            rgb_recaptured,
        );
        self.check_request_active()?;
        let (verdict, reason, deny_cause) =
            self.settle_rgb_pad(verdict, reason, deny_cause, rgb_pad);
        let rgb_frame_mean = irlume_camera::frame_mean(&rgb.data);
        let rgb_backlight_contrast = rgb_backlight_contrast_for_guidance(
            &rgb.data,
            rgb.width,
            rgb.height,
            rgb_top.as_ref(),
            rgb_brightness,
        );
        let high_backlighting = guidance::is_rgb_backlit(rgb_backlight_contrast);
        if let Some(guidance::GuidanceSlot { hint, prev_center }) = hint {
            if skew <= pairing_limit {
                let ir_brightness_for_guidance = if ir_top.is_some() {
                    ir_brightness
                } else {
                    irlume_camera::frame_mean(&ir.data)
                };
                let extended = diagnostics.wants_extended_verification_guidance();
                let ir_selection = match ir.provenance() {
                    irlume_camera::frame_provenance::RuntimeFrameProvenance::Single(_) => None,
                    irlume_camera::frame_provenance::RuntimeFrameProvenance::Aggregate(agg) => {
                        Some(agg.selection())
                    }
                };
                let ir_upper_flank_glare = ir_upper_flank_glare_for_guidance(
                    extended && verdict == Verdict::Uncertain,
                    ambient_subtract_applied,
                    ir_stats.saturation_frame.is_some(),
                    ir_selection,
                    &ir.data,
                    ir.width,
                    ir.height,
                    ir_top.as_ref(),
                    ir_brightness,
                );
                let ctx = guidance::GuidanceFrameContext {
                    verdict,
                    cues: &cues,
                    signals: &signals,
                    counts: (rgb_count, ir_count),
                    rgb: (rgb_top.as_ref(), rgb.width, rgb.height),
                    ir: (ir_top.as_ref(), ir.width, ir.height),
                    rgb_frame_mean,
                    ir_brightness: ir_brightness_for_guidance,
                    ir_clipped_frac: signals
                        .ir_saturated_frac
                        .or(signals.ir_persistent_saturated_frac),
                    rgb_backlight_contrast: if extended {
                        rgb_backlight_contrast
                    } else {
                        None
                    },
                    ir_upper_flank_glare,
                };
                if extended {
                    *hint =
                        guidance::candidate(&ctx, *prev_center).map(guidance::RetryHint::Detailed);
                    *prev_center = guidance::face_center(&ctx);
                } else {
                    *hint = guidance::candidate_legacy(&ctx).map(guidance::RetryHint::Legacy);
                    *prev_center = None;
                }
            } else {
                *prev_center = None;
            }
        }
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::Liveness,
            elapsed_us: u64::try_from(liveness_started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
        diagnostics.emit_trace(irlume_liveness::diagnostic_trace_decision(
            verdict, &signals,
        ));

        // Compute washout-only native-IR ROI candidate on the RAW unsubtracted
        // frame BEFORE identity deferral (ADR-0048 §1, INV-1/2/3/8).
        let raw_ir_face_brightness_opt = ir_top.as_ref().and_then(|f| {
            mean_in_bbox_opt(
                ir_stats.saturation_frame.as_deref().unwrap_or(&ir.data),
                ir.width,
                ir.height,
                &f.bbox,
            )
        });
        let raw_ir_face_brightness = raw_ir_face_brightness_opt.unwrap_or(0.0);
        // A BlazeFace rescue that saw a distinct second face above floor is
        // ambiguous and must not drive an exposure ROI write (ADR-0048 INV-3).
        let roi_ir_count = if ir_faces.is_empty() && ir_rescue_ambiguous {
            2
        } else {
            ir_count
        };
        let ir_washout_roi =
            ir_washout_roi::ir_washout_roi_candidate(&ir_washout_roi::IrWashoutInputs {
                verdict,
                stale_pair,
                rgb_face_present: rgb_top.is_some(),
                rgb_pad,
                ir_pad,
                ir_ceiling_known: signals.ir_ceiling_known,
                ir_count: roi_ir_count,
                ir_top: ir_top.as_ref(),
                ir_dims: (ir.width, ir.height),
                face_frac: signals.face_frac,
                ir_saturated_frac: signals.ir_saturated_frac,
                raw_ir_face_brightness,
            });
        let assessment = Assessment {
            verdict,
            reason,
            deny_cause,
            embedding: None,
            rgb_frame_mean,
            head_yaw_signed: pose.map(|p| p.yaw_signed).filter(|v| v.is_finite()),
            rgb_sharpness,
            rgb_contrast,
            ir_embedding: None,
            signals,
            ir_center_edge_ratio,
            ir_brightness,
            raw_rgb_face_brightness,
            raw_ir_face_brightness: raw_ir_face_brightness_opt,
            // The share the room supplied of the burst's lit-frame mean,
            // only when an emitter-off frame was actually observed; the
            // denominator floor keeps a black burst (lit ~0) reading as 0
            // share rather than dividing to noise.
            ir_ambient_share: ir_stats
                .ambient_observed
                .then(|| ir_stats.ambient_mean / ir_stats.lit_mean.max(1.0)),
            shipped_ir_fake,
            rgb_pad,
            ir_pad,
            // Ordinary pairs retain the skew rule (ADR-0014). Every paired
            // split capture carries sequential posture at any skew (ADR-0032).
            sequential_pair: (split_pair && rgb_top.is_some())
                || pair_admitted_sequentially(skew, rgb_top.is_some()),
            split_pair,
            paired_landmarks: normalized_paired_landmarks(
                rgb_top.as_ref(),
                (rgb.width, rgb.height),
                ir_top.as_ref(),
                (ir.width, ir.height),
            ),
            high_backlighting,
        };
        if split_pair {
            operation.lease().validate().map_err(lease_unavailable)?;
        }
        Ok(DeferredAssessment {
            assessment,
            identity: (
                rgb_top.map(|face| IdentityImage {
                    data: rgb.data,
                    width: rgb.width,
                    height: rgb.height,
                    face,
                }),
                ir_top.map(|face| IdentityImage {
                    data: ir_grey_rgb,
                    width: ir.width,
                    height: ir.height,
                    face,
                }),
            ),
            ir_washout_roi,
        })
    }

    fn materialize_pair_identity(
        &mut self,
        evidence: DeferredAssessment<PairIdentity>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Assessment> {
        // One materializer invocation, possibly with no identity inputs. RGB
        // alignment/TTA and IR alignment/inference/adapter work share this
        // interval; its event count is not a count of model invocations.
        let _timing = TraceStageTimer::new(
            diagnostics,
            irlume_common::diagnostics::TraceStage::IdentityInference,
        );
        let DeferredAssessment {
            mut assessment,
            identity: (rgb, ir),
            ..
        } = evidence;
        self.check_request_active()?;
        match (rgb, ir) {
            (Some(rgb_image), Some(ir_image)) => {
                let started = std::time::Instant::now();
                let rgb_view = align::RgbView {
                    data: &rgb_image.data,
                    width: rgb_image.width,
                    height: rgb_image.height,
                };
                let rgb_chip = align::align_to_arcface(&rgb_view, &rgb_image.face.landmarks)?;
                self.check_request_active()?;
                let ir_view = align::RgbView {
                    data: &ir_image.data,
                    width: ir_image.width,
                    height: ir_image.height,
                };
                let ir_chip = align::align_to_arcface(&ir_view, &ir_image.face.landmarks)?;
                self.check_request_active()?;
                let (rgb_emb, raw_ir) = self.emb.embed_pair_with_rgb_tta(&rgb_chip, &ir_chip)?;
                assessment.embedding = Some(rgb_emb);
                assessment.ir_embedding = Some(match &mut self.ir_adapter {
                    Some(a) => a.apply(&raw_ir)?,
                    None => raw_ir.to_vec(),
                });
                self.check_request_active()?;
                irlume_common::dlog!(
                    "[assessment-stage] embeddings: pair={}ms",
                    started.elapsed().as_millis()
                );
            }
            (rgb, ir) => {
                let started = std::time::Instant::now();
                assessment.embedding = match rgb {
                    Some(image) => {
                        let view = align::RgbView {
                            data: &image.data,
                            width: image.width,
                            height: image.height,
                        };
                        let chip = align::align_to_arcface(&view, &image.face.landmarks)?;
                        Some(self.emb.embed_tta(&chip)?)
                    }
                    None => None,
                };
                self.check_request_active()?;
                let rgb_embedding_ms = started.elapsed().as_millis();
                let started = std::time::Instant::now();
                assessment.ir_embedding = match ir {
                    Some(image) => {
                        let view = align::RgbView {
                            data: &image.data,
                            width: image.width,
                            height: image.height,
                        };
                        let chip = align::align_to_arcface(&view, &image.face.landmarks)?;
                        let raw = self.emb.embed(&chip)?;
                        Some(match &mut self.ir_adapter {
                            Some(a) => a.apply(&raw)?,
                            None => raw.to_vec(),
                        })
                    }
                    None => None,
                };
                self.check_request_active()?;
                irlume_common::dlog!(
                    "[assessment-stage] embeddings: rgb={rgb_embedding_ms}ms ir={}ms",
                    started.elapsed().as_millis()
                );
            }
        }
        Ok(assessment)
    }

    /// Authenticate `user`: liveness gate FIRST (a spoof never reaches matching),
    /// then 1:N cosine match against every scan in every enrolled face profile
    /// (any enrolled face unlocks). Threshold scales with the total scan count.
    ///
    /// Runs under a presence GRACE WINDOW. The PAM interaction
    /// already granted camera consent, so instead of
    /// failing instantly when the user is not yet in frame (leaning over the
    /// keyboard they just pressed), capture attempts repeat until a face is
    /// assessed or [`GRACE_WINDOW_MS`] elapses.
    ///
    /// SECURITY INVARIANT: only PRESENCE-class failures retry (no face found,
    /// liveness Uncertain framing rejections, cases where no match verdict
    /// was reached). A real match verdict below threshold never retries (each
    /// extra matcher attempt multiplies FAR), and a Spoof verdict never
    /// retries (no free attack retries). See [`presence_retryable`].
    ///
    /// `service` (the PAM service name) selects the window: `sudo`/`su` get the
    /// shorter [`SUDO_GRACE_WINDOW_MS`]; login and lock services (and `None`)
    /// get the full [`GRACE_WINDOW_MS`]. `IRLUME_GRACE_MS` overrides both.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn authenticate(
        &mut self,
        user: &str,
        service: Option<&str>,
    ) -> irlume_common::Result<Outcome> {
        self.authenticate_for_with_diagnostics(
            user,
            service,
            AuthenticationPurpose::for_service(service),
            &(),
        )
    }

    /// [`Self::authenticate`] while publishing bounded, structurally
    /// share-safe capture decisions to the caller-owned operation scope.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn authenticate_with_diagnostics(
        &mut self,
        user: &str,
        service: Option<&str>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        self.authenticate_for_with_diagnostics(
            user,
            service,
            AuthenticationPurpose::for_service(service),
            diagnostics,
        )
    }

    /// [`Self::authenticate`] with the purpose stated explicitly, for callers that
    /// know something the service name does not say: the daemon's `UnsealPassword`
    /// arm passes [`AuthenticationPurpose::CredentialRelease`] so grouped
    /// capture requires a recognized local login or lock-screen service.
    ///
    /// The purpose stays explicit through capture selection; credential release
    /// must never be mistaken for plain session verification.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn authenticate_for(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
    ) -> irlume_common::Result<Outcome> {
        self.authenticate_for_with_diagnostics(user, service, purpose, &())
    }

    /// One request window anchored before non-probing budget selection.
    /// Capture and response admission retain the same deadline, including time
    /// spent reading configuration and the metadata-only hint. A hint reserves
    /// time only; live stream qualification can still refuse grouped capture.
    /// Use this rather than the service-only [`AuthenticationWindow::for_service`].
    #[must_use]
    pub fn authentication_window_for(
        &self,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        policy: irlume_common::config::FaceSensorPolicy,
    ) -> AuthenticationWindow {
        self.authentication_window_from(std::time::Instant::now(), service, purpose, policy)
    }

    fn authentication_window_from(
        &self,
        started: std::time::Instant,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        policy: irlume_common::config::FaceSensorPolicy,
    ) -> AuthenticationWindow {
        self.authentication_window_from_with_hint(started, service, purpose, policy, || {
            irlume_camera::capture_qualification::collection_budget_hint(
                &self.rgb_dev,
                &self.ir_dev,
            )
            .is_some()
                || request_preparation::split_collection_possible()
        })
    }

    fn authentication_window_from_with_hint(
        &self,
        started: std::time::Instant,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        policy: irlume_common::config::FaceSensorPolicy,
        hint: impl FnOnce() -> bool,
    ) -> AuthenticationWindow {
        self.authentication_window_from_with_hints(
            started,
            service,
            purpose,
            policy,
            request_preparation::split_collection_possible,
            hint,
        )
    }

    /// [`Self::authentication_window_from_with_hint`] with the split route
    /// injectable: `split_route` answers whether a split-only host, whose
    /// standing pair has no IR, may still route a split group (ADR-0032,
    /// amendment 2026-10-13, section 8). It is read only after every cheap
    /// exclusion, and only without standing IR.
    fn authentication_window_from_with_hints(
        &self,
        started: std::time::Instant,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        policy: irlume_common::config::FaceSensorPolicy,
        split_route: impl FnOnce() -> bool,
        hint: impl FnOnce() -> bool,
    ) -> AuthenticationWindow {
        // Snapshot the explicit override once and count all routing reads in
        // the one window later retained by both capture and response admission.
        let override_ms = grace_window_override_ms();
        let base = override_ms.unwrap_or_else(|| default_grace_window_ms(service));
        // Passing `true` for stored availability screens the cheap facts only.
        // The actual hint is deferred until every exclusion has passed.
        let candidate = override_ms.is_none()
            && base == SUDO_GRACE_WINDOW_MS
            && std::env::var("IRLUME_SEQUENTIAL_CAPTURE").is_err()
            && grouped_route_possible_from(
                service,
                purpose,
                policy,
                self.has_vit_pad() && self.has_pad_ir(),
                true,
                true,
            )
            && irlume_common::config::privileged_grouped_pad_evidence_enabled()
            && (self.ir_available || split_route());
        AuthenticationWindow::from_started(
            started,
            privileged_budget_for_route(base, override_ms.is_some(), candidate, hint)
                .unwrap_or(base),
        )
    }

    /// [`Self::authenticate_for`] while publishing bounded, structurally
    /// share-safe capture decisions to the caller-owned operation scope.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn authenticate_for_with_diagnostics(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        let started = std::time::Instant::now();
        self.last_attempt_situation = None;
        self.check_request_cancelled()?;
        let policy = irlume_common::config::observe_face_sensor_policy().resolve()?;
        let window = self.authentication_window_from(started, service, purpose, policy);
        if let Err(error) = self.check_authentication_completion(window) {
            if matches!(error, irlume_common::Error::DeadlineExpired) {
                self.last_attempt_situation = Some(AttemptSituation::TimedOut);
            }
            return Err(error);
        }
        self.authenticate_for_in_window_with_policy(
            user,
            service,
            purpose,
            window,
            policy,
            diagnostics,
        )
    }

    /// Authenticate within a caller-owned window retained for final response admission.
    ///
    /// # Errors
    /// Returns capture, model, cancellation or deadline errors without granting.
    pub fn authenticate_for_in_window(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        window: AuthenticationWindow,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        self.last_attempt_situation = None;
        if let Err(error) = self.check_authentication_completion(window) {
            if matches!(error, irlume_common::Error::DeadlineExpired) {
                self.last_attempt_situation = Some(AttemptSituation::TimedOut);
            }
            return Err(error);
        }
        let policy = irlume_common::config::observe_face_sensor_policy().resolve()?;
        self.authenticate_for_in_window_with_policy(
            user,
            service,
            purpose,
            window,
            policy,
            diagnostics,
        )
    }

    /// Authenticate using the caller's already resolved sensor policy snapshot.
    ///
    /// # Errors
    /// Returns capture, model, cancellation or deadline errors without granting.
    pub fn authenticate_for_in_window_with_policy(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        window: AuthenticationWindow,
        policy: irlume_common::config::FaceSensorPolicy,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        self.authenticate_for_in_window_with_policy_delivering(
            user,
            service,
            purpose,
            window,
            policy,
            diagnostics,
            &mut |_, _| {},
        )
    }

    /// [`Self::authenticate_for_in_window_with_policy`] with the ADR-0027
    /// decision hook: `deliver` runs once with the final outcome, after the
    /// engine's admission checks and before a held concurrent pair is torn
    /// down. It is not run for outcomes that never reached a decision (setup
    /// refusals surface as the returned error as before), and the returned
    /// value is still the outcome the hook saw.
    ///
    /// # Errors
    /// The errors of [`Self::authenticate_for_in_window_with_policy`]. An
    /// error after the hook ran (a cancellation or expiry noticed by the
    /// final completion check) does not retract what the hook delivered.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_for_in_window_with_policy_delivering(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        window: AuthenticationWindow,
        policy: irlume_common::config::FaceSensorPolicy,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        deliver: DecisionDelivery<'_>,
    ) -> irlume_common::Result<Outcome> {
        self.authenticate_for_in_window_with_policy_preparing_delivering(
            user,
            service,
            purpose,
            window,
            policy,
            diagnostics,
            &mut |_, _| Ok(()),
            deliver,
        )
    }

    /// Authenticate with caller policy admission on the actual selected pair.
    /// The admission hook receives the capped window used by capture and reply.
    ///
    /// # Errors
    /// Returns preparation, policy, capture, model, cancellation or expiry errors.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_for_in_window_with_policy_preparing_delivering(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        window: AuthenticationWindow,
        policy: irlume_common::config::FaceSensorPolicy,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        admission: PreparationAdmission<'_>,
        deliver: DecisionDelivery<'_>,
    ) -> irlume_common::Result<Outcome> {
        self.authenticate_with_rate_renewal(
            user,
            service,
            purpose,
            window,
            policy,
            diagnostics,
            admission,
            deliver,
        )
        .map(|(outcome, _)| outcome)
    }

    /// As [`Self::authenticate_for_in_window_with_policy_preparing_delivering`],
    /// returning a transport observation only after the final completion check.
    /// The daemon must discard it unless the grant was admitted and written.
    ///
    /// # Errors
    /// Returns the same preparation, capture, policy, model and deadline errors.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_with_rate_renewal(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        window: AuthenticationWindow,
        policy: irlume_common::config::FaceSensorPolicy,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        admission: PreparationAdmission<'_>,
        deliver: DecisionDelivery<'_>,
    ) -> irlume_common::Result<(Outcome, Option<IrRateRenewal>)> {
        let previous =
            std::mem::replace(&mut self.authentication_deadline, window.capture_deadline());
        let scope = authentication_window::Scope {
            engine: self,
            previous,
        };
        // The request's template key lives exactly as long as the request
        // (ADR-0025 §3): `begin_attempt` starts it empty and this guard
        // zeroizes it on every return path, including an unwinding panic.
        let _request_key = RequestKeyGuard(std::sync::Arc::clone(&scope.engine.request_key));
        let mut renewal = None;
        let result = scope.engine.authenticate_in_window_inner(
            user,
            service,
            purpose,
            window,
            policy,
            diagnostics,
            admission,
            deliver,
            &mut renewal,
        );
        // Covers setup and cleanup paths that return before the retry loop.
        scope.engine.check_completed_attempt(&result)?;
        result.map(|outcome| (outcome, renewal))
    }

    #[allow(clippy::too_many_arguments)]
    fn authenticate_in_window_inner(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        window: AuthenticationWindow,
        policy: irlume_common::config::FaceSensorPolicy,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        admission: PreparationAdmission<'_>,
        deliver: DecisionDelivery<'_>,
        renewal: &mut Option<IrRateRenewal>,
    ) -> irlume_common::Result<Outcome> {
        // The daemon reuses this engine across requests. Setup refusals and
        // errors can return before the attempt loop publishes a new situation.
        self.last_attempt_situation = None;
        self.last_release_cost = None;
        // Outlives the camera handles and lease declared below, so their
        // release is part of the reported finalization interval.
        let _finalization = self.finalization_timer(diagnostics);
        // A pinned secondary context belongs to exactly one attempt
        // (ADR-0024 §5): nothing from a previous attempt may influence
        // this one's grant boundary.
        self.begin_attempt();
        // Fresh ViT PAD vote ring per authentication: votes must not mix
        // presentations across requests (ADR-0013 protocol).
        self.vit_scores.clear();
        self.check_request_active()?;
        let request_window = window;
        // Fingerprint mode: face is disabled so pam_fprintd drives; never engage
        // the camera, decline so the PAM stack cascades to fingerprint/password.
        if irlume_core::policy::method().face_disabled() {
            return Ok(Outcome::deny_because(
                OutcomeKind::OtherDeny,
                OutcomeCause::MethodNotAvailable,
                "face disabled (fingerprint mode)",
            ));
        }
        // The account-routed authentication call: a saved selected split is
        // retained as a pending pin for classified routing only while split
        // Authentication is admitted, which production never does.
        let mut request = self.prepare_authentication_camera_request()?;
        request.authenticate_prepared(
            user,
            service,
            purpose,
            request_window,
            policy,
            diagnostics,
            admission,
            deliver,
            renewal,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn authenticate_prepared(
        &mut self,
        user: &str,
        service: Option<&str>,
        purpose: AuthenticationPurpose,
        request_window: AuthenticationWindow,
        policy: irlume_common::config::FaceSensorPolicy,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        admission: PreparationAdmission<'_>,
        deliver: DecisionDelivery<'_>,
        renewal: &mut Option<IrRateRenewal>,
    ) -> irlume_common::Result<Outcome> {
        #[cfg(feature = "ir-only-evaluation")]
        self.validate_evaluation_request(policy)?;
        if policy == irlume_common::config::FaceSensorPolicy::IrOnlyExperimental {
            // The IR-only allowance is independent of the chosen dual tier.
            let request_window = request_window.clipped_to(self.authentication_window_from(
                request_window.origin(),
                service,
                purpose,
                policy,
            ));
            self.authentication_deadline = request_window.capture_deadline();
            return self.authenticate_ir_in_window(user, request_window, diagnostics, admission);
        }
        // Preserve the no-store instant deny without starting a loader or
        // creating its lock files. Other metadata failures reach the real load.
        if matches!(std::fs::metadata(self.enrollment_store.primary_path(user)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(Outcome::deny(
                OutcomeKind::SetupUnavailable,
                format!("'{user}' is not enrolled"),
            ));
        }
        // Protected account data and its exact bytes resolve before any lease
        // or open. Cancellation retains loader ownership through its drain.
        let mut snapshot =
            match self.load_request_enrollment(user, request_window, false, Some(diagnostics))? {
                Some(snapshot) => snapshot,
                None => {
                    return Ok(Outcome::deny(
                        OutcomeKind::SetupUnavailable,
                        format!("'{user}' is not enrolled"),
                    ))
                }
            };
        // Loading may wait on protected storage. Never acquire a replacement
        // incarnation under the request's earlier passive pairing authority.
        self.validate_camera_request()?;
        self.request_key().adopt(user, snapshot.key.take());
        self.begin_capture_setup();
        // The live pair the whole attempt is scoped to: the secondary-pin
        // decision and the binding check consume the SAME identities, so
        // they can never disagree about which cameras are present.
        let live_pair = (
            irlume_camera::device_identity(&self.rgb_dev),
            irlume_camera::device_identity(&self.ir_dev),
        );
        // Classified account routing (plan C4, C5, C7, D8): an automatic
        // selection, or a pending pinned split that only this call routes.
        // While split Authentication is not admitted, which production keeps,
        // this is the ordinary-only routing with every split closed.
        let routes_accounts = self
            .camera_selection
            .as_ref()
            .is_some_and(|selection| selection.routes_accounts());
        let enr = if routes_accounts {
            let selected = {
                let mut keys = self.request_key();
                account_selection::select_account_classified_with_lid(
                    self.enrollment_store,
                    user,
                    snapshot,
                    self.camera_selection.as_ref().expect("prepared selection"),
                    |enrollment| {
                        enrollment
                            .profiles
                            .iter()
                            .any(|profile| profile.scans_in(&self.embed_space) != 0)
                    },
                    &mut *keys,
                    false,
                    self.lid_state,
                )
            };
            let (enrollment, scope) = match selected {
                Err(outcome) => return Ok(outcome),
                Ok(account_selection::ClassifiedChoice::Legacy(snapshot)) => {
                    if self.lid_state == LidState::Closed && self.standing_camera_is_built_in() {
                        return Ok(account_selection::closed_lid_refusal());
                    }
                    match self.enrollment_policy_refusal_for(user, &snapshot.enrollment, &live_pair)
                    {
                        Some(refusal) => return Ok(refusal),
                        None => (snapshot.enrollment, None),
                    }
                }
                Ok(account_selection::ClassifiedChoice::Ordinary {
                    enrollment,
                    pair,
                    scope,
                }) => {
                    self.select_account_camera(pair)?;
                    (enrollment, Some(scope))
                }
                // Installs both original sides for this call's own
                // Authentication entry, with no standing choice, ordinary
                // fallback or rerank (plan C5, D8).
                Ok(account_selection::ClassifiedChoice::Split {
                    enrollment,
                    split,
                    scope,
                }) => {
                    self.select_account_split_camera(*split)?;
                    (enrollment, Some(scope))
                }
            };
            match scope {
                Some(scope @ ir_assessment::IrOnlyScope::Primary { .. }) => {
                    self.primary_attempt = Some(scope)
                }
                Some(ir_assessment::IrOnlyScope::Secondary(context)) => {
                    self.secondary_attempt = Some(*context)
                }
                None => {}
            }
            enrollment
        } else {
            if let Err(reason) = legacy_eye_policy(&snapshot.enrollment) {
                return Ok(Outcome::deny(OutcomeKind::SetupUnavailable, reason));
            }
            if self.lid_state == LidState::Closed && self.standing_camera_is_built_in() {
                return Ok(account_selection::closed_lid_refusal());
            }
            match self.resolve_attempt_snapshot(user, snapshot, &live_pair) {
                Ok(enrollment) => enrollment,
                Err(outcome) => return Ok(outcome),
            }
        };
        let request_window = request_window.clipped_to(self.authentication_window_from(
            request_window.origin(),
            service,
            purpose,
            policy,
        ));
        self.authentication_deadline = request_window.capture_deadline();
        self.check_request_active()?;
        admission(self, request_window)?;
        let deadline = request_window.deadline;
        let window = request_window.milliseconds;
        let (rgb_dev, ir_dev) = (self.rgb_dev.clone(), self.ir_dev.clone());
        let endpoints: Vec<&str> = if self.ir_available {
            vec![rgb_dev.as_str(), ir_dev.as_str()]
        } else {
            vec![rgb_dev.as_str()]
        };
        // One authentication owns its physical camera set from the first
        // capture frame through the final grace-window retry.  Keeping this
        // lease across sequential fallbacks is deliberate: otherwise another
        // operation can interleave between captures and matching.
        self.check_request_active()?;
        self.validate_camera_request()?;
        let camera_operation = match self.acquire_account_camera(
            &endpoints,
            irlume_camera::lease::CameraOperationKind::Authentication,
            self.authentication_deadline
                .map_or(std::time::Duration::from_secs(2), |deadline| {
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .min(std::time::Duration::from_secs(2))
                }),
        ) {
            Ok(op) => op,
            Err(error) => {
                return Err(lease_unavailable(error));
            }
        };

        // Keep negotiated camera handles for this request. Each assessment
        // creates and drops its own streams, so loader/inference/retry delays
        // cannot overflow queues retained from an earlier capture.
        self.check_request_active()?;
        // Admission and lease contention may outlive the selected store facts.
        // Camera continuity does not authorize a revoked account snapshot.
        if let Some(refusal) = self.pre_open_account_refusal() {
            return Ok(refusal);
        }
        self.check_request_active()?;
        // A routed split never opens a held pair, resolves a capture schedule
        // from a stored qualification or takes the grouped or managed route:
        // every attempt captures both original sides sequentially under this
        // one split Authentication operation (ADR-0032 section 5).
        if self.installed_split_key().is_some() {
            return self.authenticate_split_routed(
                &enr,
                purpose,
                service,
                request_window,
                &camera_operation,
                diagnostics,
            );
        }
        let camera_open_started = std::time::Instant::now();
        let resume_deadline = resume_backoff_deadline(camera_open_started);
        let backoff_enabled = resume_open_backoff_enabled();
        // Preserve absent authentication_deadline in legacy single-attempt mode
        // (`IRLUME_GRACE_MS=0`, where `request_window.deadline == origin` is
        // already in the past) so post-resume retries stay bounded by the
        // resume window instead of aborting on the first transient error.
        let auth_deadline = self.authentication_deadline;
        let sleep_cap =
            resolve_resume_backoff_sleep_cap(camera_open_started, resume_deadline, auth_deadline);
        let request_cancelled = self.request_cancelled.clone();
        // On an RGB-only (convenience-tier) box the IR node may still OPEN
        // (forced-off is an engine tier, not device absence), so keying the
        // pair match on open success would consume the RGB handle into a pair
        // nobody can use. When no IR is available, never open the IR node and
        // keep the negotiated RGB handle for the grouped convenience
        // collector; otherwise the pair semantics are unchanged.
        let (resolved_cams, rgb_only_cam) = if self.ir_available {
            match open_pair_with_resume_backoff(
                resume_deadline,
                auth_deadline,
                backoff_enabled,
                || camera_operation.open_pair(&rgb_dev, &ir_dev),
                std::time::Instant::now,
                |delay| sleep_cancellable(delay, request_cancelled.as_ref(), sleep_cap),
                || self.check_request_active(),
            )? {
                (Ok(rgb), Ok(ir)) => (Some((rgb, ir)), None),
                _ => (None, None),
            }
        } else {
            match open_rgb_with_resume_backoff(
                resume_deadline,
                auth_deadline,
                backoff_enabled,
                || camera_operation.open_rgb(&rgb_dev),
                std::time::Instant::now,
                |delay| sleep_cancellable(delay, request_cancelled.as_ref(), sleep_cap),
                || self.check_request_active(),
            )? {
                Ok(rgb) => (None, Some(rgb)),
                Err(error) => {
                    // Named, not swallowed: on a host where this open fails
                    // while the eager path's own device-path open succeeds,
                    // the convenience tier silently loses the grouped
                    // collector (found live on archhost, 2026-09-17).
                    irlume_common::dlog!(
                        "grouped-rgb route: RGB open under the camera operation failed: {error}"
                    );
                    (None, None)
                }
            }
        };
        self.check_request_active()?;
        diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
            stage: irlume_common::diagnostics::TraceStage::CameraOpen,
            elapsed_us: u64::try_from(camera_open_started.elapsed().as_micros())
                .unwrap_or(u64::MAX),
        });
        let mut capture_mode = resolved_cams
            .as_ref()
            .map_or_else(unavailable_capture_mode_selection, |(rgb, ir)| {
                capture_mode_selection_with_diagnostics(rgb, ir, diagnostics)
            });
        emit_capture_context(&capture_mode, self.ir_available, diagnostics);
        if resolved_cams.is_none() && self.ir_available {
            diagnostics.emit_share_safe(
                irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                    reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure,
                },
            );
        }
        let sequential = capture_mode.is_sequential();
        let grouped = grouped_auth::eligible(
            &capture_mode,
            self.ir_available,
            self.has_vit_pad(),
            self.has_pad_ir(),
            window,
            purpose,
            service,
        );
        let grouped_rgb_only = !grouped
            && rgb_only_cam.is_some()
            && grouped_auth::rgb_only_eligible(
                self.ir_available,
                self.has_vit_pad(),
                window,
                purpose,
                service,
            );
        let (grouped_cams, resolved_cams) = if grouped {
            (resolved_cams, None)
        } else {
            (None, resolved_cams)
        };
        let held_cams = cameras_for_held_pair(sequential, resolved_cams);
        let ir_available = self.ir_available;
        if let Some(cameras) = grouped_cams {
            let mut costliest_attempt = std::time::Duration::ZERO;
            return self
                .authentication_attempt_loop_with(
                    deadline,
                    window,
                    &mut costliest_attempt,
                    |engine| {
                        emit_attempt_schedule(&capture_mode, ir_available, diagnostics);
                        (
                            Self::run_camera_operation(&camera_operation, || {
                                engine.authenticate_grouped_once(
                                    &enr,
                                    purpose,
                                    service,
                                    &cameras,
                                    &capture_mode,
                                    &camera_operation,
                                    deadline,
                                    diagnostics,
                                )
                            }),
                            false,
                            None::<()>,
                        )
                    },
                    std::time::Instant::now,
                )
                .0;
        }
        if held_cams.is_none() || !self.ir_available {
            drop(held_cams);
            // Convenience tier: the grouped RGB-only collector completes the
            // five-sample PAD vote inside one camera session, where the eager
            // per-attempt loop pays full stream setup per sample and cannot
            // finish inside the presence window on slow RGB sensors.
            // The decision is NAMED: a host where the route silently degrades
            // to eager is indistinguishable from a working one without this.
            if !grouped && !self.ir_available {
                irlume_common::dlog!(
                    "grouped-rgb route: {} (cam_open={} vit_pad={} window={} service={:?})",
                    if grouped_rgb_only { "TAKEN" } else { "skipped" },
                    rgb_only_cam.is_some(),
                    self.has_vit_pad(),
                    window,
                    service,
                );
            }
            if let Some(rgb_cam) = rgb_only_cam.as_ref().filter(|_| grouped_rgb_only) {
                let mut costliest_attempt = std::time::Duration::ZERO;
                return self
                    .authentication_attempt_loop_with(
                        deadline,
                        window,
                        &mut costliest_attempt,
                        |engine| {
                            emit_attempt_schedule(&capture_mode, ir_available, diagnostics);
                            (
                                Self::run_camera_operation(&camera_operation, || {
                                    engine.authenticate_grouped_rgb_only_once(
                                        &enr,
                                        purpose,
                                        service,
                                        rgb_cam,
                                        deadline,
                                        diagnostics,
                                    )
                                }),
                                false,
                                None::<()>,
                            )
                        },
                        std::time::Instant::now,
                    )
                    .0;
            }
            let mut costliest_attempt = std::time::Duration::ZERO;
            return self
                .authentication_attempt_loop(
                    &enr,
                    purpose,
                    service,
                    deadline,
                    window,
                    None,
                    &capture_mode,
                    &camera_operation,
                    diagnostics,
                    &mut costliest_attempt,
                )
                .0;
        }
        let mut costliest_attempt = std::time::Duration::ZERO;
        let (first_result, held_pair_failed, deferred_release) = self.authentication_attempt_loop(
            &enr,
            purpose,
            service,
            deadline,
            window,
            held_cams.as_ref(),
            &capture_mode,
            &camera_operation,
            diagnostics,
            &mut costliest_attempt,
        );
        if !held_pair_failed {
            let owners = deferred_release.map(|release| {
                *renewal = release.renewal;
                release.owners
            });
            return self.deliver_then_release(first_result, owners, deliver);
        }
        drop(deferred_release);
        let error = first_result.expect_err("held-pair failure must return an error");
        // The sequential fallback re-opens both cameras. Retain its existing
        // conservative setup-cost floor when deciding whether it fits.
        // Bound its FIRST attempt the same way the loop bounds retries: when
        // the cost of that attempt cannot finish before the deadline, do not
        // start it — the camera is released and the password fallback answers
        // inside the window instead of the lease overrunning mid-capture
        // (ADR-0014). The estimator is the observed costliest attempt raised
        // to that floor: a concurrent attempt need not bound a sequential reopen.
        let fallback_cost = costliest_attempt.max(SEQUENTIAL_PAIR_ATTEMPT_COST);
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining < fallback_cost {
            irlume_common::dlog!(
                "grace: sequential fallback skipped ({}ms left, fallback cost {}ms); settling",
                remaining.as_millis(),
                fallback_cost.as_millis()
            );
            return Err(error);
        }
        drop(held_cams);
        demote_after_concurrent_capture_failure(&mut capture_mode);
        irlume_common::dlog!(
            "auth: {error}; dropped both held streams and camera handles; retrying RGB then IR"
        );
        // Seed with the first loop's costliest attempt so the fallback's own
        // retry decisions account for what this deadline has already spent.
        self.authentication_attempt_loop(
            &enr,
            purpose,
            service,
            deadline,
            window,
            None,
            &capture_mode,
            &camera_operation,
            diagnostics,
            &mut costliest_attempt,
        )
        .0
    }

    /// The stable situation label of the final FAILED authentication
    /// attempt (#616 step 3), for the daemon to carry on `AuthResult`:
    /// `None` when the final attempt granted or nothing ran, so a stale
    /// label can never reach a prompt. Read-only reporting; gates nothing,
    /// scores nothing, moves no bar.
    pub fn last_attempt_situation_label(&self) -> Option<&'static str> {
        self.last_attempt_situation.map(attempt_situation_label)
    }

    #[allow(clippy::too_many_arguments)]
    fn authentication_attempt_loop<'c, 'd>(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        deadline: std::time::Instant,
        window: u64,
        cameras: Option<&'c (irlume_camera::RgbCamera, irlume_camera::IrCamera)>,
        capture_mode: &CaptureModeSelection,
        camera_operation: &irlume_camera::lease::CameraOperationSession,
        diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
        costliest_attempt: &mut std::time::Duration,
    ) -> (
        irlume_common::Result<Outcome>,
        bool,
        Option<DeferredSessionRelease<'c, 'd>>,
    ) {
        let mut first = true;
        let mut exposure_retries_used = 0usize;
        self.authentication_attempt_loop_with(
            deadline,
            window,
            costliest_attempt,
            |engine| {
                let first_attempt = std::mem::take(&mut first);
                emit_attempt_schedule(capture_mode, engine.ir_available, diagnostics);
                let mut held_pair_failed = false;
                let mut deferred = None;
                let result = Self::run_camera_operation(camera_operation, || {
                    if let Some(cameras) = cameras.filter(|_| {
                        managed_pad::eligible(
                            capture_mode,
                            engine.ir_available,
                            engine.has_vit_pad(),
                            engine.has_pad_ir(),
                            window,
                            purpose,
                            service,
                        )
                    }) {
                        let (result, release) = engine.authenticate_managed_concurrent_once(
                            enr,
                            purpose,
                            service,
                            cameras,
                            capture_mode,
                            camera_operation,
                            deadline,
                            &mut held_pair_failed,
                            &mut exposure_retries_used,
                            diagnostics,
                        );
                        deferred = release.map(|mut release| {
                            if !first_attempt {
                                release.renewal = None;
                            }
                            release
                        });
                        return result;
                    }
                    let live_binding = engine.current_binding();
                    let registration =
                        calibrated_registration_for_live_pair(enr, &live_binding).cloned();
                    engine.with_active_registration(registration, |engine| {
                        engine.authenticate_once(
                            enr,
                            purpose,
                            service,
                            cameras,
                            AuthenticationCaptureContext {
                                mode: Some(capture_mode),
                                operation: Some(camera_operation),
                                held_pair_failed: Some(&mut held_pair_failed),
                                diagnostics,
                            },
                        )
                    })
                });
                (result, held_pair_failed, deferred)
            },
            std::time::Instant::now,
        )
    }

    /// The production retry loop, with capture and monotonic time supplied at
    /// the boundary. Tests replace only those two dependencies, so PAD admission,
    /// retry classification, cost estimation and deadline settlement stay real.
    ///
    /// `D` is a held resource the attempt may hand back instead of releasing
    /// (ADR-0027: the concurrent pair). A retried round releases it here,
    /// inside the round's measured cost, so the estimator keeps counting the
    /// teardown exactly as before; a final round returns it to the caller.
    fn authentication_attempt_loop_with<D>(
        &mut self,
        deadline: std::time::Instant,
        window: u64,
        costliest_attempt: &mut std::time::Duration,
        mut capture_attempt: impl FnMut(&mut Self) -> (irlume_common::Result<Outcome>, bool, Option<D>),
        now: impl Fn() -> std::time::Instant,
    ) -> (irlume_common::Result<Outcome>, bool, Option<D>) {
        let mut attempt = 0_u32;
        // The costliest CAPTURE this loop has seen, before any release: the
        // next attempt's estimate. It starts from the caller's seed (a whole
        // round of an earlier loop, conservative by construction) and grows
        // only with captures measured here. `costliest_attempt` keeps its
        // whole-round meaning (release included) for the caller; it must not
        // feed the retry estimate, where the pending release is added
        // explicitly, or a round's release would be counted twice.
        let mut costliest_capture = *costliest_attempt;
        // Whether this request already captured again after IR frames that no
        // illumination record named (#1063). Once: a camera whose records
        // never arrive must not spend the whole window on it.
        let mut unreported_retried = false;
        // The costliest attempt so far (caller-seeded: the sequential fallback
        // starts with the concurrent loop's observed worst). A retry that
        // cannot FINISH before the deadline would overrun mid-capture —
        // holding the camera past the window for a result that can never be
        // used. The costliest (not latest) attempt is the estimator because a
        // retry can be slower than the attempt before it. Each concurrent
        // attempt now includes fresh stream arming and rate establishment.
        loop {
            if let Err(error) = self.check_request_active() {
                return (Err(error), false, None);
            }
            if window != 0 && now() >= deadline {
                self.vit_scores.clear();
                self.last_attempt_situation = Some(AttemptSituation::TimedOut);
                return (Err(irlume_common::Error::DeadlineExpired), false, None);
            }
            attempt += 1;
            let attempt_started = now();
            let (attempt_result, held_pair_failed, deferred) = capture_attempt(self);
            if let Err(error) = self.check_completed_attempt(&attempt_result) {
                self.release_deferred(deferred, &now);
                return (Err(error), false, None);
            }
            // Measured before any deferred release: a final round hands its
            // teardown to the caller, a retried round pays it just below and
            // re-measures the whole round then.
            let capture_cost = now().duration_since(attempt_started);
            costliest_capture = costliest_capture.max(capture_cost);
            *costliest_attempt = (*costliest_attempt).max(capture_cost);
            let out = match attempt_result {
                Ok(out) => out,
                Err(error @ irlume_common::Error::IrIlluminationUnreported(_))
                    if window != 0 && !unreported_retried =>
                {
                    // ADR-0032, amendment 2026-10-18: a metadata stream that
                    // has just opened, as after a replug, can name no frame of
                    // the first burst. The split frame contract still refused
                    // it; one more complete attempt runs if it fits, as a
                    // presence retry would, and nothing it captured is kept.
                    let pending_release = if deferred.is_some() {
                        self.last_release_cost.unwrap_or(RELEASE_ALLOWANCE_FLOOR)
                    } else {
                        std::time::Duration::ZERO
                    };
                    let estimate = pending_release + costliest_capture;
                    let left = deadline.saturating_duration_since(now());
                    if left < estimate {
                        irlume_common::dlog!(
                            "grace: attempt {attempt}: {error}, no illumination record named its IR frames; \
                             retry skipped ({}ms left, costliest attempt {}ms)",
                            left.as_millis(),
                            estimate.as_millis()
                        );
                        self.release_deferred(deferred, &now);
                        return (Err(error), held_pair_failed, None);
                    }
                    unreported_retried = true;
                    self.release_deferred(deferred, &now);
                    *costliest_attempt =
                        (*costliest_attempt).max(now().duration_since(attempt_started));
                    irlume_common::dlog!(
                        "grace: attempt {attempt}: {error}, no illumination record named its IR frames; \
                         capturing once more within window"
                    );
                    self.note_capture_boundary();
                    continue;
                }
                Err(error) => {
                    self.release_deferred(deferred, &now);
                    return (Err(error), held_pair_failed, None);
                }
            };
            // A retry candidate's next round must also fit: its teardown has
            // not run yet (it is deferred) and must complete before the next
            // capture can start, so the two costs ADD: the pending release, at
            // the costliest release this request has measured (or the floor
            // before one has been), plus the costliest capture, the next
            // attempt's estimate. Capture and release are kept apart so neither
            // is counted twice across rounds. A round that settles here keeps
            // its deferral, so the final refusal is still delivered before the
            // teardown; a round that retries pays the teardown now, inside its
            // own measured whole-round cost, as before.
            let retry_estimate = || {
                let pending_release = if deferred.is_some() {
                    self.last_release_cost.unwrap_or(RELEASE_ALLOWANCE_FLOOR)
                } else {
                    std::time::Duration::ZERO
                };
                pending_release + costliest_capture
            };
            // #1063: an RGB PAD vote still incomplete when the window closes,
            // or when no further attempt fits in it, ran out of time. It is
            // classified as the deadline, as grouped expiry is, not as advice
            // read from this capture's framing facts: a dim face the IR path
            // can match is not why the vote was short. Read before the line so
            // the line can say so; the decisions below read the clock again
            // after it, as they always have, and time only moves forward, so
            // an attempt classified here as settling also settles there. A zero
            // window is the one-shot mode, whose deadline is its start, so it
            // keeps the framing label.
            let settles_at_line = window != 0
                && out.kind == OutcomeKind::RgbPadPending
                && (now() >= deadline
                    || deadline.saturating_duration_since(now()) < retry_estimate());
            let situation_kind = if settles_at_line {
                OutcomeKind::DeadlineExpired
            } else {
                out.kind
            };
            // One situation line per FAILED attempt (#616 step 2), including
            // attempts the grace window retries: the "why did it fail" a
            // person reads in `irlume logs`, from the facts this attempt
            // measured. A granted attempt says nothing.
            if !out.granted {
                irlume_common::dlog!(
                    "{}",
                    attempt_situation_line(situation_kind, out.score, &self.last_attempt_facts)
                );
                // #616 step 3: the wire reads what the journal just said.
                // Same guard, same kind, same facts: the prompt situation can
                // never disagree with the journaled one.
                self.last_attempt_situation = Some(auth_attempt_situation(
                    situation_kind,
                    &self.last_attempt_facts,
                ));
            } else {
                // A granted final attempt clears the label, so a later
                // reader can never prompt off a stale failure.
                self.last_attempt_situation = None;
            }
            let expired = now() >= deadline;
            if window != 0 && expired && out.granted {
                self.release_deferred(deferred, &now);
                self.vit_scores.clear();
                self.last_attempt_situation = Some(AttemptSituation::TimedOut);
                return (Err(irlume_common::Error::DeadlineExpired), false, None);
            }
            if !presence_retryable(&out) || expired {
                // Final: the caller delivers and then releases what was deferred.
                if attempt > 1 {
                    irlume_common::dlog!(
                        "grace: settled after {attempt} attempts ({}ms window)",
                        window
                    );
                }
                return (Ok(out), false, deferred);
            }
            let estimate = retry_estimate();
            let retry_wont_fit = deadline.saturating_duration_since(now()) < estimate;
            if retry_wont_fit {
                irlume_common::dlog!(
                    "grace: retry skipped ({}ms left, costliest attempt {}ms); settling",
                    deadline.saturating_duration_since(now()).as_millis(),
                    estimate.as_millis()
                );
                if attempt > 1 {
                    irlume_common::dlog!(
                        "grace: settled after {attempt} attempts ({}ms window)",
                        window
                    );
                }
                return (Ok(out), false, deferred);
            }
            self.release_deferred(deferred, &now);
            *costliest_attempt = (*costliest_attempt).max(now().duration_since(attempt_started));
            irlume_common::dlog!(
                "grace: attempt {attempt} has incomplete face evidence ({}); retrying within window",
                out.reason
            );
            self.note_capture_boundary();
        }
    }

    fn authenticate_once(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        cameras: Option<&(irlume_camera::RgbCamera, irlume_camera::IrCamera)>,
        capture: AuthenticationCaptureContext<'_>,
    ) -> irlume_common::Result<Outcome> {
        let AuthenticationCaptureContext {
            mode,
            operation,
            held_pair_failed,
            diagnostics,
        } = capture;
        self.emit_capture_setup(diagnostics);
        let operation = match (self.ir_available, operation) {
            (true, Some(operation)) => operation,
            _ => {
                // RGB-only and the legacy operationless path remain eager.
                let assessment = if !self.ir_available {
                    self.assess_rgb_only_with_diagnostics(diagnostics)
                } else {
                    self.assess()
                };
                let a = match assessment {
                    Ok(a) => a,
                    Err(error) => {
                        self.vit_scores.clear();
                        return Err(error);
                    }
                };
                // The one-shot helper opened and released its own sessions.
                self.arm_finalization();
                self.last_attempt_facts = AttemptFacts::from_assessment(&a);
                return self.authenticate_assessment(enr, purpose, service, a, diagnostics);
            }
        };
        #[cfg(feature = "test-support")]
        let mut held_pair_failed = held_pair_failed;
        #[cfg(feature = "test-support")]
        if cameras.is_none()
            && operation.lease().is_split_pair()
            && operation.lease().operation()
                == irlume_camera::lease::CameraOperationKind::Authentication
        {
            if let Some(outcome) = self.fixture_authentication(
                enr,
                purpose,
                service,
                operation,
                held_pair_failed.as_deref_mut(),
                diagnostics,
            ) {
                return outcome;
            }
        }
        let finish = |engine: &mut Self, evidence| {
            engine
                .prepare_ordinary_pair_authentication_with(evidence, |engine, evidence| {
                    engine.materialize_pair_identity(evidence, diagnostics)
                })
                .map_err(CapturePathError::from)
        };
        let prepared = if let Some((rgb, ir)) = cameras {
            let roi_retry =
                self.authentication_deadline
                    .map(|deadline| ir_washout_roi::FreshPairRoiBudget {
                        deadline,
                        observer: None,
                        preempt_on_stop: false,
                    });
            self.assess_with_fresh_pair_finish(
                rgb,
                ir,
                mode,
                operation,
                diagnostics,
                roi_retry,
                finish,
            )
        } else {
            let prepared = self.assess_full_with_finish(None, mode, operation, diagnostics, finish);
            // A completed one-shot pair capture opened and released its own
            // sessions; a failed one may not have opened any.
            if prepared.is_ok() {
                self.arm_finalization();
            }
            prepared
        };
        self.finish_pair_authentication(
            enr,
            purpose,
            service,
            prepared,
            held_pair_failed,
            diagnostics,
        )
    }

    /// Ordinary capture stays eager, including Pending PAD and PAD failures.
    /// Only the separately eligible managed collector defers identity work.
    fn prepare_ordinary_pair_authentication_with(
        &mut self,
        evidence: DeferredAssessment<PairIdentity>,
        materialize: impl FnOnce(
            &mut Self,
            DeferredAssessment<PairIdentity>,
        ) -> irlume_common::Result<Assessment>,
    ) -> irlume_common::Result<PreparedPairAuthentication> {
        self.check_request_active()?;
        let assessment = materialize(self, evidence)?;
        self.prepare_assessed_pair_authentication(assessment)
    }

    /// Shared admission after eager identity materialization. Fixture inputs
    /// reach the same qualification and finish boundary, never an Outcome hook.
    fn prepare_assessed_pair_authentication(
        &mut self,
        mut assessment: Assessment,
    ) -> irlume_common::Result<PreparedPairAuthentication> {
        self.check_request_active()?;
        self.qualify_rgb_pad_evidence(&mut assessment);
        Ok(PreparedPairAuthentication::Ready(Box::new(assessment)))
    }

    /// Managed collection defers visible-pair identity until required PAD admits
    /// it, using ordinary admission policy. Actual eligible identity input
    /// distinguishes visible from dark; unfinished embeddings say nothing about
    /// face presence. Ordinary attempts use the eager preparation above.
    #[cfg(any(test, feature = "test-support"))]
    fn prepare_pair_authentication_with(
        &mut self,
        evidence: DeferredAssessment<PairIdentity>,
        materialize: impl FnOnce(
            &mut Self,
            DeferredAssessment<PairIdentity>,
        ) -> irlume_common::Result<Assessment>,
    ) -> irlume_common::Result<PreparedPairAuthentication> {
        let mut stashed = None;
        self.prepare_pair_authentication_with_speculative(
            evidence,
            None,
            false,
            &mut stashed,
            None,
            &(),
            materialize,
        )
    }

    /// Managed concurrent sample preparation honoring all 8 invariants of ADR-0020
    /// amendment 2026-12-19: stashes Vote 4's clean candidate on `RgbPadPending`,
    /// consumes Vote 4's overlapped identity result on a matching tight-pair Live
    /// Vote 5 (emitting its `TraceStage::IdentityInference` duration), falls back
    /// seamlessly to Vote-5 materialization on face shift or speculative error, and
    /// discards speculative results fail-closed on every refusal, retry, or dark
    /// sample without altering terminal precedence.
    #[expect(
        clippy::too_many_arguments,
        reason = "managed sample preparation wires request-local speculative state and materializer"
    )]
    pub(crate) fn prepare_pair_authentication_with_speculative(
        &mut self,
        mut evidence: DeferredAssessment<PairIdentity>,
        ir_cer_floor: Option<f32>,
        speculative_enabled: bool,
        speculative_candidate: &mut Option<managed_pad::SpeculativeIdentityCandidate>,
        speculative_result: Option<managed_pad::SpeculativeIdentityResult>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        materialize: impl FnOnce(
            &mut Self,
            DeferredAssessment<PairIdentity>,
        ) -> irlume_common::Result<Assessment>,
    ) -> irlume_common::Result<PreparedPairAuthentication> {
        self.check_request_active()?;
        let raw_rgb_pad = evidence.assessment.rgb_pad;
        let qualified_before_identity =
            evidence.identity.0.is_some() && evidence.assessment.verdict == Verdict::Live;
        if qualified_before_identity {
            self.qualify_rgb_pad_evidence(&mut evidence.assessment);
            if let Some(outcome) = pad_policy_refusal(
                PadRequirements::RgbAndIr,
                evidence.assessment.rgb_pad,
                evidence.assessment.ir_pad,
            ) {
                *speculative_candidate = None;
                if outcome.kind == OutcomeKind::RgbPadPending
                    && speculative_enabled
                    && managed_pad::vote4_eligible_for_speculative(
                        self.vit_scores.len(),
                        &evidence.assessment,
                        raw_rgb_pad,
                        ir_cer_floor,
                        evidence.identity.0.is_some(),
                        evidence.identity.1.is_some(),
                    )
                {
                    if let (Some(rgb_image), Some(ir_image)) = evidence.identity {
                        if let (Some(rgb_norm_bbox), Some(ir_norm_bbox)) = (
                            managed_pad::normalized_identity_bbox(&rgb_image),
                            managed_pad::normalized_identity_bbox(&ir_image),
                        ) {
                            *speculative_candidate =
                                Some(managed_pad::SpeculativeIdentityCandidate {
                                    rgb_image,
                                    ir_image,
                                    rgb_norm_bbox,
                                    ir_norm_bbox,
                                });
                        }
                    }
                }
                drop(speculative_result);
                self.last_attempt_facts = AttemptFacts::from_assessment(&evidence.assessment);
                self.last_sample_brightness =
                    (outcome.kind == OutcomeKind::RgbPadPending).then(|| {
                        ae_convergence::SampleFaceBrightness::from_assessment(&evidence.assessment)
                    });
                return Ok(PreparedPairAuthentication::Refused(outcome));
            }
        }
        if let Some(kind) = managed_pad::presence_retry_kind_for(
            &evidence.assessment,
            evidence.identity.0.is_some(),
            evidence.identity.1.is_some(),
        ) {
            *speculative_candidate = None;
            drop(speculative_result);
            self.qualify_rgb_pad_evidence(&mut evidence.assessment);
            self.last_attempt_facts = AttemptFacts::from_assessment(&evidence.assessment);
            self.last_sample_brightness = None;
            return Ok(PreparedPairAuthentication::PresenceRefused {
                assessment: Box::new(evidence.assessment),
                kind,
                ir_washout_roi: evidence.ir_washout_roi,
            });
        }
        *speculative_candidate = None;
        if qualified_before_identity {
            if let Some(spec) = speculative_result {
                let v5_boxes = match (&evidence.identity.0, &evidence.identity.1) {
                    (Some(rgb_image), Some(ir_image)) => {
                        managed_pad::normalized_identity_bbox(rgb_image)
                            .zip(managed_pad::normalized_identity_bbox(ir_image))
                    }
                    _ => None,
                };
                if let Some((v5_rgb, v5_ir)) = v5_boxes {
                    if managed_pad::vote5_accepts_speculative(
                        &evidence.assessment,
                        spec.rgb_norm_bbox,
                        spec.ir_norm_bbox,
                        v5_rgb,
                        v5_ir,
                    ) {
                        match spec.outcome {
                            Ok((rgb_emb, ir_emb)) => {
                                self.check_request_active()?;
                                diagnostics.emit_trace(
                                    irlume_common::diagnostics::TraceEventKind::StageTiming {
                                        stage:
                                            irlume_common::diagnostics::TraceStage::IdentityInference,
                                        elapsed_us: spec.elapsed_us,
                                    },
                                );
                                irlume_common::dlog!(
                                    "[managed-pad] consumed overlapped Vote-4 speculative identity ({}us)",
                                    spec.elapsed_us
                                );
                                let mut assessment = evidence.assessment;
                                assessment.embedding = Some(rgb_emb);
                                assessment.ir_embedding = Some(ir_emb);
                                return Ok(PreparedPairAuthentication::Ready(Box::new(assessment)));
                            }
                            Err(err) => {
                                if matches!(
                                    err,
                                    irlume_common::Error::Preempted(_)
                                        | irlume_common::Error::DeadlineExpired
                                ) {
                                    return Err(err);
                                }
                                self.check_request_active()?;
                                irlume_common::dlog!(
                                    "[managed-pad] speculative Vote-4 identity failed ({err}); falling back to Vote-5 materialization"
                                );
                            }
                        }
                    } else {
                        irlume_common::dlog!(
                            "[managed-pad] discarded Vote-4 speculative identity (face shift or sequential posture); materializing Vote 5"
                        );
                    }
                } else {
                    irlume_common::dlog!(
                        "[managed-pad] discarded Vote-4 speculative identity (missing or degenerate Vote-5 bbox); materializing Vote 5"
                    );
                }
            }
        } else {
            drop(speculative_result);
        }
        let mut assessment = materialize(self, evidence)?;
        self.check_request_active()?;
        // Dark, terminal non-Live, and PAD-failure paths retain eager
        // materialization. Final admission keeps terminal precedence and
        // applies the required-failure retry exception. Pending Live evidence
        // keeps its accumulated vote.
        if !qualified_before_identity {
            self.qualify_rgb_pad_evidence(&mut assessment);
        }
        Ok(PreparedPairAuthentication::Ready(Box::new(assessment)))
    }

    /// Complete the ordinary pair attempt after its streaming owners drop.
    fn finish_pair_authentication(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        prepared: Result<PreparedPairAuthentication, CapturePathError>,
        held_pair_failed: Option<&mut bool>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(CapturePathError::ConcurrentPair(error)) => {
                self.vit_scores.clear();
                if let Some(failed) = held_pair_failed {
                    *failed = true;
                }
                return Err(error);
            }
            Err(error) => {
                self.vit_scores.clear();
                return Err(error.into_inner());
            }
        };
        let outcome = match prepared {
            PreparedPairAuthentication::Ready(a) => {
                self.last_attempt_facts = AttemptFacts::from_assessment(&a);
                self.authenticate_qualified_assessment(enr, purpose, service, *a, diagnostics)?
            }
            PreparedPairAuthentication::Refused(outcome) => outcome,
            PreparedPairAuthentication::PresenceRefused {
                assessment, kind, ..
            } => {
                self.last_attempt_facts = AttemptFacts::from_assessment(&assessment);
                self.attempt_boundary_refusal(enr, &assessment)
                    .unwrap_or_else(|| {
                        Outcome::deny(
                            kind,
                            format!("liveness {:?}: {}", assessment.verdict, assessment.reason),
                        )
                    })
            }
        };
        emit_authentication_refusal(diagnostics, &outcome);
        Ok(outcome)
    }

    /// Decide using a captured assessment after its streaming owners have been
    /// released. Capture/inference and authorization remain separate boundaries.
    fn authenticate_assessment(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        mut a: Assessment,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        self.qualify_rgb_pad_evidence(&mut a);
        let outcome =
            self.authenticate_qualified_assessment(enr, purpose, service, a, diagnostics)?;
        emit_authentication_refusal(diagnostics, &outcome);
        Ok(outcome)
    }

    fn authenticate_qualified_assessment(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        a: Assessment,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        // Save route/evidence metadata only, before the decision consumes the
        // embeddings. Do not move PAD ahead of authority, identity or existing
        // terminal diagnostics (ADR-0019/0020, amendment 2026-11-17).
        let has_rgb = a.embedding.is_some();
        let has_ir = a.ir_embedding.is_some();
        let (rgb_pad, ir_pad) = (a.rgb_pad, a.ir_pad);
        let outcome =
            self.authenticate_qualified_assessment_inner(enr, purpose, service, a, diagnostics)?;
        if outcome.granted || !presence_retryable(&outcome) {
            return Ok(outcome);
        }
        // Mirror the inner method's RGB pad_policy_refusal and dark IrOnly
        // sites. Grouped pre-identity admission deliberately uses detections
        // instead of embeddings and also normalizes raw nonfinite scores.
        let requirements = match (has_rgb, has_ir, self.ir_available) {
            (true, _, true) => PadRequirements::RgbAndIr,
            (true, _, false) => PadRequirements::RgbOnly,
            (false, true, _) => PadRequirements::IrOnly,
            // No new model-availability preflight on a missing-face sample.
            (false, false, _) => return Ok(outcome),
        };
        Ok(required_pad_execution_refusal(requirements, rgb_pad, ir_pad).unwrap_or(outcome))
    }

    fn attempt_boundary_refusal(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        a: &Assessment,
    ) -> Option<Outcome> {
        // The serialized grant-decision boundary (ADR-0024 §4.2): a pinned
        // secondary attempt must still find BOTH stores in their pinned
        // state at the moment of the decision. A readable-but-drifted state
        // invalidates the whole attempt before any arm can grant - including
        // a legacy primary rewrite that never touched the secondary
        // generation. Automatic primary attempts retain their loaded-byte digest.
        if let Some(scope) = &self.primary_attempt {
            if let Some(refusal) = scope.boundary_refusal(&mut *self.request_key()) {
                return Some(refusal);
            }
        }
        if let Some(context) = &self.secondary_attempt {
            let decision = context.boundary_check_now_with(&mut *self.request_key());
            match decision {
                Ok(irlume_core::multi_camera::commit::GrantDecision::Grant) => {}
                Ok(irlume_core::multi_camera::commit::GrantDecision::Refuse(clause)) => {
                    // The pinned enrollment drifted under the attempt: the
                    // kind stays OtherDeny, the cause is setup.
                    return Some(Outcome::deny_because(
                        OutcomeKind::OtherDeny,
                        OutcomeCause::SetupUnavailable,
                        format!("secondary grant refused at the boundary: {clause}"),
                    ));
                }
                Err(error) => {
                    return Some(Outcome::deny(
                        OutcomeKind::SetupUnavailable,
                        format!("secondary grant boundary unreadable: {error}"),
                    ));
                }
            }
        }
        // A routed split decides only under its late machine authority, with
        // both original sides and IR, its account scope, its own complete
        // binding and evidence from its split capture (plan C6, D10;
        // ADR-0032 case 15). The arms below keep its sequential posture.
        self.split_grant_refusal(enr, a)
    }

    fn authenticate_qualified_assessment_inner(
        &mut self,
        enr: &irlume_core::storage::Enrollment,
        _purpose: AuthenticationPurpose,
        _service: Option<&str>,
        a: Assessment,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<Outcome> {
        if let Some(refusal) = self.attempt_boundary_refusal(enr, &a) {
            return Ok(refusal);
        }
        // An unreadable frame is reported as unreadable before anything derived
        // from it is consulted. Uncertain is the only verdict this promotes; a
        // Spoof still reaches its own branch below with its own reason.
        //
        // ONE Uncertain shape falls through (#284): no RGB face while an IR
        // face exists. The cross-spectrum gate reports Uncertain there because
        // it needs both spectra, but that situation is exactly the dark
        // IR-only path's entry condition, and #238's blanket early return made
        // Windows-Hello-style dark login unreachable in the condition it was
        // written for. Falling through loses no gating: the RGB branch is
        // skipped (no embedding), and the dark branch derives its own verdict
        // via evaluate_ir_only, which shares the exposure refusal, so an
        // unreadable IR frame in the dark is still refused there — with the
        // dark path's own retryability kinds.
        if uncertain_short_circuits(a.verdict, a.embedding.is_some(), a.ir_embedding.is_some()) {
            return Ok(Outcome::deny(
                liveness_deny_kind(a.verdict, a.deny_cause),
                format!("liveness {:?}: {}", a.verdict, a.reason),
            ));
        }

        // Primary path: a visible-light (RGB) face -> full cross-spectrum gate +
        // RGB recognition across all profiles' scans.
        if let Some(probe) = a.embedding {
            if a.verdict != Verdict::Live {
                return Ok(Outcome::deny(
                    liveness_deny_kind(a.verdict, a.deny_cause),
                    format!("liveness {:?}: {}", a.verdict, a.reason),
                ));
            }
            let requirements = if self.ir_available {
                PadRequirements::RgbAndIr
            } else {
                PadRequirements::RgbOnly
            };
            if let Some(refusal) = pad_policy_refusal(requirements, a.rgb_pad, a.ir_pad) {
                return Ok(refusal);
            }
            // Per-user floor on the IR center/edge brightness ratio
            // (anti-screen/photo, calibrated to how this user's face reads under
            // the emitter): the live frame must clear the enrolled floor. Ratio
            // only: a per-user IR *brightness* floor was removed because IR face
            // brightness is ambient-dependent (emitter-only ~40 in the dark vs ~140
            // lit) and a lit-enrollment floor false-rejected genuine dim/night
            // logins as "screen/photo". The global gate above (`evaluate`) already
            // enforces an ambient-tolerant IR brightness floor. Only meaningful
            // when IR was actually captured (skip on RGB-only).
            if let Some(ratio_floor) = enr
                .ir_center_edge_ratio_floor()
                .filter(|_| self.ir_available)
            {
                irlume_common::dlog!(
                    "gate(per-user IR center/edge floor): live {:.2} vs floor {:.2}",
                    a.ir_center_edge_ratio,
                    ratio_floor
                );
                if a.ir_center_edge_ratio < ratio_floor {
                    return Ok(Outcome::deny(
                        OutcomeKind::Spoof,
                        format!(
                            "IR center/edge {:.2} below your calibrated floor {:.2}; the face region is flatter than your enrolled face (screen/photo)",
                            a.ir_center_edge_ratio, ratio_floor
                        ),
                    ));
                }
            }
            // The decisions are identity_arms' pure functions (the tests' decision
            // fingerprint runs the same code); this block
            // traces them in the order they are reached.
            let verdict = identity_arms::lit_verdict(
                &self.decision_context(),
                enr,
                &identity_arms::LitProbe {
                    rgb: &probe,
                    ir: a.ir_embedding.as_deref(),
                    rgb_brightness: a.signals.rgb_face_brightness,
                    ir_brightness: a.ir_brightness,
                    sequential: a.sequential_posture(),
                },
            );
            let selected = verdict.grant();
            let (score, thr, who) = (verdict.rgb.score, verdict.rgb.threshold, &verdict.rgb.who);
            irlume_common::dlog!(
                "match(rgb): best {score:.3} vs thr {thr:.3} ({} scans, best profile '{who}')",
                verdict.rgb.templates
            );
            emit_trace_match(
                diagnostics,
                irlume_common::diagnostics::TraceMetric::MatchCosine,
                score,
                thr,
                score >= thr,
            );
            if let Some(identity_arms::LitGrant::Rgb { score, who }) = selected {
                return Ok(Outcome::grant(score, format!("match: {who} (rgb)")));
            }
            if verdict.rgb.deferred {
                irlume_common::dlog!(
                    "match(rgb): {score:.3} >= thr {thr:.3} DEFERRED (sequential-schedule pair; \
                     IR-identity arms only, ADR-0014)"
                );
            }
            // Stage-2 brightness-weighted fusion adds an acceptance arm after the
            // RGB-primary path did not grant. Its fixed sigmoid scores are not
            // established as calibrated probabilities for the current pipeline;
            // see irlume_core::fusion for provenance and full-rule FMR limits.
            // The liveness/PAD gates and per-user IR ratio floor passed above.
            // SEQUENTIAL-SCHEDULE PAIRS DO NOT FUSE (ADR-0014): the fusion
            // floor only requires IR to clear FUSION_MIN_PER_MODALITY_PROB
            // (~0.35 Platt-equivalent cosine) — a presence bar, not an
            // identity bar — and a strong RGB score alone can carry the
            // fused grant. On a temporally split capture that reopens the
            // swap window; such pairs grant only through the IR-fallback and
            // centroid arms below, which carry identity thresholds.
            // IR score-space compatibility is checked by the verdict's matcher. That
            // compatibility does not establish probability calibration for these
            // legacy sigmoid coefficients, including with a third-party recognizer.
            if let Some(ir) = &verdict.ir {
                let m = &ir.matched;
                let ir_score = m.best;
                // (a) brightness-weighted score fusion, (b) pure IR
                // fallback, (c) calibrated centroid (ADR-0004).
                let arms = &ir.arms;
                let f = arms.fusion;
                irlume_common::dlog!("match(fusion): p={:.3} grant={} (rgb {score:.3} bright {:.0} / ir {ir_score:.3} bright {:.0})",
                        f.prob, f.grant, a.signals.rgb_face_brightness, a.ir_brightness);
                emit_trace_match(
                    diagnostics,
                    irlume_common::diagnostics::TraceMetric::FusionProbability,
                    f.prob,
                    irlume_core::fusion::FUSION_PROB_THRESHOLD,
                    f.grant,
                );
                if let Some(identity_arms::LitGrant::Fusion {
                    score: grant_score,
                    who,
                }) = selected
                {
                    return Ok(Outcome::grant(
                        grant_score,
                        format!(
                            "match: {who} (rgb+ir fusion p={:.2}; rgb {score:.2}/ir {ir_score:.2})",
                            f.prob
                        ),
                    ));
                }
                if ir.fusion_deferred {
                    irlume_common::dlog!(
                        "fusion p={:.3} DEFERRED (sequential-schedule pair: the fusion \
                             IR floor is a presence bar, not an identity bar; ADR-0014)",
                        f.prob
                    );
                }
                let ir_thr = arms.fallback_threshold;
                irlume_common::dlog!(
                    "match(ir-fallback): {ir_score:.3} vs thr {ir_thr:.3} (adapter={})",
                    self.ir_adapter.is_some()
                );
                emit_trace_match(
                    diagnostics,
                    irlume_common::diagnostics::TraceMetric::MatchCosine,
                    ir_score,
                    ir_thr,
                    ir_score >= ir_thr,
                );
                if let Some(identity_arms::LitGrant::Fallback {
                    score: grant_score,
                    who,
                }) = selected
                {
                    return Ok(Outcome::grant(
                        grant_score,
                        format!("match: {who} (ir-fallback, dim light; rgb {score:.2}<{thr:.2})"),
                    ));
                }
                if let (Some((cs, _)), Some(cthr)) = (&m.centroid, arms.centroid_threshold) {
                    irlume_common::dlog!("match(ir-centroid): {cs:.3} vs thr {cthr:.3}");
                    emit_trace_match(
                        diagnostics,
                        irlume_common::diagnostics::TraceMetric::MatchCosine,
                        *cs,
                        cthr,
                        *cs >= cthr,
                    );
                    if let Some(identity_arms::LitGrant::Centroid {
                        score: grant_score,
                        who,
                    }) = selected
                    {
                        return Ok(
                    Outcome::grant(grant_score,
                                format!("match: {who} (calibrated centroid, dim light; rgb {score:.2}<{thr:.2})")));
                    }
                }
            }
            // The reason keeps the exact score: it reaches only the session's
            // own TUI/CLI (coaching a genuine false reject); the daemon redacts
            // measurements before this line touches the journal (anti-oracle).
            return Ok(Outcome::deny_live(
                OutcomeKind::BelowThreshold,
                score,
                if verdict.rgb.deferred {
                    format!(
                        "rgb {score:.2} matched but the sequentially captured pair \
                         requires an IR-verified match; fusion+ir missed"
                    )
                } else {
                    format!("below threshold (rgb {score:.2}, fusion+ir-fallback miss)")
                },
            ));
        }

        // Dark path: no RGB face, but an IR face -> IR-only liveness + IR
        // recognition (Windows-Hello-style dark operation) across all profiles.
        if let Some(probe) = a.ir_embedding {
            // SecureDark scene gate (ADR-0016): the dark path requires the
            // scene to actually BE dark. In a conclusively lit room the
            // absence of an RGB face is suspicious (an 850nm-reflective /
            // visibly-dark presentation routes itself here on purpose), so
            // the IR-only path refuses and the capture retries — a genuine
            // user walking up gets found by RGB, an artifact gets the
            // password. Uncertain, not Spoof: this is routing, not a
            // verdict.
            if scene_conclusively_lit(a.rgb_frame_mean) {
                irlume_common::dlog!(
                    "securedark: refusing IR-only path in a lit scene (rgb mean {:.0} >= {})",
                    a.rgb_frame_mean,
                    irlume_camera::CONCLUSIVE_SCENE_BRIGHTNESS
                );
                return Ok(Outcome::deny(
                    OutcomeKind::Uncertain,
                    "the room is lit but no face is visible to the RGB camera; \
                     dark (IR-only) authentication requires a dark room — add \
                     light so the RGB camera can see you, or use your password",
                ));
            }
            let m = self.ir_match(enr, &probe);
            if m.n_templates == 0 {
                let reason = if enr.ir_scans().is_empty() {
                    "dark, but no IR scans enrolled; re-enroll to enable dark unlock"
                } else {
                    "dark, but no enrolled IR scans are compatible with the current \
                     pipeline (unknown or changed IR space, recognizer or dimension); \
                     add fresh scans to your profile to restore dark unlock"
                };
                // No identity was compared: the enrollment cannot serve a
                // dark attempt. The kind stays OtherDeny for the retry
                // accounting; the cause says setup (ADR-0030 §5).
                return Ok(Outcome::deny_because(
                    OutcomeKind::OtherDeny,
                    OutcomeCause::SetupUnavailable,
                    reason,
                ));
            }
            let (verdict, cues, reason) = self.gate.evaluate_ir_only(&a.signals);
            diagnostics.emit_trace(irlume_liveness::diagnostic_trace_decision(
                verdict, &a.signals,
            ));
            irlume_common::dlog!("liveness(ir-only/dark): {verdict:?} ({reason}); ir_bright={:.0} ir_center_edge_ratio={:.2} glint={} ambient={:.0} ir_pad_p_fake={:?} rgb_frame_mean={:.0}",
                a.signals.ir_face_brightness, a.signals.ir_center_edge_ratio,
                a.signals
                    .ir_eye_glint
                    .map(|g| format!("{g:.2}"))
                    .unwrap_or_else(|| "n/a".into()),
                a.signals.ir_ambient,
                a.shipped_ir_fake,
                a.rgb_frame_mean);
            if verdict != Verdict::Live {
                // Dark-path kinds: Uncertain retries under grace, any Spoof
                // does not (the retryable RGB-yes/IR-no transient cannot occur
                // here: this path only runs when RGB saw no face).
                //
                // Routed through the shared classifier rather than mapped
                // inline. `exposure_refusal` is deliberately shared by BOTH
                // evaluators, so the unmeasurable-format refusal arrives here
                // as Uncertain too, and an inline map would leave it in the
                // retryable class on exactly the camera this gate exists for:
                // six full captures reaching the identical answer, every dark
                // login, forever. The classifier holds the typed-cause rule
                // (#358 review).
                //
                // `reason` here is the raw liveness string; the "dark liveness"
                // prefix is applied in the `format!` below, after this call.
                // Classification reads the typed cause the same evaluator
                // produced, not the decorated reason.
                let kind = liveness_deny_kind(verdict, cues.deny_cause);
                return Ok(Outcome::deny(
                    kind,
                    format!("dark liveness {verdict:?}: {reason}"),
                ));
            }
            if let Some(refusal) = pad_policy_refusal(PadRequirements::IrOnly, a.rgb_pad, a.ir_pad)
            {
                return Ok(refusal);
            }
            // Per-user calibrated center/edge floor, same as the RGB primary path.
            // `evaluate_ir_only` uses the lenient global MIN_CENTER_EDGE_RATIO; the
            // per-user floor is stricter and ambient-independent, so a curved
            // warm spoof that sits between the global ratio and this user's
            // enrolled falloff is caught in lit conditions but must not slip
            // through in the dark. Apply it here too before the IR match.
            if let Some(ratio_floor) = enr
                .ir_center_edge_ratio_floor()
                .filter(|_| self.ir_available)
            {
                irlume_common::dlog!(
                    "gate(per-user IR center/edge floor, dark): live {:.2} vs floor {:.2}",
                    a.ir_center_edge_ratio,
                    ratio_floor
                );
                if a.ir_center_edge_ratio < ratio_floor {
                    return Ok(Outcome::deny(
                        OutcomeKind::Spoof,
                        format!(
                            "IR center/edge {:.2} below your calibrated floor {:.2}; the face region is flatter than your enrolled face (screen/photo)",
                            a.ir_center_edge_ratio, ratio_floor
                        ),
                    ));
                }
            }
            // Shipped IR PAD cue (ADR-0013): the dark path's own consult of
            // the same lit-frame score computed in assess_full. Same
            // deny-only contract, same threshold.
            if pad_downgrades(verdict, a.shipped_ir_fake, IR_PAD_THRESHOLD) {
                let pf = a.shipped_ir_fake.unwrap_or(1.0);
                irlume_common::dlog!(
                    "pad-ir: dark path p_fake {pf:.3} >= {IR_PAD_THRESHOLD:.2}; denying"
                );
                return Ok(Outcome::deny(
                    OutcomeKind::Spoof,
                    "dark liveness: IR PAD cue flags a spoof; use your password",
                ));
            }
            // SecureDark's stricter raw base and adapter base are shared with
            // explicit IR evidence; gates and scene routing remain independent.
            let verdict =
                identity_arms::dark_verdict(&m, enr.profiles.len(), self.ir_adapter.is_some());
            let ir_thr = verdict.thresholds.best;
            let score = m.best;
            irlume_common::dlog!(
                "match(ir/dark): best {score:.3} vs thr {ir_thr:.3} ({} scans, adapter={}, calib_centroid={:?})",
                m.n_templates,
                self.ir_adapter.is_some(),
                m.centroid.as_ref().map(|(s, _)| *s)
            );
            emit_trace_match(
                diagnostics,
                irlume_common::diagnostics::TraceMetric::MatchCosine,
                score,
                ir_thr,
                verdict.best,
            );
            // Grant on best-of-N at the scaled threshold, or on the
            // calibrated centroid at the base threshold (no best-of-N FAR
            // inflation; the prototype-validated mean-template protocol).
            if let Some(identity_arms::DarkGrant::Best { score, who }) = verdict.grant {
                return Ok(Outcome::grant(score, format!("match: {who} (ir/dark)")));
            }
            if let Some((cs, _)) = &m.centroid {
                let cthr = verdict.thresholds.centroid;
                irlume_common::dlog!("match(ir/dark centroid): {cs:.3} vs thr {cthr:.3}");
                emit_trace_match(
                    diagnostics,
                    irlume_common::diagnostics::TraceMetric::MatchCosine,
                    *cs,
                    cthr,
                    verdict.centroid,
                );
                if let Some(identity_arms::DarkGrant::Centroid { score, who }) = verdict.grant {
                    return Ok(Outcome::grant(
                        score,
                        format!("match: {who} (ir/dark, calibrated centroid)"),
                    ));
                }
            }
            return Ok(Outcome::deny_live(
                OutcomeKind::BelowThreshold,
                score,
                "below threshold (ir)",
            ));
        }

        Ok(Outcome::deny(
            OutcomeKind::NoFace,
            format!("no face: {}", a.reason),
        ))
    }

    /// 1:N identify ("who is this?"): one live capture, matched against every
    /// enrolled user's RGB profiles (no claimed identity).
    ///
    /// Liveness-gated like auth; reports the best above-threshold (user,
    /// profile, score). RGB primary path only: a diagnostic, not a dark-mode
    /// unlock. The full cross-user search is an admin/testing capability; the
    /// daemon restricts a non-root caller to [`Self::identify_within`] so the
    /// returned score can't become a hill-climbing oracle against other
    /// users' templates.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn identify(&mut self) -> irlume_common::Result<IdentifyOutcome> {
        self.identify_impl(None, &())
    }

    /// [`Self::identify`] reporting its capture stages to `diagnostics`.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn identify_with_diagnostics(
        &mut self,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<IdentifyOutcome> {
        self.identify_impl(None, diagnostics)
    }

    /// Identify scoped to a single enrolled user ("is this `user`?"). Same
    /// liveness gate and RGB match as [`Self::identify`], but the search set is
    /// just this one account: what a non-root peer is allowed to ask about itself.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn identify_within(&mut self, user: &str) -> irlume_common::Result<IdentifyOutcome> {
        self.identify_impl(Some(user), &())
    }

    /// [`Self::identify_within`] reporting its capture stages to
    /// `diagnostics`.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn identify_within_with_diagnostics(
        &mut self,
        user: &str,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<IdentifyOutcome> {
        self.identify_impl(Some(user), diagnostics)
    }

    fn identify_impl(
        &mut self,
        restrict: Option<&str>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<IdentifyOutcome> {
        if irlume_core::policy::method().face_disabled() {
            return Ok(IdentifyOutcome {
                user: None,
                profile: None,
                score: 0.0,
                live: false,
                reason: "face disabled (fingerprint mode)".into(),
                cause: Some(OutcomeCause::MethodNotAvailable),
            });
        }
        if self.lid_state == LidState::Closed && self.standing_camera_is_built_in() {
            return Ok(IdentifyOutcome {
                user: None,
                profile: None,
                score: 0.0,
                live: false,
                reason: account_selection::CLOSED_LID_REFUSAL.into(),
                cause: Some(OutcomeCause::LidClosed),
            });
        }
        let (a, preloaded_single) = {
            let mut request = self.prepare_camera_request()?;
            let preloaded_single = match restrict {
                Some(u) => Some(
                    request
                        .enrollment_store
                        .load(u)
                        .map_err(enrollment_unreadable)?,
                ),
                None => None,
            };
            let live_binding = request.current_binding();
            let registration = preloaded_single
                .as_ref()
                .and_then(|opt| opt.as_ref())
                .and_then(|enr| calibrated_registration_for_live_pair(enr, &live_binding))
                .cloned();
            let assessment = request
                .with_active_registration(registration, |req| req.assess_prepared(diagnostics))?;
            (assessment, preloaded_single)
        };
        let Some(probe) = a.embedding else {
            return Ok(IdentifyOutcome {
                user: None,
                profile: None,
                score: 0.0,
                live: false,
                reason: format!("no RGB face: {}", a.reason),
                cause: Some(OutcomeCause::NoFace),
            });
        };
        if a.verdict != Verdict::Live {
            // The authentication classifier's distinction: an exposure the
            // format cannot measure is a runtime limitation, not the
            // subject failing liveness.
            let cause = match liveness_deny_kind(a.verdict, a.deny_cause) {
                OutcomeKind::RuntimeUnavailable => OutcomeCause::Other,
                _ => OutcomeCause::LivenessRefused,
            };
            return Ok(IdentifyOutcome {
                user: None,
                profile: None,
                score: 0.0,
                live: false,
                reason: format!("liveness {:?}: {}", a.verdict, a.reason),
                cause: Some(cause),
            });
        }
        let mut best: Option<(f32, String, String)> = None; // (score, user, profile)
                                                            // Whether any template was compared at all: a refusal with none is
                                                            // a setup failure, not a recognition one (ADR-0030 §5).
        let mut compared = false;
        let candidates: Vec<String> = match restrict {
            Some(u) => vec![u.to_string()],
            None => self.enrollment_store.list_users(),
        };
        let mut preloaded_single = preloaded_single;
        for user in candidates {
            // An unreadable enrollment is a setup failure here as on the
            // authentication path. Reuse the preloaded single-user enrollment
            // when `restrict` was set (ADR-0025 single template-key load).
            let Some(enr) = (if let Some(loaded) = preloaded_single.take() {
                loaded
            } else {
                self.enrollment_store
                    .load(&user)
                    .map_err(enrollment_unreadable)?
            }) else {
                continue;
            };
            let scans = enr.rgb_scans_in(&self.embed_space);
            if scans.is_empty() {
                continue;
            }
            compared = true;
            let thr = self.rgb_grant_threshold(scans.len());
            let (score, who) = scans
                .iter()
                .map(|(prof, _scan, t)| (align::cosine(&probe, t), *prof))
                .fold(
                    (f32::NEG_INFINITY, ""),
                    |acc, x| if x.0 > acc.0 { x } else { acc },
                );
            if score >= thr && best.as_ref().is_none_or(|b| score > b.0) {
                best = Some((score, user.clone(), who.to_string()));
            }
        }
        match best {
            Some((score, user, profile)) => Ok(IdentifyOutcome {
                user: Some(user),
                profile: Some(profile),
                score,
                live: true,
                reason: "match".into(),
                cause: None,
            }),
            None if compared => Ok(IdentifyOutcome {
                user: None,
                profile: None,
                score: 0.0,
                live: true,
                reason: "live face, but no enrolled match".into(),
                cause: Some(OutcomeCause::BelowThreshold),
            }),
            None => Ok(IdentifyOutcome {
                user: None,
                profile: None,
                score: 0.0,
                live: true,
                reason: "live face, but no enrollment this recognizer can compare".into(),
                cause: Some(OutcomeCause::SetupUnavailable),
            }),
        }
    }

    /// IR liveness self-test: capture and run the algorithmic PAD gate, reporting
    /// the verdict plus the cues behind it. Backs the TUI Calibrate screen and
    /// `Request::SelfTest { Liveness }`.
    ///
    /// A top-level self-test follows the saved camera selection as camera
    /// diagnostics do (ADR-0032, split liveness self-test amendment): with a
    /// split pair selected and no ordinary environment override, the
    /// non-granting split assessment runs under one split Diagnostics
    /// operation over both original sides, RGB then IR; otherwise the standing
    /// pair is assessed as before. Inside an already prepared request the
    /// request's own rules decide, so a pending pin or routed split keeps the
    /// closed refusal before any lease. Neither path loads an enrollment,
    /// matches an account, grants or releases anything.
    ///
    /// # Errors
    /// Refuses a selected split pair that is not connected or cannot be
    /// verified, IR that is forced off for a split pair, and every error of
    /// the assessment itself.
    pub fn liveness_selftest(&mut self) -> irlume_common::Result<(bool, String)> {
        // Nested in a prepared request: that request decides, with no lease.
        let target = if self.camera_selection.is_some() {
            camera_diagnostics::Target::Standing
        } else {
            camera_diagnostics::target()
        };
        let a = match target {
            camera_diagnostics::Target::Standing => self.assess()?,
            camera_diagnostics::Target::Split(pair) => self.assess_selected_split(&pair)?,
            camera_diagnostics::Target::NotConnected(reason) => {
                return Err(camera_diagnostics::unresolved_split(reason.as_ref()))
            }
            camera_diagnostics::Target::Unverified => {
                return Err(irlume_common::Error::Policy(
                    "the split camera selection cannot be verified".into(),
                ))
            }
        };
        let s = &a.signals;
        let live = a.verdict == Verdict::Live;
        let detail = if live {
            format!(
                "Live: RGB face {}, IR face {} · IR brightness {:.0}, center/edge {:.2}, glint {}",
                if s.rgb_face.is_some() { "✓" } else { "✗" },
                if s.ir_face.is_some() { "✓" } else { "✗" },
                a.ir_brightness,
                a.ir_center_edge_ratio,
                s.ir_eye_glint
                    .map(|g| format!("{g:.0}"))
                    .unwrap_or_else(|| "n/a".into()),
            )
        } else {
            format!("{:?}: {}", a.verdict, a.reason)
        };
        Ok((live, detail))
    }

    /// The non-granting split assessment on the saved selected split pair:
    /// one split Diagnostics operation over both original sides, with this
    /// Engine's endpoints on those sides only for the call and restored on
    /// return or unwind. IR forced off refuses before any lease.
    fn assess_selected_split(
        &mut self,
        pair: &irlume_camera::SplitPair,
    ) -> irlume_common::Result<Assessment> {
        if irlume_camera::ir_forced_off() {
            return Err(irlume_common::Error::Hardware(
                "split camera diagnostics need both sides and IR is forced off".into(),
            ));
        }
        let operation = irlume_camera::lease::acquire_split_camera_operation(
            &pair.lease_request(),
            irlume_camera::lease::CameraOperationKind::Diagnostics,
            std::time::Duration::from_secs(2),
        )
        .map_err(lease_unavailable)?;
        let endpoints = SplitSelfTestEndpoints::enter(self, &pair.rgb.path, &pair.ir.path);
        endpoints.engine.assess_split_in_operation(&operation, &())
    }

    /// Alignment-determinism self-test: embed the same aligned chip twice; the
    /// cosine MUST be ~1.0. Catches the AuraFace alignment/normalization trap
    /// (the "identical images score 0.6" failure). `Request::SelfTest { AlignmentIdentity }`.
    ///
    /// It tests the models, not a camera: any detected face frame serves, so
    /// it reads one frame from the standing RGB device whatever the camera
    /// selection, through that device's own single-endpoint lease. It grants
    /// nothing and never opens a split pair's other side (ADR-0032,
    /// selection-aware diagnostics amendment).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn alignment_selftest(&mut self) -> irlume_common::Result<(bool, String)> {
        let rgb = irlume_camera::capture_rgb_denoised_with_progress(
            &self.rgb_dev,
            &self.capture_progress(),
        )?;
        let view = align::RgbView {
            data: &rgb.data,
            width: rgb.width,
            height: rgb.height,
        };
        let faces = self.det.detect(&view)?;
        let Some(f) = top_detection(&faces) else {
            return Ok((
                false,
                "no RGB face detected; face the camera and retry".into(),
            ));
        };
        let chip = align::align_to_arcface(&view, &f.landmarks)?;
        let emb_first = self.emb.embed(&chip)?;
        let emb_second = self.emb.embed(&chip)?;
        let cos = align::cosine(&emb_first, &emb_second);
        Ok((
            cos > 0.999,
            format!("alignment determinism cosine {cos:.6} (want ≈ 1.000000)"),
        ))
    }

    /// Capture `want` LIVE, frontal scans (best-effort, with a retry budget).
    /// Each Live capture yields one [`CapturedScan`]. No enrolling from a
    /// photo; the liveness gate rejects spoofs. `pitch_neutral` centres the
    /// frontal gate on this user's camera (None on first enroll).
    fn capture_scans_observed(
        &mut self,
        target: EnrollmentScanTarget,
        pitch_neutral: Option<f32>,
        observed: &mut CaptureShape,
        force_rgb_only: bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<Vec<CapturedScan>> {
        let want = target.count;
        observer.check()?;
        // Fresh ViT PAD vote ring per enrollment, mirroring the
        // per-authentication reset: the 5-median vote must describe ONE
        // presentation (the enrollment), and a banner presented to enroll is
        // exactly the sustained presentation the vote exists to deny.
        self.vit_scores.clear();
        // Reuse negotiated camera handles when concurrency is selected, but
        // arm fresh streams per assessment so inference cannot leave stale
        // queues for the next scan. If opens fail, use per-capture fallback.
        // Asked to yield before the first frame: do not even open the device.
        // A queued enrolment that already knows an authentication is waiting has
        // no business claiming the camera for the moment it takes to notice.
        if self.should_stop() {
            return Err(irlume_common::Error::Preempted(
                "an authentication needed the camera; nothing was saved, please retry".into(),
            ));
        }
        let (rgb_dev, ir_dev) = (self.rgb_dev.clone(), self.ir_dev.clone());
        let use_ir = enrollment_ir_enabled(self.ir_available, force_rgb_only);
        let endpoints: Vec<&str> = if use_ir {
            vec![rgb_dev.as_str(), ir_dev.as_str()]
        } else {
            vec![rgb_dev.as_str()]
        };
        self.validate_camera_request()?;
        let operation = self
            .acquire_account_camera(
                &endpoints,
                irlume_camera::lease::CameraOperationKind::Enrollment,
                std::time::Duration::from_secs(2),
            )
            .map_err(lease_unavailable)?;
        self.validate_camera_request()?;
        let cams = if use_ir {
            match operation.open_pair(&rgb_dev, &ir_dev) {
                (Ok(r), Ok(i)) => Some((r, i)),
                _ => None,
            }
        } else {
            None
        };
        // Retain camera handles only for concurrent operation. Streaming
        // sessions are scoped to one assessment, including each enrollment scan.
        let mut capture_mode = if use_ir {
            cams.as_ref()
                .map_or_else(unavailable_capture_mode_selection, |(rgb, ir)| {
                    capture_mode_selection_with_diagnostics(rgb, ir, diagnostics)
                })
        } else {
            // Not an availability failure: this request chose RGB-only, and
            // the journal must not read it as the unmeasured default (#618).
            rgb_only_enrollment_capture_mode_selection()
        };
        emit_capture_context(&capture_mode, use_ir, diagnostics);
        if cams.is_none() && use_ir {
            diagnostics.emit_share_safe(
                irlume_common::diagnostics::ShareSafeEventKind::CaptureFallback {
                    reason: irlume_common::diagnostics::RuntimeViolationLabel::PairOpenFailure,
                },
            );
        }
        let sequential = capture_mode.is_sequential();
        let mode_source = capture_mode.source;
        if sequential {
            irlume_common::dlog!(
                "enroll: sequential capture mode (from {mode_source}); not holding \
                 both streams, capturing per-frame"
            );
        } else if let Some((rgb, ir)) = &cams {
            match self.capture_scan_loop(
                want,
                pitch_neutral,
                Some((rgb, ir)),
                EnrollmentCapturePolicy {
                    mode: &capture_mode,
                    use_ir,
                    diagnostics,
                    observer,
                    probe_first: target.probe_first,
                },
                &operation,
                observed,
                std::time::Instant::now(),
            ) {
                Ok(scans) => return Ok(scans),
                Err(CapturePathError::ConcurrentPair(error)) => {
                    self.vit_scores.clear();
                    demote_after_concurrent_capture_failure(&mut capture_mode);
                    irlume_common::dlog!("enroll: {error}; restarting RGB then IR");
                }
                Err(error) => return Err(error.into_inner()),
            }
        }
        // No held session. RELEASE THE DEVICES FIRST. The per-frame path below
        // re-opens both nodes itself, and `cams` still holds them: on a module
        // that permits a second open (both of ours do, measured) that is merely
        // wasteful, but a module that answers EBUSY turns it into enrolment
        // failing on its first capture and naming irlumed as the holder of its
        // own camera (#187). Dropping here also MOVES `cams`, so the fallback
        // below cannot reach the handles even by mistake.
        drop(cams);
        irlume_common::dlog!(
            "enroll: capturing per-frame (no held camera session; released the devices first)"
        );
        // The same snapshot as the held path: one enrollment, one policy. A
        // config flip mid-loop would otherwise change the one-shot capture
        // shape between scans, which on a starvation-prone camera turns some
        // scans into the failure the stored mode exists to avoid.
        self.capture_scan_loop(
            want,
            pitch_neutral,
            None,
            EnrollmentCapturePolicy {
                mode: &capture_mode,
                use_ir,
                diagnostics,
                observer,
                probe_first: target.probe_first,
            },
            &operation,
            observed,
            std::time::Instant::now(),
        )
        .map_err(CapturePathError::into_inner)
    }

    /// The wall-clock INACTIVITY budget for an enrollment capture:
    /// thirty seconds without an admitted scan. Must exceed a cold PAD
    /// vote window (five rounds at the slowest fleet pace plus fills,
    /// ~13s measured) because enrollment admission waits for the complete
    /// vote; stays finite for a stalling camera or a badly-positioned
    /// user, and each admission resets it.
    fn enrollment_capture_budget() -> std::time::Duration {
        std::time::Duration::from_secs(30)
    }

    /// The enrolment loop arms fresh paired streams per assessment when
    /// `cameras` is given, otherwise it uses the per-capture strategy.
    ///
    /// Split out from [`Self::capture_scans_observed`] so the per-frame path runs with
    /// the held cameras already dropped: the two capture strategies must never
    /// have the devices open at the same time (#187).
    #[allow(clippy::too_many_arguments)]
    fn capture_scan_loop(
        &mut self,
        want: usize,
        pitch_neutral: Option<f32>,
        cameras: Option<(&irlume_camera::RgbCamera, &irlume_camera::IrCamera)>,
        policy: EnrollmentCapturePolicy<'_>,
        operation: &irlume_camera::lease::CameraOperationSession,
        observed: &mut CaptureShape,
        mut last_progress: std::time::Instant,
    ) -> Result<Vec<CapturedScan>, CapturePathError> {
        let mut out = Vec::new();
        // Read once, before the loop: `cameras` is borrowed per iteration but
        // never taken, so this is the whole loop's answer (#389).
        let mut shape = CaptureShape {
            held_sessions: cameras.is_some(),
            ..CaptureShape::default()
        };
        // Budget (was ×4) absorbs the added frontality gate (a frame grabbed the
        // instant the user drifts off-angle is rejected, not saved) with enough
        // retries that a brief drift near the capture moment doesn't abort enroll.
        let mut attempts = EnrollmentAttemptBudget::new(EnrollmentScanTarget {
            count: want,
            probe_first: policy.probe_first,
        });
        while attempts.take_attempt() {
            if out.len() >= want {
                break;
            }
            // Wall-clock INACTIVITY budget: the attempt cap alone lets a
            // stalling pair (or a badly-positioned user) spin `want * 10`
            // full assessments - minutes on a sequential pair. The bound
            // must exceed a COLD PAD vote window, because enrollment
            // admission waits for the complete five-score decision: at the
            // measured slowest fleet round (~2.2s with fills) that is
            // ~11-13s before the FIRST scan can admit, so fifteen seconds
            // still killed a fully-Live cold probe (found live, twice).
            // Thirty seconds without an admitted scan covers the warm-up
            // with margin and stays finite; each admitted scan RESETS the
            // clock, because a capture making progress is not stalling.
            // Checked at the same safe boundary as cancellation, and a
            // partial result flows into the caller's existing
            // short-capture handling exactly like attempt-cap exhaustion.
            if std::time::Instant::now() >= last_progress + Self::enrollment_capture_budget() {
                irlume_common::dlog!(
                    "[enroll] capture budget elapsed with {} of {want} scans",
                    out.len()
                );
                break;
            }
            // The safe boundary: between whole captures, before the next one
            // opens. Nothing is written until the caller finishes, so returning
            // here leaves no partial profile behind and no device mid-stream.
            policy.observer.check().map_err(CapturePathError::Other)?;
            if self.should_stop() {
                return Err(CapturePathError::Other(irlume_common::Error::Preempted(
                    "an authentication needed the camera; nothing was saved, please retry".into(),
                )));
            }
            let a = operation
                .run(|| match cameras {
                    Some((rgb, ir)) => self.assess_with_fresh_pair(
                        rgb,
                        ir,
                        Some(policy.mode),
                        operation,
                        policy.diagnostics,
                        policy.observer,
                        Some(ir_washout_roi::FreshPairRoiBudget {
                            deadline: last_progress + Self::enrollment_capture_budget(),
                            observer: Some(policy.observer),
                            preempt_on_stop: true,
                        }),
                    ),
                    None if policy.use_ir => self.assess_full_observed(
                        None,
                        Some(policy.mode),
                        operation,
                        policy.diagnostics,
                        policy.observer,
                    ),
                    None => self
                        .assess_rgb_only_observed(policy.diagnostics, policy.observer)
                        .map_err(CapturePathError::from),
                })
                .map_err(|error| {
                    CapturePathError::Other(irlume_common::Error::Hardware(error.to_string()))
                })??;
            observe_attempt(
                &mut shape,
                a.embedding.as_ref(),
                a.ir_embedding.as_ref(),
                a.rgb_frame_mean,
            );
            // Authoritative capture gate: LIVE *and* squarely frontal. The guided
            // TUI only decides when to START the 3-2-1; this is what actually
            // decides whether the frame is kept, so a turned/tilted (but live)
            // face can't be saved as a bad template even if the user moved during
            // the countdown. Same bounds (and neutral) the enrollment guide uses.
            if let Some(mut scan) =
                self.enrollment_scan_observed(a, policy.use_ir, pitch_neutral, Some(&mut shape))?
            {
                let binding = self
                    .capture_binding_under_operation(operation)
                    .map_err(CapturePathError::Other)?;
                scan.capture_binding = Some(binding);
                out.push(scan);
                attempts.admitted();
                // Progress resets the inactivity clock: a capture that keeps
                // admitting scans is not stalling, however slow the pair.
                last_progress = std::time::Instant::now();
                policy
                    .observer
                    .progress(out.len(), want)
                    .map_err(CapturePathError::Other)?;
            }
        }
        observed.include(shape);
        Ok(out)
    }

    /// Admit one assessed enrollment sample, recording blur rejections into
    /// `shape` when provided. A request for one scan uses the same admission
    /// boundary as a multi-scan enrollment.
    fn enrollment_scan_observed(
        &mut self,
        mut a: Assessment,
        use_ir: bool,
        pitch_neutral: Option<f32>,
        shape: Option<&mut CaptureShape>,
    ) -> Result<Option<CapturedScan>, CapturePathError> {
        self.qualify_rgb_pad_evidence(&mut a);
        if a.verdict == Verdict::Live && frontal_signals(&a.signals, pitch_neutral) {
            let requirements = if use_ir {
                PadRequirements::RgbAndIr
            } else {
                PadRequirements::RgbOnly
            };
            if let Some(refusal) = pad_policy_refusal(requirements, a.rgb_pad, a.ir_pad) {
                if matches!(
                    refusal.kind,
                    OutcomeKind::Uncertain | OutcomeKind::RgbPadPending
                ) {
                    return Ok(None);
                }
                return Err(CapturePathError::Other(irlume_common::Error::Protocol(
                    refusal.reason,
                )));
            }
            if let Some(e) = a.embedding {
                if enroll_sharpness_rejected(a.rgb_sharpness, enroll_blur_gate_enabled()) {
                    if let Some(shape) = shape {
                        shape.blurry_rejections += 1;
                    }
                    irlume_common::dlog!(
                        "[enroll] rejected blurry scan: sharp={:.1} (min {:.1})",
                        a.rgb_sharpness.unwrap_or(0.0),
                        ENROLL_MIN_LAPLACIAN_VAR
                    );
                    return Ok(None);
                }
                return Ok(Some(CapturedScan {
                    rgb: e.to_vec(),
                    ir: a.ir_embedding,
                    center_edge_ratio: a.ir_center_edge_ratio,
                    brightness: a.ir_brightness,
                    pitch: a.signals.head_pitch_frac,
                    ambient_share: a.ir_ambient_share,
                    yaw: a.head_yaw_signed.filter(|v| v.is_finite()),
                    rgb_brightness: (a.rgb_frame_mean.is_finite()
                        && (0.0..=255.0).contains(&a.rgb_frame_mean))
                    .then_some(a.rgb_frame_mean),
                    paired_landmarks: a.paired_landmarks,
                    capture_binding: None,
                }));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    fn enrollment_scan(
        &mut self,
        a: Assessment,
        use_ir: bool,
        pitch_neutral: Option<f32>,
    ) -> Result<Option<CapturedScan>, CapturePathError> {
        self.enrollment_scan_observed(a, use_ir, pitch_neutral, None)
    }

    /// One solo RGB frame after the held sessions were released, to say whether
    /// concurrent streaming was starving this camera (#389).
    ///
    /// `None` when it did not run: either the observation does not have the
    /// shape worth spending a capture on, or the capture itself failed. A
    /// failed probe must never turn a failed enrolment into a different error,
    /// so every error path here answers `None` and the caller keeps the message
    /// it would have written anyway.
    ///
    /// Safe where the cross-spectrum self-heal is not. That recapture is
    /// forbidden while sessions are held, because reopening a node this process
    /// streams answers EBUSY on some modules (#187, #381). By the time this
    /// runs, `capture_scans` has returned and both sessions are dropped.
    ///
    /// Costs one RGB open, measured at 146ms to 173ms on the NexiGo, and only
    /// on a capture loop that has already failed.
    fn solo_rgb_starvation_probe(&mut self, shape: CaptureShape) -> Option<StarvationProbeResult> {
        // Only where the ambiguity exists: the held path, every attempt IR-only.
        concurrent_starvation_hint(shape)?;
        if shape.attempts == 0 {
            return None;
        }
        let held_mean = shape.rgb_mean_sum / shape.attempts as f32;
        self.validate_camera_request().ok()?;
        let operation = self
            .acquire_account_camera(
                &[self.rgb_dev.as_str()],
                irlume_camera::lease::CameraOperationKind::Diagnostics,
                std::time::Duration::from_secs(2),
            )
            .ok()?;
        let frame = operation
            .run(|| irlume_camera::capture_rgb(&self.rgb_dev))
            .ok()?
            .ok()?;
        let solo_mean = irlume_camera::frame_mean(&frame.data);
        let view = align::RgbView {
            data: &frame.data,
            width: frame.width,
            height: frame.height,
        };
        // A detector ERROR is not an observation that no face was there, and
        // collapsing the two would let a broken detector read as a refutation.
        // Nothing is confirmed without a detection that actually ran.
        let found = match self.det.detect(&view) {
            Ok(faces) => faces.iter().any(irlume_vision::detection_is_finite),
            Err(e) => {
                irlume_common::dlog!("enroll: solo RGB probe: detector failed ({e}); no verdict");
                return None;
            }
        };
        irlume_common::dlog!(
            "enroll: solo RGB probe after release: held mean {held_mean:.1}, solo mean \
             {solo_mean:.1}, face {found}"
        );
        Some(StarvationProbeResult {
            confirmed: solo_probe_confirms_starvation(held_mean, solo_mean, found),
            held_mean,
            solo_mean,
        })
    }

    /// The A/B/A check: after the solo probe confirms dimming, reopen the
    /// sessions and take one more concurrent capture to verify the camera is
    /// pinned rather than tracking a light that changed (#100).
    ///
    /// A/B (held vs solo) is wrong in the adversarial cell: a lamp turning on
    /// between the held and solo phases produces a bright solo frame that reads
    /// like recovered signal, and the camera is demoted for a room, not a fault.
    /// A/B/A adds a second held phase after the solo one: a healthy camera
    /// tracks the light (A' ≈ B, both bright), while a starved camera is pinned
    /// (A' ≈ A, both dim). This check answers true only when the camera is
    /// pinned.
    ///
    /// Cost: one session open+close, paid only when the solo probe has already
    /// confirmed. A failed open is not an error: the probe cannot be certain
    /// enough to act without the second held phase, so it retreats.
    fn aba_check_confirms(&mut self, held_mean: f32, solo_mean: f32) -> bool {
        let (rgb_dev, ir_dev) = (self.rgb_dev.clone(), self.ir_dev.clone());
        if !self.ir_available {
            return false;
        }
        if self.validate_camera_request().is_err() {
            return false;
        }
        let operation = match self.acquire_account_camera(
            &[rgb_dev.as_str(), ir_dev.as_str()],
            irlume_camera::lease::CameraOperationKind::Authentication,
            std::time::Duration::from_secs(2),
        ) {
            Ok(operation) => operation,
            Err(_) => return false,
        };
        let cams = match operation.open_pair(&rgb_dev, &ir_dev) {
            (Ok(r), Ok(i)) => (r, i),
            _ => return false,
        };
        let progress = self.capture_progress();
        let sessions = cams.0.session_with_progress(&progress).and_then(|rs| {
            cams.1
                .session_for_pair_with_progress(&progress)
                .map(|is| (rs, is))
        });
        let (mut rs, mut is) = match sessions {
            Ok(pair) => pair,
            Err(_) => return false,
        };
        // Establish the delivered-rate windows for the held pair before the
        // A/B/A capture, so the serial fill cannot starve one stream and skew
        // the concurrent mean it measures.
        if let Err(error) = irlume_camera::establish_pair_rate(&mut rs, &mut is) {
            irlume_common::dlog!(
                "enroll: A/B/A check could not establish delivered-rate evidence \
                 ({error}); the per-frame fill will retry"
            );
        }
        let (rgb, ir) = irlume_camera::capture_pair_with(
            &mut rs,
            &mut is,
            |session| {
                operation
                    .run(|| session.denoised())
                    .map_err(lease_unavailable)?
            },
            |session| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    operation
                        .run(|| session.capture_with_stats())
                        .map_err(lease_unavailable)?
                }))
                .unwrap_or_else(|_| {
                    Err(irlume_common::Error::Hardware(
                        "IR capture thread panicked".into(),
                    ))
                })
            },
        );
        let (Ok(rgb), Ok(_)) = (&rgb, &ir) else {
            return false;
        };
        let concurrent_mean = irlume_camera::frame_mean(&rgb.data);
        irlume_common::dlog!(
            "enroll: A/B/A check: held mean {held_mean:.1}, solo mean {solo_mean:.1}, \
             reopened held mean {concurrent_mean:.1}"
        );
        // The reopened held frame must still be pinned to the original held
        // mean, not tracking the solo mean. Same rule the probe uses.
        concurrent_mean < solo_mean * irlume_camera::CONCURRENT_SIGNAL_FLOOR
    }

    /// Stop asking this exact live context to capture concurrently for the rest
    /// of this daemon process once enrollment's solo probe and A/B/A check both
    /// confirm signal loss (#100).
    ///
    /// This must remain process-local. Authentication traffic is not the
    /// controlled qualification experiment and cannot rewrite durable v2
    /// authority; `camera-tune` is the only path that may do that.
    fn maybe_switch_capture_mode_from_enrolment(
        &mut self,
        consecutive_ir_only: usize,
        held_mean: f32,
        solo_mean: f32,
    ) {
        if consecutive_ir_only < SELF_HEAL_SWITCH_AFTER as usize {
            return;
        }
        let selection = self.capture_mode_selection_for_request();
        if selection.is_sequential() || selection.source == ENV_CAPTURE_MODE_SOURCE {
            return;
        }
        let Some(context_key) = selection.runtime_key.as_deref() else {
            return;
        };
        if !self.aba_check_confirms(held_mean, solo_mean) {
            return;
        }
        trip_runtime_capture_health(context_key, RuntimeDegradation::ConfirmedSignalLoss);
    }

    fn capture_mode_selection_for_request(&self) -> CaptureModeSelection {
        if self.validate_camera_request().is_err() {
            return unavailable_capture_mode_selection();
        }
        let operation = match self.acquire_account_camera(
            &[&self.rgb_dev, &self.ir_dev],
            irlume_camera::lease::CameraOperationKind::Diagnostics,
            std::time::Duration::from_secs(2),
        ) {
            Ok(operation) => operation,
            Err(_) => return unavailable_capture_mode_selection(),
        };
        let selected = match (
            operation.open_rgb(&self.rgb_dev),
            operation.open_ir(&self.ir_dev),
        ) {
            (Ok(rgb), Ok(ir)) => capture_mode_selection(&rgb, &ir),
            _ => return unavailable_capture_mode_selection(),
        };
        if operation.lease().validate().is_err() {
            return unavailable_capture_mode_selection();
        }
        selected
    }

    /// Enroll `want` scans (capped at MAX_SCANS_PER_PROFILE). If the captured
    /// face already owns a profile, the scans are merged into it (a face can
    /// never own two profiles, so that is always what the user meant, and it
    /// is the 0.2.0 upgrade remedy, fresh scans reviving dark/dim login after
    /// an embedding-space change). A novel face gets a NEW profile; that errors
    /// if the account is already at MAX_PROFILES.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn enroll_profile(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
    ) -> irlume_common::Result<EnrollOutcome> {
        self.enroll_profile_with_capture_policy(user, profile_name, want, |_| true, &(), false)
    }

    /// Run a user-present IR readiness check only after the enrollment's
    /// storage-only refusal gates pass, then keep its answer for every capture
    /// in this request. The closure receives the engine's detector: the
    /// preflight measures the detected FACE's region, not the whole frame
    /// (#613), and detection needs the loaded model.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn enroll_profile_with_ir_preflight(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
    ) -> irlume_common::Result<EnrollOutcome> {
        self.enroll_profile_with_capture_policy(user, profile_name, want, ir_preflight, &(), false)
    }

    /// [`Self::enroll_profile_with_ir_preflight`] while publishing bounded,
    /// structurally share-safe capture decisions to the caller-owned scope.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn enroll_profile_with_ir_preflight_and_diagnostics(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<EnrollOutcome> {
        self.enroll_profile_with_capture_policy(
            user,
            profile_name,
            want,
            ir_preflight,
            diagnostics,
            false,
        )
    }

    /// Replace all profiles and the camera binding after a complete enrollment
    /// capture. The existing template key and recovery setup are retained.
    ///
    /// # Errors
    /// Returns capture, validation, or storage errors. Capture failure preserves
    /// the saved enrollment. A storage error after publication explicitly reports
    /// that the replacement is visible but its durability is uncertain.
    pub fn replace_enrollment_with_ir_preflight_and_diagnostics(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> irlume_common::Result<EnrollOutcome> {
        self.enroll_profile_with_capture_policy(
            user,
            profile_name,
            want,
            ir_preflight,
            diagnostics,
            true,
        )
    }

    fn enroll_profile_with_capture_policy(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        replace: bool,
    ) -> irlume_common::Result<EnrollOutcome> {
        self.enroll_profile_capture(
            user,
            profile_name,
            want,
            ir_preflight,
            diagnostics,
            EnrollmentPublication {
                replace,
                observer: &(),
            },
        )
    }

    /// Capture a complete candidate with bounded caller-owned interaction.
    ///
    /// # Errors
    /// Returns authorization-session cancellation, capture, validation or storage errors.
    pub fn enroll_profile_observed(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<EnrollOutcome> {
        self.enroll_profile_capture(
            user,
            profile_name,
            want,
            ir_preflight,
            diagnostics,
            EnrollmentPublication {
                replace: false,
                observer,
            },
        )
    }

    fn enroll_profile_capture(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        publication: EnrollmentPublication<'_>,
    ) -> irlume_common::Result<EnrollOutcome> {
        let mut request = self.prepare_camera_request()?;
        request.enroll_profile_capture_prepared(
            user,
            profile_name,
            want,
            EnrollmentRoute::Ordinary(ir_preflight),
            diagnostics,
            publication,
        )
    }

    /// Run a prepared enrollment's one pre-camera step, after its storage-only
    /// refusals, and keep the answer for every capture loop of the request.
    fn admit_enrollment_route<'a>(
        &mut self,
        route: EnrollmentRoute<'a, impl FnOnce(&mut irlume_vision::Detector) -> bool>,
    ) -> irlume_common::Result<EnrollmentCapture<'a>> {
        match route {
            EnrollmentRoute::Ordinary(ir_preflight) => {
                // A dark IR preflight downgrades to RGB-only convenience
                // capture, which on a non-concurrent pair stores a profile that
                // could never authenticate: refuse it before any camera work
                // (#618). Only the dark case pays the store read; the preflight
                // itself still runs only when an IR pair exists (the &&
                // short-circuits).
                let preflight_dark = self.ir_available && !ir_preflight(&mut self.det);
                if preflight_dark {
                    dark_ir_rgb_only_enrollment_refusal(|| {
                        matches!(
                            self.capture_qualification_for_request(),
                            Ok(QualificationResolution::ConcurrentQualified)
                        )
                    })?;
                }
                Ok(EnrollmentCapture::Ordinary {
                    force_rgb_only: !self.ir_available || preflight_dark,
                })
            }
            EnrollmentRoute::Split(scans) => {
                // No preflight, qualification read or RGB-only downgrade. Split
                // capture applies the known emitter control itself, its IR
                // frames need active-IR provenance and admission needs RGB and
                // IR PAD, so a dark IR side ends as a short capture that saves
                // nothing. Without IR there is no split enrollment at all.
                if !self.ir_available {
                    return Err(irlume_common::Error::Policy(
                        "split camera trust needs both sides and IR is unavailable or forced off"
                            .into(),
                    ));
                }
                Ok(EnrollmentCapture::Split(scans))
            }
        }
    }

    /// Enroll or reset the primary on this prepared request. The split trust
    /// entry passes `EnrollmentRoute::Split`; every other caller passes its
    /// IR preflight as `EnrollmentRoute::Ordinary`.
    fn enroll_profile_capture_prepared(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        route: EnrollmentRoute<'_, impl FnOnce(&mut irlume_vision::Detector) -> bool>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        publication: EnrollmentPublication<'_>,
    ) -> irlume_common::Result<EnrollOutcome> {
        let EnrollmentPublication { replace, observer } = publication;
        observer.check()?;
        use irlume_core::storage::{Enrollment, MAX_SCANS_PER_PROFILE};
        let enr = if replace {
            Enrollment::new(user)
        } else {
            self.enrollment_store
                .load_unmoved(user)?
                .unwrap_or_else(|| Enrollment::new(user))
        };
        self.validate_operation_primary(&enr, replace)?;
        let want = want.clamp(1, MAX_SCANS_PER_PROFILE);
        // Fail fast on an explicit duplicate name, before the camera opens. The
        // auto-generated name can't collide.
        if let Some(n) = &profile_name {
            if enr.profiles.iter().any(|p| p.name == *n) {
                return Err(irlume_common::Error::Protocol(format!(
                    "a face profile named '{n}' already exists"
                )));
            }
        }
        let mut capture = self.admit_enrollment_route(route)?;
        let single_pass =
            enr.profiles.is_empty() && matches!(&capture, EnrollmentCapture::Ordinary { .. });
        let mut completed = 0;
        let mut captured_binding: Option<irlume_core::storage::CameraBinding> = None;
        let (enr, outcome) = self.capture_enrollment_observed(
            enr,
            profile_name,
            want,
            |engine, count, pitch, observed| {
                let progress = EnrollmentProgress {
                    observer,
                    base: completed,
                    target: if completed == 0 {
                        want
                    } else {
                        completed + count
                    },
                };
                let scans = capture.scans(
                    engine,
                    EnrollmentScanTarget {
                        count,
                        probe_first: single_pass,
                    },
                    pitch,
                    observed,
                    diagnostics,
                    &progress,
                )?;
                for scan in &scans {
                    if let Some(binding) = &scan.capture_binding {
                        if let Some(prev) = &captured_binding {
                            if prev != binding {
                                return Err(irlume_common::Error::Hardware(
                                    "camera changed during enrollment; nothing was saved, please retry"
                                        .into(),
                                ));
                            }
                        } else {
                            captured_binding = Some(binding.clone());
                        }
                    }
                }
                completed += scans.len();
                Ok(scans)
            },
            observer,
            single_pass,
        )?;
        observer.check()?;
        if self.should_stop() {
            return Err(irlume_common::Error::Preempted(
                "enrollment stopped before publication".into(),
            ));
        }
        self.validate_camera_request()?;
        let publish = |path: &std::path::Path, bytes: &[u8]| {
            self.with_prepared_camera_publication(|| {
                observer.check()?;
                self.validate_profile_publication()?;
                if let Some(bound) = &captured_binding {
                    if &self.current_binding() != bound {
                        return Err(irlume_common::Error::Hardware(
                            "camera changed before enrollment could be saved; nothing was saved, please retry"
                                .into(),
                        ));
                    }
                }
                irlume_common::write_atomic_reporting(path, bytes, 0o600)
                    .map_err(|error| irlume_common::Error::Io(error.to_string()))
            })
        };
        if replace {
            self.enrollment_store
                .save_replacement_with_publisher(&enr, publish)?;
        } else {
            self.enrollment_store.save_with_publisher(&enr, publish)?;
        }
        Ok(outcome)
    }

    // Capture and assemble the entire candidate before the caller publishes it.
    // The capture callback is the hardware boundary, also used by deterministic
    // tests of short captures, cancellation and successful replacement.
    #[cfg(test)]
    fn capture_enrollment(
        &mut self,
        enr: irlume_core::storage::Enrollment,
        profile_name: Option<String>,
        want: usize,
        capture: impl FnMut(
            &mut Self,
            usize,
            Option<f32>,
            &mut CaptureShape,
        ) -> irlume_common::Result<Vec<CapturedScan>>,
    ) -> irlume_common::Result<(irlume_core::storage::Enrollment, EnrollOutcome)> {
        self.capture_enrollment_observed(enr, profile_name, want, capture, &(), true)
    }

    fn capture_enrollment_observed(
        &mut self,
        mut enr: irlume_core::storage::Enrollment,
        profile_name: Option<String>,
        want: usize,
        mut capture: impl FnMut(
            &mut Self,
            usize,
            Option<f32>,
            &mut CaptureShape,
        ) -> irlume_common::Result<Vec<CapturedScan>>,
        observer: &dyn EnrollmentObserver,
        single_pass: bool,
    ) -> irlume_common::Result<(irlume_core::storage::Enrollment, EnrollOutcome)> {
        use irlume_core::storage::{FaceProfile, FaceScan, MAX_PROFILES, MAX_SCANS_PER_PROFILE};
        // Probe scan first: it decides whether this face merges into an existing
        // profile, and therefore how many scans to capture at all. A profile
        // with 5 free slots gets a 5-scan top-up instead of a 10-scan session
        // that discards half, and a full profile is refused after one scan
        // instead of ten. (First enroll: no neutral yet → capture_scans falls
        // back to the global default band; the scans' pitches become this
        // user's neutral for next time.)
        // ONE tally for the whole enrolment, handed to every capture loop it
        // runs. The loops fold into it, so a second loop cannot replace what
        // the first observed and the message cannot claim "on every attempt"
        // about a subset of them.
        let mut observed = CaptureShape::default();
        // With no existing profiles there can be no merge prompt. Collect the
        // whole ordinary enrollment without throwing away a completed PAD vote.
        // Split and secondary-camera callers keep their existing capture plan.
        let single_pass = single_pass && enr.profiles.is_empty();
        let initial_count = if single_pass { want } else { 1 };
        let mut captured = capture(self, initial_count, enr.pitch_neutral(), &mut observed)?;
        let solo_probe = if captured.is_empty() {
            self.solo_rgb_starvation_probe(observed)
        } else {
            None
        };
        if let Some(probe) = solo_probe {
            if probe.confirmed {
                self.maybe_switch_capture_mode_from_enrolment(
                    observed.consecutive_ir_only,
                    probe.held_mean,
                    probe.solo_mean,
                );
            }
        }
        let probe = captured.first().ok_or_else(|| {
            let advice = capture_advice(observed, solo_probe);
            irlume_common::Error::Protocol(format!("no live scan captured; {advice}"))
        })?;
        let mut confirmed_merge = None;
        let goal = match enroll_merge_target(
            &enr,
            &[probe.rgb.as_slice()],
            &self.embed_space,
            self.rgb_threshold,
        )? {
            Some(target) => {
                let room = enr
                    .profiles
                    .iter()
                    .find(|p| p.name == target)
                    .map_or(MAX_SCANS_PER_PROFILE, |p| {
                        scan_room_in(p, &self.embed_space)
                    });
                if room == 0 {
                    return Err(irlume_common::Error::Protocol(format!(
                        "this face is already enrolled as '{target}', which is at the max \
                         {MAX_SCANS_PER_PROFILE} scans for the loaded recognizer; delete \
                         some of its scans first"
                    )));
                }
                observer.confirm_merge(&target, want.min(room).saturating_sub(1))?;
                confirmed_merge = Some(target);
                want.min(room)
            }
            None => {
                if enr.profiles.len() >= MAX_PROFILES {
                    return Err(irlume_common::Error::Protocol(format!(
                        "at the max of {MAX_PROFILES} face profiles; delete one first"
                    )));
                }
                want
            }
        };
        observer.check()?;
        if !single_pass && goal > 1 {
            captured.extend(capture(self, goal - 1, enr.pitch_neutral(), &mut observed)?);
        }
        if captured.len() < goal {
            let solo_probe = self.solo_rgb_starvation_probe(observed);
            if let Some(probe) = solo_probe {
                if probe.confirmed {
                    self.maybe_switch_capture_mode_from_enrolment(
                        observed.consecutive_ir_only,
                        probe.held_mean,
                        probe.solo_mean,
                    );
                }
            }
            let advice = capture_advice(observed, solo_probe);
            return Err(irlume_common::Error::Protocol(format!(
                "only {} live scans (need {goal}); {advice}",
                captured.len()
            )));
        }
        // Final disposition over the whole capture: catches a second person
        // drifting into frame after the probe, and a borderline probe that only
        // crosses the identity threshold on a later scan.
        let rgbs: Vec<&[f32]> = captured.iter().map(|s| s.rgb.as_slice()).collect();
        if let Some(target) =
            enroll_merge_target(&enr, &rgbs, &self.embed_space, self.rgb_threshold)?
        {
            if confirmed_merge.as_deref() != Some(target.as_str()) {
                observer.confirm_merge(&target, 0)?;
            }
            observer.check()?;
            // The face already owns a profile: merge the capture into it.
            let idx = enr
                .profiles
                .iter()
                .position(|p| p.name == target)
                .expect("merge target came from these profiles");
            let room = scan_room_in(&enr.profiles[idx], &self.embed_space);
            if room == 0 {
                return Err(irlume_common::Error::Protocol(format!(
                    "this face is already enrolled as '{target}', which is at the max \
                     {MAX_SCANS_PER_PROFILE} scans for the loaded recognizer; delete \
                     some of its scans first"
                )));
            }
            let added = captured.len().min(room);
            let live_binding = self.resolve_commit_binding(&captured)?;
            // Merging into an existing profile updates registration only when
            // the live pair matches the enrollment's complete camera binding
            // (or backfills an unbound legacy enrollment), preserving any
            // existing registration otherwise.
            update_enrollment_registration(&mut enr, &captured[..added], false, &live_binding);
            let mut added_scans = Vec::with_capacity(added);
            let mut ambient_lit = 0usize;
            // One capture session, one date (ADR-0030 §2).
            let captured_at = irlume_core::storage::capture_time_now();
            for s in captured.into_iter().take(room) {
                let scan_ambient_lit = s
                    .ambient_share
                    .filter(|v| v.is_finite())
                    .map(|v| v >= AMBIENT_LIT_SHARE);
                if scan_ambient_lit == Some(true) {
                    ambient_lit += 1;
                }
                let sname = enr.profiles[idx].next_scan_name();
                added_scans.push(sname.clone());
                let ir_space = s.ir.as_ref().map(|_| self.ir_space.clone());
                enr.profiles[idx].scans.push(FaceScan {
                    name: sname,
                    rgb: s.rgb,
                    ir: s.ir,
                    ir_space,
                    embed_space: Some(self.embed_space.clone()),
                    ir_center_edge_ratio: s.center_edge_ratio,
                    ir_brightness: s.brightness,
                    pitch: s.pitch,
                    captured_at,
                    yaw: s.yaw.filter(|v| v.is_finite()),
                    rgb_brightness: s
                        .rgb_brightness
                        .filter(|v| v.is_finite() && (0.0..=255.0).contains(v)),
                    ambient_lit: scan_ambient_lit,
                });
            }
            self.refit_profile_calib(&mut enr.profiles[idx]);
            if enr.camera_binding.is_none() {
                enr.camera_binding = Some(live_binding);
            }
            let total = enr.profiles[idx].scans.len();
            // The budget the caller may still spend is per RECOGNIZER
            // (#290), so compute it from the same helper enrollment itself
            // uses rather than leaving a client to derive it from `total`.
            let room = scan_room_in(&enr.profiles[idx], &self.embed_space);
            let coverage = enr.profiles[idx].coverage_in(&self.embed_space);
            return Ok((
                enr,
                EnrollOutcome::Merged {
                    name: target,
                    added,
                    total,
                    room,
                    added_scans,
                    ambient_lit,
                    coverage,
                },
            ));
        }
        if enr.profiles.len() >= MAX_PROFILES {
            return Err(irlume_common::Error::Protocol(format!(
                "at the max of {MAX_PROFILES} face profiles; delete one first"
            )));
        }
        let name = profile_name.unwrap_or_else(|| enr.next_profile_name());
        let fresh_enrollment = enr.profiles.is_empty();
        let live_binding = self.resolve_commit_binding(&captured)?;
        // Fit IR-to-RGB registration from this capture's paired landmarks when
        // the live pair matches this enrollment's complete camera binding (or
        // binds an unbound enrollment); clear an existing registration ONLY on
        // a fresh unbound enrollment (`replace == true || enr.profiles.is_empty()`),
        // preserving Profile 1's valid registration on multi-profile or
        // mismatched-camera captures.
        update_enrollment_registration(&mut enr, &captured, fresh_enrollment, &live_binding);
        let mut prof = FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: name.clone(),
            scans: Vec::new(),
        };
        let mut ambient_lit = 0usize;
        // One capture session, one date (ADR-0030 §2); an added camera's
        // scans are captured here too and keep it in the camera store.
        let captured_at = irlume_core::storage::capture_time_now();
        for s in captured {
            let scan_ambient_lit = s
                .ambient_share
                .filter(|v| v.is_finite())
                .map(|v| v >= AMBIENT_LIT_SHARE);
            if scan_ambient_lit == Some(true) {
                ambient_lit += 1;
            }
            let sname = prof.next_scan_name();
            let ir_space = s.ir.as_ref().map(|_| self.ir_space.clone());
            prof.scans.push(FaceScan {
                name: sname,
                rgb: s.rgb,
                ir: s.ir,
                ir_space,
                embed_space: Some(self.embed_space.clone()),
                ir_center_edge_ratio: s.center_edge_ratio,
                ir_brightness: s.brightness,
                pitch: s.pitch,
                captured_at,
                yaw: s.yaw.filter(|v| v.is_finite()),
                rgb_brightness: s
                    .rgb_brightness
                    .filter(|v| v.is_finite() && (0.0..=255.0).contains(v)),
                ambient_lit: scan_ambient_lit,
            });
        }
        let n = prof.scans.len();
        self.refit_profile_calib(&mut prof);
        let coverage = prof.coverage_in(&self.embed_space);
        enr.profiles.push(prof);
        if enr.camera_binding.is_none() {
            enr.camera_binding = Some(live_binding);
        }
        Ok((
            enr,
            EnrollOutcome::New {
                name,
                scans: n,
                ambient_lit,
                coverage,
            },
        ))
    }

    /// Snapshot the identity of the cameras this engine is bound to, for
    /// anti-swap verification at auth.
    pub(crate) fn current_binding(&self) -> irlume_core::storage::CameraBinding {
        #[cfg(test)]
        if let Some(binding) = &self.test_binding_override {
            return binding.clone();
        }
        if let Some(binding) = self
            .camera_selection
            .as_ref()
            .and_then(|selection| selection.binding())
        {
            return binding;
        }
        irlume_core::storage::CameraBinding::Ordinary {
            rgb: irlume_camera::device_identity(&self.rgb_dev),
            ir: irlume_camera::device_identity(&self.ir_dev),
        }
    }

    /// Snapshot the camera binding while an active capture operation lease
    /// holds, validating lease continuity before and after reading identities
    /// so a device replacement during the read fails closed.
    fn capture_binding_under_operation(
        &self,
        operation: &irlume_camera::lease::CameraOperationSession,
    ) -> irlume_common::Result<irlume_core::storage::CameraBinding> {
        operation.lease().validate().map_err(lease_unavailable)?;
        let binding = self.current_binding();
        operation.lease().validate().map_err(lease_unavailable)?;
        Ok(binding)
    }

    /// Verify that all captured scans share consistent camera provenance and
    /// still match the live binding before mutating or publishing enrollment
    /// state. Prevents associating landmarks captured on camera A with a camera
    /// B that replaced the same device paths after capture returned.
    fn resolve_commit_binding(
        &self,
        scans: &[CapturedScan],
    ) -> irlume_common::Result<irlume_core::storage::CameraBinding> {
        let live_binding = self.current_binding();
        let mut observed: Option<&irlume_core::storage::CameraBinding> = None;
        for scan in scans {
            if let Some(captured) = &scan.capture_binding {
                if let Some(prev) = observed {
                    if prev != captured {
                        return Err(irlume_common::Error::Hardware(
                            "camera changed during enrollment; nothing was saved, please retry"
                                .into(),
                        ));
                    }
                } else {
                    observed = Some(captured);
                }
            }
        }
        if let Some(captured) = observed {
            if scans
                .iter()
                .any(|s| s.paired_landmarks.is_some() && s.capture_binding.is_none())
            {
                return Err(irlume_common::Error::Hardware(
                    "camera provenance missing for paired enrollment scan; nothing was saved, please retry"
                        .into(),
                ));
            }
            if captured != &live_binding {
                return Err(irlume_common::Error::Hardware(
                    "camera changed before enrollment could be saved; nothing was saved, please retry"
                        .into(),
                ));
            }
        }
        Ok(live_binding)
    }

    #[cfg(test)]
    fn with_test_binding<T>(
        &mut self,
        binding: irlume_core::storage::CameraBinding,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        struct BindingScope<'a> {
            engine: &'a mut Engine,
            previous: Option<irlume_core::storage::CameraBinding>,
        }
        impl Drop for BindingScope<'_> {
            fn drop(&mut self) {
                self.engine.test_binding_override = self.previous.take();
            }
        }
        let previous = self.test_binding_override.replace(binding);
        let scope = BindingScope {
            engine: self,
            previous,
        };
        f(scope.engine)
    }

    /// The enrollment-dependent policy refusals that gate an authentication
    /// before any capture is spent: retired-eye-policy migration, the
    /// empty-profile refusal, anti-swap camera binding and recognizer compatibility. A pure
    /// decision over the loaded enrollment (plus sysfs identities for the
    /// binding); runs synchronously for plaintext stores (before the camera)
    /// before camera acquisition for both plaintext and encrypted stores.
    /// The enrollment policy refusal over caller-supplied live device
    /// identities: the sequencing core resolves them once per attempt and
    /// hands the SAME pair to the secondary-pin decision, so the binding
    /// check and the pin can never disagree about which cameras are live.
    fn enrollment_policy_refusal_for(
        &self,
        user: &str,
        enr: &irlume_core::storage::Enrollment,
        live: &(Option<String>, Option<String>),
    ) -> Option<Outcome> {
        if let Err(reason) = legacy_eye_policy(enr) {
            return Some(Outcome::deny(OutcomeKind::SetupUnavailable, reason));
        }
        if enr.profiles.iter().all(|p| p.scans.is_empty()) {
            return Some(Outcome::deny(
                OutcomeKind::SetupUnavailable,
                format!("'{user}' has no face scans enrolled"),
            ));
        }
        if let Some(bind) = &enr.camera_binding {
            if let Some(reason) = binding_mismatch_for(bind, live) {
                return Some(Outcome::deny_because(
                    OutcomeKind::OtherDeny,
                    OutcomeCause::NotEnrolledOnThisCamera,
                    reason,
                ));
            }
        }
        // RGB and IR matching both exclude other recognizers' embedding spaces.
        // A nonempty enrollment can therefore have nothing this engine can
        // compare. Refuse before capture, retaining scans from every model.
        if enr
            .profiles
            .iter()
            .all(|profile| profile.scans_in(&self.embed_space) == 0)
        {
            return Some(Outcome::deny(
                OutcomeKind::SetupUnavailable,
                format!("'{user}' has no face scans for the current recognition model; add scans to an existing profile or enroll"),
            ));
        }
        None
    }

    /// Resets per-attempt state at the entry of every authentication
    /// attempt. Today that is only the pinned secondary context
    /// (ADR-0024 §5): a pin belongs to exactly one attempt and can never
    /// leak into the next.
    fn begin_attempt(&mut self) {
        self.secondary_attempt = None;
        self.primary_attempt = None;
        self.active_registration = None;
        self.last_sample_brightness = None;
        // The request's template key starts empty (ADR-0025 §3): the load
        // that follows adopts this request's key, never a previous one's.
        self.request_key().clear();
    }

    /// Decides which enrollment data THIS attempt may use (ADR-0024 §5),
    /// called by the sequencing core right after the enrollment load with
    /// the live pair identities:
    ///
    /// - the live pair matches the primary binding (or the enrollment is
    ///   unbound): today's path, the primary enrollment unchanged;
    /// - otherwise the live pair is offered to the secondary coordinator:
    ///   an ACTIVE group pinning succeeds and the attempt runs on that
    ///   group's scoped bridge (its complete pair as the binding, its
    ///   scans and its calibrations as the only candidates);
    /// - no active group matches: today's primary policy refusal decides
    ///   (the binding-mismatch UX), never a guess.
    ///
    /// Returns the enrollment the attempt must consume, or a refusal
    /// outcome. On success `self.secondary_attempt` holds the pin exactly
    /// when the returned enrollment is a secondary group's bridge.
    #[cfg(test)]
    fn resolve_attempt_enrollment(
        &mut self,
        user: &str,
        enr: irlume_core::storage::Enrollment,
        live: &(Option<String>, Option<String>),
    ) -> Result<irlume_core::storage::Enrollment, Outcome> {
        // Self-clearing: whatever a previous attempt left here can never
        // survive this resolution (the entry-point `begin_attempt` is the
        // first line of defense; this is the second).
        self.secondary_attempt = None;
        let primary_path = self.enrollment_store.primary_path(user);
        let live_binding = irlume_core::multi_camera::GroupPair::Ordinary {
            rgb: live.0.clone(),
            ir: live.1.clone(),
        };
        let primary_matches = enr
            .camera_binding
            .as_ref()
            .is_none_or(|bind| bind.matches_binding(&live_binding));
        if !primary_matches {
            let secondary_path = self.enrollment_store.secondary_path(user);
            let pinned =
                irlume_core::multi_camera::coordinator::SecondaryAuthContext::pin_with_source(
                    &secondary_path,
                    &primary_path,
                    live.0.as_deref(),
                    live.1.as_deref(),
                    &mut *self.request_key(),
                );
            match pinned {
                Ok(context) => {
                    let scoped = context.group_view().matching_enrollment(user);
                    if let Some(refusal) = self.enrollment_policy_refusal_for(user, &scoped, live) {
                        return Err(refusal);
                    }
                    self.secondary_attempt = Some(context);
                    return Ok(scoped);
                }
                Err(error) => {
                    // A pin failure is a first-class diagnostic (§1.2), but
                    // never a bypass: the primary policy refusal answers.
                    irlume_common::dlog!("auth: secondary pin refused: {error}");
                }
            }
        }
        match self.enrollment_policy_refusal_for(user, &enr, live) {
            Some(refusal) => Err(refusal),
            None => Ok(enr),
        }
    }

    fn resolve_attempt_snapshot(
        &mut self,
        user: &str,
        snapshot: irlume_core::storage::PrimarySnapshot,
        live: &(Option<String>, Option<String>),
    ) -> Result<irlume_core::storage::Enrollment, Outcome> {
        self.secondary_attempt = None;
        let irlume_core::storage::PrimarySnapshot {
            enrollment: primary,
            bytes,
            ..
        } = snapshot;
        // Account-wide policy belongs to the real primary, not the bridge's
        // default fields. Split credentials never become legacy ordinary input,
        // and this attempt reached the ordinary path, so the refusal names that
        // limitation rather than the activation predicate.
        if let Err(reason) = legacy_eye_policy(&primary) {
            return Err(Outcome::deny(OutcomeKind::SetupUnavailable, reason));
        }
        if matches!(
            primary.camera_binding,
            Some(irlume_core::storage::CameraBinding::Split(_))
        ) {
            return Err(Outcome::deny_because(
                OutcomeKind::OtherDeny,
                OutcomeCause::NotEnrolledOnThisCamera,
                request_preparation::ORDINARY_PATH_SPLIT_REFUSAL,
            ));
        }
        let live_binding = irlume_core::multi_camera::GroupPair::Ordinary {
            rgb: live.0.clone(),
            ir: live.1.clone(),
        };
        if primary
            .camera_binding
            .as_ref()
            .is_some_and(|binding| !binding.matches_binding(&live_binding))
        {
            let secondary_path = self.enrollment_store.secondary_path(user);
            let primary_path = self.enrollment_store.primary_path(user);
            let pinned = irlume_core::multi_camera::coordinator::SecondaryAuthContext::pin_with_primary_snapshot(
                irlume_core::multi_camera::coordinator::StrictPinStores { user, secondary_path: &secondary_path, primary_path: &primary_path },
                &primary, &bytes, &live_binding, &mut *self.request_key(),
            );
            match pinned {
                Ok(context) => {
                    let scoped = context.group_view().matching_enrollment(user);
                    if let Some(refusal) = self.enrollment_policy_refusal_for(user, &scoped, live) {
                        return Err(refusal);
                    }
                    self.secondary_attempt = Some(context);
                    return Ok(scoped);
                }
                Err(error) => irlume_common::dlog!("auth: snapshot secondary pin refused: {error}"),
            }
        }
        match self.enrollment_policy_refusal_for(user, &primary, live) {
            Some(refusal) => Err(refusal),
            None => Ok(primary),
        }
    }

    /// If the live cameras no longer match the enrolled binding, return a reason
    /// to refuse (anti-swap). A bound device that now reads differently, or an
    /// enrolled IR camera that's gone, fails; an unbound side is not checked.
    /// Add scans to an existing profile ("improve recognition"). Errors if the
    /// profile is missing or already at MAX_SCANS_PER_PROFILE.
    /// Add `count` scans (at least one) to an existing profile, in the LOADED recognizer's
    /// space. This is also how a profile gains templates for a second
    /// recognizer without re-enrolling as a new person: the operator names
    /// the profile, which is the only way the link can be made, since
    /// comparing vectors across embedding spaces is meaningless (#288).
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn add_scan(
        &mut self,
        user: &str,
        profile_name: &str,
        count: usize,
    ) -> irlume_common::Result<AddScanOutcome> {
        self.add_scan_with_capture_policy(user, profile_name, count, |_| true)
    }

    /// Run a user-present IR readiness check only after the target profile and
    /// remaining room are validated, then keep its answer for this request.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn add_scan_with_ir_preflight(
        &mut self,
        user: &str,
        profile_name: &str,
        count: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
    ) -> irlume_common::Result<AddScanOutcome> {
        self.add_scan_with_capture_policy(user, profile_name, count, ir_preflight)
    }

    fn add_scan_with_capture_policy(
        &mut self,
        user: &str,
        profile_name: &str,
        count: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
    ) -> irlume_common::Result<AddScanOutcome> {
        self.add_scan_observed(user, profile_name, count, ir_preflight, &())
    }

    /// Add a complete capture with progress and cancellation before publication.
    ///
    /// # Errors
    /// Returns capture, cross-profile validation, cancellation or storage errors.
    pub fn add_scan_observed(
        &mut self,
        user: &str,
        profile_name: &str,
        count: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<AddScanOutcome> {
        let mut request = self.prepare_camera_request()?;
        request.add_scan_prepared(user, profile_name, count, ir_preflight, observer)
    }

    fn add_scan_prepared(
        &mut self,
        user: &str,
        profile_name: &str,
        count: usize,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<AddScanOutcome> {
        observer.check()?;
        use irlume_core::storage::MAX_SCANS_PER_PROFILE;
        let mut enr = self
            .enrollment_store
            .load_unmoved(user)?
            .ok_or_else(|| irlume_common::Error::Protocol(format!("'{user}' is not enrolled")))?;
        let idx = enr
            .profiles
            .iter()
            .position(|p| p.name == profile_name)
            .ok_or_else(|| {
                irlume_common::Error::Protocol(format!("no face profile '{profile_name}'"))
            })?;
        // Counted for THIS recognizer: a profile holding another model's
        // scans must still accept this one's, and the limit's false-accept
        // rationale is about templates compared in one operation (#288).
        let room = scan_room_in(&enr.profiles[idx], &self.embed_space);
        if room == 0 {
            return Err(irlume_common::Error::Protocol(format!(
                "'{profile_name}' already has the max {MAX_SCANS_PER_PROFILE} scans for the \
                loaded recognizer"
            )));
        }
        // Same gate as enrollment (#618): a dark preflight on a
        // non-concurrent pair would add RGB-only scans to a profile that
        // authenticates by IR.
        let preflight_dark = self.ir_available && !ir_preflight(&mut self.det);
        if preflight_dark {
            dark_ir_rgb_only_enrollment_refusal(|| {
                matches!(
                    self.capture_qualification_for_request(),
                    Ok(QualificationResolution::ConcurrentQualified)
                )
            })?;
        }
        let force_rgb_only = !self.ir_available || preflight_dark;
        let want = count.clamp(1, room);
        let mut observed = CaptureShape::default();
        let captured = self.capture_scans_observed(
            EnrollmentScanTarget {
                count: want,
                probe_first: false,
            },
            enr.pitch_neutral(),
            &mut observed,
            force_rgb_only,
            &(),
            observer,
        )?;
        let solo_probe = if captured.len() < want {
            self.solo_rgb_starvation_probe(observed)
        } else {
            None
        };
        if let Some(probe) = solo_probe {
            if probe.confirmed {
                self.maybe_switch_capture_mode_from_enrolment(
                    observed.consecutive_ir_only,
                    probe.held_mean,
                    probe.solo_mean,
                );
            }
        }
        if let Some(why) = short_capture_refusal(captured.len(), want, observed, solo_probe) {
            return Err(irlume_common::Error::Protocol(why));
        }
        // Anti-mixing: reject scans whose face belongs to a different profile.
        let rgbs: Vec<&[f32]> = captured.iter().map(|c| c.rgb.as_slice()).collect();
        if let Some((other, score)) = foreign_owner_in_capture(
            &enr,
            &rgbs,
            profile_name,
            &self.embed_space,
            self.rgb_threshold,
        ) {
            let cnt = enr
                .profiles
                .iter()
                .find(|p| p.name == other)
                .map_or(0, |p| p.scans_in(&self.embed_space));
            let hint = if cnt < MAX_SCANS_PER_PROFILE {
                format!("if you want this face, add the scan to '{other}' (it has {cnt}/{MAX_SCANS_PER_PROFILE})")
            } else {
                format!("'{other}' is already at the max {MAX_SCANS_PER_PROFILE} scans")
            };
            return Err(irlume_common::Error::Protocol(format!(
                "the scanned face belongs to '{other}' (match {score:.2}), not '{profile_name}'; {hint}. \
                 Scans of different faces can't be mixed in one profile."
            )));
        }
        let captured_binding = captured.first().and_then(|s| s.capture_binding.clone());
        let (added, ambient_lit) = self.apply_added_scans(&mut enr, idx, captured)?;
        let total = enr.profiles[idx].scans_in(&self.embed_space);
        let room = scan_room_in(&enr.profiles[idx], &self.embed_space);
        let coverage = enr.profiles[idx].coverage_in(&self.embed_space);
        observer.check()?;
        if self.should_stop() {
            return Err(irlume_common::Error::Preempted(
                "enrollment stopped before publication".into(),
            ));
        }
        if let Some(bound) = &captured_binding {
            if &self.current_binding() != bound {
                return Err(irlume_common::Error::Hardware(
                    "camera changed before enrollment could be saved; nothing was saved, please retry"
                        .into(),
                ));
            }
        }
        self.save_profile(&enr)?;
        Ok(AddScanOutcome {
            added_scans: added,
            total,
            room,
            ambient_lit,
            coverage,
        })
    }

    fn apply_added_scans(
        &self,
        enr: &mut irlume_core::storage::Enrollment,
        idx: usize,
        captured: Vec<CapturedScan>,
    ) -> irlume_common::Result<(Vec<String>, usize)> {
        use irlume_core::storage::{self, FaceScan};
        let live_binding = self.resolve_commit_binding(&captured)?;
        // Adding scans to an existing profile updates registration only when
        // the live pair matches the enrollment's complete camera binding (or
        // backfills an unbound legacy enrollment), preserving any existing
        // registration otherwise.
        update_enrollment_registration(enr, &captured, false, &live_binding);
        let mut added = Vec::with_capacity(captured.len());
        let mut ambient_lit = 0usize;
        // One capture session, one date (ADR-0030 §2).
        let captured_at = storage::capture_time_now();
        for c in captured {
            let scan_ambient_lit = c
                .ambient_share
                .filter(|v| v.is_finite())
                .map(|v| v >= AMBIENT_LIT_SHARE);
            if scan_ambient_lit == Some(true) {
                ambient_lit += 1;
            }
            let sname = enr.profiles[idx].next_scan_name();
            let ir_space = c.ir.as_ref().map(|_| self.ir_space.clone());
            enr.profiles[idx].scans.push(FaceScan {
                name: sname.clone(),
                rgb: c.rgb,
                ir: c.ir,
                ir_space,
                embed_space: Some(self.embed_space.clone()),
                ir_center_edge_ratio: c.center_edge_ratio,
                ir_brightness: c.brightness,
                pitch: c.pitch,
                captured_at,
                yaw: c.yaw.filter(|v| v.is_finite()),
                rgb_brightness: c
                    .rgb_brightness
                    .filter(|v| v.is_finite() && (0.0..=255.0).contains(v)),
                ambient_lit: scan_ambient_lit,
            });
            added.push(sname);
        }
        self.refit_profile_calib(&mut enr.profiles[idx]);
        if enr.camera_binding.is_none() {
            enr.camera_binding = Some(live_binding);
        }
        Ok((added, ambient_lit))
    }

    /// One framing-guide sample for guided enrollment: capture, detect, and
    /// report how the user is positioned (no enrollment, no auth). The gates
    /// mirror the enroll/auth path so `well_framed` implies a capture will take.
    /// `user` (the account being enrolled) tunes the pitch band to that user's
    /// calibrated neutral when they already have scans, so the guide coaches to
    /// the same window the capture gate will accept.
    /// The live camera pair as a complete
    /// [`GroupPair`](irlume_core::multi_camera::GroupPair) of device
    /// identities - the pair an added camera group would bind (ADR-0024
    /// §2). Sides whose identity cannot be resolved stay unbound; a group
    /// requires at least one bound side.
    #[must_use]
    pub fn live_pair(&self) -> irlume_core::multi_camera::GroupPair {
        if let Some(pair @ irlume_core::multi_camera::GroupPair::Split(_)) = self
            .camera_selection
            .as_ref()
            .and_then(|selection| selection.binding())
        {
            // This is retained binding data, not live operation authority.
            // Operation consumers use prepared_enrollment_binding's refusal.
            return pair;
        }
        if self.camera_selection.as_ref().is_some_and(|selection| {
            !selection.matches_devices(&self.rgb_dev, &self.ir_dev, self.ir_available)
                || !selection.ordinary_is_current()
        }) {
            // Device mutation or passive-proof drift cannot retain the prepared
            // pair's binding. Capture entry refuses rather than re-preparing.
            return irlume_core::multi_camera::GroupPair::Ordinary {
                rgb: None,
                ir: None,
            };
        }
        if let Some(pair) = self
            .camera_selection
            .as_ref()
            .and_then(|selection| selection.binding())
        {
            return pair;
        }
        irlume_core::multi_camera::GroupPair::Ordinary {
            rgb: irlume_camera::device_identity(&self.rgb_dev),
            ir: irlume_camera::device_identity(&self.ir_dev),
        }
    }

    /// Enrolls the CURRENT camera pair as a secondary camera group
    /// (ADR-0024 §4): attended capture on the new pair, the captured face
    /// verified against the named primary profile, and publication ONLY
    /// through the caller's credential-management authorization under the
    /// cross-store commit protocol. The new camera never authorizes its
    /// own addition - the authorization is minted by the daemon from a
    /// password verification or elevated peer, never from this flow.
    ///
    /// # Errors
    /// Returns refusals for: no primary enrollment, an ambiguous or
    /// unknown profile, an identity-less live pair, the primary's own
    /// pair, an already-enrolled pair, an unusable secondary store, a
    /// stale or wrongly-scoped authorization, a different face, a primary
    /// change during capture, or any capture failure. Nothing is
    /// published unless every step succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn add_camera_group_observed(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        authorization: &irlume_core::multi_camera::authz::EnrollmentAuthorization,
        ir_preflight: impl FnOnce(&mut irlume_vision::Detector) -> bool,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<String> {
        let mut request = self.prepare_camera_request()?;
        request.add_camera_group_prepared(
            user,
            profile_name,
            want,
            authorization,
            EnrollmentRoute::Ordinary(ir_preflight),
            diagnostics,
            observer,
        )
    }

    /// Add this prepared request's pair as a secondary group. The split trust
    /// entry passes `EnrollmentRoute::Split` and binds the retained whole
    /// split key; every other caller passes its IR preflight.
    #[allow(clippy::too_many_arguments)]
    fn add_camera_group_prepared(
        &mut self,
        user: &str,
        profile_name: Option<String>,
        want: usize,
        authorization: &irlume_core::multi_camera::authz::EnrollmentAuthorization,
        route: EnrollmentRoute<'_, impl FnOnce(&mut irlume_vision::Detector) -> bool>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<String> {
        use irlume_core::storage::MAX_SCANS_PER_PROFILE;
        observer.check()?;
        let primary_path = self.enrollment_store.primary_path(user);
        let primary_bytes = std::fs::read(&primary_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                irlume_common::Error::Protocol(format!("'{user}' is not enrolled"))
            } else {
                irlume_common::Error::Io(error.to_string())
            }
        })?;
        let primary_bytes = irlume_common::SecretBytes::new(primary_bytes);
        let start_primary_sha256 = irlume_common::sha256_hex(primary_bytes.expose());
        let enr = self
            .enrollment_store
            .load_unmoved(user)?
            .ok_or_else(|| irlume_common::Error::Protocol(format!("'{user}' is not enrolled")))?;
        if optional_file_digest(&primary_path)?.as_deref() != Some(start_primary_sha256.as_str()) {
            return Err(irlume_common::Error::Protocol(
                "the primary enrollment changed while loading; retry the addition".into(),
            ));
        }
        // Preserve the unmoved-key load and retain exact capture-start bytes.
        // Publication checks both this digest and the loaded enrollment, so a
        // conflicting rewrite cannot bind the captured profile to other bytes.
        // The group's scans belong to ONE primary profile: resolve it now,
        // before the camera opens. `None` is only unambiguous when the
        // enrollment has exactly one profile.
        let profile = match &profile_name {
            Some(name) => {
                if !enr.profiles.iter().any(|p| p.name == *name) {
                    return Err(irlume_common::Error::Protocol(format!(
                        "no face profile named '{name}' to add this camera to"
                    )));
                }
                name.clone()
            }
            None => match enr.profiles.as_slice() {
                [only] => only.name.clone(),
                _ => {
                    return Err(irlume_common::Error::Protocol(format!(
                        "'{user}' has multiple face profiles; name which one this camera enrolls"
                    )))
                }
            },
        };
        // A split group binds the retained whole operation key, re-proven
        // passively here; it never falls back to an identity projection.
        let pair = match &route {
            EnrollmentRoute::Split(_) => self.prepared_enrollment_binding()?,
            EnrollmentRoute::Ordinary(_) => self.live_pair(),
        };
        if pair.rgb_identity().is_none() && pair.ir_identity().is_none() {
            return Err(irlume_common::Error::Protocol(
                "the current cameras expose no USB identity; a camera group cannot bind to them"
                    .into(),
            ));
        }
        if enr
            .camera_binding
            .as_ref()
            .is_some_and(|bind| pair.matches_binding(bind))
        {
            return Err(irlume_common::Error::Protocol(
                "this camera pair is already the primary camera; enroll a DIFFERENT pair as a secondary group".into(),
            ));
        }
        let existing = self
            .enrollment_store
            .load_secondary(user)
            .map_err(|error| irlume_common::Error::Protocol(error.to_string()))?;
        if let Some(store) = &existing {
            if let Some(group) = store.group_for_binding(&pair) {
                return Err(irlume_common::Error::Protocol(format!(
                    "this camera pair is already enrolled as group '{}'; remove it first",
                    group.id.as_str()
                )));
            }
        }
        // The display identities seed an opaque group ID, not the credential
        // key validated by the class-aware operation below.
        let group_id = irlume_core::multi_camera::derive_group_id(
            existing
                .as_ref()
                .unwrap_or(&irlume_core::multi_camera::SecondaryStore {
                    format_version: irlume_core::multi_camera::SECONDARY_STORE_VERSION,
                    owner: user.into(),
                    generation: 0,
                    primary_snapshot_sha256: String::new(),
                    groups: Vec::new(),
                }),
            pair.rgb_identity(),
            pair.ir_identity(),
        )
        .as_str()
        .to_owned();
        let operation = irlume_core::multi_camera::authz::EnrollmentOperation::add_group(
            group_id.clone(),
            &pair,
        );
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        authorization
            .validate_for(user, &operation, now_unix)
            .map_err(|error| irlume_common::Error::Policy(error.to_string()))?;
        // The #618 dark-IR rule applies to group enrollment too: an ordinary
        // dark preflight refuses before any camera work.
        let mut capture = self.admit_enrollment_route(route)?;
        // Capture into a scratch enrollment: the group starts from
        // fresh-enrollment defaults (§3) and borrows nothing, so the
        // scratch's empty pitch neutral gives the bootstrap framing band.
        // The scratch carries NO profiles: the first-enroll capture path
        // CREATES the profile it fills, and a pre-created empty profile
        // with the same name would leave the captured scans in a duplicate
        // (found live on hardware: the extraction then read the empty one).
        let scratch = irlume_core::storage::Enrollment::new(user);
        let want = want.clamp(1, MAX_SCANS_PER_PROFILE);
        let mut completed = 0;
        let (mut scratch, _) = self.capture_enrollment_observed(
            scratch,
            Some(profile.clone()),
            want,
            |engine, count, pitch, observed| {
                let progress = EnrollmentProgress {
                    observer,
                    base: completed,
                    target: if completed == 0 {
                        want
                    } else {
                        completed + count
                    },
                };
                let scans = capture.scans(
                    engine,
                    EnrollmentScanTarget {
                        count,
                        probe_first: false,
                    },
                    pitch,
                    observed,
                    diagnostics,
                    &progress,
                )?;
                completed += scans.len();
                Ok(scans)
            },
            observer,
            false,
        )?;
        let captured = scratch
            .profiles
            .iter()
            .position(|p| p.name == profile)
            .map(|idx| scratch.profiles.swap_remove(idx))
            .ok_or_else(|| irlume_common::Error::Protocol("capture produced no scans".into()))?;
        if captured.scans.is_empty() {
            return Err(irlume_common::Error::Protocol(
                "no live scan captured on this camera".into(),
            ));
        }
        // The captured face must be the named profile's person (§4:
        // attended capture supplements authorization; it does not replace
        // it - and it must not silently enroll a different face).
        let mut identity_probe = irlume_core::storage::Enrollment::new(user);
        let primary_profile = enr
            .profiles
            .iter()
            .find(|p| p.name == profile)
            .cloned()
            .ok_or_else(|| {
                irlume_common::Error::Protocol(format!(
                    "no face profile named '{profile}' to add this camera to"
                ))
            })?;
        identity_probe.profiles.push(primary_profile);
        let rgbs: Vec<&[f32]> = captured.scans.iter().map(|s| s.rgb.as_slice()).collect();
        let matched = enroll_merge_target(
            &identity_probe,
            &rgbs,
            &self.embed_space,
            self.rgb_threshold,
        )?;
        if matched.as_deref() != Some(profile.as_str()) {
            return Err(irlume_common::Error::Protocol(format!(
                "the captured face does not match profile '{profile}'; add this camera while its owner attends"
            )));
        }
        let mut group_profile = captured;
        self.refit_profile_calib(&mut group_profile);
        self.validate_camera_request()?;
        publish_camera_group_with(
            CameraGroupPublication {
                namespace: self.enrollment_store,
                user,
                pair: &pair,
                group_id: &group_id,
                profile: &irlume_core::multi_camera::SecondaryProfileScans {
                    profile: group_profile.name.clone(),
                    scans: group_profile.scans.clone(),
                    ir_calibs: group_profile.ir_calibs.clone(),
                },
                ir_to_rgb_registration: scratch.ir_to_rgb_registration,
                start_enr: &enr,
                start_primary_sha256: &start_primary_sha256,
                authorization,
                now_unix,
            },
            |prepared| {
                self.validate_profile_publication()?;
                self.publish_active_camera_group(prepared, observer)
            },
            || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            },
        )
    }

    /// Recheck cancellation after capture and preparation, before any intent is
    /// published. Camera and account authority remain independently checked.
    fn publish_active_camera_group(
        &self,
        prepared: PreparedCameraGroupCommit<'_>,
        observer: &dyn EnrollmentObserver,
    ) -> irlume_common::Result<()> {
        self.with_prepared_camera_publication(|| {
            observer.check()?;
            if self.should_stop() {
                return Err(irlume_common::Error::Preempted(
                    "enrollment stopped before publication".into(),
                ));
            }
            prepared.publish()
        })
    }

    /// Removes one secondary camera group (ADR-0024 §4.2): the group's
    /// binding, scans, and derived state go together under the
    /// credential-management authorization, the generation bumps (which
    /// invalidates any in-flight pinned attempt at its grant boundary),
    /// and the store's activation digest is left untouched so remaining
    /// groups keep their exact activation semantics.
    ///
    /// # Errors
    /// Returns refusals for: no secondary store, an unknown group, a
    /// stale or wrongly-scoped authorization, or a publication failure.
    pub fn remove_camera_group(
        &mut self,
        user: &str,
        group: &str,
        authorization: &irlume_core::multi_camera::authz::EnrollmentAuthorization,
    ) -> irlume_common::Result<()> {
        let operation = irlume_core::multi_camera::authz::EnrollmentOperation::RemoveGroup {
            group: group.into(),
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        authorization
            .validate_for(user, &operation, now_unix)
            .map_err(|error| irlume_common::Error::Policy(error.to_string()))?;
        let secondary_path = self.enrollment_store.secondary_path(user);
        let store = self
            .enrollment_store
            .load_secondary(user)
            .map_err(|error| irlume_common::Error::Protocol(error.to_string()))?
            .ok_or_else(|| {
                irlume_common::Error::Protocol("no secondary cameras are enrolled".into())
            })?;
        if !store.groups.iter().any(|g| g.id.as_str() == group) {
            return Err(irlume_common::Error::Protocol(format!(
                "no camera group '{group}' is enrolled"
            )));
        }
        irlume_core::multi_camera::authz::ensure_not_consumed(
            authorization,
            store.generation,
            None,
        )
        .map_err(|error| irlume_common::Error::Policy(error.to_string()))?;
        let mut next = store.clone();
        next.generation += 1;
        next.groups.retain(|g| g.id.as_str() != group);
        irlume_core::multi_camera::commit::prepare_in(
            self.enrollment_store,
            &secondary_path,
            &next,
            &next.primary_snapshot_sha256,
        )
        .map_err(|error| irlume_common::Error::Protocol(error.to_string()))?
        .with_account_publication(user, |commit| {
            self.validate_profile_publication()?;
            commit
                .publish()
                .map_err(|error| irlume_common::Error::Protocol(error.to_string()))
        })
    }

    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn position_sample(
        &mut self,
        user: Option<&str>,
    ) -> irlume_common::Result<irlume_common::PositionReport> {
        let mut request = self.prepare_camera_request()?;
        request.position_sample_prepared(user)
    }

    fn position_sample_prepared(
        &mut self,
        user: Option<&str>,
    ) -> irlume_common::Result<irlume_common::PositionReport> {
        // This user's calibrated pitch neutral, if any (read-only; absent = global default).
        let pitch_neutral = user
            .and_then(|u| self.enrollment_store.load(u).ok().flatten())
            .and_then(|e| e.pitch_neutral());

        let rgb = irlume_camera::capture_rgb_burst_with_progress(
            &self.rgb_dev,
            1,
            &self.capture_progress(),
        )?
        .pop()
        .ok_or_else(|| irlume_common::Error::Hardware("no frames captured".into()))?;
        position_report(&mut self.det, &rgb, pitch_neutral, false)
    }

    /// Serve one bounded framing connection with a single calibration lookup
    /// and RGB streaming session. The actual enrollment still captures and
    /// validates its own fresh evidence after this operation has released.
    /// The caller must authorize `viewfinder` before enabling coarse geometry.
    ///
    /// # Errors
    /// Returns calibration-independent camera/transport/inference errors,
    /// cancellation, deadline or sample-limit refusals. Calibration lookup
    /// failures use the same default band as `position_sample`.
    pub fn position_session(
        &mut self,
        user: Option<&str>,
        viewfinder: bool,
        observer: &dyn PositionObserver,
    ) -> irlume_common::Result<()> {
        let mut request = self.prepare_camera_request()?;
        request.position_session_prepared(user, viewfinder, observer)
    }

    fn position_session_prepared(
        &mut self,
        user: Option<&str>,
        viewfinder: bool,
        observer: &dyn PositionObserver,
    ) -> irlume_common::Result<()> {
        use irlume_common::{
            PositionSessionControl, POSITION_SESSION_MAX_SAMPLES, POSITION_SESSION_SECONDS,
        };
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(POSITION_SESSION_SECONDS);
        if self.should_stop() {
            return Err(irlume_common::Error::Preempted("framing cancelled".into()));
        }
        let pitch_neutral = user
            .and_then(|u| self.enrollment_store.load(u).ok().flatten())
            .and_then(|e| e.pitch_neutral());
        if self.should_stop() || std::time::Instant::now() >= deadline {
            return Err(irlume_common::Error::Preempted(
                "framing cancelled before camera open".into(),
            ));
        }
        let device = self.rgb_dev.clone();
        let operation = irlume_camera::lease::acquire_camera_operation(
            &[device.as_str()],
            irlume_camera::lease::CameraOperationKind::Enrollment,
            std::time::Duration::from_secs(2),
        )
        .map_err(lease_unavailable)?;
        if self.should_stop() || std::time::Instant::now() >= deadline {
            return Err(irlume_common::Error::Preempted(
                "framing cancelled while waiting for camera ownership".into(),
            ));
        }
        let camera = operation.open_rgb(&device)?;
        let mut session = camera.session_with_progress(&self.capture_progress())?;
        let mut samples = 0;
        loop {
            if self.should_stop() {
                return Err(irlume_common::Error::Preempted("framing cancelled".into()));
            }
            if std::time::Instant::now() >= deadline {
                return Err(irlume_common::Error::Protocol(
                    "framing session expired; restart the guide".into(),
                ));
            }
            match observer.next()? {
                Some(PositionSessionControl::Finish) => return Ok(()),
                Some(PositionSessionControl::Sample) => {
                    if samples >= POSITION_SESSION_MAX_SAMPLES {
                        return Err(irlume_common::Error::Protocol(
                            "framing sample limit reached".into(),
                        ));
                    }
                    samples += 1;
                    // Only YuNet crosses into the scoped processor. The rest
                    // of the Engine, including TFLite, stays on its owner thread.
                    let det = &mut self.det;
                    let report = session.process_frame(move |rgb| {
                        position_report(det, &rgb, pitch_neutral, viewfinder)
                    })?;
                    observer.report(report)?;
                }
                None => session.discard_frame()?,
            }
        }
    }
}

fn report_existing_rgb(observer: &dyn EnrollmentObserver, rgb: Option<&IdentityImage>) {
    observe_enrollment_framing(
        observer,
        rgb.map(|image| (image.face.bbox, image.width, image.height)),
    );
}

fn observe_enrollment_framing(
    observer: &dyn EnrollmentObserver,
    detection: Option<([f32; 4], u32, u32)>,
) {
    if observer.wants_framing() {
        observer.framing(
            detection.and_then(|(bbox, width, height)| framing_position(bbox, width, height)),
        );
    }
}

fn framing_position(
    bbox: [f32; 4],
    width: u32,
    height: u32,
) -> Option<irlume_common::FramingPosition> {
    let [x1, y1, x2, y2] = bbox;
    let (w, h) = (width as f32, height as f32);
    if width == 0
        || height == 0
        || !bbox.into_iter().all(f32::is_finite)
        || x1 >= x2
        || y1 >= y2
        || x2 <= 0.0
        || y2 <= 0.0
        || x1 >= w
        || y1 >= h
    {
        return None;
    }

    let bucket =
        |center: f32, extent: f32| ((center / extent).clamp(0.0, 1.0) * 10.0).round() as u8;
    let fraction = (x2 - x1) / w;
    Some(irlume_common::FramingPosition {
        x: bucket(x1.midpoint(x2), w),
        y: bucket(y1.midpoint(y2), h),
        size: if fraction < MIN_FRAC {
            0
        } else if fraction > FRAME_MAX_FRAC {
            2
        } else {
            1
        },
    })
}

fn position_report(
    det: &mut Detector,
    rgb: &irlume_camera::Frame,
    pitch_neutral: Option<f32>,
    viewfinder: bool,
) -> irlume_common::Result<irlume_common::PositionReport> {
    use irlume_common::PositionReport;
    const BRIGHT: f32 = 235.0;
    let view = align::RgbView {
        data: &rgb.data,
        width: rgb.width,
        height: rgb.height,
    };
    let faces = det.detect(&view)?;
    let top = top_detection(&faces);
    // NB: the framing guide is RGB-only so it stays fast enough to poll (the
    // IR burst would make each sample multi-second). IR readiness is checked
    // at the actual capture, not in the guide.
    let ir_ok = false;
    let (fw, fh) = (rgb.width as f32, rgb.height as f32);
    let Some(f) = top else {
        return Ok(PositionReport {
            ir_ok,
            guidance: "No face detected; look straight at the camera and center yourself".into(),
            ..Default::default()
        });
    };
    let [x1, y1, x2, y2] = f.bbox;
    let face_frac = (x2 - x1).max(0.0) / fw;
    let centered = ((x1 + x2) / 2.0 - fw / 2.0).abs() <= CENTER_TOL * fw
        && ((y1 + y2) / 2.0 - fh / 2.0).abs() <= CENTER_TOL * fh;
    let pose = irlume_vision::head_pose(&f.landmarks);
    let brightness = luma_in_bbox(&rgb.data, rgb.width, rgb.height, &f.bbox);

    // Quality starts at 100 and the first failing gate deducts by
    // severity: 45 for too-far (smallest face, least usable capture), 30
    // for the mid-tier framing/pose/darkness faults, 20 for over-bright
    // (the mildest; recognition still works under glare more often than
    // under the other faults).
    let mut q = 100i32;
    let mut guidance = "Hold still, looking good".to_string();
    let mut well = true;
    let (plo, phi) = pitch_band(pitch_neutral);
    let frontal = pose.yaw_asym <= FRAME_YAW_ASYM_MAX && (plo..=phi).contains(&pose.pitch_frac);
    // Live pose numbers for calibrating the framing bounds to a given camera
    // (`IRLUME_LOG=debug`); `neutral` is this user's calibrated centre (or -).
    irlume_common::dlog!("framing: yaw_asym={:.2} yaw_signed={:.2} pitch={:.2} band=[{:.2},{:.2}] neutral={} face_frac={:.2} bright={:.0}",
            pose.yaw_asym, pose.yaw_signed, pose.pitch_frac, plo, phi,
            pitch_neutral.map(|n| format!("{n:.2}")).unwrap_or_else(|| "-".into()), face_frac, brightness);
    if face_frac < MIN_FRAC {
        guidance = "Move closer".into();
        well = false;
        q -= 45;
    } else if face_frac > FRAME_MAX_FRAC {
        guidance = "Move back a little".into();
        well = false;
        q -= 30;
    } else if !centered {
        guidance = "Center your face in the frame".into();
        well = false;
        q -= 30;
    } else if !frontal {
        guidance = frontality_hint(&pose, pitch_neutral);
        well = false;
        q -= 30;
    } else if brightness < DIM {
        guidance = "Too dark: add light or face a window".into();
        well = false;
        q -= 30;
    } else if brightness > BRIGHT {
        guidance = "Too bright: reduce glare/backlight".into();
        well = false;
        q -= 20;
    }
    Ok(PositionReport {
        face: true,
        face_frac,
        centered,
        yaw_asym: pose.yaw_asym,
        pitch_frac: pose.pitch_frac,
        brightness,
        ir_ok,
        quality: q.clamp(0, 100) as u8,
        well_framed: well,
        guidance,
        viewfinder: if viewfinder {
            framing_position(f.bbox, rgb.width, rgb.height)
        } else {
            None
        },
    })
}

/// Framing-guide frontality bounds: deliberately STRICTER than the liveness
/// anti-spoof gate (yaw 0.40 / pitch 0.20–0.80). The wide liveness pitch band
/// meant a normal chin tilt never left "frontal", so "lift/lower your chin"
/// almost never fired, and by the time a tilt was steep enough to trip the
/// liveness band, the detector had already lost the face ("no face detected").
/// A tighter band makes the up/down cue fire at a MODERATE, still-detectable
/// tilt. Low pitch = looking up, high pitch = looking down (live-verified). A
/// below-eye-level laptop camera looks UP at the face, biasing neutral toward
/// the LOW (looking-up) end. This is the UNCALIBRATED bootstrap band, used only
/// until a user has ≥2 enrolled scans: it is deliberately WIDE so a FIRST
/// enrollment succeeds on any camera geometry: a below-eye laptop cam can read
/// a level face at ~0.72, an eye-level cam at ~0.45, so the window must span both
/// or first enroll could loop with no escape. Once calibrated, [`pitch_band`]
/// recentres a tighter `neutral ± PITCH_TOL` window on the user's own camera.
/// Yaw is camera-independent (0 = frontal on any rig) so it stays moderately tight.
const FRAME_YAW_ASYM_MAX: f32 = 0.36;
/// Face width as a fraction of frame width below which a face is too far
/// away to be useful. The framing guide's bar (`position_sample`), hoisted
/// module-level so the attempt situation line (#616 step 2) names `too far`
/// by the SAME bar the enrollment guide coaches to.
const MIN_FRAC: f32 = 0.12;
/// Face width relative to the frame at which the guide asks for more distance.
const FRAME_MAX_FRAC: f32 = 0.55;
/// Max face-center offset from frame center, fraction of frame size, before
/// the framing guide says `Center your face in the frame`; the situation
/// line's `off-center` uses it unchanged.
const CENTER_TOL: f32 = 0.18;
/// Mean face luma (0-255 BT.601) below which the framing guide says the face
/// is too dim; the situation line's `too dark` uses it unchanged.
const DIM: f32 = 55.0;
const FRAME_PITCH_MIN: f32 = 0.28;
const FRAME_PITCH_MAX: f32 = 0.75;
/// Half-width of the pitch window once the user's neutral is known. Tighter than
/// the wide bootstrap band because it's centred on the camera's actual level
/// reading; coaches a squarely-frontal capture without nagging a level face.
const PITCH_TOL: f32 = 0.13;

/// The pitch acceptance window: `neutral ± PITCH_TOL` once this user has a
/// calibrated neutral (from prior enrollment scans), else the hand-tuned global
/// default. Shared by the guide and the capture gate so they never disagree.
fn pitch_band(pitch_neutral: Option<f32>) -> (f32, f32) {
    match pitch_neutral {
        Some(n) => (n - PITCH_TOL, n + PITCH_TOL),
        None => (FRAME_PITCH_MIN, FRAME_PITCH_MAX),
    }
}

/// True when a head pose is squarely-frontal enough to enroll: the capture-time
/// gate (in [`Engine::capture_scan_loop`]) and the guide's `well_framed` share these
/// bounds (and the same `pitch_neutral`), so what the guide coaches to is exactly
/// what gets saved.
fn frontal_signals(s: &Signals, pitch_neutral: Option<f32>) -> bool {
    let (lo, hi) = pitch_band(pitch_neutral);
    s.head_yaw_asym <= FRAME_YAW_ASYM_MAX && (lo..=hi).contains(&s.head_pitch_frac)
}

/// Turn a non-frontal head pose into a directional enrollment instruction, told
/// in the USER's own frame. On irlume's non-mirrored capture, nose-toward-image-
/// left (`yaw_signed < 0`) means the person is looking to THEIR right, so we ask
/// them to turn left. For pitch (live-verified): a LOW `pitch_frac` means the
/// nose has risen toward the eye line = looking UP → ask them to lower the chin;
/// a HIGH `pitch_frac` means looking DOWN → ask them to lift the chin. When both
/// axes are off the more-severe one wins, so the user is corrected on one thing
/// at a time instead of being bounced around.
fn frontality_hint(pose: &irlume_vision::HeadPose, pitch_neutral: Option<f32>) -> String {
    let (lo, hi) = pitch_band(pitch_neutral);
    let mid = (lo + hi) / 2.0;
    let yaw_off = pose.yaw_asym > FRAME_YAW_ASYM_MAX;
    let pitch_off = pose.pitch_frac < lo || pose.pitch_frac > hi;
    let yaw_sev = pose.yaw_asym / FRAME_YAW_ASYM_MAX;
    let pitch_sev = (pose.pitch_frac - mid).abs() / ((hi - lo) / 2.0);
    if yaw_off && (!pitch_off || yaw_sev >= pitch_sev) {
        // Nose toward image-left → looking to their right → turn left, and vice versa.
        if pose.yaw_signed < 0.0 {
            "Turn your head left to face the camera".into()
        } else {
            "Turn your head right to face the camera".into()
        }
    } else if pose.pitch_frac < lo {
        // Below neutral = nose toward eye line = looking up → bring the chin down.
        "Lower your chin, look down a little".into()
    } else if pose.pitch_frac > hi {
        // Above neutral = nose toward mouth = looking down → bring the chin up.
        "Lift your chin, look up a little".into()
    } else {
        "Look straight at the camera".into()
    }
}

/// Mean BT.601 luma (0–255) of the RGB8 face region.
fn luma_in_bbox(rgb: &[u8], w: u32, h: u32, bbox: &[f32; 4]) -> f32 {
    let x1 = (bbox[0].max(0.0) as u32).min(w);
    let y1 = (bbox[1].max(0.0) as u32).min(h);
    let x2 = (bbox[2].max(0.0) as u32).min(w);
    let y2 = (bbox[3].max(0.0) as u32).min(h);
    let (mut sum, mut n) = (0f64, 0u64);
    for y in y1..y2 {
        for x in x1..x2 {
            let i = ((y * w + x) * 3) as usize;
            if i + 2 < rgb.len() {
                sum +=
                    0.299 * rgb[i] as f64 + 0.587 * rgb[i + 1] as f64 + 0.114 * rgb[i + 2] as f64;
                n += 1;
            }
        }
    }
    if n == 0 {
        0.0
    } else {
        (sum / n as f64) as f32
    }
}

/// What [`Engine::enroll_profile`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum EnrollOutcome {
    /// A new face profile was created. `ambient_lit` counts the scans whose
    /// IR burst the room at least half lit ([`AMBIENT_LIT_SHARE`]): above
    /// zero, dark-room login is unverified for this enrollment (#312).
    New {
        name: String,
        scans: usize,
        ambient_lit: usize,
        coverage: irlume_common::ProfileCoverage,
    },
    /// The captured face already owned `name`, so the capture was added to that
    /// profile instead (`added` new scans, `total` scans now) and the
    /// per-enrollment calibration was refitted. This is what makes `irlume
    /// enroll` idempotent for the same person: a face can never own two
    /// profiles, so merging is always what the user meant. It is also the
    /// 0.2.0 upgrade remedy (fresh current-space scans revive dark/dim login
    /// after an embedding-space change strands the old IR templates).
    Merged {
        name: String,
        /// Remaining scans allowed in the LOADED recognizer's space.
        room: usize,
        added: usize,
        total: usize,
        /// Names of the scans this capture appended, so a caller can undo the
        /// merge by deleting exactly them (the TUI does this on a declined
        /// "add to the existing profile?" confirm).
        added_scans: Vec<String>,
        /// Scans among `added` whose IR burst the room at least half lit
        /// ([`AMBIENT_LIT_SHARE`]); above zero, dark-room login is
        /// unverified for the new scans (#312).
        ambient_lit: usize,
        coverage: irlume_common::ProfileCoverage,
    },
}

/// Decide what an enroll capture means. `Ok(None)`: novel face, create the new
/// profile. `Ok(Some(name))`: the face already owns `name`; merge the capture
/// into that profile (a face can never own two profiles, so refusing would
/// only force the user to redo this by hand via add-scan). `Err`: the capture
/// matched two different profiles (two people in frame across the scans).
fn enroll_merge_target(
    enr: &irlume_core::storage::Enrollment,
    captured_rgb: &[&[f32]],
    embed_space: &str,
    threshold: f32,
) -> irlume_common::Result<Option<String>> {
    let mut hit: Option<String> = None;
    for rgb in captured_rgb {
        let Some((other, _score)) = colliding_profile(enr, rgb, None, embed_space, threshold)
        else {
            continue;
        };
        match &hit {
            Some(first) if *first != other => {
                return Err(irlume_common::Error::Protocol(format!(
                    "the captured scans match two different profiles ('{first}' and '{other}'); \
                     re-run enrollment with one person in frame"
                )));
            }
            Some(_) => {}
            None => hit = Some(other),
        }
    }
    Ok(hit)
}

/// Why a capture that came back short must be refused, or `None` when it is
/// complete.
///
/// `capture_scans` is best-effort and may return fewer scans than asked for.
/// A partial save would report success while leaving the recognizer
/// under-enrolled, so the refusal happens before anything is written, exactly
/// as enrollment does. A value because the capture it guards sits behind a
/// camera, so this is the only shape a test can observe.
/// What an enrolment capture loop OBSERVED, kept so a loop that captures
/// nothing can say why without guessing (#389).
/// What the solo RGB starvation probe found after the held sessions were
/// released (#389, #100).
#[derive(Clone, Copy, Debug, PartialEq)]
struct StarvationProbeResult {
    /// The probe confirmed the camera was dimming under concurrent load.
    confirmed: bool,
    /// The mean of the held (concurrent) RGB frames from the enrolment loop.
    held_mean: f32,
    /// The mean of the solo RGB frame captured after releasing the sessions.
    solo_mean: f32,
}

// No `Eq`: the brightness sum is an f32. `PartialEq` is what the tests compare
// with, and an exact comparison is right for them because every value they use
// is constructed literally rather than accumulated.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct CaptureShape {
    /// Each assessment held paired streams, which suppresses the
    /// cross-spectrum self-heal in [`self_heal_may_recapture`]. It matters to
    /// the message because on the OTHER path the self-heal recaptures RGB
    /// standalone and reassigns `rgb_top`, so an IR-only attempt there means
    /// RGB found no face with the sensor to itself, which rules concurrent
    /// starvation out rather than in.
    held_sessions: bool,
    /// Attempts made. Distinguishes "every attempt looked like this" from
    /// "one did", and a zero here means the loop never ran.
    attempts: usize,
    /// Whole-frame RGB brightness summed over the attempts, so a mean can be
    /// taken without keeping every reading. Only meaningful alongside
    /// `attempts`, and only used when every attempt had the IR-only shape.
    rgb_mean_sum: f32,
    /// Attempts holding an IR embedding and no RGB one. This is the
    /// dark-login shape [`uncertain_short_circuits`] is named for, and on the
    /// held path it is ALSO the shape a camera makes when streaming both
    /// sensors starves its RGB node. Nothing here separates the two.
    ir_only_attempts: usize,
    /// CONSECUTIVE (not total) attempts with the IR-only shape. A clean
    /// attempt (RGB found a face) resets this to zero. This is the trigger for
    /// the process-local capture-mode breaker (#100): three consecutive
    /// IR-only attempts within one held enrolment loop, followed by the solo
    /// probe and A/B/A confirmation of concurrent signal loss.
    consecutive_ir_only: usize,
    /// Live frontal enrollment attempts rejected because the RGB face region
    /// fell below [`ENROLL_MIN_LAPLACIAN_VAR`].
    blurry_rejections: usize,
}

impl CaptureShape {
    /// Fold another loop's observations into this one.
    ///
    /// One enrolment can run the loop twice: a probe scan, then a top-up. The
    /// message says "on every attempt", and every attempt means every attempt
    /// of the ENROLMENT, so the counts sum. Replacing instead of folding let a
    /// run whose probe captured an RGB face, which it must have to reach the
    /// top-up at all, still report that the colour sensor found none.
    ///
    /// `held_sessions` ANDs because the diagnosis needs every contributing loop
    /// to have suppressed the self-heal. One fallback loop in the operation
    /// means the standalone RGB recapture ran for those attempts and found no
    /// face with the sensor to itself, which argues against starvation.
    fn include(&mut self, other: Self) {
        if self.attempts == 0 {
            // Nothing observed yet. ANDing `held_sessions` against a default
            // that has never seen a loop would zero it on the first fold and
            // the hint could never fire.
            *self = other;
            return;
        }
        self.held_sessions &= other.held_sessions;
        self.attempts += other.attempts;
        self.ir_only_attempts += other.ir_only_attempts;
        self.rgb_mean_sum += other.rgb_mean_sum;
        // The LAST loop's consecutive streak is the one that matters: the
        // top-up loop runs after the probe loop, and the breaker needs the
        // streak from the loop that just failed. Summing would let the probe
        // loop's streak (which was broken by a successful probe capture) pad
        // the top-up loop's, overcounting.
        self.consecutive_ir_only = other.consecutive_ir_only;
        self.blurry_rejections += other.blurry_rejections;
    }
}

/// Fold one attempt's outcome into the running shape.
///
/// Takes the embeddings themselves rather than two bools. Two `bool` arguments
/// would let a swapped call site compile and invert the meaning silently, and a
/// mutation proved no test could catch that; these two types differ, so the
/// swap is a compile error instead. It takes them rather than the whole
/// `Assessment` so it can be tested without a camera.
fn observe_attempt(
    shape: &mut CaptureShape,
    rgb_embedding: Option<&[f32; EMBED_DIM]>,
    ir_embedding: Option<&Vec<f32>>,
    rgb_frame_mean: f32,
) {
    shape.attempts += 1;
    shape.rgb_mean_sum += rgb_frame_mean;
    // The dark-login shape. An attempt with NEITHER embedding saw no face at
    // all, which is the ordinary framing failure and not this.
    if ir_embedding.is_some() && rgb_embedding.is_none() {
        shape.ir_only_attempts += 1;
        shape.consecutive_ir_only = shape.consecutive_ir_only.saturating_add(1);
    } else if rgb_embedding.is_some() {
        // A clean capture (RGB found a face) is direct counter-evidence: reset
        // the consecutive streak. An attempt with neither embedding is a
        // framing failure that says nothing about the camera, so it is neutral.
        shape.consecutive_ir_only = 0;
    }
}

/// Did a solo RGB frame, taken after the held sessions were released, come back
/// bright with a face where the held attempts came back dark without one (#389)?
///
/// ⛔ This does NOT establish that concurrency caused the difference, and the
/// message it feeds must not say so. Nothing here records that the light, the
/// framing or the person stayed the same between the two observations: a lamp
/// switching on, or the subject stepping back into frame, produces this reading
/// with no camera fault at all. What it establishes is that two captures
/// seconds apart, one overlapped and one not, disagreed.
///
/// That is still worth having, because it is the shape a camera that cannot
/// sustain both streams makes, and because `camera-tune` measures the thing
/// directly. It is not worth asserting a cause over.
///
/// While both streams run, an unlit room and a starved RGB interface are the
/// same reading: no RGB face, IR face present. They differ after the release,
/// and the three clauses below are `irlume_camera`'s own contention rule,
/// reused rather than reinvented.
///
/// Measured on a NexiGo HelloCam N930W, 2026-08-10, ten runs across three
/// conditions, `frame_mean` throughout so these constants are compared against
/// the statistic they were fitted to:
///
/// | condition | held mean | solo | verdict |
/// |---|---|---|---|
/// | lit room, starved | 51.7, 51.1 | face at 0.95, mean 146.9 | confirms |
/// | dark room | 46.5 to 47.2 | no face, mean 18.0 | refuses |
/// | healthy module (ASUS), lit | 160 to 163, face in 6 of 6 | face, mean 157 | refuses |
///
/// The dark room is refused twice over, which is why this does not rest on the
/// brightness floor alone: with the emitter firing during the held phase its
/// light leaks into the RGB sensor, so the held frames read BRIGHTER than the
/// solo one (46.6 against 18.0) and the dimming clause fails on its own.
fn solo_probe_confirms_starvation(held_mean: f32, solo_mean: f32, solo_found_face: bool) -> bool {
    solo_found_face
        && solo_mean >= irlume_camera::CONCLUSIVE_SCENE_BRIGHTNESS
        && held_mean < solo_mean * irlume_camera::CONCURRENT_SIGNAL_FLOOR
}

/// The second reading to offer when an enrolment captured nothing, or `None`
/// when the evidence does not support offering one (#389).
///
/// Deliberately an ADDITION to the lighting advice at every call site, never a
/// replacement. The two causes are indistinguishable from here: an unlit room
/// and a camera dimming its colour stream under concurrent load both produce
/// an IR face with no RGB face, and this repository already records the first
/// one observed live (`uncertain_short_circuits`, rgb faces=0 / ir faces=1 at
/// 0.92). Naming only the camera would assert a cause the code cannot
/// establish, and dropping the room advice would be wrong far more often,
/// since the shipped capture default is sequential and only a stored
/// `concurrent` verdict reaches the starvation case at all.
///
/// The remedy says "in a lit room" on purpose. Retention reads 121%, 122% and
/// 126% at an RGB mean of 17, which is arithmetic on noise rather than a camera
/// gaining signal. `camera-tune` now refuses to store that weak evidence, and
/// the qualifier tells the user how to produce a conclusive measurement.
fn concurrent_starvation_hint(shape: CaptureShape) -> Option<&'static str> {
    // Held path only, and only when EVERY attempt had the shape. One attempt
    // out of ten is a user who blinked or turned away; ten out of ten on a
    // held pair is the structural case #389 measured, where the loop cannot
    // recover because each attempt fails identically.
    let every_attempt = shape.attempts > 0 && shape.ir_only_attempts == shape.attempts;
    (shape.held_sessions && every_attempt).then_some(
        "The infrared sensor found a face on every attempt and the colour sensor found none. \
         If the room was lit, this camera may be dimming its colour stream while both sensors \
         run; re-run `sudo irlume camera-tune` in a lit room to re-measure it.",
    )
}

/// The advice tail every enrolment capture failure ends with.
///
/// One function because all three failure sites say the same thing and drifted
/// apart is how one of them keeps blaming the room after the others learn not
/// to. The lighting clause is unconditional; [`concurrent_starvation_hint`]
/// only ever appends.
fn capture_advice(shape: CaptureShape, solo_probe: Option<StarvationProbeResult>) -> String {
    // A refutation is deliberately treated as no probe at all. It would
    // otherwise DELETE a correct hint on the strength of an observation that
    // may have tested a different scene: a user who turned away before the solo
    // frame refutes a camera that really is starving. Only the confirming
    // direction changes anything, and even that names an observation rather
    // than a cause.
    match solo_probe.filter(|r| r.confirmed) {
        // The probe ran and confirmed it. The lighting clause is DROPPED here,
        // which #414 forbade for good reason at the time: darkness and
        // contention were the same reading, so naming one asserted a cause the
        // code could not establish. A confirmation now includes
        // `solo_mean >= CONCLUSIVE_SCENE_BRIGHTNESS`, so the room being lit is
        // measured rather than assumed, and telling this user to check their
        // lighting would send them after the wrong thing.
        // The light comes FIRST, and that ordering is measured rather than
        // stylistic. On a healthy camera in a dark room with a lamp coming on
        // between the two captures, this branch fires wrongly: 4 runs of 4 on
        // 2026-08-10, held 28.9 to 31.8 with no face, solo 163 with one. Naming
        // the camera first would put the wrong cause at the front of the
        // sentence in every one of them. The second held phase that WOULD
        // separate the two is the A/B/A check used before tripping runtime
        // health; the diagnostic message itself asserts only the observations.
        Some(_) => String::from(
            "the colour frame was dark on every attempt while both sensors were streaming, and \
             a capture taken straight afterwards with only the colour sensor running found a \
             face. If the light changed between those two moments, that is the explanation. If \
             it did not, this is the shape of a camera that cannot sustain both streams, and \
             `sudo irlume camera-tune` in a lit room measures that directly",
        ),
        // Not confirmed, whether the probe refuted it or never ran. Unchanged
        // from #414: offer both readings, assert neither. Starvation and
        // dark/IR-only shortfalls take priority over blur advice.
        None => {
            if let Some(hint) = concurrent_starvation_hint(shape) {
                format!("check lighting and framing. {hint}")
            } else if shape.blurry_rejections > 0
                && shape.blurry_rejections >= shape.ir_only_attempts
            {
                String::from("frames were too blurry; hold still and keep the camera in focus")
            } else {
                String::from("check lighting and framing")
            }
        }
    }
}

fn short_capture_refusal(
    got: usize,
    want: usize,
    shape: CaptureShape,
    solo_probe: Option<StarvationProbeResult>,
) -> Option<String> {
    (got < want).then(|| {
        let scans = if got == 1 { "scan" } else { "scans" };
        let advice = capture_advice(shape, solo_probe);
        format!("only {got} live {scans} captured (need {want}); nothing was saved, {advice}")
    })
}

/// How many more scans this profile may hold for `space`.
///
/// Saturating, and counted per recognizer: a profile may legally hold the
/// limit under each of several recognizers (#288), so subtracting the total
/// from the limit underflows once a second model's templates exist. Every
/// site that decides room uses this one function, because the enroll merge
/// path had two more subtractions that the first cut of the per-space change
/// missed entirely.
fn scan_room_in(profile: &irlume_core::storage::FaceProfile, space: &str) -> usize {
    irlume_core::storage::MAX_SCANS_PER_PROFILE.saturating_sub(profile.scans_in(space))
}

/// The first captured scan whose face belongs to a DIFFERENT profile, if any.
///
/// Every capture is checked, not just the first, so a second person stepping
/// into frame partway through an add-scan session is caught; the enroll path
/// checks its whole capture for the same reason. Extracted as a value because
/// the loop it guards sits behind a camera, so this is the only shape a test
/// can observe.
fn foreign_owner_in_capture(
    enr: &irlume_core::storage::Enrollment,
    captured_rgb: &[&[f32]],
    exclude: &str,
    embed_space: &str,
    threshold: f32,
) -> Option<(String, f32)> {
    captured_rgb
        .iter()
        .find_map(|rgb| colliding_profile(enr, rgb, Some(exclude), embed_space, threshold))
}

/// Best-matching OTHER profile for `probe` (excluding `exclude`), if it reaches
/// the identity threshold, i.e. this face already belongs to a different
/// profile. Stops the same person's scans being split across profiles (which
/// would corrupt recognition and the 1:N unlock model).
fn colliding_profile(
    enr: &irlume_core::storage::Enrollment,
    probe: &[f32],
    exclude: Option<&str>,
    embed_space: &str,
    threshold: f32,
) -> Option<(String, f32)> {
    let mut best: Option<(String, f32)> = None;
    for p in &enr.profiles {
        if Some(p.name.as_str()) == exclude {
            continue;
        }
        for s in &p.scans {
            // A template from another recognizer is in a foreign embedding
            // space; a cosine against it could merge a stranger's scans into
            // this profile or reject a legitimate add-scan, so it does not
            // get compared at all.
            if !irlume_core::storage::recognizer_space_matches(
                s.embed_space.as_deref(),
                embed_space,
            ) {
                continue;
            }
            let c = align::cosine(probe, &s.rgb);
            if c >= threshold && best.as_ref().is_none_or(|b| c > b.1) {
                best = Some((p.name.clone(), c));
            }
        }
    }
    best
}

/// Mean luma (0–255) and the fraction of near-white ("hot") pixels inside `bbox`
/// of an RGB image. The hot fraction is a basic RGB-PAD cue: emissive screens
/// and glossy prints blow out highlights, so an unusually high fraction is a
/// Mean RGB luma and specular fraction inside `bbox` only when `bbox` is finite,
/// overlaps at least one in-frame integer pixel, and `rgb` holds the full
/// `w * h * 3` buffer. Returns `None` instead of a `0.0` sentinel on absent,
/// degenerate, off-frame, or truncated inputs.
fn rgb_luma_stats_opt(rgb: &[u8], w: u32, h: u32, bbox: &[f32; 4]) -> Option<(f32, f32)> {
    if !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }
    let total_bytes = usize::try_from(w)
        .ok()?
        .checked_mul(usize::try_from(h).ok()?)?
        .checked_mul(3)?;
    if rgb.len() < total_bytes {
        return None;
    }
    let x1 = (bbox[0].max(0.0) as u32).min(w);
    let y1 = (bbox[1].max(0.0) as u32).min(h);
    let x2 = (bbox[2].max(0.0) as u32).min(w);
    let y2 = (bbox[3].max(0.0) as u32).min(h);
    if x1 >= x2 || y1 >= y2 {
        return None;
    }
    let (mut sum, mut n, mut hot) = (0u64, 0u64, 0u64);
    for y in y1..y2 {
        for x in x1..x2 {
            let i = ((y * w + x) * 3) as usize;
            let luma =
                (rgb[i] as u32 * 299 + rgb[i + 1] as u32 * 587 + rgb[i + 2] as u32 * 114) / 1000;
            sum += luma as u64;
            if luma >= 250 {
                hot += 1;
            }
            n += 1;
        }
    }
    if n == 0 {
        return None;
    }
    let mean = sum as f32 / n as f32;
    let spec = hot as f32 / n as f32;
    (mean.is_finite() && spec.is_finite()).then_some((mean, spec))
}

/// (deterrent-grade) screen/glare signal.
#[cfg(test)]
fn rgb_luma_stats(rgb: &[u8], w: u32, h: u32, bbox: &[f32; 4]) -> (f32, f32) {
    rgb_luma_stats_opt(rgb, w, h, bbox).unwrap_or((0.0, 0.0))
}

/// Mean Rec.601 luma across the outer left 15% and outer right 15% border
/// columns of an RGB frame, used for backlighting detection in live coaching.
fn rgb_outer_lr_luma_mean(rgb: &[u8], w: u32, h: u32) -> Option<f32> {
    let total_bytes = (w as usize).checked_mul(h as usize)?.checked_mul(3)?;
    if w < 2 || h == 0 || rgb.len() < total_bytes {
        return None;
    }
    let border_w = ((w as f32 * 0.15).round() as u32).max(1).min(w / 2);
    let right_start = w - border_w;
    let (mut sum, mut n) = (0u64, 0u64);
    for y in 0..h {
        let row = (y as usize) * (w as usize) * 3;
        for x in (0..border_w).chain(right_start..w) {
            let i = row + (x as usize) * 3;
            let luma =
                (rgb[i] as u32 * 299 + rgb[i + 1] as u32 * 587 + rgb[i + 2] as u32 * 114) / 1000;
            sum += luma as u64;
            n += 1;
        }
    }
    (n > 0).then(|| sum as f32 / n as f32)
}

/// Compute `(face_luma, outer_lr_mean)` for backlighting coaching only when
/// `face` is finite, above `MIN_FACE_SCORE`, passes `mesh_box_valid`, and
/// overlaps at least one in-frame integer pixel so an off-frame or zero-area
/// detection's `0.0` fallback can never fabricate backlighting contrast.
fn rgb_backlight_contrast_for_guidance(
    rgb: &[u8],
    w: u32,
    h: u32,
    face: Option<&Detection>,
    face_luma: f32,
) -> Option<(f32, f32)> {
    let face = face.filter(|f| guidance::valid_face_box(f, w, h))?;
    let x1 = (face.bbox[0].max(0.0) as u32).min(w);
    let y1 = (face.bbox[1].max(0.0) as u32).min(h);
    let x2 = (face.bbox[2].max(0.0) as u32).min(w);
    let y2 = (face.bbox[3].max(0.0) as u32).min(h);
    if x1 >= x2 || y1 >= y2 {
        return None;
    }
    rgb_outer_lr_luma_mean(rgb, w, h).map(|outer_mean| (face_luma, outer_mean))
}

/// Gate IR upper flanking-band glare coaching strictly to raw unsubtracted
/// single or `Selected` burst frames with an in-frame integer-area IR face
/// detection so a sub-pixel bbox's `0.0` `mean_in_bbox` fallback can never
/// fabricate `CoachingReason::TooBright` on a normal indoor frame.
#[expect(
    clippy::too_many_arguments,
    reason = "pure testable guard matching rgb_backlight_contrast_for_guidance"
)]
fn ir_upper_flank_glare_for_guidance(
    enabled: bool,
    ambient_subtract_applied: bool,
    has_saturation_frame: bool,
    aggregate_selection: Option<irlume_camera::frame_provenance::ContributorSelection>,
    raw_ir: &[u8],
    w: u32,
    h: u32,
    face: Option<&Detection>,
    face_luma: f32,
) -> bool {
    let raw_unsubtracted = !ambient_subtract_applied
        && !has_saturation_frame
        && match aggregate_selection {
            None => true,
            Some(irlume_camera::frame_provenance::ContributorSelection::Selected { .. }) => true,
            Some(
                irlume_camera::frame_provenance::ContributorSelection::ReducedOverAll
                | irlume_camera::frame_provenance::ContributorSelection::Subtracted { .. },
            ) => false,
        };
    if !enabled || !raw_unsubtracted {
        return false;
    }
    let Some(face) = face.filter(|f| guidance::valid_face_box(f, w, h)) else {
        return false;
    };
    let x1 = (face.bbox[0].max(0.0) as u32).min(w);
    let y1 = (face.bbox[1].max(0.0) as u32).min(h);
    let x2 = (face.bbox[2].max(0.0) as u32).min(w);
    let y2 = (face.bbox[3].max(0.0) as u32).min(h);
    if x1 >= x2 || y1 >= y2 {
        return false;
    }
    guidance::ir_upper_flank_glare(raw_ir, w, h, face.bbox, face_luma)
}

/// Mean grey level (0-255) inside `bbox` of a `w`x`h` 8-bit IR frame only when
/// `bbox` is finite, overlaps at least one in-frame integer pixel, and `grey`
/// holds at least `w * h` bytes. Returns `None` instead of a `0.0` sentinel on
/// degenerate, off-frame, non-finite, or truncated inputs.
fn mean_in_bbox_opt(grey: &[u8], w: u32, h: u32, bbox: &[f32; 4]) -> Option<f32> {
    if !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }
    let total = usize::try_from(w)
        .ok()?
        .checked_mul(usize::try_from(h).ok()?)?;
    if grey.len() < total {
        return None;
    }
    let x1 = (bbox[0].max(0.0) as u32).min(w);
    let y1 = (bbox[1].max(0.0) as u32).min(h);
    let x2 = (bbox[2].max(0.0) as u32).min(w);
    let y2 = (bbox[3].max(0.0) as u32).min(h);
    if x1 >= x2 || y1 >= y2 {
        return None;
    }
    let (mut sum, mut n) = (0u64, 0u64);
    for y in y1..y2 {
        for x in x1..x2 {
            sum += grey[(y * w + x) as usize] as u64;
            n += 1;
        }
    }
    if n == 0 {
        return None;
    }
    let mean = sum as f32 / n as f32;
    mean.is_finite().then_some(mean)
}

/// Mean grey level (0-255) inside `bbox` of a `w`x`h` 8-bit IR frame; the
/// bbox is clamped to the frame. Returns 0.0 for a degenerate region or a
/// frame shorter than `w*h`.
pub fn mean_in_bbox(grey: &[u8], w: u32, h: u32, bbox: &[f32; 4]) -> f32 {
    mean_in_bbox_opt(grey, w, h, bbox).unwrap_or(0.0)
}

/// Active-strobe differential contrast measured over a detected IR face box
/// between a raw metadata-lit frame and its adjacent metadata-dark partner
/// (`lit.saturating_sub(dark)`). Recorded for fleet telemetry before any PAD
/// gating threshold is chosen: an unsynchronized emissive NIR display emits
/// the spoofed face in both phases, collapsing `diff_std` and `contrast_keep`
/// near zero while a 3D face under the camera's 850 nm strobe retains relief.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StrobeDifferential {
    /// Mean of `lit.saturating_sub(dark)` inside the clamped face box.
    pub diff_mean: f32,
    /// Spatial standard deviation of `lit.saturating_sub(dark)` inside the box.
    pub diff_std: f32,
    /// Spatial standard deviation of the raw `lit` frame inside the box.
    pub lit_std: f32,
    /// Ratio `diff_std / lit_std` (`0.0` when `lit_std < 1.0`).
    pub contrast_keep: f32,
}

/// Compute [`StrobeDifferential`] over `bbox` from a raw metadata-lit frame
/// and its adjacent metadata-dark partner. Returns `None` when dimensions,
/// buffer lengths, or `bbox` coordinates are invalid or yield zero pixels.
pub fn strobe_differential_in_bbox(
    lit_raw: &[u8],
    dark: &[u8],
    w: u32,
    h: u32,
    bbox: &[f32; 4],
) -> Option<StrobeDifferential> {
    if w == 0 || h == 0 || !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }
    let expected = (w as usize).checked_mul(h as usize)?;
    if lit_raw.len() < expected || dark.len() < expected {
        return None;
    }
    let x1 = (bbox[0].max(0.0) as u32).min(w);
    let y1 = (bbox[1].max(0.0) as u32).min(h);
    let x2 = (bbox[2].max(0.0) as u32).min(w);
    let y2 = (bbox[3].max(0.0) as u32).min(h);
    if x1 >= x2 || y1 >= y2 {
        return None;
    }
    let (mut sum_lit, mut sum_lit_sq, mut sum_diff, mut sum_diff_sq) = (0u64, 0u64, 0u64, 0u64);
    let mut n = 0u64;
    for y in y1..y2 {
        let row = (y as usize) * (w as usize);
        for x in x1..x2 {
            let idx = row + x as usize;
            let l = u64::from(lit_raw[idx]);
            let d = u64::from(lit_raw[idx].saturating_sub(dark[idx]));
            sum_lit += l;
            sum_lit_sq += l * l;
            sum_diff += d;
            sum_diff_sq += d * d;
            n += 1;
        }
    }
    if n == 0 {
        return None;
    }
    let nf = n as f64;
    let lit_mean = sum_lit as f64 / nf;
    let diff_mean = sum_diff as f64 / nf;
    let lit_std = ((sum_lit_sq as f64 / nf) - lit_mean * lit_mean)
        .max(0.0)
        .sqrt();
    let diff_std = ((sum_diff_sq as f64 / nf) - diff_mean * diff_mean)
        .max(0.0)
        .sqrt();
    let contrast_keep = if lit_std >= 1.0 {
        diff_std / lit_std
    } else {
        0.0
    };
    Some(StrobeDifferential {
        diff_mean: diff_mean as f32,
        diff_std: diff_std as f32,
        lit_std: lit_std as f32,
        contrast_keep: contrast_keep as f32,
    })
}

/// Fraction (0-1) of pixels at or above `white` inside `bbox`: how much of the
/// face region the sensor clipped.
///
/// `white` comes from the capture rather than from here, because what counts
/// as the ceiling depends on the negotiated format: a native 8-bit grey clips
/// at 255, limited-range YUV puts nominal white at 235, and the Y16 family is
/// rescaled by a shift taken from the frame's own maximum, so a decoded 255
/// there means "the brightest pixel in this frame" and not a clipped sensor.
/// See `IrCaptureStats::white_level`.
///
/// A clipped centre cannot read brighter than a clipped rim, so saturation
/// compresses [`center_edge_ratio`] toward 1 exactly as an ambient pedestal
/// does. irlume guards the ambient end (`IR_AMBIENT_FLOOD`) and has nothing at
/// this one, and the recorded corpora show the case is reachable: in both
/// `depth_real_*` sessions the first capture read ~235 mean with a ratio of
/// 1.06 and 1.12, against a 1.03 spoof floor and 1.19-1.42 for every later
/// capture (#221). The whole-frame equivalent already exists in the camera
/// crate; this is the face region, which is what the cues are measured on.
pub fn saturated_frac_in_bbox(grey: &[u8], w: u32, h: u32, bbox: &[f32; 4], white: u8) -> f32 {
    // Same guard and clamping as mean_in_bbox: a truncated frame degrades to
    // 0.0 rather than panicking the daemon.
    if grey.len() < (w as usize).saturating_mul(h as usize) {
        return 0.0;
    }
    // Both corners clamp to the frame, so a box wholly past the right or
    // bottom edge collapses to an empty region and measures nothing, which is
    // what it saw. `mean_in_bbox` and its siblings clamp the same way since
    // #225; before that they left a one-pixel strip of an unrelated edge.
    let x1 = (bbox[0].max(0.0) as u32).min(w);
    let y1 = (bbox[1].max(0.0) as u32).min(h);
    let x2 = (bbox[2].max(0.0) as u32).min(w);
    let y2 = (bbox[3].max(0.0) as u32).min(h);
    let (mut clipped, mut n) = (0u64, 0u64);
    for y in y1..y2 {
        for x in x1..x2 {
            if grey[(y * w + x) as usize] >= white {
                clipped += 1;
            }
            n += 1;
        }
    }
    if n == 0 {
        0.0
    } else {
        clipped as f32 / n as f32
    }
}

/// [`Signals::ir_saturated_frac`] for a capture, or `None` when the reading
/// cannot be taken: no face was detected, or the negotiated format cannot say
/// where its ceiling is (`white` is `None`).
///
/// Both absences are the same kind of fact, and neither is zero clipping. A
/// corpus recording 0.0 for "not measured" would answer #221 wrongly on
/// exactly the cameras where the question is hardest to see.
pub fn saturated_frac_of(
    grey: &[u8],
    w: u32,
    h: u32,
    bbox: Option<&[f32; 4]>,
    white: Option<u8>,
) -> Option<f32> {
    Some(saturated_frac_in_bbox(grey, w, h, bbox?, white?))
}

/// Shadow-only evaluation of the rail-independent, eye-masked radius-2
/// flat-cross saturation detector over the raw pre-decode IR gate frame.
/// Never alters `ir_ceiling_known`, `ir_saturated_frac`, or any PAD/exposure
/// decision (`#358` / ADR-0031).
#[must_use]
pub fn flat_cross_of(
    raw_snapshot: Option<&irlume_camera::RawIrFrameSnapshot>,
    ir_face: Option<&irlume_vision::Detection>,
) -> Option<irlume_camera::FlatCrossSaturation> {
    let snapshot = raw_snapshot?;
    let face = ir_face?;
    let landmarks = face.landmarks.map(|(x, y)| [x, y]);
    irlume_camera::flat_cross::evaluate_flat_cross_saturation(snapshot, &face.bbox, &landmarks)
}

/// Face width as a fraction of frame width: the framing guide's `face_frac`,
/// computed from a detection box so the liveness path can record the same
/// quantity the guide judges seating distance by (#174).
pub fn bbox_width_frac(bbox: &[f32; 4], frame_width: u32) -> f32 {
    if frame_width == 0 {
        return 0.0;
    }
    (bbox[2] - bbox[0]).max(0.0) / frame_width as f32
}

/// `Signals::face_frac` for a capture: the top detection's width fraction, or
/// 0.0 when nothing was detected.
///
/// Separated from the two call sites so the DECISION (no face means no
/// distance signal, not a fabricated one) is a value a test can construct.
/// What remains untestable off hardware is only which frame each caller
/// hands in, one expression per path.
pub fn face_frac_of(bbox: Option<&[f32; 4]>, frame_width: u32) -> f32 {
    bbox.map(|b| bbox_width_frac(b, frame_width)).unwrap_or(0.0)
}

/// The IR center/edge cue: ratio of the center-box mean to the edge-ring mean
/// of the IR face crop (grey 0-255). A real 3D face lit by the near-coaxial
/// emitter is brighter at the center/nose and falls off at the rim (ratio
/// above 1); a flat matte screen/photo reads ~1. This is a brightness ratio,
/// not a range measurement: a glossy print with a hot specular center clears
/// it (docs/pad-results/2026-06-30-ir-liveness-selftest.md), which is why it is
/// one cue and not a liveness proof. Returns 0.0 on a degenerate bbox or a
/// near-black edge (no signal, never inf).
pub fn center_edge_ratio(grey: &[u8], w: u32, h: u32, bbox: &[f32; 4]) -> f32 {
    let (bw, bh) = (bbox[2] - bbox[0], bbox[3] - bbox[1]);
    if bw <= 4.0 || bh <= 4.0 {
        return 0.0;
    }
    let inner = [
        bbox[0] + bw * 0.25,
        bbox[1] + bh * 0.25,
        bbox[2] - bw * 0.25,
        bbox[3] - bh * 0.25,
    ];
    let center = mean_in_bbox(grey, w, h, &inner);
    let whole = mean_in_bbox(grey, w, h, bbox);
    // The 25%-per-side inset makes the center box 50%x50% = 25% of the bbox
    // area, so whole = 0.25*center + 0.75*edge; solve for the edge-ring mean.
    let edge = (whole - center * 0.25) / 0.75;
    if edge <= 1.0 {
        0.0
    } else {
        center / edge
    }
}

/// Half-width (pixels) of the square search window around each eye landmark
/// for the corneal glint peak. A fixed radius, not IOD-scaled: the glint is a
/// point highlight near the landmark at typical login distances. `GLINT_MIN`
/// is a reporting/reference threshold for supporting evidence, not an
/// independent gate.
const GLINT_SEARCH_RADIUS_PX: i32 = 8;

/// Peak grey level (0-255) near the eye landmarks of an IR frame: the
/// emitter's specular corneal glint. Supporting liveness cue only (feeds
/// `Signals::ir_eye_glint`); 0.0 when the landmarks fall outside the frame.
pub fn eye_glint(grey: &[u8], w: u32, h: u32, landmarks: &Landmarks5) -> f32 {
    // The in-bounds test below is against the logical w/h, so a frame buffer
    // shorter than w*h would still index past the slice. Same guard as
    // mean_in_bbox: a truncated IR frame degrades to 0.0 instead of panicking
    // the root daemon. This removes supporting glint evidence; it does not fail
    // authentication on its own.
    if grey.len() < (w as usize).saturating_mul(h as usize) {
        return 0.0;
    }
    // NaN saturates to (0,0) at the casts below, and a landmark set with ONE
    // unplaceable eye is a set the producer got wrong, not half a
    // measurement: score 0.0 for the whole set rather than letting the valid
    // eye vouch for it (#293 review; skipping per eye left that hole).
    if !landmarks[0..2]
        .iter()
        .all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return 0.0;
    }
    let mut peak = 0u8;
    for &(ex, ey) in &landmarks[0..2] {
        let r = GLINT_SEARCH_RADIUS_PX;
        for dy in -r..=r {
            for dx in -r..=r {
                let x = ex as i32 + dx;
                let y = ey as i32 + dy;
                if x >= 0 && y >= 0 && (x as u32) < w && (y as u32) < h {
                    peak = peak.max(grey[(y as u32 * w + x as u32) as usize]);
                }
            }
        }
    }
    peak as f32
}

/// [`eye_glint`], but honest about a reading that reached the sensor's ceiling.
///
/// `None` means the peak established nothing, for one of three reasons, and it
/// is NOT a dark eye. Same distinction [`saturated_frac_of`] draws next door,
/// and for the same reason: a number nobody could measure must not be recorded
/// as a number that was measured.
///
/// - No IR face (`landmarks` is `None`), so no eye window exists to sample.
/// - The peak reached `white`, the negotiated format's ceiling. A clipped
///   sample tells you the true value was AT LEAST that, never what it was, and
///   a maximum is exactly the statistic that destroys. This is the #222
///   reading: the repo's own measurements have the peak pinned at 255 in all
///   30 frames with glasses on, where it is reading the lens specular rather
///   than the cornea, and 8 of 8 `glint_present` records in
///   `docs/pad-results/2026-08-04-occluder-gate.jsonl` are railed at exactly
///   255. In that corpus "glint present" and "the peak railed" are the same
///   set, so the cue records the sensor's limit rather than the eye.
///
/// `white` of `None` means the format could not name a ceiling (`Grey16`,
/// `Nv12Luma`, `YuyvLuma`), and there the peak passes through unchanged,
/// matching the choice `eye_glint_of` makes. On the authentication path this
/// arm is unreachable: #358's exposure refusal
/// (`exposure_refusal` in irlume-liveness) rejects a format that names no
/// ceiling before any cue below it runs. It stays live for the PAD corpus
/// tool and the dev probe, which feed frames with no negotiation step.
///
/// Note the ceiling test wants the RAW frame. Ambient subtraction moves a
/// railed 255 to 254, so a subtracted frame would quietly stop reading as
/// railed; callers pass the same unsubtracted samples `saturated_frac_of` gets.
pub fn eye_glint_of(
    grey: &[u8],
    w: u32,
    h: u32,
    landmarks: Option<&Landmarks5>,
    white: Option<u8>,
) -> Option<f32> {
    // Delegates so the truncated-frame and NaN-landmark guards above are
    // inherited rather than copied; a second copy would drift.
    let peak = eye_glint(grey, w, h, landmarks?);
    match white {
        Some(ceiling) if peak >= f32::from(ceiling) => None,
        _ => Some(peak),
    }
}

/// Bounded total budget for a single `camera diagnostics` run, strictly under
/// the daemon's 300 s worker reply timeout.
const fn diagnostics_budget(compare_formats: bool) -> std::time::Duration {
    if compare_formats {
        std::time::Duration::from_secs(240)
    } else {
        std::time::Duration::from_secs(90)
    }
}

/// Build a diagnostics [`irlume_camera::CaptureControl`] combining both
/// `request_cancelled` (client disconnect) and `stop_requested` (scheduler
/// preemption / shutdown), preserving `progress` watchdog heartbeats and
/// attaching [`diagnostics_budget`].
fn build_diagnostics_capture_control(
    progress: irlume_camera::Progress,
    request_cancelled: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    stop_requested: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    compare_formats: bool,
) -> irlume_camera::CaptureControl {
    let control = match (request_cancelled, stop_requested) {
        (None, None) => irlume_camera::CaptureControl::with_progress(progress),
        (Some(req), None) => irlume_camera::CaptureControl::new(progress, req),
        (None, Some(stop)) => irlume_camera::CaptureControl::new(progress, stop),
        (Some(req), Some(stop)) => irlume_camera::CaptureControl::new(
            progress,
            std::sync::Arc::new(move || req() || stop()),
        ),
    };
    control.with_deadline(Some(
        std::time::Instant::now() + diagnostics_budget(compare_formats),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_core::storage::{Enrollment, FaceProfile, FaceScan, LEGACY_RECOGNIZER_SPACE};

    #[test]
    fn enrollment_framing_reuses_rgb_assessment() {
        use std::cell::RefCell;
        struct Observer(bool, RefCell<Vec<Option<irlume_common::FramingPosition>>>);
        impl EnrollmentObserver for Observer {
            fn wants_framing(&self) -> bool {
                self.0
            }
            fn framing(&self, position: Option<irlume_common::FramingPosition>) {
                self.1.borrow_mut().push(position);
            }
        }
        let enabled = Observer(true, RefCell::default());
        let disabled = Observer(false, RefCell::default());
        let detection = ([40.0, 40.0, 60.0, 60.0], 100, 100);
        for observer in [&enabled, &disabled] {
            observe_enrollment_framing(observer, Some(detection));
            observe_enrollment_framing(observer, None);
            observe_enrollment_framing(observer, Some(([f32::NAN; 4], 100, 100)));
        }
        assert_eq!(
            *enabled.1.borrow(),
            [
                Some(irlume_common::FramingPosition {
                    x: 5,
                    y: 5,
                    size: 1
                }),
                None,
                None
            ]
        );
        assert!(disabled.1.borrow().is_empty());
    }

    #[test]
    fn framing_viewfinder_projects_valid_detection_only() {
        for (bbox, expected) in [
            ([40.0, 40.0, 60.0, 60.0], (5, 5, 1)),
            ([-20.0, 5.0, 10.0, 20.0], (0, 1, 1)),
            ([95.0, 40.0, 105.0, 60.0], (10, 5, 0)),
            ([5.0, 0.0, 95.0, 90.0], (5, 5, 2)),
        ] {
            let position = framing_position(bbox, 100, 100).unwrap();
            assert_eq!((position.x, position.y, position.size), expected);
            assert!(position.in_bounds());
        }

        for bbox in [
            [f32::NAN, 5.0, 10.0, 20.0],
            [0.0, 5.0, f32::INFINITY, 20.0],
            [10.0, 5.0, 0.0, 20.0],
            [5.0, 20.0, 10.0, 5.0],
            [-20.0, 5.0, -10.0, 20.0],
            [0.0, 100.0, 10.0, 110.0],
            [10.0, 5.0, 10.0, 20.0],
        ] {
            assert!(framing_position(bbox, 100, 100).is_none(), "{bbox:?}");
        }
        assert!(framing_position([1.0, 1.0, 2.0, 2.0], 0, 100).is_none());
        assert!(framing_position([1.0, 1.0, 2.0, 2.0], 100, 0).is_none());
    }

    /// Serializes access to process-wide env vars (`IRLUME_GRACE_MS`,
    /// `IRLUME_STATE_DIR`, `IRLUME_METHOD_CONF`, ...) across this binary's
    /// parallel test threads. Engine tests share it via `super::tests`.
    pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn legacy_eyes_open_true_blocks_without_running_an_eye_detector() {
        let enrollment: Enrollment =
            serde_json::from_str(r#"{"user":"u","profiles":[],"require_eyes_open":true}"#).unwrap();

        let reason = legacy_eye_policy(&enrollment).expect_err("legacy true must block");

        assert!(reason.contains("profiles eyes-open off"), "{reason}");
        assert!(reason.contains("password or fingerprint"), "{reason}");
    }

    pub(crate) fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn unit(mut v: Vec<f32>) -> Vec<f32> {
        let n = v.iter().map(|x| x * x).sum::<f32>().sqrt() + 1e-9;
        v.iter_mut().for_each(|x| *x /= n);
        v
    }

    /// Profile whose scans carry paired RGB/IR embeddings shaped like real
    /// enrollment data: one identity base pattern, small per-scan noise, and
    /// a consistent spectral-shift direction between the two domains. The
    /// fitted calibration's job is to remove that shift.
    fn calibrated_profile(dim: usize) -> (FaceProfile, Vec<f32>) {
        let mk = |i: usize, spectral: f32| -> Vec<f32> {
            unit(
                (0..dim)
                    .map(|j| {
                        let base = (j as f32 * 0.7).sin();
                        let noise = 0.05 * (i as f32 * 1.3 + j as f32).sin();
                        let shift = spectral * (j as f32 * 0.9).cos();
                        base + noise + shift
                    })
                    .collect(),
            )
        };
        let ir_rows: Vec<Vec<f32>> = (0..5).map(|i| mk(i, 0.4)).collect();
        let rgb_rows: Vec<Vec<f32>> = (0..5).map(|i| mk(i, -0.4)).collect();
        let calib = irlume_core::calib::fit(&ir_rows, &rgb_rows);
        assert!(calib.is_some());
        let scans = ir_rows
            .iter()
            .zip(&rgb_rows)
            .map(|(ir, rgb)| FaceScan {
                name: "s".into(),
                rgb: rgb.clone(),
                ir: Some(ir.clone()),
                ir_space: Some("raw".into()),
                embed_space: None,
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.0,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
            })
            .collect();
        // an unseen genuine IR probe: same identity base, fresh noise
        let probe = mk(6, 0.4);
        (
            FaceProfile {
                name: "p".into(),
                scans,
                ir_calib: calib,
                ir_calibs: Default::default(),
            },
            probe,
        )
    }

    #[test]
    fn ir_match_uses_calibration_and_scores_centroid() {
        let (prof, probe) = calibrated_profile(16);
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        let raw = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert_eq!(raw.n_templates, 5);
        let (cs, who) = raw.centroid.as_ref().expect("centroid expected");
        assert_eq!(who, "p");
        assert!(cs.is_finite() && raw.best.is_finite());
        // Calibrated genuine matching must stay strong (efficacy across
        // conditions is proven in calib.rs and the offline prototype; here
        // probe and templates share a condition, so raw is already high and
        // the wiring must not degrade it).
        assert!(raw.best > 0.8, "calibrated best degraded: {}", raw.best);
        assert!(*cs > 0.8, "centroid degraded: {cs}");
        // With the adapter loaded the calibration must be ignored entirely.
        let with_adapter = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, true, &enr, &probe);
        assert!(with_adapter.centroid.is_none());
        assert!(with_adapter.best.is_finite());
    }

    fn denied(kind: OutcomeKind, reason: &str, live: bool) -> Outcome {
        Outcome {
            granted: false,
            live,
            score: 0.0,
            reason: reason.into(),
            kind,
            cause: None,
        }
    }

    /// The prefix contract `presence_retryable` used before `Outcome.kind`
    /// existed, kept as the regression oracle: every (kind, reason) pair the
    /// engine can produce must classify the same way under both.
    fn legacy_prefix_retryable(o: &Outcome) -> bool {
        !o.granted
            && !o.live
            && (o.reason.starts_with("no face:")
                || o.reason.starts_with("liveness Uncertain:")
                || o.reason.starts_with("dark liveness Uncertain:")
                || o.reason.starts_with("liveness Spoof: no face in IR"))
    }

    /// Assert both the typed and the legacy prefix classification.
    fn assert_retryable(o: &Outcome, expected: bool) {
        assert_eq!(presence_retryable(o), expected, "kind path: {}", o.reason);
        assert_eq!(
            legacy_prefix_retryable(o),
            expected,
            "string<->kind drift: {}",
            o.reason
        );
    }

    #[test]
    fn grace_window_shorter_for_sudo_than_login() {
        // Env override off for this check (guarded: another test sets it).
        let _g = env_guard();
        std::env::remove_var("IRLUME_GRACE_MS");
        // The concrete values, so a change to either constant fails here: a
        // concurrent pair spending about 4 s in rate establishment per attempt
        // needs the privileged window to be ten seconds, not five.
        assert_eq!(grace_window_ms(Some("sudo")), 10_000);
        assert_eq!(grace_window_ms(Some("polkit-1")), 10_000);
        assert_eq!(grace_window_ms(Some("kde")), 15_000);
        assert_eq!(grace_window_ms(Some("su")), SUDO_GRACE_WINDOW_MS);
        // Login/lock services and an unknown/absent service get the full window.
        assert_eq!(grace_window_ms(Some("plasmalogin")), GRACE_WINDOW_MS);
        assert_eq!(grace_window_ms(Some("kde")), GRACE_WINDOW_MS);
        assert_eq!(grace_window_ms(Some("gdm-password")), GRACE_WINDOW_MS);
        assert_eq!(grace_window_ms(None), GRACE_WINDOW_MS);
        assert_eq!(
            grace_window_ms(Some("service-invented-tomorrow")),
            GRACE_WINDOW_MS,
            "an unrecognised service takes the long window, not a shortcut"
        );
    }

    /// The route decision admits exactly the privileged services whose stored
    /// verdict is sequential, with the models loaded and the owner's opt-in on.
    /// Everything else keeps the short window, which is what the daemon also
    /// admits the response against.
    #[test]
    fn grouped_route_possible_admits_only_privileged_sequential_requests() {
        use irlume_common::config::FaceSensorPolicy;
        let dual = FaceSensorPolicy::Dual;
        let ready = |service, purpose, policy, models, stored, opt_in| {
            grouped_route_possible_from(service, purpose, policy, models, stored, opt_in)
        };
        // The admitted shape, for each privileged service and its own purpose.
        for (service, purpose) in [
            (Some("sudo"), AuthenticationPurpose::Verify),
            (Some("su"), AuthenticationPurpose::Verify),
            (Some("doas"), AuthenticationPurpose::Verify),
            (Some("polkit-1"), AuthenticationPurpose::AppConsent),
        ] {
            assert!(
                ready(service, purpose, dual, true, true, true),
                "{service:?} with a sequential verdict and models loaded"
            );
            // Every single requirement is load-bearing.
            assert!(
                !ready(service, purpose, dual, true, true, false),
                "opt-in off"
            );
            assert!(
                !ready(service, purpose, dual, true, false, true),
                "a concurrent or unqualified stored verdict"
            );
            assert!(
                !ready(service, purpose, dual, false, true, true),
                "PAD models absent"
            );
            assert!(
                !ready(
                    service,
                    purpose,
                    FaceSensorPolicy::IrOnlyExperimental,
                    true,
                    true,
                    true
                ),
                "IR-only takes its own route before this collector"
            );
            assert!(
                !ready(
                    service,
                    AuthenticationPurpose::CredentialRelease,
                    dual,
                    true,
                    true,
                    true
                ),
                "credential release keeps its own scope"
            );
        }
        // Login, lock, remote and unknown services are untouched by the key:
        // they either hold the long window already or must not gain one.
        for service in [
            Some("login"),
            Some("sddm"),
            Some("omarchy-lock-face"),
            Some("sshd"),
            Some("service-invented-tomorrow"),
            None,
        ] {
            assert!(
                !ready(
                    service,
                    AuthenticationPurpose::Verify,
                    dual,
                    true,
                    true,
                    true
                ),
                "{service:?} is not a privileged surface"
            );
        }
    }

    /// The privileged budget replacement is keyed on the request's own capture
    /// route, so the service table and every window that was not the default
    /// short one are left exactly as they were.
    #[test]
    fn privileged_budget_replaces_only_the_default_short_window() {
        let _g = env_guard();
        std::env::remove_var("IRLUME_GRACE_MS");
        // Ready for the collector: the default short window is replaced.
        assert_eq!(
            privileged_budget_for_route(SUDO_GRACE_WINDOW_MS, false, true, || true),
            Some(GRACE_WINDOW_MS)
        );
        // Not ready (concurrent, unqualified, demoted, models absent,
        // credential release, IR-only): nothing moves.
        assert_eq!(
            privileged_budget_for_route(SUDO_GRACE_WINDOW_MS, false, false, || panic!(
                "excluded hint"
            )),
            None
        );
        // A login/lock request is already on the long window.
        assert_eq!(
            privileged_budget_for_route(GRACE_WINDOW_MS, false, true, || panic!(
                "long window hint"
            )),
            None
        );
        // An explicit override decides on its own, in both directions, and the
        // legacy one-shot zero is only reachable that way.
        for value in ["8000", "0", "30000"] {
            std::env::set_var("IRLUME_GRACE_MS", value);
            let named = grace_window_ms(Some("sudo"));
            assert_eq!(
                privileged_budget_for_route(named, true, true, || panic!("override hint")),
                None,
                "IRLUME_GRACE_MS={value} must keep deciding the budget"
            );
        }
        std::env::remove_var("IRLUME_GRACE_MS");
    }

    /// Every service the policy calls Elevation must also take the SHORT
    /// window, which is the invariant the two hard-coded lists broke (#362).
    ///
    /// `doas` is the instance that was live: Elevation in
    /// `biopolicy::classify`, absent from the grace list, so it held the camera
    /// and the worker for 15s instead of 5s on a request this project already
    /// classifies as terminal elevation. Walking the shared table rather than
    /// naming doas alone means the next name added cannot reintroduce the split.
    #[test]
    fn every_elevation_and_consent_service_takes_the_short_window() {
        let _g = env_guard();
        std::env::remove_var("IRLUME_GRACE_MS");
        use irlume_common::pam_service::{ServiceKind, SERVICES};
        let mut checked = 0;
        for (name, kind) in SERVICES {
            let want = if kind.wants_short_grace() {
                SUDO_GRACE_WINDOW_MS
            } else {
                GRACE_WINDOW_MS
            };
            assert_eq!(grace_window_ms(Some(name)), want, "{name} ({kind:?})");
            checked += 1;
        }
        assert!(checked >= 30, "the table shrank to {checked} rows");
        // The two that motivated this, named so a reader sees them.
        assert_eq!(grace_window_ms(Some("doas")), SUDO_GRACE_WINDOW_MS);
        assert_eq!(grace_window_ms(Some("polkit-1")), SUDO_GRACE_WINDOW_MS);
        assert_eq!(
            irlume_common::pam_service::classify("doas"),
            Some(ServiceKind::Elevation)
        );
    }

    /// An unmeasurable IR exposure must NOT be retried (#358).
    ///
    /// It arrives as `Verdict::Uncertain`, which is the retryable class, and
    /// that is the trap: the condition is a property of the camera's negotiated
    /// format, identical on every frame. Retrying spends the entire grace
    /// window to reach the same answer and then falls back to the password
    /// anyway, while the user is told to adjust something that cannot help.
    #[test]
    fn an_unmeasurable_exposure_is_not_retryable() {
        use irlume_liveness::Verdict;
        // Built from the real producer's wording, not a literal, so a reword in
        // irlume-liveness that drops the prefix fails here instead of silently
        // making the refusal retryable again.
        let mut sig = irlume_liveness::Signals {
            rgb_face: Some(irlume_liveness::FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            }),
            ir_face: Some(irlume_liveness::FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            }),
            ir_face_brightness: 90.0,
            ir_center_edge_ratio: 1.2,
            // Option since #222: a railed peak records as absent, so the
            // readable case has to say so.
            ir_eye_glint: Some(220.0),
            ..Default::default()
        };
        sig.ir_ceiling_known = false;
        let (verdict, cues, reason) = irlume_liveness::LivenessGate::new().evaluate(&sig);
        assert_eq!(verdict, Verdict::Uncertain, "precondition for this test");
        // The wording stays pinned even though routing no longer reads it: it
        // must keep refusing to advise something that cannot help (#358).
        assert!(
            reason.starts_with(EXPOSURE_UNMEASURABLE_PREFIX),
            "the pinned producer wording moved: {reason}"
        );
        assert_eq!(
            cues.deny_cause,
            irlume_liveness::DenyCause::ExposureUnmeasurable,
            "the producer must type this refusal at its origin"
        );

        let kind = liveness_deny_kind(verdict, cues.deny_cause);
        assert_eq!(
            kind,
            OutcomeKind::RuntimeUnavailable,
            "must leave the retryable class"
        );
        assert!(
            !presence_retryable(&denied(kind, &reason, false)),
            "retrying an unmeasurable format burns the grace window for nothing"
        );

        // A blown-out frame IS still retryable: moving back really can fix it,
        // so this change must not have swept the ordinary case out with it.
        let mut blown = sig.clone();
        blown.ir_ceiling_known = true;
        blown.ir_saturated_frac = Some(0.9);
        let (bv, bc, br) = irlume_liveness::LivenessGate::new().evaluate(&blown);
        let bk = liveness_deny_kind(bv, bc.deny_cause);
        assert_eq!(bk, OutcomeKind::Uncertain, "{br}");
        assert!(presence_retryable(&denied(bk, &br, false)), "{br}");

        // The DARK evaluator reaches the same refusal, because
        // `exposure_refusal` is deliberately shared by both. The first version
        // of this fix routed only the cross-spectrum site and left the dark
        // site mapping inline, so on the one camera class this gate exists for
        // a dark login burned the whole grace window reaching this answer
        // repeatedly (#358 review).
        let (dv, dc, dr) = irlume_liveness::LivenessGate::new().evaluate_ir_only(&sig);
        assert_eq!(dv, Verdict::Uncertain, "precondition: {dr}");
        assert!(
            dr.starts_with(EXPOSURE_UNMEASURABLE_PREFIX),
            "the dark evaluator stopped producing the pinned wording: {dr}"
        );
        assert_eq!(
            dc.deny_cause,
            irlume_liveness::DenyCause::ExposureUnmeasurable
        );
        let dk = liveness_deny_kind(dv, dc.deny_cause);
        assert_eq!(dk, OutcomeKind::RuntimeUnavailable, "{dr}");
        assert!(!presence_retryable(&denied(dk, &dr, false)), "{dr}");

        // And the dark path's ordinary refusals stay exactly as they were, so
        // routing it through the shared classifier changed nothing else.
        let mut dark_flat = sig.clone();
        dark_flat.ir_ceiling_known = true;
        dark_flat.ir_saturated_frac = Some(0.0);
        dark_flat.ir_center_edge_ratio = 0.1;
        let (fv, fc, fr) = irlume_liveness::LivenessGate::new().evaluate_ir_only(&dark_flat);
        assert_eq!(fv, Verdict::Spoof, "precondition: {fr}");
        assert_eq!(
            liveness_deny_kind(fv, fc.deny_cause),
            OutcomeKind::Spoof,
            "{fr}"
        );
    }

    /// Every liveness verdict becomes an `OutcomeKind` through
    /// [`liveness_deny_kind`], never through a comparison written at the call
    /// site.
    ///
    /// The rule exists because the failure mode is a NEW deny site, or an old
    /// one nobody revisited, classifying inline. `liveness_deny_kind` is where
    /// the retryability rules live; a site that maps `Verdict::Uncertain`
    /// itself silently opts out of all of them. That is exactly what happened
    /// with the dark path in #358: the classifier gained the unmeasurable arm,
    /// the dark site kept `let kind = if verdict == Verdict::Uncertain`, and no
    /// behavioural test could see it because the refusal is only reachable
    /// with a camera whose format names no ceiling.
    #[test]
    fn no_deny_site_classifies_a_liveness_verdict_by_hand() {
        let src = include_str!("lib.rs");
        let offenders: Vec<(usize, &str)> = src
            .lines()
            .enumerate()
            .filter(|(_, l)| {
                let l = l.trim();
                // The shape that was removed, and the shape a future site would
                // most naturally reintroduce.
                (l.starts_with("let kind = if") || l.starts_with("let kind = match"))
                    && !l.contains("liveness_deny_kind")
            })
            .map(|(i, l)| (i + 1, l.trim()))
            .collect();
        assert!(
            offenders.is_empty(),
            "these sites classify a liveness verdict by hand instead of calling \
             liveness_deny_kind, so they do not inherit its retryability rules: {offenders:?}"
        );
        // Not vacuous: the call sites must actually be there, or this test
        // would pass by having nothing to look at. The needles are assembled
        // from pieces so they do not appear verbatim in the file they scan;
        // spelled inline, an assertion matched its own source and stayed
        // green with the real call site deleted.
        let stored = concat!("liveness_deny_kind", "(a.verdict, a.deny_cause)");
        let fresh = concat!("liveness_deny_kind", "(verdict, cues.deny_cause)");
        assert!(
            src.matches(stored).count() + src.matches(fresh).count() >= 5,
            "the deny sites that route through liveness_deny_kind are gone; \
             the rule this test pins has nothing left to hold"
        );
    }

    /// Start of the reason irlume-liveness produces when the IR format
    /// defines no sensor ceiling. Routing no longer keys on this prefix (the
    /// typed [`irlume_liveness::DenyCause`] carries it); this literal keeps
    /// pinning the producer's wording so the user-facing explanation cannot
    /// silently drift into advice that cannot help (#358).
    const EXPOSURE_UNMEASURABLE_PREFIX: &str = "IR exposure unmeasurable";

    /// The prefix rules the typed classifier replaced, kept here as the
    /// parity oracle: for every (verdict, cause, reason) triple the producers
    /// emit, the typed classifier must agree with the prefix classifier it
    /// replaced.
    fn legacy_prefix_kind(verdict: Verdict, reason: &str) -> OutcomeKind {
        match verdict {
            Verdict::Uncertain if reason.starts_with(EXPOSURE_UNMEASURABLE_PREFIX) => {
                OutcomeKind::RuntimeUnavailable
            }
            Verdict::Uncertain => OutcomeKind::Uncertain,
            Verdict::Spoof if reason.starts_with("no face in IR") => OutcomeKind::SpoofNoIrFace,
            Verdict::Spoof => OutcomeKind::Spoof,
            Verdict::Live => OutcomeKind::OtherDeny,
        }
    }

    #[test]
    fn typed_cause_classification_matches_the_prefix_contract() {
        use irlume_liveness::DenyCause;
        let cases = [
            (
                Verdict::Uncertain,
                DenyCause::ExposureUnmeasurable,
                "IR exposure unmeasurable: this camera's IR format defines no sensor \
                 ceiling, so clipping cannot be checked and the liveness cues cannot \
                 be trusted. Report the camera so its format can be supported.",
            ),
            (
                Verdict::Uncertain,
                DenyCause::Other,
                "IR frame blown out (90% of the face at the sensor ceiling); move \
                 back or dim the light",
            ),
            (
                Verdict::Uncertain,
                DenyCause::Other,
                "not facing the camera (yaw 0.50, pitch 0.10); look directly at it",
            ),
            (Verdict::Uncertain, DenyCause::NoIrFace, "no face in IR"),
            (
                Verdict::Spoof,
                DenyCause::NoIrFace,
                "no face in IR: a real face reflects 850nm; a screen/print does not",
            ),
            (
                Verdict::Spoof,
                DenyCause::Other,
                "IR too flat (center/edge 0.90); looks 2D, not a 3D face",
            ),
            (
                Verdict::Spoof,
                DenyCause::Other,
                "IR PAD cue flags a spoof; use your password",
            ),
            (
                Verdict::Live,
                DenyCause::Other,
                "live: face in RGB+IR, co-located, frontal, IR-reflective, 3D",
            ),
        ];
        for (verdict, cause, reason) in cases {
            assert_eq!(
                liveness_deny_kind(verdict, cause),
                legacy_prefix_kind(verdict, reason),
                "typed drift: {verdict:?} + {cause:?} ({reason})"
            );
        }
    }

    #[test]
    fn grace_retries_only_presence_failures() {
        use irlume_liveness::{DenyCause, Verdict};
        // Retryable: the user simply was not usably in frame yet. Strings are
        // built exactly as the authenticate path builds them, and kinds come
        // from the same classifier the construction sites use, so this test
        // pins string<->kind agreement (via `assert_retryable`'s legacy
        // prefix oracle).
        assert_retryable(
            &denied(OutcomeKind::NoFace, "no face: no face in RGB", false),
            true,
        );
        assert_retryable(
            &denied(
                liveness_deny_kind(Verdict::Uncertain, DenyCause::Other),
                &format!("liveness {:?}: not facing the camera", Verdict::Uncertain),
                false,
            ),
            true,
        );
        assert_retryable(
            &denied(
                OutcomeKind::Uncertain,
                &format!("dark liveness {:?}: one-sided", Verdict::Uncertain),
                false,
            ),
            true,
        );
        // Retryable: the RGB-yes/IR-no transient a genuine user produces while
        // settling into frame (safe: a real screen never grows an IR face).
        assert_retryable(
            &denied(
                liveness_deny_kind(Verdict::Spoof, DenyCause::NoIrFace),
                &format!(
                    "liveness {:?}: no face in IR: a real face reflects 850nm",
                    Verdict::Spoof
                ),
                false,
            ),
            true,
        );
        // NEVER retryable: a real spoof verdict (flat/2D, free attack retries)...
        assert_retryable(
            &denied(
                liveness_deny_kind(Verdict::Spoof, DenyCause::Other),
                &format!("liveness {:?}: flat 2D surface", Verdict::Spoof),
                false,
            ),
            false,
        );
        assert_retryable(
            &denied(
                OutcomeKind::Spoof,
                &format!("dark liveness {:?}: flat", Verdict::Spoof),
                false,
            ),
            false,
        );
        // ...a real match verdict below threshold (FAR multiplication)...
        assert_retryable(
            &Outcome::deny_live(
                OutcomeKind::BelowThreshold,
                0.23,
                "below threshold (rgb 0.23, fusion+ir-fallback miss)",
            ),
            false,
        );
        assert_retryable(
            &Outcome::deny_live(OutcomeKind::BelowThreshold, 0.1, "below threshold (ir)"),
            false,
        );
        // ...pre-camera refusals and grants.
        assert_retryable(
            &denied(OutcomeKind::OtherDeny, "'u' is not enrolled", false),
            false,
        );
        assert_retryable(
            &denied(
                OutcomeKind::OtherDeny,
                "face disabled (fingerprint mode)",
                false,
            ),
            false,
        );
        assert_retryable(&Outcome::grant(0.9, "match: p (rgb)"), false);
    }

    #[test]
    fn uncertain_short_circuit_spares_only_the_dark_login_shape() {
        use irlume_liveness::Verdict;
        // Every Uncertain shape short-circuits (deny before the matching
        // paths, presence-retryable) EXCEPT no-RGB-face-with-IR-face, which
        // is dark login's entry condition (#284):
        // RGB face present (blown/unreadable frame, the #238 case): deny.
        assert!(uncertain_short_circuits(Verdict::Uncertain, true, true));
        assert!(uncertain_short_circuits(Verdict::Uncertain, true, false));
        // No face in either spectrum: deny ("present your face").
        assert!(uncertain_short_circuits(Verdict::Uncertain, false, false));
        // The dark-login shape falls through to the dark branch, which
        // derives its own verdict via evaluate_ir_only.
        assert!(!uncertain_short_circuits(Verdict::Uncertain, false, true));
        // Non-Uncertain verdicts never take this path at all.
        assert!(!uncertain_short_circuits(Verdict::Live, false, true));
        assert!(!uncertain_short_circuits(Verdict::Spoof, true, true));
    }

    #[test]
    fn a_stale_pair_with_an_ir_face_discards_rgb_for_ir_only_authentication() {
        assert_eq!(
            eligible_pair_evidence(
                MAX_CROSS_SPECTRUM_SKEW + std::time::Duration::from_millis(1),
                MAX_CROSS_SPECTRUM_SKEW,
                Some(42_u8),
                true,
            ),
            EligiblePairEvidence::IrOnly,
        );
    }

    #[test]
    fn a_pair_at_the_skew_limit_remains_eligible_for_cross_spectrum_authentication() {
        assert_eq!(
            eligible_pair_evidence(
                MAX_CROSS_SPECTRUM_SKEW,
                MAX_CROSS_SPECTRUM_SKEW,
                Some(42_u8),
                true,
            ),
            EligiblePairEvidence::Paired(Some(42_u8)),
        );
    }

    #[test]
    fn the_securedark_scene_gate_separates_the_measured_lighting_landscapes() {
        // The gate reuses CONCLUSIVE_SCENE_BRIGHTNESS, whose own provenance
        // anchors both sides: pitch dark ~17 and a dark room ~62 (NexiGo,
        // 2026-07-25) must pass THROUGH to the dark path; the lit arm
        // (117-143) must refuse. The boundary itself (100.0) is pinned here
        // so a camera-crate change cannot silently move the SecureDark gate.
        assert_eq!(irlume_camera::CONCLUSIVE_SCENE_BRIGHTNESS, 100.0);
        // Dark and pitch-dark rooms take the dark path.
        assert!(!scene_conclusively_lit(17.0));
        assert!(!scene_conclusively_lit(62.0));
        assert!(
            !scene_conclusively_lit(83.0),
            "dim rooms are not conclusively lit"
        );
        // The boundary is inclusive-lit: at exactly 100 the scene is lit.
        assert!(!scene_conclusively_lit(99.9));
        assert!(scene_conclusively_lit(100.0));
        assert!(scene_conclusively_lit(117.0));
        assert!(scene_conclusively_lit(143.0));
        // A failed/empty RGB frame reads 0.0 (frame_mean of nothing): the
        // gate must not turn a sensor fault into a lit-scene refusal — the
        // liveness and match gates behind it decide that case.
        assert!(!scene_conclusively_lit(0.0));
    }

    #[test]
    fn a_stale_pair_without_an_ir_face_remains_a_capture_rejection() {
        assert_eq!(
            eligible_pair_evidence(
                MAX_CROSS_SPECTRUM_SKEW + std::time::Duration::from_millis(1),
                MAX_CROSS_SPECTRUM_SKEW,
                Some(42_u8),
                false,
            ),
            EligiblePairEvidence::Reject,
        );
    }

    #[test]
    fn the_sequential_budget_admits_the_machinery_gap_the_concurrent_budget_rejects() {
        // The measured post-flush machinery gap is ~3.05s: over the
        // concurrent ceiling (whose intent — captures that overlap — it does
        // not describe) and inside the sequential one.
        let machinery_gap = std::time::Duration::from_millis(3_050);
        assert_eq!(
            eligible_pair_evidence(machinery_gap, MAX_CROSS_SPECTRUM_SKEW, Some(42_u8), true),
            EligiblePairEvidence::IrOnly,
            "under the concurrent budget the pair is stale"
        );
        assert_eq!(
            eligible_pair_evidence(
                machinery_gap,
                SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW,
                Some(42_u8),
                true
            ),
            EligiblePairEvidence::Paired(Some(42_u8)),
            "under the sequential budget the machinery gap pairs"
        );
        // The sequential ceiling still discards pathological stacking:
        // measured worst stacking (one retry + one self-heal, ~6.2s) fits;
        // beyond the constant does not.
        assert_eq!(
            eligible_pair_evidence(
                SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW,
                SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW,
                Some(42_u8),
                true
            ),
            EligiblePairEvidence::Paired(Some(42_u8)),
        );
        assert_eq!(
            eligible_pair_evidence(
                SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW + std::time::Duration::from_millis(1),
                SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW,
                Some(42_u8),
                true
            ),
            EligiblePairEvidence::IrOnly,
        );
    }

    #[test]
    fn sequential_schedule_pairs_do_not_grant_on_rgb_alone() {
        // ADR-0014 security posture: the machinery gap between the RGB and IR
        // bursts of a sequential-schedule pair is a physical swap window, and
        // the IR-side gates pass for any live face (presence/liveness, not
        // identity), so a passing RGB score must defer to the IR-identity
        // arms instead of granting alone.
        assert!(
            !rgb_primary_grant_admissible(0.90, 0.60, true),
            "a sequential-schedule pair must not take the RGB-primary grant"
        );
        // Concurrent pairs interleave the two spectra; the arm stands.
        assert!(
            rgb_primary_grant_admissible(0.90, 0.60, false),
            "a concurrent pair keeps the RGB-primary arm"
        );
        // A miss is a miss on either schedule.
        assert!(!rgb_primary_grant_admissible(0.59, 0.60, false));
    }

    #[test]
    fn sequential_pair_stamp_matches_the_schedule_that_admitted_the_pair() {
        // The stamp couples to the pairing budget: the measured machinery gap
        // (3.05 s) pairs only under the sequential budget and stamps; under
        // the concurrent budget the same gap demotes to IrOnly (no pair), so
        // the stamp cannot fire. A held-sequential sub-3s pair
        // (concurrent-equivalent) does not stamp either.
        let machinery_gap = std::time::Duration::from_millis(3_050);
        assert!(pair_admitted_sequentially(machinery_gap, true));
        assert!(!pair_admitted_sequentially(MAX_CROSS_SPECTRUM_SKEW, true));
        assert!(!pair_admitted_sequentially(machinery_gap, false));
        // The pairing side of the coupling: the concurrent budget demotes the
        // same gap to IrOnly, so `paired` can only be true there for
        // sub-ceiling skews.
        assert_eq!(
            eligible_pair_evidence(machinery_gap, MAX_CROSS_SPECTRUM_SKEW, Some(42_u8), true),
            EligiblePairEvidence::IrOnly
        );
    }

    #[test]
    fn split_evidence_carries_the_sequential_posture_at_any_skew() {
        // ADR-0032 §5: the split marker is provenance from the capture, not
        // an elapsed-time rule. At zero skew a split pair still defers the
        // RGB-primary arm; only the IR-identity-verified arms may grant.
        let (_, mut assessment) = engine_tests::pad_matching_fixture(0.0, false);
        assessment.split_pair = true;
        for skew in [std::time::Duration::ZERO, MAX_CROSS_SPECTRUM_SKEW] {
            assessment.sequential_pair = pair_admitted_sequentially(skew, true);
            assert!(assessment.sequential_posture());
            assert!(
                !rgb_primary_grant_admissible(0.90, 0.60, assessment.sequential_posture()),
                "split provenance must refuse RGB-primary independently of skew"
            );
        }
        // `pair_admitted_sequentially` keeps its ordinary meaning and never
        // manufactures the marker: it is a skew rule for one physical pair.
        assert!(!pair_admitted_sequentially(std::time::Duration::ZERO, true));
    }

    #[test]
    fn the_grant_arms_key_on_the_sequential_posture() {
        // The RGB-primary arm and both fusion arms must read the posture that
        // includes the split marker (ADR-0032 §5, ADR-0014). Pinned by source
        // shape so a future gate cannot silently revert to the skew field.
        let source = include_str!("lib.rs")
            .split("\nmod tests {")
            .next()
            .unwrap();
        // The engine supplies the posture once; both stages must forward it.
        let verdict_call = source
            .split("identity_arms::lit_verdict(")
            .nth(1)
            .and_then(|rest| rest.split(");").next())
            .expect("the lit verdict is called");
        let verdict_call: String = verdict_call
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        assert!(
            verdict_call.contains("sequential:a.sequential_posture()"),
            "the lit verdict must receive the complete posture"
        );
        let arms = include_str!("identity_arms.rs");
        let verdict = arms
            .split("pub(super) fn lit_verdict(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("the lit verdict exists");
        let rgb_arm_call = verdict
            .split("rgb_arm(")
            .nth(1)
            .and_then(|rest| rest.split(");").next())
            .expect("the RGB-primary arm is called");
        assert!(rgb_arm_call.contains("probe.sequential"));
        let ir_arms_call = verdict
            .split("lit_ir_arms(")
            .nth(1)
            .and_then(|rest| rest.split(");").next())
            .expect("the IR arms are called");
        assert!(
            ir_arms_call.contains("probe.sequential"),
            "both fusion gates must read the posture"
        );
        assert!(arms.contains("rgb_primary_grant_admissible(score, threshold, sequential)"));
        assert!(arms.contains("fusion.grant && !sequential"));
    }

    #[test]
    fn elapsed_time_alone_never_sets_the_split_marker() {
        // The marker comes from the retained operation, not a constant or a
        // timing comparison. A derivation
        // from skew would show up as a `split_pair:` construction beside the
        // skew rule.
        let source = include_str!("lib.rs")
            .split("\nmod tests {")
            .next()
            .unwrap();
        assert!(
            source.contains("split_pair: false,"),
            "production constructions carry the marker as provenance, not a derivation"
        );
        let constructed_true = format!("split_pair: {},", true);
        assert!(
            !source.contains(&constructed_true),
            "a hardcoded true cannot manufacture split provenance"
        );
    }

    #[test]
    fn ir_match_skips_foreign_space_templates() {
        let (mut prof, probe) = calibrated_profile(16);
        for s in &mut prof.scans {
            s.ir_space = Some("adapter:deadbeef0123".into());
        }
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert_eq!(m.n_templates, 0);
        assert!(m.centroid.is_none());
    }

    #[test]
    fn the_matcher_picks_the_calibration_by_recognizer_space() {
        // #288: a profile can hold calibrations for several recognizers, and
        // ir_match_in must apply the LOADED one. Discriminated by presence:
        // with the calibration filed under a different space, the loaded
        // recognizer has none, so the calibrated-centroid protocol does not
        // run at all. Reaching for any available calibration instead of the
        // keyed one puts another model's transform on these templates.
        let (mut prof, probe) = calibrated_profile(16);
        // Control: the calibration is in the legacy slot and the scans are
        // recognizer-untagged but IR-tagged raw, so the shipped recognizer
        // finds it and scores a centroid.
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof.clone());
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert!(
            m.centroid.is_some(),
            "control: the shipped recognizer's own calibration must apply"
        );

        // Same scans, but the only calibration on file belongs to another
        // recognizer: the loaded one must score raw.
        let calib = prof.ir_calib.take().expect("fixture calibration");
        prof.ir_calibs.insert("embed:model-b".into(), calib);
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert_eq!(m.n_templates, 5, "the templates still score");
        assert!(
            m.centroid.is_none(),
            "another recognizer's calibration must not be applied"
        );
    }

    #[test]
    fn ir_match_skips_templates_from_another_recognizer() {
        // The recognizer produces the raw IR embedding, so its identity gates
        // IR matching exactly like RGB matching: a foreign tag is excluded, a
        // matching tag scores, and an untagged scan belongs to the legacy
        // recognizer only. This matcher feeds fusion, IR fallback, the
        // calibrated centroid, and dark IR-only auth, so the one filter covers
        // all four grant paths.
        let (prof, probe) = calibrated_profile(16);
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);

        // Untagged (legacy) templates: comparable ONLY under the legacy space.
        let m = ir_match_in("raw", "embed:not-the-legacy-model", false, &enr, &probe);
        assert_eq!(
            m.n_templates, 0,
            "untagged scans must not reach a foreign recognizer"
        );
        assert!(m.centroid.is_none());
        assert_eq!(m.best, f32::NEG_INFINITY);

        // Tagged templates: comparable exactly under their own space.
        for s in &mut enr.profiles[0].scans {
            s.embed_space = Some("embed:model-b".into());
        }
        let m = ir_match_in("raw", "embed:model-b", false, &enr, &probe);
        assert_eq!(
            m.n_templates, 5,
            "same-recognizer templates must still score"
        );
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert_eq!(
            m.n_templates, 0,
            "tagged scans must not reach the legacy recognizer"
        );
    }

    fn scan(v: Vec<f32>) -> FaceScan {
        FaceScan {
            name: "s".into(),
            rgb: v,
            ir: None,
            ir_space: None,
            embed_space: None,
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            pitch: 0.0,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
        }
    }

    #[test]
    fn frontal_signals_gates_capture() {
        let s = |yaw: f32, pitch: f32| Signals {
            head_yaw_asym: yaw,
            head_pitch_frac: pitch,
            ..Default::default()
        };
        // Uncalibrated (None) → wide bootstrap band [0.28, 0.75].
        assert!(
            frontal_signals(&s(0.0, 0.50), None),
            "square-on should pass"
        );
        assert!(
            frontal_signals(&s(0.20, 0.72), None),
            "a low laptop-cam neutral still bootstraps"
        );
        assert!(
            !frontal_signals(&s(0.45, 0.50), None),
            "clearly turned is rejected"
        );
        assert!(
            !frontal_signals(&s(0.0, 0.20), None),
            "looking up is rejected"
        );
        assert!(
            !frontal_signals(&s(0.0, 0.82), None),
            "clearly looking down is rejected"
        );
        // Calibrated to a high (laptop-biased) neutral 0.62 → band recentres to
        // 0.62 ± 0.13 = [0.49, 0.75], so a level face reading 0.62 passes and a clear tilt does not.
        assert!(
            frontal_signals(&s(0.0, 0.62), Some(0.62)),
            "at the calibrated neutral passes"
        );
        assert!(
            !frontal_signals(&s(0.0, 0.40), Some(0.62)),
            "well below the neutral is rejected"
        );
    }

    #[test]
    fn frontality_hint_is_directional() {
        use irlume_vision::HeadPose;
        // Turned so the nose sits image-left (yaw_signed<0) → they're looking to
        // their right → we tell them to turn LEFT (non-mirrored capture).
        let p = HeadPose {
            yaw_asym: 0.6,
            yaw_signed: -0.6,
            pitch_frac: 0.5,
        };
        assert_eq!(
            frontality_hint(&p, None),
            "Turn your head left to face the camera"
        );
        // Nose image-right → looking to their left → turn RIGHT.
        let p = HeadPose {
            yaw_asym: 0.6,
            yaw_signed: 0.6,
            pitch_frac: 0.5,
        };
        assert_eq!(
            frontality_hint(&p, None),
            "Turn your head right to face the camera"
        );
        // Looking UP (low pitch = nose toward eye line) → lower chin.
        let p = HeadPose {
            yaw_asym: 0.0,
            yaw_signed: 0.0,
            pitch_frac: 0.10,
        };
        assert!(frontality_hint(&p, None).starts_with("Lower your chin"));
        // Looking DOWN (high pitch = nose toward mouth) → lift chin.
        let p = HeadPose {
            yaw_asym: 0.0,
            yaw_signed: 0.0,
            pitch_frac: 0.90,
        };
        assert!(frontality_hint(&p, None).starts_with("Lift your chin"));
        // Both off: the more-severe axis wins (yaw far past its limit) → yaw
        // guidance, not pitch; holds up under small bound tweaks.
        let p = HeadPose {
            yaw_asym: 0.95,
            yaw_signed: 0.95,
            pitch_frac: 0.82,
        };
        assert_eq!(
            frontality_hint(&p, None),
            "Turn your head right to face the camera"
        );
    }

    #[test]
    fn collision_blocks_same_face_in_another_profile() {
        let face1 = vec![1.0, 0.0, 0.0];
        let face2 = vec![0.0, 1.0, 0.0];
        let enr = Enrollment {
            user: "u".into(),
            uid: None,
            loaded_for: None,
            require_eyes_open: false,
            camera_binding: None,
            ir_to_rgb_registration: None,
            closure_calibration: None,
            profiles: vec![
                FaceProfile {
                    ir_calib: None,
                    ir_calibs: Default::default(),
                    name: "Face Profile 1".into(),
                    scans: vec![scan(face1.clone())],
                },
                FaceProfile {
                    ir_calib: None,
                    ir_calibs: Default::default(),
                    name: "Face Profile 2".into(),
                    scans: vec![scan(face2.clone())],
                },
            ],
        };
        // Adding face1 under Face Profile 2 -> flagged as belonging to Profile 1.
        assert_eq!(
            colliding_profile(
                &enr,
                &face1,
                Some("Face Profile 2"),
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .map(|(n, _)| n),
            Some("Face Profile 1".to_string())
        );
        // A novel face collides with nothing.
        assert!(colliding_profile(
            &enr,
            &[0.0, 0.0, 1.0],
            None,
            LEGACY_RECOGNIZER_SPACE,
            irlume_core::RGB_MATCH_THRESHOLD
        )
        .is_none());
        // Same face into its OWN profile (excluded) is fine; that's improving it.
        assert!(colliding_profile(
            &enr,
            &face1,
            Some("Face Profile 1"),
            LEGACY_RECOGNIZER_SPACE,
            irlume_core::RGB_MATCH_THRESHOLD
        )
        .is_none());
    }

    #[test]
    fn an_attempt_counts_as_ir_only_when_ir_saw_a_face_and_rgb_did_not() {
        // The tally that feeds the hint. Its two arguments have DIFFERENT
        // types on purpose, so a swapped call site is a compile error rather
        // than a silent inversion; each combination is pinned here.
        let rgb = [0.0f32; EMBED_DIM];
        let ir = vec![0.0f32; 8];
        let mut shape = CaptureShape::default();
        observe_attempt(&mut shape, None, Some(&ir), 50.0); // the shape #389 is about
        assert_eq!((shape.attempts, shape.ir_only_attempts), (1, 1));
        observe_attempt(&mut shape, Some(&rgb), Some(&ir), 50.0); // both saw a face
        assert_eq!((shape.attempts, shape.ir_only_attempts), (2, 1));
        observe_attempt(&mut shape, Some(&rgb), None, 50.0); // RGB only: not this shape
        assert_eq!((shape.attempts, shape.ir_only_attempts), (3, 1));
        // The brightness accumulates over every attempt, not only the IR-only
        // ones, because the mean it feeds describes what the held loop saw.
        assert_eq!(shape.rgb_mean_sum, 150.0);
        observe_attempt(&mut shape, None, None, 50.0); // no face at all: framing
        assert_eq!(
            (shape.attempts, shape.ir_only_attempts),
            (4, 1),
            "an attempt that saw no face anywhere is an ordinary miss, not starvation"
        );
    }

    #[test]
    fn folding_two_loops_keeps_the_probes_successful_attempt() {
        // The defect this closes: an enrolment reaches its top-up only by
        // capturing a probe scan, and a scan is only captured when
        // `a.embedding` was Some, so RGB demonstrably worked at least once.
        // Replacing the tally with the top-up's let the message still say the
        // colour sensor found a face on no attempt.
        let probe = CaptureShape {
            held_sessions: true,
            attempts: 1,
            ir_only_attempts: 0, // the attempt that produced the scan
            ..CaptureShape::default()
        };
        let top_up = CaptureShape {
            held_sessions: true,
            attempts: 90,
            ir_only_attempts: 90,
            ..CaptureShape::default()
        };
        let mut folded = probe;
        folded.include(top_up);
        assert_eq!((folded.attempts, folded.ir_only_attempts), (91, 90));
        assert!(
            concurrent_starvation_hint(folded).is_none(),
            "one attempt found an RGB face, so 'on every attempt' would be false"
        );

        // Two loops that BOTH only ever saw IR still qualify.
        let mut both_starved = top_up;
        both_starved.include(top_up);
        assert!(concurrent_starvation_hint(both_starved).is_some());

        // Folding into a fresh tally ADOPTS it. Every enrolment starts from a
        // default, and ANDing `held_sessions` against one that has never seen a
        // loop would zero it on the first fold, so the hint could never fire.
        let mut fresh = CaptureShape::default();
        fresh.include(top_up);
        assert_eq!(fresh, top_up);
        assert!(concurrent_starvation_hint(fresh).is_some());

        // A single fallback loop anywhere in the operation disqualifies it: the
        // self-heal recaptured RGB standalone for those attempts.
        let mut mixed = top_up;
        mixed.include(CaptureShape {
            held_sessions: false,
            ..top_up
        });
        assert!(
            concurrent_starvation_hint(mixed).is_none(),
            "held_sessions must AND across the loops, not stay true from the first"
        );
    }

    /// A clean capture (RGB face found) resets the consecutive streak to zero,
    /// so the runtime breaker is never reached by summing unrelated events.
    #[test]
    fn a_clean_capture_resets_the_consecutive_ir_only_streak() {
        let mut shape = CaptureShape::default();
        // Three IR-only attempts in a row.
        observe_attempt(&mut shape, None, Some(&vec![1.0; 512]), 50.0);
        observe_attempt(&mut shape, None, Some(&vec![1.0; 512]), 51.0);
        observe_attempt(&mut shape, None, Some(&vec![1.0; 512]), 52.0);
        assert_eq!(shape.consecutive_ir_only, 3);
        // A clean capture resets.
        observe_attempt(&mut shape, Some(&[0.0; 512]), None, 140.0);
        assert_eq!(shape.consecutive_ir_only, 0);
        // A framing failure (neither embedding) is neutral.
        observe_attempt(&mut shape, None, Some(&vec![1.0; 512]), 50.0);
        assert_eq!(shape.consecutive_ir_only, 1);
        observe_attempt(&mut shape, None, None, 50.0);
        assert_eq!(shape.consecutive_ir_only, 1);
        observe_attempt(&mut shape, None, Some(&vec![1.0; 512]), 50.0);
        assert_eq!(shape.consecutive_ir_only, 2);
    }

    /// When folding two loops, the LAST loop's consecutive streak is the one
    /// that matters, because the top-up runs after the probe.
    #[test]
    fn include_takes_the_last_loops_consecutive_streak() {
        let probe = CaptureShape {
            consecutive_ir_only: 5,
            attempts: 5,
            ir_only_attempts: 5,
            ..CaptureShape::default()
        };
        let top_up = CaptureShape {
            consecutive_ir_only: 3,
            attempts: 3,
            ir_only_attempts: 3,
            ..CaptureShape::default()
        };
        let mut folded = probe;
        folded.include(top_up);
        assert_eq!(
            folded.consecutive_ir_only, 3,
            "the last loop's streak replaces, not sums"
        );
    }

    #[test]
    fn the_starvation_hint_needs_the_held_path_and_every_attempt() {
        // #389: on a pair stored `concurrent` whose camera starves RGB, every
        // enrolment attempt comes back with an IR face and no RGB face, and the
        // message blamed the room. The hint is offered only where the evidence
        // permits it.
        let held_all = CaptureShape {
            held_sessions: true,
            attempts: 10,
            ir_only_attempts: 10,
            ..CaptureShape::default()
        };
        assert!(concurrent_starvation_hint(held_all).is_some());

        // NOT on the fallback path. There `self_heal_may_recapture` returns
        // true, RGB is recaptured standalone and `rgb_top` reassigned, so an
        // IR-only attempt means RGB found no face WITH THE SENSOR TO ITSELF.
        // That rules concurrent starvation out; offering it would assert a
        // cause the code just disproved.
        assert!(concurrent_starvation_hint(CaptureShape {
            held_sessions: false,
            ..held_all
        })
        .is_none());

        // NOT when only some attempts had the shape: that is a user who moved,
        // and the loop recovers from it. The structural case fails identically
        // every time, which is why it exhausts the budget.
        assert!(concurrent_starvation_hint(CaptureShape {
            ir_only_attempts: 9,
            ..held_all
        })
        .is_none());

        // NOT when the loop never ran. Zero of zero is vacuously "every
        // attempt", which is the permissive default this guard must not have.
        assert!(concurrent_starvation_hint(CaptureShape {
            attempts: 0,
            ir_only_attempts: 0,
            ..held_all
        })
        .is_none());
    }

    #[test]
    fn the_solo_probe_reproduces_all_three_measured_cells() {
        // The numbers are the 2026-08-10 NexiGo and ASUS runs, not invented
        // fixtures: ten runs across three conditions, `frame_mean` throughout.
        // The point of pinning them is that a future edit to the rule has to
        // explain itself against hardware rather than against taste.

        // Lit room, starved module: the fault this exists for.
        assert!(solo_probe_confirms_starvation(51.7, 146.9, true));
        assert!(solo_probe_confirms_starvation(51.1, 146.6, true));

        // Dark room, same module. Refused TWICE over, which is why the rule
        // does not lean on the brightness floor alone: the emitter fires during
        // the held phase and leaks into the RGB sensor, so the held frames read
        // BRIGHTER than the solo one and the dimming clause fails by itself.
        assert!(!solo_probe_confirms_starvation(46.6, 18.0, false));
        assert!(
            !solo_probe_confirms_starvation(46.6, 18.0, true),
            "even if a face were found, 18.0 is not a lit scene"
        );
        // The inversion stated in the rule's own arithmetic: with solo at 18.0
        // the dimming bar is 14.4, and the held frames at 46.6 sit far above
        // it, so that clause refuses on its own before the light is consulted.
        // (the arithmetic: 18.0 * 0.80 = 14.4, and the held frames read 46.6)
        // The cell that isolates the brightness floor. A dim room where the solo
        // frame IS brighter than the held ones, so the dimming clause passes and
        // only `lit` refuses. Without this the floor could be deleted and every
        // test here would still pass, because the measured dark cell is refused
        // twice over by the inversion above.
        // (the arithmetic: 30.0 * 0.80 = 24.0, and 5.0 is under it, so the
        // dimming clause passes and only the floor can refuse)
        assert!(
            !solo_probe_confirms_starvation(5.0, 30.0, true),
            "a scene under the brightness floor cannot confirm, however it dims"
        );

        // A lit scene where nothing is being starved: held above the bar.
        assert!(
            !solo_probe_confirms_starvation(130.0, 150.0, true),
            "held above 0.80 of solo is not dimming"
        );

        // Healthy module, lit room: the solo frame is no brighter, because
        // nothing was being starved.
        assert!(!solo_probe_confirms_starvation(161.0, 157.7, true));
        assert!(!solo_probe_confirms_starvation(163.0, 156.0, true));

        // A solo frame that finds nothing confirms nothing, whatever the means.
        assert!(!solo_probe_confirms_starvation(51.7, 146.9, false));
    }

    #[test]
    fn a_confirmed_probe_reports_an_observation_and_a_refutation_changes_nothing() {
        let held_all = CaptureShape {
            held_sessions: true,
            attempts: 10,
            ir_only_attempts: 10,
            ..CaptureShape::default()
        };

        // Confirmed: the message reports what was OBSERVED and names the
        // remedy. It must NOT assert a cause. Nothing recorded that the light,
        // the framing or the person held still between the held attempts and
        // the solo frame, so a lamp switching on produces this same reading
        // with no camera fault at all, and the message has to say so.
        let confirmed = capture_advice(
            held_all,
            Some(StarvationProbeResult {
                confirmed: true,
                held_mean: 51.0,
                solo_mean: 147.0,
            }),
        );
        assert!(
            confirmed.contains("cannot sustain both streams"),
            "{confirmed}"
        );
        assert!(confirmed.contains("camera-tune"), "{confirmed}");
        // The confound is named FIRST, because on a healthy camera in a dark
        // room with a lamp switching on this branch fires wrongly in 4 runs of
        // 4. Leading with the camera would put the wrong cause at the front of
        // the sentence every one of those times.
        let light = confirmed
            .find("If the light changed")
            .expect("names the light");
        let camera = confirmed
            .find("cannot sustain both streams")
            .expect("names the camera");
        assert!(
            light < camera,
            "the explanation that cannot be ruled out must come first: {confirmed}"
        );
        assert!(
            !confirmed.contains("so it is dimming"),
            "the message must not assert a mechanism it did not establish: {confirmed}"
        );

        // Refuted: treated as no probe at all. It must NOT delete the hint,
        // because a user who turned away before the solo frame refutes a camera
        // that really is starving.
        let refuted = capture_advice(
            held_all,
            Some(StarvationProbeResult {
                confirmed: false,
                held_mean: 51.0,
                solo_mean: 147.0,
            }),
        );
        let unprobed = capture_advice(held_all, None);
        assert_eq!(
            refuted, unprobed,
            "a refutation may not suppress a hint it did not disprove"
        );

        // No probe: unchanged from #414, both readings, neither asserted.
        assert!(
            unprobed.contains("check lighting and framing"),
            "{unprobed}"
        );
        assert!(unprobed.contains("dimming its colour stream"), "{unprobed}");
    }

    #[test]
    fn the_capture_advice_always_keeps_the_lighting_clause() {
        // The two causes are indistinguishable from here. An unlit room
        // produces the identical shape, and this repository records it observed
        // live (`uncertain_short_circuits`: rgb faces=0, ir faces=1 at 0.92).
        // So the hint ADDS a second reading and never replaces the first.
        //
        // Deliberately NOT asserted anywhere: that some message omits the word
        // lighting. Such an assertion would pin the regression in place, making
        // the removal of correct dark-room advice a requirement to stay green.
        let held_all = CaptureShape {
            held_sessions: true,
            attempts: 10,
            ir_only_attempts: 10,
            ..CaptureShape::default()
        };
        let with_hint = capture_advice(held_all, None);
        assert!(
            with_hint.contains("check lighting and framing"),
            "the room advice must survive the hint: {with_hint}"
        );
        assert!(
            with_hint.contains("dimming its colour stream"),
            "the second reading must be offered: {with_hint}"
        );
        // The remedy is qualified on purpose. Retention reads 121-126% at an
        // RGB mean of 17; `camera-tune` refuses that evidence, and "lit room"
        // says how to make the re-measure conclusive.
        assert!(
            with_hint.contains("in a lit room"),
            "the re-measure advice must name the lighting it needs: {with_hint}"
        );
        assert!(
            !with_hint.contains("  "),
            "doubled space in a user-facing string: {with_hint}"
        );

        let plain = capture_advice(CaptureShape::default(), None);
        assert_eq!(
            plain, "check lighting and framing",
            "without the evidence the message is unchanged"
        );
    }

    #[test]
    fn a_short_capture_is_refused_before_anything_is_saved() {
        // capture_scans is best-effort, so a request for ten that yields one
        // must refuse rather than save a partial set and report success
        // (#290 review). The capture sits behind a camera, so the decision is
        // the observable shape.
        // A default shape adds nothing: this test is about the count, and the
        // starvation hint has its own.
        let plain = CaptureShape::default();
        assert!(short_capture_refusal(3, 3, plain, None).is_none());
        assert!(short_capture_refusal(1, 1, plain, None).is_none());
        let why = short_capture_refusal(1, 10, plain, None).expect("a short capture must refuse");
        assert!(why.contains("only 1 live scan captured (need 10)"), "{why}");
        assert!(
            why.contains("nothing was saved"),
            "the refusal must say the enrollment is unchanged: {why}"
        );
        // The message reaches a user mid-enrollment, so it must read as a
        // sentence: no run of spaces, and the noun agreeing with the count.
        assert!(
            !why.contains("  "),
            "doubled space in a user-facing string: {why}"
        );
        let plural =
            short_capture_refusal(2, 10, plain, None).expect("a short capture must refuse");
        assert!(plural.contains("only 2 live scans captured"), "{plural}");
        // Zero is short too, which is the case that always refused.
        assert!(short_capture_refusal(0, 1, plain, None).is_some());
    }

    #[test]
    fn enroll_sharpness_rejected_truth_table() {
        assert!(enroll_sharpness_rejected(Some(0.0), true));
        assert!(enroll_sharpness_rejected(
            Some(ENROLL_MIN_LAPLACIAN_VAR - 0.01),
            true
        ));
        assert!(!enroll_sharpness_rejected(
            Some(ENROLL_MIN_LAPLACIAN_VAR),
            true
        ));
        assert!(!enroll_sharpness_rejected(Some(120.0), true));
        assert!(enroll_sharpness_rejected(Some(f32::NAN), true));
        assert!(enroll_sharpness_rejected(Some(f32::INFINITY), true));
        assert!(enroll_sharpness_rejected(Some(f32::NEG_INFINITY), true));
        assert!(!enroll_sharpness_rejected(None, true));
        assert!(!enroll_sharpness_rejected(Some(0.0), false));
        assert!(!enroll_sharpness_rejected(Some(f32::NAN), false));
    }

    #[test]
    fn enroll_blur_gate_env_rollback_valve() {
        struct RestoreEnv {
            prev: Option<std::ffi::OsString>,
        }
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => std::env::set_var("IRLUME_ENROLL_BLUR_GATE", v),
                    None => std::env::remove_var("IRLUME_ENROLL_BLUR_GATE"),
                }
            }
        }
        let _lock = env_guard();
        let _restore = RestoreEnv {
            prev: std::env::var_os("IRLUME_ENROLL_BLUR_GATE"),
        };

        std::env::remove_var("IRLUME_ENROLL_BLUR_GATE");
        assert!(enroll_blur_gate_enabled());
        assert!(enroll_sharpness_rejected(
            Some(5.0),
            enroll_blur_gate_enabled()
        ));

        std::env::set_var("IRLUME_ENROLL_BLUR_GATE", "0");
        assert!(!enroll_blur_gate_enabled());
        assert!(!enroll_sharpness_rejected(
            Some(5.0),
            enroll_blur_gate_enabled()
        ));

        std::env::set_var("IRLUME_ENROLL_BLUR_GATE", " 0 ");
        assert!(!enroll_blur_gate_enabled());

        std::env::set_var("IRLUME_ENROLL_BLUR_GATE", "1");
        assert!(enroll_blur_gate_enabled());
    }

    #[test]
    fn short_capture_surfaces_blur_advice_without_overriding_higher_priority_faults() {
        let blurry = CaptureShape {
            attempts: 10,
            blurry_rejections: 4,
            ..CaptureShape::default()
        };
        let advice = capture_advice(blurry, None);
        assert_eq!(
            advice,
            "frames were too blurry; hold still and keep the camera in focus"
        );
        let refusal = short_capture_refusal(1, 5, blurry, None).expect("short capture refuses");
        assert!(
            refusal.contains("frames were too blurry; hold still and keep the camera in focus"),
            "{refusal}"
        );
        assert!(!refusal.contains("  "), "doubled space: {refusal}");

        // Folding across probe and top-up loops preserves blurry_rejections.
        let mut folded = CaptureShape {
            attempts: 3,
            blurry_rejections: 2,
            ..CaptureShape::default()
        };
        folded.include(CaptureShape {
            attempts: 5,
            blurry_rejections: 3,
            ..CaptureShape::default()
        });
        assert_eq!(folded.blurry_rejections, 5);

        // Confirmed starvation probe outranks blur advice.
        let confirmed = capture_advice(
            blurry,
            Some(StarvationProbeResult {
                confirmed: true,
                held_mean: 50.0,
                solo_mean: 150.0,
            }),
        );
        assert!(
            confirmed.contains("cannot sustain both streams"),
            "{confirmed}"
        );
        assert!(!confirmed.contains("too blurry"), "{confirmed}");

        // Held all-IR-only starvation hint outranks blur advice.
        let starved_and_blurry = CaptureShape {
            held_sessions: true,
            attempts: 10,
            ir_only_attempts: 10,
            blurry_rejections: 2,
            ..CaptureShape::default()
        };
        let starved_advice = capture_advice(starved_and_blurry, None);
        assert!(
            starved_advice.contains("check lighting and framing"),
            "{starved_advice}"
        );
        assert!(
            starved_advice.contains("dimming its colour stream"),
            "{starved_advice}"
        );
        assert!(!starved_advice.contains("too blurry"), "{starved_advice}");

        // Predominantly dark/IR-only shortfalls keep lighting advice over a
        // lone blurry frame.
        let mostly_dark = CaptureShape {
            attempts: 10,
            ir_only_attempts: 8,
            blurry_rejections: 1,
            ..CaptureShape::default()
        };
        assert_eq!(
            capture_advice(mostly_dark, None),
            "check lighting and framing"
        );
    }

    #[test]
    fn room_is_counted_in_the_loaded_space_and_never_underflows() {
        // The bug the per-space limit created: a profile may legally hold the
        // limit under each of several recognizers, so subtracting the TOTAL
        // from the limit underflows once a second model's templates exist,
        // which panics a checked build and wraps to a huge room in release,
        // bypassing the cap. The enroll merge path had two such subtractions
        // (#290 review).
        let mut profile = FaceProfile {
            name: "P1".into(),
            scans: Vec::new(),
            ir_calib: None,
            ir_calibs: Default::default(),
        };
        profile.scans.extend(
            (0..irlume_core::storage::MAX_SCANS_PER_PROFILE).map(|i| FaceScan {
                embed_space: Some("embed:model-a".into()),
                ..scan(vec![i as f32, 0.0, 0.0])
            }),
        );
        profile.scans.extend((0..5).map(|i| FaceScan {
            embed_space: Some("embed:model-b".into()),
            ..scan(vec![0.0, i as f32, 0.0])
        }));
        assert_eq!(
            profile.scans.len(),
            irlume_core::storage::MAX_SCANS_PER_PROFILE + 5,
            "more total scans than the per-recognizer limit, which is legal"
        );
        assert_eq!(scan_room_in(&profile, "embed:model-a"), 0);
        assert_eq!(
            scan_room_in(&profile, "embed:model-b"),
            irlume_core::storage::MAX_SCANS_PER_PROFILE - 5
        );
        // A recognizer with nothing enrolled has the full allowance, and the
        // computation never underflows for any space.
        assert_eq!(
            scan_room_in(&profile, "embed:model-c"),
            irlume_core::storage::MAX_SCANS_PER_PROFILE
        );
    }

    #[test]
    fn every_capture_is_checked_for_a_foreign_owner_not_only_the_first() {
        // A second person stepping into frame partway through an add-scan
        // session must be caught. The loop sits behind a camera, so the
        // decision is the testable shape: a capture whose FIRST scan is clean
        // and whose second belongs to another profile must still refuse.
        let mine = unit(vec![1.0, 0.0, 0.0]);
        let theirs = unit(vec![0.0, 1.0, 0.0]);
        let enr = Enrollment {
            user: "u".into(),
            profiles: vec![
                FaceProfile {
                    ir_calib: None,
                    ir_calibs: Default::default(),
                    name: "Mine".into(),
                    scans: vec![scan(mine.clone())],
                },
                FaceProfile {
                    ir_calib: None,
                    ir_calibs: Default::default(),
                    name: "Theirs".into(),
                    scans: vec![scan(theirs.clone())],
                },
            ],
            ..Default::default()
        };
        let thr = irlume_core::RGB_MATCH_THRESHOLD;
        // All mine: nothing to refuse.
        assert!(foreign_owner_in_capture(
            &enr,
            &[&mine, &mine],
            "Mine",
            LEGACY_RECOGNIZER_SPACE,
            thr
        )
        .is_none());
        // The intruder arrives on the SECOND capture: checking only the first
        // would miss it.
        assert_eq!(
            foreign_owner_in_capture(
                &enr,
                &[&mine, &theirs],
                "Mine",
                LEGACY_RECOGNIZER_SPACE,
                thr
            )
            .map(|(n, _)| n),
            Some("Theirs".to_string())
        );
        // And on the first, the case that always worked.
        assert_eq!(
            foreign_owner_in_capture(
                &enr,
                &[&theirs, &mine],
                "Mine",
                LEGACY_RECOGNIZER_SPACE,
                thr
            )
            .map(|(n, _)| n),
            Some("Theirs".to_string())
        );
    }

    #[test]
    fn collision_uses_the_engines_threshold_not_the_shipped_constant() {
        // The engine's threshold (in principle per-recognizer; since
        // ADR-0015 only the shipped recognizer exists) is what the
        // enrollment anti-mixing decision must use: a pair that counts as
        // "same person" on one scale may be strangers on another
        // model's scale. cos(a,b) here is ~0.6: a collision at the shipped
        // 0.55, not a collision at a stricter 0.8.
        // Exact by construction: cos(a,b) = 0.65 for unit a=[1,0,0] and
        // b=[0.65, sqrt(1-0.65^2), 0].
        let a = unit(vec![1.0, 0.0, 0.0]);
        let b = unit(vec![0.65, (1.0f32 - 0.65 * 0.65).sqrt(), 0.0]);
        let c = align::cosine(&a, &b);
        assert!(c > 0.55 && c < 0.8, "fixture cosine drifted: {c}");
        let enr = Enrollment {
            user: "u".into(),
            profiles: vec![FaceProfile {
                ir_calib: None,
                ir_calibs: Default::default(),
                name: "P1".into(),
                scans: vec![scan(b)],
            }],
            ..Default::default()
        };
        assert!(
            colliding_profile(&enr, &a, None, LEGACY_RECOGNIZER_SPACE, 0.55).is_some(),
            "must collide at the shipped threshold"
        );
        assert!(
            colliding_profile(&enr, &a, None, LEGACY_RECOGNIZER_SPACE, 0.8).is_none(),
            "must not collide at a stricter model threshold"
        );
    }

    #[test]
    fn collision_never_compares_across_recognizer_spaces() {
        // A template from another recognizer must not decide enrollment
        // dispositions, even when its raw vector is IDENTICAL to the probe:
        // a foreign-space cosine could merge a stranger into an unrelated
        // profile or reject a legitimate add-scan.
        let face = vec![1.0, 0.0, 0.0];
        let mut foreign = scan(face.clone());
        foreign.embed_space = Some("embed:model-b".into());
        let enr = Enrollment {
            user: "u".into(),
            profiles: vec![FaceProfile {
                ir_calib: None,
                ir_calibs: Default::default(),
                name: "P1".into(),
                scans: vec![foreign],
            }],
            ..Default::default()
        };
        // Under any OTHER recognizer the identical vector is invisible...
        assert!(colliding_profile(
            &enr,
            &face,
            None,
            LEGACY_RECOGNIZER_SPACE,
            irlume_core::RGB_MATCH_THRESHOLD
        )
        .is_none());
        assert_eq!(
            enroll_merge_target(
                &enr,
                &[&face],
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .unwrap(),
            None
        );
        // ...and under its own recognizer it collides as it always did (the
        // positive control that proves the filter, not the vector, decided).
        assert_eq!(
            colliding_profile(
                &enr,
                &face,
                None,
                "embed:model-b",
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .map(|(n, _)| n),
            Some("P1".to_string())
        );
    }

    #[test]
    fn enroll_merge_target_dispositions() {
        let face1 = vec![1.0, 0.0, 0.0];
        let face2 = vec![0.0, 1.0, 0.0];
        let novel = vec![0.0, 0.0, 1.0];
        let ir_scan = |v: Vec<f32>, space: Option<&str>| FaceScan {
            ir: Some(vec![0.5; 3]),
            ir_space: space.map(String::from),
            embed_space: None,
            ..scan(v)
        };
        let enr_with = |scans: Vec<FaceScan>| {
            let mut enr = Enrollment::new("u");
            enr.profiles.push(FaceProfile {
                ir_calib: None,
                ir_calibs: Default::default(),
                name: "P1".into(),
                scans,
            });
            enr
        };

        // Novel face: no collision, create the new profile.
        let enr = enr_with(vec![ir_scan(face1.clone(), Some("raw"))]);
        assert_eq!(
            enroll_merge_target(
                &enr,
                &[&novel],
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .unwrap(),
            None
        );

        // Same face merges into its profile regardless of IR-template state:
        // healthy current-space templates...
        assert_eq!(
            enroll_merge_target(
                &enr,
                &[&face1],
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .unwrap(),
            Some("P1".into())
        );
        // ...untagged legacy templates...
        let enr = enr_with(vec![ir_scan(face1.clone(), None)]);
        assert_eq!(
            enroll_merge_target(
                &enr,
                &[&face1],
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .unwrap(),
            Some("P1".into())
        );
        // ...templates stranded by an adapter removal (the 0.2.0 upgrade case)...
        let enr = enr_with(vec![
            ir_scan(face1.clone(), Some("adapter:deadbeef0123")),
            ir_scan(face1.clone(), Some("adapter:deadbeef0123")),
        ]);
        assert_eq!(
            enroll_merge_target(
                &enr,
                &[&face1],
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .unwrap(),
            Some("P1".into())
        );
        // ...or a profile that never had IR scans at all.
        let enr = enr_with(vec![scan(face1.clone())]);
        assert_eq!(
            enroll_merge_target(
                &enr,
                &[&face1],
                LEGACY_RECOGNIZER_SPACE,
                irlume_core::RGB_MATCH_THRESHOLD
            )
            .unwrap(),
            Some("P1".into())
        );

        // Captures matching two different profiles: refused outright.
        let mut enr = enr_with(vec![ir_scan(face1.clone(), Some("adapter:deadbeef0123"))]);
        enr.profiles.push(FaceProfile {
            ir_calib: None,
            ir_calibs: Default::default(),
            name: "P2".into(),
            scans: vec![ir_scan(face2.clone(), Some("adapter:deadbeef0123"))],
        });
        let err = enroll_merge_target(
            &enr,
            &[&face1, &face2],
            LEGACY_RECOGNIZER_SPACE,
            irlume_core::RGB_MATCH_THRESHOLD,
        )
        .unwrap_err();
        assert!(err.to_string().contains("two different profiles"));
    }

    #[test]
    fn grace_env_override_beats_the_service_table() {
        let _g = env_guard();
        // A parseable value wins for every service class.
        std::env::set_var("IRLUME_GRACE_MS", "1234");
        assert_eq!(grace_window_ms(Some("sudo")), 1234);
        assert_eq!(grace_window_ms(Some("plasmalogin")), 1234);
        assert_eq!(grace_window_ms(None), 1234);
        // 0 = legacy one-shot.
        std::env::set_var("IRLUME_GRACE_MS", "0");
        assert_eq!(grace_window_ms(None), 0);
        // The development window is bounded; excessive durations must not
        // hold a password fallback indefinitely.
        std::env::set_var("IRLUME_GRACE_MS", "60000");
        assert_eq!(grace_window_ms(None), 60000);
        for excessive in ["60001", "18446744073709551615"] {
            std::env::set_var("IRLUME_GRACE_MS", excessive);
            assert_eq!(grace_window_ms(Some("sudo")), SUDO_GRACE_WINDOW_MS);
            assert_eq!(grace_window_ms(None), GRACE_WINDOW_MS);
        }
        // Unparseable values fall back to the service table.
        std::env::set_var("IRLUME_GRACE_MS", "abc");
        assert_eq!(grace_window_ms(Some("sudo")), SUDO_GRACE_WINDOW_MS);
        assert_eq!(grace_window_ms(None), GRACE_WINDOW_MS);
        std::env::set_var("IRLUME_GRACE_MS", "");
        assert_eq!(grace_window_ms(Some("su-l")), SUDO_GRACE_WINDOW_MS);
        // Negative numbers don't parse as u64 either.
        std::env::set_var("IRLUME_GRACE_MS", "-5");
        assert_eq!(grace_window_ms(Some("runuser")), SUDO_GRACE_WINDOW_MS);
        std::env::remove_var("IRLUME_GRACE_MS");
    }

    #[test]
    fn pitch_band_recentres_on_a_calibrated_neutral() {
        // Uncalibrated: the wide bootstrap band.
        assert_eq!(pitch_band(None), (FRAME_PITCH_MIN, FRAME_PITCH_MAX));
        // Calibrated: neutral ± PITCH_TOL, tighter than the bootstrap band.
        let (lo, hi) = pitch_band(Some(0.62));
        assert!((lo - (0.62 - PITCH_TOL)).abs() < 1e-6);
        assert!((hi - (0.62 + PITCH_TOL)).abs() < 1e-6);
        assert!(hi - lo < FRAME_PITCH_MAX - FRAME_PITCH_MIN);
    }

    #[test]
    fn threshold_ladder_orderings_the_decision_paths_rely_on() {
        use irlume_core::*;
        // The adapter space uses a lower bar than raw IR (its scores are
        // recalibrated), and the mixed-light IR fallback is stricter than the
        // dark path by exactly the margin.
        // Constant relations the decision paths assume; checked at compile time.
        const { assert!(IR_ADAPTED_MATCH_THRESHOLD < IR_MATCH_THRESHOLD) };
        const { assert!(IR_FALLBACK_MARGIN > 0.0) };
        // SecureDark (ADR-0016): stage 1 ended the old inversion (less
        // evidence, looser threshold) by aligning the pure-dark bar with the
        // dim-light fallback's effective bar; stage 2's live-measured bar
        // (0.635) must stay AT OR ABOVE that fallback bar — the dark path
        // carries strictly less evidence and can never be the looser arm.
        const {
            assert!(IR_DARK_MATCH_THRESHOLD >= IR_MATCH_THRESHOLD + IR_FALLBACK_MARGIN);
            assert!(IR_DARK_MATCH_THRESHOLD > IR_MATCH_THRESHOLD);
        }
        for n in [1usize, 5, 30, 90] {
            let dark = scaled_threshold(IR_MATCH_THRESHOLD, n);
            assert!(dark >= IR_MATCH_THRESHOLD);
            assert!((dark + IR_FALLBACK_MARGIN) > dark);
            // Scaling never exceeds base + cap.
            assert!(dark <= IR_MATCH_THRESHOLD + TEMPLATE_SCALE_MAX_BUMP + 1e-6);
        }
        // More templates never lowers the bar (best-of-N FAR compensation).
        assert!(
            scaled_threshold(RGB_MATCH_THRESHOLD, 30) >= scaled_threshold(RGB_MATCH_THRESHOLD, 5)
        );
    }

    #[test]
    fn fusion_decision_table_matches_the_stage2_gate() {
        use irlume_core::fusion::*;
        // Both modalities strong at full quality: grant, prob = weighted mean.
        let f = fuse(0.9, 1.0, 0.8, 1.0);
        assert!(f.grant);
        assert!((f.prob - 0.85).abs() < 1e-6);
        // One modality at pure-noise probability vetoes the grant even when the
        // other is certain (anti single-modality-spoof floor).
        let f = fuse(0.99, 1.0, FUSION_MIN_PER_MODALITY_PROB - 0.01, 1.0);
        assert!(!f.grant);
        // No IR capture (weight 0) never grants, whatever the probabilities.
        let f = fuse(0.99, 1.0, 0.99, 0.0);
        assert!(!f.grant);
        // Boundary: the fused probability at exactly the threshold grants (>=).
        let f = fuse(FUSION_PROB_THRESHOLD, 1.0, FUSION_PROB_THRESHOLD, 1.0);
        assert!(f.grant);
        // Quality weighting: dim RGB shifts the fused prob toward IR.
        let dim = fuse(
            0.2,
            rgb_quality_weight(0.0),
            0.9,
            ir_quality_weight(true, 120.0),
        );
        let lit = fuse(
            0.2,
            rgb_quality_weight(200.0),
            0.9,
            ir_quality_weight(true, 120.0),
        );
        assert!(dim.prob > lit.prob, "{} vs {}", dim.prob, lit.prob);
    }

    #[test]
    fn ir_match_quarantines_wrong_dimension_templates() {
        let (prof, probe) = calibrated_profile(16);
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        // A probe of a different width matches nothing (adapter-contract change).
        let short_probe = vec![0.5f32; 8];
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &short_probe);
        assert_eq!(m.n_templates, 0);
        assert!(m.centroid.is_none());
        assert_eq!(m.best, f32::NEG_INFINITY);
        // The right width still matches.
        assert_eq!(
            ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe).n_templates,
            5
        );
    }

    #[test]
    fn unknown_ir_never_reaches_matching_or_centroid_in_any_space() {
        let (mut prof, probe) = calibrated_profile(16);
        for s in &mut prof.scans {
            s.ir_space = None;
        }
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        for (space, adapter) in [("raw", false), ("adapter:deadbeef0123", true)] {
            let m = ir_match_in(space, LEGACY_RECOGNIZER_SPACE, adapter, &enr, &probe);
            assert_eq!(m.n_templates, 0, "unknown templates in {space}");
            assert_eq!(m.best, f32::NEG_INFINITY);
            assert!(m.best_who.is_empty());
            assert!(m.centroid.is_none());
        }
    }

    #[test]
    fn unknown_ir_cannot_influence_tagged_matches_through_cached_calibration() {
        let (mut prof, probe) = calibrated_profile(16);
        prof.scans[0].ir_space = None;
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        let before = serde_json::to_value(&enr).unwrap();
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert_eq!(m.n_templates, 4);
        assert!(
            m.centroid.is_none(),
            "unattributable calibration must not create a centroid"
        );
        let expected = enr.profiles[0].scans[1..]
            .iter()
            .map(|s| align::cosine(&probe, s.ir.as_ref().unwrap()))
            .fold(f32::NEG_INFINITY, f32::max);
        assert_eq!(
            m.best, expected,
            "tagged templates still score in raw space"
        );
        assert_eq!(serde_json::to_value(&enr).unwrap(), before);
        // A different profile's fully tagged calibration remains available.
        let (clean, _) = calibrated_profile(16);
        enr.profiles.push(clean);
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &probe);
        assert_eq!(m.n_templates, 9);
        assert!(m.centroid.is_some());
    }

    #[test]
    fn ir_match_uncalibrated_profile_scores_raw_and_names_the_winner() {
        // Two profiles without calibration: plain cosine, winner labelled.
        let a = unit(vec![1.0, 0.0, 0.0, 0.0]);
        let b = unit(vec![0.0, 1.0, 0.0, 0.0]);
        let mk_prof = |name: &str, v: &[f32]| FaceProfile {
            name: name.into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: vec![FaceScan {
                name: "s".into(),
                rgb: vec![0.0; 4],
                ir: Some(v.to_vec()),
                ir_space: Some("raw".into()),
                embed_space: None,
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.0,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
            }],
        };
        let mut enr = Enrollment::new("u");
        enr.profiles.push(mk_prof("A", &a));
        enr.profiles.push(mk_prof("B", &b));
        let m = ir_match_in("raw", LEGACY_RECOGNIZER_SPACE, false, &enr, &b);
        assert_eq!(m.n_templates, 2);
        assert_eq!(m.best_who, "B");
        assert!((m.best - 1.0).abs() < 1e-5);
        // No calibration anywhere -> no centroid protocol.
        assert!(m.centroid.is_none());
    }

    #[test]
    fn luma_in_bbox_means_and_clamps() {
        // 4x4 frame: left half black, right half (100,100,100).
        let (w, h) = (4u32, 4u32);
        let mut rgb = vec![0u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in 2..w {
                let i = ((y * w + x) * 3) as usize;
                rgb[i] = 100;
                rgb[i + 1] = 100;
                rgb[i + 2] = 100;
            }
        }
        // Right half only: BT.601 luma of (100,100,100) is 100.
        assert!((luma_in_bbox(&rgb, w, h, &[2.0, 0.0, 4.0, 4.0]) - 100.0).abs() < 0.5);
        // Whole frame: half black, half 100 -> 50.
        assert!((luma_in_bbox(&rgb, w, h, &[0.0, 0.0, 4.0, 4.0]) - 50.0).abs() < 0.5);
        // A bbox hanging off the frame clamps instead of reading out of bounds.
        assert!((luma_in_bbox(&rgb, w, h, &[-10.0, -10.0, 100.0, 100.0]) - 50.0).abs() < 0.5);
        // Zero-area region -> 0.
        assert_eq!(luma_in_bbox(&rgb, w, h, &[1.0, 1.0, 1.0, 1.0]), 0.0);
    }

    #[test]
    fn rgb_outer_lr_luma_mean_samples_outer_15pct_columns_only() {
        // 20x4 frame: outer 15% on each side is 3 columns (0..3 and 17..20).
        let (w, h) = (20u32, 4u32);
        let mut rgb = vec![40u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in (0..3).chain(17..20) {
                let i = ((y * w + x) * 3) as usize;
                rgb[i] = 200;
                rgb[i + 1] = 200;
                rgb[i + 2] = 200;
            }
        }
        let outer = rgb_outer_lr_luma_mean(&rgb, w, h).expect("valid frame");
        assert!((outer - 200.0).abs() < 0.5, "got {outer}");
        assert_eq!(rgb_outer_lr_luma_mean(&rgb[..10], w, h), None);
        assert_eq!(rgb_outer_lr_luma_mean(&[], 0, 4), None);
    }

    #[test]
    fn rgb_backlight_contrast_ignores_invalid_off_frame_and_empty_bboxes() {
        let (w, h) = (20u32, 20u32);
        let mut rgb = vec![40u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in (0..3).chain(17..20) {
                let i = ((y * w + x) * 3) as usize;
                rgb[i] = 200;
                rgb[i + 1] = 200;
                rgb[i + 2] = 200;
            }
        }
        let mk = |score, bbox| Detection {
            score,
            bbox,
            landmarks: [(6., 6.), (14., 6.), (10., 10.), (7., 14.), (13., 14.)],
        };
        let valid = mk(0.95, [5.0, 5.0, 15.0, 15.0]);
        let (face_luma, outer_luma) =
            rgb_backlight_contrast_for_guidance(&rgb, w, h, Some(&valid), 40.0)
                .expect("valid in-frame face produces contrast");
        assert!((face_luma - 40.0).abs() < 0.1);
        assert!((outer_luma - 200.0).abs() < 0.5);

        for rejected in [
            mk(0.95, [25.0, 5.0, 35.0, 15.0]),     // off-frame
            mk(0.95, [5.0, 5.0, 5.0, 15.0]),       // zero-area
            mk(0.95, [0.1, 0.1, 0.9, 0.9]),        // sub-pixel truncates to empty
            mk(0.2, [5.0, 5.0, 15.0, 15.0]),       // below MIN_FACE_SCORE
            mk(0.95, [f32::NAN, 5.0, 15.0, 15.0]), // non-finite
        ] {
            assert_eq!(
                rgb_backlight_contrast_for_guidance(&rgb, w, h, Some(&rejected), 0.0),
                None,
                "invalid detection must not synthesize backlight contrast: score={} bbox={:?}",
                rejected.score,
                rejected.bbox
            );
        }
        assert_eq!(
            rgb_backlight_contrast_for_guidance(&rgb, w, h, None, 0.0),
            None
        );
    }

    #[test]
    fn ir_upper_flank_glare_guard_enforces_raw_provenance_and_rejects_subpixel_bboxes() {
        use irlume_camera::frame_provenance::ContributorSelection;

        let (w, h) = (100u32, 100u32);
        let mut ir = vec![80u8; (w * h) as usize];
        // Bright glare in upper-left flank [0..30, 0..40].
        for y in 0..40usize {
            for x in 0..30usize {
                ir[y * (w as usize) + x] = 240;
            }
        }
        let mk = |score, bbox| Detection {
            score,
            bbox,
            landmarks: [(40., 30.), (60., 30.), (50., 40.), (42., 50.), (58., 50.)],
        };
        let valid = mk(0.95, [30.0, 20.0, 70.0, 60.0]);

        // Allowed: raw Single (None) and raw Aggregate(Selected).
        assert!(ir_upper_flank_glare_for_guidance(
            true,
            false,
            false,
            None,
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));
        assert!(ir_upper_flank_glare_for_guidance(
            true,
            false,
            false,
            Some(ContributorSelection::Selected { index: 0 }),
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));

        // Suppressed: extended/uncertain disabled, ambient_subtract_applied, saturation_frame,
        // ReducedOverAll, or Subtracted provenance.
        assert!(!ir_upper_flank_glare_for_guidance(
            false,
            false,
            false,
            None,
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));
        assert!(!ir_upper_flank_glare_for_guidance(
            true,
            true,
            false,
            None,
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));
        assert!(!ir_upper_flank_glare_for_guidance(
            true,
            false,
            true,
            None,
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));
        assert!(!ir_upper_flank_glare_for_guidance(
            true,
            false,
            false,
            Some(ContributorSelection::ReducedOverAll),
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));
        assert!(!ir_upper_flank_glare_for_guidance(
            true,
            false,
            false,
            Some(ContributorSelection::Subtracted {
                lit_index: 1,
                ambient_index: 0,
            }),
            &ir,
            w,
            h,
            Some(&valid),
            80.0
        ));

        // Sub-pixel / off-frame / low-score bboxes with 0.0 fallback luma MUST NOT
        // fabricate glare even on a uniform indoor frame (luma 80 > 51.0).
        let uniform_indoor = vec![80u8; (w * h) as usize];
        for rejected in [
            mk(0.95, [50.2, 20.0, 50.8, 60.0]), // sub-pixel width truncates to empty
            mk(0.95, [30.0, 20.2, 70.0, 20.8]), // sub-pixel height truncates to empty
            mk(0.95, [110.0, 20.0, 140.0, 60.0]), // off-frame
            mk(0.2, [30.0, 20.0, 70.0, 60.0]),  // below MIN_FACE_SCORE
        ] {
            assert!(!ir_upper_flank_glare_for_guidance(
                true,
                false,
                false,
                None,
                &uniform_indoor,
                w,
                h,
                Some(&rejected),
                0.0
            ));
        }
    }

    #[test]
    fn rgb_luma_stats_reports_mean_and_hot_fraction() {
        // 2x2: three black pixels + one blown-out white one.
        let (w, h) = (2u32, 2u32);
        let mut rgb = vec![0u8; 12];
        rgb[0] = 255;
        rgb[1] = 255;
        rgb[2] = 255;
        let (mean, hot) = rgb_luma_stats(&rgb, w, h, &[0.0, 0.0, 2.0, 2.0]);
        assert!((mean - 63.75).abs() < 1.0, "mean {mean}");
        assert!((hot - 0.25).abs() < 1e-6, "hot {hot}");
        // No blown pixels -> hot fraction 0.
        let grey = vec![128u8; 12];
        let (_, hot) = rgb_luma_stats(&grey, w, h, &[0.0, 0.0, 2.0, 2.0]);
        assert_eq!(hot, 0.0);
        // Degenerate region -> (0, 0).
        assert_eq!(
            rgb_luma_stats(&rgb, w, h, &[1.0, 1.0, 1.0, 1.0]),
            (0.0, 0.0)
        );
    }

    #[test]
    fn mean_in_bbox_averages_and_clamps() {
        let (w, h) = (4u32, 2u32);
        let grey = [10u8, 20, 30, 40, 50, 60, 70, 80];
        assert!((mean_in_bbox(&grey, w, h, &[0.0, 0.0, 4.0, 2.0]) - 45.0).abs() < 1e-4);
        assert!((mean_in_bbox(&grey, w, h, &[0.0, 0.0, 2.0, 1.0]) - 15.0).abs() < 1e-4);
        // A bbox that straddles the frame clamps to the frame.
        assert!((mean_in_bbox(&grey, w, h, &[-9.0, -9.0, 99.0, 99.0]) - 45.0).abs() < 1e-4);
        assert_eq!(mean_in_bbox(&grey, w, h, &[3.0, 1.0, 3.0, 1.0]), 0.0);
        // A frame shorter than w*h (truncated/mismatched capture) must degrade
        // to 0.0, not panic on the out-of-bounds index.
        assert_eq!(mean_in_bbox(&grey[..3], w, h, &[0.0, 0.0, 4.0, 2.0]), 0.0);
    }

    /// A region wholly outside the frame contains no pixels, so every
    /// bbox-sampling helper must measure nothing rather than substitute the
    /// frame's far edge. The old clamp put the near corner at w-1 and the far
    /// one at w, leaving a one-pixel strip of the opposite side of the image
    /// whose mean was returned as the region's (#225). All three helpers had
    /// the same clamp, so all three are pinned here: fixing one and leaving
    /// its siblings is how this survived the first time.
    #[test]
    fn a_region_off_the_frame_measures_nothing_in_every_helper() {
        let (w, h) = (4u32, 2u32);
        let grey = [10u8, 20, 30, 40, 50, 60, 70, 80];
        // Bright far edge, so an accidental one-column sample is loud.
        let rgb: Vec<u8> = (0..(w * h)).flat_map(|i| [(i * 30) as u8; 3]).collect();

        for off in [
            [9.0f32, 0.0, 99.0, 2.0], // wholly right of the frame
            [0.0, 9.0, 4.0, 99.0],    // wholly below it
            [9.0, 9.0, 99.0, 99.0],   // past the corner
            [-99.0, 0.0, -9.0, 2.0],  // wholly left, clamped to zero width
        ] {
            assert_eq!(mean_in_bbox(&grey, w, h, &off), 0.0, "mean_in_bbox {off:?}");
            assert_eq!(luma_in_bbox(&rgb, w, h, &off), 0.0, "luma_in_bbox {off:?}");
            assert_eq!(
                rgb_luma_stats(&rgb, w, h, &off),
                (0.0, 0.0),
                "rgb_luma_stats {off:?}"
            );
        }

        // The on-frame answers are untouched: this changes off-frame boxes
        // only, and a face detection is always at least partly on-frame.
        assert!((mean_in_bbox(&grey, w, h, &[0.0, 0.0, 4.0, 2.0]) - 45.0).abs() < 1e-4);
        assert!((mean_in_bbox(&grey, w, h, &[2.0, 0.0, 4.0, 2.0]) - 55.0).abs() < 1e-4);
    }

    /// `face_frac` is the seating-distance signal the framing guide already
    /// judges by, recorded with the liveness cues so the #174 correlation is
    /// answerable from ordinary debug output. It is a fraction of frame
    /// width, so it must not depend on the frame's pixel dimensions.
    #[test]
    fn bbox_width_frac_is_a_fraction_of_frame_width() {
        // Same face, same relative size, two sensor resolutions.
        assert!((bbox_width_frac(&[100.0, 0.0, 292.0, 200.0], 640) - 0.3).abs() < 1e-6);
        assert!((bbox_width_frac(&[200.0, 0.0, 584.0, 400.0], 1280) - 0.3).abs() < 1e-6);
        // The guide's accepted band, as ends: 12% and 55% of the frame.
        assert!((bbox_width_frac(&[0.0, 0.0, 76.8, 50.0], 640) - 0.12).abs() < 1e-6);
        assert!((bbox_width_frac(&[0.0, 0.0, 352.0, 300.0], 640) - 0.55).abs() < 1e-6);
        // Degenerate inputs report no face rather than a negative or a NaN.
        assert_eq!(bbox_width_frac(&[300.0, 0.0, 100.0, 50.0], 640), 0.0);
        assert_eq!(bbox_width_frac(&[0.0, 0.0, 100.0, 50.0], 0), 0.0);
    }

    /// The clipped fraction is what #221 needs to know whether a real
    /// authentication ever measures its cues on a blown exposure. The ceiling
    /// is supplied by the caller because it is a property of the negotiated
    /// format, not of this arithmetic.
    #[test]
    fn saturated_frac_counts_pixels_at_or_above_the_supplied_ceiling() {
        let (w, h) = (4u32, 2u32);
        // Row 0 at 255, row 1 below it.
        let grey = [255u8, 255, 255, 255, 200, 254, 0, 128];
        let f = |bbox: &[f32; 4], white: u8| saturated_frac_in_bbox(&grey, w, h, bbox, white);
        assert_eq!(f(&[0.0, 0.0, 4.0, 1.0], 255), 1.0);
        assert_eq!(f(&[0.0, 1.0, 4.0, 2.0], 255), 0.0);
        assert_eq!(f(&[0.0, 0.0, 4.0, 2.0], 255), 0.5);
        // A limited-range YUV ceiling counts 254 and 255 alike, which is the
        // whole reason the ceiling is a parameter: at white=235 the second row
        // contributes its 254.
        assert_eq!(f(&[0.0, 1.0, 4.0, 2.0], 235), 0.25);
        // Out-of-frame boxes clamp; a degenerate box reports nothing.
        assert_eq!(f(&[-9.0, -9.0, 99.0, 99.0], 255), 0.5);
        assert_eq!(f(&[3.0, 1.0, 3.0, 1.0], 255), 0.0);
        // A box wholly past the right or bottom edge measures NOTHING, which
        // every bbox-sampling helper has agreed on since #225.
        assert_eq!(f(&[10.0, 0.0, 20.0, 2.0], 255), 0.0);
        assert_eq!(f(&[0.0, 9.0, 4.0, 12.0], 255), 0.0);
        // A truncated frame degrades like mean_in_bbox, never panics.
        assert_eq!(
            saturated_frac_in_bbox(&grey[..3], w, h, &[0.0, 0.0, 4.0, 2.0], 255),
            0.0
        );
    }

    /// Two different absences, one meaning: NOT MEASURED. Recording 0.0 for
    /// either would put "no clipping seen" in the corpus for a capture nobody
    /// could measure, and #221 would then be answered wrongly on exactly the
    /// cameras where clipping is hardest to see.
    #[test]
    fn saturated_frac_of_is_absent_without_a_face_or_a_known_ceiling() {
        let grey = [255u8; 16];
        let bbox = [0.0f32, 0.0, 4.0, 4.0];
        assert_eq!(saturated_frac_of(&grey, 4, 4, None, Some(255)), None);
        assert_eq!(saturated_frac_of(&grey, 4, 4, Some(&bbox), None), None);
        assert_eq!(saturated_frac_of(&grey, 4, 4, None, None), None);
        assert_eq!(
            saturated_frac_of(&grey, 4, 4, Some(&bbox), Some(255)),
            Some(1.0)
        );
    }

    #[test]
    fn flat_cross_of_reports_shadow_washout_without_altering_358_ceiling_gate() {
        let (w, h) = (120u32, 120u32);
        let det = Detection {
            bbox: [20.0, 15.0, 100.0, 105.0],
            score: 0.95,
            landmarks: [
                (44.0, 46.0),
                (76.0, 46.0),
                (60.0, 64.0),
                (48.0, 82.0),
                (72.0, 82.0),
            ],
        };
        let mut payload = vec![0u8; (w as usize) * (h as usize) * 2];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let sample: u16 = if (20..36).contains(&y) && (32..88).contains(&x) {
                    1023
                } else {
                    300 + ((x * 5 + y * 11) % 50) as u16
                };
                let bytes = sample.to_le_bytes();
                let off = (y * (w as usize) + x) * 2;
                payload[off] = bytes[0];
                payload[off + 1] = bytes[1];
            }
        }
        let snap = irlume_camera::RawIrFrameSnapshot {
            payload,
            pixel: irlume_camera::RawIrPixelFormat::Grey16,
            width: w,
            height: h,
            stride_bytes: (w as usize) * 2,
        };
        // Even with white_level = None (#358), saturated_frac_of stays None while
        // shadow flat_cross_of detects the 10-bit rail plateau on the raw Y16 snapshot.
        let dummy_grey = vec![120u8; (w * h) as usize];
        assert_eq!(
            saturated_frac_of(&dummy_grey, w, h, Some(&det.bbox), None),
            None
        );
        let reading = flat_cross_of(Some(&snap), Some(&det))
            .expect("flat_cross_of should evaluate raw Grey16 snapshot");
        assert!(reading.tight_bright_frac > 0.05);
        assert!(reading.tight_washout_flagged);
        assert!(flat_cross_of(None, Some(&det)).is_none());
        assert!(flat_cross_of(Some(&snap), None).is_none());
    }

    /// Ambient subtraction hides the ceiling it subtracts from, so the exposure
    /// gate must read the raw gate frame that `IrCaptureStats::saturation_frame`
    /// preserves. Measuring the returned pixels instead reports a blown face as
    /// pristine, which is the fail-open the #238 review found: 255 minus an
    /// ambient 1 is 254, and 254 is not at the ceiling.
    #[test]
    fn subtraction_hides_clipping_so_the_gate_reads_the_raw_frame() {
        let bbox = [0.0f32, 0.0, 4.0, 4.0];
        // A face region a quarter of which reached the sensor ceiling.
        let raw: Vec<u8> = [
            255, 255, 255, 255, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
        ]
        .into_iter()
        .collect();
        let ambient = vec![1u8; 16];
        let returned = irlume_camera::ir_probe::subtract(&raw, &ambient);

        assert_eq!(
            saturated_frac_of(&returned, 4, 4, Some(&bbox), Some(255)),
            Some(0.0),
            "control: the returned image no longer shows the clipping"
        );
        assert_eq!(
            saturated_frac_of(&raw, 4, 4, Some(&bbox), Some(255)),
            Some(0.25),
            "the raw gate frame is where the clipping is still measurable"
        );
    }

    #[test]
    fn strobe_differential_separates_active_3d_face_from_emissive_nir_display() {
        let (w, h) = (8u32, 8u32);
        let bbox = [0.0f32, 0.0, 8.0, 8.0];
        // Synthetic 3D-like face reflectance relief: bright center/nose,
        // medium cheeks, darker chin/sockets.
        let mut face = Vec::with_capacity(64);
        for y in 0..8usize {
            for x in 0..8usize {
                let v: u8 = match (y, x) {
                    (2..=4, 3..=4) => 145,
                    (1..=5, 2..=5) => 110,
                    _ => 50,
                };
                face.push(v);
            }
        }

        // Genuine indoor D1 capture (dark frame ~1, lit frame = face + 1).
        let dark_indoor = vec![1u8; 64];
        let lit_indoor: Vec<u8> = face.iter().map(|&p| p.saturating_add(1)).collect();
        let indoor = strobe_differential_in_bbox(&lit_indoor, &dark_indoor, w, h, &bbox)
            .expect("indoor diff");
        assert!(indoor.diff_std > 25.0, "{indoor:?}");
        assert!(indoor.contrast_keep > 0.98, "{indoor:?}");
        assert!(indoor.diff_mean > 70.0, "{indoor:?}");

        // Genuine window daylight D1 capture (ambient + active strobe).
        let dark_win: Vec<u8> = face
            .iter()
            .map(|&p| 40u8.saturating_add(((u16::from(p) * 3) / 10) as u8))
            .collect();
        let lit_win: Vec<u8> = dark_win
            .iter()
            .zip(&face)
            .map(|(&d, &p)| d.saturating_add(((u16::from(p) * 7) / 10) as u8))
            .collect();
        let window =
            strobe_differential_in_bbox(&lit_win, &dark_win, w, h, &bbox).expect("window diff");
        assert!(window.diff_std > 18.0, "{window:?}");
        assert!(window.contrast_keep > 0.65, "{window:?}");

        // Red Bleed (CVE-2025-26644) emissive NIR-LCD spoof: face is emitted
        // continuously in BOTH dark and lit frames; strobe adds uniform flat
        // glass glare (+15).
        let dark_lcd: Vec<u8> = face.iter().map(|&p| p.saturating_add(1)).collect();
        let lit_lcd: Vec<u8> = dark_lcd.iter().map(|&p| p.saturating_add(15)).collect();
        let lcd = strobe_differential_in_bbox(&lit_lcd, &dark_lcd, w, h, &bbox).expect("lcd diff");
        assert!(
            lcd.lit_std > 25.0,
            "raw lit frame still looks like a face: {lcd:?}"
        );
        assert!(
            lcd.diff_std < 0.5,
            "emissive LCD contrast must collapse in lit-dark: {lcd:?}"
        );
        assert!(lcd.contrast_keep < 0.02, "{lcd:?}");
    }

    #[test]
    fn strobe_differential_returns_none_on_invalid_or_empty_inputs() {
        let buf = vec![80u8; 16];
        let bbox = [0.0f32, 0.0, 4.0, 4.0];
        assert!(strobe_differential_in_bbox(&buf[..15], &buf, 4, 4, &bbox).is_none());
        assert!(strobe_differential_in_bbox(&buf, &buf[..15], 4, 4, &bbox).is_none());
        assert!(strobe_differential_in_bbox(&buf, &buf, 0, 4, &bbox).is_none());
        assert!(strobe_differential_in_bbox(&buf, &buf, 4, 0, &bbox).is_none());
        assert!(strobe_differential_in_bbox(&buf, &buf, 4, 4, &[4.0, 0.0, 4.0, 4.0]).is_none());
        assert!(strobe_differential_in_bbox(&buf, &buf, 4, 4, &[3.0, 3.0, 1.0, 1.0]).is_none());
        assert!(
            strobe_differential_in_bbox(&buf, &buf, 4, 4, &[f32::NAN, 0.0, 4.0, 4.0]).is_none()
        );
    }

    /// No detection means NO distance signal, and 0.0 is how that is spelled:
    /// a reader correlating cues against face size must be able to drop those
    /// rows rather than treat them as "a face filling nothing".
    #[test]
    fn face_frac_of_reports_zero_when_nothing_was_detected() {
        assert_eq!(face_frac_of(None, 640), 0.0);
        let bbox = [100.0f32, 0.0, 292.0, 200.0];
        assert!((face_frac_of(Some(&bbox), 640) - 0.3).abs() < 1e-6);
    }

    /// The center/edge ratio's GEOMETRY is bbox-relative (the inner box is
    /// half the bbox per side), so the same face filling more of the frame
    /// must read the same ratio. This is what makes #174 a question about
    /// physics and pixel count rather than about the formula: it isolates
    /// the one part that is scale invariant by construction, so a
    /// correlation found on hardware cannot be blamed on the sampling
    /// geometry.
    #[test]
    fn center_edge_ratio_is_invariant_to_apparent_face_size() {
        // One synthetic "face": a bright center square on a dim rim, drawn at
        // two scales in two frames, each filling its bbox identically.
        let render = |side: u32| -> Vec<u8> {
            let mut buf = vec![40u8; (side * side) as usize];
            let q = side / 4;
            for y in q..(side - q) {
                for x in q..(side - q) {
                    buf[(y * side + x) as usize] = 200;
                }
            }
            buf
        };
        let small = render(40);
        let large = render(160);
        let r_small = center_edge_ratio(&small, 40, 40, &[0.0, 0.0, 40.0, 40.0]);
        let r_large = center_edge_ratio(&large, 160, 160, &[0.0, 0.0, 160.0, 160.0]);
        assert!(r_small > 1.0 && r_large > 1.0, "{r_small} {r_large}");
        assert!(
            (r_small - r_large).abs() < 0.05,
            "the ratio must not move with apparent size on identical content: \
             {r_small} vs {r_large}"
        );
        // The pixel count behind it does move, and the guard against a face
        // too small to sample is a hard floor, not a gradual one.
        assert_eq!(
            center_edge_ratio(&small, 40, 40, &[0.0, 0.0, 4.0, 4.0]),
            0.0
        );
    }

    #[test]
    fn center_edge_ratio_rises_with_center_emphasis() {
        let (w, h) = (40u32, 40u32);
        let bbox = [0.0f32, 0.0, 40.0, 40.0];
        // Emitter-lit 3D face: the center quarter markedly brighter than the rim.
        let mut face = vec![40u8; (w * h) as usize];
        for y in 10..30 {
            for x in 10..30 {
                face[(y * w + x) as usize] = 200;
            }
        }
        let deep = center_edge_ratio(&face, w, h, &bbox);
        assert!(deep > 1.5, "center-lit face must read deep, got {deep}");
        // Flat 2D surface (screen/photo): uniform -> ratio ~1.
        let flat = vec![120u8; (w * h) as usize];
        let flat_r = center_edge_ratio(&flat, w, h, &bbox);
        assert!((flat_r - 1.0).abs() < 0.05, "flat ratio {flat_r}");
        assert!(deep > flat_r, "monotonic: 3D > 2D");
        // Degenerate boxes and black frames return 0 (no signal, never inf).
        assert_eq!(center_edge_ratio(&face, w, h, &[0.0, 0.0, 3.0, 3.0]), 0.0);
        let black = vec![0u8; (w * h) as usize];
        assert_eq!(center_edge_ratio(&black, w, h, &bbox), 0.0);
    }

    /// 64x48 IR frame with optional specular glints at the two eye landmarks.
    fn ir_frame_with_glints(left: bool, right: bool) -> (Vec<u8>, Landmarks5) {
        let (w, h) = (64usize, 48usize);
        let mut grey = vec![60u8; w * h];
        let lm: Landmarks5 = [
            (20.0, 20.0),
            (44.0, 20.0),
            (32.0, 28.0),
            (24.0, 36.0),
            (40.0, 36.0),
        ];
        if left {
            grey[20 * w + 20] = 250;
        }
        if right {
            grey[20 * w + 44] = 250;
        }
        (grey, lm)
    }

    /// A peak that reached the format's ceiling measured nothing, and must not
    /// be recorded as the strongest possible reading (#222).
    #[test]
    fn a_glint_at_the_ceiling_reads_as_absent_not_as_maximal() {
        // ONE glint, so the peak over both eye windows is the value set here;
        // with two the other eye's 250 would mask what is being tested.
        let (mut grey, lm) = ir_frame_with_glints(true, false);
        grey[20 * 64 + 20] = 255;

        // Full-range GREY8: 255 is the ceiling, so the reading says nothing.
        assert_eq!(eye_glint_of(&grey, 64, 48, Some(&lm), Some(255)), None);
        // One grey level below the ceiling is a real measurement.
        grey[20 * 64 + 20] = 254;
        assert_eq!(
            eye_glint_of(&grey, 64, 48, Some(&lm), Some(255)),
            Some(254.0)
        );

        // Limited-range (235) rails earlier, and `>=` covers 236..=255 as well,
        // matching how the saturation fraction tests its own ceiling.
        grey[20 * 64 + 20] = 235;
        assert_eq!(eye_glint_of(&grey, 64, 48, Some(&lm), Some(235)), None);
        assert_eq!(
            eye_glint_of(&grey, 64, 48, Some(&lm), Some(255)),
            Some(235.0)
        );

        // A format that cannot name its ceiling passes the peak through, which
        // is exactly today's behaviour. #237 settled this direction: refusing on
        // a number nobody produced would deny every non-GREY8 module.
        grey[20 * 64 + 20] = 255;
        assert_eq!(
            eye_glint_of(&grey, 64, 48, Some(&lm), None),
            Some(255.0),
            "no known ceiling means no ceiling test"
        );

        // No IR face is an absence, not a measured dark eye.
        assert_eq!(eye_glint_of(&grey, 64, 48, None, Some(255)), None);
    }

    #[test]
    fn eye_glint_finds_the_specular_peak() {
        let (grey, lm) = ir_frame_with_glints(true, true);
        assert_eq!(eye_glint(&grey, 64, 48, &lm), 250.0);
        // No glint: the diffuse background level is the peak.
        let (grey, lm) = ir_frame_with_glints(false, false);
        assert_eq!(eye_glint(&grey, 64, 48, &lm), 60.0);
        // Landmarks fully outside the frame: nothing sampled, peak 0.
        let far: Landmarks5 = [(-500.0, -500.0); 5];
        assert_eq!(eye_glint(&grey, 64, 48, &far), 0.0);

        // The window is BOUNDED: a bright pixel away from both eyes must not
        // be picked up. Moved here from a duplicate of this function that
        // irlume-cli carried for its dev probe; the probe now calls this one
        // (#222), and the copy went with it rather than the assertion.
        let (w, h) = (64u32, 48u32);
        let mut plain = vec![0u8; (w * h) as usize];
        let lm: Landmarks5 = [
            (10.0, 10.0),
            (30.0, 10.0),
            (20.0, 20.0),
            (12.0, 28.0),
            (28.0, 28.0),
        ];
        assert_eq!(eye_glint(&plain, w, h, &lm), 0.0);
        plain[(12 * w + 12) as usize] = 200; // inside radius 8 of the left eye
        plain[(44 * w + 60) as usize] = 255; // far from both: must not count
        assert_eq!(
            eye_glint(&plain, w, h, &lm),
            200.0,
            "a bright pixel outside both eye windows must not become the peak"
        );
    }

    #[test]
    fn nan_landmarks_never_read_the_frame_corner_as_an_eye() {
        // Rust's saturating float→int cast turns NaN into 0, so before the
        // finite guards a NaN eye sampled pixel (0,0). With a bright corner
        // (emitter bloom is a realistic stand-in) the probe measured
        // eye_glint=255 from landmarks that do not exist. The glint cue must
        // fail closed instead.
        let (mut grey, _) = ir_frame_with_glints(false, false);
        // A SPIKE over darker neighbors, not a uniform block: the contrast
        for y in 0..4u32 {
            for x in 0..4u32 {
                grey[(y * 64 + x) as usize] = 60;
            }
        }
        grey[0] = 255;
        let nan: Landmarks5 = [(f32::NAN, f32::NAN); 5];
        assert_eq!(eye_glint(&grey, 64, 48, &nan), 0.0);
        // One placeable eye is still not enough: the glint helper scores the
        // whole set 0.0 rather than letting the valid eye vouch
        // for a set whose producer emitted a non-finite point (#293 review:
        // per-eye skipping let a bright valid eye carry the score). The
        // placeable eye sits ON a bright disk so the unguarded value is
        // provably nonzero.
        let (mut bright, lm) = ir_frame_with_glints(true, true);
        for y in 0..4u32 {
            for x in 0..4u32 {
                bright[(y * 64 + x) as usize] = 60;
            }
        }
        bright[0] = 255;
        let one: Landmarks5 = [lm[0], (f32::NAN, 20.0), lm[2], lm[3], lm[4]];
        assert_eq!(eye_glint(&bright, 64, 48, &one), 0.0);
    }

    /// A truncated IR frame (buffer shorter than w*h, from a driver reporting a
    /// short sizeimage) must degrade the glint cue to 0.0, not panic the root
    /// daemon on an out-of-bounds index. The landmarks sit deep in the frame, so
    /// an unguarded index would run past the short slice.
    #[test]
    fn glint_cues_survive_a_truncated_ir_frame() {
        let (grey, lm) = ir_frame_with_glints(true, true);
        let short = &grey[..grey.len() / 4]; // buffer well under w*h
        assert_eq!(eye_glint(short, 64, 48, &lm), 0.0);
    }
}

#[cfg(test)]
mod pad_cue_tests {
    use super::{
        pad_downgrades, pad_evidence_refusal, pad_policy_refusal, PadEvidence, PadModality,
        PadRequirements,
    };
    use super::{vit_vote_denies, IR_PAD_THRESHOLD, VIT_PAD_VOTE_N};
    use irlume_liveness::Verdict;

    #[test]
    fn runtime_failure_situations_override_framing() {
        use super::{attempt_situation_label, auth_attempt_situation, AttemptFacts};
        let facts = [
            AttemptFacts::default(),
            AttemptFacts {
                rgb_face: Some((0.9, 0.9)),
                face_frac: 0.2,
                rgb_face_brightness: 150.0,
                ..Default::default()
            },
            AttemptFacts {
                rgb_face: Some((0.5, 0.5)),
                face_frac: 0.2,
                rgb_face_brightness: 150.0,
                glint: Some(0.0),
                ..Default::default()
            },
        ];
        let mut kinds = Vec::new();
        for modality in [PadModality::Rgb, PadModality::Ir] {
            for evidence in [
                PadEvidence::Unavailable,
                PadEvidence::InferenceFailed,
                PadEvidence::NotApplicable,
            ] {
                let out = pad_evidence_refusal(modality, evidence).unwrap();
                assert!(!out.granted && !out.live);
                assert_eq!(out.score, 0.0);
                assert!(!super::presence_retryable(&out));
                kinds.push(out.kind);
            }
        }
        kinds.push(super::liveness_deny_kind(
            Verdict::Uncertain,
            irlume_liveness::DenyCause::ExposureUnmeasurable,
        ));
        for kind in kinds {
            for f in &facts {
                assert_eq!(
                    attempt_situation_label(auth_attempt_situation(kind, f)),
                    "unavailable",
                    "{kind:?}: {f:?}"
                );
            }
        }
        // Only the explicit operational refusal overrides these measurements.
        for (f, expected) in facts.iter().zip(["no face", "off-center", "glint below"]) {
            assert_eq!(
                attempt_situation_label(auth_attempt_situation(super::OutcomeKind::OtherDeny, f)),
                expected
            );
        }
    }

    #[test]
    fn applicable_pad_unavailable_is_terminal_password_fallback_not_abstention() {
        let refusal = pad_evidence_refusal(PadModality::Rgb, PadEvidence::Unavailable)
            .expect("required unavailable PAD must refuse face authentication");

        assert_eq!(refusal.kind, super::OutcomeKind::RuntimeUnavailable);
        assert!(!super::presence_retryable(&refusal));
        assert!(refusal.reason.contains("RGB PAD is unavailable"));
        assert!(refusal.reason.contains("use your password"));
    }

    #[test]
    fn pad_requirements_follow_the_grant_modalities() {
        assert!(pad_policy_refusal(
            PadRequirements::RgbOnly,
            PadEvidence::Score(0.1),
            PadEvidence::NotApplicable,
        )
        .is_none());
        assert!(pad_policy_refusal(
            PadRequirements::RgbAndIr,
            PadEvidence::Score(0.1),
            PadEvidence::Score(0.1),
        )
        .is_none());
        assert!(pad_policy_refusal(
            PadRequirements::IrOnly,
            PadEvidence::NotApplicable,
            PadEvidence::Score(0.1),
        )
        .is_none());

        let paired_ir_missing = pad_policy_refusal(
            PadRequirements::RgbAndIr,
            PadEvidence::Score(0.1),
            PadEvidence::Unavailable,
        )
        .expect("paired grants require IR PAD");
        assert!(paired_ir_missing.reason.contains("IR PAD is unavailable"));

        assert!(pad_policy_refusal(
            PadRequirements::IrOnly,
            PadEvidence::Unavailable,
            PadEvidence::Score(0.1),
        )
        .is_none());

        let required_but_not_evaluated = pad_policy_refusal(
            PadRequirements::RgbOnly,
            PadEvidence::NotApplicable,
            PadEvidence::NotApplicable,
        )
        .expect("a required modality must produce a PAD score");
        assert!(required_but_not_evaluated
            .reason
            .contains("RGB PAD was not evaluated"));
    }

    #[test]
    fn applicable_pad_inference_failure_is_password_fallback() {
        let refusal = pad_policy_refusal(
            PadRequirements::IrOnly,
            PadEvidence::NotApplicable,
            PadEvidence::InferenceFailed,
        )
        .expect("required failed PAD inference must refuse face authentication");

        assert_eq!(refusal.kind, super::OutcomeKind::RuntimeUnavailable);
        assert!(!super::presence_retryable(&refusal));
        assert!(refusal.reason.contains("IR PAD inference failed"));
        assert!(refusal.reason.contains("use your password"));
    }

    #[test]
    fn pending_rgb_pad_is_retryable_but_does_not_mask_required_ir_failure() {
        let pending = pad_policy_refusal(
            PadRequirements::RgbOnly,
            PadEvidence::Pending,
            PadEvidence::NotApplicable,
        )
        .unwrap();
        assert!(!pending.granted);
        assert!(super::presence_retryable(&pending));
        for ir in [
            PadEvidence::Unavailable,
            PadEvidence::InferenceFailed,
            PadEvidence::NotApplicable,
        ] {
            let refusal =
                pad_policy_refusal(PadRequirements::RgbAndIr, PadEvidence::Pending, ir).unwrap();
            assert!(!refusal.granted);
            assert!(!super::presence_retryable(&refusal));
            assert!(refusal.reason.starts_with("IR PAD"));
        }
        assert!(pad_policy_refusal(
            PadRequirements::IrOnly,
            PadEvidence::Pending,
            PadEvidence::Score(0.1)
        )
        .is_none());
    }

    #[test]
    fn every_authentication_grant_path_checks_required_pad_first() {
        let source = include_str!("lib.rs");
        let auth = &source[source.find("fn authenticate_once").unwrap()
            ..source.find("/// 1:N identify").unwrap()];
        let dark_start = auth.find("// Dark path:").unwrap();
        let (rgb_path, dark_path) = auth.split_at(dark_start);

        let rgb_check = rgb_path
            .find("pad_policy_refusal(requirements, a.rgb_pad, a.ir_pad)")
            .expect("RGB authentication path must enforce applicable PAD");
        let rgb_grant = rgb_path
            .find("Outcome::grant")
            .expect("RGB authentication path must contain a grant arm");
        assert!(
            rgb_check < rgb_grant,
            "RGB PAD must be checked before grants"
        );

        let dark_check = dark_path
            .find("pad_policy_refusal(PadRequirements::IrOnly, a.rgb_pad, a.ir_pad)")
            .expect("dark authentication path must enforce IR PAD");
        let dark_grant = dark_path
            .find("Outcome::grant")
            .expect("dark authentication path must contain a grant arm");
        assert!(
            dark_check < dark_grant,
            "dark IR PAD must be checked before grants"
        );
    }

    #[test]
    fn fires_only_on_live_plus_confident_fake() {
        assert!(pad_downgrades(Verdict::Live, Some(0.9), 0.5));
        assert!(pad_downgrades(Verdict::Live, Some(0.5), 0.5)); // at threshold
        assert!(!pad_downgrades(Verdict::Live, Some(0.49), 0.5));
        assert!(!pad_downgrades(Verdict::Live, None, 0.5));
    }

    /// The ViT PAD vote (ADR-0013): abstains until N scores, median decides,
    /// the window slides, and the threshold sits in the measured gap between
    /// presentation medians: genuine topped at 0.465 (dim-marginal, Zenbook)
    /// and the lowest banner median on record is 0.594 (banner close,
    /// Zenbook; 0.656 at login distance). These assertions pin both sides of
    /// that gap. A raised threshold also passes more of the NexiGo banner,
    /// scored in PR #516 only once per assessment call, 0.576-0.607 at login
    /// distance and 0.516-0.603 close (ADR-0013 amendment 2026-10-22). The LFW tail
    /// is not pinned here, and the shipped line already touches it: with
    /// each identity's LFW images taken in fives, 4 of 1,072 groups reach
    /// 0.55, 24 reach 0.52 and 131 reach 0.50 (ADR-0013 amendment
    /// 2026-10-21).
    #[test]
    fn vit_vote_abstains_until_full_and_the_threshold_pins_the_measured_window() {
        // Worst measured genuine presentation (0.465): never a denial.
        let mut genuine = Vec::new();
        for i in 0..VIT_PAD_VOTE_N {
            genuine.push(0.465);
            assert!(!vit_vote_denies(&genuine), "genuine frame {i} denied");
        }
        // Lowest banner presentation median on record (0.594, banner close,
        // Zenbook): every full window denies.
        let mut banner = Vec::new();
        for i in 0..VIT_PAD_VOTE_N {
            banner.push(0.594);
            assert_eq!(
                vit_vote_denies(&banner),
                i == VIT_PAD_VOTE_N - 1,
                "vote must abstain until the window fills"
            );
        }
        // Sliding window: a 6th score drops the 1st. Four genuine scores
        // followed by sustained attacks deny once the window is attack-majority.
        let mut slide = vec![0.30; VIT_PAD_VOTE_N];
        assert!(!vit_vote_denies(&slide));
        slide.push(0.90);
        assert!(!vit_vote_denies(&slide), "window still holds 4 genuine");
        // After two pushes the window is [0.30,0.30,0.30,0.90,0.90]:
        // median 0.30, still no denial.
        slide.push(0.90);
        assert!(!vit_vote_denies(&slide));
        // Two more: window [0.30,0.90,0.90,0.90,0.90], median 0.90.
        slide.push(0.90);
        slide.push(0.90);
        assert!(vit_vote_denies(&slide), "sustained attack denies");
        // A single outlier among genuine never denies (median robustness).
        let mut outlier = vec![0.40; VIT_PAD_VOTE_N - 1];
        outlier.push(0.99);
        assert!(
            !vit_vote_denies(&outlier),
            "one spoof outlier among genuine must not deny"
        );
    }

    #[test]
    fn vit_threshold_sits_between_the_measured_genuine_max_and_attack_floor() {
        // Behavioral pin (not a const assert): a window of the worst measured
        // genuine presentation median (0.465, Zenbook, dim-marginal) must
        // never deny, and a window of the lowest banner presentation median
        // on record (0.594, Zenbook, banner close) must always deny. Moving
        // VIT_PAD_THRESHOLD across either boundary fails this.
        let genuine = vec![0.465; VIT_PAD_VOTE_N];
        assert!(
            !vit_vote_denies(&genuine),
            "threshold crosses the highest genuine presentation median (0.465): false denials"
        );
        let banner = vec![0.594; VIT_PAD_VOTE_N];
        assert!(
            vit_vote_denies(&banner),
            "threshold crosses the lowest banner presentation median (0.594): dropped detections"
        );
        assert_eq!(
            VIT_PAD_VOTE_N, 5,
            "the vote protocol is part of the measurement"
        );
    }

    #[test]
    fn the_shipped_ir_threshold_sits_in_the_measured_window() {
        // The 2026-07-17 qualification measured genuine faces at 0.001-0.13
        // (offline corpus) with one out-of-distribution genuine reading at
        // 0.702 on 2026-07-27 (the reading that denied a real user when the
        // threshold was 0.5), and the vinyl-print attack at 0.998-1.0000
        // medians with a measured floor of 0.941 (2026-07-27, 6/6 flagged at
        // 0.941-1.000). The 2026-08-23 SecureDark lit-room control (RGB lens
        // occluded, room lit, genuine face via IR) measured 0.799 — the
        // worst genuine excursion on record, an out-of-domain regime (FLIR
        // trained on emitter-dark NIR), disclosed in ADR-0016. The operating
        // window is 0.799-0.941; the threshold must stay inside it. Raising
        // it "to be safer" crosses the attack floor and drops detections;
        // lowering it crosses the genuine excursion and denies real faces.
        const MEASURED_GENUINE_EXCURSION: f32 = 0.799;
        const MEASURED_ATTACK_FLOOR: f32 = 0.941;
        const { assert!(IR_PAD_THRESHOLD > MEASURED_GENUINE_EXCURSION) };
        const { assert!(IR_PAD_THRESHOLD < MEASURED_ATTACK_FLOOR) };
        // Behavioral pin of both sides through the deny-only helper.
        assert!(!pad_downgrades(
            Verdict::Live,
            Some(MEASURED_GENUINE_EXCURSION),
            IR_PAD_THRESHOLD
        ));
        assert!(pad_downgrades(
            Verdict::Live,
            Some(MEASURED_ATTACK_FLOOR),
            IR_PAD_THRESHOLD
        ));
    }

    #[test]
    fn never_touches_a_non_live_verdict() {
        // The deny-only property: a gate rejection or non-response stands even
        // if the cue is confident the presentation is genuine or a spoof; the
        // cue can tighten the gate, never loosen or reshape it.
        for v in [Verdict::Spoof, Verdict::Uncertain] {
            for p in [None, Some(0.0), Some(0.49), Some(0.5), Some(1.0)] {
                assert!(!pad_downgrades(v, p, 0.5));
            }
        }
    }
}

/// Engine tests against the REAL shipped models (fetched under `models/` by
/// scripts/fetch-models.sh), with
/// the camera devices pointed at nonexistent nodes so no capture can ever run:
/// everything from the capture boundary inward errors with "no camera found",
/// and everything decided BEFORE the camera (enrollment state, bindings,
/// policy, builder wiring) is asserted for real. The engine is expensive to
/// build (the 512-D recognizer session), so one instance is shared.
#[cfg(test)]
mod engine_tests {
    #[cfg(feature = "test-support")]
    mod test_support_tests {
        include!("test_support_tests.rs");
    }
    mod budget_suggestion_tests;
    mod grouped_tests;
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    mod identity_characterization_tests;
    mod lid_and_suspend_tests;
    mod managed_pad_tests;
    mod managed_timing_tests;
    mod pad_failure_precedence_tests;
    mod pair_identity_tests;
    mod request_preparation_tests;
    mod secondary_camera_tests;
    mod split_admission_tests;
    mod split_authentication_tests;
    mod split_capture_tests;
    mod split_enrollment_tests;
    mod split_ir_only_tests;
    mod split_routing_tests;
    use super::tests::env_guard;
    use super::*;
    use irlume_core::storage::{CameraBinding, Enrollment, FaceProfile, FaceScan};
    use std::sync::{Mutex, MutexGuard, OnceLock};

    const NO_RGB: &str = "/dev/irlume-test-none-rgb";
    const NO_IR: &str = "/dev/irlume-test-none-ir";

    fn model_path(name: &str) -> String {
        format!("{}/../../models/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    /// Set the telemetry switch, then point `ort` (load-dynamic) at the
    /// packaged onnxruntime when the test env doesn't already provide
    /// `ORT_DYLIB_PATH`.
    fn ort_init() {
        // A test against a runtime that has the telemetry provider must not
        // send its initialization event: the switch is set before the first
        // load, as the vision crate's test helper sets it.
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
    }

    #[test]
    fn the_test_helper_sets_the_telemetry_switch_before_any_load() {
        let source = include_str!("lib.rs");
        let body = source.split("fn ort_init() {").nth(1).expect("fn ort_init");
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

    pub(crate) struct Shared {
        engine: Engine,
        /// `ir_space()` observed right after loading a real adapter file, for
        /// the digest-naming assertion (the shared engine then reverts to raw).
        adapter_space: String,
    }

    /// LOCK ORDER: every engine test takes env_guard() FIRST, then shared().
    /// The initializer itself must NOT lock (the caller already holds the env
    /// guard, and std Mutex is not reentrant); it only touches env vars no
    /// other test reads (`IRLUME_FORCE_NO_IR`, `ORT_DYLIB_PATH`).
    pub(crate) fn shared() -> MutexGuard<'static, Shared> {
        static S: OnceLock<Mutex<Shared>> = OnceLock::new();
        S.get_or_init(|| {
            ort_init();
            // Deterministic hardware probe on any machine: no IR pair, so the
            // engine sits in convenience tier. Left set for the whole process.
            std::env::set_var("IRLUME_FORCE_NO_IR", "1");
            let e = Engine::load(
                &model_path("face_detection_yunet_2023mar.onnx"),
                &model_path("glintr100.onnx"),
            )
            .expect("engine load")
            .with_devices(NO_RGB, NO_IR);
            // Absent optional model files are a no-op for every builder.
            let e = e
                .with_ir_adapter("/nonexistent/adapter.onnx")
                .unwrap()
                .with_mesh("/nonexistent/mesh.onnx")
                .unwrap()
                .with_blaze_rescue("/nonexistent/blaze.onnx")
                .unwrap()
                .with_pad_ir("/nonexistent/pad.onnx")
                .unwrap();
            assert!(
                !e.has_ir_adapter() && !e.has_mesh() && !e.has_blaze_rescue() && !e.has_pad_ir(),
                "absent model files must leave the engine bare"
            );
            // A mesh file that EXISTS but will not load must hand the engine
            // back beside the error, not consume it: the daemon degrades on
            // this (recognition still works) where a fatal treatment turned
            // "mesh gates off" into "face auth dead" on hosts whose bundled
            // TFLite runtime does not load.
            let bogus = std::env::temp_dir()
                .join(format!("irlume-bogus-mesh-{}.tflite", std::process::id()));
            std::fs::write(&bogus, b"TFL3 this is not a model").unwrap();
            let (e, err) = e.with_mesh_degraded(&bogus.to_string_lossy());
            assert!(
                err.is_some(),
                "an unloadable mesh must report its error to the caller"
            );
            assert!(!e.has_mesh(), "the engine must come back mesh-less");
            let _ = std::fs::remove_file(&bogus);
            let bogus_pad =
                std::env::temp_dir().join(format!("irlume-bogus-pad-{}.onnx", std::process::id()));
            std::fs::write(&bogus_pad, b"not an ONNX model").unwrap();
            let (e, vit_err) = e.with_vit_pad_degraded(&bogus_pad.to_string_lossy());
            assert!(
                vit_err.is_some(),
                "an unloadable RGB PAD must report its error"
            );
            assert!(
                !e.has_vit_pad(),
                "the engine must come back without RGB PAD"
            );
            let (e, ir_err) = e.with_pad_ir_degraded(&bogus_pad.to_string_lossy());
            assert!(
                ir_err.is_some(),
                "an unloadable IR PAD must report its error"
            );
            assert!(!e.has_pad_ir(), "the engine must come back without IR PAD");
            let _ = std::fs::remove_file(&bogus_pad);
            assert_eq!(e.ir_space(), "raw");
            // A present adapter file flips the IR space to its digest name. Any
            // valid ONNX serves; `apply` is never called (BlazeFace here).
            let blaze = model_path("blaze_face_short_range.onnx");
            let e = e.with_ir_adapter(&blaze).unwrap();
            assert!(e.has_ir_adapter());
            let adapter_space = e.ir_space().to_string();
            let mut e = e
                .with_mesh(&model_path("face_landmark.onnx"))
                .unwrap()
                .with_blaze_rescue(&blaze)
                .unwrap()
                .with_pad_ir(&blaze)
                .unwrap();
            // Shared baseline is the raw (no-adapter) space; tests needing an
            // adapter set one temporarily and restore.
            e.ir_adapter = None;
            e.ir_space = "raw".into();
            Mutex::new(Shared {
                engine: e,
                adapter_space,
            })
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    /// Fresh state sandbox: temp IRLUME_STATE_DIR + a method conf pointing at a
    /// missing file (=> Auto). Caller must hold the env guard.
    fn state_sandbox(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("irlume-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_STATE_DIR", &dir);
        std::env::set_var("IRLUME_METHOD_CONF", dir.join("no-method-conf"));
        // Authentication now reads the sensor policy too. Keep tests independent
        // of the host's protected settings and retain the default-dual fixture.
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        dir
    }

    fn teardown_sandbox(dir: &std::path::Path) {
        std::env::remove_var("IRLUME_STATE_DIR");
        std::env::remove_var("IRLUME_METHOD_CONF");
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Write a PLAINTEXT enrollment (what a no-TPM host stores); never goes
    /// through storage::save, which would touch this machine's real TPM.
    fn write_enrollment(dir: &std::path::Path, e: &Enrollment) {
        std::fs::write(
            dir.join(format!("{}.json", e.user)),
            serde_json::to_vec(e).unwrap(),
        )
        .unwrap();
    }

    fn unit512(seed: usize) -> Vec<f32> {
        let mut v: Vec<f32> = (0..512)
            .map(|j| (j as f32 * 0.7).sin() + 0.05 * (seed as f32 * 1.3 + j as f32).sin())
            .collect();
        let n = v.iter().map(|x| x * x).sum::<f32>().sqrt() + 1e-9;
        v.iter_mut().for_each(|x| *x /= n);
        v
    }

    fn scan512(seed: usize, ir: bool, space: Option<&str>) -> FaceScan {
        FaceScan {
            name: format!("Face Scan {seed}"),
            rgb: unit512(seed),
            ir: ir.then(|| unit512(seed + 100)),
            ir_space: space.map(String::from),
            embed_space: None,
            ir_center_edge_ratio: 1.3,
            ir_brightness: 90.0,
            pitch: 0.5,
            captured_at: None,
            yaw: None,
            rgb_brightness: None,
            ambient_lit: None,
        }
    }

    // Synthetic matching inputs: no camera or biometric payloads. Only capture
    // and inference are substituted; voting and the real grant decision run.
    pub(crate) fn pad_matching_fixture(p: f32, deny: bool) -> (Enrollment, Assessment) {
        let mut embedding = [0.0; EMBED_DIM];
        embedding[0] = 1.0;
        let mut enr = Enrollment::new("pad-contract");
        enr.profiles.push(FaceProfile {
            name: "fixture".into(),
            scans: vec![FaceScan {
                name: "fixture".into(),
                rgb: embedding.to_vec(),
                ir: None,
                ir_space: None,
                embed_space: None,
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.5,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
            }],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        let a = Assessment {
            verdict: if deny { Verdict::Spoof } else { Verdict::Live },
            // PAD-downgrade origin: never one of the specially routed causes.
            deny_cause: irlume_liveness::DenyCause::Other,
            reason: if deny {
                "RGB PAD cue flags a spoof"
            } else {
                "live fixture"
            }
            .into(),
            embedding: Some(embedding),
            ir_embedding: None,
            signals: Signals::default(),
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            raw_rgb_face_brightness: None,
            raw_ir_face_brightness: None,
            ir_ambient_share: None,
            rgb_frame_mean: 120.0,
            head_yaw_signed: None,
            rgb_sharpness: None,
            rgb_contrast: None,
            shipped_ir_fake: None,
            rgb_pad: PadEvidence::Score(p),
            ir_pad: PadEvidence::NotApplicable,
            sequential_pair: false,
            split_pair: false,
            paired_landmarks: None,
            high_backlighting: false,
        };
        (enr, a)
    }

    /// Script capture cost, but retain the production retry loop, PAD voting
    /// and actual synthetic-identity admission boundary. No camera is opened.
    fn scripted_pad_retry(
        e: &mut Engine,
        window_ms: u64,
        setup_ms: u64,
        costs_ms: &[u64],
        score: f32,
        seed_cost_ms: u64,
    ) -> (Outcome, usize, std::time::Duration) {
        scripted_pad_retry_shaped(
            e,
            window_ms,
            setup_ms,
            costs_ms,
            score,
            seed_cost_ms,
            |_| {},
        )
    }

    /// [`scripted_pad_retry`] with each attempt's assessment reshaped first.
    fn scripted_pad_retry_shaped(
        e: &mut Engine,
        window_ms: u64,
        setup_ms: u64,
        costs_ms: &[u64],
        score: f32,
        seed_cost_ms: u64,
        shape: impl Fn(&mut Assessment),
    ) -> (Outcome, usize, std::time::Duration) {
        use std::cell::Cell;
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let clock = Cell::new(start + Duration::from_millis(setup_ms));
        let calls = Cell::new(0);
        let mut costliest = Duration::from_millis(seed_cost_ms);
        e.vit_scores.clear();
        let (result, fallback, _deferred) = e.authentication_attempt_loop_with(
            start + Duration::from_millis(window_ms),
            window_ms,
            &mut costliest,
            |engine| {
                let index = calls.get();
                let cost = costs_ms.get(index).expect("unexpected extra assessment");
                calls.set(index + 1);
                clock.set(clock.get() + Duration::from_millis(*cost));
                let deny = engine.vit_pad_votes_deny(score);
                let (enr, mut assessment) = pad_matching_fixture(score, deny);
                shape(&mut assessment);
                // As the capture paths do before deciding.
                engine.last_attempt_facts = AttemptFacts::from_assessment(&assessment);
                (
                    engine.authenticate_assessment(
                        &enr,
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        assessment,
                        &(),
                    ),
                    false,
                    None::<()>,
                )
            },
            || clock.get(),
        );
        e.vit_scores.clear();
        assert!(!fallback);
        (result.unwrap(), calls.get(), costliest)
    }

    #[test]
    fn unknown_ir_preserves_rgb_grants_and_denies_ir_dependent_paths() {
        let _guard = env_guard();
        let mut s = shared();
        for case in ["rgb", "below-rgb", "sequential", "split", "dark"] {
            let (mut enr, mut a) = pad_matching_fixture(0.0, false);
            let identity = a.embedding.unwrap();
            enr.profiles[0].scans[0].ir = Some(identity.to_vec());
            a.ir_embedding = Some(identity.to_vec());
            match case {
                "below-rgb" => {
                    let mut other = [0.0; EMBED_DIM];
                    other[1] = 1.0;
                    a.embedding = Some(other);
                }
                "sequential" => a.sequential_pair = true,
                "split" => a.split_pair = true,
                "dark" => {
                    a.embedding = None;
                    a.rgb_frame_mean = 0.0;
                }
                _ => {}
            }
            let out = s
                .engine
                .authenticate_qualified_assessment(
                    &enr,
                    AuthenticationPurpose::Verify,
                    Some("login"),
                    a,
                    &(),
                )
                .unwrap();
            match case {
                "rgb" => assert!(out.granted, "RGB identity remains valid: {}", out.reason),
                "dark" => {
                    assert!(!out.granted);
                    assert_eq!(out.kind, OutcomeKind::OtherDeny);
                    assert_eq!(out.cause, Some(OutcomeCause::SetupUnavailable));
                    assert!(out.reason.contains("no enrolled IR scans are compatible"));
                }
                _ => {
                    assert!(!out.granted);
                    assert_eq!(
                        out.kind,
                        OutcomeKind::BelowThreshold,
                        "{case}: {}",
                        out.reason
                    );
                }
            }
        }
    }

    #[test]
    fn authentication_situation_is_request_local() {
        let _guard = env_guard();
        let mut s = shared();
        let dir = state_sandbox("situation-reset");
        let mut stale = Vec::new();
        for purpose in [
            AuthenticationPurpose::Verify,
            AuthenticationPurpose::AppConsent,
            AuthenticationPurpose::CredentialRelease,
        ] {
            for case in ["missing", "fingerprint", "foreign-model", "camera-error"] {
                // Establish a real failed-attempt label through the production
                // retry loop; the next call reuses this same daemon engine.
                let (out, calls, _) =
                    scripted_pad_retry(&mut s.engine, 15_000, 100, &[7_800], 0.20, 0);
                assert!(!out.granted);
                assert_eq!(calls, 1);
                assert!(s.engine.last_attempt_situation_label().is_some());
                std::env::set_var("IRLUME_METHOD_CONF", dir.join("no-method-conf"));
                let user = "situation-next-request";
                let path = dir.join(format!("{user}.json"));
                if path.exists() {
                    std::fs::remove_file(path).unwrap();
                }
                match case {
                    "fingerprint" => {
                        std::fs::write(dir.join("method"), "fingerprint").unwrap();
                        std::env::set_var("IRLUME_METHOD_CONF", dir.join("method"));
                    }
                    "foreign-model" | "camera-error" => {
                        let (mut enrollment, _) = pad_matching_fixture(0.2, false);
                        enrollment.user = user.into();
                        if case == "foreign-model" {
                            enrollment.profiles[0].scans[0].embed_space =
                                Some("embed:retired-fixture".into());
                        }
                        write_enrollment(&dir, &enrollment);
                    }
                    _ => (),
                }
                let result = s.engine.authenticate_for(user, Some("login"), purpose);
                if case == "camera-error" {
                    assert!(result.unwrap_err().to_string().contains(NO_RGB));
                } else {
                    let out = result.unwrap();
                    assert!(!out.granted && !out.live);
                    assert_eq!(
                        out.kind,
                        if case == "fingerprint" {
                            OutcomeKind::OtherDeny
                        } else {
                            OutcomeKind::SetupUnavailable
                        }
                    );
                }
                if let Some(label) = s.engine.last_attempt_situation_label() {
                    stale.push(format!("{purpose:?}/{case}: {label}"));
                }
            }
        }
        teardown_sandbox(&dir);
        assert!(stale.is_empty(), "previous request hints leaked: {stale:?}");
    }

    #[test]
    fn authentication_budget_discards_late_grants_and_skips_expired_work() {
        let _guard = env_guard();
        let mut state = shared();
        for already_expired in [false, true] {
            let start = std::time::Instant::now();
            let deadline = start + std::time::Duration::from_secs(15);
            let clock = std::cell::Cell::new(if already_expired { deadline } else { start });
            let mut calls = 0;
            let mut cost = std::time::Duration::ZERO;
            let (result, fallback, _deferred) = state.engine.authentication_attempt_loop_with(
                deadline,
                15_000,
                &mut cost,
                |_| {
                    calls += 1;
                    clock.set(deadline);
                    (
                        Ok(Outcome::grant(1.0, "synthetic late match")),
                        false,
                        None::<()>,
                    )
                },
                || clock.get(),
            );
            assert!(
                !result.as_ref().is_ok_and(|out| out.granted),
                "expired match must never grant"
            );
            assert_eq!(
                calls,
                usize::from(!already_expired),
                "expired entry must not start capture"
            );
            assert!(!fallback, "expiry cannot spend another camera attempt");
        }
    }

    #[test]
    fn authentication_budget_scope_restores_reusable_engine_after_expiry() {
        let _guard = env_guard();
        let mut state = shared();
        let expired = AuthenticationWindow {
            deadline: std::time::Instant::now(),
            milliseconds: 15_000,
        };
        let result = state.engine.authenticate_for_in_window(
            "expired-before-setup",
            Some("kde"),
            AuthenticationPurpose::Verify,
            expired,
            &(),
        );
        assert!(matches!(result, Err(irlume_common::Error::DeadlineExpired)));
        assert!(state.engine.authentication_deadline.is_none());
        assert!(
            state.engine.capture_control().check().is_ok(),
            "next operation must not inherit expiry"
        );
        assert_eq!(
            state.engine.last_attempt_situation_label(),
            Some("timed out")
        );
    }

    #[cfg(feature = "ir-only-evaluation")]
    #[test]
    fn request_evaluation_scope_rejects_nesting_and_clears_after_unwind() {
        use crate::ir_request_evaluation::{Context, Scope};
        use std::sync::Arc;
        let _guard = env_guard();
        let mut state = shared();
        assert!(state.engine.request_evaluation.is_none());
        {
            let scope =
                Scope::enter(&mut state.engine, Arc::new(Mutex::new(Context::default()))).unwrap();
            assert!(scope.engine.request_evaluation.is_some());
            assert!(Scope::enter(scope.engine, Arc::new(Mutex::new(Context::default()))).is_none());
        }
        assert!(state.engine.request_evaluation.is_none());
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _scope =
                Scope::enter(&mut state.engine, Arc::new(Mutex::new(Context::default()))).unwrap();
            panic!("synthetic diagnostic unwind");
        }));
        assert!(panic.is_err());
        assert!(state.engine.request_evaluation.is_none());
        drop(Scope::enter(&mut state.engine, Arc::new(Mutex::new(Context::default()))).unwrap());
        assert!(state.engine.request_evaluation.is_none());
    }

    #[test]
    fn invalid_sensor_policy_refuses_before_enrollment_or_camera_setup() {
        let _guard = env_guard();
        let mut state = shared();
        let dir = state_sandbox("invalid-sensor-policy");
        let old_config = std::env::var_os("IRLUME_CONFIG_DIR");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        let mut refused = Vec::new();
        for contents in [
            b"face_sensor_policy=typo\n".as_slice(),
            b"face_sensor_policy ir-only-experimental\n".as_slice(),
            b"\xff".as_slice(),
        ] {
            std::fs::write(dir.join("settings.conf"), contents).unwrap();
            refused.push(matches!(
                state.engine.authenticate_for_in_window(
                    "not-enrolled-synthetic-account",
                    Some("kde"),
                    AuthenticationPurpose::Verify,
                    AuthenticationWindow::new(15_000),
                    &(),
                ),
                Err(irlume_common::Error::Policy(_))
            ));
        }
        match old_config {
            Some(value) => std::env::set_var("IRLUME_CONFIG_DIR", value),
            None => std::env::remove_var("IRLUME_CONFIG_DIR"),
        }
        teardown_sandbox(&dir);
        assert_eq!(refused, [true, true, true]);
        assert!(state.engine.authentication_deadline.is_none());
    }

    #[test]
    fn authentication_budget_reaches_capture_and_inference_boundaries() {
        let _guard = env_guard();
        let mut state = shared();
        let previous = state
            .engine
            .authentication_deadline
            .replace(std::time::Instant::now());
        let scope = authentication_window::Scope {
            engine: &mut state.engine,
            previous,
        };
        let capture = scope.engine.capture_control().check();
        let pixels = vec![0; 640 * 480 * 3];
        let view = align::RgbView {
            data: &pixels,
            width: 640,
            height: 480,
        };
        let inference = scope.engine.detect_rgb_assessment_view(&view, Some(0), &());
        assert!(matches!(
            capture,
            Err(irlume_common::Error::DeadlineExpired)
        ));
        assert!(matches!(
            inference,
            Err(irlume_common::Error::DeadlineExpired)
        ));
        drop(scope);
        assert!(state.engine.capture_control().check().is_ok());
    }

    #[test]
    fn captured_ir_policy_ignores_later_config_changes_and_never_falls_back_to_rgb() {
        let _guard = env_guard();
        let mut state = shared();
        let dir = state_sandbox("captured-ir-policy");
        let old_config = std::env::var_os("IRLUME_CONFIG_DIR");
        let old_rgb = std::env::var_os("IRLUME_RGB_DEVICE");
        let old_ir = std::env::var_os("IRLUME_IR_DEVICE");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::set_var("IRLUME_RGB_DEVICE", "/dev/irlume-test-none-rgb");
        std::env::set_var("IRLUME_IR_DEVICE", "/dev/irlume-test-none-ir");
        std::fs::write(
            dir.join("settings.conf"),
            "face_sensor_policy=ir-only-experimental\n",
        )
        .unwrap();
        let captured = irlume_common::config::observe_face_sensor_policy()
            .resolve()
            .unwrap();
        std::fs::write(
            dir.join("settings.conf"),
            "face_sensor_policy=invalid-after-capture\n",
        )
        .unwrap();
        let mut outcomes = Vec::new();
        for purpose in [
            AuthenticationPurpose::Verify,
            AuthenticationPurpose::CredentialRelease,
        ] {
            outcomes.push(state.engine.authenticate_for_in_window_with_policy(
                "synthetic-unenrolled",
                Some("kde"),
                purpose,
                AuthenticationWindow::new(0),
                captured,
                &(),
            ));
        }
        for (key, old) in [
            ("IRLUME_CONFIG_DIR", old_config),
            ("IRLUME_RGB_DEVICE", old_rgb),
            ("IRLUME_IR_DEVICE", old_ir),
        ] {
            match old {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        teardown_sandbox(&dir);
        for outcome in outcomes {
            let outcome = outcome.unwrap();
            assert!(!outcome.granted);
            assert_eq!(outcome.kind, OutcomeKind::SetupUnavailable);
            assert!(outcome.reason.contains("configured IR target"));
        }
        assert!(state.engine.authentication_deadline.is_none());
    }

    #[test]
    fn authentication_budget_preserves_completed_denials_with_live_scope() {
        let _guard = env_guard();
        let mut state = shared();
        for kind in [
            OutcomeKind::BelowThreshold,
            OutcomeKind::Spoof,
            OutcomeKind::Uncertain,
            OutcomeKind::RgbPadPending,
            OutcomeKind::DeadlineExpired,
        ] {
            let start = std::time::Instant::now();
            let deadline = start + std::time::Duration::from_secs(15);
            let clock = std::cell::Cell::new(start);
            let mut cost = std::time::Duration::ZERO;
            let (result, fallback, _deferred) = state.engine.authentication_attempt_loop_with(
                deadline,
                15_000,
                &mut cost,
                |engine| {
                    // Model a blocking attempt that produced its final denial
                    // just as the real engine's scoped deadline elapsed.
                    engine.authentication_deadline = Some(std::time::Instant::now());
                    clock.set(deadline);
                    (
                        Ok(Outcome::deny(kind, "completed synthetic denial")),
                        false,
                        None::<()>,
                    )
                },
                || clock.get(),
            );
            state.engine.authentication_deadline = None;
            assert!(
                matches!(result, Ok(ref outcome) if outcome.kind == kind),
                "completed evidence must retain accounting: {kind:?}: {result:?}"
            );
            assert!(!fallback);
        }
    }

    #[test]
    fn authentication_budget_zero_preserves_one_shot_match() {
        let _guard = env_guard();
        let mut state = shared();
        let start = std::time::Instant::now();
        let clock = std::cell::Cell::new(start);
        let mut calls = 0;
        let mut cost = std::time::Duration::ZERO;
        let (result, fallback, _deferred) = state.engine.authentication_attempt_loop_with(
            start,
            0,
            &mut cost,
            |_| {
                calls += 1;
                clock.set(start + std::time::Duration::from_secs(20));
                (
                    Ok(Outcome::grant(1.0, "synthetic one-shot match")),
                    false,
                    None::<()>,
                )
            },
            || clock.get(),
        );
        assert!(result.unwrap().granted);
        assert_eq!(calls, 1);
        assert!(!fallback);
    }

    #[test]
    fn pending_pad_retry_loop_stops_when_second_slow_assessment_cannot_fit() {
        let _guard = env_guard();
        let mut s = shared();
        // A representative 7.8s assessment plus 0.1s setup: 7.1s remains.
        // These are scripted timings, not recovered live scheduler measurements.
        let (out, calls, cost) = scripted_pad_retry(&mut s.engine, 15_000, 100, &[7_800], 0.20, 0);
        assert_eq!(calls, 1);
        assert!(!out.granted);
        assert_eq!(out.kind, OutcomeKind::RgbPadPending);
        assert!(out.reason.contains("collecting RGB PAD evidence"));
        assert_eq!(out.score, 0.0);
        assert_eq!(cost, std::time::Duration::from_millis(7_800));
    }

    /// #1063: the archhost split rig's one-shot route ended its window with
    /// the RGB PAD vote incomplete and a dim RGB face, and the prompt said
    /// "too dark" although the IR path matched in that light. A window that
    /// closes on an incomplete vote is a timeout, whichever settle point
    /// ends it; framing facts still name a vote-short attempt the window
    /// could retry, and a decided denial keeps its own label.
    /// A centred RGB face below the `too dark` bar, as on the archhost rig.
    fn dim_face(a: &mut Assessment) {
        a.signals.rgb_face = Some(irlume_liveness::FaceBox {
            cx: 0.5,
            cy: 0.5,
            score: 0.9,
        });
        a.signals.face_frac = 0.30;
        a.signals.rgb_face_brightness = 30.0;
    }

    #[test]
    fn an_incomplete_pad_vote_at_the_window_end_settles_as_timed_out() {
        let _guard = env_guard();
        let mut s = shared();
        let dim = dim_face;
        for (costs, setup, calls_expected, case) in [
            (&[7_800][..], 100, 1, "no further attempt fits"),
            (&[7_500, 7_500][..], 0, 2, "the window expired"),
        ] {
            let (out, calls, _) =
                scripted_pad_retry_shaped(&mut s.engine, 15_000, setup, costs, 0.20, 0, dim);
            assert_eq!(calls, calls_expected, "{case}");
            assert!(!out.granted, "{case}");
            assert_eq!(out.kind, OutcomeKind::RgbPadPending, "{case}");
            assert!(out.reason.contains("collecting RGB PAD evidence"), "{case}");
            assert_eq!(
                s.engine.last_attempt_situation_label(),
                Some("timed out"),
                "{case}"
            );
        }
        // The same dim face on a decided denial keeps the framing label.
        let (out, calls, _) =
            scripted_pad_retry_shaped(&mut s.engine, 15_000, 0, &[1_000; 5], 0.99, 0, dim);
        assert_eq!((calls, out.kind), (5, OutcomeKind::Spoof));
        assert_eq!(s.engine.last_attempt_situation_label(), Some("too dark"));
        // A zero window is the one-shot mode (`IRLUME_GRACE_MS=0`): its
        // deadline is its start, not a window that closed, so it keeps the
        // framing label as before.
        let (out, calls, _) =
            scripted_pad_retry_shaped(&mut s.engine, 0, 0, &[1_000], 0.20, 0, dim);
        assert_eq!((calls, out.kind), (1, OutcomeKind::RgbPadPending));
        assert_eq!(s.engine.last_attempt_situation_label(), Some("too dark"));
    }

    /// #1063 review: the loop's own decisions read the clock after the
    /// situation line, as before this change, so a line write that runs past
    /// the deadline settles the attempt with the label the line carried; it
    /// can never be overwritten afterwards. The clock jumps past the deadline
    /// at the first read after the capture-cost read and the two the label
    /// takes.
    #[test]
    fn a_slow_situation_line_settles_with_the_label_it_wrote() {
        use std::cell::Cell;
        use std::time::{Duration, Instant};
        let _guard = env_guard();
        let mut s = shared();
        let start = Instant::now();
        let deadline = start + Duration::from_millis(15_000);
        let clock = Cell::new(start);
        let reads_after_capture: Cell<Option<u32>> = Cell::new(None);
        let mut costliest = Duration::from_millis(1_000);
        s.engine.vit_scores.clear();
        let (result, fallback, _deferred) = s.engine.authentication_attempt_loop_with(
            deadline,
            15_000,
            &mut costliest,
            |engine| {
                assert!(reads_after_capture.get().is_none(), "one attempt only");
                clock.set(clock.get() + Duration::from_millis(1_000));
                reads_after_capture.set(Some(0));
                let (enr, mut assessment) = pad_matching_fixture(0.20, false);
                dim_face(&mut assessment);
                engine.last_attempt_facts = AttemptFacts::from_assessment(&assessment);
                (
                    engine.authenticate_assessment(
                        &enr,
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        assessment,
                        &(),
                    ),
                    false,
                    None::<()>,
                )
            },
            || {
                if let Some(reads) = reads_after_capture.get() {
                    reads_after_capture.set(Some(reads + 1));
                    if reads + 1 == 4 {
                        clock.set(deadline + Duration::from_millis(1));
                    }
                }
                clock.get()
            },
        );
        s.engine.vit_scores.clear();
        assert!(!fallback);
        let out = result.unwrap();
        assert_eq!(out.kind, OutcomeKind::RgbPadPending);
        assert!(reads_after_capture.get().is_some_and(|reads| reads >= 4));
        assert_eq!(
            s.engine.last_attempt_situation_label(),
            Some("too dark"),
            "the label the line carried, not a later timeout"
        );
    }

    /// One scripted attempt of [`scripted_unreported_retry`].
    #[derive(Clone, Copy)]
    enum UnreportedStep {
        /// The split frame contract refused IR frames no record named.
        Unreported,
        /// Any other capture failure.
        Hardware,
        /// A complete assessment with a passing PAD score.
        Pad,
    }

    /// Drive the production attempt loop through scripted attempts, each
    /// advancing a fake clock by its cost; returns the loop's result and how
    /// many attempts ran. No camera is opened.
    fn scripted_unreported_retry(
        e: &mut Engine,
        window_ms: u64,
        steps: &[(UnreportedStep, u64)],
    ) -> (irlume_common::Result<Outcome>, usize) {
        use std::cell::Cell;
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let clock = Cell::new(start);
        let calls = Cell::new(0);
        let mut costliest = Duration::ZERO;
        e.vit_scores.clear();
        let (result, fallback, _deferred) = e.authentication_attempt_loop_with(
            start + Duration::from_millis(window_ms),
            window_ms,
            &mut costliest,
            |engine| {
                let index = calls.get();
                let (step, cost) = *steps.get(index).expect("unexpected extra attempt");
                calls.set(index + 1);
                clock.set(clock.get() + Duration::from_millis(cost));
                let result = match step {
                    UnreportedStep::Unreported => {
                        Err(irlume_common::Error::IrIlluminationUnreported(
                            "split IR frame lacks active illumination provenance".into(),
                        ))
                    }
                    UnreportedStep::Hardware => Err(irlume_common::Error::Hardware(
                        "split capture windows are not RGB then IR".into(),
                    )),
                    UnreportedStep::Pad => {
                        let deny = engine.vit_pad_votes_deny(0.20);
                        let (enr, assessment) = pad_matching_fixture(0.20, deny);
                        engine.last_attempt_facts = AttemptFacts::from_assessment(&assessment);
                        engine.authenticate_assessment(
                            &enr,
                            AuthenticationPurpose::Verify,
                            Some("login"),
                            assessment,
                            &(),
                        )
                    }
                };
                (result, false, None::<()>)
            },
            || clock.get(),
        );
        e.vit_scores.clear();
        assert!(!fallback);
        (result, calls.get())
    }

    /// #1063 (ADR-0032, amendment 2026-10-18): IR frames no illumination
    /// record named, as a metadata stream that has just opened produces, are
    /// captured once more within the window, and the request still grants on
    /// complete evidence.
    #[test]
    fn unreported_ir_illumination_is_captured_once_more_within_the_window() {
        let _guard = env_guard();
        let mut s = shared();
        let mut steps = vec![(UnreportedStep::Unreported, 2_000)];
        steps.extend([(UnreportedStep::Pad, 2_000); 5]);
        let (result, calls) = scripted_unreported_retry(&mut s.engine, 15_000, &steps);
        assert_eq!(calls, 6);
        assert!(result.unwrap().granted);
    }

    /// The retry runs once per request: a camera whose records never arrive
    /// ends the request with the typed error, which the daemon reports as
    /// retryable.
    #[test]
    fn unreported_ir_illumination_is_retried_only_once() {
        let _guard = env_guard();
        let mut s = shared();
        let (result, calls) = scripted_unreported_retry(
            &mut s.engine,
            15_000,
            &[
                (UnreportedStep::Unreported, 2_000),
                (UnreportedStep::Unreported, 2_000),
            ],
        );
        assert_eq!(calls, 2);
        assert!(matches!(
            result,
            Err(irlume_common::Error::IrIlluminationUnreported(_))
        ));
    }

    /// A retry that cannot finish before the deadline is not started, as for
    /// presence retries.
    #[test]
    fn unreported_ir_illumination_retry_must_fit_the_window() {
        let _guard = env_guard();
        let mut s = shared();
        let (result, calls) =
            scripted_unreported_retry(&mut s.engine, 5_000, &[(UnreportedStep::Unreported, 3_000)]);
        assert_eq!(calls, 1, "2000 ms left cannot hold a 3000 ms attempt");
        assert!(matches!(
            result,
            Err(irlume_common::Error::IrIlluminationUnreported(_))
        ));
    }

    /// The one-shot mode (a zero window) never retries.
    #[test]
    fn unreported_ir_illumination_is_not_retried_in_one_shot_mode() {
        let _guard = env_guard();
        let mut s = shared();
        let (result, calls) =
            scripted_unreported_retry(&mut s.engine, 0, &[(UnreportedStep::Unreported, 100)]);
        assert_eq!(calls, 1);
        assert!(matches!(
            result,
            Err(irlume_common::Error::IrIlluminationUnreported(_))
        ));
    }

    /// Every other capture failure still ends the request at once.
    #[test]
    fn other_capture_failures_are_not_retried() {
        let _guard = env_guard();
        let mut s = shared();
        let (result, calls) =
            scripted_unreported_retry(&mut s.engine, 15_000, &[(UnreportedStep::Hardware, 2_000)]);
        assert_eq!(calls, 1);
        assert!(matches!(result, Err(irlume_common::Error::Hardware(_))));
    }

    #[test]
    fn pending_pad_retry_loop_completes_five_assessments_when_they_fit() {
        let _guard = env_guard();
        let mut s = shared();
        let (out, calls, _) = scripted_pad_retry(&mut s.engine, 15_000, 100, &[2_500; 5], 0.20, 0);
        assert_eq!(calls, 5);
        assert!(out.granted);
        assert_eq!(s.engine.last_attempt_situation_label(), None);
    }

    #[test]
    fn pending_pad_retry_loop_admits_equal_budget_and_settles_at_deadline() {
        let _guard = env_guard();
        let mut s = shared();
        let (out, calls, _) = scripted_pad_retry(&mut s.engine, 15_000, 0, &[7_500; 2], 0.20, 0);
        assert_eq!(
            calls, 2,
            "an exactly fitting retry is admitted, a third is not"
        );
        assert!(!out.granted);
        assert_eq!(out.kind, OutcomeKind::RgbPadPending);
    }

    #[test]
    fn pending_pad_retry_loop_keeps_costliest_attempt_and_fallback_seed() {
        let _guard = env_guard();
        let mut s = shared();
        let (out, calls, cost) = scripted_pad_retry(
            &mut s.engine,
            15_000,
            0,
            &[6_000, 2_000, 2_000, 2_000, 2_000],
            0.20,
            0,
        );
        assert_eq!(
            calls, 3,
            "a cheap latest attempt must not erase the observed worst"
        );
        assert!(!out.granted);
        assert_eq!(cost, std::time::Duration::from_millis(6_000));
        let (out, calls, cost) =
            scripted_pad_retry(&mut s.engine, 15_000, 0, &[1_000], 0.20, 14_001);
        assert_eq!(
            calls, 1,
            "the caller's fallback seed survives a cheaper attempt"
        );
        assert!(!out.granted);
        assert_eq!(cost, std::time::Duration::from_millis(14_001));
    }

    #[test]
    fn pending_pad_retry_loop_respects_elevation_window_and_terminal_pad_deny() {
        let _guard = env_guard();
        let mut s = shared();
        let (out, calls, _) = scripted_pad_retry(&mut s.engine, 5_000, 0, &[1_100; 4], 0.20, 0);
        assert_eq!(calls, 4);
        assert!(!out.granted);
        assert_eq!(out.kind, OutcomeKind::RgbPadPending);
        let (out, calls, _) = scripted_pad_retry(&mut s.engine, 15_000, 0, &[1_000; 5], 0.99, 0);
        assert_eq!(calls, 5);
        assert!(!out.granted);
        assert_eq!(out.kind, OutcomeKind::Spoof);
    }

    #[test]
    fn request_cancellation_stops_auth_before_work_and_discards_late_outcomes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _guard = env_guard();
        let mut s = shared();
        for already_cancelled in [true, false] {
            let cancelled = std::sync::Arc::new(AtomicBool::new(already_cancelled));
            let signal = std::sync::Arc::clone(&cancelled);
            s.engine
                .set_request_cancel_signal(std::sync::Arc::new(move || {
                    signal.load(Ordering::SeqCst)
                }));
            let now = std::time::Instant::now();
            let mut calls = 0;
            let mut costliest = std::time::Duration::ZERO;
            let (result, fallback, _deferred) = s.engine.authentication_attempt_loop_with(
                now + std::time::Duration::from_secs(15),
                15_000,
                &mut costliest,
                |_| {
                    calls += 1;
                    cancelled.store(true, Ordering::SeqCst);
                    (
                        Ok(Outcome::grant(1.0, "synthetic match after disconnect")),
                        false,
                        None::<()>,
                    )
                },
                || now,
            );
            s.engine.request_cancelled = None;
            assert!(matches!(result, Err(irlume_common::Error::Preempted(_))));
            assert!(
                !fallback,
                "cancellation cannot retry on another camera path"
            );
            assert_eq!(calls, usize::from(!already_cancelled));
        }
    }

    #[test]
    fn queued_authentication_yield_does_not_cancel_a_running_authentication() {
        let _guard = env_guard();
        let mut s = shared();
        s.engine.set_stop_signal(std::sync::Arc::new(|| true));
        let (outcome, calls, _) =
            scripted_pad_retry(&mut s.engine, 15_000, 0, &[1_000; 5], 0.20, 0);
        s.engine.stop_requested = None;
        assert!(outcome.granted);
        assert_eq!(
            calls, 5,
            "queued work must preserve the active authentication's retries"
        );
    }

    #[test]
    fn capture_cancellation_skips_rgb_detection_after_late_ir_cancel() {
        let _guard = env_guard();
        let mut state = shared();
        state
            .engine
            .set_request_cancel_signal(std::sync::Arc::new(|| true));
        // Synthetic pixels avoid manufacturing a trusted camera Frame. This is
        // the real detection boundary used after both ordinary/fallback captures.
        let pixels = vec![0; 640 * 480 * 3];
        let view = align::RgbView {
            data: &pixels,
            width: 640,
            height: 480,
        };
        let result = state.engine.detect_rgb_assessment_view(&view, Some(0), &());
        state.engine.request_cancelled = None;
        assert!(
            matches!(result, Err(irlume_common::Error::Preempted(_))),
            "a cancelled IR companion must prevent subsequent RGB inference"
        );
    }

    #[test]
    fn capture_cancellation_control_uses_request_signal_not_scheduler_yield() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let _guard = env_guard();
        let mut shared = shared();
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal = cancelled.clone();
        shared.engine.set_stop_signal(Arc::new(|| true));
        shared
            .engine
            .set_request_cancel_signal(Arc::new(move || signal.load(Ordering::SeqCst)));
        let control = shared.engine.capture_control();
        let queued_only = control.check();
        cancelled.store(true, Ordering::SeqCst);
        let cancelled_capture = irlume_camera::capture_rgb_denoised_with_control(NO_RGB, &control);
        shared.engine.stop_requested = None;
        shared.engine.request_cancelled = None;
        assert!(
            queued_only.is_ok(),
            "queued work must not cancel camera frames"
        );
        assert!(
            matches!(cancelled_capture, Err(irlume_common::Error::Preempted(_))),
            "request cancellation must win before camera setup"
        );
    }

    #[test]
    fn request_cancellation_precedes_enrollment_and_camera_setup() {
        let _guard = env_guard();
        let mut s = shared();
        let dir = state_sandbox("cancelled-before-setup");
        s.engine
            .set_request_cancel_signal(std::sync::Arc::new(|| true));
        let result = s.engine.authenticate("cancelled-test", Some("kde"));
        s.engine.request_cancelled = None;
        teardown_sandbox(&dir);
        assert!(matches!(result, Err(irlume_common::Error::Preempted(_))));
    }

    #[test]
    fn retry_loop_preserves_terminal_match_and_capture_error_exits() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        let now = std::time::Instant::now();
        let deadline = now + std::time::Duration::from_secs(15);
        for (fails, kind) in [
            (false, OutcomeKind::BelowThreshold),
            (false, OutcomeKind::SetupUnavailable),
            (true, OutcomeKind::OtherDeny),
        ] {
            let mut calls = 0;
            let mut costliest = std::time::Duration::ZERO;
            let (out, fallback, _deferred) = e.authentication_attempt_loop_with(
                deadline,
                15_000,
                &mut costliest,
                |_| {
                    calls += 1;
                    assert_eq!(calls, 1, "terminal outcomes cannot spend retry attempts");
                    if fails {
                        (
                            Err(irlume_common::Error::Hardware(
                                "scripted capture error".into(),
                            )),
                            true,
                            None::<()>,
                        )
                    } else {
                        (
                            Ok(Outcome::deny(kind, "scripted terminal denial")),
                            false,
                            None::<()>,
                        )
                    }
                },
                || now,
            );
            assert_eq!(calls, 1);
            assert_eq!(fallback, fails);
            assert_eq!(out.is_err(), fails);
        }
    }

    #[test]
    fn retired_gesture_settings_leave_identity_and_pad_decisions_intact() {
        let _guard = env_guard();
        let mut shared = shared();
        let dir = state_sandbox("retired-head-gesture");
        let previous = std::env::var_os("IRLUME_CONFIG_DIR");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::fs::write(dir.join("settings.conf"),
            "service_gesture.sudo=1\nservice_gesture.polkit-1=1\nservice_gesture.credential_release=1\ncredential_release_challenge=1\nconsent_gesture=invalid\npolkit_gesture=1\n").unwrap();
        let e = &mut shared.engine;
        for (purpose, service) in [
            (AuthenticationPurpose::Verify, Some("sudo")),
            (AuthenticationPurpose::AppConsent, Some("polkit-1")),
            (AuthenticationPurpose::CredentialRelease, Some("login")),
        ] {
            for (pad, matching, expected) in [
                (0.20, true, OutcomeKind::Granted),
                (0.99, true, OutcomeKind::Spoof),
                (0.20, false, OutcomeKind::BelowThreshold),
            ] {
                e.vit_scores.clear();
                let mut final_outcome = None;
                for sample in 1..=5 {
                    let deny = e.vit_pad_votes_deny(pad);
                    let (mut enr, a) = pad_matching_fixture(pad, deny);
                    if !matching {
                        enr.profiles[0].scans[0].rgb = unit512(17);
                    }
                    let out = e
                        .authenticate_assessment(&enr, purpose, service, a, &())
                        .unwrap();
                    if sample < 5 {
                        assert!(!out.granted);
                    }
                    final_outcome = Some(out);
                }
                assert_eq!(final_outcome.unwrap().kind, expected, "{purpose:?}");
            }
        }
        e.vit_scores.clear();
        match previous {
            Some(value) => std::env::set_var("IRLUME_CONFIG_DIR", value),
            None => std::env::remove_var("IRLUME_CONFIG_DIR"),
        }
        teardown_sandbox(&dir);
    }

    #[test]
    fn rgb_matching_cannot_grant_before_the_vit_vote_completes() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        e.vit_scores.clear();
        for sample in 1..=5 {
            let deny = e.vit_pad_votes_deny(0.99);
            let (enr, a) = pad_matching_fixture(0.99, deny);
            let out = e
                .authenticate_assessment(&enr, AuthenticationPurpose::Verify, None, a, &())
                .unwrap();
            assert!(
                !out.granted,
                "high PAD sample {sample} granted before a completed decision: {out:?}"
            );
            assert_eq!(
                out.kind,
                if sample < 5 {
                    OutcomeKind::RgbPadPending
                } else {
                    OutcomeKind::Spoof
                }
            );
        }
        e.vit_scores.clear();
    }

    #[test]
    fn single_scan_enrollment_waits_for_the_complete_vit_vote() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        e.vit_scores.clear();
        for sample in 1..=5 {
            let deny = e.vit_pad_votes_deny(0.20);
            let (_, a) = pad_matching_fixture(0.20, deny);
            let scan = e
                .enrollment_scan(a, false, None)
                .unwrap_or_else(|_| panic!("unexpected capture refusal"));
            assert_eq!(
                scan.is_some(),
                sample == 5,
                "enrollment admitted incomplete PAD at sample {sample}"
            );
        }
        e.vit_scores.clear();
    }

    #[test]
    fn completed_vit_median_allows_genuine_match_despite_one_outlier() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        e.vit_scores.clear();
        for (index, p) in [0.20, 0.20, 0.99, 0.20, 0.20].into_iter().enumerate() {
            let deny = e.vit_pad_votes_deny(p);
            let (enr, a) = pad_matching_fixture(p, deny);
            let out = e
                .authenticate_assessment(&enr, AuthenticationPurpose::Verify, None, a, &())
                .unwrap();
            assert_eq!(out.granted, index == 4, "sample {index}: {out:?}");
            if index < 4 {
                assert_eq!(out.score, 0.0, "pending evidence must not reach matching");
                assert!(presence_retryable(&out));
            }
        }
        e.vit_scores.clear();
    }

    #[test]
    fn paired_and_sequential_grants_wait_for_complete_rgb_pad() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        let prior_ir = e.ir_available;
        e.ir_available = true;
        for sequential in [false, true] {
            e.vit_scores.clear();
            let deny = e.vit_pad_votes_deny(0.20);
            let (mut enr, mut a) = pad_matching_fixture(0.20, deny);
            a.ir_pad = PadEvidence::Score(0.10);
            a.ir_embedding = Some(a.embedding.unwrap().to_vec());
            a.sequential_pair = sequential;
            enr.profiles[0].scans[0].ir = a.ir_embedding.clone();
            let out = e
                .authenticate_assessment(&enr, AuthenticationPurpose::Verify, None, a, &())
                .unwrap();
            assert!(!out.granted);
            assert_eq!(out.kind, OutcomeKind::RgbPadPending);
            assert_eq!(out.score, 0.0);
        }
        e.ir_available = prior_ir;
        e.vit_scores.clear();
    }

    #[test]
    fn broken_pad_evidence_resets_the_presentation_vote() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        for evidence in [
            PadEvidence::NotApplicable,
            PadEvidence::Unavailable,
            PadEvidence::InferenceFailed,
            PadEvidence::Score(f32::NAN),
        ] {
            e.vit_scores.clear();
            for _ in 0..4 {
                e.vit_pad_votes_deny(0.20);
            }
            let (enr, mut a) = pad_matching_fixture(0.20, false);
            a.rgb_pad = evidence;
            let out = e
                .authenticate_assessment(&enr, AuthenticationPurpose::Verify, None, a, &())
                .unwrap();
            assert!(!out.granted && !out.live);
            assert_eq!(out.kind, OutcomeKind::RuntimeUnavailable);
            assert_eq!(out.score, 0.0);
            assert!(!presence_retryable(&out));
            assert!(e.vit_scores.is_empty());
            let deny = e.vit_pad_votes_deny(0.20);
            let (enr, a) = pad_matching_fixture(0.20, deny);
            let out = e
                .authenticate_assessment(&enr, AuthenticationPurpose::Verify, None, a, &())
                .unwrap();
            assert_eq!(out.kind, OutcomeKind::RgbPadPending);
        }
        e.vit_scores.clear();
    }

    #[test]
    fn enrollment_rejects_spoof_and_required_pad_failures() {
        let _guard = env_guard();
        let mut s = shared();
        let e = &mut s.engine;
        e.vit_scores.clear();
        for _ in 0..10 {
            let deny = e.vit_pad_votes_deny(0.99);
            let (_, a) = pad_matching_fixture(0.99, deny);
            assert!(matches!(e.enrollment_scan(a, false, None), Ok(None)));
        }
        for evidence in [
            PadEvidence::Unavailable,
            PadEvidence::InferenceFailed,
            PadEvidence::NotApplicable,
        ] {
            e.vit_scores.clear();
            let (_, mut a) = pad_matching_fixture(0.20, false);
            a.rgb_pad = evidence;
            assert!(e.enrollment_scan(a, false, None).is_err());
            let (_, mut a) = pad_matching_fixture(0.20, false);
            e.vit_pad_votes_deny(0.20);
            a.ir_pad = evidence;
            assert!(e.enrollment_scan(a, true, None).is_err());
        }
        e.vit_scores.clear();
    }

    #[test]
    fn enrollment_blur_gate_rejects_blurry_scans_while_auth_stays_telemetry_only() {
        struct RestoreEnv {
            prev: Option<std::ffi::OsString>,
        }
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => std::env::set_var("IRLUME_ENROLL_BLUR_GATE", v),
                    None => std::env::remove_var("IRLUME_ENROLL_BLUR_GATE"),
                }
            }
        }
        let _guard = env_guard();
        let _restore = RestoreEnv {
            prev: std::env::var_os("IRLUME_ENROLL_BLUR_GATE"),
        };
        std::env::remove_var("IRLUME_ENROLL_BLUR_GATE");

        let mut s = shared();
        let e = &mut s.engine;
        e.vit_scores.clear();
        for _ in 0..5 {
            assert!(!e.vit_pad_votes_deny(0.20));
        }

        // Enrollment rejects a live frontal scan whose RGB sharpness is below
        // ENROLL_MIN_LAPLACIAN_VAR and records the rejection on CaptureShape.
        let mut shape = CaptureShape::default();
        let (_, mut blurry_enroll) = pad_matching_fixture(0.20, false);
        blurry_enroll.rgb_sharpness = Some(4.0);
        blurry_enroll.rgb_contrast = Some(20.0);
        let rejected = e
            .enrollment_scan_observed(blurry_enroll, false, None, Some(&mut shape))
            .unwrap_or_else(|_| panic!("unexpected capture error"));
        assert!(rejected.is_none(), "blurry scan must not admit enrollment");
        assert_eq!(shape.blurry_rejections, 1);

        // Non-live frames never count as blurry rejections.
        let (_, mut blurry_spoof) = pad_matching_fixture(0.99, true);
        blurry_spoof.rgb_sharpness = Some(1.0);
        let rejected_spoof = e
            .enrollment_scan_observed(blurry_spoof, false, None, Some(&mut shape))
            .unwrap_or_else(|_| panic!("unexpected capture error"));
        assert!(rejected_spoof.is_none());
        assert_eq!(shape.blurry_rejections, 1);

        // Broken required PAD still fails closed even on a blurry frame (ADR-0019).
        let (_, mut blurry_broken_pad) = pad_matching_fixture(0.20, false);
        blurry_broken_pad.rgb_pad = PadEvidence::Unavailable;
        blurry_broken_pad.rgb_sharpness = Some(1.0);
        assert!(e
            .enrollment_scan_observed(blurry_broken_pad, false, None, Some(&mut shape))
            .is_err());
        assert_eq!(shape.blurry_rejections, 1);
        for _ in 0..5 {
            assert!(!e.vit_pad_votes_deny(0.20));
        }

        // Sharp scans at or above the floor admit cleanly.
        let (_, mut sharp_enroll) = pad_matching_fixture(0.20, false);
        sharp_enroll.rgb_sharpness = Some(ENROLL_MIN_LAPLACIAN_VAR);
        sharp_enroll.rgb_contrast = Some(60.0);
        let admitted = e
            .enrollment_scan_observed(sharp_enroll, false, None, Some(&mut shape))
            .unwrap_or_else(|_| panic!("unexpected capture error"));
        assert!(admitted.is_some(), "sharp scan must admit enrollment");
        assert_eq!(shape.blurry_rejections, 1);

        // IRLUME_ENROLL_BLUR_GATE=0 disables the gate cleanly.
        std::env::set_var("IRLUME_ENROLL_BLUR_GATE", "0");
        let (_, mut disabled_enroll) = pad_matching_fixture(0.20, false);
        disabled_enroll.rgb_sharpness = Some(2.0);
        let admitted_off = e
            .enrollment_scan_observed(disabled_enroll, false, None, Some(&mut shape))
            .unwrap_or_else(|_| panic!("unexpected capture error"));
        assert!(
            admitted_off.is_some(),
            "IRLUME_ENROLL_BLUR_GATE=0 must admit blurry scan"
        );
        assert_eq!(shape.blurry_rejections, 1);
        std::env::remove_var("IRLUME_ENROLL_BLUR_GATE");

        // Authentication invariant: low rgb_sharpness is strictly telemetry-only
        // and never blocks or alters grants or LivenessGate decisions.
        let (enr, mut blurry_auth) = pad_matching_fixture(0.20, false);
        blurry_auth.rgb_sharpness = Some(1.0);
        blurry_auth.rgb_contrast = Some(5.0);
        let out = e
            .authenticate_assessment(&enr, AuthenticationPurpose::Verify, None, blurry_auth, &())
            .unwrap();
        assert!(
            out.granted && out.live,
            "low rgb_sharpness must remain telemetry-only on authentication: {out:?}"
        );
        e.vit_scores.clear();
    }

    #[test]
    fn builder_wiring_tier_and_adapter_digest_naming() {
        let _g = env_guard();
        let s = shared();
        let e = &s.engine;
        // Forced no-IR hardware: convenience tier, no dark path.
        assert_eq!(e.tier(), Tier::Convenience);
        assert!(!e.ir_available());
        assert_eq!(e.rgb_device(), NO_RGB);
        assert_eq!(e.ir_device(), NO_IR);
        assert_eq!(e.ir_dim(), irlume_vision::EMBED_DIM);
        assert_eq!(e.ir_space(), "raw");
        // Loaded optional models.
        assert!(e.has_mesh() && e.has_blaze_rescue() && e.has_pad_ir());
        // Adapter space naming: "adapter:" + first 12 hex of the file's sha256,
        // computed independently here from the same bytes.
        let bytes = std::fs::read(model_path("blaze_face_short_range.onnx")).unwrap();
        let digest = irlume_common::sha256_hex(&bytes);
        assert_eq!(s.adapter_space, format!("adapter:{}", &digest[..12]));
        // The engine loaded the shipped glintr100.onnx, so its embedding space
        // must BE the pinned legacy space: this ties Engine::load's full-digest
        // tag, models/SHA256SUMS, and LEGACY_RECOGNIZER_SPACE together. If this
        // fails after a deliberate recognizer change, mint a NEW space rather
        // than repointing the legacy constant — untagged templates were made by
        // the old model, and the constant exists to say exactly that.
        assert_eq!(
            e.embed_space(),
            irlume_core::storage::LEGACY_RECOGNIZER_SPACE,
            "shipped recognizer no longer matches the pinned legacy space"
        );
    }

    #[test]
    fn set_devices_switches_the_pair_at_runtime() {
        let _g = env_guard();
        let mut s = shared();
        s.engine
            .set_devices("/dev/irlume-test-alt-rgb", "/dev/irlume-test-alt-ir");
        assert_eq!(s.engine.rgb_device(), "/dev/irlume-test-alt-rgb");
        assert_eq!(s.engine.ir_device(), "/dev/irlume-test-alt-ir");
        s.engine.set_devices(NO_RGB, NO_IR); // restore the shared baseline
    }

    #[test]
    fn device_selection_carries_ir_availability_and_honours_forced_off() {
        // #281: the selection, not the load-time probe, decides IR
        // availability. The truth table is the testable decision (this suite
        // keeps IRLUME_FORCE_NO_IR=1 set process-wide, so the positive arm is
        // unreachable through a real engine here):
        assert!(ir_selection_available(true, false));
        assert!(!ir_selection_available(false, false));
        // The #282 review's regression: the operator's forced-convenience
        // override must outrank an existing selected path. The first cut
        // overwrote it — and the first version of THIS test only passed
        // because of that cancellation.
        assert!(!ir_selection_available(true, true));
        assert!(!ir_selection_available(false, true));

        // Through the real engine, under the suite's forced-off env: an
        // existing IR path must STAY unavailable via both entry points, and a
        // nonexistent one reads unavailable either way.
        let _g = env_guard();
        let mut s = shared();
        s.engine.set_devices(NO_RGB, "/dev/null");
        assert!(
            !s.engine.ir_available(),
            "forced-off must survive a runtime switch to an existing IR path"
        );
        assert_eq!(s.engine.tier(), Tier::Convenience);
        s.engine.set_devices(NO_RGB, NO_IR); // restore the shared baseline
        drop(s);
        let e = Engine::load(
            &model_path("face_detection_yunet_2023mar.onnx"),
            &model_path("glintr100.onnx"),
        )
        .expect("engine load")
        .with_devices(NO_RGB, "/dev/null");
        assert!(
            !e.ir_available(),
            "forced-off must survive the builder with an existing IR path"
        );
        // The assignment itself, discriminated: under this suite's forced-off
        // env every computed value is false, so a deleted assignment is
        // invisible to the asserts above (its mutant survived exactly that
        // way). Pre-forcing the field TRUE makes the entry points' write the
        // only thing that can restore the truth.
        let mut e = e;
        e.ir_available = true;
        let e = e.with_devices(NO_RGB, NO_IR);
        assert!(
            !e.ir_available(),
            "with_devices must WRITE the selection's answer, not keep state"
        );
        let mut e = e;
        e.ir_available = true;
        e.set_devices(NO_RGB, NO_IR);
        assert!(
            !e.ir_available(),
            "set_devices must WRITE the selection's answer, not keep state"
        );
    }

    #[test]
    fn refit_profile_calib_fits_skips_and_defers_to_the_adapter() {
        let _g = env_guard();
        let mut s = shared();
        // Healthy paired 512-D scans in the current space: calibration fits.
        let mut prof = FaceProfile {
            name: "p".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: (0..5).map(|i| scan512(i, true, Some("raw"))).collect(),
        };
        s.engine.refit_profile_calib(&mut prof);
        let calib = prof.ir_calib.as_ref().expect("calibration fitted");
        assert_eq!(calib.fitted_pairs, 5);
        // Wrong-dimension IR templates are quarantined: nothing to fit.
        let mut bad = FaceProfile {
            name: "bad".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: (0..5)
                .map(|i| FaceScan {
                    ir: Some(vec![0.1; 256]),
                    ..scan512(i, true, Some("raw"))
                })
                .collect(),
        };
        s.engine.refit_profile_calib(&mut bad);
        assert!(bad.ir_calib.is_none());
        // Foreign-space templates (stranded by an adapter change) are skipped.
        let mut foreign = FaceProfile {
            name: "foreign".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: (0..5)
                .map(|i| scan512(i, true, Some("adapter:deadbeef0123")))
                .collect(),
        };
        s.engine.refit_profile_calib(&mut foreign);
        assert!(foreign.ir_calib.is_none());
        // Templates from another RECOGNIZER are skipped too: fitting across
        // embedding spaces would produce a calibration describing neither.
        let mut foreign_rec = FaceProfile {
            name: "foreign-rec".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: (0..5)
                .map(|i| FaceScan {
                    embed_space: Some("embed:model-b".into()),
                    ..scan512(i, true, Some("raw"))
                })
                .collect(),
        };
        s.engine.refit_profile_calib(&mut foreign_rec);
        assert!(foreign_rec.ir_calib.is_none());
        // Unknown IR cannot be used to fit or refresh either cached slot.
        let mut unknown = prof.clone();
        for scan in &mut unknown.scans {
            scan.ir_space = None;
        }
        s.engine.refit_profile_calib(&mut unknown);
        assert!(unknown.ir_calib.is_none());
        assert!(!unknown
            .ir_calibs
            .contains_key(irlume_core::storage::LEGACY_RECOGNIZER_SPACE));
        // Mixed input fits only known pairs; storage still withholds that cache
        // until the profile no longer contains unknown IR for this recognizer.
        let mut mixed = prof.clone();
        mixed.scans.push(scan512(5, true, None));
        s.engine.refit_profile_calib(&mut mixed);
        assert_eq!(mixed.ir_calib.as_ref().unwrap().fitted_pairs, 5);
        assert!(mixed
            .calib_for(irlume_core::storage::LEGACY_RECOGNIZER_SPACE)
            .is_none());
        // With a global adapter loaded, refit is a no-op: an existing
        // calibration is left untouched and none is fitted.
        let adapter = Adapter::load_from_file(&model_path("blaze_face_short_range.onnx")).unwrap();
        s.engine.ir_adapter = Some(adapter);
        let before = prof.ir_calib.clone().unwrap();
        s.engine.refit_profile_calib(&mut prof);
        assert_eq!(
            prof.ir_calib.as_ref().map(|c| c.fitted_pairs),
            Some(before.fitted_pairs),
            "adapter mode must not refit"
        );
        let mut fresh = FaceProfile {
            name: "fresh".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: (0..5).map(|i| scan512(i, true, Some("raw"))).collect(),
        };
        s.engine.refit_profile_calib(&mut fresh);
        assert!(fresh.ir_calib.is_none(), "adapter mode must not fit anew");
        s.engine.ir_adapter = None; // restore the shared baseline
    }

    #[test]
    fn verified_recognizer_bytes_are_the_loaded_embedding_space() {
        // The weights loader exists so a caller's pin check, the
        // template-space digest, and the ONNX session all come from ONE
        // buffer: the digest must be of exactly the bytes handed in, or a path
        // swap between a caller's checksum and this load could pair new
        // weights with a threshold measured for old ones (#279 review).
        let _g = env_guard();
        let _s = shared(); // ensure ORT is initialized for this process
        let bytes = std::fs::read(model_path("glintr100.onnx")).unwrap();
        let expected = format!("embed:{}", irlume_common::sha256_hex(&bytes));
        let weights = irlume_common::HashedModel::new(bytes);
        let engine = Engine::load_with_recognizer_weights(
            &model_path("face_detection_yunet_2023mar.onnx"),
            &weights,
        )
        .expect("engine from bytes");
        assert_eq!(engine.embed_space(), expected);
    }

    #[test]
    fn a_refit_under_one_recognizer_leaves_another_models_calibration_alone() {
        // #288, the switching scenario end to end through the engine: a
        // profile calibrated under the shipped recognizer, then refitted
        // while a different recognizer is loaded, must keep BOTH. The single
        // slot made the second refit destroy the first, so switching back
        // applied the wrong model's calibration inside ir_match_in.
        let _g = env_guard();
        let mut s = shared();
        let shipped = s.engine.embed_space().to_string();
        let mut prof = FaceProfile {
            name: "p".into(),
            ir_calib: None,
            ir_calibs: Default::default(),
            scans: (0..5).map(|i| scan512(i, true, Some("raw"))).collect(),
        };
        s.engine.refit_profile_calib(&mut prof);
        let shipped_pairs = prof
            .calib_for(&shipped)
            .expect("shipped calibration fitted")
            .fitted_pairs;

        // Now the same profile gains scans from another recognizer, and a
        // refit runs with that recognizer loaded.
        let other = "embed:model-b";
        prof.scans.extend((10..15).map(|i| FaceScan {
            embed_space: Some(other.to_string()),
            ..scan512(i, true, Some("raw"))
        }));
        s.engine.embed_space = other.to_string();
        s.engine.refit_profile_calib(&mut prof);
        s.engine.embed_space = shipped.clone(); // restore the shared baseline

        assert!(
            prof.calib_for(other).is_some(),
            "the loaded recognizer must get its own calibration"
        );
        assert_eq!(
            prof.calib_for(&shipped).map(|c| c.fitted_pairs),
            Some(shipped_pairs),
            "the other recognizer's calibration must survive the refit"
        );
        // Both recognizers must remain fully usable: their own templates
        // score AND their own calibration runs. n_templates alone proves
        // only the space filter, since it is counted before the calibration
        // lookup; the calibrated-centroid protocol running is what shows the
        // keyed calibration actually reached the matcher (#289 review).
        let mut enr = Enrollment::new("u");
        enr.profiles.push(prof);
        let model_b = ir_match_in("raw", other, false, &enr, &unit512(0));
        assert_eq!(
            model_b.n_templates, 5,
            "only model B's templates score under B"
        );
        assert!(
            model_b.centroid.is_some(),
            "model B's keyed calibration must run the calibrated-centroid protocol"
        );
        let shipped_match = ir_match_in("raw", &shipped, false, &enr, &unit512(0));
        assert_eq!(
            shipped_match.n_templates, 5,
            "only the shipped recognizer's templates score after switching back"
        );
        assert!(
            shipped_match.centroid.is_some(),
            "the shipped recognizer's preserved calibration must still apply"
        );
    }

    #[test]
    fn the_enrollment_capture_budget_is_the_inactivity_bound() {
        // Thirty seconds WITHOUT an admitted scan, flat: enough to cover a
        // cold PAD vote window at the slowest fleet round pace, and a
        // capture that keeps admitting scans resets the clock and never
        // meets it.
        assert_eq!(
            Engine::enrollment_capture_budget(),
            std::time::Duration::from_secs(30)
        );
    }

    /// ADR-0028 §3: adding a camera into an inactive store that still holds
    /// another stale group is refused; an emptied store, or an active one,
    /// accepts the addition (whose publication then binds only the current
    /// primary snapshot).
    #[test]
    fn adding_a_camera_into_an_inactive_store_with_stale_groups_is_refused() {
        use irlume_core::multi_camera::{
            CameraGroupId, GroupPair, SecondaryGroup, SecondaryProfileScans, SecondaryStore,
            SECONDARY_STORE_VERSION,
        };
        let stale = SecondaryGroup {
            id: CameraGroupId::new("stale".into()).unwrap(),
            pair: GroupPair::Ordinary {
                rgb: Some("1bcf:28c4".into()),
                ir: Some("1bcf:28c4".into()),
            },
            profiles: vec![SecondaryProfileScans {
                ir_calibs: Default::default(),
                profile: "main".into(),
                scans: Vec::new(),
            }],
            ir_to_rgb_registration: None,
        };
        let authorized_against = b"primary v1".to_vec();
        let mut store = SecondaryStore {
            format_version: SECONDARY_STORE_VERSION,
            owner: "alice".into(),
            generation: 3,
            primary_snapshot_sha256: irlume_common::sha256_hex(&authorized_against),
            groups: vec![stale],
        };
        // The primary changed: the retained group is inactive and the store
        // refuses another addition.
        let error = inactive_store_write_refusal(&store, b"primary v2").unwrap_err();
        assert!(error.to_string().contains("remove them first"), "{error}");
        // Unchanged primary: the store is active and accepts.
        assert!(inactive_store_write_refusal(&store, &authorized_against).is_ok());
        // Every retained group removed: nothing can be reactivated, so the
        // addition proceeds against the current primary.
        store.groups.clear();
        assert!(inactive_store_write_refusal(&store, b"primary v2").is_ok());
    }

    /// ADR-0030 §5: every outcome carries the cause its kind implies
    /// unless the site knew better; a grant carries none.
    #[test]
    fn outcome_causes_follow_the_kind_by_default() {
        for (kind, cause) in [
            (OutcomeKind::NoFace, OutcomeCause::NoFace),
            (OutcomeKind::Uncertain, OutcomeCause::LivenessRefused),
            (OutcomeKind::RgbPadPending, OutcomeCause::LivenessRefused),
            (OutcomeKind::SpoofNoIrFace, OutcomeCause::LivenessRefused),
            (OutcomeKind::Spoof, OutcomeCause::LivenessRefused),
            (OutcomeKind::BelowThreshold, OutcomeCause::BelowThreshold),
            (
                OutcomeKind::SetupUnavailable,
                OutcomeCause::SetupUnavailable,
            ),
            (OutcomeKind::DeadlineExpired, OutcomeCause::TimedOut),
            (OutcomeKind::RuntimeUnavailable, OutcomeCause::Other),
            (OutcomeKind::OtherDeny, OutcomeCause::Other),
        ] {
            assert_eq!(Outcome::deny(kind, "r").cause, Some(cause), "{kind:?}");
            assert_eq!(
                Outcome::deny_live(kind, 0.1, "r").cause,
                Some(cause),
                "{kind:?}"
            );
        }
        assert_eq!(Outcome::grant(0.9, "match").cause, None);
        let finer = Outcome::deny_because(
            OutcomeKind::OtherDeny,
            OutcomeCause::MethodNotAvailable,
            "face disabled",
        );
        assert_eq!(finer.kind, OutcomeKind::OtherDeny);
        assert_eq!(finer.cause, Some(OutcomeCause::MethodNotAvailable));
    }

    #[test]
    fn binding_mismatch_refuses_swapped_or_vanished_cameras() {
        let _g = env_guard();
        let s = shared();
        // Nonexistent devices carry no USB identity.
        let bind = s.engine.current_binding();
        assert_eq!(
            bind,
            CameraBinding::Ordinary {
                rgb: None,
                ir: None
            }
        );
        // Unbound sides are not checked (pre-binding enrollments keep working).
        assert_eq!(binding_mismatch_for(&bind, &(None, None)), None);
        // A bound RGB identity that no longer matches (or is gone) refuses.
        let bind = CameraBinding::Ordinary {
            rgb: Some("dead:beef".into()),
            ir: None,
        };
        let msg = binding_mismatch_for(&bind, &(None, None)).expect("must refuse");
        assert!(msg.contains("RGB device identity differs"), "{msg}");
        // Same for a bound IR camera that is absent now.
        let bind = CameraBinding::Ordinary {
            rgb: None,
            ir: Some("dead:beef".into()),
        };
        let msg = binding_mismatch_for(&bind, &(None, None)).expect("must refuse");
        assert!(msg.contains("IR camera changed or absent"), "{msg}");
    }

    #[test]
    fn recognizer_preflight_requires_a_compatible_scan_in_any_profile() {
        let _guard = env_guard();
        let s = shared();
        let (mut enrollment, _) = pad_matching_fixture(0.2, false);
        // Untagged historical scans remain usable with the shipped recognizer.
        assert!(s
            .engine
            .enrollment_policy_refusal_for("fixture", &enrollment, &(None, None))
            .is_none());
        enrollment.profiles[0].scans[0].embed_space = Some("embed:retired-fixture".into());
        for index in 1..3 {
            let mut profile = enrollment.profiles[0].clone();
            profile.name = format!("Profile {index}");
            enrollment.profiles.push(profile);
        }
        let refusal = s
            .engine
            .enrollment_policy_refusal_for("fixture", &enrollment, &(None, None))
            .expect("foreign-model scans cannot justify starting capture");
        assert!(!refusal.granted && !refusal.live);
        assert_eq!(refusal.kind, OutcomeKind::SetupUnavailable);
        assert!(!presence_retryable(&refusal));
        assert!(refusal.reason.contains("add scans"));

        // A changed bound camera keeps its security refusal even when all
        // saved scans also belong to a different recognizer.
        enrollment.camera_binding = Some(CameraBinding::Ordinary {
            rgb: Some("dead:beef".into()),
            ir: None,
        });
        let mismatch = s
            .engine
            .enrollment_policy_refusal_for("fixture", &enrollment, &(None, None))
            .unwrap();
        assert_eq!(mismatch.kind, OutcomeKind::OtherDeny);
        // ADR-0030 §5: the kind stays coarse for retry accounting; the
        // cause names the camera.
        assert_eq!(mismatch.cause, Some(OutcomeCause::NotEnrolledOnThisCamera));
        assert_eq!(refusal.cause, Some(OutcomeCause::SetupUnavailable));
        enrollment.camera_binding = None;

        // Any one of the three profiles can supply the current model's scan.
        // Other profiles' old scans must not cause a false setup refusal.
        for index in 0..3 {
            enrollment.profiles[index].scans[0].embed_space = Some(s.engine.embed_space().into());
            assert!(s
                .engine
                .enrollment_policy_refusal_for("fixture", &enrollment, &(None, None))
                .is_none());
            enrollment.profiles[index].scans[0].embed_space = Some("embed:retired-fixture".into());
        }
    }

    #[test]
    fn authenticate_refuses_before_the_camera_on_state_and_policy() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("auth");

        // Fingerprint mode: face declines instantly (pam_fprintd drives).
        std::fs::write(dir.join("method"), "fingerprint").unwrap();
        std::env::set_var("IRLUME_METHOD_CONF", dir.join("method"));
        let o = s.engine.authenticate("anyone", Some("sudo")).unwrap();
        assert!(!o.granted && !o.live);
        assert_eq!(o.reason, "face disabled (fingerprint mode)");
        std::env::set_var("IRLUME_METHOD_CONF", dir.join("no-method-conf"));

        // Unknown user.
        let o = s.engine.authenticate("irlume-test-ghost", None).unwrap();
        assert!(!o.granted);
        assert_eq!(o.reason, "'irlume-test-ghost' is not enrolled");
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);

        // Enrolled but with zero scans.
        let mut e = Enrollment::new("irlume-test-empty");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let o = s.engine.authenticate("irlume-test-empty", None).unwrap();
        assert!(!o.granted);
        assert_eq!(o.reason, "'irlume-test-empty' has no face scans enrolled");
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        // Camera binding mismatch: anti-swap refusal before any capture.
        let mut e = Enrollment::new("irlume-test-bound");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        e.camera_binding = Some(CameraBinding::Ordinary {
            rgb: Some("dead:beef".into()),
            ir: None,
        });
        write_enrollment(&dir, &e);
        let o = s.engine.authenticate("irlume-test-bound", None).unwrap();
        assert_eq!(o.kind, OutcomeKind::OtherDeny);
        assert!(!o.granted && !o.live);
        assert!(
            o.reason.contains("camera changed since enrollment"),
            "{}",
            o.reason
        );

        // A legacy eyes-open flag is a retired policy, not a reason to run an
        // eye detector. The nonexistent devices prove this denial happens
        // before any camera lease, open, or capture.
        let mut e = Enrollment::new("irlume-test-legacy-eyes-open");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        let mut legacy = serde_json::to_value(&e).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .insert("require_eyes_open".into(), serde_json::Value::Bool(true));
        std::fs::write(
            dir.join(format!("{}.json", e.user)),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        let o = s
            .engine
            .authenticate("irlume-test-legacy-eyes-open", None)
            .expect("legacy eye policy must deny before the missing camera is opened");
        assert!(!o.granted && !o.live);
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        assert!(o.reason.contains("profiles eyes-open off"), "{}", o.reason);
        assert!(o.reason.contains("password or fingerprint"), "{}", o.reason);

        // A healthy enrollment reaches the capture boundary, which fails hard
        // on the nonexistent device (never a silent grant/deny).
        let mut e = Enrollment::new("irlume-test-cam");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let err = s.engine.authenticate("irlume-test-cam", None).unwrap_err();
        assert!(err.to_string().contains("no camera found"), "{err}");

        teardown_sandbox(&dir);
    }

    /// Setup and finalization are capture-route intervals: a request that
    /// refuses before any capture route starts reports neither.
    #[test]
    fn setup_and_finalization_stages_are_absent_without_a_capture_route() {
        use irlume_common::diagnostics::{DiagnosticSink, TraceEventKind, TraceStage};
        use std::sync::Mutex;

        #[derive(Default)]
        struct StageSink(Mutex<Vec<TraceEventKind>>);

        impl DiagnosticSink for StageSink {
            fn emit_trace(&self, kind: TraceEventKind) {
                self.0.lock().unwrap().push(kind);
            }
        }

        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("auth-setup-trace");
        let mut e = Enrollment::new("irlume-test-empty-setup");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let sink = StageSink::default();
        let o = s
            .engine
            .authenticate_for_with_diagnostics(
                "irlume-test-empty-setup",
                None,
                AuthenticationPurpose::Verify,
                &sink,
            )
            .unwrap();
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        assert!(
            !sink.0.lock().unwrap().iter().any(|event| matches!(
                event,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CaptureSetup | TraceStage::Finalization,
                    ..
                }
            )),
            "{:?}",
            sink.0.lock().unwrap()
        );
        // A refused request may have started the interval before denying;
        // the next request must not report it as its own.
        let next = StageSink::default();
        let o = s
            .engine
            .authenticate_for_with_diagnostics(
                "irlume-test-empty-setup",
                None,
                AuthenticationPurpose::Verify,
                &next,
            )
            .unwrap();
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        assert!(
            !next.0.lock().unwrap().iter().any(|event| matches!(
                event,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CaptureSetup | TraceStage::Finalization,
                    ..
                }
            )),
            "{:?}",
            next.0.lock().unwrap()
        );
    }

    /// The setup interval is reported once, by whichever route starts capture
    /// first; a retry or fallback route finds nothing left to report.
    #[test]
    fn capture_setup_is_reported_once_by_the_first_capture_route() {
        use irlume_common::diagnostics::{DiagnosticSink, TraceEventKind, TraceStage};
        use std::sync::Mutex;

        #[derive(Default)]
        struct StageSink(Mutex<Vec<TraceEventKind>>);

        impl DiagnosticSink for StageSink {
            fn emit_trace(&self, kind: TraceEventKind) {
                self.0.lock().unwrap().push(kind);
            }
        }

        let _g = env_guard();
        let mut s = shared();
        let sink = StageSink::default();
        // The shared engine may carry another test's pending start; a real
        // request resets it at entry, which this stands in for.
        drop(s.engine.finalization_timer(&sink));
        s.engine.emit_capture_setup(&sink);
        assert!(sink.0.lock().unwrap().is_empty(), "nothing began");
        s.engine.begin_capture_setup();
        s.engine.emit_capture_setup(&sink);
        s.engine.emit_capture_setup(&sink);
        let events = sink.0.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(matches!(
            events[0],
            TraceEventKind::StageTiming {
                stage: TraceStage::CaptureSetup,
                ..
            }
        ));
    }

    /// The finalization guard reports only when a release armed it, and
    /// the reported interval covers everything dropped after the guard.
    #[test]
    fn finalization_is_reported_by_the_guard_only_after_a_release() {
        use irlume_common::diagnostics::{DiagnosticSink, TraceEventKind, TraceStage};
        use std::sync::Mutex;

        #[derive(Default)]
        struct StageSink(Mutex<Vec<TraceEventKind>>);

        impl DiagnosticSink for StageSink {
            fn emit_trace(&self, kind: TraceEventKind) {
                self.0.lock().unwrap().push(kind);
            }
        }

        let _g = env_guard();
        let mut s = shared();
        let sink = StageSink::default();
        {
            let _guard = s.engine.finalization_timer(&sink);
        }
        assert!(sink.0.lock().unwrap().is_empty(), "no release, no interval");
        {
            let _guard = s.engine.finalization_timer(&sink);
            s.engine.arm_finalization();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let events = sink.0.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(matches!(
            events[0],
            TraceEventKind::StageTiming {
                stage: TraceStage::Finalization,
                elapsed_us,
            } if elapsed_us >= 2_000
        ));
        drop(events);
        // A stale arm from an earlier request never leaks into the next one.
        s.engine.arm_finalization();
        {
            let _guard = s.engine.finalization_timer(&sink);
        }
        assert_eq!(sink.0.lock().unwrap().len(), 1);
    }

    /// ADR-0025 §3: the request's template key is cleared on every return
    /// path, and a plaintext store never asks the source to unseal.
    #[test]
    fn request_key_never_outlives_the_request_and_plaintext_never_unseals() {
        use irlume_core::template_key::RequestTemplateKey;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("auth-request-key");
        let mut e = Enrollment::new("irlume-test-request-key");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let unseals = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&unseals);
        *s.engine.request_key() = RequestTemplateKey::with_unsealer(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(Some(zeroize_key()))
        });
        // A key left by an earlier request must not be lent to this one.
        s.engine
            .request_key()
            .adopt("irlume-test-request-key", Some(zeroize_key()));
        let o = s
            .engine
            .authenticate_for_with_diagnostics(
                "irlume-test-request-key",
                None,
                AuthenticationPurpose::Verify,
                &(),
            )
            .unwrap();
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        assert!(
            !s.engine.request_key().holds_key(),
            "the key is cleared when the request returns, on a refusal too"
        );
        assert_eq!(
            unseals.load(Ordering::SeqCst),
            0,
            "a plaintext store never asks the source to unseal"
        );
        *s.engine.request_key() = RequestTemplateKey::production();
    }

    /// ADR-0025 §3: the guard clears the key while unwinding too, because
    /// the daemon may keep the engine after a caught panic.
    #[test]
    fn request_key_guard_clears_the_key_while_unwinding() {
        let _g = env_guard();
        let s = shared();
        s.engine
            .request_key()
            .adopt("irlume-test-unwind", Some(zeroize_key()));
        assert!(s.engine.request_key().holds_key());
        let holder = std::sync::Arc::clone(&s.engine.request_key);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = RequestKeyGuard(holder);
            panic!("capture failed mid-request");
        }));
        assert!(unwound.is_err());
        assert!(
            !s.engine.request_key().holds_key(),
            "a panic after adoption must not leave the key held"
        );
    }

    fn zeroize_key() -> irlume_core::template_key::UnsealedKey {
        irlume_core::template_key::UnsealedKey::new(vec![7; 32])
    }

    /// The enrollment-load boundary is a completed-work interval: it is
    /// emitted exactly when a load (or deferred unseal join) finishes, never
    /// for the pre-check instant deny of a user with no store at all.
    #[test]
    fn enrollment_load_boundary_is_traced_where_the_load_completes() {
        use irlume_common::diagnostics::{DiagnosticSink, TraceEventKind, TraceStage};
        use std::sync::Mutex;

        #[derive(Default)]
        struct StageSink(Mutex<Vec<TraceEventKind>>);

        impl DiagnosticSink for StageSink {
            fn emit_trace(&self, kind: TraceEventKind) {
                self.0.lock().unwrap().push(kind);
            }
        }

        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("auth-load-trace");

        // A user with no store at all denies before any load starts, so no
        // enrollment-load interval may appear.
        let ghost = StageSink::default();
        let o = s
            .engine
            .authenticate_for_with_diagnostics(
                "irlume-test-ghost",
                None,
                AuthenticationPurpose::Verify,
                &ghost,
            )
            .unwrap();
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        assert!(!ghost.0.lock().unwrap().iter().any(|event| matches!(
            event,
            TraceEventKind::StageTiming {
                stage: TraceStage::EnrollmentLoad,
                ..
            }
        )));

        // An enrolled store that loads and then denies on policy still
        // reports the completed load interval exactly once.
        let mut e = Enrollment::new("irlume-test-empty");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let loaded = StageSink::default();
        let o = s
            .engine
            .authenticate_for_with_diagnostics(
                "irlume-test-empty",
                None,
                AuthenticationPurpose::Verify,
                &loaded,
            )
            .unwrap();
        assert_eq!(o.kind, OutcomeKind::SetupUnavailable);
        let timings: Vec<_> = loaded
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::EnrollmentLoad,
                        ..
                    }
                )
            })
            .cloned()
            .collect();
        assert_eq!(timings.len(), 1, "{:?}", loaded.0.lock().unwrap());
        assert!(
            matches!(&timings[0], TraceEventKind::StageTiming { elapsed_us, .. } if *elapsed_us > 0),
            "the boundary must carry a real duration"
        );

        // A synchronous store read that fails is still attempted work. Its
        // error must not escape before the completed-load timing is emitted.
        std::fs::write(dir.join("irlume-test-empty.json"), b"not json").unwrap();
        let failed = StageSink::default();
        assert!(s
            .engine
            .authenticate_for_with_diagnostics(
                "irlume-test-empty",
                None,
                AuthenticationPurpose::Verify,
                &failed,
            )
            .is_err());
        assert_eq!(
            failed
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|event| matches!(
                    event,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::EnrollmentLoad,
                        ..
                    }
                ))
                .count(),
            1,
            "failed synchronous load must retain its timing boundary"
        );

        teardown_sandbox(&dir);
    }

    #[test]
    fn ir_enrollment_load_traces_success_absence_and_error_without_opening_cameras() {
        use irlume_common::diagnostics::{DiagnosticSink, TraceEventKind, TraceStage};

        #[derive(Default)]
        struct Stages(Mutex<Vec<TraceEventKind>>);
        impl DiagnosticSink for Stages {
            fn emit_trace(&self, event: TraceEventKind) {
                self.0.lock().unwrap().push(event);
            }
        }
        let _g = env_guard();
        let s = shared();
        let dir = state_sandbox("ir-load-trace");
        let sink = Stages::default();
        let user = "irlume-test-ir-load";
        write_enrollment(&dir, &Enrollment::new(user));
        let loaded = s
            .engine
            .load_request_enrollment(user, AuthenticationWindow::new(10_000), false, Some(&sink))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.enrollment.user, user);
        // Missing and corrupt stores retain their different return semantics,
        // and each attempted load emits one completed boundary, no capture.
        assert!(s
            .engine
            .load_request_enrollment(
                "irlume-test-missing",
                AuthenticationWindow::new(10_000),
                false,
                Some(&sink),
            )
            .unwrap()
            .is_none());
        std::fs::write(dir.join(format!("{user}.json")), b"not json").unwrap();
        assert!(s
            .engine
            .load_request_enrollment(user, AuthenticationWindow::new(10_000), false, Some(&sink),)
            .is_err());
        let events = sink.0.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|event| matches!(
            event,
            TraceEventKind::StageTiming {
                stage: TraceStage::EnrollmentLoad,
                ..
            }
        )));
        drop(events);

        // A request already outside its window must never start the loader or
        // invent a completed-load timing. Zero means legacy one-shot, not expiry.
        let expired = AuthenticationWindow {
            deadline: std::time::Instant::now() - std::time::Duration::from_secs(1),
            milliseconds: 1,
        };
        assert!(matches!(
            s.engine
                .load_request_enrollment(user, expired, false, Some(&sink)),
            Err(irlume_common::Error::DeadlineExpired)
        ));
        assert_eq!(sink.0.lock().unwrap().len(), 3);
        teardown_sandbox(&dir);
    }

    #[test]
    fn one_shot_assess_resolves_capture_mode_through_the_qualification_store() {
        // Ratchet for issue 719: the one-shot assess path (identify and the
        // legacy operationless authenticate fallback) used to run the hardcoded
        // sequential default and never consult the stored capture
        // qualification, so a measured concurrent verdict silently never
        // applied. Structural test, in the style of the daemon eprintln
        // ratchet: assess() must resolve its selection through
        // standalone_capture_mode_selection, the same qualification-store
        // lookup authenticate_for uses, before starting its capture.
        let src = include_str!("lib.rs");
        let start = src
            .find("pub fn assess(&mut self)")
            .expect("assess entry exists");
        let body = &src[start..start + 2500];
        assert!(
            body.contains("standalone_capture_mode_selection"),
            "assess() must resolve its capture-mode selection through the qualification store"
        );
    }

    #[test]
    fn identify_respects_fingerprint_mode_and_needs_a_camera() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("identify");
        std::fs::write(dir.join("method"), "fingerprint").unwrap();
        std::env::set_var("IRLUME_METHOD_CONF", dir.join("method"));
        let o = s.engine.identify().unwrap();
        assert!(o.user.is_none() && !o.live);
        assert_eq!(o.reason, "face disabled (fingerprint mode)");
        let o = s.engine.identify_within("someone").unwrap();
        assert!(o.user.is_none());
        assert_eq!(o.reason, "face disabled (fingerprint mode)");
        // Back in Auto, identify needs a real capture.
        std::env::set_var("IRLUME_METHOD_CONF", dir.join("no-method-conf"));
        let err = s.engine.identify().unwrap_err();
        assert!(err.to_string().contains("no camera found"), "{err}");
        teardown_sandbox(&dir);
    }

    #[test]
    fn enroll_profile_pre_camera_guards() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("enroll");
        // Duplicate explicit profile name fails BEFORE the camera opens.
        let mut e = Enrollment::new("irlume-test-enroll");
        e.profiles.push(FaceProfile {
            name: "Work Laptop".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let err = s
            .engine
            .enroll_profile("irlume-test-enroll", Some("Work Laptop".into()), 3)
            .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        let emitter_touched = std::cell::Cell::new(false);
        let err = s
            .engine
            .enroll_profile_with_ir_preflight(
                "irlume-test-enroll",
                Some("Work Laptop".into()),
                3,
                |_| {
                    emitter_touched.set(true);
                    true
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert!(
            !emitter_touched.get(),
            "a refused duplicate must not run the emitter preflight"
        );
        // A novel name proceeds to the probe capture, which needs the camera.
        let err = s
            .engine
            .enroll_profile("irlume-test-enroll", Some("New Face".into()), 3)
            .unwrap_err();
        assert!(err.to_string().contains("no camera found"), "{err}");
        teardown_sandbox(&dir);
    }

    #[test]
    fn rgb_only_enrollment_policy_suppresses_ir_even_when_hardware_is_present() {
        assert!(enrollment_ir_enabled(true, false));
        assert!(!enrollment_ir_enabled(true, true));
        assert!(!enrollment_ir_enabled(false, false));
    }

    #[test]
    fn replacement_capture_preserves_old_state_on_failure_or_preemption() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("replacement");
        let mut old = Enrollment::new("replacement-test");
        old.profiles.push(FaceProfile {
            name: "Existing".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &old);
        let path = dir.join("replacement-test.json");
        let before = std::fs::read(&path).unwrap();

        // Reusing the old name must reach capture, not duplicate-name refusal.
        let err = s
            .engine
            .replace_enrollment_with_ir_preflight_and_diagnostics(
                &old.user,
                Some("Existing".into()),
                3,
                |_| true,
                &(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("no camera found"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);

        s.engine.set_stop_signal(std::sync::Arc::new(|| true));
        let result = s
            .engine
            .replace_enrollment_with_ir_preflight_and_diagnostics(
                &old.user,
                None,
                3,
                |_| true,
                &(),
            );
        s.engine.stop_requested = None;
        assert!(matches!(result, Err(irlume_common::Error::Preempted(_))));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        teardown_sandbox(&dir);
    }

    #[test]
    fn guided_merge_accept_keeps_the_requested_scan_budget() {
        let _g = env_guard();
        let mut s = shared();
        let mut enrollment = Enrollment::new("guided-accept-test");
        enrollment.profiles.push(FaceProfile {
            name: "Existing".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        struct Accept(std::cell::Cell<usize>);
        impl super::EnrollmentObserver for Accept {
            fn confirm_merge(&self, name: &str, remaining: usize) -> irlume_common::Result<()> {
                assert_eq!(name, "Existing");
                assert_eq!(remaining, 9);
                self.0.set(self.0.get() + 1);
                Ok(())
            }
        }
        let observer = Accept(std::cell::Cell::new(0));
        let mut captures = 0;
        let (candidate, outcome) = s
            .engine
            .capture_enrollment_observed(
                enrollment,
                None,
                10,
                |_, count, _, _| {
                    if captures > 0 {
                        assert_eq!(observer.0.get(), 1, "confirm before further capture");
                    }
                    captures += count;
                    Ok((0..count)
                        .map(|_| CapturedScan {
                            rgb: unit512(1),
                            ir: None,
                            center_edge_ratio: 1.0,
                            brightness: 100.0,
                            pitch: 0.4,
                            ambient_share: None,
                            yaw: None,
                            rgb_brightness: None,
                            paired_landmarks: None,
                            capture_binding: None,
                        })
                        .collect())
                },
                &observer,
                true,
            )
            .unwrap();
        assert_eq!(captures, 10);
        assert_eq!(candidate.profiles.len(), 1);
        assert_eq!(candidate.profiles[0].scans.len(), 11);
        assert!(matches!(outcome, EnrollOutcome::Merged { added: 10, .. }));
        assert_eq!(observer.0.get(), 1);
        // ADR-0030 §2: the merged scans carry this session's capture time;
        // the existing scan keeps what it had.
        let (existing, merged) = candidate.profiles[0].scans.split_at(1);
        assert_eq!(existing[0].captured_at, None);
        assert!(merged.iter().all(|scan| scan.captured_at.is_some()));
    }

    #[test]
    fn enrollment_coverage_records_signed_yaw_rgb_brightness_ambient_lit_and_auth_never_mutates_scans(
    ) {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("enroll-coverage-adr0017");
        s.engine.vit_scores.clear();
        for _ in 0..VIT_PAD_VOTE_N {
            let _ = s.engine.vit_pad_votes_deny(0.1);
        }

        // Build three live frontal Assessments spanning left/center/right signed yaw
        // and dim/normal/bright RGB lighting (including ambient_lit=true override).
        let mk_assessment =
            |yaw_signed: f32, pitch: f32, rgb_mean: f32, ambient_share: Option<f32>| {
                let mut a = pad_matching_fixture(0.1, false).1;
                a.embedding = Some(unit512(7).try_into().unwrap());
                a.signals.head_yaw_asym = yaw_signed.abs();
                a.signals.head_pitch_frac = pitch;
                a.signals.rgb_face_brightness = rgb_mean;
                a.rgb_frame_mean = rgb_mean;
                a.ir_ambient_share = ambient_share;
                a.head_yaw_signed = Some(yaw_signed);
                a
            };

        let samples = [
            mk_assessment(0.14, 0.44, 55.0, Some(0.10)),
            mk_assessment(0.02, 0.50, 120.0, None),
            mk_assessment(0.16, 0.57, 130.0, Some(0.65)),
        ];
        let captured: Vec<CapturedScan> = samples
            .into_iter()
            .map(|a| {
                s.engine
                    .enrollment_scan(a, false, None)
                    .ok()
                    .flatten()
                    .expect("frontal live assessment must admit")
            })
            .collect();

        let mut pending = Some(captured);
        let (enr, outcome) = s
            .engine
            .capture_enrollment_observed(
                Enrollment::new("coverage-user"),
                Some("Main".into()),
                3,
                |_, _, _, _| Ok(pending.take().unwrap_or_default()),
                &(),
                true,
            )
            .unwrap();

        let scans = &enr.profiles[0].scans;
        assert_eq!(scans.len(), 3);
        assert_eq!(scans[0].yaw, Some(0.14));
        assert_eq!(scans[0].rgb_brightness, Some(55.0));
        assert_eq!(scans[0].ambient_lit, Some(false));
        assert_eq!(scans[1].yaw, Some(0.02));
        assert_eq!(scans[1].rgb_brightness, Some(120.0));
        assert_eq!(scans[1].ambient_lit, None);
        assert_eq!(scans[2].yaw, Some(0.16));
        assert_eq!(scans[2].rgb_brightness, Some(130.0));
        assert_eq!(scans[2].ambient_lit, Some(true));

        let EnrollOutcome::New {
            name,
            scans: count,
            ambient_lit,
            coverage,
        } = outcome
        else {
            panic!("expected EnrollOutcome::New, got {outcome:?}");
        };
        assert_eq!(name, "Main");
        assert_eq!(count, 3);
        assert_eq!(ambient_lit, 1);
        assert_eq!(coverage.total_scans, 3);
        assert_eq!(coverage.classified_scans, 3);
        assert_eq!(
            coverage.yaw,
            irlume_common::PoseYawBuckets {
                left: 2,
                center: 1,
                right: 0,
            }
        );
        assert_eq!(
            coverage.lighting,
            irlume_common::LightingBuckets {
                dim: 1,
                normal: 1,
                bright: 1,
            }
        );

        // ADR-0017: persist enrollment on disk, run authentication with a live
        // matching assessment carrying different pose/brightness, and verify the
        // stored file is byte-for-byte unchanged.
        write_enrollment(&dir, &enr);
        let path = dir.join("coverage-user.json");
        let before_bytes = std::fs::read(&path).unwrap();
        let mut auth_a = pad_matching_fixture(0.1, false).1;
        auth_a.embedding = Some(unit512(7).try_into().unwrap());
        auth_a.rgb_frame_mean = 220.0;
        auth_a.head_yaw_signed = Some(0.20);
        let auth_out = s
            .engine
            .authenticate_assessment(
                &enr,
                AuthenticationPurpose::Verify,
                Some("login"),
                auth_a,
                &(),
            )
            .unwrap();
        assert!(auth_out.granted);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before_bytes,
            "ADR-0017: authentication must never mutate stored FaceScans"
        );
        s.engine.vit_scores.clear();
        teardown_sandbox(&dir);
    }

    #[test]
    fn head_pose_yaw_sign_matches_frontality_hint_and_coverage_user_left_bucket() {
        // Non-mirrored camera geometry: when a user turns to THEIR OWN LEFT,
        // their nose shifts toward image-right (x > eye_mid_x => yaw_signed > 0).
        // First confirm with a stronger same-side turn that frontality_hint tells
        // the user to turn right to face the camera again (proving they turned left).
        let strong_left_turn: irlume_vision::Landmarks5 = [
            (20.0, 30.0), // eye 0
            (60.0, 30.0), // eye 1 (midpoint x = 40, half_span = 20)
            (52.0, 45.0), // nose shifted image-right => yaw_signed = +0.60
            (25.0, 60.0), // mouth 0
            (55.0, 60.0), // mouth 1
        ];
        let strong_pose = irlume_vision::head_pose(&strong_left_turn);
        assert!(strong_pose.yaw_signed > 0.10, "{strong_pose:?}");
        assert_eq!(
            frontality_hint(&strong_pose, None),
            "Turn your head right to face the camera"
        );

        // Now take an enrollable slight turn to the user's own left
        // (nose slightly image-right: yaw_signed = +0.15 > 0.10).
        let slight_left_turn: irlume_vision::Landmarks5 = [
            (20.0, 30.0),
            (60.0, 30.0),
            (43.0, 45.0), // (43 - 40) / 20 = +0.15
            (25.0, 60.0),
            (55.0, 60.0),
        ];
        let pose = irlume_vision::head_pose(&slight_left_turn);
        assert!(pose.yaw_signed > 0.10, "{pose:?}");

        let space = "embed:directional-test";
        let profile = FaceProfile {
            name: "Main".into(),
            scans: vec![
                FaceScan {
                    name: "s1".into(),
                    rgb: vec![1.0],
                    ir: None,
                    ir_space: None,
                    embed_space: Some(space.into()),
                    ir_center_edge_ratio: 0.0,
                    ir_brightness: 0.0,
                    pitch: pose.pitch_frac,
                    captured_at: None,
                    yaw: Some(pose.yaw_signed),
                    rgb_brightness: Some(120.0),
                    ambient_lit: Some(false),
                },
                FaceScan {
                    name: "s2".into(),
                    rgb: vec![1.0],
                    ir: None,
                    ir_space: None,
                    embed_space: Some(space.into()),
                    ir_center_edge_ratio: 0.0,
                    ir_brightness: 0.0,
                    pitch: 0.50,
                    captured_at: None,
                    yaw: Some(0.0),
                    rgb_brightness: Some(120.0),
                    ambient_lit: Some(false),
                },
            ],
            ir_calib: None,
            ir_calibs: Default::default(),
        };
        let cov = profile.coverage_in(space);
        assert_eq!(
            cov.yaw,
            irlume_common::PoseYawBuckets {
                left: 1,
                center: 1,
                right: 0,
            },
            "obeying 'slight turn left' (nose image-right, yaw_signed > +0.10) must fill yaw.left"
        );
        let tips = cov.suggested_next_conditions();
        assert!(
            tips.contains(&"slight turn right"),
            "after turning left, next suggestion should ask for right turn: {tips:?}"
        );
        assert!(
            !tips.contains(&"slight turn left"),
            "after turning left, left-turn suggestion must clear: {tips:?}"
        );
    }

    #[test]
    fn guided_late_merge_also_requires_permission_before_candidate_publication() {
        let _g = env_guard();
        let mut s = shared();
        let mut enrollment = Enrollment::new("guided-late-test");
        enrollment.profiles.push(FaceProfile {
            name: "Existing".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        struct Decline;
        impl super::EnrollmentObserver for Decline {
            fn confirm_merge(&self, name: &str, remaining: usize) -> irlume_common::Result<()> {
                assert_eq!(name, "Existing");
                assert_eq!(remaining, 0);
                Err(irlume_common::Error::Preempted(
                    "declined late match".into(),
                ))
            }
        }
        let mut calls = 0;
        let result = s.engine.capture_enrollment_observed(
            enrollment,
            None,
            2,
            |_, count, _, _| {
                calls += 1;
                let rgb = if calls == 1 {
                    unit512(1).into_iter().map(|v| -v).collect()
                } else {
                    unit512(1)
                };
                Ok((0..count)
                    .map(|_| CapturedScan {
                        rgb: rgb.clone(),
                        ir: None,
                        center_edge_ratio: 1.0,
                        brightness: 100.0,
                        pitch: 0.4,
                        ambient_share: None,
                        yaw: None,
                        rgb_brightness: None,
                        paired_landmarks: None,
                        capture_binding: None,
                    })
                    .collect())
            },
            &Decline,
            true,
        );
        assert!(
            matches!(result,Err(irlume_common::Error::Preempted(ref e)) if e=="declined late match")
        );
        assert_eq!(calls, 2);
    }

    #[test]
    fn guided_merge_decline_discards_the_probe_before_more_capture() {
        let _g = env_guard();
        let mut s = shared();
        let mut enrollment = Enrollment::new("guided-merge-test");
        enrollment.profiles.push(FaceProfile {
            name: "Existing".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        struct Decline(std::cell::Cell<usize>);
        impl super::EnrollmentObserver for Decline {
            fn confirm_merge(&self, name: &str, remaining: usize) -> irlume_common::Result<()> {
                assert_eq!(name, "Existing");
                assert_eq!(remaining, 9);
                self.0.set(self.0.get() + 1);
                Err(irlume_common::Error::Preempted("declined".into()))
            }
        }
        let observer = Decline(std::cell::Cell::new(0));
        let mut captures = 0;
        let result = s.engine.capture_enrollment_observed(
            enrollment,
            None,
            10,
            |_, count, _, _| {
                captures += count;
                Ok((0..count)
                    .map(|_| CapturedScan {
                        rgb: unit512(1),
                        ir: None,
                        center_edge_ratio: 1.0,
                        brightness: 100.0,
                        pitch: 0.4,
                        ambient_share: None,
                        yaw: None,
                        rgb_brightness: None,
                        paired_landmarks: None,
                        capture_binding: None,
                    })
                    .collect())
            },
            &observer,
            true,
        );
        assert!(result.is_err(), "declining must discard the candidate");
        assert_eq!(captures, 1, "no further captures after merge decline");
        assert_eq!(observer.0.get(), 1);
    }

    #[test]
    fn empty_enrollment_collects_ten_scans_with_one_pad_warmup() {
        let _guard = env_guard();
        let mut s = shared();
        let mut assessments = 0;
        let mut first_admissions = Vec::new();
        let (candidate, outcome) = s
            .engine
            .capture_enrollment(
                Enrollment::new("single-pass-test"),
                Some("First".into()),
                10,
                |engine, count, pitch, _| {
                    // Stand in only for camera/model output. Use the real vote
                    // and enrollment admission for every synthetic assessment.
                    engine.vit_scores.clear();
                    let mut scans = Vec::new();
                    for attempt in 1..=count * 10 {
                        assessments += 1;
                        let deny = engine.vit_pad_votes_deny(0.20);
                        let (_, assessment) = pad_matching_fixture(0.20, deny);
                        if let Some(scan) = engine
                            .enrollment_scan(assessment, false, pitch)
                            .unwrap_or_else(|_| panic!("unexpected admission error"))
                        {
                            if scans.is_empty() {
                                first_admissions.push(attempt);
                            }
                            scans.push(scan);
                        }
                        if scans.len() == count {
                            return Ok(scans);
                        }
                    }
                    panic!("synthetic presentation did not complete");
                },
            )
            .unwrap();
        assert!(matches!(outcome, EnrollOutcome::New { scans: 10, .. }));
        assert_eq!(candidate.profiles.len(), 1);
        assert_eq!(candidate.profiles[0].scans.len(), 10);
        assert_eq!(
            assessments, 14,
            "do not restart PAD for an empty enrollment"
        );
        assert_eq!(first_admissions, [5], "the full initial vote is mandatory");
        s.engine.vit_scores.clear();
    }

    #[test]
    fn single_pass_preserves_probe_and_remainder_attempt_limits() {
        let target = EnrollmentScanTarget {
            count: 10,
            probe_first: true,
        };
        let mut no_admission = EnrollmentAttemptBudget::new(target);
        for _ in 0..10 {
            assert!(no_admission.take_attempt());
        }
        assert!(!no_admission.take_attempt());

        for first_admission in 1..=10 {
            let mut budget = EnrollmentAttemptBudget::new(target);
            for _ in 0..first_admission {
                assert!(budget.take_attempt());
            }
            budget.admitted();
            for attempt in 0..90 {
                assert!(budget.take_attempt());
                if attempt % 10 == 0 {
                    // Later admissions cannot replenish the attempt budget.
                    budget.admitted();
                }
            }
            assert!(!budget.take_attempt());
        }
    }

    #[test]
    fn ordinary_capture_keeps_its_per_scan_attempt_budget() {
        for count in [0, 1, 5, 10, 30] {
            let mut budget = EnrollmentAttemptBudget::new(EnrollmentScanTarget {
                count,
                probe_first: false,
            });
            for _ in 0..count * 10 {
                assert!(budget.take_attempt());
                budget.admitted();
            }
            assert!(!budget.take_attempt());
        }
    }

    #[test]
    fn enrollment_candidate_requires_complete_capture_before_publication() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("candidate");
        let mut old = Enrollment::new("candidate-test");
        old.profiles.push(FaceProfile {
            name: "Old".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &old);
        let path = dir.join("candidate-test.json");
        let before = std::fs::read(&path).unwrap();
        let scan = || CapturedScan {
            rgb: unit512(2),
            ir: None,
            center_edge_ratio: 1.0,
            brightness: 100.0,
            pitch: 0.4,
            ambient_share: None,
            yaw: None,
            rgb_brightness: None,
            paired_landmarks: None,
            capture_binding: None,
        };
        for preempt in [false, true] {
            let result = s.engine.capture_enrollment(
                Enrollment::new(&old.user),
                None,
                3,
                |_, count, pitch, _| {
                    assert_eq!(pitch, None, "replacement must not inherit old pitch");
                    assert_eq!(count, 3);
                    if preempt {
                        Err(irlume_common::Error::Preempted(
                            "injected cancellation".into(),
                        ))
                    } else {
                        Ok(vec![scan(), scan()])
                    }
                },
            );
            let err = result.unwrap_err();
            if preempt {
                assert!(matches!(err, irlume_common::Error::Preempted(_)));
            } else {
                assert!(
                    err.to_string().contains("only 2 live scans (need 3)"),
                    "{err}"
                );
            }
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
        let (candidate, outcome) = s
            .engine
            .capture_enrollment(
                Enrollment::new(&old.user),
                Some("Replacement".into()),
                3,
                |_, count, _, _| Ok((0..count).map(|_| scan()).collect()),
            )
            .unwrap();
        assert!(matches!(outcome, EnrollOutcome::New { scans: 3, .. }));
        assert_eq!(candidate.profiles.len(), 1);
        assert_eq!(candidate.profiles[0].name, "Replacement");
        assert_eq!(candidate.profiles[0].scans.len(), 3);
        // ADR-0030 §2: a new profile's scans (the path an added camera's
        // capture also takes) are dated, one date for the session.
        let dates: Vec<_> = candidate.profiles[0]
            .scans
            .iter()
            .map(|scan| scan.captured_at)
            .collect();
        assert!(dates[0].is_some(), "{dates:?}");
        assert!(dates.iter().all(|date| *date == dates[0]), "{dates:?}");
        assert!(candidate.camera_binding.is_some());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        teardown_sandbox(&dir);
    }

    #[test]
    fn dark_ir_refusal_gate_is_decided_by_the_pair_qualification() {
        // A pair without concurrent authorization (sequential verdict, or the
        // unmeasured sequential default) refuses; the only pair shape an
        // RGB-only enrollment can ever grant on does not.
        assert!(dark_ir_rgb_only_enrollment_refusal(|| false).is_err());
        assert!(dark_ir_rgb_only_enrollment_refusal(|| true).is_ok());
    }

    #[test]
    fn rgb_only_enrollment_selection_is_not_misread_as_the_unmeasured_default() {
        // #618: the enroll journal printed `from default` for the deliberate
        // RGB-only enrollment selection, which read as "the stored
        // qualification is not in effect". The selection must name itself.
        let selection = rgb_only_enrollment_capture_mode_selection();
        assert!(selection.is_sequential());
        assert_eq!(selection.source, RGB_ONLY_ENROLLMENT_CAPTURE_MODE_SOURCE);
        assert_ne!(selection.source, "default");
    }

    #[test]
    fn attempt_situation_line_names_every_vocabulary_shape() {
        use super::{attempt_situation_line, AttemptFacts, AttemptSituation, OutcomeKind};
        // The #616 step 2 vocabulary: one stable label per failed-attempt
        // shape, the measured numbers alongside, never a threshold value.
        let frontal = AttemptFacts {
            ir_only: false,
            rgb_face: Some((0.5, 0.5)),
            face_frac: 0.30,
            yaw_asym: 0.10,
            rgb_face_brightness: 120.0,
            glint: Some(250.0),
            ir_bright: 140.0,
            persistent_ir_source_overwhelms: false,
            high_backlighting: false,
        };
        let line = |kind, score, facts: &AttemptFacts| {
            let text = attempt_situation_line(kind, score, facts);
            assert!(text.starts_with("attempt: "), "stable prefix: {text}");
            text
        };
        assert!(line(
            OutcomeKind::NoFace,
            0.0,
            &AttemptFacts {
                rgb_face: None,
                ..frontal
            }
        )
        .starts_with("attempt: no face;"));
        assert!(line(
            OutcomeKind::Uncertain,
            0.0,
            &AttemptFacts {
                face_frac: 0.08,
                ..frontal
            }
        )
        .starts_with("attempt: too far;"));
        assert!(line(
            OutcomeKind::Uncertain,
            0.0,
            &AttemptFacts {
                rgb_face: Some((0.85, 0.5)),
                ..frontal
            }
        )
        .starts_with("attempt: off-center;"));
        assert!(line(
            OutcomeKind::Spoof,
            0.0,
            &AttemptFacts {
                yaw_asym: 0.52,
                glint: Some(72.0),
                ..frontal
            }
        )
        .starts_with("attempt: looking away;"));
        assert!(line(
            OutcomeKind::Uncertain,
            0.0,
            &AttemptFacts {
                rgb_face_brightness: 40.0,
                high_backlighting: true,
                ..frontal
            }
        )
        .starts_with("attempt: high backlighting;"));
        assert!(line(
            OutcomeKind::Uncertain,
            0.0,
            &AttemptFacts {
                rgb_face_brightness: 30.0,
                ..frontal
            }
        )
        .starts_with("attempt: too dark;"));
        assert!(line(
            OutcomeKind::Uncertain,
            0.0,
            &AttemptFacts {
                glint: Some(72.0),
                ..frontal
            }
        )
        .starts_with("attempt: glint below;"));
        assert!(
            line(OutcomeKind::BelowThreshold, 0.44, &frontal).starts_with("attempt: below score;")
        );
        assert!(line(OutcomeKind::Spoof, 0.0, &frontal).starts_with("attempt: spoof;"));
        assert!(line(OutcomeKind::OtherDeny, 0.0, &frontal).starts_with("attempt: other;"));
        // Every vocabulary label is reachable and the enum stays closed.
        assert_eq!(
            super::attempt_situation_label(AttemptSituation::LookingAway),
            "looking away"
        );
        assert_eq!(
            super::attempt_situation_label(AttemptSituation::HighBacklighting),
            "high backlighting"
        );
    }

    #[test]
    fn high_backlighting_situation_precedes_too_dark_and_never_fires_as_an_oracle() {
        use super::{auth_attempt_situation, AttemptFacts, AttemptSituation, OutcomeKind};
        let backlit_dim = AttemptFacts {
            ir_only: false,
            rgb_face: Some((0.5, 0.5)),
            face_frac: 0.30,
            yaw_asym: 0.10,
            // Below DIM (55.0) and below RGB_BACKLIGHT_FACE_MAX (65.0):
            // HighBacklighting must take precedence over TooDark on Uncertain.
            rgb_face_brightness: 40.0,
            glint: Some(250.0),
            ir_bright: 140.0,
            persistent_ir_source_overwhelms: false,
            high_backlighting: true,
        };
        assert_eq!(
            auth_attempt_situation(OutcomeKind::Uncertain, &backlit_dim),
            AttemptSituation::HighBacklighting
        );
        let backlit_mid = AttemptFacts {
            rgb_face_brightness: 60.0,
            ..backlit_dim
        };
        assert_eq!(
            auth_attempt_situation(OutcomeKind::Uncertain, &backlit_mid),
            AttemptSituation::HighBacklighting
        );
        // Strict anti-oracle: HighBacklighting must NEVER fire for any
        // non-Uncertain outcome kind (Spoof, SpoofNoIrFace, BelowThreshold,
        // operational failures, etc.).
        for kind in [
            OutcomeKind::Spoof,
            OutcomeKind::SpoofNoIrFace,
            OutcomeKind::BelowThreshold,
            OutcomeKind::DeadlineExpired,
            OutcomeKind::RuntimeUnavailable,
            OutcomeKind::NoFace,
            OutcomeKind::OtherDeny,
            OutcomeKind::SetupUnavailable,
            OutcomeKind::RgbPadPending,
        ] {
            assert_ne!(
                auth_attempt_situation(kind, &backlit_mid),
                AttemptSituation::HighBacklighting,
                "HighBacklighting must not fire for {kind:?}"
            );
            assert_ne!(
                auth_attempt_situation(kind, &backlit_dim),
                AttemptSituation::HighBacklighting,
                "HighBacklighting must not fire for dim {kind:?}"
            );
        }
        assert_eq!(
            auth_attempt_situation(OutcomeKind::Spoof, &backlit_mid),
            AttemptSituation::Spoof
        );
        assert_eq!(
            auth_attempt_situation(OutcomeKind::SpoofNoIrFace, &backlit_mid),
            AttemptSituation::Spoof
        );
        assert_eq!(
            auth_attempt_situation(OutcomeKind::BelowThreshold, &backlit_mid),
            AttemptSituation::BelowScore
        );
    }

    #[test]
    fn enrollment_unreadable_passes_startup_timed_out_through() {
        let passed = super::enrollment_unreadable(irlume_common::Error::StartupTimedOut(
            "first frame timed out".into(),
        ));
        assert!(
            matches!(passed, irlume_common::Error::StartupTimedOut(ref msg) if msg == "first frame timed out"),
            "StartupTimedOut must pass through unchanged: {passed:?}"
        );
    }

    #[test]
    fn attempt_situation_line_is_numbers_only_and_stable() {
        use super::{attempt_situation_line, AttemptFacts, OutcomeKind};
        // One exact rendering pins the format: fixed field order, n/a for an
        // unmeasured glint (a railed peak measured nothing, #222), and no
        // threshold values anywhere in the line.
        let facts = AttemptFacts {
            ir_only: false,
            rgb_face: None,
            face_frac: 0.0,
            yaw_asym: 0.10,
            rgb_face_brightness: 0.0,
            glint: None,
            ir_bright: 140.0,
            persistent_ir_source_overwhelms: false,
            high_backlighting: false,
        };
        assert_eq!(
            attempt_situation_line(OutcomeKind::NoFace, 0.0, &facts),
            "attempt: no face; face_frac=0.00 yaw=0.10 glint=n/a ir_bright=140 rgb_bright=0 score=0.00"
        );
    }

    #[test]
    fn attempt_situation_precedence_explains_the_user_before_the_attack_label() {
        use super::{auth_attempt_situation, AttemptFacts, AttemptSituation, OutcomeKind};
        // The #617 lesson lives here too: a live person glancing sideways
        // produced a Spoof verdict; the situation names looking away.
        let turned = AttemptFacts {
            ir_only: false,
            rgb_face: Some((0.5, 0.5)),
            face_frac: 0.30,
            yaw_asym: 0.52,
            rgb_face_brightness: 120.0,
            glint: Some(72.0),
            ir_bright: 140.0,
            persistent_ir_source_overwhelms: false,
            high_backlighting: false,
        };
        assert_eq!(
            auth_attempt_situation(OutcomeKind::Spoof, &turned),
            AttemptSituation::LookingAway
        );
        // The framing guide's severity order holds: a tiny face that is also
        // off-center names too far first.
        let messy = AttemptFacts {
            face_frac: 0.08,
            rgb_face: Some((0.85, 0.5)),
            ..turned
        };
        assert_eq!(
            auth_attempt_situation(OutcomeKind::Uncertain, &messy),
            AttemptSituation::TooFar
        );
        // A genuine below-threshold miss with clean framing names below score.
        let clean = AttemptFacts {
            yaw_asym: 0.10,
            glint: Some(250.0),
            ..turned
        };
        assert_eq!(
            auth_attempt_situation(OutcomeKind::BelowThreshold, &clean),
            AttemptSituation::BelowScore
        );
        // The dark path enters with no RGB face by design; its failures are
        // not "no face" when the IR side saw one.
        assert_eq!(
            auth_attempt_situation(
                OutcomeKind::BelowThreshold,
                &AttemptFacts {
                    rgb_face: None,
                    face_frac: 0.28,
                    yaw_asym: 0.10,
                    glint: Some(250.0),
                    ..turned
                }
            ),
            AttemptSituation::BelowScore
        );
        // No detection anywhere is no face, whatever the kind claims.
        assert_eq!(
            auth_attempt_situation(
                OutcomeKind::Uncertain,
                &AttemptFacts {
                    rgb_face: None,
                    face_frac: 0.0,
                    glint: None,
                    ir_bright: 0.0,
                    ..turned
                }
            ),
            AttemptSituation::NoFace
        );
    }

    #[test]
    fn attempt_facts_snapshot_the_assessment() {
        use super::AttemptFacts;
        use irlume_liveness::{FaceBox, Signals, Verdict};
        let a = super::Assessment {
            verdict: Verdict::Uncertain,
            deny_cause: irlume_liveness::DenyCause::Other,
            reason: "test".into(),
            embedding: None,
            ir_embedding: None,
            signals: Signals {
                rgb_face: Some(FaceBox {
                    cx: 0.25,
                    cy: 0.75,
                    score: 0.9,
                }),
                ir_face: Some(FaceBox {
                    cx: 0.5,
                    cy: 0.5,
                    score: 0.8,
                }),
                ir_face_brightness: 150.0,
                ir_center_edge_ratio: 1.2,
                ir_eye_glint: None,
                head_yaw_asym: 0.42,
                head_pitch_frac: 0.5,
                ir_ambient: 30.0,
                face_frac: 0.22,
                ir_saturated_frac: None,
                ir_persistent_saturated_frac: None,
                ir_ceiling_known: false,
                rgb_face_brightness: 90.0,
                rgb_moire_score: 0.0,
                rgb_specular_frac: 0.0,
            },
            ir_center_edge_ratio: 1.2,
            ir_brightness: 150.0,
            raw_rgb_face_brightness: Some(90.0),
            raw_ir_face_brightness: Some(150.0),
            ir_ambient_share: None,
            rgb_frame_mean: 60.0,
            head_yaw_signed: None,
            rgb_sharpness: None,
            rgb_contrast: None,
            shipped_ir_fake: None,
            rgb_pad: PadEvidence::NotApplicable,
            ir_pad: PadEvidence::NotApplicable,
            sequential_pair: false,
            split_pair: false,
            paired_landmarks: None,
            high_backlighting: true,
        };
        let facts = AttemptFacts::from_assessment(&a);
        assert_eq!(facts.rgb_face, Some((0.25, 0.75)));
        assert_eq!(facts.face_frac, 0.22);
        assert_eq!(facts.yaw_asym, 0.42);
        assert_eq!(facts.rgb_face_brightness, 90.0);
        assert_eq!(facts.glint, None);
        assert_eq!(facts.ir_bright, 150.0);
        assert!(!facts.persistent_ir_source_overwhelms);
        assert!(facts.high_backlighting);
    }

    #[test]
    fn ir_source_situation_requires_persistent_clipping_and_a_failed_cue() {
        use super::{
            auth_attempt_situation, liveness_deny_kind, Assessment, AttemptFacts, AttemptSituation,
            OutcomeKind,
        };
        use irlume_liveness::{FaceBox, LivenessGate, Signals, Verdict};

        let base = Signals {
            rgb_face: Some(FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            }),
            ir_face: Some(FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            }),
            ir_face_brightness: 90.0,
            ir_center_edge_ratio: 1.2,
            ir_eye_glint: Some(220.0),
            face_frac: 0.30,
            ir_saturated_frac: Some(0.0),
            ir_ceiling_known: true,
            rgb_face_brightness: 120.0,
            ..Default::default()
        };
        let situation = |signals: Signals, kind: OutcomeKind| {
            let ir_brightness = signals.ir_face_brightness;
            let rgb_brightness = signals.rgb_face_brightness;
            let assessment = Assessment {
                verdict: Verdict::Spoof,
                deny_cause: irlume_liveness::DenyCause::Other,
                reason: "failed liveness assessment".into(),
                embedding: None,
                ir_embedding: None,
                signals,
                ir_center_edge_ratio: 0.0,
                ir_brightness,
                raw_rgb_face_brightness: Some(rgb_brightness),
                raw_ir_face_brightness: Some(ir_brightness),
                ir_ambient_share: None,
                rgb_frame_mean: 0.0,
                head_yaw_signed: None,
                rgb_sharpness: None,
                rgb_contrast: None,
                shipped_ir_fake: None,
                rgb_pad: PadEvidence::NotApplicable,
                ir_pad: PadEvidence::NotApplicable,
                sequential_pair: false,
                split_pair: false,
                paired_landmarks: None,
                high_backlighting: false,
            };
            auth_attempt_situation(kind, &AttemptFacts::from_assessment(&assessment))
        };

        for cue in ["dark", "flat"] {
            let mut thinkpad = base.clone();
            thinkpad.ir_persistent_saturated_frac = Some(0.1702);
            match cue {
                "dark" => {
                    thinkpad.ir_face_brightness = 20.0;
                    thinkpad.rgb_face_brightness = 30.0;
                }
                "flat" => thinkpad.ir_center_edge_ratio = 1.0,
                _ => unreachable!(),
            }
            let (verdict, cues, reason) = LivenessGate::new().evaluate(&thinkpad);
            assert_eq!(verdict, Verdict::Spoof, "{cue}: {reason}");
            let kind = liveness_deny_kind(verdict, cues.deny_cause);
            assert_eq!(kind, OutcomeKind::Spoof, "{cue}: {reason}");
            assert_eq!(
                situation(thinkpad.clone(), kind),
                AttemptSituation::IrSource,
                "{cue}: {reason}"
            );

            let mut turned = thinkpad;
            turned.head_yaw_asym = 0.52;
            assert_eq!(
                situation(turned, kind),
                AttemptSituation::LookingAway,
                "framing and orientation must keep precedence"
            );
        }

        for fraction in [Some(0.0031), None] {
            let mut dark = base.clone();
            dark.ir_face_brightness = 20.0;
            dark.ir_persistent_saturated_frac = fraction;
            let (verdict, cues, reason) = LivenessGate::new().evaluate(&dark);
            assert_eq!(verdict, Verdict::Spoof, "fraction {fraction:?}: {reason}");
            let kind = liveness_deny_kind(verdict, cues.deny_cause);
            assert_eq!(
                situation(dark, kind),
                AttemptSituation::Spoof,
                "fraction {fraction:?}: {reason}"
            );
        }

        let mut healthy = base;
        healthy.ir_persistent_saturated_frac = Some(0.1702);
        let (verdict, _, reason) = LivenessGate::new().evaluate(&healthy);
        assert_eq!(verdict, Verdict::Live, "{reason}");
        assert_eq!(
            situation(healthy, OutcomeKind::BelowThreshold),
            AttemptSituation::BelowScore,
            "persistent clipping without a dark or flat cue is not IR source"
        );
        assert_eq!(
            super::attempt_situation_label(AttemptSituation::IrSource),
            "IR source"
        );
    }

    #[test]
    fn ir_source_rewording_does_not_change_the_liveness_deny_kind() {
        use irlume_liveness::{FaceBox, LivenessGate, Signals, Verdict};

        let old = Signals {
            rgb_face: Some(FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            }),
            ir_face: Some(FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            }),
            ir_face_brightness: 90.0,
            ir_center_edge_ratio: 1.0,
            ir_eye_glint: Some(220.0),
            ir_saturated_frac: Some(0.0),
            ir_persistent_saturated_frac: Some(0.0031),
            ir_ceiling_known: true,
            ..Default::default()
        };
        let mut reworded = old.clone();
        reworded.ir_persistent_saturated_frac = Some(0.1702);

        let gate = LivenessGate::new();
        let (old_verdict, old_cues, old_reason) = gate.evaluate(&old);
        let (new_verdict, new_cues, new_reason) = gate.evaluate(&reworded);
        assert_eq!(old_verdict, Verdict::Spoof, "{old_reason}");
        assert_eq!(new_verdict, Verdict::Spoof, "{new_reason}");
        assert!(!old_reason.contains("IR-bright source"), "{old_reason}");
        assert!(new_reason.contains("IR-bright source"), "{new_reason}");
        assert_eq!(
            super::liveness_deny_kind(old_verdict, old_cues.deny_cause),
            super::liveness_deny_kind(new_verdict, new_cues.deny_cause)
        );
        assert_eq!(
            super::liveness_deny_kind(new_verdict, new_cues.deny_cause),
            super::OutcomeKind::Spoof
        );
    }

    #[test]
    fn grey_mean_in_bbox_measures_only_the_face_region() {
        use super::grey_mean_in_bbox;
        // A 8x4 grey frame: dark everywhere except a bright face region.
        let (w, h) = (8u32, 4u32);
        let mut data = vec![10u8; (w * h) as usize];
        // Face box: x 2..=5, y 1..=2 (pixels), all at 200.
        for y in 1..=2 {
            for x in 2..=5 {
                data[(y * w + x) as usize] = 200;
            }
        }
        let mean = grey_mean_in_bbox(&data, w, h, &[2.0, 1.0, 6.0, 3.0]);
        assert_eq!(mean, 200.0, "the region mean, not the frame mean");
        // The whole frame including the dark surround reads far lower: that
        // gap is exactly the #613 defect this helper exists to close.
        let whole = grey_mean_in_bbox(&data, w, h, &[0.0, 0.0, w as f32, h as f32]);
        assert!(whole < 60.0, "whole-frame mean stays low: {whole}");
        // Clamping: a box that runs past the frame edge measures exactly the
        // pixels that exist. Hand-computed: x 2..8, y 1..2 holds four bright
        // pixels (200) and two dark ones (10) => (4*200 + 2*10) / 6.
        let clamped = grey_mean_in_bbox(&data, w, h, &[2.0, 1.0, 99.0, 2.0]);
        assert!(
            (clamped - 820.0 / 6.0).abs() < 0.01,
            "hand-computed: {clamped}"
        );
        // A box entirely outside the face reads the surround, never indexes
        // out of bounds.
        assert_eq!(
            grey_mean_in_bbox(&data, w, h, &[6.0, 3.0, 99.0, 99.0]),
            10.0
        );
        // A degenerate box measures nothing and says so with 0.0.
        assert_eq!(grey_mean_in_bbox(&data, w, h, &[3.0, 2.0, 3.0, 2.0]), 0.0);
    }

    #[test]
    fn subject_region_preflight_is_dark_only_for_a_present_unlit_face() {
        use super::ir_preflight_subject_lit;
        // #613's camera: the whole frame reads ~20 while the lit face reads
        // 137-158. Measured at the face, the working camera is clearly lit.
        assert!(matches!(ir_preflight_subject_lit(Some(137.0)), Ok(true)));
        assert!(matches!(ir_preflight_subject_lit(Some(158.0)), Ok(true)));
        // A present face the emitter does not light is the honest dark case
        // (#618's refusal trigger): the sock measurement, face region 0.
        assert!(matches!(ir_preflight_subject_lit(Some(19.0)), Ok(false)));
        assert!(matches!(ir_preflight_subject_lit(Some(0.0)), Ok(false)));
        // No face in the preflight frame is INCONCLUSIVE, never dark: an
        // empty frame cannot testify about the emitter, and a dark refusal
        // must not fire on it.
        let no_face = ir_preflight_subject_lit(None);
        assert!(no_face.is_err(), "no face is inconclusive: {no_face:?}");
        assert!(
            no_face.unwrap_err().to_string().contains("inconclusive"),
            "the error names its meaning"
        );
    }

    #[test]
    fn dark_ir_preflight_refuses_enrollment_that_could_never_authenticate() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("dark-ir-enroll");
        s.engine.ir_available = true;
        // A dark preflight on a pair the empty sandbox store cannot authorize
        // (no concurrent qualification) must refuse up front instead of
        // storing an RGB-only profile: on a sequential pair identity requires
        // an IR-verified match, so that profile would be refused forever.
        let err = s
            .engine
            .enroll_profile_with_ir_preflight("irlume-test-dark", None, 1, |_| false)
            .unwrap_err();
        assert!(err.to_string().contains("authenticates by IR"), "{err}");
        assert!(err.to_string().contains("could never unlock"), "{err}");
        assert!(
            !dir.join("irlume-test-dark.json").exists(),
            "a refused enrollment must not store anything"
        );
        // A lit preflight passes the gate and fails later at the camera for a
        // camera reason: the dark-IR refusal must not fire.
        let err = s
            .engine
            .enroll_profile_with_ir_preflight("irlume-test-dark", None, 1, |_| true)
            .unwrap_err();
        assert!(
            !err.to_string().contains("authenticates by IR"),
            "a lit preflight must not hit the dark-IR refusal: {err}"
        );
        // add-scan shares the same gate.
        let mut e = Enrollment::new("irlume-test-dark2");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let err = s
            .engine
            .add_scan_with_ir_preflight("irlume-test-dark2", "P1", 1, |_| false)
            .unwrap_err();
        assert!(err.to_string().contains("authenticates by IR"), "{err}");
        // The convenience tier is untouched: with no IR pair at all the
        // preflight must not even be consulted, and the enrollment proceeds.
        s.engine.ir_available = false; // restore the shared baseline
        let err = s
            .engine
            .enroll_profile_with_ir_preflight("irlume-test-dark", None, 1, |_| {
                panic!("the preflight must not run when no IR pair exists")
            })
            .unwrap_err();
        assert!(!err.to_string().contains("authenticates by IR"), "{err}");
        teardown_sandbox(&dir);
    }

    /// The missing/full-profile and capture refusals in add-scan occur after
    /// its preliminary enrollment read. That read must not reseal a key.
    #[test]
    fn add_scan_refusals_use_the_unmoving_key_loader() {
        let source = include_str!("lib.rs");
        let method = source
            .split_once("pub fn add_scan_observed(")
            .expect("add-scan engine entry exists")
            .1
            .split_once("/// One framing-guide sample")
            .expect("add-scan method ends before the framing guide")
            .0;
        assert!(method.contains(".enrollment_store\n            .load_unmoved(user)?"));
        assert!(!method.contains(".load(user)?"));
        assert!(!method.contains("storage::load"));
    }

    #[test]
    fn add_scan_pre_camera_guards() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("addscan");
        // Unknown user.
        let err = s.engine.add_scan("irlume-test-ghost", "P1", 1).unwrap_err();
        assert!(err.to_string().contains("is not enrolled"), "{err}");
        let emitter_touched = std::cell::Cell::new(false);
        let err = s
            .engine
            .add_scan_with_ir_preflight("irlume-test-ghost", "P1", 1, |_| {
                emitter_touched.set(true);
                true
            })
            .unwrap_err();
        assert!(err.to_string().contains("is not enrolled"), "{err}");
        assert!(
            !emitter_touched.get(),
            "an unknown enrollment must be refused before emitter preflight"
        );
        // Known user, unknown profile.
        let mut e = Enrollment::new("irlume-test-add");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: vec![scan512(1, false, None)],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let primary_before = std::fs::read(dir.join("irlume-test-add.json")).unwrap();
        let err = s.engine.add_scan("irlume-test-add", "nope", 1).unwrap_err();
        assert!(err.to_string().contains("no face profile 'nope'"), "{err}");
        assert_eq!(
            std::fs::read(dir.join("irlume-test-add.json")).unwrap(),
            primary_before,
            "an unknown profile leaves the primary enrollment untouched"
        );
        // Full profile: refused before any capture.
        let mut e = Enrollment::new("irlume-test-full");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: (0..irlume_core::storage::MAX_SCANS_PER_PROFILE)
                .map(|i| scan512(i, false, None))
                .collect(),
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let err = s.engine.add_scan("irlume-test-full", "P1", 1).unwrap_err();
        assert!(err.to_string().contains("already has the max"), "{err}");
        // #288: the SAME profile, full of ANOTHER recognizer's scans, is not
        // full for the loaded one. Without per-space counting a profile that
        // had reached the limit under one model could never gain templates
        // for a second, which is the case this feature exists for. It reaches
        // the capture boundary instead of refusing.
        let mut e = Enrollment::new("irlume-test-otherfull");
        e.profiles.push(FaceProfile {
            name: "P1".into(),
            scans: (0..irlume_core::storage::MAX_SCANS_PER_PROFILE)
                .map(|i| FaceScan {
                    embed_space: Some("embed:another-model".into()),
                    ..scan512(i, false, None)
                })
                .collect(),
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        write_enrollment(&dir, &e);
        let err = s
            .engine
            .add_scan("irlume-test-otherfull", "P1", 1)
            .unwrap_err();
        assert!(
            err.to_string().contains("no camera found"),
            "a profile full of another recognizer's scans must still accept \
             this one's, got: {err}"
        );
        // Room in the profile: proceeds to the capture boundary.
        let err = s.engine.add_scan("irlume-test-add", "P1", 1).unwrap_err();
        assert!(err.to_string().contains("no camera found"), "{err}");
        teardown_sandbox(&dir);
    }

    #[test]
    fn rescue_detect_declines_faceless_frames_and_missing_models() {
        let _g = env_guard();
        let mut s = shared();
        let (w, h) = (64u32, 64u32);
        let flat = vec![127u8; (w * h * 3) as usize];
        let view = align::RgbView {
            data: &flat,
            width: w,
            height: h,
        };
        // Both rescue models loaded, but no face in the frame.
        assert!(s.engine.has_blaze_rescue() && s.engine.has_mesh());
        assert!(s.engine.rescue_detect(&view, "test").is_none());
        // With BlazeFace missing the cascade stage is simply absent.
        let blaze = s.engine.blaze.take();
        assert!(s.engine.rescue_detect(&view, "test").is_none());
        s.engine.blaze = blaze;
        // Same when only the mesh refiner is missing.
        let mesh = s.engine.mesh.take();
        assert!(s.engine.rescue_detect(&view, "test").is_none());
        s.engine.mesh = mesh;
    }

    #[test]
    fn selftests_and_position_sample_need_a_camera() {
        let _g = env_guard();
        let mut s = shared();
        let dir = state_sandbox("selftest");
        for msg in [
            s.engine.liveness_selftest().unwrap_err().to_string(),
            s.engine.alignment_selftest().unwrap_err().to_string(),
            s.engine.position_sample(None).unwrap_err().to_string(),
            // The user-scoped variant first consults that user's pitch neutral.
            s.engine
                .position_sample(Some("irlume-test-ghost"))
                .unwrap_err()
                .to_string(),
        ] {
            assert!(msg.contains("no camera found"), "{msg}");
        }
        teardown_sandbox(&dir);
    }

    /// The feeder nodes, or a panic (#361). An `#[ignore]`d test that returns
    /// early still prints `ok`, and the CI lane counts passes, so a self-skip
    /// is indistinguishable from a real run.
    fn loopback_pair() -> (String, String) {
        let var = |k: &str| {
            std::env::var(k).unwrap_or_else(|_| {
                panic!(
                    "{k} is unset. This test is #[ignore]d, so running it is a request for the \
                     v4l2loopback harness; it will not silently pass without one."
                )
            })
        };
        (var("IRLUME_TEST_RGB_DEVICE"), var("IRLUME_TEST_IR_DEVICE"))
    }

    struct AttemptStream<'a>(&'a std::cell::Cell<usize>);

    impl<'a> AttemptStream<'a> {
        fn open(active: &'a std::cell::Cell<usize>) -> Self {
            active.set(active.get() + 1);
            Self(active)
        }
    }

    impl Drop for AttemptStream<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[test]
    fn attempt_scope_releases_both_streams_before_an_idle_retry() {
        let active = std::cell::Cell::new(0);
        for attempt in 0..3 {
            let output = with_owned_pair(
                (AttemptStream::open(&active), AttemptStream::open(&active)),
                &(),
                |_, _| {
                    assert_eq!(active.get(), 2);
                    attempt
                },
            );
            assert_eq!(output, attempt);
            assert_eq!(
                active.get(),
                0,
                "matching and the next attempt must not retain streaming queues"
            );
        }
    }

    #[test]
    fn attempt_scope_releases_both_streams_on_assessment_error() {
        let active = std::cell::Cell::new(0);
        let result = with_owned_pair(
            (AttemptStream::open(&active), AttemptStream::open(&active)),
            &(),
            |_, _| Err::<(), _>("assessment refused"),
        );
        assert_eq!(result, Err("assessment refused"));
        assert_eq!(active.get(), 0);
    }

    #[test]
    fn attempt_scope_releases_both_streams_on_panic() {
        let active = std::cell::Cell::new(0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_owned_pair(
                (AttemptStream::open(&active), AttemptStream::open(&active)),
                &(),
                |_, _| panic!("assessment panicked"),
            );
        }));
        assert!(result.is_err());
        assert_eq!(active.get(), 0);
    }

    /// The attempt scope must release both actual stream owners before a
    /// consent watch can open them. The busy control proves a real queue was held.
    #[test]
    #[ignore = "needs v4l2loopback feeder nodes; set IRLUME_TEST_RGB_DEVICE/IRLUME_TEST_IR_DEVICE (CI does this)"]
    fn loopback_attempt_scope_hands_the_camera_back() {
        let (rgb, ir) = loopback_pair();
        let _g = env_guard();
        let operation = irlume_camera::lease::acquire_camera_operation(
            &[rgb.as_str(), ir.as_str()],
            irlume_camera::lease::CameraOperationKind::Capture,
            std::time::Duration::from_secs(2),
        )
        .expect("acquire one RGB+IR operation");
        let cam = operation.open_ir(&ir).expect("open the IR node");
        let rgb_cam = operation.open_rgb(&rgb).expect("open the RGB node");
        with_owned_pair(
            (
                rgb_cam.session().expect("hold RGB"),
                cam.session().expect("hold IR"),
            ),
            &(),
            |_, _| {
                assert!(
                    cam.session().is_err() && rgb_cam.session().is_err(),
                    "control: both live sessions must block a second stream"
                );
            },
        );

        // The observation: the original cameras accept fresh sessions after
        // the attempt scope drops both owners and their per-camera slots reset.
        let mut after = cam.session().expect("open IR session after release");
        let after_capture = after.capture_with_stats();
        assert!(
            after_capture.is_ok(),
            "after release the consent watch must be able to capture from its own \
             stream, got {:?}",
            after_capture.err()
        );
        drop(after);
        // The RGB half too: the original camera's session slot must reopen.
        let mut rgb_after = rgb_cam.session().expect("open RGB session after release");
        assert!(
            rgb_after.frame().is_ok(),
            "after release an RGB session must be able to capture a frame"
        );
    }

    /// Full `authenticate()` through the LIVE capture pipeline, against the
    /// v4l2loopback feeder nodes CI provides: opens both devices, runs the
    /// parallel RGB+IR capture, detection, and the deny mapping. The ffmpeg
    /// test pattern holds no face, so the outcome must be a clean denial,
    /// not an error, with a face-shaped reason. Env-gated like the camera
    /// crate's loopback tests.

    #[test]
    #[ignore = "needs v4l2loopback feeder nodes; set IRLUME_TEST_RGB_DEVICE/IRLUME_TEST_IR_DEVICE (CI does this)"]
    fn loopback_authenticate_denies_without_a_face() {
        let (rgb, ir) = loopback_pair();
        let _g = env_guard();
        ort_init();
        // Legacy one-shot: a single capture pass instead of a grace window,
        // so a no-face run finishes in one camera round.
        std::env::set_var("IRLUME_GRACE_MS", "0");
        let dir = state_sandbox("loopback-auth");
        write_enrollment(
            &dir,
            &Enrollment {
                user: "lbuser".into(),
                uid: None,
                loaded_for: None,
                require_eyes_open: false,
                camera_binding: None,
                ir_to_rgb_registration: None,
                closure_calibration: None,
                profiles: vec![FaceProfile {
                    ir_calib: None,
                    ir_calibs: Default::default(),
                    name: "Face Profile 1".into(),
                    scans: vec![scan512(1, false, None)],
                }],
            },
        );

        let mut e = Engine::load(
            &model_path("face_detection_yunet_2023mar.onnx"),
            &model_path("glintr100.onnx"),
        )
        .expect("engine load")
        .with_devices(&rgb, &ir);

        let out = e
            .authenticate("lbuser", None)
            .expect("a faceless frame is a denial, not a hardware error");
        assert!(!out.granted, "no face on the feed must never grant");
        assert!(!out.live);
        let reason = out.reason.to_lowercase();
        assert!(
            reason.contains("face"),
            "denial should name the missing face, got: {}",
            out.reason
        );

        std::env::remove_var("IRLUME_GRACE_MS");
        teardown_sandbox(&dir);
    }

    /// An enrolment asked to stop must yield at a capture boundary and leave
    /// nothing behind.
    ///
    /// Run against the loopback feeders, which hold no face, so the enrolment
    /// would otherwise spend its whole retry budget looking for one: that is
    /// precisely the long operation an arriving authentication must not wait
    /// for. The assertions that matter are the typed `Preempted` outcome and an
    /// enrollment store that is still empty afterwards, because a half-written
    /// profile would be worse than the delay this feature removes.
    #[test]
    #[ignore = "needs v4l2loopback feeder nodes; set IRLUME_TEST_RGB_DEVICE/IRLUME_TEST_IR_DEVICE (CI does this)"]
    fn loopback_enrolment_stops_when_asked_and_saves_nothing() {
        let (rgb, ir) = loopback_pair();
        let _g = env_guard();
        ort_init();
        let dir = state_sandbox("loopback-preempt");

        let mut e = Engine::load(
            &model_path("face_detection_yunet_2023mar.onnx"),
            &model_path("glintr100.onnx"),
        )
        .expect("engine load")
        .with_devices(&rgb, &ir);
        // Answer "keep going" once so the entry check passes and the camera is
        // opened, then "stop": that lands the yield on the boundary BETWEEN
        // captures, which is the case that has to work. A signal that is true
        // from the start would only prove the cheap entry check.
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&calls);
        e.set_stop_signal(std::sync::Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0
        }));

        let err = e
            .enroll_profile("preemptuser", None, 10)
            .expect_err("a stop request must not look like a successful enrolment");
        assert!(
            matches!(err, irlume_common::Error::Preempted(_)),
            "the caller has to tell a yield from a failure, got: {err}"
        );
        assert!(
            err.to_string().contains("retry"),
            "the message should tell the user what to do: {err}"
        );
        assert!(
            irlume_core::storage::load("preemptuser")
                .expect("store readable")
                .is_none(),
            "a stopped enrolment must persist nothing"
        );
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "the yield must come from the in-loop boundary, not only the entry check"
        );

        teardown_sandbox(&dir);
    }

    #[test]
    fn pending_enrollment_loader_is_drained_after_camera_owners_release() {
        use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
        use std::time::Duration;
        struct CameraOwner(Sender<&'static str>);
        impl Drop for CameraOwner {
            fn drop(&mut self) {
                let _ = self.0.send("camera released");
            }
        }
        let (loaded, loader) = channel::<EnrollmentLoad>();
        let (events, observed) = channel();
        let request = std::thread::spawn(move || {
            {
                let _pending = PendingEnrollmentLoad {
                    receiver: Some(loader),
                };
                // Same ownership order as authentication setup. This models
                // resource lifetime only; no camera or TPM is opened.
                let _camera = CameraOwner(events.clone());
            }
            events.send("request returned").unwrap();
        });
        assert_eq!(
            observed.recv_timeout(Duration::from_secs(5)).unwrap(),
            "camera released"
        );
        let early_return = observed.recv_timeout(Duration::from_millis(100));
        // Unblock and join even when the assertion will fail: no fixture helper
        // may escape this test on a regression.
        let delivered = loaded.send(Ok(None));
        request.join().unwrap();
        assert!(
            matches!(early_return, Err(RecvTimeoutError::Timeout)),
            "request returned while its loader still owned work: {early_return:?}"
        );
        assert!(delivered.is_ok(), "request abandoned its enrollment helper");
        assert_eq!(
            observed.recv_timeout(Duration::from_secs(5)).unwrap(),
            "request returned"
        );
    }

    #[test]
    fn deferred_loader_resolution_fails_closed_on_every_arm() {
        // Every way the deferred enrollment load can end, through a real
        // channel; the join in authenticate_for_with_diagnostics is exactly
        // this mapping, so its fail-closed contract is pinned here without
        // camera hardware.
        // A finished load passes through, even at zero remaining deadline.
        let (tx, rx) = std::sync::mpsc::channel::<EnrollmentLoad>();
        tx.send(Ok(Some((Enrollment::new("u"), None)))).unwrap();
        drop(tx);
        assert!(resolve_loader(rx.recv_timeout(std::time::Duration::ZERO)).is_ok());

        // A store that vanished between the pre-check and the read is the
        // not-enrolled deny, not an error.
        let (tx, rx) = std::sync::mpsc::channel::<EnrollmentLoad>();
        tx.send(Ok(None)).unwrap();
        drop(tx);
        assert!(matches!(
            resolve_loader(rx.recv_timeout(std::time::Duration::ZERO)),
            Err(LoaderExit::NotEnrolled)
        ));

        // A load error is the fallback, propagated verbatim.
        let (tx, rx) = std::sync::mpsc::channel::<EnrollmentLoad>();
        tx.send(Err(irlume_common::Error::Io("unreadable".into())))
            .unwrap();
        drop(tx);
        // A load error is an unreadable enrollment (ADR-0030 §5), with
        // the storage error's own text kept.
        match resolve_loader(rx.recv_timeout(std::time::Duration::ZERO)) {
            Err(LoaderExit::Fallback(irlume_common::Error::Enrollment(text))) => {
                assert!(text.starts_with("io:"), "{text}");
            }
            other => panic!("a load error must fail closed as a setup failure: {other:?}"),
        }

        // A load that outlives the authentication deadline fails closed.
        let (tx, rx) = std::sync::mpsc::channel::<EnrollmentLoad>();
        let resolved = resolve_loader(rx.recv_timeout(std::time::Duration::from_millis(1)));
        match resolved {
            Err(LoaderExit::Fallback(irlume_common::Error::DeadlineExpired)) => {}
            other => panic!("deadline expiry must fail closed to the password: {other:?}"),
        }
        drop(tx);

        // A sender dropped without a result (the loader panicked) fails
        // closed with its own reason, distinct from the deadline.
        let (tx, rx) = std::sync::mpsc::channel::<EnrollmentLoad>();
        drop(tx);
        match resolve_loader(rx.recv_timeout(std::time::Duration::from_secs(1))) {
            Err(LoaderExit::Fallback(irlume_common::Error::Protocol(msg))) => {
                assert!(msg.contains("loader failed"), "{msg}");
            }
            other => panic!("a panicked loader must fail closed: {other:?}"),
        }
    }
    #[test]
    fn assess_prepared_announces_the_capture_schedule_it_runs() {
        // The identify one-shot path selects a capture mode without the
        // diagnostics sink, so its trace carried rgb_capture/ir_capture
        // stages with no capture_schedule_selected marker - and the
        // schedule-aware sequential envelope read 0 for a sequential pair
        // (found on the #856 BRIO acceptance trace). Every other capture
        // route announces its selection through emit_capture_context.
        let src = include_str!("lib.rs");
        let body = src
            .split("fn assess_prepared(")
            .nth(1)
            .unwrap()
            .split("\n    fn ")
            .next()
            .unwrap();
        assert!(
            body.contains("emit_capture_context("),
            "assess_prepared must announce its capture-mode selection"
        );
    }

    #[test]
    fn failed_capture_retries_report_their_timing() {
        // A failed single-side hard retry must still emit its stage timing:
        // the operation completes through other paths, and a missing record
        // misattributes the retry's wall time to residual gaps in the
        // offline envelope (#1147 review round 7). Both the RGB retry's
        // error arm and the IR capture helper report before returning.
        let src = include_str!("lib.rs");
        let retry = src
            .split("rgb_hard_retried = true;")
            .nth(1)
            .unwrap()
            .split("rgb_hard_retried,")
            .next()
            .unwrap();
        let before_return = retry.split("return Err(error.into());").next().unwrap();
        assert!(
            before_return.contains("emit_trace_stage_ms"),
            "the RGB retry must emit its timing before its error return"
        );
        let helper = src
            .split("let timed_ir_capture =")
            .nth(1)
            .unwrap()
            .split("};")
            .next()
            .unwrap();
        assert!(
            !helper.contains("is_ok"),
            "the IR capture helper must report whether or not it succeeded"
        );
        assert!(
            helper.contains("emit_trace_stage_ms"),
            "the IR capture helper must emit its stage timing"
        );
    }

    #[test]
    fn deadline_crossing_captures_report_before_the_deadline_check() {
        // A capture that crossed the authentication deadline still spent
        // its wall time and its stage has ended, so the timing is emitted
        // BEFORE check_request_active: the operation can complete later
        // with OperationFinished, and a missing record would leave the
        // offline envelope silently omitting the capture (#1147 review
        // round 8). Mutually verified: mutating the emission order out
        // fails this pin.
        let src = include_str!("lib.rs");
        // RGB reports between its own capture and the IR join; IR reports
        // between the join (its endpoint) and the deadline check. Both
        // precede check_request_active, and neither waits for the other
        // side's endpoint.
        let scope_region = src
            .split("let ir_thread = s.spawn(move || {")
            .nth(1)
            .unwrap()
            .split("std::thread::scope")
            .next()
            .unwrap()
            .split("check_request_active")
            .next()
            .unwrap();
        // The IR closure's body contains an inner closure whose "});"
        // comes first; the outer closure ends at the tuple return, so
        // anchor past the inner call.
        let ir_closure = scope_region
            .split("run_camera_operation(operation, || {")
            .nth(1)
            .unwrap()
            .split("});")
            .nth(1)
            .unwrap();
        let after_closure = scope_region.split("(captured, elapsed)").nth(1).unwrap();
        assert!(
            ir_closure.contains("emit_trace_stage_ms"),
            "IR must report inside its capture thread, at its own endpoint"
        );
        assert!(
            !after_closure
                .split("check_request_active")
                .next()
                .unwrap()
                .contains("TraceStage::IrCapture"),
            "no IR emission may wait for the join, which returns at the later side's endpoint"
        );
        let rgb_between = after_closure
            .split("let (ir, ir_ms) = ir_thread.join()")
            .next()
            .unwrap();
        assert!(
            rgb_between.contains("emit_trace_stage_ms"),
            "RGB must report at its own endpoint, before the IR join"
        );
    }

    #[test]
    fn every_capture_branch_emits_both_sides() {
        // The capture-path dispatch has three branches - held sessions,
        // ordinary sequential, and concurrent - and each side of each
        // branch reports its own StageTiming at its own endpoint, on
        // success or failure (#1147 review round 11: the held branch and
        // the sequential IR side once emitted nothing at all).
        let src = include_str!("lib.rs");
        let dispatch = src
            .split("if let Some((rgb_s, ir_s)) = held")
            .nth(1)
            .unwrap()
            .split("check_request_active")
            .next()
            .unwrap();
        let held_arm = dispatch.split("} else if sequential {").next().unwrap();
        assert_eq!(
            held_arm.matches("emit_trace_stage_ms").count(),
            2,
            "the held branch reports RGB and IR at their endpoints"
        );
        let sequential_arm = dispatch
            .split("} else if sequential {")
            .nth(1)
            .unwrap()
            .split("std::thread::scope")
            .next()
            .unwrap();
        assert!(
            !sequential_arm.contains("if rgb.is_ok()"),
            "the sequential RGB report is not success-gated"
        );
        assert_eq!(
            sequential_arm.matches("emit_trace_stage_ms").count(),
            2,
            "the sequential branch reports RGB and IR at their endpoints"
        );
        let concurrent_arm = dispatch.split("std::thread::scope").nth(1).unwrap();
        assert_eq!(
            concurrent_arm.matches("emit_trace_stage_ms").count(),
            2,
            "the concurrent branch reports RGB and IR at their endpoints"
        );
    }

    #[test]
    fn diagnostics_capture_control_triggers_on_both_request_cancelled_and_stop_requested_and_keeps_progress_heartbeat(
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        assert_eq!(
            diagnostics_budget(false),
            std::time::Duration::from_secs(90)
        );
        assert_eq!(
            diagnostics_budget(true),
            std::time::Duration::from_secs(240)
        );

        let req_flag = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let heartbeats = Arc::new(AtomicUsize::new(0));

        let req_sig: Arc<dyn Fn() -> bool + Send + Sync> = {
            let f = Arc::clone(&req_flag);
            Arc::new(move || f.load(Ordering::Acquire))
        };
        let stop_sig: Arc<dyn Fn() -> bool + Send + Sync> = {
            let f = Arc::clone(&stop_flag);
            let hb = Arc::clone(&heartbeats);
            Arc::new(move || {
                hb.fetch_add(1, Ordering::AcqRel);
                f.load(Ordering::Acquire)
            })
        };

        let progress: irlume_camera::Progress = {
            let stop = Arc::clone(&stop_sig);
            Arc::new(move || {
                let _ = stop();
            })
        };
        let control =
            build_diagnostics_capture_control(progress, Some(req_sig), Some(stop_sig), false);
        assert!(control.check().is_ok());
        assert!(
            heartbeats.load(Ordering::Acquire) >= 1,
            "combined check exercises stop_requested"
        );

        // Request cancellation alone triggers Preempted.
        req_flag.store(true, Ordering::Release);
        assert!(matches!(
            control.check(),
            Err(irlume_common::Error::Preempted(_))
        ));

        // Reset request_cancelled; stop_requested alone also triggers Preempted.
        req_flag.store(false, Ordering::Release);
        stop_flag.store(true, Ordering::Release);
        assert!(matches!(
            control.check(),
            Err(irlume_common::Error::Preempted(_))
        ));
    }

    #[test]
    fn enrollment_registration_fits_preserves_on_multi_profile_and_clears_on_fresh_replace() {
        let _g = env_guard();
        let mut s = shared();

        let make_pairs = |cx: f32, cy: f32, scale: f32, rot_deg: f32, tx: f32, ty: f32| {
            let rot = rot_deg.to_radians();
            let (a, b) = (scale * rot.cos(), scale * rot.sin());
            let ir_pts = [
                (cx - 0.08, cy - 0.06),
                (cx + 0.08, cy - 0.06),
                (cx, cy),
                (cx - 0.06, cy + 0.08),
                (cx + 0.06, cy + 0.08),
            ];
            let mut rgb_pts = [(0.0f32, 0.0f32); 5];
            for (i, &(x, y)) in ir_pts.iter().enumerate() {
                rgb_pts[i] = (a * x - b * y + tx, b * x + a * y + ty);
            }
            let ir_bbox = [cx - 0.12, cy - 0.12, cx + 0.12, cy + 0.12];
            let corners = [
                (ir_bbox[0], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[3]),
                (ir_bbox[0], ir_bbox[3]),
            ];
            let (mut x1, mut y1, mut x2, mut y2) = (
                f32::INFINITY,
                f32::INFINITY,
                f32::NEG_INFINITY,
                f32::NEG_INFINITY,
            );
            for (x, y) in corners {
                let (rx, ry) = (a * x - b * y + tx, b * x + a * y + ty);
                x1 = x1.min(rx);
                y1 = y1.min(ry);
                x2 = x2.max(rx);
                y2 = y2.max(ry);
            }
            PairedNormLandmarks {
                ir_landmarks: ir_pts,
                rgb_landmarks: rgb_pts,
                bboxes: Some((ir_bbox, [x1, y1, x2, y2])),
            }
        };

        let distinct_face = |slot: usize| -> Vec<f32> {
            let mut v = vec![0.0f32; 512];
            v[slot] = 1.0;
            v
        };

        let cam_a = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:reg-test-rgb".into()),
            ir: Some("usb:reg-test-ir".into()),
        };
        s.engine.with_test_binding(cam_a, |engine| {
            // 1. Fresh enrollment with 3 paired scans fits and persists registration.
            let mut idx = 0usize;
            let centers = [(0.35f32, 0.40f32), (0.50, 0.45), (0.60, 0.55)];
            let (enr1, _) = engine
                .capture_enrollment(
                    Enrollment::new("reg-user"),
                    Some("Profile 1".into()),
                    3,
                    |_, count, _, _| {
                        Ok((0..count)
                            .map(|_| {
                                let (cx, cy) = centers[idx % centers.len()];
                                idx += 1;
                                CapturedScan {
                                    rgb: distinct_face(0),
                                    ir: Some(distinct_face(10)),
                                    center_edge_ratio: 1.4,
                                    brightness: 100.0,
                                    pitch: 0.45,
                                    ambient_share: None,
                                    yaw: None,
                                    rgb_brightness: None,
                                    paired_landmarks: Some(make_pairs(
                                        cx, cy, 1.08, 4.0, 0.05, -0.02,
                                    )),
                                    capture_binding: None,
                                }
                            })
                            .collect())
                    },
                )
                .expect("fresh enroll succeeds");
            let reg1 = enr1
                .ir_to_rgb_registration
                .clone()
                .expect("fresh paired enrollment must fit registration");
            assert!(reg1.is_valid());
            assert_eq!(reg1.point_pairs, 15);
            assert!(reg1.rms_error < 1e-4);

            // 2. Adding Profile 2 (replace == false, !profiles.is_empty()) with < 2 paired
            //    scans (RGB-only) preserves Profile 1's valid registration untouched.
            let (enr2, _) = engine
                .capture_enrollment(
                    enr1.clone(),
                    Some("Profile 2".into()),
                    2,
                    |_, count, _, _| {
                        Ok((0..count)
                            .map(|_| CapturedScan {
                                rgb: distinct_face(1),
                                ir: None,
                                center_edge_ratio: 0.0,
                                brightness: 0.0,
                                pitch: 0.45,
                                ambient_share: None,
                                yaw: None,
                                rgb_brightness: None,
                                paired_landmarks: None,
                                capture_binding: None,
                            })
                            .collect())
                    },
                )
                .expect("second profile succeeds");
            assert_eq!(enr2.profiles.len(), 2);
            assert_eq!(
                enr2.ir_to_rgb_registration,
                Some(reg1.clone()),
                "multi-profile add without fittable paired scans must preserve existing registration"
            );

            // 3. Merging a single RGB-only scan into Profile 1 preserves existing registration.
            let (enr_merged, outcome) = engine
                .capture_enrollment(enr2.clone(), None, 1, |_, count, _, _| {
                    Ok((0..count)
                        .map(|_| CapturedScan {
                            rgb: distinct_face(0),
                            ir: None,
                            center_edge_ratio: 0.0,
                            brightness: 0.0,
                            pitch: 0.45,
                            ambient_share: None,
                            yaw: None,
                            rgb_brightness: None,
                            paired_landmarks: None,
                            capture_binding: None,
                        })
                        .collect())
                })
                .expect("merge succeeds");
            assert!(matches!(outcome, EnrollOutcome::Merged { .. }));
            assert_eq!(enr_merged.ir_to_rgb_registration, Some(reg1.clone()));

            // 4. Adding Profile 3 with 3 new paired scans on the same camera updates registration.
            let mut idx3 = 0usize;
            let (enr3, _) = engine
                .capture_enrollment(enr2, Some("Profile 3".into()), 3, |_, count, _, _| {
                    Ok((0..count)
                        .map(|_| {
                            let (cx, cy) = centers[idx3 % centers.len()];
                            idx3 += 1;
                            CapturedScan {
                                rgb: distinct_face(2),
                                ir: Some(distinct_face(12)),
                                center_edge_ratio: 1.4,
                                brightness: 100.0,
                                pitch: 0.45,
                                ambient_share: None,
                                yaw: None,
                                rgb_brightness: None,
                                paired_landmarks: Some(make_pairs(cx, cy, 0.96, -3.0, -0.04, 0.03)),
                                capture_binding: None,
                            }
                        })
                        .collect())
                })
                .expect("third profile succeeds");
            assert_eq!(enr3.profiles.len(), 3);
            let reg3 = enr3
                .ir_to_rgb_registration
                .expect("new paired scans must update registration");
            assert!(reg3.is_valid());
            assert_ne!(reg3, reg1);

            // 5. Fresh replace enrollment (empty profiles) with RGB-only scans clears registration.
            let mut stale_empty = Enrollment::new("reg-user");
            stale_empty.ir_to_rgb_registration = Some(reg1);
            let (enr_fresh_rgb, _) = engine
                .capture_enrollment(stale_empty, Some("RGB Only".into()), 2, |_, count, _, _| {
                    Ok((0..count)
                        .map(|_| CapturedScan {
                            rgb: distinct_face(0),
                            ir: None,
                            center_edge_ratio: 0.0,
                            brightness: 0.0,
                            pitch: 0.45,
                            ambient_share: None,
                            yaw: None,
                            rgb_brightness: None,
                            paired_landmarks: None,
                            capture_binding: None,
                        })
                        .collect())
                })
                .expect("fresh RGB-only enroll succeeds");
            assert!(
                enr_fresh_rgb.ir_to_rgb_registration.is_none(),
                "fresh full enrollment without paired scans must clear registration"
            );
        });
    }

    #[test]
    fn calibrated_geometry_helper_normalizes_valid_registration_and_skips_invalid() {
        let valid_reg = irlume_core::calib::IrToRgbRegistration {
            matrix: [1.05, 0.0, 0.04, 0.0, 1.05, -0.02],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let invalid_reg = irlume_core::calib::IrToRgbRegistration {
            matrix: [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let rgb = Detection {
            bbox: [160.0, 120.0, 480.0, 360.0],
            score: 0.95,
            landmarks: [(0.0, 0.0); 5],
        };
        let ir = Detection {
            bbox: [85.0, 85.0, 255.0, 255.0],
            score: 0.92,
            landmarks: [(0.0, 0.0); 5],
        };

        let geom = calibrated_geometry_for_pair(
            Some(&valid_reg),
            Some(&rgb),
            (640, 480),
            Some(&ir),
            (340, 340),
        )
        .expect("valid calibrated geometry");
        assert_eq!(geom.rgb_bbox, [0.25, 0.25, 0.75, 0.75]);
        assert_eq!(geom.ir_bbox, [0.25, 0.25, 0.75, 0.75]);
        assert_eq!(geom.ir_to_rgb_affine, valid_reg.matrix);

        assert!(
            calibrated_geometry_for_pair(None, Some(&rgb), (640, 480), Some(&ir), (340, 340),)
                .is_none()
        );
        assert!(calibrated_geometry_for_pair(
            Some(&invalid_reg),
            Some(&rgb),
            (640, 480),
            Some(&ir),
            (340, 340),
        )
        .is_none());
        assert!(calibrated_geometry_for_pair(
            Some(&valid_reg),
            Some(&rgb),
            (0, 480),
            Some(&ir),
            (340, 340),
        )
        .is_none());
    }

    #[test]
    fn motion_compensated_ambient_subtract_auth_guards_and_raw_lit_preservation() {
        let (w, h) = (96u32, 96u32);
        let amb_lm: irlume_vision::Landmarks5 = [
            (36.0, 36.0),
            (60.0, 36.0),
            (48.0, 48.0),
            (40.0, 62.0),
            (56.0, 62.0),
        ];
        let rot = 4.0f32.to_radians();
        let mut lit_lm = [(0.0f32, 0.0f32); 5];
        for (i, &(x, y)) in amb_lm.iter().enumerate() {
            let (rx, ry) = (x - 48.0, y - 48.0);
            lit_lm[i] = (
                48.0 + rx * rot.cos() - ry * rot.sin() + 3.0,
                48.0 + rx * rot.sin() + ry * rot.cos() - 2.0,
            );
        }
        let lit_face = Detection {
            bbox: [24.0, 24.0, 72.0, 72.0],
            score: 0.95,
            landmarks: lit_lm,
        };
        let amb_face = Detection {
            bbox: [24.0, 24.0, 72.0, 72.0],
            score: 0.90,
            landmarks: amb_lm,
        };

        let mut ambient = vec![0u8; (w * h) as usize];
        for y in 0..h {
            for x in 0..w {
                let v = ((x as f32 * 0.20).sin() * 35.0 + (y as f32 * 0.15).cos() * 35.0 + 90.0)
                    .clamp(20.0, 160.0);
                ambient[(y * w + x) as usize] = v.round() as u8;
            }
        }
        let inv = align::estimate_similarity(&amb_lm, &lit_lm)
            .unwrap()
            .invert()
            .unwrap();
        let warped_amb = align::warp_grey_affine(&ambient, w, h, &inv).unwrap();
        let mut raw_lit = warped_amb;
        for y in 24..72 {
            for x in 24..72 {
                let idx = (y * w + x) as usize;
                raw_lit[idx] = raw_lit[idx].saturating_add(90);
            }
        }

        let make_stats =
            |observed: bool, lit_mean: f32, amb_mean: f32, partner: Option<Vec<u8>>| {
                irlume_camera::IrCaptureStats {
                    lit_mean,
                    ambient_mean: amb_mean,
                    ambient_observed: observed,
                    burst_frames: 10,
                    camera_classified_frames: if observed { 10 } else { 0 },
                    camera_lit_frames: if observed { 5 } else { 0 },
                    white_level: Some(255),
                    lit_saturated_frac: None,
                    ambient_saturated_frac: None,
                    persistent_saturated_frac: None,
                    saturation_frame: None,
                    ambient_partner_frame: partner,
                    capture_stats: None,
                    illumination_metadata_inverted: false,
                    raw_frame_snapshot: None,
                }
            };

        // 1. Unset flag (enabled = false): skips with zero detector calls.
        let mut ir_data = raw_lit.clone();
        let mut stats = make_stats(true, 130.0, 80.0, Some(ambient.clone()));
        let mut det_calls = 0usize;
        let applied = maybe_apply_motion_compensated_ambient_subtract(
            false,
            &mut ir_data,
            w,
            h,
            &mut stats,
            Some(&lit_face),
            |_| {
                det_calls += 1;
                Ok(Some(amb_face.clone()))
            },
        )
        .unwrap();
        assert!(!applied);
        assert_eq!(det_calls, 0);
        assert_eq!(ir_data, raw_lit);
        assert!(stats.saturation_frame.is_none());

        // 2. Indoor (partner mean < LOW_AMBIENT_SKIP), steady emitter (!observed), and
        //    weak strobe (lit_mean - partner_mean <= STROBE_MIN_GAP) skip without calling detector.
        let indoor_ambient = vec![4u8; (w * h) as usize];
        let weak_strobe_ambient = raw_lit
            .iter()
            .map(|&p| p.saturating_sub(8))
            .collect::<Vec<u8>>();
        for (observed, partner_frame) in [
            (true, indoor_ambient),      // indoor: exact partner mean 4.0 < 5.0
            (false, ambient.clone()),    // steady emitter: !ambient_observed
            (true, weak_strobe_ambient), // weak strobe: exact gap <= 8.0
        ] {
            let mut ir_data = raw_lit.clone();
            let mut stats = make_stats(observed, 130.0, 80.0, Some(partner_frame));
            let applied = maybe_apply_motion_compensated_ambient_subtract(
                true,
                &mut ir_data,
                w,
                h,
                &mut stats,
                Some(&lit_face),
                |_| {
                    det_calls += 1;
                    Ok(Some(amb_face.clone()))
                },
            )
            .unwrap();
            assert!(!applied);
            assert_eq!(det_calls, 0);
            assert_eq!(ir_data, raw_lit);
        }

        // 3. Enabled with valid D1 ambient partner: replaces ir_data and preserves raw lit in saturation_frame.
        let mut ir_data = raw_lit.clone();
        let mut stats = make_stats(true, 130.0, 80.0, Some(ambient.clone()));
        let applied = maybe_apply_motion_compensated_ambient_subtract(
            true,
            &mut ir_data,
            w,
            h,
            &mut stats,
            Some(&lit_face),
            |_| {
                det_calls += 1;
                Ok(Some(amb_face.clone()))
            },
        )
        .unwrap();
        assert!(applied);
        assert_eq!(det_calls, 1);
        assert_eq!(
            stats.saturation_frame.as_deref(),
            Some(raw_lit.as_slice()),
            "saturation_frame must preserve unmodified raw lit pixels"
        );
        assert_ne!(ir_data, raw_lit);

        // 4. When camera already set saturation_frame = Some(raw_lit) and replaced ir_data,
        //    auth subtracts from raw_lit (no double subtraction) and yields the exact same frame.
        let mut ir_pre = vec![5u8; (w * h) as usize];
        let mut stats_pre = make_stats(true, 130.0, 80.0, Some(ambient.clone()));
        stats_pre.saturation_frame = Some(raw_lit.clone());
        let applied_pre = maybe_apply_motion_compensated_ambient_subtract(
            true,
            &mut ir_pre,
            w,
            h,
            &mut stats_pre,
            Some(&lit_face),
            |_| Ok(Some(amb_face.clone())),
        )
        .unwrap();
        assert!(applied_pre);
        assert_eq!(ir_pre, ir_data);
        assert_eq!(
            stats_pre.saturation_frame.as_deref(),
            Some(raw_lit.as_slice())
        );

        // 5. Ambient detector finds no face -> keeps ir_data unchanged.
        let mut ir_nodet = raw_lit.clone();
        let mut stats_nodet = make_stats(true, 130.0, 80.0, Some(ambient.clone()));
        let applied_nodet = maybe_apply_motion_compensated_ambient_subtract(
            true,
            &mut ir_nodet,
            w,
            h,
            &mut stats_nodet,
            Some(&lit_face),
            |_| Ok(None),
        )
        .unwrap();
        assert!(!applied_nodet);
        assert_eq!(ir_nodet, raw_lit);

        // 6. Burst-wide dark_min diverges from exact adjacent ambient_partner_frame:
        //    6a) Burst dark_min says 20.0 (huge gap), but actual partner frame is within
        //        <= STROBE_MIN_GAP of raw_lit -> MUST skip without calling detector.
        let near_lit_ambient = raw_lit
            .iter()
            .map(|&p| p.saturating_sub(4))
            .collect::<Vec<u8>>();
        let mut ir_weak_partner = raw_lit.clone();
        let mut stats_weak_partner = make_stats(true, 130.0, 20.0, Some(near_lit_ambient));
        let mut partner_det_calls = 0usize;
        let applied_weak = maybe_apply_motion_compensated_ambient_subtract(
            true,
            &mut ir_weak_partner,
            w,
            h,
            &mut stats_weak_partner,
            Some(&lit_face),
            |_| {
                partner_det_calls += 1;
                Ok(Some(amb_face.clone()))
            },
        )
        .unwrap();
        assert!(
            !applied_weak,
            "partner frame within STROBE_MIN_GAP must skip even when burst dark_min is low"
        );
        assert_eq!(partner_det_calls, 0);
        assert_eq!(ir_weak_partner, raw_lit);

        //    6b) Burst dark_min says 2.0 (< LOW_AMBIENT_SKIP), but actual partner frame
        //        has mean ~90 and raw_lit has mean ~112 (gap > STROBE_MIN_GAP) -> MUST apply.
        let mut ir_diverge_apply = raw_lit.clone();
        let mut stats_diverge_apply = make_stats(true, 8.0, 2.0, Some(ambient));
        let applied_diverge = maybe_apply_motion_compensated_ambient_subtract(
            true,
            &mut ir_diverge_apply,
            w,
            h,
            &mut stats_diverge_apply,
            Some(&lit_face),
            |_| {
                partner_det_calls += 1;
                Ok(Some(amb_face.clone()))
            },
        )
        .unwrap();
        assert!(
            applied_diverge,
            "partner frame above LOW_AMBIENT_SKIP and STROBE_MIN_GAP must apply even when burst dark_min is lower"
        );
        assert_eq!(partner_det_calls, 1);
        assert_eq!(
            stats_diverge_apply.saturation_frame.as_deref(),
            Some(raw_lit.as_slice())
        );
    }

    #[test]
    fn merge_into_legacy_unbound_enrollment_backfills_camera_binding_with_registration() {
        let _g = env_guard();
        let mut s = shared();

        let make_pairs = |cx: f32, cy: f32, scale: f32, rot_deg: f32, tx: f32, ty: f32| {
            let rot = rot_deg.to_radians();
            let (a, b) = (scale * rot.cos(), scale * rot.sin());
            let ir_pts = [
                (cx - 0.08, cy - 0.06),
                (cx + 0.08, cy - 0.06),
                (cx, cy),
                (cx - 0.06, cy + 0.08),
                (cx + 0.06, cy + 0.08),
            ];
            let mut rgb_pts = [(0.0f32, 0.0f32); 5];
            for (i, &(x, y)) in ir_pts.iter().enumerate() {
                rgb_pts[i] = (a * x - b * y + tx, b * x + a * y + ty);
            }
            let ir_bbox = [cx - 0.12, cy - 0.12, cx + 0.12, cy + 0.12];
            let corners = [
                (ir_bbox[0], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[3]),
                (ir_bbox[0], ir_bbox[3]),
            ];
            let (mut x1, mut y1, mut x2, mut y2) = (
                f32::INFINITY,
                f32::INFINITY,
                f32::NEG_INFINITY,
                f32::NEG_INFINITY,
            );
            for (x, y) in corners {
                let (rx, ry) = (a * x - b * y + tx, b * x + a * y + ty);
                x1 = x1.min(rx);
                y1 = y1.min(ry);
                x2 = x2.max(rx);
                y2 = y2.max(ry);
            }
            PairedNormLandmarks {
                ir_landmarks: ir_pts,
                rgb_landmarks: rgb_pts,
                bboxes: Some((ir_bbox, [x1, y1, x2, y2])),
            }
        };
        let mut face0 = vec![0.0f32; 512];
        face0[0] = 1.0;
        let mut legacy = Enrollment::new("legacy-merge-user");
        legacy.camera_binding = None;
        legacy.profiles.push(FaceProfile {
            name: "Profile 1".into(),
            scans: vec![FaceScan {
                name: "Scan 1".into(),
                rgb: face0.clone(),
                ir: None,
                ir_space: None,
                embed_space: Some(s.engine.embed_space.clone()),
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.45,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
            }],
            ir_calib: None,
            ir_calibs: Default::default(),
        });

        let cam_a = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:cam-a-rgb".into()),
            ir: Some("usb:cam-a-ir".into()),
        };
        let centers = [(0.35f32, 0.40f32), (0.50, 0.45), (0.60, 0.55)];
        let mut idx = 0usize;
        let (merged, outcome) = s.engine.with_test_binding(cam_a.clone(), |engine| {
            engine
                .capture_enrollment(legacy.clone(), None, 3, |_, count, _, _| {
                    Ok((0..count)
                        .map(|_| {
                            let (cx, cy) = centers[idx % centers.len()];
                            idx += 1;
                            CapturedScan {
                                rgb: face0.clone(),
                                ir: Some(face0.clone()),
                                center_edge_ratio: 1.4,
                                brightness: 100.0,
                                pitch: 0.45,
                                ambient_share: None,
                                yaw: None,
                                rgb_brightness: None,
                                paired_landmarks: Some(make_pairs(cx, cy, 1.06, 3.0, 0.04, -0.02)),
                                capture_binding: None,
                            }
                        })
                        .collect())
                })
                .expect("legacy merge succeeds")
        });
        assert!(matches!(outcome, EnrollOutcome::Merged { .. }));
        assert_eq!(
            merged.camera_binding,
            Some(cam_a),
            "merging into an unbound legacy enrollment must backfill camera_binding"
        );
        assert!(
            merged.ir_to_rgb_registration.is_some(),
            "merging with a complete live binding must persist fitted registration"
        );

        // Merging with an incomplete live binding must NOT persist an unbound registration.
        let incomplete = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:cam-a-rgb".into()),
            ir: None,
        };
        let mut idx2 = 0usize;
        let (merged_partial, outcome_partial) =
            s.engine.with_test_binding(incomplete.clone(), |engine| {
                engine
                    .capture_enrollment(legacy, None, 3, |_, count, _, _| {
                        Ok((0..count)
                            .map(|_| {
                                let (cx, cy) = centers[idx2 % centers.len()];
                                idx2 += 1;
                                CapturedScan {
                                    rgb: face0.clone(),
                                    ir: Some(face0.clone()),
                                    center_edge_ratio: 1.4,
                                    brightness: 100.0,
                                    pitch: 0.45,
                                    ambient_share: None,
                                    yaw: None,
                                    rgb_brightness: None,
                                    paired_landmarks: Some(make_pairs(
                                        cx, cy, 1.06, 3.0, 0.04, -0.02,
                                    )),
                                    capture_binding: None,
                                }
                            })
                            .collect())
                    })
                    .expect("legacy partial merge succeeds")
            });
        assert!(matches!(outcome_partial, EnrollOutcome::Merged { .. }));
        assert!(
            merged_partial.ir_to_rgb_registration.is_none(),
            "incomplete live binding must never persist an ir_to_rgb_registration"
        );
    }

    #[test]
    fn cross_camera_enroll_and_add_scan_never_overwrite_bound_registration() {
        let _g = env_guard();
        let mut s = shared();

        let make_pairs = |cx: f32, cy: f32, scale: f32, rot_deg: f32, tx: f32, ty: f32| {
            let rot = rot_deg.to_radians();
            let (a, b) = (scale * rot.cos(), scale * rot.sin());
            let ir_pts = [
                (cx - 0.08, cy - 0.06),
                (cx + 0.08, cy - 0.06),
                (cx, cy),
                (cx - 0.06, cy + 0.08),
                (cx + 0.06, cy + 0.08),
            ];
            let mut rgb_pts = [(0.0f32, 0.0f32); 5];
            for (i, &(x, y)) in ir_pts.iter().enumerate() {
                rgb_pts[i] = (a * x - b * y + tx, b * x + a * y + ty);
            }
            let ir_bbox = [cx - 0.12, cy - 0.12, cx + 0.12, cy + 0.12];
            let corners = [
                (ir_bbox[0], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[1]),
                (ir_bbox[2], ir_bbox[3]),
                (ir_bbox[0], ir_bbox[3]),
            ];
            let (mut x1, mut y1, mut x2, mut y2) = (
                f32::INFINITY,
                f32::INFINITY,
                f32::NEG_INFINITY,
                f32::NEG_INFINITY,
            );
            for (x, y) in corners {
                let (rx, ry) = (a * x - b * y + tx, b * x + a * y + ty);
                x1 = x1.min(rx);
                y1 = y1.min(ry);
                x2 = x2.max(rx);
                y2 = y2.max(ry);
            }
            PairedNormLandmarks {
                ir_landmarks: ir_pts,
                rgb_landmarks: rgb_pts,
                bboxes: Some((ir_bbox, [x1, y1, x2, y2])),
            }
        };
        let distinct_face = |slot: usize| -> Vec<f32> {
            let mut v = vec![0.0f32; 512];
            v[slot] = 1.0;
            v
        };
        let cam_a = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:cam-a-rgb".into()),
            ir: Some("usb:cam-a-ir".into()),
        };
        let cam_b = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:cam-b-rgb".into()),
            ir: Some("usb:cam-b-ir".into()),
        };
        let partial_a = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:cam-a-rgb".into()),
            ir: None,
        };
        let centers = [(0.35f32, 0.40f32), (0.50, 0.45), (0.60, 0.55)];
        let make_scans =
            |slot: usize, scale: f32, rot: f32, tx: f32, ty: f32| -> Vec<CapturedScan> {
                centers
                    .iter()
                    .map(|&(cx, cy)| CapturedScan {
                        rgb: distinct_face(slot),
                        ir: Some(distinct_face(slot + 10)),
                        center_edge_ratio: 1.4,
                        brightness: 100.0,
                        pitch: 0.45,
                        ambient_share: None,
                        yaw: None,
                        rgb_brightness: None,
                        paired_landmarks: Some(make_pairs(cx, cy, scale, rot, tx, ty)),
                        capture_binding: None,
                    })
                    .collect()
            };

        // 1. Fresh enrollment on Camera A binds Camera A and fits reg_a.
        let mut scans_a = make_scans(0, 1.08, 4.0, 0.05, -0.02).into_iter();
        let (enr_a, _) = s.engine.with_test_binding(cam_a.clone(), |engine| {
            engine
                .capture_enrollment(
                    Enrollment::new("cross-cam-user"),
                    Some("Profile 1".into()),
                    3,
                    |_, count, _, _| Ok(scans_a.by_ref().take(count).collect()),
                )
                .expect("camera A enroll succeeds")
        });
        assert_eq!(enr_a.camera_binding, Some(cam_a.clone()));
        let reg_a = enr_a
            .ir_to_rgb_registration
            .clone()
            .expect("camera A registration fitted");

        // 2. Non-reset enroll adding Profile 2 on Camera B MUST NOT overwrite Camera A's affine.
        let mut scans_b_new = make_scans(1, 0.92, -6.0, -0.08, 0.06).into_iter();
        let (enr_after_b_new, _) = s.engine.with_test_binding(cam_b.clone(), |engine| {
            engine
                .capture_enrollment(
                    enr_a.clone(),
                    Some("Profile 2".into()),
                    3,
                    |_, count, _, _| Ok(scans_b_new.by_ref().take(count).collect()),
                )
                .expect("camera B new profile succeeds")
        });
        assert_eq!(enr_after_b_new.camera_binding, Some(cam_a.clone()));
        assert_eq!(
            enr_after_b_new.ir_to_rgb_registration,
            Some(reg_a.clone()),
            "Camera B non-reset enroll must never overwrite Camera A's registration"
        );

        // 3. Non-reset enroll merging scans into Profile 1 on Camera B MUST NOT overwrite reg_a.
        let mut scans_b_merge = make_scans(0, 0.92, -6.0, -0.08, 0.06).into_iter();
        let (enr_after_b_merge, merge_out) = s.engine.with_test_binding(cam_b.clone(), |engine| {
            engine
                .capture_enrollment(enr_a.clone(), None, 3, |_, count, _, _| {
                    Ok(scans_b_merge.by_ref().take(count).collect())
                })
                .expect("camera B merge succeeds")
        });
        assert!(matches!(merge_out, EnrollOutcome::Merged { .. }));
        assert_eq!(enr_after_b_merge.camera_binding, Some(cam_a.clone()));
        assert_eq!(
            enr_after_b_merge.ir_to_rgb_registration,
            Some(reg_a.clone()),
            "Camera B merge must never overwrite Camera A's registration"
        );

        // 4. AddScan on Camera B (and with partial live binding) MUST NOT overwrite reg_a.
        let mut enr_add_b = enr_a.clone();
        s.engine.with_test_binding(cam_b, |engine| {
            engine
                .apply_added_scans(&mut enr_add_b, 0, make_scans(0, 0.92, -6.0, -0.08, 0.06))
                .expect("camera B add_scan succeeds");
        });
        assert_eq!(
            enr_add_b.ir_to_rgb_registration,
            Some(reg_a.clone()),
            "Camera B add_scan must never overwrite Camera A's registration"
        );

        let mut enr_add_partial = enr_a.clone();
        s.engine.with_test_binding(partial_a, |engine| {
            engine
                .apply_added_scans(
                    &mut enr_add_partial,
                    0,
                    make_scans(0, 0.92, -6.0, -0.08, 0.06),
                )
                .expect("partial live binding add_scan succeeds");
        });
        assert_eq!(
            enr_add_partial.ir_to_rgb_registration,
            Some(reg_a.clone()),
            "partial live binding add_scan must never overwrite Camera A's registration"
        );

        // 5. AddScan on the SAME Camera A DOES refresh registration to the new fit.
        let mut enr_add_same = enr_a;
        s.engine.with_test_binding(cam_a, |engine| {
            engine
                .apply_added_scans(&mut enr_add_same, 0, make_scans(0, 0.96, -3.0, -0.04, 0.03))
                .expect("same camera add_scan succeeds");
        });
        let reg_refreshed = enr_add_same
            .ir_to_rgb_registration
            .expect("same camera add_scan updates registration");
        assert!(reg_refreshed.is_valid());
        assert_ne!(reg_refreshed, reg_a);
    }

    #[test]
    fn calibrated_registration_requires_exact_complete_pair_binding() {
        use irlume_common::split_key::{SplitDomain, SplitPairKey, SplitUnitKey};
        use irlume_core::storage::CameraBinding;

        let valid_reg = irlume_core::calib::IrToRgbRegistration {
            matrix: [1.04, 0.01, 0.03, -0.01, 1.04, -0.02],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let invalid_reg = irlume_core::calib::IrToRgbRegistration {
            matrix: [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let cam_a = CameraBinding::Ordinary {
            rgb: Some("usb:cam-a-rgb".into()),
            ir: Some("usb:cam-a-ir".into()),
        };
        let cam_b = CameraBinding::Ordinary {
            rgb: Some("usb:cam-b-rgb".into()),
            ir: Some("usb:cam-b-ir".into()),
        };
        let partial_ir_missing = CameraBinding::Ordinary {
            rgb: Some("usb:cam-a-rgb".into()),
            ir: None,
        };
        let split_pair = CameraBinding::Split(SplitPairKey {
            rgb: SplitUnitKey {
                identity: "usb:split-rgb".into(),
                controller: "pci-0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![1, 2],
            },
            ir: SplitUnitKey {
                identity: "usb:split-ir".into(),
                controller: "pci-0000:00:14.0".into(),
                domain: SplitDomain::Usb2,
                ports: vec![3, 4],
            },
        });

        let mut enr = Enrollment::new("alice");
        enr.ir_to_rgb_registration = Some(valid_reg.clone());

        // Unbound legacy enrollment (`camera_binding: None`) never activates registration.
        enr.camera_binding = None;
        assert!(calibrated_registration_for_live_pair(&enr, &cam_a).is_none());

        // Partial stored binding (`ir: None`) never activates registration.
        enr.camera_binding = Some(partial_ir_missing.clone());
        assert!(calibrated_registration_for_live_pair(&enr, &cam_a).is_none());
        assert!(calibrated_registration_for_live_pair(&enr, &partial_ir_missing).is_none());

        // Complete stored binding rejects partial live binding, mismatched camera, and split class.
        enr.camera_binding = Some(cam_a.clone());
        assert!(calibrated_registration_for_live_pair(&enr, &partial_ir_missing).is_none());
        assert!(calibrated_registration_for_live_pair(&enr, &cam_b).is_none());
        assert!(calibrated_registration_for_live_pair(&enr, &split_pair).is_none());

        // Exact matching complete ordinary pair activates valid registration.
        assert_eq!(
            calibrated_registration_for_live_pair(&enr, &cam_a),
            Some(&valid_reg)
        );

        // Exact matching complete split pair activates valid registration and rejects ordinary.
        enr.camera_binding = Some(split_pair.clone());
        assert!(calibrated_registration_for_live_pair(&enr, &cam_a).is_none());
        assert_eq!(
            calibrated_registration_for_live_pair(&enr, &split_pair),
            Some(&valid_reg)
        );

        // Invalid registration never activates even on an exact matching complete pair.
        enr.ir_to_rgb_registration = Some(invalid_reg);
        assert!(calibrated_registration_for_live_pair(&enr, &split_pair).is_none());
    }

    #[test]
    fn active_registration_raii_scope_and_uncalibrated_isolation() {
        let _g = env_guard();
        let mut s = shared();

        let reg_outer = irlume_core::calib::IrToRgbRegistration {
            matrix: [1.05, 0.0, 0.04, 0.0, 1.05, -0.02],
            point_pairs: 15,
            rms_error: 0.01,
        };
        let reg_inner = irlume_core::calib::IrToRgbRegistration {
            matrix: [0.97, 0.01, -0.03, -0.01, 0.97, 0.02],
            point_pairs: 15,
            rms_error: 0.015,
        };
        let reg_invalid = irlume_core::calib::IrToRgbRegistration {
            matrix: [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            point_pairs: 15,
            rms_error: 0.01,
        };

        // 1. Fresh / idle engine has no active registration.
        assert!(s.engine.active_registration.is_none());

        // 2. Scoped registration activates inside the closure, supports nested scopes,
        //    and restores to None on normal exit.
        s.engine
            .with_active_registration(Some(reg_outer.clone()), |engine| {
                assert_eq!(engine.active_registration, Some(reg_outer.clone()));
                engine.with_active_registration(Some(reg_inner.clone()), |inner| {
                    assert_eq!(inner.active_registration, Some(reg_inner.clone()));
                });
                assert_eq!(engine.active_registration, Some(reg_outer.clone()));
                engine.with_active_registration(None, |uncalibrated| {
                    assert!(uncalibrated.active_registration.is_none());
                });
                assert_eq!(engine.active_registration, Some(reg_outer.clone()));
            });
        assert!(s.engine.active_registration.is_none());

        // 3. Invalid registration is filtered out even when passed to with_active_registration.
        s.engine
            .with_active_registration(Some(reg_invalid), |engine| {
                assert!(engine.active_registration.is_none());
            });

        // 4. Panic inside a calibrated scope still restores active_registration via Drop.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.engine
                .with_active_registration(Some(reg_outer.clone()), |engine| {
                    assert_eq!(engine.active_registration, Some(reg_outer.clone()));
                    panic!("simulated calibrated failure");
                });
        }));
        assert!(panicked.is_err());
        assert!(
            s.engine.active_registration.is_none(),
            "RAII guard must clear active_registration on unwind"
        );

        // 5. begin_attempt clears any stale active_registration so uncalibrated routes
        //    (assess / enroll / unrestricted identify) never inherit prior scope state.
        s.engine.active_registration = Some(reg_outer.clone());
        s.engine.begin_attempt();
        assert!(s.engine.active_registration.is_none());

        // 6. Uncalibrated enrollment capture leaves active_registration None.
        let cam_a = irlume_core::storage::CameraBinding::Ordinary {
            rgb: Some("usb:scope-rgb".into()),
            ir: Some("usb:scope-ir".into()),
        };
        let mut face = vec![0.0f32; 512];
        face[3] = 1.0;
        let _ = s.engine.with_test_binding(cam_a, |engine| {
            engine
                .capture_enrollment(
                    Enrollment::new("scope-user"),
                    Some("Profile 1".into()),
                    1,
                    |engine_during_enroll, count, _, _| {
                        assert!(
                            engine_during_enroll.active_registration.is_none(),
                            "enrollment must run uncalibrated"
                        );
                        Ok((0..count)
                            .map(|_| CapturedScan {
                                rgb: face.clone(),
                                ir: None,
                                center_edge_ratio: 0.0,
                                brightness: 0.0,
                                pitch: 0.45,
                                ambient_share: None,
                                yaw: None,
                                rgb_brightness: None,
                                paired_landmarks: None,
                                capture_binding: None,
                            })
                            .collect())
                    },
                )
                .expect("enroll succeeds")
        });
        assert!(s.engine.active_registration.is_none());
    }

    #[test]
    fn enrollment_rejects_binding_swap_between_capture_and_commit_across_all_paths() {
        use irlume_core::storage::{CameraBinding, Enrollment, FaceProfile, FaceScan};

        let _g = env_guard();
        let mut s = shared();

        let make_pairs = |cx: f32, cy: f32| {
            let ir_pts = [
                (cx - 0.08, cy - 0.06),
                (cx + 0.08, cy - 0.06),
                (cx, cy),
                (cx - 0.06, cy + 0.08),
                (cx + 0.06, cy + 0.08),
            ];
            let mut rgb_pts = [(0.0f32, 0.0f32); 5];
            for (i, &(x, y)) in ir_pts.iter().enumerate() {
                rgb_pts[i] = (1.05 * x + 0.03, 1.05 * y - 0.02);
            }
            let ir_bbox = [cx - 0.12, cy - 0.12, cx + 0.12, cy + 0.12];
            let rgb_bbox = [
                1.05 * ir_bbox[0] + 0.03,
                1.05 * ir_bbox[1] - 0.02,
                1.05 * ir_bbox[2] + 0.03,
                1.05 * ir_bbox[3] - 0.02,
            ];
            PairedNormLandmarks {
                ir_landmarks: ir_pts,
                rgb_landmarks: rgb_pts,
                bboxes: Some((ir_bbox, rgb_bbox)),
            }
        };
        let mut face0 = vec![0.0f32; 512];
        face0[0] = 1.0;

        let cam_a = CameraBinding::Ordinary {
            rgb: Some("usb:swap-a-rgb".into()),
            ir: Some("usb:swap-a-ir".into()),
        };
        let cam_b = CameraBinding::Ordinary {
            rgb: Some("usb:swap-b-rgb".into()),
            ir: Some("usb:swap-b-ir".into()),
        };
        let centers = [(0.35f32, 0.40f32), (0.50, 0.45), (0.60, 0.55)];
        let make_scans = |binding: Option<CameraBinding>| -> Vec<CapturedScan> {
            centers
                .iter()
                .map(|&(cx, cy)| CapturedScan {
                    rgb: face0.clone(),
                    ir: Some(face0.clone()),
                    center_edge_ratio: 1.4,
                    brightness: 100.0,
                    pitch: 0.45,
                    ambient_share: None,
                    yaw: None,
                    rgb_brightness: None,
                    paired_landmarks: Some(make_pairs(cx, cy)),
                    capture_binding: binding.clone(),
                })
                .collect()
        };

        // 1. New enrollment: scans captured on camera A, live binding swaps to camera B before commit.
        let mut scans_new = make_scans(Some(cam_a.clone())).into_iter();
        let err_new = s
            .engine
            .with_test_binding(cam_b.clone(), |engine| {
                engine.capture_enrollment(
                    Enrollment::new("swap-user"),
                    Some("Profile 1".into()),
                    3,
                    |_, count, _, _| Ok(scans_new.by_ref().take(count).collect()),
                )
            })
            .expect_err("new enrollment must reject binding swap between capture and commit");
        assert!(matches!(err_new, irlume_common::Error::Hardware(_)));

        // 2. Merge into unbound legacy enrollment: scans from camera A, live binding is camera B.
        let mut legacy = Enrollment::new("swap-merge-user");
        legacy.camera_binding = None;
        legacy.profiles.push(FaceProfile {
            name: "Profile 1".into(),
            scans: vec![FaceScan {
                name: "Scan 1".into(),
                rgb: face0.clone(),
                ir: None,
                ir_space: None,
                embed_space: Some(s.engine.embed_space.clone()),
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                pitch: 0.45,
                captured_at: None,
                yaw: None,
                rgb_brightness: None,
                ambient_lit: None,
            }],
            ir_calib: None,
            ir_calibs: Default::default(),
        });
        let mut scans_merge = make_scans(Some(cam_a.clone())).into_iter();
        let err_merge = s
            .engine
            .with_test_binding(cam_b.clone(), |engine| {
                engine.capture_enrollment(legacy.clone(), None, 3, |_, count, _, _| {
                    Ok(scans_merge.by_ref().take(count).collect())
                })
            })
            .expect_err("merge must reject binding swap between capture and commit");
        assert!(matches!(err_merge, irlume_common::Error::Hardware(_)));

        // 3. AddScan: scans from camera A, live binding is camera B; enrollment stays unmutated.
        let mut enr_add = legacy.clone();
        let err_add = s
            .engine
            .with_test_binding(cam_b.clone(), |engine| {
                engine.apply_added_scans(&mut enr_add, 0, make_scans(Some(cam_a.clone())))
            })
            .expect_err("add_scan must reject binding swap between capture and commit");
        assert!(matches!(err_add, irlume_common::Error::Hardware(_)));
        assert!(enr_add.camera_binding.is_none());
        assert!(enr_add.ir_to_rgb_registration.is_none());
        assert_eq!(enr_add.profiles[0].scans.len(), 1);

        // 4. Mixed-camera capture (pass 1 on camera A, pass 2 on camera B) is also rejected.
        let mut mixed = make_scans(Some(cam_a.clone()));
        mixed[2].capture_binding = Some(cam_b.clone());
        let mut mixed_iter = mixed.into_iter();
        let err_mixed = s
            .engine
            .with_test_binding(cam_a, |engine| {
                engine.capture_enrollment(
                    Enrollment::new("mixed-user"),
                    Some("Profile 1".into()),
                    3,
                    |_, count, _, _| Ok(mixed_iter.by_ref().take(count).collect()),
                )
            })
            .expect_err("mixed-camera scans in one enrollment must be rejected");
        assert!(matches!(err_mixed, irlume_common::Error::Hardware(_)));
    }

    #[test]
    fn maybe_apply_motion_compensated_ambient_subtract_handles_padded_grey_slices() {
        let (w, h) = (96u32, 96u32);
        let amb_lm: irlume_vision::Landmarks5 = [
            (36.0, 36.0),
            (60.0, 36.0),
            (48.0, 48.0),
            (40.0, 62.0),
            (56.0, 62.0),
        ];
        let lit_lm: irlume_vision::Landmarks5 = [
            (39.0, 34.0),
            (63.0, 34.0),
            (51.0, 46.0),
            (43.0, 60.0),
            (59.0, 60.0),
        ];
        let ambient = vec![50u8; (w * h) as usize];
        let lit = vec![140u8; (w * h) as usize];

        let mut ir_data_padded = lit.clone();
        ir_data_padded.extend_from_slice(&[0xEE; 32]);
        let mut amb_padded = ambient.clone();
        amb_padded.extend_from_slice(&[0x11; 32]);

        let lit_det = Detection {
            bbox: [24.0, 24.0, 72.0, 72.0],
            score: 0.95,
            landmarks: lit_lm,
        };
        let amb_det = Detection {
            bbox: [24.0, 24.0, 72.0, 72.0],
            score: 0.92,
            landmarks: amb_lm,
        };
        let mut stats = irlume_camera::IrCaptureStats {
            lit_mean: 140.0,
            ambient_mean: 50.0,
            ambient_observed: true,
            burst_frames: 10,
            camera_classified_frames: 10,
            camera_lit_frames: 5,
            white_level: Some(255),
            lit_saturated_frac: None,
            ambient_saturated_frac: None,
            persistent_saturated_frac: None,
            saturation_frame: None,
            ambient_partner_frame: Some(amb_padded),
            capture_stats: None,
            illumination_metadata_inverted: false,
            raw_frame_snapshot: None,
        };
        let applied = maybe_apply_motion_compensated_ambient_subtract(
            true,
            &mut ir_data_padded,
            w,
            h,
            &mut stats,
            Some(&lit_det),
            |view| {
                assert_eq!(view.data.len(), (w * h * 3) as usize);
                Ok(Some(amb_det.clone()))
            },
        )
        .expect("padded GREY subtraction succeeds");
        assert!(
            applied,
            "padded GREY frames must still apply motion-compensated subtraction"
        );
        assert_eq!(ir_data_padded.len(), (w * h) as usize);
        assert!(
            stats.saturation_frame.is_some(),
            "raw lit saturation evidence must be preserved"
        );
    }

    #[test]
    fn load_with_embedder_and_with_vit_pad_session_preserve_space_and_pad() {
        let _g = env_guard();
        ort_init();
        let det_path = model_path("face_detection_yunet_2023mar.onnx");
        let rec_path = model_path("glintr100.onnx");
        let vit_path = model_path("liveness_vit.onnx");
        if !std::path::Path::new(&det_path).is_file()
            || !std::path::Path::new(&rec_path).is_file()
            || !std::path::Path::new(&vit_path).is_file()
        {
            return;
        }
        let det = irlume_common::HashedModel::new(std::fs::read(&det_path).expect("det"));
        let rec = irlume_common::HashedModel::new(std::fs::read(&rec_path).expect("rec"));
        let space = format!("embed:{}", rec.sha256());
        let emb = Embedder::load_from_memory(rec.bytes()).expect("embedder");
        let vit = PadVit::load_from_memory(&std::fs::read(&vit_path).expect("vit")).expect("vit");
        let engine = Engine::load_with_embedder(&det, emb, space.clone())
            .expect("load_with_embedder")
            .with_vit_pad_session(vit);
        assert_eq!(engine.embed_space(), space.as_str());
        assert!(engine.has_vit_pad());
    }

    #[test]
    fn normalized_paired_landmarks_and_fit_registration_from_scans_use_consensus() {
        let ir_det = Detection {
            score: 0.95,
            bbox: [100.0, 80.0, 220.0, 200.0],
            landmarks: [
                (130.0, 110.0),
                (190.0, 110.0),
                (160.0, 140.0),
                (135.0, 170.0),
                (185.0, 170.0),
            ],
        };
        let rgb_det = Detection {
            score: 0.95,
            bbox: [220.0, 140.0, 460.0, 380.0],
            landmarks: [
                (280.0, 200.0),
                (400.0, 200.0),
                (340.0, 260.0),
                (290.0, 320.0),
                (390.0, 320.0),
            ],
        };
        let obs =
            normalized_paired_landmarks(Some(&rgb_det), (640, 480), Some(&ir_det), (320, 240))
                .expect("valid detections yield paired observation");
        let (ir_b, rgb_b) = obs.bboxes.expect("valid bboxes normalized");
        assert!((ir_b[0] - 100.0 / 320.0).abs() < 1e-6);
        assert!((rgb_b[2] - 460.0 / 640.0).abs() < 1e-6);

        // Clipped YuNet bbox slightly outside [0, 1] still normalizes cleanly;
        // non-finite or absurdly out-of-range bboxes fall back to bboxes: None.
        let mut clipped_ir = ir_det.clone();
        clipped_ir.bbox = [-48.0, -30.0, 240.0, 260.0];
        let obs_clipped =
            normalized_paired_landmarks(Some(&rgb_det), (640, 480), Some(&clipped_ir), (320, 240))
                .expect("clipped box still normalizes");
        assert!(obs_clipped.bboxes.is_some());

        let mut nan_box_ir = ir_det.clone();
        nan_box_ir.bbox = [f32::NAN, 80.0, 220.0, 200.0];
        assert!(normalized_paired_landmarks(
            Some(&rgb_det),
            (640, 480),
            Some(&nan_box_ir),
            (320, 240)
        )
        .expect("landmarks still normalize")
        .bboxes
        .is_none());

        // Degenerate bbox leaves bboxes as None while preserving normalized landmarks.
        let mut bad_box_ir = ir_det.clone();
        bad_box_ir.bbox = [220.0, 80.0, 100.0, 200.0];
        let obs_no_box =
            normalized_paired_landmarks(Some(&rgb_det), (640, 480), Some(&bad_box_ir), (320, 240))
                .expect("landmarks still normalize");
        assert!(obs_no_box.bboxes.is_none());

        // fit_registration_from_scans recovers clean transform despite 40% outlier scans.
        let make_scan = |cx: f32, cy: f32, shift: f32, with_boxes: bool| -> CapturedScan {
            let ir_lm = [
                (cx - 0.06, cy - 0.05),
                (cx + 0.06, cy - 0.05),
                (cx, cy),
                (cx - 0.05, cy + 0.06),
                (cx + 0.05, cy + 0.06),
            ];
            let rgb_lm = ir_lm.map(|(x, y)| (x + 0.04 + shift, y - 0.02 - shift));
            let bboxes = with_boxes.then_some((
                [cx - 0.10, cy - 0.10, cx + 0.10, cy + 0.10],
                [
                    cx - 0.06 + shift,
                    cy - 0.12 - shift,
                    cx + 0.14 + shift,
                    cy + 0.08 - shift,
                ],
            ));
            CapturedScan {
                rgb: vec![0.0; 512],
                ir: None,
                center_edge_ratio: 1.0,
                brightness: 100.0,
                pitch: 0.45,
                ambient_share: None,
                yaw: None,
                rgb_brightness: None,
                paired_landmarks: Some(PairedNormLandmarks {
                    ir_landmarks: ir_lm,
                    rgb_landmarks: rgb_lm,
                    bboxes,
                }),
                capture_binding: None,
            }
        };
        let scans = vec![
            make_scan(0.35, 0.45, 0.0, true),
            make_scan(0.50, 0.50, 0.0, true),
            make_scan(0.62, 0.55, 0.0, true),
            make_scan(0.40, 0.48, 0.30, true),
            make_scan(0.55, 0.44, 0.30, true),
        ];
        let reg = fit_registration_from_scans(&scans).expect("consensus registration succeeds");
        assert_eq!(reg.point_pairs, 15);
        assert!((reg.matrix[2] - 0.04).abs() < 1e-3);
        assert!((reg.matrix[5] + 0.02).abs() < 1e-3);

        // Scans without bboxes (or mixed Some/None bboxes) cleanly fall back to global fitter.
        let fallback_scans = vec![
            make_scan(0.35, 0.45, 0.0, false),
            make_scan(0.55, 0.52, 0.0, false),
        ];
        let fallback_reg = fit_registration_from_scans(&fallback_scans).expect("fallback succeeds");
        assert_eq!(fallback_reg.point_pairs, 10);

        let mixed_scans = vec![
            make_scan(0.35, 0.45, 0.0, true),
            make_scan(0.55, 0.52, 0.0, false),
        ];
        let mixed_reg = fit_registration_from_scans(&mixed_scans).expect("mixed fallback succeeds");
        assert_eq!(mixed_reg.point_pairs, 10);
    }
}
