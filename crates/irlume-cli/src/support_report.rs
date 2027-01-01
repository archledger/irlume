// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Privacy-bounded support report collection, rendering, and publication.

use crate::trace_summary::{
    capture_schedule_name as schedule_name, capture_schedule_source_name as schedule_source_name,
    qualification_reason_name, qualification_state_name, runtime_violation_name,
};
use crate::where_to_report::{self, OtherAccounts, ReportRun};
use irlume_common::artifact::SecureArtifact;
use irlume_common::diagnostics::{
    format_usb_bcd, CaptureContextAge, CaptureContextSource, CaptureStatus, CategoricalOutcome,
    DigestToken, ExactStreamContract, OperationClass, ProbeAcquisitionFailure, ProbeCompletedRoute,
    ProbeOutcome, ProbeRoleOutcome, RateShortfallEvidence, RateShortfallsByArm,
    RateShortfallsByRole, ShareSafeEventKind, SupportProbeResult, SupportSection, SupportSnapshot,
    SupportUnavailable, UnavailableReason, MAX_SHARE_SAFE_EVENTS,
};
use irlume_common::{ModelCacheStatus, PadModelStatus, Request, Response};
use serde::Serialize;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const REPORT_SCHEMA: u32 = 1;
const DEFAULT_HISTORY_MS: u64 = 10 * 60 * 1_000;
const MAX_HISTORY_MS: u64 = 30 * 60 * 1_000;
const MAX_REPORT_BYTES: u64 = 1024 * 1024;
const PASSIVE_COLLECT_TIMEOUT: Duration = Duration::from_secs(5);
const ENV_SUBPROCESS_TIMEOUT: Duration = Duration::from_millis(1_500);
const ENV_SUBPROCESS_MAX_BYTES: usize = 8 * 1024;
const SEMODULE_STDOUT_MAX_BYTES: usize = 256 * 1024;
const MAX_PAM_SURFACES_SUMMARY: usize = 16;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EffectivePrivilege {
    Root,
    User,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckState {
    Pass,
    Warn,
    Fail,
    Unknown,
    Info,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckId {
    PlatformSupported,
    InstallChannel,
    DaemonReachable,
    TpmPresent,
    SecureBoot,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InstallChannel {
    FedoraCopr,
    /// The nightly lanes (ADR-0037).
    FedoraCoprNightly,
    LocalRpm,
    UbuntuPpa,
    UbuntuPpaNightly,
    LocalDeb,
    ArchPackage,
    ArchGit,
    Source,
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct SupportCheck {
    pub id: CheckId,
    pub state: CheckState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SinceWindow {
    pub(crate) requested_ms: u64,
    pub(crate) effective_ms: u64,
    pub(crate) clamped: bool,
}

impl SinceWindow {
    pub(crate) const fn default_window() -> Self {
        Self {
            requested_ms: DEFAULT_HISTORY_MS,
            effective_ms: DEFAULT_HISTORY_MS,
            clamped: false,
        }
    }

    pub(crate) fn from_duration(duration: Duration) -> Self {
        let requested_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        let effective_ms = requested_ms.min(MAX_HISTORY_MS);
        Self {
            requested_ms,
            effective_ms,
            clamped: requested_ms > MAX_HISTORY_MS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EventAccountScope {
    OwnAndDaemon,
    AllAccounts,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IncompleteCoverageReason {
    ClampedToRetentionCeiling,
    DaemonStartedWithinWindow,
    EventCapReached,
    EvictionTrackingOverflow,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct EventQueryMetadata {
    pub requested_since_ms: u64,
    pub effective_since_ms: u64,
    pub clamped_to_retention: bool,
    pub retention_ceiling_ms: u64,
    pub max_events: u32,
    pub clears_on_restart: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_uptime_ms: Option<u64>,
    pub account_scope: EventAccountScope,
    pub incomplete_reasons: Vec<IncompleteCoverageReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncation_coverage_unknown: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DaemonReadinessState {
    Ready,
    Starting,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VersionMatch {
    Match,
    Mismatch,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InferenceBackendState {
    Hybrid,
    Litert,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BackendMatchState {
    Match,
    Differs,
    SelectionChanged,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SensorTierState {
    Secure,
    Convenience,
    None,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PadState {
    Loaded,
    Disabled,
    Missing,
    LoadFailed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequiredPadState {
    Ready,
    UnavailablePasswordFallback,
    NotApplicable,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ModelCacheState {
    Active,
    ActiveFsverity,
    Disabled,
    Fallback,
    NotApplicable,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SupportReadiness {
    pub cli_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    pub version_match: VersionMatch,
    pub state: DaemonReadinessState,
    pub configured_backend: InferenceBackendState,
    pub active_backend: InferenceBackendState,
    pub configured_vs_active: BackendMatchState,
    pub tier: SensorTierState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_loaded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir_adapter_loaded: Option<bool>,
    pub rgb_pad: PadState,
    pub ir_pad: PadState,
    pub required_pad_ready: RequiredPadState,
    pub model_cache: ModelCacheState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_blocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_trust: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DistroSeriesFamily {
    Fedora,
    Ubuntu,
    Debian,
    Arch,
    Nixos,
    OtherUnknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesktopFamily {
    Kde,
    Gnome,
    Cosmic,
    Cinnamon,
    Xfce,
    Mate,
    Hyprland,
    Sway,
    Wlroots,
    Other,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SessionType {
    Wayland,
    X11,
    Tty,
    Headless,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct CallerSessionSummary {
    pub desktop_family: DesktopFamily,
    pub session_type: SessionType,
    pub elevated_caller: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DisplayManagerClass {
    Sddm,
    PlasmaLoginManager,
    Gdm,
    Lightdm,
    Greetd,
    CosmicGreeter,
    Ly,
    OtherUnrecognized,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct LoginManagerSummary {
    pub class: DisplayManagerClass,
    pub recognized: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PamRole {
    Login,
    LoginFingerprint,
    Lock,
    Sudo,
    Polkit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PamMode {
    FaceFirst,
    OnDemand,
    Keyring,
    Verify,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PamReadState {
    Readable,
    NonUtf8,
    Unreadable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SupportPamSurface {
    pub role: PamRole,
    pub wired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<PamMode>,
    pub read_state: PamReadState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PamOverrideDriftState {
    None,
    InSync,
    Drifted,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PamRegeneratorState {
    Authselect,
    PamAuthUpdate,
    None,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SupportPamSummary {
    pub surfaces: Vec<SupportPamSurface>,
    pub override_drift: PamOverrideDriftState,
    pub regenerator: PamRegeneratorState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ServiceManagerState {
    Systemd,
    NonSystemd,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnitState {
    Active,
    Activating,
    Inactive,
    Disabled,
    Masked,
    Failed,
    NotFound,
    NotApplicable,
    UnsupportedHost,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SupportUnitStates {
    pub irlumed_socket: UnitState,
    pub irlumed_service: UnitState,
    pub reconcile_path: UnitState,
    pub reconcile_timer: UnitState,
    pub lightdm_refresh_path: UnitState,
    pub lightdm_refresh_timer: UnitState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AppArmorConfinement {
    Enforce,
    Complain,
    Unconfined,
    OtherConfined,
    Disabled,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SelinuxMode {
    Enforcing,
    Permissive,
    Disabled,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SelinuxModuleSummary {
    Loaded,
    NotLoaded,
    UnknownRequiresRoot,
    NotApplicable,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SelinuxSocketState {
    ExpectedType,
    OtherType,
    NotApplicable,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct ConfinementSummary {
    pub apparmor: AppArmorConfinement,
    pub selinux_mode: SelinuxMode,
    pub selinux_module: SelinuxModuleSummary,
    pub selinux_socket_label: SelinuxSocketState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SupportEnvironment {
    pub distro_family: DistroSeriesFamily,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_series: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_series: Option<String>,
    pub caller_session: CallerSessionSummary,
    pub login_manager: LoginManagerSummary,
    pub pam: SupportPamSummary,
    pub service_manager: ServiceManagerState,
    pub units: SupportUnitStates,
    pub confinement: ConfinementSummary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InstallChannelObservation {
    Confirmed,
    Partial,
    Unverified,
}

#[derive(Serialize)]
pub(crate) struct SupportReport {
    pub report_schema: u32,
    pub engine_version: &'static str,
    pub created_utc: String,
    pub effective_privilege: EffectivePrivilege,
    pub platform: &'static str,
    pub kernel_release: String,
    pub install_channel: InstallChannel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_channel_observation: Option<InstallChannelObservation>,
    pub checks: Vec<SupportCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_query: Option<EventQueryMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness: Option<SupportReadiness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<SupportEnvironment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon: Option<SupportSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<SupportProbeResult>,
    pub unavailable: Vec<SupportUnavailable>,
}

pub(crate) fn parse_since_window(raw: Option<&str>) -> Result<SinceWindow, &'static str> {
    let Some(raw) = raw else {
        return Ok(SinceWindow::default_window());
    };
    let (digits, multiplier) = if let Some(value) = raw.strip_suffix('s') {
        (value, 1_000_u64)
    } else if let Some(value) = raw.strip_suffix('m') {
        (value, 60_000_u64)
    } else if let Some(value) = raw.strip_suffix('h') {
        (value, 3_600_000_u64)
    } else {
        return Err("--since needs a whole-number suffix: s, m, or h");
    };
    let amount = digits
        .parse::<u64>()
        .map_err(|_| "--since needs a positive whole number")?;
    if amount == 0 {
        return Err("--since must be greater than zero");
    }
    let requested_ms = amount
        .checked_mul(multiplier)
        .ok_or("--since is too large")?;
    let effective_ms = requested_ms.min(MAX_HISTORY_MS);
    Ok(SinceWindow {
        requested_ms,
        effective_ms,
        clamped: requested_ms > MAX_HISTORY_MS,
    })
}

#[cfg(test)]
pub(crate) fn parse_since(raw: Option<&str>) -> Result<Duration, &'static str> {
    parse_since_window(raw).map(|window| Duration::from_millis(window.effective_ms))
}

/// The `platform_supported` state: a warning off the three supported
/// distribution families and NixOS. Decided on the family itself: its display
/// text is `other/unknown`, which the comparison with `"other"` this replaced
/// never matched, so an unsupported platform reported `pass`. NixOS is its own
/// supported platform, the flake's module (docs/user/NIXOS.md), although its family
/// is `Other`.
fn platform_check(family: &irlume_common::platform::DistroFamily, nixos: bool) -> CheckState {
    match family {
        irlume_common::platform::DistroFamily::Other if nixos => CheckState::Pass,
        irlume_common::platform::DistroFamily::Other => CheckState::Warn,
        irlume_common::platform::DistroFamily::Debian
        | irlume_common::platform::DistroFamily::Fedora
        | irlume_common::platform::DistroFamily::Arch => CheckState::Pass,
    }
}

/// The report's `platform` text and its `platform_supported` state, both from
/// one os-release text.
fn platform_facts(os_release: &str) -> (&'static str, CheckState) {
    let family = irlume_common::platform::distro_family_from(os_release);
    (
        family.as_str(),
        platform_check(&family, crate::nixos::is_nixos(os_release)),
    )
}

/// The `tpm_present` state: irlumed's TPM as the doctor's `tpm` check reads
/// it (#1460). A device node or irlumed's read passes; irlumed reporting
/// none, or a TPM it could not read, fails. A TPM irlumed has configured
/// but this caller could not have read, and no answer from irlumed, are
/// `unknown`: neither proves an absence.
fn tpm_present_state(presence: &crate::tpm_presence::TpmPresence) -> CheckState {
    use crate::tpm_presence::TpmPresence;
    match presence {
        TpmPresence::DeviceNode(_) | TpmPresence::ReadByDaemon => CheckState::Pass,
        TpmPresence::Unreadable(_) | TpmPresence::Absent => CheckState::Fail,
        TpmPresence::ConfiguredUnverified | TpmPresence::Unanswered(_) => CheckState::Unknown,
    }
}

/// The HMAC input ahead of the daemon's 8 token bytes.
const REPORT_TOKEN_DOMAIN: &[u8] = b"irlume-support-report-token-v1\0";

/// A key drawn for one support report (ADR-0008, amendment 2026-11-12).
///
/// Each qualification and runtime context token of the report becomes the
/// first 8 bytes of HMAC-SHA-256 under this key, so equal tokens still
/// match within the report and two reports carry unrelated values. The key
/// is never stored, printed or put in the report, and its buffer is wiped
/// when it drops.
struct ReportTokenKey(zeroize::Zeroizing<[u8; 32]>);

impl ReportTokenKey {
    /// A new key from `rand::rng()`, the CSPRNG that `random_id` in
    /// `machine.rs` also uses.
    fn fresh() -> Self {
        use rand::Rng as _;
        let mut key = zeroize::Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(key.as_mut_slice());
        Self(key)
    }

    #[cfg(test)]
    fn from_bytes_for_test(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }

    /// The report's value for one token from the daemon.
    fn token(&self, value: DigestToken) -> DigestToken {
        use hmac::{KeyInit as _, Mac as _};
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(self.0.as_slice())
            .expect("HMAC takes a key of any length");
        mac.update(REPORT_TOKEN_DOMAIN);
        mac.update(value.as_bytes());
        let digest = mac.finalize().into_bytes();
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        DigestToken::from_bytes(bytes)
    }

    /// Key each camera's qualification token and the capture section's
    /// qualification and runtime contexts. An absent token stays absent;
    /// the descriptor tokens stay as the daemon sent them.
    fn apply(&self, snapshot: &mut SupportSnapshot) {
        for camera in &mut snapshot.cameras {
            camera.qualification_token = camera.qualification_token.map(|value| self.token(value));
        }
        if let Some(capture) = snapshot.capture.as_mut() {
            capture.qualification_context =
                capture.qualification_context.map(|value| self.token(value));
            capture.runtime_context = capture.runtime_context.map(|value| self.token(value));
        }
    }

    /// Key a support reply: a snapshot, or a probe result's snapshot, which
    /// a probe report also copies into its daemon section. Other replies
    /// pass through unchanged.
    fn apply_to_reply(&self, reply: Response) -> Response {
        match reply {
            Response::SupportSnapshot(mut snapshot) => {
                self.apply(&mut snapshot);
                Response::SupportSnapshot(snapshot)
            }
            Response::SupportProbe(mut result) => {
                self.apply(&mut result.snapshot);
                Response::SupportProbe(result)
            }
            other => other,
        }
    }
}

fn map_install_origin(origin: &crate::commands::InstallOrigin) -> InstallChannel {
    match origin {
        crate::commands::InstallOrigin::Copr | crate::commands::InstallOrigin::OstreeCopr => {
            InstallChannel::FedoraCopr
        }
        crate::commands::InstallOrigin::CoprNightly
        | crate::commands::InstallOrigin::OstreeCoprNightly => InstallChannel::FedoraCoprNightly,
        crate::commands::InstallOrigin::LocalRpm(_)
        | crate::commands::InstallOrigin::OstreeLocalRpm(_)
        | crate::commands::InstallOrigin::BootcImage(_)
        | crate::commands::InstallOrigin::TransactionalRpm => InstallChannel::LocalRpm,
        crate::commands::InstallOrigin::Ppa => InstallChannel::UbuntuPpa,
        crate::commands::InstallOrigin::PpaNightly => InstallChannel::UbuntuPpaNightly,
        crate::commands::InstallOrigin::LocalDeb => InstallChannel::LocalDeb,
        crate::commands::InstallOrigin::ArchPkg => InstallChannel::ArchPackage,
        crate::commands::InstallOrigin::ArchGit => InstallChannel::ArchGit,
        crate::commands::InstallOrigin::Source
        | crate::commands::InstallOrigin::SystemdSysext(_)
        | crate::commands::InstallOrigin::NixOs => InstallChannel::Source,
    }
}

/// Record empty-section unavailability honestly (R2-VM-BACK-003): do NOT emit
/// `CollectionFailed` merely because a responding daemon has no retained
/// camera context or capture decision yet. Emit `NoCamera` only when daemon
/// readiness affirmatively confirmed `tier == none` and the daemon snapshot
/// did not already list the section.
fn record_empty_snapshot_sections(
    daemon: Option<&SupportSnapshot>,
    readiness: &SupportReadiness,
    unavailable: &mut Vec<SupportUnavailable>,
) {
    let Some(snapshot) = daemon else { return };
    if readiness.state != DaemonReadinessState::Ready || readiness.tier != SensorTierState::None {
        return;
    }
    let already_listed = |section: SupportSection, local: &[SupportUnavailable]| {
        local.iter().any(|u| u.section == section)
            || snapshot.unavailable().iter().any(|u| u.section == section)
    };
    if snapshot.cameras().is_empty() && !already_listed(SupportSection::CameraContext, unavailable)
    {
        unavailable.push(SupportUnavailable {
            section: SupportSection::CameraContext,
            reason: UnavailableReason::NoCamera,
        });
    }
    if snapshot.capture().is_none() && !already_listed(SupportSection::CaptureSchedule, unavailable)
    {
        unavailable.push(SupportUnavailable {
            section: SupportSection::CaptureSchedule,
            reason: UnavailableReason::NoCamera,
        });
    }
}

pub(crate) fn collect(since: Duration, probe: bool) -> SupportReport {
    collect_window(SinceWindow::from_duration(since), probe)
}

pub(crate) fn collect_window(window: SinceWindow, probe: bool) -> SupportReport {
    // Unified monotonic deadline for passive local collection (R2-DIAG-BUG-009).
    let passive_deadline = Instant::now() + PASSIVE_COLLECT_TIMEOUT;
    let (install_channel, install_channel_state, install_channel_observation) =
        match crate::commands::observe_install_origin_until(passive_deadline) {
            crate::commands::InstallOriginObservation::Confirmed(origin) => (
                map_install_origin(&origin),
                CheckState::Info,
                Some(InstallChannelObservation::Confirmed),
            ),
            crate::commands::InstallOriginObservation::InstalledRepoUnverified(origin) => (
                map_install_origin(&origin),
                CheckState::Info,
                Some(InstallChannelObservation::Partial),
            ),
            crate::commands::InstallOriginObservation::Unverified(_) => (
                InstallChannel::Source,
                CheckState::Unknown,
                Some(InstallChannelObservation::Unverified),
            ),
        };
    // One reading of the system's os-release for the platform text, check, and
    // allowlisted distro series: /etc/os-release, then /usr/lib/os-release.
    // IRLUME_OS_RELEASE does not apply: the report describes the host.
    let os_release = crate::os_release::read_system().unwrap_or_default();
    let (platform, platform_state) = platform_facts(&os_release);
    let kernel = kernel_release();
    let uid = effective_uid();
    let mut checks = vec![
        SupportCheck {
            id: CheckId::PlatformSupported,
            state: platform_state,
        },
        SupportCheck {
            id: CheckId::InstallChannel,
            state: install_channel_state,
        },
        SupportCheck {
            id: CheckId::TpmPresent,
            // The running account's status is asked for within a bounded
            // sub-deadline so a slow `TpmReadiness` probe cannot exhaust the
            // shared passive budget before `SupportSnapshot` runs; only the
            // state enters the report, never the name or irlumed's text.
            state: tpm_present_state(&crate::tpm_presence::of_this_host_until(
                &crate::user_arg(&[]),
                passive_deadline.min(Instant::now() + ENV_SUBPROCESS_TIMEOUT),
            )),
        },
        SupportCheck {
            id: CheckId::SecureBoot,
            state: if !irlume_common::secureboot::secure_boot_present() {
                CheckState::Unknown
            } else if irlume_common::secureboot::is_secure_boot_enabled() {
                CheckState::Pass
            } else {
                CheckState::Warn
            },
        },
    ];
    let since_ms = window.effective_ms;
    let request = if probe {
        Request::SupportProbe { since_ms }
    } else {
        Request::SupportSnapshot { since_ms }
    };
    let response = support_daemon_request_bounded(&request, (!probe).then_some(passive_deadline));
    // One key for every context token of this report, before a probe
    // result's snapshot is copied, so both copies carry the same values;
    // the key is a local of `collect_window` and is not kept.
    let token_key = ReportTokenKey::fresh();
    let response = response.map(|reply| token_key.apply_to_reply(reply));
    let (daemon, probe_result, mut unavailable, daemon_state, daemon_responded) =
        classify_daemon_response(response, probe);
    checks.push(SupportCheck {
        id: CheckId::DaemonReachable,
        state: daemon_state,
    });

    // After a live probe (which has its own daemon capture timeout), grant a
    // fresh bounded passive budget for local readiness & environment helpers so
    // a 6-second probe never starves local observation.
    let env_deadline = if probe {
        Instant::now() + PASSIVE_COLLECT_TIMEOUT
    } else {
        passive_deadline
    };
    let backend_observation = crate::backend_control::read_backend_observation();
    let health_reply = if daemon_responded && Instant::now() < env_deadline {
        let step_deadline = env_deadline.min(Instant::now() + ENV_SUBPROCESS_TIMEOUT);
        irlume_common::client::request_until(&Request::Health, step_deadline).ok()
    } else {
        None
    };
    let should_ping_for_starting = daemon_responded
        && !backend_observation.starting
        && Instant::now() < env_deadline
        && matches!(
            health_reply.as_ref(),
            Some(Response::Error(message)) if message != "bad request"
        );
    let ping_reply = if should_ping_for_starting {
        let step_deadline = env_deadline.min(Instant::now() + ENV_SUBPROCESS_TIMEOUT);
        irlume_common::client::request_until(&Request::Ping, step_deadline).ok()
    } else {
        None
    };
    let readiness = build_readiness(
        env!("CARGO_PKG_VERSION"),
        health_reply.as_ref(),
        ping_reply.as_ref(),
        &backend_observation,
    );
    record_empty_snapshot_sections(daemon.as_ref(), &readiness, &mut unavailable);

    let health_apparmor = match health_reply.as_ref() {
        Some(Response::Health { apparmor, .. }) => apparmor.as_deref(),
        _ => None,
    };
    let environment = collect_environment(&os_release, &kernel, uid, health_apparmor, env_deadline);
    let event_query = build_event_query(window, daemon.as_ref());

    SupportReport {
        report_schema: REPORT_SCHEMA,
        engine_version: env!("CARGO_PKG_VERSION"),
        created_utc: utc_timestamp(),
        effective_privilege: if uid == 0 {
            EffectivePrivilege::Root
        } else {
            EffectivePrivilege::User
        },
        platform,
        kernel_release: kernel,
        install_channel,
        install_channel_observation,
        checks,
        event_query: Some(event_query),
        readiness: Some(readiness),
        environment: Some(environment),
        daemon,
        probe: probe_result,
        unavailable,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DaemonRequestError {
    Transport,
    InvalidReply,
}

fn classify_daemon_request_error(error: &std::io::Error) -> DaemonRequestError {
    if error.kind() == std::io::ErrorKind::InvalidData {
        DaemonRequestError::InvalidReply
    } else {
        DaemonRequestError::Transport
    }
}

fn support_daemon_request_bounded(
    req: &Request,
    deadline: Option<Instant>,
) -> Result<Response, DaemonRequestError> {
    let base_timeout = Duration::from_secs(crate::daemon_client::request_timeout_secs(req));
    let timeout = match deadline {
        Some(limit) => {
            let remaining = limit.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DaemonRequestError::Transport);
            }
            base_timeout.min(remaining)
        }
        None => base_timeout,
    };
    irlume_common::client::request_with_timeout(req, timeout)
        .map_err(|error| classify_daemon_request_error(&error))
}

fn classify_daemon_response(
    response: Result<Response, DaemonRequestError>,
    probe: bool,
) -> (
    Option<SupportSnapshot>,
    Option<SupportProbeResult>,
    Vec<SupportUnavailable>,
    CheckState,
    bool,
) {
    let requested_section = if probe {
        SupportSection::SupportProbe
    } else {
        SupportSection::Daemon
    };
    match response {
        Ok(Response::SupportSnapshot(snapshot)) if !probe => {
            (Some(*snapshot), None, Vec::new(), CheckState::Pass, true)
        }
        Ok(Response::SupportProbe(result)) if probe => {
            let snapshot = result.snapshot.clone();
            (
                Some(snapshot),
                Some(*result),
                Vec::new(),
                CheckState::Pass,
                true,
            )
        }
        Ok(Response::OperationError {
            code: irlume_common::OperationErrorCode::NotAuthorized,
            ..
        }) => (
            None,
            None,
            vec![SupportUnavailable {
                section: requested_section,
                reason: UnavailableReason::NotAuthorized,
            }],
            CheckState::Pass,
            true,
        ),
        Ok(_) | Err(DaemonRequestError::InvalidReply) => (
            None,
            None,
            vec![SupportUnavailable {
                section: requested_section,
                reason: UnavailableReason::CollectionFailed,
            }],
            CheckState::Pass,
            true,
        ),
        Err(DaemonRequestError::Transport) => (
            None,
            None,
            vec![SupportUnavailable {
                section: SupportSection::Daemon,
                reason: UnavailableReason::DaemonUnavailable,
            }],
            CheckState::Unknown,
            false,
        ),
    }
}

fn build_event_query(window: SinceWindow, daemon: Option<&SupportSnapshot>) -> EventQueryMetadata {
    let retention_ceiling_ms = daemon.map_or(MAX_HISTORY_MS, |snapshot| {
        snapshot.retained_history_ms.min(MAX_HISTORY_MS)
    });
    let effective_since_ms = daemon
        .and_then(SupportSnapshot::queried_since_ms)
        .unwrap_or(window.effective_ms)
        .min(retention_ceiling_ms);
    let clamped_to_retention = window.clamped || window.requested_ms > retention_ceiling_ms;
    let max_events = daemon
        .and_then(SupportSnapshot::max_events)
        .unwrap_or(u32::try_from(MAX_SHARE_SAFE_EVENTS).unwrap_or(256));
    let daemon_uptime_ms = daemon.map(|snapshot| snapshot.daemon_uptime_ms);
    let account_scope = match daemon {
        None => EventAccountScope::Unknown,
        Some(snapshot) if withholds_other_accounts(snapshot) => EventAccountScope::OwnAndDaemon,
        Some(_) => EventAccountScope::AllAccounts,
    };
    let mut incomplete_reasons = Vec::new();
    if clamped_to_retention {
        incomplete_reasons.push(IncompleteCoverageReason::ClampedToRetentionCeiling);
    }
    if daemon_uptime_ms.is_some_and(|uptime| uptime < effective_since_ms) {
        incomplete_reasons.push(IncompleteCoverageReason::DaemonStartedWithinWindow);
    }
    let mut truncation_coverage_unknown = None;
    if let Some(snapshot) = daemon {
        match snapshot.events_truncated_by_cap() {
            Some(true) => {
                incomplete_reasons.push(IncompleteCoverageReason::EventCapReached);
            }
            Some(false) => {}
            None if snapshot.queried_since_ms().is_none() => {
                // Legacy daemon predating query-metadata fields: fall back to
                // checking whether the returned event list reached the cap.
                if snapshot.events().len() >= usize::try_from(max_events).unwrap_or(usize::MAX) {
                    incomplete_reasons.push(IncompleteCoverageReason::EventCapReached);
                }
            }
            None => {
                // Current daemon explicitly omitted events_truncated_by_cap
                // because bounded eviction tracking overflowed within window.
                incomplete_reasons.push(IncompleteCoverageReason::EvictionTrackingOverflow);
                truncation_coverage_unknown = Some(true);
            }
        }
    }
    EventQueryMetadata {
        requested_since_ms: window.requested_ms,
        effective_since_ms,
        clamped_to_retention,
        retention_ceiling_ms,
        max_events,
        clears_on_restart: true,
        daemon_uptime_ms,
        account_scope,
        incomplete_reasons,
        truncation_coverage_unknown,
    }
}

fn sanitize_version_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn map_backend(backend: irlume_common::backend::Backend) -> InferenceBackendState {
    match backend {
        irlume_common::backend::Backend::Hybrid => InferenceBackendState::Hybrid,
        irlume_common::backend::Backend::LiteRt => InferenceBackendState::Litert,
    }
}

fn map_pad_status(status: Option<PadModelStatus>) -> PadState {
    match status {
        Some(PadModelStatus::Loaded) => PadState::Loaded,
        Some(PadModelStatus::Disabled) => PadState::Disabled,
        Some(PadModelStatus::Missing) => PadState::Missing,
        Some(PadModelStatus::LoadFailed) => PadState::LoadFailed,
        None => PadState::Unknown,
    }
}

fn classify_required_pad(
    tier: SensorTierState,
    rgb_pad: PadState,
    ir_pad: PadState,
) -> RequiredPadState {
    match tier {
        SensorTierState::Secure => {
            if rgb_pad == PadState::Unknown || ir_pad == PadState::Unknown {
                RequiredPadState::Unknown
            } else if rgb_pad == PadState::Loaded && ir_pad == PadState::Loaded {
                RequiredPadState::Ready
            } else {
                RequiredPadState::UnavailablePasswordFallback
            }
        }
        SensorTierState::Convenience => match rgb_pad {
            PadState::Loaded => RequiredPadState::Ready,
            PadState::Unknown => RequiredPadState::Unknown,
            PadState::Disabled | PadState::Missing | PadState::LoadFailed => {
                RequiredPadState::UnavailablePasswordFallback
            }
        },
        SensorTierState::None => RequiredPadState::NotApplicable,
        SensorTierState::Unknown => RequiredPadState::Unknown,
    }
}

fn map_model_cache_status(
    status: Option<&ModelCacheStatus>,
    active_backend: InferenceBackendState,
) -> ModelCacheState {
    match status {
        Some(ModelCacheStatus::Active {
            fsverity_active: true,
            ..
        }) => ModelCacheState::ActiveFsverity,
        Some(ModelCacheStatus::Active {
            fsverity_active: false,
            ..
        }) => ModelCacheState::Active,
        Some(ModelCacheStatus::Disabled) => ModelCacheState::Disabled,
        // Deliberately drop the fallback reason string so raw paths or OS prose
        // never enter the public support projection.
        Some(ModelCacheStatus::Fallback { .. }) => ModelCacheState::Fallback,
        Some(ModelCacheStatus::Unknown) => ModelCacheState::Unknown,
        None if active_backend == InferenceBackendState::Litert => ModelCacheState::NotApplicable,
        None => ModelCacheState::Unknown,
    }
}

fn build_readiness(
    cli_version: &'static str,
    health_reply: Option<&Response>,
    ping_reply: Option<&Response>,
    backend: &crate::backend_control::BackendObservation,
) -> SupportReadiness {
    let configured_backend = match &backend.configured {
        Ok(selection) => map_backend(selection.backend),
        Err(_) => InferenceBackendState::Unknown,
    };
    let active_backend = backend
        .active
        .map_or(InferenceBackendState::Unknown, |selection| {
            map_backend(selection.backend)
        });
    let configured_vs_active = if backend.configured.is_err() {
        BackendMatchState::Unknown
    } else if !backend.selection_stable {
        BackendMatchState::SelectionChanged
    } else if backend.active.is_some() {
        BackendMatchState::Match
    } else if let (Ok(configured), Some(reported)) = (&backend.configured, backend.reported) {
        if reported.readiness == irlume_common::backend_status::BackendReadiness::Ready
            && reported.active.is_some_and(|active| active != *configured)
        {
            BackendMatchState::Differs
        } else {
            BackendMatchState::Unknown
        }
    } else {
        BackendMatchState::Unknown
    };

    if let Some(Response::Health {
        tier,
        mesh,
        adapter,
        rgb_pad,
        ir_pad,
        version,
        split_trust,
        model_cache,
        capture_blocked,
        ..
    }) = health_reply
    {
        let daemon_version = sanitize_version_label(version);
        let version_match = match daemon_version.as_deref() {
            Some(found) if found == cli_version => VersionMatch::Match,
            Some(_) => VersionMatch::Mismatch,
            None => VersionMatch::Unknown,
        };
        let tier_state = match tier.as_str() {
            "secure" => SensorTierState::Secure,
            "convenience" => SensorTierState::Convenience,
            "none" => SensorTierState::None,
            _ => SensorTierState::Unknown,
        };
        let rgb_pad_state = map_pad_status(*rgb_pad);
        let ir_pad_state = map_pad_status(*ir_pad);
        let required_pad_ready = classify_required_pad(tier_state, rgb_pad_state, ir_pad_state);
        return SupportReadiness {
            cli_version,
            daemon_version,
            version_match,
            state: DaemonReadinessState::Ready,
            configured_backend,
            active_backend,
            configured_vs_active,
            tier: tier_state,
            mesh_loaded: Some(*mesh),
            ir_adapter_loaded: Some(*adapter),
            rgb_pad: rgb_pad_state,
            ir_pad: ir_pad_state,
            required_pad_ready,
            model_cache: map_model_cache_status(model_cache.as_ref(), active_backend),
            capture_blocked: *capture_blocked,
            split_trust: *split_trust,
        };
    }

    let state =
        if backend.starting || matches!(ping_reply, Some(Response::Ok(msg)) if msg == "starting") {
            DaemonReadinessState::Starting
        } else {
            DaemonReadinessState::Unknown
        };

    SupportReadiness {
        cli_version,
        daemon_version: None,
        version_match: VersionMatch::Unknown,
        state,
        configured_backend,
        active_backend,
        configured_vs_active,
        tier: SensorTierState::Unknown,
        mesh_loaded: None,
        ir_adapter_loaded: None,
        rgb_pad: PadState::Unknown,
        ir_pad: PadState::Unknown,
        required_pad_ready: RequiredPadState::Unknown,
        model_cache: if active_backend == InferenceBackendState::Litert {
            ModelCacheState::NotApplicable
        } else {
            ModelCacheState::Unknown
        },
        capture_blocked: None,
        split_trust: None,
    }
}

fn classify_distro_series(os_release: &str) -> (DistroSeriesFamily, Option<String>) {
    let id = crate::os_release::field(os_release, "ID")
        .and_then(Result::ok)
        .map(str::to_ascii_lowercase);
    let version_id = crate::os_release::field(os_release, "VERSION_ID").and_then(Result::ok);
    if crate::nixos::is_nixos(os_release) {
        let series = version_id.and_then(parse_dotted_release_series);
        return (DistroSeriesFamily::Nixos, series);
    }
    let family = match id.as_deref().unwrap_or("") {
        "fedora" => DistroSeriesFamily::Fedora,
        "ubuntu" => DistroSeriesFamily::Ubuntu,
        "debian" => DistroSeriesFamily::Debian,
        "arch" => DistroSeriesFamily::Arch,
        _ => match irlume_common::platform::distro_family_from(os_release) {
            irlume_common::platform::DistroFamily::Fedora => DistroSeriesFamily::Fedora,
            irlume_common::platform::DistroFamily::Debian => DistroSeriesFamily::Debian,
            irlume_common::platform::DistroFamily::Arch => DistroSeriesFamily::Arch,
            irlume_common::platform::DistroFamily::Other => DistroSeriesFamily::OtherUnknown,
        },
    };
    let series = match family {
        DistroSeriesFamily::Fedora => version_id
            .filter(|v| !v.is_empty() && v.len() <= 4 && v.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned),
        DistroSeriesFamily::Ubuntu => version_id.and_then(parse_dotted_release_series),
        DistroSeriesFamily::Debian => version_id
            .filter(|v| !v.is_empty() && v.len() <= 3 && v.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned),
        DistroSeriesFamily::Arch => Some("rolling".to_owned()),
        DistroSeriesFamily::Nixos => version_id.and_then(parse_dotted_release_series),
        DistroSeriesFamily::OtherUnknown => None,
    };
    (family, series)
}

fn parse_dotted_release_series(raw: &str) -> Option<String> {
    let mut parts = raw.split('.');
    let major = parts.next()?;
    let minor_raw = parts.next()?;
    let minor: String = minor_raw
        .bytes()
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if major.is_empty()
        || major.len() > 4
        || !major.bytes().all(|b| b.is_ascii_digit())
        || minor.is_empty()
        || minor.len() > 4
    {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

fn kernel_series_from(release: &str) -> Option<String> {
    let mut parts = release.split('.');
    let major = parts.next()?;
    let minor_raw = parts.next()?;
    let minor: String = minor_raw
        .bytes()
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if major.is_empty()
        || major.len() > 3
        || !major.bytes().all(|b| b.is_ascii_digit())
        || minor.is_empty()
        || minor.len() > 4
    {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

fn classify_desktop_family(
    xdg_current_desktop: Option<&str>,
    desktop_session: Option<&str>,
) -> DesktopFamily {
    let combined = xdg_current_desktop
        .filter(|value| !value.trim().is_empty())
        .or_else(|| desktop_session.filter(|value| !value.trim().is_empty()));
    let Some(raw) = combined else {
        return DesktopFamily::Unknown;
    };
    let lower = raw.to_ascii_lowercase();
    for token in lower.split([':', ';', ' ', '/']) {
        if token.is_empty() {
            continue;
        }
        if token.contains("kde") || token.contains("plasma") {
            return DesktopFamily::Kde;
        }
        if token.contains("gnome") || token == "ubuntu" {
            return DesktopFamily::Gnome;
        }
        if token.contains("cosmic") {
            return DesktopFamily::Cosmic;
        }
        if token.contains("cinnamon") {
            return DesktopFamily::Cinnamon;
        }
        if token.contains("xfce") {
            return DesktopFamily::Xfce;
        }
        if token == "mate" {
            return DesktopFamily::Mate;
        }
        if token.contains("hyprland") {
            return DesktopFamily::Hyprland;
        }
        if token == "sway" {
            return DesktopFamily::Sway;
        }
        if token.contains("wlroots") || token == "river" || token == "niri" || token == "labwc" {
            return DesktopFamily::Wlroots;
        }
    }
    DesktopFamily::Other
}

fn classify_session_type(
    xdg_session_type: Option<&str>,
    has_wayland_display: bool,
    has_x11_display: bool,
) -> SessionType {
    if let Some(raw) = xdg_session_type {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "wayland" => return SessionType::Wayland,
            "x11" => return SessionType::X11,
            "tty" => return SessionType::Tty,
            "unspecified" => return SessionType::Headless,
            _ => {}
        }
    }
    if has_wayland_display {
        SessionType::Wayland
    } else if has_x11_display {
        SessionType::X11
    } else {
        SessionType::Unknown
    }
}

fn classify_display_manager(name: Option<&str>, recognized: bool) -> LoginManagerSummary {
    let Some(raw) = name else {
        return LoginManagerSummary {
            class: DisplayManagerClass::Unknown,
            recognized: false,
        };
    };
    let lower = raw.trim().to_ascii_lowercase();
    let class = match lower.as_str() {
        "sddm" => DisplayManagerClass::Sddm,
        "plasmalogin" | "plasma-login-manager" => DisplayManagerClass::PlasmaLoginManager,
        "gdm" | "gdm3" => DisplayManagerClass::Gdm,
        "lightdm" => DisplayManagerClass::Lightdm,
        "greetd" => DisplayManagerClass::Greetd,
        "cosmic-greeter" => DisplayManagerClass::CosmicGreeter,
        "ly" => DisplayManagerClass::Ly,
        _ => DisplayManagerClass::OtherUnrecognized,
    };
    LoginManagerSummary { class, recognized }
}

fn map_pam_role(role: &str) -> Option<PamRole> {
    match role {
        crate::pamwire::ROLE_LOGIN => Some(PamRole::Login),
        crate::pamwire::ROLE_LOGIN_FP => Some(PamRole::LoginFingerprint),
        crate::pamwire::ROLE_LOCK => Some(PamRole::Lock),
        crate::pamwire::ROLE_SUDO => Some(PamRole::Sudo),
        crate::pamwire::ROLE_POLKIT => Some(PamRole::Polkit),
        _ => None,
    }
}

fn map_pam_mode(mode: Option<&str>) -> Option<PamMode> {
    let value = mode?;
    match value {
        "face-first" => Some(PamMode::FaceFirst),
        "on-demand" => Some(PamMode::OnDemand),
        "keyring" => Some(PamMode::Keyring),
        "verify" => Some(PamMode::Verify),
        _ => None,
    }
}

fn map_pam_read_state(state: crate::pamwire::SurfaceReadState) -> PamReadState {
    match state {
        crate::pamwire::SurfaceReadState::Readable => PamReadState::Readable,
        crate::pamwire::SurfaceReadState::NonUtf8 => PamReadState::NonUtf8,
        crate::pamwire::SurfaceReadState::Unreadable => PamReadState::Unreadable,
    }
}

fn summarize_pam_surfaces() -> Vec<SupportPamSurface> {
    let mut surfaces = Vec::new();
    for fact in crate::pamwire::surface_facts() {
        if !fact.present {
            continue;
        }
        let Some(role) = map_pam_role(fact.role) else {
            continue;
        };
        surfaces.push(SupportPamSurface {
            role,
            wired: fact.wired,
            mode: map_pam_mode(fact.mode),
            read_state: map_pam_read_state(fact.read_state),
        });
        if surfaces.len() >= MAX_PAM_SURFACES_SUMMARY {
            break;
        }
    }
    surfaces
}

fn map_override_drift(summary: crate::pamwire::OverrideDriftSummary) -> PamOverrideDriftState {
    match summary {
        crate::pamwire::OverrideDriftSummary::None => PamOverrideDriftState::None,
        crate::pamwire::OverrideDriftSummary::InSync => PamOverrideDriftState::InSync,
        crate::pamwire::OverrideDriftSummary::Drifted => PamOverrideDriftState::Drifted,
        crate::pamwire::OverrideDriftSummary::Unknown => PamOverrideDriftState::Unknown,
    }
}

struct BoundedCommandResult {
    success: bool,
    stdout: Vec<u8>,
    truncated: bool,
    read_error: bool,
}

fn set_fd_nonblocking(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: `fd` is an open pipe descriptor owned by the caller; `F_GETFL`
    // and `F_SETFL` with `O_NONBLOCK` are standard POSIX operations.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is still open and `flags | O_NONBLOCK` is a valid flag mask.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Run a short diagnostic subprocess under a shared monotonic `deadline`
/// (further capped at [`ENV_SUBPROCESS_TIMEOUT`]) using nonblocking reads
/// directly in the wait loop so no detached reader thread can linger after a
/// timeout or descendant pipe hold (R2-DIAG-BUG-009).
fn run_command_bounded(
    command: &mut Command,
    deadline: Instant,
    max_bytes: usize,
) -> Option<BoundedCommandResult> {
    use std::os::fd::AsRawFd as _;

    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let cmd_deadline = deadline.min(now + ENV_SUBPROCESS_TIMEOUT);

    command.stdin(Stdio::null()).stderr(Stdio::null());
    if max_bytes == 0 {
        command.stdout(Stdio::null());
    } else {
        command.stdout(Stdio::piped());
    }
    let mut child = command.spawn().ok()?;
    let mut stdout = if max_bytes > 0 {
        let pipe = child.stdout.take()?;
        if set_fd_nonblocking(pipe.as_raw_fd()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        Some(pipe)
    } else {
        None
    };

    let mut buf = Vec::new();
    let mut truncated = false;
    let mut read_error = false;
    let mut stdout_eof = stdout.is_none();
    let mut status: Option<std::process::ExitStatus> = None;
    let mut chunk = [0_u8; 4096];

    loop {
        let mut progress = false;
        if let Some(pipe) = stdout.as_mut() {
            let mut reads = 0usize;
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => {
                        stdout_eof = true;
                        stdout = None;
                        progress = true;
                        break;
                    }
                    Ok(n) => {
                        progress = true;
                        let remaining = max_bytes.saturating_sub(buf.len());
                        if remaining > 0 {
                            let take = n.min(remaining);
                            buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            // Keep draining excess stdout so the child does
                            // not receive SIGPIPE while still exiting promptly.
                            truncated = true;
                        }
                        reads += 1;
                        if reads >= 16 || Instant::now() >= cmd_deadline {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                        if Instant::now() >= cmd_deadline {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        read_error = true;
                        stdout_eof = true;
                        stdout = None;
                        progress = true;
                        break;
                    }
                }
            }
        }

        if status.is_none() {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    progress = true;
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }

        if let Some(exit) = status {
            if stdout_eof {
                return Some(BoundedCommandResult {
                    success: exit.success(),
                    stdout: buf,
                    truncated,
                    read_error,
                });
            }
        }

        let now = Instant::now();
        if now >= cmd_deadline {
            if status.is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
            return None;
        }
        if !progress {
            let sleep_for = cmd_deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(10));
            std::thread::sleep(sleep_for);
        }
    }
}

fn observe_pam_regenerator_bounded(deadline: Instant) -> PamRegeneratorState {
    if let Ok(mut cmd) = irlume_common::platform::SystemCommand::Authselect.command() {
        cmd.arg("current");
        if let Some(result) = run_command_bounded(&mut cmd, deadline, 0) {
            if result.success {
                return PamRegeneratorState::Authselect;
            }
        } else {
            return PamRegeneratorState::Unknown;
        }
    }
    if Path::new("/usr/sbin/pam-auth-update").exists() {
        return PamRegeneratorState::PamAuthUpdate;
    }
    PamRegeneratorState::None
}

fn classify_systemd_unit_block(block: &str) -> UnitState {
    let mut load_state = "";
    let mut active_state = "";
    let mut unit_file_state = "";
    for line in block.lines() {
        if let Some(value) = line.strip_prefix("LoadState=") {
            load_state = value.trim();
        } else if let Some(value) = line.strip_prefix("ActiveState=") {
            active_state = value.trim();
        } else if let Some(value) = line.strip_prefix("UnitFileState=") {
            unit_file_state = value.trim();
        }
    }
    if load_state == "not-found" {
        return UnitState::NotFound;
    }
    if load_state == "masked" || unit_file_state == "masked" || unit_file_state == "masked-runtime"
    {
        return UnitState::Masked;
    }
    match active_state {
        "active" | "reloading" => UnitState::Active,
        "activating" => UnitState::Activating,
        "failed" => UnitState::Failed,
        "inactive" | "deactivating" => {
            if unit_file_state == "disabled" {
                UnitState::Disabled
            } else {
                UnitState::Inactive
            }
        }
        _ => UnitState::Unknown,
    }
}

#[cfg(test)]
fn parse_systemd_show_units(
    output: &str,
    include_lightdm: bool,
) -> (ServiceManagerState, SupportUnitStates) {
    parse_systemd_show_units_bounded(output, false, include_lightdm)
}

/// Parse `systemctl show` output while discarding any trailing incomplete unit
/// stanza when stdout was truncated or interrupted by a read error
/// (R2-DIAG-BUG-009).
fn parse_systemd_show_units_bounded(
    output: &str,
    incomplete: bool,
    include_lightdm: bool,
) -> (ServiceManagerState, SupportUnitStates) {
    let usable = if incomplete {
        match output.rsplit_once("\n\n") {
            Some((complete, _trailing)) => complete,
            None => "",
        }
    } else {
        output
    };
    let mut units = SupportUnitStates {
        irlumed_socket: UnitState::Unknown,
        irlumed_service: UnitState::Unknown,
        reconcile_path: UnitState::Unknown,
        reconcile_timer: UnitState::Unknown,
        lightdm_refresh_path: if include_lightdm {
            UnitState::Unknown
        } else {
            UnitState::NotApplicable
        },
        lightdm_refresh_timer: if include_lightdm {
            UnitState::Unknown
        } else {
            UnitState::NotApplicable
        },
    };
    let mut saw_any = false;
    for block in usable.split("\n\n") {
        let mut id = "";
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("Id=") {
                id = value.trim();
            }
        }
        if id.is_empty() {
            continue;
        }
        saw_any = true;
        let state = classify_systemd_unit_block(block);
        match id {
            "irlumed.socket" => units.irlumed_socket = state,
            "irlumed.service" => units.irlumed_service = state,
            "irlume-reconcile.path" => units.reconcile_path = state,
            "irlume-reconcile.timer" => units.reconcile_timer = state,
            "irlume-lightdm-refresh.path" if include_lightdm => {
                units.lightdm_refresh_path = state;
            }
            "irlume-lightdm-refresh.timer" if include_lightdm => {
                units.lightdm_refresh_timer = state;
            }
            _ => {}
        }
    }
    if saw_any {
        (ServiceManagerState::Systemd, units)
    } else {
        (ServiceManagerState::Unknown, units)
    }
}

fn unsupported_host_units(include_lightdm: bool) -> SupportUnitStates {
    SupportUnitStates {
        irlumed_socket: UnitState::UnsupportedHost,
        irlumed_service: UnitState::UnsupportedHost,
        reconcile_path: UnitState::UnsupportedHost,
        reconcile_timer: UnitState::UnsupportedHost,
        lightdm_refresh_path: if include_lightdm {
            UnitState::UnsupportedHost
        } else {
            UnitState::NotApplicable
        },
        lightdm_refresh_timer: if include_lightdm {
            UnitState::UnsupportedHost
        } else {
            UnitState::NotApplicable
        },
    }
}

fn unknown_units(include_lightdm: bool) -> SupportUnitStates {
    SupportUnitStates {
        irlumed_socket: UnitState::Unknown,
        irlumed_service: UnitState::Unknown,
        reconcile_path: UnitState::Unknown,
        reconcile_timer: UnitState::Unknown,
        lightdm_refresh_path: if include_lightdm {
            UnitState::Unknown
        } else {
            UnitState::NotApplicable
        },
        lightdm_refresh_timer: if include_lightdm {
            UnitState::Unknown
        } else {
            UnitState::NotApplicable
        },
    }
}

fn observe_systemd_units(
    include_lightdm: bool,
    deadline: Instant,
) -> (ServiceManagerState, SupportUnitStates) {
    if !Path::new("/run/systemd/system").is_dir() {
        return (
            ServiceManagerState::NonSystemd,
            unsupported_host_units(include_lightdm),
        );
    }
    // On a host booted with systemd, an absent `systemctl` binary means unit
    // states could not be observed (Unknown), not NonSystemd.
    let Ok(mut cmd) = irlume_common::platform::SystemCommand::Systemctl.command() else {
        return (ServiceManagerState::Unknown, unknown_units(include_lightdm));
    };
    cmd.env("SYSTEMD_PAGER", "")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .arg("show")
        .arg("--property=Id,LoadState,ActiveState,UnitFileState")
        .arg("irlumed.socket")
        .arg("irlumed.service")
        .arg("irlume-reconcile.path")
        .arg("irlume-reconcile.timer");
    if include_lightdm {
        cmd.arg("irlume-lightdm-refresh.path")
            .arg("irlume-lightdm-refresh.timer");
    }
    let Some(result) = run_command_bounded(&mut cmd, deadline, ENV_SUBPROCESS_MAX_BYTES) else {
        return (ServiceManagerState::Unknown, unknown_units(include_lightdm));
    };
    if !result.success {
        return (ServiceManagerState::Unknown, unknown_units(include_lightdm));
    }
    let text = String::from_utf8_lossy(&result.stdout);
    parse_systemd_show_units_bounded(
        &text,
        result.truncated || result.read_error,
        include_lightdm,
    )
}

/// Tri-state read of `/sys/module/apparmor/parameters/enabled` (R2-DIAG-BUG-019):
/// `"Y"` -> `Some(true)`, `"N"` or `NotFound` -> `Some(false)`, permission/I/O
/// error or unexpected content -> `None` (never misreported as disabled).
fn read_apparmor_kernel_enabled(path: &Path) -> Option<bool> {
    match std::fs::read_to_string(path) {
        Ok(text) => match text.trim() {
            "Y" => Some(true),
            "N" => Some(false),
            _ => None,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn classify_apparmor_confinement(
    kernel_enabled: Option<bool>,
    daemon_label: Option<&str>,
) -> AppArmorConfinement {
    if let Some(label) = daemon_label.map(str::trim).filter(|s| !s.is_empty()) {
        if label == "unconfined" {
            return AppArmorConfinement::Unconfined;
        }
        if label.ends_with("(enforce)") || label == "enforce" {
            return AppArmorConfinement::Enforce;
        }
        if label.ends_with("(complain)") || label == "complain" {
            return AppArmorConfinement::Complain;
        }
        return AppArmorConfinement::OtherConfined;
    }
    match kernel_enabled {
        Some(false) => AppArmorConfinement::Disabled,
        Some(true) | None => AppArmorConfinement::Unknown,
    }
}

fn classify_selinux_mode(selinux_present: bool, enforce_contents: Option<&str>) -> SelinuxMode {
    if !selinux_present {
        return SelinuxMode::Disabled;
    }
    match enforce_contents.map(str::trim).unwrap_or("") {
        "1" => SelinuxMode::Enforcing,
        "0" => SelinuxMode::Permissive,
        _ => SelinuxMode::Unknown,
    }
}

fn classify_selinux_module(
    selinux_present: bool,
    is_root: bool,
    module_loaded: Option<bool>,
) -> SelinuxModuleSummary {
    if !selinux_present {
        return SelinuxModuleSummary::NotApplicable;
    }
    match module_loaded {
        Some(true) => SelinuxModuleSummary::Loaded,
        Some(false) => SelinuxModuleSummary::NotLoaded,
        None if !is_root => SelinuxModuleSummary::UnknownRequiresRoot,
        None => SelinuxModuleSummary::Unknown,
    }
}

fn classify_selinux_socket_label(
    selinux_present: bool,
    raw_label: Option<&str>,
) -> SelinuxSocketState {
    if !selinux_present {
        return SelinuxSocketState::NotApplicable;
    }
    let Some(label) = raw_label.map(str::trim).filter(|s| !s.is_empty()) else {
        return SelinuxSocketState::Unknown;
    };
    let context_type = label.split(':').nth(2).unwrap_or("");
    if context_type == "irlume_runtime_t" {
        SelinuxSocketState::ExpectedType
    } else if !context_type.is_empty() {
        SelinuxSocketState::OtherType
    } else {
        SelinuxSocketState::Unknown
    }
}

fn parse_selinux_module_list(stdout: &[u8], truncated: bool) -> Option<bool> {
    let text = String::from_utf8_lossy(stdout);
    let complete = if truncated {
        match text.rfind('\n') {
            Some(pos) => &text[..pos],
            None => "",
        }
    } else {
        text.as_ref()
    };
    if complete
        .lines()
        .any(|line| line.split_whitespace().next() == Some("irlume"))
    {
        return Some(true);
    }
    if truncated {
        None
    } else {
        Some(false)
    }
}

fn observe_selinux_module_bounded(deadline: Instant) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt as _;
    const SEMODULE_LIST_FLAG: [u8; 2] = [b'-', b'l'];
    let mut cmd = irlume_common::platform::SystemCommand::Semodule
        .command()
        .ok()?;
    cmd.env("LC_ALL", "C")
        .env("LANG", "C")
        .arg(std::ffi::OsStr::from_bytes(&SEMODULE_LIST_FLAG));
    let result = run_command_bounded(&mut cmd, deadline, SEMODULE_STDOUT_MAX_BYTES)?;
    if !result.success {
        return None;
    }
    parse_selinux_module_list(&result.stdout, result.truncated || result.read_error)
}

fn read_selinux_socket_xattr(path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt as _;
    const MAX_EINTR_RETRIES: usize = 4;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buffer = [0_u8; 256];
    let mut len = -1_isize;
    for _ in 0..MAX_EINTR_RETRIES {
        // SAFETY: `c_path` and `c"security.selinux"` are valid NUL-terminated C
        // strings, and `buffer` is a valid writable byte array of `buffer.len()`.
        len = unsafe {
            libc::lgetxattr(
                c_path.as_ptr(),
                c"security.selinux".as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if len >= 0 {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            // Includes `ERANGE` when a label exceeds the fixed 256-byte cap;
            // returning `None` intentionally degrades to `SelinuxSocketState::Unknown`
            // without allocating unbounded memory or exposing raw labels.
            return None;
        }
    }
    if len <= 0 {
        return None;
    }
    let count = usize::try_from(len).ok()?;
    let slice = &buffer[..count.min(buffer.len())];
    let trimmed = slice
        .iter()
        .copied()
        .take_while(|&byte| byte != 0)
        .collect::<Vec<_>>();
    String::from_utf8(trimmed).ok()
}

fn collect_environment(
    os_release: &str,
    kernel_release: &str,
    uid: u32,
    health_apparmor: Option<&str>,
    deadline: Instant,
) -> SupportEnvironment {
    let (distro_family, release_series) = classify_distro_series(os_release);
    let kernel_series = kernel_series_from(kernel_release);
    let caller_session = CallerSessionSummary {
        desktop_family: classify_desktop_family(
            std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref(),
            std::env::var("DESKTOP_SESSION").ok().as_deref(),
        ),
        session_type: classify_session_type(
            std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
            std::env::var_os("WAYLAND_DISPLAY").is_some(),
            std::env::var_os("DISPLAY").is_some(),
        ),
        elevated_caller: uid == 0 || std::env::var_os("SUDO_UID").is_some(),
    };
    let dm_fact = crate::pamwire::login_manager_fact();
    let login_manager = classify_display_manager(dm_fact.name.as_deref(), dm_fact.recognized);
    let include_lightdm = login_manager.class == DisplayManagerClass::Lightdm;

    let pam_surfaces = summarize_pam_surfaces();
    let override_drift = map_override_drift(crate::pamwire::override_drift_summary());
    let regenerator = observe_pam_regenerator_bounded(deadline);
    let (service_manager, units) = observe_systemd_units(include_lightdm, deadline);

    let apparmor_enabled =
        read_apparmor_kernel_enabled(Path::new("/sys/module/apparmor/parameters/enabled"));
    let selinux_present = Path::new("/sys/fs/selinux").is_dir();
    let selinux_enforce = if selinux_present {
        std::fs::read_to_string("/sys/fs/selinux/enforce").ok()
    } else {
        None
    };
    let selinux_module_loaded = if selinux_present && uid == 0 {
        observe_selinux_module_bounded(deadline)
    } else {
        None
    };
    let selinux_socket_raw = if selinux_present {
        read_selinux_socket_xattr(Path::new(irlume_common::SOCKET_PATH))
    } else {
        None
    };

    SupportEnvironment {
        distro_family,
        release_series,
        kernel_series,
        caller_session,
        login_manager,
        pam: SupportPamSummary {
            surfaces: pam_surfaces,
            override_drift,
            regenerator,
        },
        service_manager,
        units,
        confinement: ConfinementSummary {
            apparmor: classify_apparmor_confinement(apparmor_enabled, health_apparmor),
            selinux_mode: classify_selinux_mode(selinux_present, selinux_enforce.as_deref()),
            selinux_module: classify_selinux_module(
                selinux_present,
                uid == 0,
                selinux_module_loaded,
            ),
            selinux_socket_label: classify_selinux_socket_label(
                selinux_present,
                selinux_socket_raw.as_deref(),
            ),
        },
    }
}

fn write_now_and_visible_history(body: &mut String, report: &SupportReport) {
    writeln!(body).unwrap();
    writeln!(body, "Now").unwrap();
    let daemon_state = report
        .readiness
        .as_ref()
        .map(|r| daemon_readiness_name(r.state))
        .unwrap_or("unknown");
    let version_note = report
        .readiness
        .as_ref()
        .map(|r| version_match_name(r.version_match))
        .unwrap_or("unknown");
    writeln!(
        body,
        "  daemon: {daemon_state} (cli/daemon versions: {version_note})"
    )
    .unwrap();
    if let Some(readiness) = &report.readiness {
        writeln!(
            body,
            "  sensors: tier={} required_pad={} capture_blocked={} split_pair_opt_in={}",
            sensor_tier_name(readiness.tier),
            required_pad_name(readiness.required_pad_ready),
            optional_bool_name(readiness.capture_blocked),
            optional_bool_name(readiness.split_trust),
        )
        .unwrap();
    }
    let mut blockers: Vec<&'static str> = Vec::new();
    if let Some(readiness) = &report.readiness {
        if readiness.capture_blocked == Some(true) {
            blockers.push("capture_blocked");
        }
        if readiness.required_pad_ready == RequiredPadState::UnavailablePasswordFallback {
            blockers.push("required_pad_unavailable");
        }
        if readiness.version_match == VersionMatch::Mismatch {
            blockers.push("version_mismatch");
        }
        if readiness.state == DaemonReadinessState::Starting {
            blockers.push("daemon_starting");
        }
    }
    if report
        .checks
        .iter()
        .any(|c| c.id == CheckId::DaemonReachable && c.state != CheckState::Pass)
    {
        blockers.push("daemon_unreachable");
    }
    if report.install_channel_observation == Some(InstallChannelObservation::Unverified) {
        blockers.push("install_channel_unverified");
    }
    if let Some(env) = &report.environment {
        if env.confinement.selinux_mode != SelinuxMode::Disabled
            && env.confinement.selinux_module == SelinuxModuleSummary::NotLoaded
        {
            blockers.push("selinux_module_not_loaded");
        }
        if env
            .pam
            .surfaces
            .iter()
            .any(|s| s.read_state != PamReadState::Readable)
        {
            blockers.push("pam_surface_unreadable");
        }
    }
    writeln!(
        body,
        "  active blockers: {}",
        if blockers.is_empty() {
            "none".to_owned()
        } else {
            blockers.join(", ")
        }
    )
    .unwrap();

    writeln!(body).unwrap();
    writeln!(body, "Visible history").unwrap();
    match &report.daemon {
        None => {
            writeln!(body, "  unavailable (daemon snapshot unavailable)").unwrap();
        }
        Some(snapshot) => {
            let mut finished_ops = std::collections::HashSet::new();
            let mut all_ops = std::collections::HashSet::new();
            let mut counts: std::collections::BTreeMap<(&'static str, &'static str), usize> =
                std::collections::BTreeMap::new();
            for event in snapshot.events() {
                all_ops.insert(event.operation_id);
                if let ShareSafeEventKind::OperationFinished { outcome } = event.kind {
                    finished_ops.insert(event.operation_id);
                    let class_name = match event.operation {
                        OperationClass::Authentication => "authentication",
                        OperationClass::Identification => "identification",
                        OperationClass::Enrollment => "enrollment",
                        OperationClass::CaptureQualification => "qualification",
                        OperationClass::CameraDiagnostics => "camera_diagnostics",
                        OperationClass::SupportProbe => "support_probe",
                        OperationClass::Status => "status",
                        OperationClass::Lifecycle => "lifecycle",
                    };
                    let outcome_name = match outcome {
                        CategoricalOutcome::Granted => "granted",
                        CategoricalOutcome::Denied => "denied",
                        CategoricalOutcome::Completed => "completed",
                        CategoricalOutcome::Failed => "failed",
                        CategoricalOutcome::Cancelled => "cancelled",
                        CategoricalOutcome::Unavailable => "unavailable",
                    };
                    *counts.entry((class_name, outcome_name)).or_insert(0) += 1;
                }
            }
            let unfinished_count = all_ops.difference(&finished_ops).count();
            if counts.is_empty() {
                writeln!(body, "  finished operations: none in visible window").unwrap();
            } else {
                let rendered = counts
                    .into_iter()
                    .map(|((class, outcome), count)| format!("{class}/{outcome}={count}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(body, "  finished operations: {rendered}").unwrap();
            }
            writeln!(body, "  unfinished visible operations: {unfinished_count}").unwrap();
            if let Some(query) = &report.event_query {
                let coverage = if query.incomplete_reasons.is_empty() {
                    "complete within window".to_owned()
                } else if query.incomplete_reasons
                    == [IncompleteCoverageReason::EvictionTrackingOverflow]
                {
                    "unknown (eviction tracking overflowed)".to_owned()
                } else {
                    let reasons = query
                        .incomplete_reasons
                        .iter()
                        .map(|r| incomplete_reason_text(*r))
                        .collect::<Vec<_>>()
                        .join("; ");
                    format!("partial ({reasons})")
                };
                writeln!(body, "  coverage: {coverage}").unwrap();
                writeln!(
                    body,
                    "  account scope: {}",
                    account_scope_text(query.account_scope)
                )
                .unwrap();
            }
        }
    }
}

pub(crate) fn render_text(report: &SupportReport) -> Result<Vec<u8>, &'static str> {
    let mut body = String::new();
    writeln!(body, "IRLUME SUPPORT REPORT").unwrap();
    writeln!(body, "Privacy: inspect before sharing. This report contains no frames, templates, credentials, usernames, raw camera serials, raw device paths, or journal prose.").unwrap();
    writeln!(body).unwrap();
    writeln!(body, "Report").unwrap();
    writeln!(body, "  schema: {}", report.report_schema).unwrap();
    writeln!(body, "  irlume: {}", report.engine_version).unwrap();
    writeln!(body, "  created UTC: {}", report.created_utc).unwrap();
    writeln!(
        body,
        "  privilege: {}",
        match report.effective_privilege {
            EffectivePrivilege::Root => "root",
            EffectivePrivilege::User => "user",
        }
    )
    .unwrap();
    write_now_and_visible_history(&mut body, report);
    writeln!(body).unwrap();
    writeln!(body, "Platform and installation").unwrap();
    writeln!(body, "  platform: {}", report.platform).unwrap();
    writeln!(body, "  kernel: {}", report.kernel_release).unwrap();
    match report.install_channel_observation {
        Some(InstallChannelObservation::Unverified) => {
            writeln!(
                body,
                "  install channel: unknown (package manager query failed or timed out)"
            )
            .unwrap();
        }
        Some(InstallChannelObservation::Partial) => {
            writeln!(
                body,
                "  install channel: {} (repository origin unverified)",
                install_channel_name(report.install_channel)
            )
            .unwrap();
        }
        Some(InstallChannelObservation::Confirmed) | None => {
            writeln!(
                body,
                "  install channel: {}",
                install_channel_name(report.install_channel)
            )
            .unwrap();
        }
    }
    for check in &report.checks {
        writeln!(
            body,
            "  check {}: {}",
            check_id_name(check.id),
            check_state_name(check.state)
        )
        .unwrap();
    }

    if let Some(readiness) = &report.readiness {
        writeln!(body).unwrap();
        writeln!(body, "Daemon readiness and inference").unwrap();
        writeln!(body, "  state: {}", daemon_readiness_name(readiness.state)).unwrap();
        writeln!(
            body,
            "  versions: cli={} daemon={} ({})",
            readiness.cli_version,
            readiness.daemon_version.as_deref().unwrap_or("unknown"),
            version_match_name(readiness.version_match),
        )
        .unwrap();
        writeln!(
            body,
            "  inference backend: configured={} active={} ({})",
            inference_backend_name(readiness.configured_backend),
            inference_backend_name(readiness.active_backend),
            backend_match_name(readiness.configured_vs_active),
        )
        .unwrap();
        writeln!(
            body,
            "  sensor tier: {} mesh={} ir_adapter={}",
            sensor_tier_name(readiness.tier),
            optional_bool_name(readiness.mesh_loaded),
            optional_bool_name(readiness.ir_adapter_loaded),
        )
        .unwrap();
        writeln!(
            body,
            "  PAD: RGB={} IR={} required={}",
            pad_state_name(readiness.rgb_pad),
            pad_state_name(readiness.ir_pad),
            required_pad_name(readiness.required_pad_ready),
        )
        .unwrap();
        if readiness.required_pad_ready == RequiredPadState::UnavailablePasswordFallback {
            writeln!(
                body,
                "  PAD note: a required PAD model is unavailable; affected face paths fall back to password (camera calibration will not resolve a PAD model failure)"
            )
            .unwrap();
        }
        writeln!(
            body,
            "  model cache: {}",
            model_cache_name(readiness.model_cache)
        )
        .unwrap();
        writeln!(
            body,
            "  capture blocked: {}",
            optional_bool_name(readiness.capture_blocked)
        )
        .unwrap();
        writeln!(
            body,
            "  running split-pair opt-in: {}",
            optional_bool_name(readiness.split_trust)
        )
        .unwrap();
    }

    if let Some(env) = &report.environment {
        writeln!(body).unwrap();
        writeln!(body, "Service, PAM, and desktop summary").unwrap();
        writeln!(
            body,
            "  distro: {} series={} kernel_series={}",
            distro_series_family_name(env.distro_family),
            env.release_series.as_deref().unwrap_or("unknown"),
            env.kernel_series.as_deref().unwrap_or("unknown"),
        )
        .unwrap();
        writeln!(
            body,
            "  caller session: desktop={} type={} elevated={}",
            desktop_family_name(env.caller_session.desktop_family),
            session_type_name(env.caller_session.session_type),
            env.caller_session.elevated_caller,
        )
        .unwrap();
        writeln!(
            body,
            "  login manager: class={} recognized={}",
            display_manager_class_name(env.login_manager.class),
            env.login_manager.recognized,
        )
        .unwrap();
        writeln!(
            body,
            "  PAM: override_drift={} regenerator={}",
            pam_override_drift_name(env.pam.override_drift),
            pam_regenerator_name(env.pam.regenerator),
        )
        .unwrap();
        if env.pam.surfaces.is_empty() {
            writeln!(body, "  PAM surfaces: none observed").unwrap();
        } else {
            for surface in &env.pam.surfaces {
                writeln!(
                    body,
                    "  PAM surface: role={} wired={} mode={} read={}",
                    pam_role_name(surface.role),
                    surface.wired,
                    surface.mode.map(pam_mode_name).unwrap_or("none"),
                    pam_read_state_name(surface.read_state),
                )
                .unwrap();
            }
        }
        writeln!(
            body,
            "  services ({}): socket={} service={} reconcile_path={} reconcile_timer={} lightdm_refresh_path={} lightdm_refresh_timer={}",
            service_manager_name(env.service_manager),
            unit_state_name(env.units.irlumed_socket),
            unit_state_name(env.units.irlumed_service),
            unit_state_name(env.units.reconcile_path),
            unit_state_name(env.units.reconcile_timer),
            unit_state_name(env.units.lightdm_refresh_path),
            unit_state_name(env.units.lightdm_refresh_timer),
        )
        .unwrap();
        writeln!(
            body,
            "  confinement: apparmor={} selinux_mode={} selinux_module={} selinux_socket={}",
            apparmor_name(env.confinement.apparmor),
            selinux_mode_name(env.confinement.selinux_mode),
            selinux_module_name(env.confinement.selinux_module),
            selinux_socket_name(env.confinement.selinux_socket_label),
        )
        .unwrap();
        if env.confinement.selinux_mode != SelinuxMode::Disabled {
            writeln!(
                body,
                "  SELinux note: socket label observation alone does not prove greeter access"
            )
            .unwrap();
        }
    }

    writeln!(body).unwrap();
    writeln!(body, "Camera context").unwrap();
    match &report.daemon {
        Some(snapshot) if snapshot.cameras().is_empty() => {
            writeln!(body, "  no sanitized camera context retained").unwrap();
        }
        Some(snapshot) => {
            let capture = snapshot.capture();
            if let Some(probe) = &report.probe {
                match classify_probe_context_provenance(probe, capture) {
                    ProbeContextProvenance::LiveProbe => {
                        writeln!(
                            body,
                            "  provenance: live_probe (age={})",
                            capture_context_age_name(
                                capture
                                    .and_then(|c| c.context_age)
                                    .unwrap_or(CaptureContextAge::CurrentOperation)
                            )
                        )
                        .unwrap();
                    }
                    ProbeContextProvenance::RetainedPrior => {
                        writeln!(
                            body,
                            "  provenance: retained from a prior operation (not sampled by this probe; age={})",
                            capture_context_age_name(
                                capture
                                    .and_then(|c| c.context_age)
                                    .unwrap_or(CaptureContextAge::Unknown)
                            )
                        )
                        .unwrap();
                    }
                    ProbeContextProvenance::Unverified => {
                        writeln!(
                            body,
                            "  provenance: provenance unverified (legacy or conflicting daemon metadata; age={})",
                            capture_context_age_name(
                                capture
                                    .and_then(|c| c.context_age)
                                    .unwrap_or(CaptureContextAge::Unknown)
                            )
                        )
                        .unwrap();
                    }
                }
            } else {
                writeln!(
                    body,
                    "  provenance: retained from an earlier operation (age={}; current connection unverified)",
                    capture_context_age_name(
                        capture
                            .and_then(|c| c.context_age)
                            .unwrap_or(CaptureContextAge::Unknown)
                    )
                )
                .unwrap();
            }
            for camera in snapshot.cameras() {
                writeln!(
                    body,
                    "  {:04x}:{:04x} {:?} interface={} speed={}Mbps generation={} serial-present={}",
                    camera.vid,
                    camera.pid,
                    camera.role,
                    camera.interface_number,
                    camera.speed_millimbps / 1_000,
                    camera.lifecycle_generation,
                    camera.serial_present
                )
                .unwrap();
                let ports = camera
                    .usb_port_chain
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(".");
                writeln!(
                    body,
                    "    transport: driver={} backend={} speed={}Mbps controller={} usb={}-{}",
                    camera.driver.as_str(),
                    camera.backend.as_str(),
                    camera.speed_millimbps / 1_000,
                    camera.controller.as_str(),
                    camera.usb_bus,
                    ports,
                )
                .unwrap();
                if let Some(uvc) = camera.uvc_descriptor {
                    let mut uvc_line = format!("    uvc: rev {}", format_usb_bcd(uvc.bcd_device));
                    if let Some(bcd_uvc) = uvc.bcd_uvc {
                        write!(uvc_line, " uvc={}", format_usb_bcd(bcd_uvc)).unwrap();
                    }
                    match uvc.ms_xu {
                        Some(xu) => {
                            let mut flags = Vec::new();
                            if xu.face_auth {
                                flags.push("face-auth");
                            }
                            if xu.metadata {
                                flags.push("metadata");
                            }
                            if xu.ir_torch {
                                flags.push("ir-torch");
                            }
                            let label = if flags.is_empty() {
                                "none".to_string()
                            } else {
                                flags.join(",")
                            };
                            write!(uvc_line, " msxu=unit{}({label})", xu.unit_id).unwrap();
                        }
                        None => {
                            uvc_line.push_str(" msxu=unavailable");
                        }
                    }
                    writeln!(body, "{uvc_line}").unwrap();
                }
                writeln!(
                    body,
                    "    tokens: descriptor={} qualification={}",
                    digest_token_text(camera.descriptor_token),
                    optional_digest_token_text(camera.qualification_token),
                )
                .unwrap();
                writeln!(
                    body,
                    "    requested: {}",
                    stream_contract_text(&camera.requested)
                )
                .unwrap();
                writeln!(
                    body,
                    "    accepted: {}",
                    stream_contract_text(&camera.accepted)
                )
                .unwrap();
            }
        }
        None => writeln!(body, "  unavailable").unwrap(),
    }

    writeln!(body).unwrap();
    writeln!(body, "Capture schedule and qualification").unwrap();
    let retained_capture = report.daemon.as_ref().and_then(SupportSnapshot::capture);
    if let Some(probe) = &report.probe {
        writeln!(
            body,
            "  probe: {} via {} ({})",
            schedule_name(probe.schedule),
            schedule_source_name(probe.source),
            probe_outcome_name(probe.outcome)
        )
        .unwrap();
        writeln!(
            body,
            "  selected: {} via {}",
            schedule_name(probe.schedule),
            schedule_source_name(probe.source),
        )
        .unwrap();
        writeln!(
            body,
            "  fallback reason: {}",
            probe
                .fallback_reason
                .map(runtime_violation_name)
                .unwrap_or("none"),
        )
        .unwrap();
        writeln!(
            body,
            "  completed route: {}",
            probe_completed_route_name(probe),
        )
        .unwrap();
        if probe_roles_not_sampled(probe) {
            writeln!(
                body,
                "  roles: probe unavailable, roles not sampled (reason={})",
                probe
                    .acquisition_failure
                    .map(acquisition_failure_name)
                    .unwrap_or("unknown"),
            )
            .unwrap();
        } else {
            writeln!(
                body,
                "  roles: RGB={} IR={}",
                role_outcome_name(probe.rgb),
                role_outcome_name(probe.ir)
            )
            .unwrap();
        }
        writeln!(body, "  last observed: {}", probe_last_observed_line(probe)).unwrap();
        match classify_probe_context_provenance(probe, retained_capture) {
            ProbeContextProvenance::LiveProbe => {
                if let Some(capture) = retained_capture {
                    writeln!(
                        body,
                        "  context source: live_probe age={}",
                        capture_context_age_name(
                            capture
                                .context_age
                                .unwrap_or(CaptureContextAge::CurrentOperation)
                        ),
                    )
                    .unwrap();
                    write_capture_qualification_details(&mut body, capture, "  ");
                }
            }
            ProbeContextProvenance::RetainedPrior => {
                writeln!(
                    body,
                    "  probe qualification: none (this probe did not publish camera context)"
                )
                .unwrap();
                if let Some(capture) = retained_capture {
                    writeln!(
                        body,
                        "  previous retained context (historical; not attributed to this probe; age={})",
                        capture_context_age_name(
                            capture.context_age.unwrap_or(CaptureContextAge::Unknown)
                        ),
                    )
                    .unwrap();
                    writeln!(
                        body,
                        "    retained schedule: {} via {}",
                        schedule_name(capture.schedule),
                        schedule_source_name(capture.source),
                    )
                    .unwrap();
                    write_capture_qualification_details(&mut body, capture, "    ");
                }
            }
            ProbeContextProvenance::Unverified => {
                writeln!(
                    body,
                    "  context source: provenance unverified (age={})",
                    capture_context_age_name(
                        retained_capture
                            .and_then(|c| c.context_age)
                            .unwrap_or(CaptureContextAge::Unknown)
                    ),
                )
                .unwrap();
                if let Some(capture) = retained_capture {
                    writeln!(
                        body,
                        "  attached qualification context (provenance unverified; not confirmed to belong to this probe)",
                    )
                    .unwrap();
                    writeln!(
                        body,
                        "    attached schedule: {} via {}",
                        schedule_name(capture.schedule),
                        schedule_source_name(capture.source),
                    )
                    .unwrap();
                    write_capture_qualification_details(&mut body, capture, "    ");
                }
            }
        }
    } else if let Some(capture) = retained_capture {
        writeln!(
            body,
            "  retained (historical): {} via {} (source={} age={}; current connection unverified)",
            schedule_name(capture.schedule),
            schedule_source_name(capture.source),
            capture_context_source_name(
                capture
                    .context_source
                    .unwrap_or(CaptureContextSource::Retained)
            ),
            capture_context_age_name(capture.context_age.unwrap_or(CaptureContextAge::Unknown)),
        )
        .unwrap();
        if let Some(snapshot) = report.daemon.as_ref() {
            if let Some(summary) = passive_last_observed_line(snapshot) {
                writeln!(body, "  last observed: {summary}").unwrap();
            }
        }
        write_capture_qualification_details(&mut body, capture, "  ");
    } else {
        writeln!(
            body,
            "  no capture decision retained (current connection unverified)"
        )
        .unwrap();
        if let Some(snapshot) = report.daemon.as_ref() {
            if let Some(summary) = passive_last_observed_line(snapshot) {
                writeln!(body, "  last observed: {summary}").unwrap();
            }
        }
    }

    if let Some(query) = &report.event_query {
        writeln!(body).unwrap();
        writeln!(body, "Event history").unwrap();
        let clamped_note = if query.clamped_to_retention {
            ", clamped to retention ceiling"
        } else {
            ""
        };
        writeln!(
            body,
            "  window: effective {} (requested {}{clamped_note}; retention ceiling {}; cap {} events; history clears on restart)",
            format_duration_ms(query.effective_since_ms),
            format_duration_ms(query.requested_since_ms),
            format_duration_ms(query.retention_ceiling_ms),
            query.max_events,
        )
        .unwrap();
        match query.daemon_uptime_ms {
            Some(uptime_ms) => {
                writeln!(body, "  daemon uptime: {}", format_duration_ms(uptime_ms)).unwrap();
            }
            None => writeln!(body, "  daemon uptime: unavailable").unwrap(),
        }
        writeln!(
            body,
            "  account scope: {}",
            account_scope_text(query.account_scope)
        )
        .unwrap();
        if query.incomplete_reasons.is_empty() {
            if query.daemon_uptime_ms.is_some() {
                writeln!(
                    body,
                    "  coverage: within daemon uptime and retention bounds"
                )
                .unwrap();
            } else {
                writeln!(
                    body,
                    "  coverage: unavailable (daemon snapshot unavailable)"
                )
                .unwrap();
            }
        } else if query.incomplete_reasons == [IncompleteCoverageReason::EvictionTrackingOverflow] {
            writeln!(
                body,
                "  coverage: unknown ({})",
                incomplete_reason_text(IncompleteCoverageReason::EvictionTrackingOverflow)
            )
            .unwrap();
        } else {
            let reasons = query
                .incomplete_reasons
                .iter()
                .map(|reason| incomplete_reason_text(*reason))
                .collect::<Vec<_>>()
                .join("; ");
            writeln!(body, "  coverage: incomplete ({reasons})").unwrap();
        }
    } else if let Some(snapshot) = &report.daemon {
        writeln!(body).unwrap();
        writeln!(body, "Event history").unwrap();
        writeln!(
            body,
            "  window: retention ceiling {}; cap {} events; history clears on restart",
            format_duration_ms(snapshot.retained_history_ms),
            snapshot
                .max_events()
                .unwrap_or(u32::try_from(MAX_SHARE_SAFE_EVENTS).unwrap_or(256)),
        )
        .unwrap();
        writeln!(
            body,
            "  daemon uptime: {}",
            format_duration_ms(snapshot.daemon_uptime_ms)
        )
        .unwrap();
        writeln!(
            body,
            "  account scope: {}",
            account_scope_text(if withholds_other_accounts(snapshot) {
                EventAccountScope::OwnAndDaemon
            } else {
                EventAccountScope::AllAccounts
            })
        )
        .unwrap();
    }

    writeln!(body).unwrap();
    writeln!(body, "Recent typed events").unwrap();
    match &report.daemon {
        Some(snapshot) => {
            if snapshot.events().is_empty() {
                writeln!(body, "  none").unwrap();
            }
            for event in snapshot.events() {
                writeln!(
                    body,
                    "  #{} age={}ms id={:?} operation={:?} {}",
                    event.sequence,
                    event.age_ms,
                    event.operation_id,
                    event.operation,
                    event_summary(&event.kind)
                )
                .unwrap();
            }
            if withholds_other_accounts(snapshot) {
                writeln!(
                    body,
                    "  events of other accounts: withheld, a report run as root lists them"
                )
                .unwrap();
            }
        }
        None => writeln!(body, "  unavailable").unwrap(),
    }

    writeln!(body).unwrap();
    writeln!(body, "Unavailable sections").unwrap();
    if report.unavailable.is_empty()
        && report
            .daemon
            .as_ref()
            .is_none_or(|snapshot| snapshot.unavailable().is_empty())
    {
        writeln!(body, "  none").unwrap();
    } else {
        for unavailable in report
            .unavailable
            .iter()
            .chain(report.daemon.iter().flat_map(|s| s.unavailable()))
        {
            writeln!(
                body,
                "  {:?}: {:?}",
                unavailable.section, unavailable.reason
            )
            .unwrap();
        }
    }
    writeln!(body).unwrap();
    writeln!(body, "Privacy checklist").unwrap();
    writeln!(body, "  [x] no images or biometric templates").unwrap();
    writeln!(body, "  [x] no credentials or account/profile names").unwrap();
    writeln!(
        body,
        "  [x] no raw device paths, serials, emitter payloads, or journals"
    )
    .unwrap();
    writeln!(body, "{}", authentication_checklist_line(report)).unwrap();

    if body.len() as u64 > MAX_REPORT_BYTES.saturating_sub(96) {
        return Err("support report exceeds 1 MiB");
    }
    let digest = irlume_common::sha256_hex(body.as_bytes());
    writeln!(body, "SHA-256 (body): {digest}").unwrap();
    if body.len() as u64 > MAX_REPORT_BYTES {
        return Err("support report exceeds 1 MiB");
    }
    Ok(body.into_bytes())
}

/// Drop guard around [`SecureArtifact`] that unlinks the staged `.partial` file
/// on any early return, render/write/commit error, or unwind.
struct StagedArtifact {
    inner: Option<SecureArtifact>,
}

impl StagedArtifact {
    fn new(artifact: SecureArtifact) -> Self {
        Self {
            inner: Some(artifact),
        }
    }

    #[cfg(test)]
    fn partial_path(&self) -> Option<&Path> {
        self.inner.as_ref().map(SecureArtifact::partial_path)
    }

    fn write_chunk(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.inner
            .as_mut()
            .ok_or_else(|| std::io::Error::other("staged artifact already consumed"))?
            .write_chunk(bytes)
    }

    fn commit(mut self) -> std::io::Result<irlume_common::artifact::PublishedArtifact> {
        let artifact = self
            .inner
            .take()
            .ok_or_else(|| std::io::Error::other("staged artifact already consumed"))?;
        let partial_path = artifact.partial_path().to_path_buf();
        let result = artifact.commit();
        if result.is_err() {
            let _ = std::fs::remove_file(&partial_path);
        }
        result
    }
}

impl Drop for StagedArtifact {
    fn drop(&mut self) {
        if let Some(artifact) = self.inner.take() {
            let partial_path = artifact.partial_path().to_path_buf();
            drop(artifact);
            let _ = std::fs::remove_file(&partial_path);
        }
    }
}

/// Validate and stage the output file BEFORE issuing any live daemon probe
/// (R2-DIAG-IMP-011). Rejects occupied destinations (including symlinks),
/// missing/unwritable parents, and unsupported filesystems with zero probes.
fn prepare_output_artifact(output: &Path) -> Result<StagedArtifact, String> {
    if std::fs::symlink_metadata(output).is_ok() {
        return Err(format!("{}: output file already exists", output.display()));
    }
    SecureArtifact::create(output, MAX_REPORT_BYTES)
        .map(StagedArtifact::new)
        .map_err(|error| format!("{}: {error}", output.display()))
}

fn publish_prepared(
    report: SupportReport,
    mut artifact: StagedArtifact,
    output: &Path,
) -> Result<(PathBuf, Option<String>, String), String> {
    let bytes = render_text(&report).map_err(str::to_owned)?;
    artifact
        .write_chunk(&bytes)
        .map_err(|error| format!("{}: {error}", output.display()))?;
    let published = artifact
        .commit()
        .map_err(|error| format!("{}: {error}", output.display()))?;
    let committed_text = String::from_utf8_lossy(&bytes).into_owned();
    Ok((
        published.final_path,
        published.durability_warning,
        committed_text,
    ))
}

fn run_with_collector<F>(args: &[String], uid: u32, collect_fn: F) -> ExitCode
where
    F: FnOnce(SinceWindow, bool) -> SupportReport,
{
    let parsed = match parse_human_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("irlume support-report: {message}");
            return ExitCode::from(2);
        }
    };
    if parsed.probe && uid != 0 {
        eprintln!("irlume support-report: --probe requires root because it activates the camera and IR emitter");
        return ExitCode::from(2);
    }
    let output = parsed.output.unwrap_or_else(default_output_path);
    // Validate and prepare destination BEFORE activating any live probe.
    let artifact = match prepare_output_artifact(&output) {
        Ok(artifact) => artifact,
        Err(message) => {
            eprintln!("irlume support-report: {message}");
            return ExitCode::FAILURE;
        }
    };
    if parsed.probe {
        eprintln!("irlume support-report: probe requested; the camera and IR emitter may activate");
    }
    let report = collect_fn(parsed.since, parsed.probe);
    let probe_outcome_line = parsed.probe.then(|| match report.probe.as_ref() {
        Some(probe) => format!("Probe outcome: {}", probe_last_observed_line(probe)),
        None => "Probe outcome: unavailable (daemon did not return a probe result)".into(),
    });
    let who = report_run(&report, parsed.probe);
    match publish_prepared(report, artifact, &output) {
        Ok((path, durability_warning, _committed_text)) => {
            if let Some(line) = probe_outcome_line {
                println!("{line}");
            }
            if let Some(warning) = durability_warning {
                eprintln!("irlume support-report: durability warning: {warning}");
            }
            println!(
                "Support report created: {}",
                where_to_report::display_path(&path, &where_to_report::display_homes())
            );
            println!("Inspect it before sharing.");
            print!("{}", where_to_report::after_support_report(who));
            ExitCode::SUCCESS
        }
        Err(message) => {
            if let Some(line) = probe_outcome_line {
                eprintln!("irlume support-report: {line}");
            }
            eprintln!("irlume support-report: {message}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    run_with_collector(args, effective_uid(), collect_window)
}

/// Output of [`create_read_only_default`], carrying any durability warning and
/// the exact committed report body as structured data so the TUI never writes
/// raw `eprintln!` onto the alt-screen or reopens the file by path (TOCTOU).
pub(crate) struct Created {
    pub(crate) path: PathBuf,
    pub(crate) who: ReportRun,
    pub(crate) durability_warning: Option<String>,
    pub(crate) committed_text: String,
}

/// The TUI's report: the default history, no probe, in the working
/// directory. Returns the written path, who made the report, any
/// durability warning, and the exact committed text so callers can display it
/// cleanly without reopening by pathname.
pub(crate) fn create_read_only_default() -> Result<Created, String> {
    let output = default_output_path();
    let artifact = prepare_output_artifact(&output)?;
    let report = collect(Duration::from_millis(DEFAULT_HISTORY_MS), false);
    let who = report_run(&report, false);
    publish_prepared(report, artifact, &output).map(|(path, durability_warning, committed_text)| {
        Created {
            path,
            who,
            durability_warning,
            committed_text,
        }
    })
}

/// Who made `report` and which other accounts' events it lists, from the
/// same decision its privacy checklist line makes. A current irlumed marks
/// the snapshot of every reader but root as withholding other accounts'
/// events. A snapshot without that mark is root's, or an ordinary user's
/// from an older irlumed, and can list every account's events whatever it
/// holds: with no authentication or status event it is `OtherEvents`.
pub(crate) fn report_run(report: &SupportReport, probe: bool) -> ReportRun {
    // A snapshot whose recent events are not marked as withheld lists every
    // account's: root's view of a current irlumed, or any caller's view of
    // an older one.
    let every_account = report
        .daemon
        .as_ref()
        .is_some_and(|snapshot| !withholds_other_accounts(snapshot));
    let other_accounts = match authentication_timeline(report) {
        AuthenticationTimeline::EveryAccount => OtherAccounts::Authentications,
        AuthenticationTimeline::OlderDaemonStatusEvents => OtherAccounts::StatusEvents,
        AuthenticationTimeline::NoAuthentications | AuthenticationTimeline::ThisAccount => {
            if every_account {
                OtherAccounts::OtherEvents
            } else {
                OtherAccounts::Nothing
            }
        }
    };
    match report.effective_privilege {
        EffectivePrivilege::Root => ReportRun::Root {
            other_accounts,
            probe,
        },
        EffectivePrivilege::User => ReportRun::User { other_accounts },
    }
}

struct HumanArgs {
    output: Option<PathBuf>,
    since: SinceWindow,
    probe: bool,
}

fn validate_output_arg(value: &str) -> Result<PathBuf, &'static str> {
    if value.starts_with('-') || value.is_empty() {
        return Err("--output requires a path");
    }
    Ok(PathBuf::from(value))
}

fn parse_human_args(args: &[String]) -> Result<HumanArgs, &'static str> {
    if args.first().map(String::as_str) != Some("support-report") {
        return Err("invalid command");
    }
    let mut output = None;
    let mut since = None;
    let mut probe = false;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--probe" if !probe => {
                probe = true;
                index += 1;
            }
            "--output" if output.is_none() => {
                let value = args.get(index + 1).ok_or("--output requires a path")?;
                output = Some(validate_output_arg(value)?);
                index += 2;
            }
            value if value.starts_with("--output=") && output.is_none() => {
                let value = value.strip_prefix("--output=").unwrap_or("");
                output = Some(validate_output_arg(value)?);
                index += 1;
            }
            "--since" if since.is_none() => {
                let value = args.get(index + 1).ok_or("--since requires a duration")?;
                since = Some(parse_since_window(Some(value))?);
                index += 2;
            }
            value if value.starts_with("--since=") && since.is_none() => {
                let raw = value.strip_prefix("--since=").unwrap_or("");
                since = Some(parse_since_window(Some(raw))?);
                index += 1;
            }
            "--json" | "--contract" => {
                return Err("machine flags must use `support-report --json --contract 1`");
            }
            _ => {
                return Err(
                    "usage: irlume support-report [--output FILE.txt] [--since 10m] [--probe]",
                )
            }
        }
    }
    if output
        .as_deref()
        .is_some_and(|path| path.extension().and_then(|s| s.to_str()) != Some("txt"))
    {
        return Err("--output must end in .txt");
    }
    Ok(HumanArgs {
        output,
        since: since.unwrap_or_else(SinceWindow::default_window),
        probe,
    })
}

fn default_output_path() -> PathBuf {
    PathBuf::from(format!("irlume-support-{}.txt", utc_filename_timestamp()))
}

pub(crate) fn effective_uid() -> u32 {
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "libc has no safe uid wrapper"
    )]
    unsafe {
        libc::geteuid()
    }
}

fn utc_timestamp() -> String {
    format_utc("%Y-%m-%dT%H:%M:%SZ").unwrap_or_else(|| "unknown".into())
}

pub(crate) fn utc_filename_timestamp() -> String {
    format_utc("%Y%m%d-%H%M%S").unwrap_or_else(|| "unknown-time".into())
}

fn format_utc(format: &str) -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let seconds = libc::time_t::try_from(now.as_secs()).ok()?;
    let mut broken_down = std::mem::MaybeUninit::<libc::tm>::uninit();
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "validated libc pointers and buffer"
    )]
    let result = unsafe { libc::gmtime_r(&seconds, broken_down.as_mut_ptr()) };
    if result.is_null() {
        return None;
    }
    // SAFETY: `gmtime_r` returned this exact non-null destination pointer, so
    // it initialized the `tm` value before we read it.
    let broken_down = unsafe { broken_down.assume_init() };
    let format = std::ffi::CString::new(format).ok()?;
    let mut buffer = [0_u8; 32];
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "validated libc pointers and buffer"
    )]
    let written = unsafe {
        libc::strftime(
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            format.as_ptr(),
            &broken_down,
        )
    };
    (written > 0).then(|| String::from_utf8_lossy(&buffer[..written]).into_owned())
}

fn kernel_release() -> String {
    let mut name = std::mem::MaybeUninit::<libc::utsname>::uninit();
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "libc initializes utsname on success"
    )]
    if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
        return "unknown".into();
    }
    // SAFETY: `uname` returned success, which initializes the complete struct.
    let name = unsafe { name.assume_init() };
    // SAFETY: a successful `uname` supplies a NUL-terminated `release` array.
    let release = unsafe { std::ffi::CStr::from_ptr(name.release.as_ptr()) }.to_string_lossy();
    let sanitized: String = release
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || "._+-".contains(*character))
        .take(96)
        .collect();
    if sanitized.is_empty() {
        "unknown".into()
    } else {
        sanitized
    }
}

fn check_id_name(value: CheckId) -> &'static str {
    match value {
        CheckId::PlatformSupported => "platform_supported",
        CheckId::InstallChannel => "install_channel",
        CheckId::DaemonReachable => "daemon_reachable",
        CheckId::TpmPresent => "tpm_present",
        CheckId::SecureBoot => "secure_boot",
    }
}

fn check_state_name(value: CheckState) -> &'static str {
    match value {
        CheckState::Pass => "pass",
        CheckState::Warn => "warn",
        CheckState::Fail => "fail",
        CheckState::Unknown => "unknown",
        CheckState::Info => "info",
    }
}

fn install_channel_name(value: InstallChannel) -> &'static str {
    match value {
        InstallChannel::FedoraCopr => "fedora_copr",
        InstallChannel::FedoraCoprNightly => "fedora_copr_nightly",
        InstallChannel::LocalRpm => "local_rpm",
        InstallChannel::UbuntuPpa => "ubuntu_ppa",
        InstallChannel::UbuntuPpaNightly => "ubuntu_ppa_nightly",
        InstallChannel::LocalDeb => "local_deb",
        InstallChannel::ArchPackage => "arch_package",
        InstallChannel::ArchGit => "arch_git",
        InstallChannel::Source => "source",
    }
}

fn probe_outcome_name(value: ProbeOutcome) -> &'static str {
    match value {
        ProbeOutcome::Captured => "captured",
        ProbeOutcome::FallbackCaptured => "fallback_captured",
        ProbeOutcome::RgbOnlyCaptured => "rgb_only_captured",
        ProbeOutcome::Unavailable => "unavailable",
        ProbeOutcome::Failed => "failed",
    }
}

fn role_outcome_name(value: ProbeRoleOutcome) -> &'static str {
    match value {
        ProbeRoleOutcome::Captured => "captured",
        ProbeRoleOutcome::Missing => "missing",
        ProbeRoleOutcome::Failed => "failed",
    }
}

fn digest_token_text(value: DigestToken) -> String {
    value
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn optional_digest_token_text(value: Option<DigestToken>) -> String {
    value.map_or_else(|| "none".into(), digest_token_text)
}

fn write_capture_qualification_details(body: &mut String, capture: &CaptureStatus, indent: &str) {
    writeln!(
        body,
        "{indent}qualification: {} reason={}",
        qualification_state_name(capture.qualification_state),
        capture
            .qualification_reason
            .map(qualification_reason_name)
            .unwrap_or("none"),
    )
    .unwrap();
    writeln!(
        body,
        "{indent}contexts: runtime={} qualification={} degradation={}",
        optional_digest_token_text(capture.runtime_context),
        optional_digest_token_text(capture.qualification_context),
        capture
            .runtime_degradation
            .map(runtime_violation_name)
            .unwrap_or("none"),
    )
    .unwrap();
    write_rate_shortfall_section_indented(
        body,
        indent,
        "authoritative",
        capture.authoritative_rate_shortfalls.as_ref(),
    );
    write_rate_shortfall_section_indented(
        body,
        indent,
        "latest-attempt",
        capture.latest_attempt_rate_shortfalls.as_ref(),
    );
}

fn write_rate_shortfall_role_indented(
    body: &mut String,
    indent: &str,
    arm: &str,
    role: &str,
    evidence: &RateShortfallEvidence,
) {
    let plural = if evidence.failure_count == 1 { "" } else { "s" };
    writeln!(
        body,
        "{indent}  {arm} {role}: {} shortfall{plural}, worst delivered {}/{} fps, required {}/{} fps, tolerance {}%, window {} deltas over {}us",
        evidence.failure_count,
        evidence.delivered_num,
        evidence.delivered_den,
        evidence.floor_num,
        evidence.floor_den,
        evidence.tolerance_percent,
        evidence.window_count,
        evidence.window_span_us,
    )
    .unwrap();
}

fn write_rate_shortfall_arm_indented(
    body: &mut String,
    indent: &str,
    arm: &str,
    evidence: Option<&RateShortfallsByRole>,
) {
    let Some(evidence) = evidence else {
        writeln!(body, "{indent}  {arm}: legacy unknown").unwrap();
        return;
    };
    if evidence.rgb.is_none() && evidence.ir.is_none() {
        writeln!(
            body,
            "{indent}  {arm}: measured, no delivered-rate shortfalls"
        )
        .unwrap();
        return;
    }
    if let Some(rgb) = &evidence.rgb {
        write_rate_shortfall_role_indented(body, indent, arm, "RGB", rgb);
    }
    if let Some(ir) = &evidence.ir {
        write_rate_shortfall_role_indented(body, indent, arm, "IR", ir);
    }
}

fn write_rate_shortfall_section_indented(
    body: &mut String,
    indent: &str,
    authority: &str,
    evidence: Option<&RateShortfallsByArm>,
) {
    let Some(evidence) = evidence else {
        writeln!(body, "{indent}{authority} rate shortfalls: unavailable").unwrap();
        return;
    };
    writeln!(body, "{indent}{authority} rate shortfalls").unwrap();
    write_rate_shortfall_arm_indented(body, indent, "sequential", evidence.sequential.as_ref());
    write_rate_shortfall_arm_indented(body, indent, "concurrent", evidence.concurrent.as_ref());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProbeContextProvenance {
    /// Affirmative daemon metadata proves this probe produced the context.
    LiveProbe,
    /// Affirmative daemon metadata proves this probe did not produce context
    /// (or the attached context came from an earlier retained operation).
    RetainedPrior,
    /// Legacy reply lacking affirmative provenance markers, or conflicting
    /// markers between `context_produced` and `context_source` (R2-DIAG-BUG-008).
    Unverified,
}

fn classify_probe_context_provenance(
    probe: &SupportProbeResult,
    capture: Option<&CaptureStatus>,
) -> ProbeContextProvenance {
    let source = capture.and_then(|c| c.context_source);
    match (probe.context_produced, source) {
        // Contradictory metadata must never be promoted to live_probe.
        (Some(true), Some(CaptureContextSource::Retained))
        | (Some(false), Some(CaptureContextSource::LiveProbe)) => {
            ProbeContextProvenance::Unverified
        }
        (Some(false), _) | (_, Some(CaptureContextSource::Retained)) => {
            ProbeContextProvenance::RetainedPrior
        }
        (Some(true), _) | (_, Some(CaptureContextSource::LiveProbe)) => {
            ProbeContextProvenance::LiveProbe
        }
        (None, None | Some(CaptureContextSource::Unknown)) => match probe.outcome {
            ProbeOutcome::Failed | ProbeOutcome::Unavailable => {
                ProbeContextProvenance::RetainedPrior
            }
            ProbeOutcome::Captured
            | ProbeOutcome::FallbackCaptured
            | ProbeOutcome::RgbOnlyCaptured => ProbeContextProvenance::Unverified,
        },
    }
}

fn probe_roles_not_sampled(probe: &SupportProbeResult) -> bool {
    probe.roles_sampled == Some(false)
        || probe.acquisition_failure.is_some()
        || (probe.roles_sampled.is_none()
            && probe.outcome == ProbeOutcome::Unavailable
            && probe.rgb == ProbeRoleOutcome::Missing
            && probe.ir == ProbeRoleOutcome::Missing)
}

fn probe_completed_route_name(probe: &SupportProbeResult) -> &'static str {
    if matches!(
        probe.outcome,
        ProbeOutcome::Failed | ProbeOutcome::Unavailable
    ) {
        return "unknown";
    }
    if let Some(route) = probe.completed_route {
        return completed_route_name(route);
    }
    match probe.outcome {
        ProbeOutcome::FallbackCaptured => "sequential",
        ProbeOutcome::RgbOnlyCaptured => "rgb_only",
        ProbeOutcome::Captured => schedule_name(probe.schedule),
        ProbeOutcome::Failed | ProbeOutcome::Unavailable => "unknown",
    }
}

fn probe_last_observed_line(probe: &SupportProbeResult) -> String {
    if probe_roles_not_sampled(probe) {
        let reason = probe
            .acquisition_failure
            .map(acquisition_failure_name)
            .unwrap_or("unknown");
        return format!(
            "probe unavailable ({reason}); roles not sampled; current connection unverified"
        );
    }
    let selected = schedule_name(probe.schedule);
    match probe.outcome {
        ProbeOutcome::Captured => format!(
            "{selected} selected; {} capture completed",
            probe_completed_route_name(probe)
        ),
        ProbeOutcome::FallbackCaptured => format!(
            "{selected} selected; {}; {} capture completed",
            probe
                .fallback_reason
                .map(runtime_violation_name)
                .unwrap_or("fallback"),
            probe_completed_route_name(probe)
        ),
        ProbeOutcome::RgbOnlyCaptured => {
            "rgb_only selected; rgb_only capture completed (IR missing)".into()
        }
        ProbeOutcome::Failed => match probe.fallback_reason {
            Some(reason) => format!(
                "{selected} selected; {}; capture failed (completed route unknown)",
                runtime_violation_name(reason)
            ),
            None => format!("{selected} selected; capture failed (completed route unknown)"),
        },
        ProbeOutcome::Unavailable => {
            format!("{selected} selected; probe unavailable (completed route unknown)")
        }
    }
}

fn passive_last_observed_line(snapshot: &SupportSnapshot) -> Option<String> {
    let target_op = snapshot.events().iter().rev().find_map(|event| {
        matches!(
            event.kind,
            ShareSafeEventKind::CaptureScheduleSelected { .. }
        )
        .then_some(event.operation_id)
    })?;
    // Follow the same segment boundary rule as `trace.rs`: each
    // `CaptureScheduleSelected` starts a new capture segment, clearing any
    // earlier segment's fallback marker (R2-DIAG-BUG-007).
    let mut selected = None;
    let mut any_fallback = None;
    let mut active_fallback = None;
    let mut finished = None;
    for event in snapshot
        .events()
        .iter()
        .filter(|event| event.operation_id == target_op)
    {
        match event.kind {
            ShareSafeEventKind::CaptureScheduleSelected { schedule, .. } => {
                selected = Some(schedule);
                // A subsequent schedule marker closes any prior fallback window
                // (for example, standalone RGB self-heal recapture re-emitting
                // Concurrent before later attempts).
                active_fallback = None;
            }
            ShareSafeEventKind::CaptureFallback { reason } => {
                if any_fallback.is_none() {
                    any_fallback = Some(reason);
                }
                if active_fallback.is_none() {
                    active_fallback = Some(reason);
                }
            }
            ShareSafeEventKind::OperationFinished { outcome } => {
                finished = Some(outcome);
            }
            ShareSafeEventKind::LifecycleChanged { .. }
            | ShareSafeEventKind::QualificationChanged { .. } => {}
        }
    }
    let selected = selected?;
    let selected_label = schedule_name(selected);
    let mut parts = vec![format!("{selected_label} selected")];
    if let Some(reason) = active_fallback.or(any_fallback) {
        parts.push(format!("fallback {}", runtime_violation_name(reason)));
    }
    match finished {
        Some(CategoricalOutcome::Granted | CategoricalOutcome::Completed) => {
            if active_fallback.is_some() {
                // Share-safe passive events do not record post-fallback frame
                // delivery, so never upgrade fallback + Completed into
                // "sequential fallback completed" (R2-DIAG-BUG-007).
                parts.push("fallback requested; operation completed; delivery unverified".into());
            } else {
                parts.push("operation completed".into());
            }
        }
        Some(CategoricalOutcome::Denied) => {
            parts.push("operation completed (denied)".into());
        }
        Some(CategoricalOutcome::Failed) => {
            parts.push("operation failed (completed route unknown)".into());
        }
        Some(CategoricalOutcome::Cancelled) => {
            parts.push("operation cancelled (completed route unknown)".into());
        }
        Some(CategoricalOutcome::Unavailable) => {
            parts.push("operation unavailable (completed route unknown)".into());
        }
        None => {
            parts.push("completion not observed in window".into());
        }
    }
    Some(format!(
        "{}. Current connection unverified.",
        parts.join("; ")
    ))
}

fn format_duration_ms(ms: u64) -> String {
    if ms >= 60_000 && ms % 60_000 == 0 {
        let minutes = ms / 60_000;
        if minutes >= 60 && minutes % 60 == 0 {
            format!("{}h", minutes / 60)
        } else {
            format!("{minutes}m")
        }
    } else if ms >= 1_000 && ms % 1_000 == 0 {
        format!("{}s", ms / 1_000)
    } else if ms >= 1_000 {
        format!("{}s {}ms", ms / 1_000, ms % 1_000)
    } else {
        format!("{ms}ms")
    }
}

fn capture_context_source_name(value: CaptureContextSource) -> &'static str {
    match value {
        CaptureContextSource::LiveProbe => "live_probe",
        CaptureContextSource::Retained => "retained",
        CaptureContextSource::Unknown => "unknown",
    }
}

fn capture_context_age_name(value: CaptureContextAge) -> &'static str {
    match value {
        CaptureContextAge::CurrentOperation => "current_operation",
        CaptureContextAge::Under1m => "<1m",
        CaptureContextAge::Minutes1To5 => "1-5m",
        CaptureContextAge::Minutes5To30 => "5-30m",
        CaptureContextAge::Over30m => ">30m",
        CaptureContextAge::Unknown => "unknown",
    }
}

fn completed_route_name(value: ProbeCompletedRoute) -> &'static str {
    match value {
        ProbeCompletedRoute::Concurrent => "concurrent",
        ProbeCompletedRoute::Sequential => "sequential",
        ProbeCompletedRoute::RgbOnly => "rgb_only",
        ProbeCompletedRoute::Unknown => "unknown",
    }
}

fn acquisition_failure_name(value: ProbeAcquisitionFailure) -> &'static str {
    match value {
        ProbeAcquisitionFailure::LeaseDeadlineExpired => "lease_deadline_expired",
        ProbeAcquisitionFailure::StaleInventory => "stale_inventory",
        ProbeAcquisitionFailure::UnknownEndpoint => "unknown_endpoint",
        ProbeAcquisitionFailure::SplitPhysicalCamera => "split_physical_camera",
        ProbeAcquisitionFailure::SplitActivationDisabled => "split_activation_disabled",
        ProbeAcquisitionFailure::SplitRequiresSequential => "split_requires_sequential",
        ProbeAcquisitionFailure::LeaseAuthorityUnavailable => "lease_authority_unavailable",
        ProbeAcquisitionFailure::InvalidEndpoint => "invalid_endpoint",
        ProbeAcquisitionFailure::Other => "other",
        ProbeAcquisitionFailure::Unknown => "unknown",
    }
}

fn account_scope_text(value: EventAccountScope) -> &'static str {
    match value {
        EventAccountScope::OwnAndDaemon => {
            "this account and daemon-wide events (other accounts withheld)"
        }
        EventAccountScope::AllAccounts => "all accounts (root view or older daemon)",
        EventAccountScope::Unknown => "unknown (daemon snapshot unavailable)",
    }
}

fn incomplete_reason_text(value: IncompleteCoverageReason) -> &'static str {
    match value {
        IncompleteCoverageReason::ClampedToRetentionCeiling => {
            "requested window clamped to retention ceiling"
        }
        IncompleteCoverageReason::DaemonStartedWithinWindow => {
            "daemon started within requested window"
        }
        IncompleteCoverageReason::EventCapReached => "event retention cap reached",
        IncompleteCoverageReason::EvictionTrackingOverflow => {
            "daemon eviction tracking overflowed within window; earlier events may have been omitted"
        }
    }
}

fn daemon_readiness_name(value: DaemonReadinessState) -> &'static str {
    match value {
        DaemonReadinessState::Ready => "ready",
        DaemonReadinessState::Starting => "starting",
        DaemonReadinessState::Unknown => "unknown",
    }
}

fn version_match_name(value: VersionMatch) -> &'static str {
    match value {
        VersionMatch::Match => "match",
        VersionMatch::Mismatch => "mismatch",
        VersionMatch::Unknown => "unknown",
    }
}

fn inference_backend_name(value: InferenceBackendState) -> &'static str {
    match value {
        InferenceBackendState::Hybrid => "hybrid",
        InferenceBackendState::Litert => "litert",
        InferenceBackendState::Unknown => "unknown",
    }
}

fn backend_match_name(value: BackendMatchState) -> &'static str {
    match value {
        BackendMatchState::Match => "match",
        BackendMatchState::Differs => "differs",
        BackendMatchState::SelectionChanged => "selection_changed",
        BackendMatchState::Unknown => "unknown",
    }
}

fn sensor_tier_name(value: SensorTierState) -> &'static str {
    match value {
        SensorTierState::Secure => "secure",
        SensorTierState::Convenience => "convenience",
        SensorTierState::None => "none",
        SensorTierState::Unknown => "unknown",
    }
}

fn pad_state_name(value: PadState) -> &'static str {
    match value {
        PadState::Loaded => "loaded",
        PadState::Disabled => "disabled",
        PadState::Missing => "missing",
        PadState::LoadFailed => "load_failed",
        PadState::Unknown => "unknown",
    }
}

fn required_pad_name(value: RequiredPadState) -> &'static str {
    match value {
        RequiredPadState::Ready => "ready",
        RequiredPadState::UnavailablePasswordFallback => "unavailable_password_fallback",
        RequiredPadState::NotApplicable => "not_applicable",
        RequiredPadState::Unknown => "unknown",
    }
}

fn model_cache_name(value: ModelCacheState) -> &'static str {
    match value {
        ModelCacheState::Active => "active",
        ModelCacheState::ActiveFsverity => "active_fsverity",
        ModelCacheState::Disabled => "disabled",
        ModelCacheState::Fallback => "fallback",
        ModelCacheState::NotApplicable => "not_applicable",
        ModelCacheState::Unknown => "unknown",
    }
}

fn optional_bool_name(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

fn distro_series_family_name(value: DistroSeriesFamily) -> &'static str {
    match value {
        DistroSeriesFamily::Fedora => "fedora",
        DistroSeriesFamily::Ubuntu => "ubuntu",
        DistroSeriesFamily::Debian => "debian",
        DistroSeriesFamily::Arch => "arch",
        DistroSeriesFamily::Nixos => "nixos",
        DistroSeriesFamily::OtherUnknown => "other_unknown",
    }
}

fn desktop_family_name(value: DesktopFamily) -> &'static str {
    match value {
        DesktopFamily::Kde => "kde",
        DesktopFamily::Gnome => "gnome",
        DesktopFamily::Cosmic => "cosmic",
        DesktopFamily::Cinnamon => "cinnamon",
        DesktopFamily::Xfce => "xfce",
        DesktopFamily::Mate => "mate",
        DesktopFamily::Hyprland => "hyprland",
        DesktopFamily::Sway => "sway",
        DesktopFamily::Wlroots => "wlroots",
        DesktopFamily::Other => "other",
        DesktopFamily::Unknown => "unknown",
    }
}

fn session_type_name(value: SessionType) -> &'static str {
    match value {
        SessionType::Wayland => "wayland",
        SessionType::X11 => "x11",
        SessionType::Tty => "tty",
        SessionType::Headless => "headless",
        SessionType::Unknown => "unknown",
    }
}

fn display_manager_class_name(value: DisplayManagerClass) -> &'static str {
    match value {
        DisplayManagerClass::Sddm => "sddm",
        DisplayManagerClass::PlasmaLoginManager => "plasma_login_manager",
        DisplayManagerClass::Gdm => "gdm",
        DisplayManagerClass::Lightdm => "lightdm",
        DisplayManagerClass::Greetd => "greetd",
        DisplayManagerClass::CosmicGreeter => "cosmic_greeter",
        DisplayManagerClass::Ly => "ly",
        DisplayManagerClass::OtherUnrecognized => "other_unrecognized",
        DisplayManagerClass::Unknown => "unknown",
    }
}

fn pam_role_name(value: PamRole) -> &'static str {
    match value {
        PamRole::Login => "login",
        PamRole::LoginFingerprint => "login_fingerprint",
        PamRole::Lock => "lock",
        PamRole::Sudo => "sudo",
        PamRole::Polkit => "polkit",
    }
}

fn pam_mode_name(value: PamMode) -> &'static str {
    match value {
        PamMode::FaceFirst => "face_first",
        PamMode::OnDemand => "on_demand",
        PamMode::Keyring => "keyring",
        PamMode::Verify => "verify",
    }
}

fn pam_read_state_name(value: PamReadState) -> &'static str {
    match value {
        PamReadState::Readable => "readable",
        PamReadState::NonUtf8 => "non_utf8",
        PamReadState::Unreadable => "unreadable",
    }
}

fn pam_override_drift_name(value: PamOverrideDriftState) -> &'static str {
    match value {
        PamOverrideDriftState::None => "none",
        PamOverrideDriftState::InSync => "in_sync",
        PamOverrideDriftState::Drifted => "drifted",
        PamOverrideDriftState::Unknown => "unknown",
    }
}

fn pam_regenerator_name(value: PamRegeneratorState) -> &'static str {
    match value {
        PamRegeneratorState::Authselect => "authselect",
        PamRegeneratorState::PamAuthUpdate => "pam_auth_update",
        PamRegeneratorState::None => "none",
        PamRegeneratorState::Unknown => "unknown",
    }
}

fn service_manager_name(value: ServiceManagerState) -> &'static str {
    match value {
        ServiceManagerState::Systemd => "systemd",
        ServiceManagerState::NonSystemd => "non_systemd",
        ServiceManagerState::Unknown => "unknown",
    }
}

fn unit_state_name(value: UnitState) -> &'static str {
    match value {
        UnitState::Active => "active",
        UnitState::Activating => "activating",
        UnitState::Inactive => "inactive",
        UnitState::Disabled => "disabled",
        UnitState::Masked => "masked",
        UnitState::Failed => "failed",
        UnitState::NotFound => "not_found",
        UnitState::NotApplicable => "not_applicable",
        UnitState::UnsupportedHost => "unsupported_host",
        UnitState::Unknown => "unknown",
    }
}

fn apparmor_name(value: AppArmorConfinement) -> &'static str {
    match value {
        AppArmorConfinement::Enforce => "enforce",
        AppArmorConfinement::Complain => "complain",
        AppArmorConfinement::Unconfined => "unconfined",
        AppArmorConfinement::OtherConfined => "other_confined",
        AppArmorConfinement::Disabled => "disabled",
        AppArmorConfinement::Unknown => "unknown",
    }
}

fn selinux_mode_name(value: SelinuxMode) -> &'static str {
    match value {
        SelinuxMode::Enforcing => "enforcing",
        SelinuxMode::Permissive => "permissive",
        SelinuxMode::Disabled => "disabled",
        SelinuxMode::Unknown => "unknown",
    }
}

fn selinux_module_name(value: SelinuxModuleSummary) -> &'static str {
    match value {
        SelinuxModuleSummary::Loaded => "loaded",
        SelinuxModuleSummary::NotLoaded => "not_loaded",
        SelinuxModuleSummary::UnknownRequiresRoot => "unknown_requires_root",
        SelinuxModuleSummary::NotApplicable => "not_applicable",
        SelinuxModuleSummary::Unknown => "unknown",
    }
}

fn selinux_socket_name(value: SelinuxSocketState) -> &'static str {
    match value {
        SelinuxSocketState::ExpectedType => "expected_type",
        SelinuxSocketState::OtherType => "other_type",
        SelinuxSocketState::NotApplicable => "not_applicable",
        SelinuxSocketState::Unknown => "unknown",
    }
}

fn stream_contract_text(value: &ExactStreamContract) -> String {
    let fourcc = std::str::from_utf8(value.fourcc.as_bytes()).unwrap_or("????");
    format!(
        "{}x{} {} interval={}/{}",
        value.width,
        value.height,
        fourcc,
        value.interval.numerator.get(),
        value.interval.denominator.get(),
    )
}

/// Whether the daemon left other accounts' operations out of the recent
/// events: it marks recent events `NotAuthorized` for every reader but root.
/// An older daemon does not, and lists every account's.
fn withholds_other_accounts(snapshot: &SupportSnapshot) -> bool {
    snapshot.unavailable().iter().any(|unavailable| {
        unavailable.section == SupportSection::RecentEvents
            && unavailable.reason == UnavailableReason::NotAuthorized
    })
}

/// What the recent events say about authentications, and whose.
enum AuthenticationTimeline {
    /// No daemon section, or no authentication and no status event that
    /// may stand for one.
    NoAuthentications,
    /// Status events from a daemon that did not withhold other accounts'.
    OlderDaemonStatusEvents,
    /// Authentications, with other accounts' withheld.
    ThisAccount,
    /// Authentications, none withheld: root's view, or an older daemon's.
    EveryAccount,
}

/// The authentication timeline a report holds, which its privacy checklist
/// line and the lines printed after it both follow.
fn authentication_timeline(report: &SupportReport) -> AuthenticationTimeline {
    let Some(snapshot) = report.daemon.as_ref() else {
        return AuthenticationTimeline::NoAuthentications;
    };
    let has = |class: OperationClass| {
        snapshot
            .events()
            .iter()
            .any(|event| event.operation == class)
    };
    if !has(OperationClass::Authentication) {
        // An irlumed from before this release labels keyring arms and token
        // releases, which are credential operations, as status events, and
        // does not withhold other accounts'. Without the withholding mark
        // the report cannot tell such a daemon from root's view of this
        // one, so status events are not taken as proof there are none.
        if has(OperationClass::Status) && !withholds_other_accounts(snapshot) {
            return AuthenticationTimeline::OlderDaemonStatusEvents;
        }
        return AuthenticationTimeline::NoAuthentications;
    }
    if withholds_other_accounts(snapshot) {
        AuthenticationTimeline::ThisAccount
    } else {
        AuthenticationTimeline::EveryAccount
    }
}

/// The privacy checklist's line for the authentication timeline: when the
/// recent events include authentications, whose they are, since their
/// times and outcomes (granted, denied, failed) are account history.
fn authentication_checklist_line(report: &SupportReport) -> &'static str {
    match authentication_timeline(report) {
        AuthenticationTimeline::NoAuthentications => "  [x] no authentication times or outcomes",
        AuthenticationTimeline::OlderDaemonStatusEvents => {
            "  [!] recent status events, which an older irlumed also uses for keyring \
             arms and token releases: when each happened and its outcome"
        }
        AuthenticationTimeline::ThisAccount => {
            "  [!] this account's recent authentications: when each happened and its outcome"
        }
        AuthenticationTimeline::EveryAccount => {
            "  [!] recent authentications of every account: when each happened and its outcome"
        }
    }
}

fn event_summary(value: &ShareSafeEventKind) -> String {
    match value {
        ShareSafeEventKind::LifecycleChanged { role, generation } => {
            format!("lifecycle_changed role={role:?} generation={generation}")
        }
        ShareSafeEventKind::CaptureScheduleSelected { schedule, source } => format!(
            "capture_schedule_selected schedule={} source={}",
            schedule_name(*schedule),
            schedule_source_name(*source)
        ),
        ShareSafeEventKind::QualificationChanged { state, reason } => {
            format!("qualification_changed state={state:?} reason={reason:?}")
        }
        ShareSafeEventKind::CaptureFallback { reason } => {
            format!("capture_fallback reason={reason:?}")
        }
        ShareSafeEventKind::OperationFinished { outcome } => {
            format!("operation_finished outcome={outcome:?}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::diagnostics::{
        CameraRoleLabel, CaptureSchedule, CaptureScheduleSource, CaptureStatus, DigestToken,
        ExactFraction, ExactStreamContract, FourCc, QualificationReason, QualificationState,
        RateShortfallEvidence, RateShortfallsByArm, RateShortfallsByRole, RuntimeViolationLabel,
        SafeLabel, SanitizedCameraContext,
    };

    /// #1460: `tpm_present` is irlumed's TPM. Only a device node or
    /// irlumed's read passes, only irlumed's own answer fails, and no
    /// answer or an unverified transport is unknown.
    #[test]
    fn tpm_present_is_irlumeds_tpm_and_unknown_without_its_answer() {
        use crate::tpm_presence::TpmPresence;
        for (presence, expected) in [
            (TpmPresence::DeviceNode("/dev/tpmrm0"), "pass"),
            (TpmPresence::ReadByDaemon, "pass"),
            (TpmPresence::Unreadable("synthetic".into()), "fail"),
            (TpmPresence::Absent, "fail"),
            (TpmPresence::ConfiguredUnverified, "unknown"),
            (
                TpmPresence::Unanswered("irlumed is not running".into()),
                "unknown",
            ),
        ] {
            assert_eq!(
                check_state_name(tpm_present_state(&presence)),
                expected,
                "{presence:?}"
            );
        }
    }

    /// An unsupported distribution warns; the three supported families and
    /// NixOS, whose family is `Other`, pass.
    #[test]
    fn platform_supported_warns_off_the_supported_families() {
        use irlume_common::platform::DistroFamily;
        assert!(matches!(
            platform_check(&DistroFamily::Other, false),
            CheckState::Warn
        ));
        assert!(matches!(
            platform_check(&DistroFamily::Other, true),
            CheckState::Pass
        ));
        for family in [
            DistroFamily::Debian,
            DistroFamily::Fedora,
            DistroFamily::Arch,
        ] {
            assert!(matches!(platform_check(&family, false), CheckState::Pass));
        }
    }

    /// The platform text and its check come from the same os-release text,
    /// whichever file it was read from (review on #1143).
    #[test]
    fn platform_facts_read_one_os_release_text() {
        let cases = [
            ("ID=debian\n", "Debian-family", true),
            ("ID=fedora\n", "Fedora-family", true),
            ("ID=arch\n", "Arch-family", true),
            ("NAME=NixOS\nID=nixos\n", "other/unknown", true),
            ("ID=opensuse-tumbleweed\n", "other/unknown", false),
            ("", "other/unknown", false),
        ];
        for (text, platform, passes) in cases {
            let (shown, state) = platform_facts(text);
            assert_eq!(shown, platform, "{text:?}");
            assert_eq!(matches!(state, CheckState::Pass), passes, "{text:?}");
            assert_eq!(matches!(state, CheckState::Warn), !passes, "{text:?}");
        }
    }

    fn fixture_report() -> SupportReport {
        SupportReport {
            report_schema: 1,
            engine_version: "0.test",
            created_utc: "2026-08-17T12:00:00Z".into(),
            effective_privilege: EffectivePrivilege::User,
            platform: "arch",
            kernel_release: "6.12.1-test".into(),
            install_channel: InstallChannel::Source,
            install_channel_observation: None,
            checks: vec![SupportCheck {
                id: CheckId::DaemonReachable,
                state: CheckState::Unknown,
            }],
            event_query: None,
            readiness: None,
            environment: None,
            daemon: None,
            probe: None,
            unavailable: vec![SupportUnavailable {
                section: irlume_common::diagnostics::SupportSection::Daemon,
                reason: UnavailableReason::DaemonUnavailable,
            }],
        }
    }

    fn fixture_camera_report_with_rate_shortfalls(
        authoritative_rate_shortfalls: Option<RateShortfallsByArm>,
        latest_attempt_rate_shortfalls: Option<RateShortfallsByArm>,
    ) -> SupportReport {
        let stream = ExactStreamContract {
            width: 640,
            height: 480,
            fourcc: FourCc::new(*b"YUYV").unwrap(),
            interval: ExactFraction::new(1, 30).unwrap(),
        };
        let camera = SanitizedCameraContext {
            vid: 0x046d,
            pid: 0x085e,
            role: CameraRoleLabel::Rgb,
            interface_number: 0,
            driver: SafeLabel::new("uvcvideo").unwrap(),
            backend: SafeLabel::new("uvc-v4l2").unwrap(),
            speed_millimbps: 5_000_000,
            controller: SafeLabel::new("0000:0d:00.3").unwrap(),
            usb_bus: 4,
            usb_port_chain: vec![2],
            lifecycle_generation: 3,
            serial_present: true,
            descriptor_token: DigestToken::from_bytes([0x12; 8]),
            qualification_token: Some(DigestToken::from_bytes([0x34; 8])),
            uvc_descriptor: None,
            requested: stream.clone(),
            accepted: stream,
        };
        let capture = CaptureStatus {
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            runtime_context: Some(DigestToken::from_bytes([0x56; 8])),
            qualification_state: QualificationState::MeasuredSequential,
            qualification_reason: Some(QualificationReason::DeliveredRateShortfall),
            qualification_context: Some(DigestToken::from_bytes([0x34; 8])),
            runtime_degradation: Some(RuntimeViolationLabel::DeliveredRateShortfall),
            authoritative_rate_shortfalls,
            latest_attempt_rate_shortfalls,
            context_source: None,
            context_age: None,
        };
        let mut report = fixture_report();
        report.daemon = Some(SupportSnapshot::bounded(
            42_000,
            60_000,
            Some(capture),
            vec![camera],
            Vec::new(),
            Vec::new(),
        ));
        report
    }

    fn fixture_camera_report() -> SupportReport {
        fixture_camera_report_with_rate_shortfalls(
            Some(RateShortfallsByArm {
                sequential: None,
                concurrent: Some(RateShortfallsByRole {
                    rgb: Some(RateShortfallEvidence {
                        role: CameraRoleLabel::Rgb,
                        failure_count: 4,
                        delivered_num: 10,
                        delivered_den: 1,
                        floor_num: 15,
                        floor_den: 1,
                        tolerance_percent: 98,
                        window_count: 30,
                        window_span_us: 3_000_000,
                    }),
                    ir: None,
                }),
            }),
            Some(RateShortfallsByArm {
                sequential: Some(RateShortfallsByRole::default()),
                concurrent: Some(RateShortfallsByRole {
                    rgb: None,
                    ir: Some(RateShortfallEvidence {
                        role: CameraRoleLabel::Ir,
                        failure_count: 1,
                        delivered_num: 14,
                        delivered_den: 1,
                        floor_num: 15,
                        floor_den: 1,
                        tolerance_percent: 98,
                        window_count: 30,
                        window_span_us: 3_000_000,
                    }),
                }),
            }),
        )
    }

    #[test]
    fn support_report_is_inspectable_and_integrity_marked() {
        let text = String::from_utf8(render_text(&fixture_report()).unwrap()).unwrap();
        assert!(text.starts_with("IRLUME SUPPORT REPORT\nPrivacy:"));
        assert!(text.contains("Unavailable sections"));
        assert!(text.contains("SHA-256 (body):"));
        let (body, digest_line) = text.rsplit_once("SHA-256 (body): ").unwrap();
        assert_eq!(
            digest_line.trim(),
            irlume_common::sha256_hex(body.as_bytes())
        );
    }

    #[test]
    fn human_report_includes_sanitized_topology_contracts_and_capture_authority() {
        let text = String::from_utf8(render_text(&fixture_camera_report()).unwrap()).unwrap();

        assert!(text.contains(
            "transport: driver=uvcvideo backend=uvc-v4l2 speed=5000Mbps controller=0000:0d:00.3 usb=4-2"
        ));
        assert!(text.contains("tokens: descriptor=1212121212121212 qualification=3434343434343434"));
        assert!(text.contains("requested: 640x480 YUYV interval=1/30"));
        assert!(text.contains("accepted: 640x480 YUYV interval=1/30"));
        assert!(text.contains("qualification: measured_sequential reason=delivered_rate_shortfall"));
        assert!(text.contains(
            "contexts: runtime=5656565656565656 qualification=3434343434343434 degradation=delivered_rate_shortfall"
        ));
        let rate_sections = concat!(
            "  authoritative rate shortfalls\n",
            "    sequential: legacy unknown\n",
            "    concurrent RGB: 4 shortfalls, worst delivered 10/1 fps, required 15/1 fps, tolerance 98%, window 30 deltas over 3000000us\n",
            "  latest-attempt rate shortfalls\n",
            "    sequential: measured, no delivered-rate shortfalls\n",
            "    concurrent IR: 1 shortfall, worst delivered 14/1 fps, required 15/1 fps, tolerance 98%, window 30 deltas over 3000000us",
        );
        assert!(text.contains(rate_sections));
        assert!(!text.contains("/dev/video"));
        assert!(!text.contains("raw-serial"));
    }

    #[test]
    fn human_report_distinguishes_legacy_unknown_rate_shortfall_arms() {
        let report = fixture_camera_report_with_rate_shortfalls(
            Some(RateShortfallsByArm::default()),
            Some(RateShortfallsByArm::default()),
        );
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();

        assert!(text.contains("authoritative rate shortfalls"));
        assert!(text.contains("sequential: legacy unknown"));
        assert!(text.contains("concurrent: legacy unknown"));
        assert!(text.contains("latest-attempt rate shortfalls"));
    }

    #[test]
    fn human_report_marks_absent_rate_shortfall_sections_unavailable() {
        let report = fixture_camera_report_with_rate_shortfalls(None, None);
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();

        assert!(text.contains("authoritative rate shortfalls: unavailable"));
        assert!(text.contains("latest-attempt rate shortfalls: unavailable"));
    }

    fn fixture_report_with_events(
        privilege: EffectivePrivilege,
        operations: &[OperationClass],
        unavailable: Vec<SupportUnavailable>,
    ) -> SupportReport {
        let events = operations
            .iter()
            .zip(1_u64..)
            .map(
                |(&operation, sequence)| irlume_common::diagnostics::ShareSafeEvent {
                    sequence,
                    age_ms: 1_000,
                    operation_id: irlume_common::diagnostics::OperationId::from_bytes(
                        [u8::try_from(sequence).unwrap(); 16],
                    ),
                    operation,
                    kind: ShareSafeEventKind::OperationFinished {
                        outcome: irlume_common::diagnostics::CategoricalOutcome::Denied,
                    },
                },
            )
            .collect();
        let mut report = fixture_report();
        report.effective_privilege = privilege;
        report.daemon = Some(SupportSnapshot::bounded(
            42_000,
            60_000,
            None,
            Vec::new(),
            events,
            unavailable,
        ));
        report
    }

    /// The privacy checklist names the authentication timeline when the
    /// recent events carry one, and whose it is: every account's in a
    /// report from root (or from an older daemon), only the account's own
    /// when the daemon withheld the others.
    #[test]
    fn privacy_checklist_names_the_authentication_timeline_it_contains() {
        let withheld = vec![SupportUnavailable {
            section: SupportSection::RecentEvents,
            reason: UnavailableReason::NotAuthorized,
        }];
        let render = |report: &SupportReport| {
            let text = String::from_utf8(render_text(report).unwrap()).unwrap();
            let checklist = text.split_once("Privacy checklist\n").unwrap().1.to_owned();
            (text, checklist)
        };

        let (text, checklist) = render(&fixture_report_with_events(
            EffectivePrivilege::Root,
            &[
                OperationClass::CameraDiagnostics,
                OperationClass::Authentication,
            ],
            Vec::new(),
        ));
        assert!(checklist.contains(
            "  [!] recent authentications of every account: when each happened and its outcome\n"
        ));
        assert!(!text.contains("events of other accounts: withheld"));

        let (text, checklist) = render(&fixture_report_with_events(
            EffectivePrivilege::User,
            &[OperationClass::Authentication],
            withheld.clone(),
        ));
        assert!(checklist.contains(
            "  [!] this account's recent authentications: when each happened and its outcome\n"
        ));
        assert!(text.contains(
            "Recent typed events\n  #1 age=1000ms id=OperationId(\"01010101010101010101010101010101\") operation=Authentication operation_finished outcome=Denied\n  events of other accounts: withheld, a report run as root lists them\n"
        ));

        let (text, checklist) = render(&fixture_report_with_events(
            EffectivePrivilege::User,
            &[OperationClass::Enrollment],
            withheld,
        ));
        assert!(checklist.contains("  [x] no authentication times or outcomes\n"));
        assert!(text.contains("events of other accounts: withheld"));

        let (_, checklist) = render(&fixture_report());
        assert!(checklist.contains("  [x] no authentication times or outcomes\n"));

        // Status events with no withholding mark may be an older daemon's
        // credential operations, so they are not taken as proof there are
        // none; with the mark they are status events only.
        let (_, checklist) = render(&fixture_report_with_events(
            EffectivePrivilege::User,
            &[OperationClass::Status],
            Vec::new(),
        ));
        assert!(
            checklist.contains("  [!] recent status events, which an older irlumed also uses"),
            "{checklist}"
        );
        assert!(!checklist.contains("[x] no authentication times or outcomes"));
        let (_, checklist) = render(&fixture_report_with_events(
            EffectivePrivilege::User,
            &[OperationClass::Status],
            vec![SupportUnavailable {
                section: SupportSection::RecentEvents,
                reason: UnavailableReason::NotAuthorized,
            }],
        ));
        assert!(checklist.contains("  [x] no authentication times or outcomes\n"));
    }

    /// The run the lines after a report describe follows the report's own
    /// privacy checklist: every account's authentications or status events
    /// only when the checklist names them, whoever made the report; an
    /// ordinary user's report from a daemon that withheld the other
    /// accounts lists none of theirs.
    #[test]
    fn a_report_run_follows_the_privacy_checklist() {
        use EffectivePrivilege::{Root, User};
        let withheld = || {
            vec![SupportUnavailable {
                section: SupportSection::RecentEvents,
                reason: UnavailableReason::NotAuthorized,
            }]
        };
        let cases = [
            (
                Root,
                vec![OperationClass::CameraDiagnostics],
                Vec::new(),
                OtherAccounts::OtherEvents,
                "  [x] no authentication times or outcomes\n",
            ),
            (
                Root,
                vec![OperationClass::Authentication],
                Vec::new(),
                OtherAccounts::Authentications,
                "  [!] recent authentications of every account:",
            ),
            (
                Root,
                vec![OperationClass::Status],
                Vec::new(),
                OtherAccounts::StatusEvents,
                "  [!] recent status events, which an older irlumed",
            ),
            (
                User,
                vec![OperationClass::Authentication],
                withheld(),
                OtherAccounts::Nothing,
                "  [!] this account's recent authentications:",
            ),
            (
                User,
                vec![OperationClass::Status],
                withheld(),
                OtherAccounts::Nothing,
                "  [x] no authentication times or outcomes\n",
            ),
            // An older irlumed, which withholds nothing from a user.
            (
                User,
                vec![OperationClass::Authentication],
                Vec::new(),
                OtherAccounts::Authentications,
                "  [!] recent authentications of every account:",
            ),
            (
                User,
                vec![OperationClass::Status, OperationClass::Enrollment],
                Vec::new(),
                OtherAccounts::StatusEvents,
                "  [!] recent status events, which an older irlumed",
            ),
        ];
        for (privilege, operations, unavailable, other_accounts, checklist) in cases {
            let root = matches!(privilege, Root);
            let report = fixture_report_with_events(privilege, &operations, unavailable);
            let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
            let listed = text.split_once("Privacy checklist\n").unwrap().1;
            assert!(listed.contains(checklist), "{operations:?}: {listed}");
            for probe in [false, true] {
                let expected = if root {
                    ReportRun::Root {
                        other_accounts,
                        probe,
                    }
                } else {
                    ReportRun::User { other_accounts }
                };
                assert_eq!(report_run(&report, probe), expected, "{operations:?}");
            }
        }
        // No daemon section: nothing from any account.
        assert_eq!(
            report_run(&fixture_report(), false),
            ReportRun::User {
                other_accounts: OtherAccounts::Nothing
            }
        );
    }

    /// A current irlumed marks recent events withheld for every reader but
    /// root, with or without events, so an ordinary user's report without
    /// the mark is from an older irlumed whatever it holds: with no
    /// authentication or status event it can still list other accounts'
    /// enrollment, identification or camera-diagnostics events. Without a
    /// daemon section, or with the mark, it lists none of theirs. Root's
    /// snapshot never has the mark, so a root report with a daemon section
    /// is treated the same way. The checklist line is the one the events
    /// give, for both.
    #[test]
    fn a_user_report_without_the_withholding_mark_is_from_an_older_irlumed() {
        use OperationClass::{
            Authentication, CameraDiagnostics, Enrollment, Identification, Status,
        };
        use OtherAccounts::{Authentications, Nothing, OtherEvents, StatusEvents};
        const NONE: &str = "  [x] no authentication times or outcomes\n";
        let withheld = || {
            vec![SupportUnavailable {
                section: SupportSection::RecentEvents,
                reason: UnavailableReason::NotAuthorized,
            }]
        };
        // (events, marked, user's other accounts, root's, checklist line)
        let cases: [(&[OperationClass], bool, OtherAccounts, OtherAccounts, &str); 12] = [
            (&[], true, Nothing, Nothing, NONE),
            (
                &[Enrollment, CameraDiagnostics],
                true,
                Nothing,
                Nothing,
                NONE,
            ),
            (
                &[Authentication],
                true,
                Nothing,
                Nothing,
                "  [!] this account's recent authentications:",
            ),
            (&[Status], true, Nothing, Nothing, NONE),
            (&[], false, OtherEvents, OtherEvents, NONE),
            (&[Enrollment], false, OtherEvents, OtherEvents, NONE),
            (&[CameraDiagnostics], false, OtherEvents, OtherEvents, NONE),
            (&[Identification], false, OtherEvents, OtherEvents, NONE),
            (
                &[Authentication],
                false,
                Authentications,
                Authentications,
                "  [!] recent authentications of every account:",
            ),
            (
                &[Enrollment, Authentication],
                false,
                Authentications,
                Authentications,
                "  [!] recent authentications of every account:",
            ),
            (
                &[Status],
                false,
                StatusEvents,
                StatusEvents,
                "  [!] recent status events, which an older irlumed",
            ),
            (
                &[CameraDiagnostics, Status],
                false,
                StatusEvents,
                StatusEvents,
                "  [!] recent status events, which an older irlumed",
            ),
        ];
        for (operations, marked, user, root, checklist) in cases {
            let unavailable = if marked { withheld() } else { Vec::new() };
            for (as_root, expected) in [(false, user), (true, root)] {
                let privilege = if as_root {
                    EffectivePrivilege::Root
                } else {
                    EffectivePrivilege::User
                };
                let report = fixture_report_with_events(privilege, operations, unavailable.clone());
                let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
                let listed = text.split_once("Privacy checklist\n").unwrap().1;
                assert!(listed.contains(checklist), "{operations:?}: {listed}");
                for probe in [false, true] {
                    let want = if as_root {
                        ReportRun::Root {
                            other_accounts: expected,
                            probe,
                        }
                    } else {
                        ReportRun::User {
                            other_accounts: expected,
                        }
                    };
                    assert_eq!(
                        report_run(&report, probe),
                        want,
                        "root={as_root} {operations:?} marked={marked}"
                    );
                }
            }
        }
        // Without a daemon section there is no snapshot to lack the mark.
        let mut report = fixture_report();
        assert_eq!(
            report_run(&report, false),
            ReportRun::User {
                other_accounts: Nothing
            }
        );
        report.effective_privilege = EffectivePrivilege::Root;
        for probe in [false, true] {
            assert_eq!(
                report_run(&report, probe),
                ReportRun::Root {
                    other_accounts: Nothing,
                    probe
                }
            );
        }
    }

    #[test]
    fn report_schema_has_no_arbitrary_doctor_detail_field() {
        let value = serde_json::to_value(fixture_report()).unwrap();
        let text = value.to_string();
        for forbidden in ["alice", "/dev/video9", "Face Profile 1", "detail"] {
            assert!(!text.contains(forbidden));
        }
    }

    const FIXTURE_CONTROLLER: &str = "/devices/pci0000:00/0000:00:14.0";
    const FIXTURE_USB_DEVPATH: &str = "/devices/pci0000:00/0000:00:14.0/usb4/4-2";

    /// An RGB+IR pair context built through the camera crate's public
    /// constructors, as the daemon builds one from an opened pair.
    fn fixture_pair_context() -> irlume_camera::capture_qualification::QualificationContext {
        use irlume_camera::capture_qualification::{
            AcceptedStream, CameraEndpoint, ConnectionContext, ExactInterval, ExactRate,
            QualificationContext, QualifiedStreamRole, RequestedStream, StreamContract,
        };
        let endpoint = |role, interface_number, descriptor: &str| {
            CameraEndpoint::new(
                descriptor.repeat(32),
                0x046d,
                0x085e,
                None,
                interface_number,
                FIXTURE_USB_DEVPATH.into(),
                role,
                ConnectionContext::new(
                    FIXTURE_CONTROLLER.into(),
                    5_000_000,
                    "uvcvideo".into(),
                    "uvc-v4l2".into(),
                )
                .unwrap(),
            )
            .unwrap()
        };
        let stream = |role, fourcc: &str, height: u32, floor: ExactRate| {
            StreamContract::new(
                role,
                RequestedStream::new(
                    640,
                    height,
                    fourcc.into(),
                    ExactInterval::new(1, 30).unwrap(),
                )
                .unwrap(),
                AcceptedStream::new(
                    640,
                    height,
                    fourcc.into(),
                    1_280,
                    640 * height * 2,
                    0,
                    8,
                    1,
                    1,
                    0,
                    ExactInterval::new(1, 30).unwrap(),
                )
                .unwrap(),
                floor,
            )
            .unwrap()
        };
        QualificationContext::new(
            endpoint(QualifiedStreamRole::Rgb, 0, "ab"),
            endpoint(QualifiedStreamRole::Ir, 2, "cd"),
            stream(
                QualifiedStreamRole::Rgb,
                "YUYV",
                480,
                ExactRate::new(15, 2).unwrap(),
            ),
            stream(
                QualifiedStreamRole::Ir,
                "GREY",
                400,
                ExactRate::new(15, 1).unwrap(),
            ),
        )
        .unwrap()
    }

    /// The tokens a rendered report prints: each camera row's descriptor
    /// and qualification values, then the capture section's runtime and
    /// qualification values.
    struct PrintedTokens {
        descriptors: Vec<String>,
        qualifications: Vec<String>,
        runtime: String,
        capture_qualification: String,
    }

    fn printed_tokens(text: &str) -> PrintedTokens {
        let mut descriptors = Vec::new();
        let mut qualifications = Vec::new();
        let mut contexts = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("    tokens: descriptor=") {
                let (descriptor, qualification) = rest.split_once(" qualification=").unwrap();
                descriptors.push(descriptor.to_owned());
                qualifications.push(qualification.to_owned());
            } else if let Some(rest) = line.strip_prefix("  contexts: runtime=") {
                let (runtime, rest) = rest.split_once(" qualification=").unwrap();
                let (qualification, _) = rest.split_once(" degradation=").unwrap();
                assert!(contexts.is_none(), "one contexts line: {text}");
                contexts = Some((runtime.to_owned(), qualification.to_owned()));
            }
        }
        let (runtime, capture_qualification) = contexts.expect("a contexts line");
        PrintedTokens {
            descriptors,
            qualifications,
            runtime,
            capture_qualification,
        }
    }

    /// Two reports of one daemon snapshot, each keyed with a fresh key, as
    /// `collect` keys each report: within a report the two camera rows and
    /// the capture section carry one qualification value; between the
    /// reports every keyed value differs, and neither report carries the
    /// daemon's (ADR-0008, amendment 2026-11-12).
    #[test]
    fn report_tokens_match_within_a_report_and_differ_between_reports() {
        let context = fixture_pair_context();
        let context_key = context.runtime_key().unwrap();
        let cameras = context.diagnostic_camera_contexts(3, 3).unwrap();
        // The daemon's value today: the first 8 bytes of the pair's context
        // key, the same on both rows.
        let daemon_qualification = DigestToken::from_sha256_hex(&context_key).unwrap();
        assert!(cameras
            .iter()
            .all(|camera| camera.qualification_token == Some(daemon_qualification)));
        // Any runtime context does: the report keys the 8 bytes it is sent.
        let daemon_runtime = DigestToken::from_bytes([0x5a; 8]);
        let mut served = fixture_camera_report_with_rate_shortfalls(None, None)
            .daemon
            .unwrap();
        served.cameras = cameras.to_vec();
        let capture = served.capture.as_mut().unwrap();
        capture.qualification_context = cameras[0].qualification_token;
        capture.runtime_context = Some(daemon_runtime);

        let reports: Vec<(PrintedTokens, String, serde_json::Value)> = (0..2)
            .map(|_| {
                let mut snapshot = served.clone();
                ReportTokenKey::fresh().apply(&mut snapshot);
                let mut report = fixture_camera_report_with_rate_shortfalls(None, None);
                report.daemon = Some(snapshot);
                let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
                let json = serde_json::to_string(&report).unwrap();
                for output in [&text, &json] {
                    // The report carries keyed values, not the served ones.
                    for absent in [
                        digest_token_text(daemon_qualification).as_str(),
                        context_key.as_str(),
                        digest_token_text(daemon_runtime).as_str(),
                    ] {
                        assert!(!output.contains(absent), "{absent} in {output}");
                    }
                    // The share-safe projection still holds no path.
                    for absent in ["/devices/", "/dev/video"] {
                        assert!(!output.contains(absent), "{absent} in {output}");
                    }
                }
                (
                    printed_tokens(&text),
                    text,
                    serde_json::from_str(&json).unwrap(),
                )
            })
            .collect();

        for (printed, text, json) in &reports {
            assert_eq!(
                printed.descriptors,
                [
                    digest_token_text(cameras[0].descriptor_token),
                    digest_token_text(cameras[1].descriptor_token),
                ],
                "descriptor tokens are the daemon's: {text}"
            );
            assert_eq!(
                printed.qualifications,
                [
                    printed.capture_qualification.clone(),
                    printed.capture_qualification.clone(),
                ],
                "{text}"
            );
            let daemon = &json["daemon"];
            for (row, camera) in daemon["cameras"].as_array().unwrap().iter().enumerate() {
                assert_eq!(camera["qualification_token"], printed.qualifications[row]);
                assert_eq!(camera["descriptor_token"], printed.descriptors[row]);
            }
            assert_eq!(
                daemon["capture"]["qualification_context"],
                printed.capture_qualification
            );
            assert_eq!(daemon["capture"]["runtime_context"], printed.runtime);
        }
        let (first, second) = (&reports[0].0, &reports[1].0);
        assert_ne!(first.capture_qualification, second.capture_qualification);
        assert_ne!(first.runtime, second.runtime);
    }

    /// A known answer for a fixed key: HMAC-SHA-256 over the domain string
    /// and the daemon's 8 bytes, cut to 8 bytes (values computed separately
    /// with Python's `hmac` and `hashlib`). Applied to a snapshot, it keys
    /// each qualification and runtime value from its own served value and
    /// leaves the descriptor's.
    #[test]
    fn report_token_key_gives_the_known_answers() {
        let key = ReportTokenKey::from_bytes_for_test([7; 32]);
        assert_eq!(
            digest_token_text(key.token(DigestToken::from_bytes([0x34; 8]))),
            "fcda260f0a840c2b"
        );
        assert_eq!(
            digest_token_text(key.token(DigestToken::from_bytes([0x56; 8]))),
            "b01f9ad8d0b2d5fb"
        );
        assert_eq!(
            digest_token_text(key.token(DigestToken::from_bytes([0x78; 8]))),
            "ac6b647e8cd3d729"
        );

        let mut report = fixture_camera_report();
        let snapshot = report.daemon.as_mut().unwrap();
        // A capture value other than the row's, so each is keyed from its own.
        snapshot.capture.as_mut().unwrap().qualification_context =
            Some(DigestToken::from_bytes([0x78; 8]));
        key.apply(snapshot);
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(
            text.contains("tokens: descriptor=1212121212121212 qualification=fcda260f0a840c2b"),
            "{text}"
        );
        assert!(
            text.contains("contexts: runtime=b01f9ad8d0b2d5fb qualification=ac6b647e8cd3d729 "),
            "{text}"
        );
    }

    /// A token the daemon did not send, as on an RGB-only host, is not
    /// made up: the report still prints `none`.
    #[test]
    fn report_token_key_leaves_an_absent_token_absent() {
        let mut report = fixture_camera_report_with_rate_shortfalls(None, None);
        let snapshot = report.daemon.as_mut().unwrap();
        snapshot.cameras[0].qualification_token = None;
        let capture = snapshot.capture.as_mut().unwrap();
        capture.qualification_context = None;
        capture.runtime_context = None;
        ReportTokenKey::fresh().apply(snapshot);

        let snapshot = report.daemon.as_ref().unwrap();
        assert_eq!(snapshot.cameras()[0].qualification_token, None);
        let capture = snapshot.capture().unwrap();
        assert_eq!(capture.qualification_context, None);
        assert_eq!(capture.runtime_context, None);
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(
            text.contains("tokens: descriptor=1212121212121212 qualification=none"),
            "{text}"
        );
        assert!(
            text.contains("contexts: runtime=none qualification=none "),
            "{text}"
        );
        let json = serde_json::to_string(&report).unwrap();
        for field in [
            "\"qualification_token\"",
            "\"qualification_context\"",
            "\"runtime_context\"",
        ] {
            assert!(!json.contains(field), "{field} in {json}");
        }
    }

    /// A probe reply's snapshot, which a probe report also copies into its
    /// daemon section, is keyed exactly as a snapshot reply is under the
    /// same key; other replies pass through.
    #[test]
    fn report_token_key_keys_a_probe_reply_like_a_snapshot_reply() {
        let key = ReportTokenKey::from_bytes_for_test([7; 32]);
        let served = fixture_camera_report().daemon.unwrap();
        let mut expected = served.clone();
        key.apply(&mut expected);
        assert_eq!(
            expected
                .capture()
                .unwrap()
                .runtime_context
                .map(digest_token_text)
                .as_deref(),
            Some("b01f9ad8d0b2d5fb")
        );

        let Response::SupportSnapshot(snapshot) =
            key.apply_to_reply(Response::SupportSnapshot(Box::new(served.clone())))
        else {
            panic!("a snapshot reply stays a snapshot reply");
        };
        assert_eq!(*snapshot, expected);

        let probe = SupportProbeResult {
            snapshot: served,
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            outcome: ProbeOutcome::Captured,
            fallback_reason: None,
            rgb: ProbeRoleOutcome::Captured,
            ir: ProbeRoleOutcome::Captured,
            completed_route: Some(ProbeCompletedRoute::Sequential),
            acquisition_failure: None,
            roles_sampled: Some(true),
            context_produced: Some(true),
        };
        let Response::SupportProbe(result) =
            key.apply_to_reply(Response::SupportProbe(Box::new(probe)))
        else {
            panic!("a probe reply stays a probe reply");
        };
        assert_eq!(result.snapshot, expected);
        assert!(matches!(key.apply_to_reply(Response::Pong), Response::Pong));
    }

    /// `collect` twice in one process against a fake daemon, as the TUI
    /// collects one report after another: first without a probe, then with
    /// one. Each report carries its own keyed values, and neither carries
    /// the daemon's. In the probe report, the probe result's snapshot and
    /// the copy the report prints as its daemon section carry the same
    /// values. The text report prints only the copy, and `--json` never
    /// probes, so no command output shows the probe result's own snapshot.
    #[test]
    fn collect_draws_one_key_per_report_and_keys_a_probe_copy_with_it() {
        use crate::testenv::scratch;
        use std::io::{BufRead as _, Write as _};
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Keep the path short, as `sun_path` holds 108 bytes.
        let (dir, _scratch) = scratch("support-report");
        let socket = dir.join("daemon.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let served = fixture_camera_report().daemon.unwrap();
        let snapshot_reply = Response::SupportSnapshot(Box::new(served.clone()));
        let probe_reply = Response::SupportProbe(Box::new(SupportProbeResult {
            snapshot: served.clone(),
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            outcome: ProbeOutcome::Captured,
            fallback_reason: None,
            rgb: ProbeRoleOutcome::Captured,
            ir: ProbeRoleOutcome::Captured,
            completed_route: Some(ProbeCompletedRoute::Sequential),
            acquisition_failure: None,
            roles_sampled: Some(true),
            context_produced: Some(true),
        }));
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_server = std::sync::Arc::clone(&done);
        // IRLUME_SOCKET is process-wide: a request another test's worker
        // sends gets an error reply, and the server answers the snapshot,
        // probe, and follow-up Health checks until both collects finish.
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut answered = 0;
            while !done_server.load(std::sync::atomic::Ordering::Acquire) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "fake daemon timed out waiting for test completion"
                );
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("fake daemon accept failed: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut line = String::new();
                let _ = std::io::BufReader::new(stream.try_clone().unwrap()).read_line(&mut line);
                let answer = match (answered, serde_json::from_str::<Request>(&line)) {
                    (0, Ok(Request::SupportSnapshot { .. })) => {
                        answered += 1;
                        snapshot_reply.clone()
                    }
                    (1, Ok(Request::SupportProbe { .. })) => {
                        answered += 1;
                        probe_reply.clone()
                    }
                    (_, Ok(Request::Health)) => Response::Error("bad request".into()),
                    _ => Response::Error("fake daemon: not the request under test".into()),
                };
                let _ = writeln!(stream, "{}", serde_json::to_string(&answer).unwrap());
            }
            assert_eq!(answered, 2);
        });
        let previous = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &socket);
        let first = collect(Duration::from_secs(60), false);
        let second = collect(Duration::from_secs(60), true);
        done.store(true, std::sync::atomic::Ordering::Release);
        match previous {
            Some(value) => std::env::set_var("IRLUME_SOCKET", value),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        server.join().unwrap();

        let (served_camera, served_capture) = (&served.cameras()[0], served.capture().unwrap());
        for report in [&first, &second] {
            let daemon = report.daemon.as_ref().expect("a daemon section");
            let camera = &daemon.cameras()[0];
            assert_eq!(camera.descriptor_token, served_camera.descriptor_token);
            assert!(camera.qualification_token.is_some());
            assert_ne!(
                camera.qualification_token,
                served_camera.qualification_token
            );
            let capture = daemon.capture().unwrap();
            assert_eq!(capture.qualification_context, camera.qualification_token);
            assert!(capture.runtime_context.is_some());
            assert_ne!(capture.runtime_context, served_capture.runtime_context);
        }
        assert!(first.probe.is_none());
        let probe = second.probe.as_ref().expect("the probe result");
        assert_eq!(Some(&probe.snapshot), second.daemon.as_ref());
        // The same served values give each report its own keyed values.
        let keyed = |report: &SupportReport| {
            let daemon = report.daemon.as_ref().unwrap();
            (
                daemon.cameras()[0].qualification_token,
                daemon.capture().unwrap().runtime_context,
            )
        };
        let (first_qualification, first_runtime) = keyed(&first);
        let (second_qualification, second_runtime) = keyed(&second);
        assert_ne!(first_qualification, second_qualification);
        assert_ne!(first_runtime, second_runtime);
    }

    #[test]
    fn since_is_bounded_and_requires_explicit_units() {
        assert_eq!(parse_since(Some("5m")).unwrap(), Duration::from_secs(300));
        assert_eq!(parse_since(Some("2h")).unwrap(), Duration::from_secs(1800));
        assert!(parse_since(Some("60")).is_err());
        assert!(parse_since(Some("0s")).is_err());
    }

    #[test]
    fn human_args_require_a_text_destination_and_reject_machine_flags() {
        assert!(parse_human_args(&["support-report".into()]).is_ok());
        assert!(parse_human_args(&[
            "support-report".into(),
            "--output".into(),
            "report.json".into()
        ])
        .is_err());
        assert!(parse_human_args(&["support-report".into(), "--json".into()]).is_err());
    }

    #[test]
    fn human_args_parse_inline_output_and_since() {
        // Include a non-default duration so ignoring --since cannot pass.
        for (since, seconds) in [("--since=10m", 600), ("--since=12m", 720)] {
            let parsed = parse_human_args(&[
                "support-report".into(),
                "--output=report.txt".into(),
                since.into(),
            ])
            .unwrap();
            assert_eq!(parsed.output, Some(PathBuf::from("report.txt")));
            assert_eq!(parsed.since.effective_ms, seconds * 1_000);
        }
    }

    #[test]
    fn human_args_reject_a_flag_in_place_of_an_output_path() {
        assert_eq!(
            parse_human_args(&["support-report".into(), "--output".into(), "--probe".into()]).err(),
            Some("--output requires a path")
        );
    }

    #[test]
    fn human_args_reject_an_empty_inline_output_path() {
        assert_eq!(
            parse_human_args(&["support-report".into(), "--output=".into()]).err(),
            Some("--output requires a path")
        );
    }

    #[test]
    fn human_args_reject_an_unknown_option_with_usage() {
        assert_eq!(
            parse_human_args(&["support-report".into(), "--unknown".into()]).err(),
            Some("usage: irlume support-report [--output FILE.txt] [--since 10m] [--probe]")
        );
    }

    #[test]
    fn support_report_renders_uvc_descriptor_in_text_and_json() {
        use irlume_common::diagnostics::{SanitizedMsXu, SanitizedUvcDescriptor};

        let make_camera = |uvc_descriptor| {
            let stream = ExactStreamContract {
                width: 640,
                height: 480,
                fourcc: FourCc::new(*b"YUYV").unwrap(),
                interval: ExactFraction::new(1, 30).unwrap(),
            };
            SanitizedCameraContext {
                vid: 0x04f2,
                pid: 0xb6bf,
                role: CameraRoleLabel::Ir,
                interface_number: 2,
                driver: SafeLabel::new("uvcvideo").unwrap(),
                backend: SafeLabel::new("uvc-v4l2").unwrap(),
                speed_millimbps: 480_000,
                controller: SafeLabel::new("0000:00:14.0").unwrap(),
                usb_bus: 1,
                usb_port_chain: vec![4],
                lifecycle_generation: 1,
                serial_present: false,
                descriptor_token: DigestToken::from_bytes([0xab; 8]),
                qualification_token: None,
                uvc_descriptor,
                requested: stream.clone(),
                accepted: stream,
            }
        };

        let report_with = |camera| {
            let mut report = fixture_report();
            report.daemon = Some(SupportSnapshot::bounded(
                10_000,
                60_000,
                None,
                vec![camera],
                Vec::new(),
                Vec::new(),
            ));
            report
        };

        let render =
            |report: &SupportReport| String::from_utf8(render_text(report).unwrap()).unwrap();

        // Full descriptor: bcd_device + bcd_uvc + MS-XU (face-auth, metadata, ir-torch).
        let full = report_with(make_camera(Some(SanitizedUvcDescriptor {
            bcd_device: 0x0013,
            bcd_uvc: Some(0x0150),
            ms_xu: Some(SanitizedMsXu {
                unit_id: 10,
                face_auth: true,
                metadata: true,
                ir_torch: false,
            }),
        })));
        let full_text = render(&full);
        assert!(
            full_text.contains("    uvc: rev 0.13 uvc=1.50 msxu=unit10(face-auth,metadata)\n"),
            "{full_text}"
        );
        let full_json = serde_json::to_value(&full).unwrap();
        assert_eq!(
            full_json["daemon"]["cameras"][0]["uvc_descriptor"],
            serde_json::json!({
                "bcd_device": 0x0013,
                "bcd_uvc": 0x0150,
                "ms_xu": {
                    "unit_id": 10,
                    "face_auth": true,
                    "metadata": true,
                    "ir_torch": false,
                }
            })
        );

        let torch = report_with(make_camera(Some(SanitizedUvcDescriptor {
            bcd_device: 0x0013,
            bcd_uvc: Some(0x0150),
            ms_xu: Some(SanitizedMsXu {
                unit_id: 11,
                face_auth: true,
                metadata: true,
                ir_torch: true,
            }),
        })));
        let torch_text = render(&torch);
        assert!(
            torch_text
                .contains("    uvc: rev 0.13 uvc=1.50 msxu=unit11(face-auth,metadata,ir-torch)\n"),
            "{torch_text}"
        );

        // Partial descriptor: no bcd_uvc, unavailable MS-XU summary.
        let partial = report_with(make_camera(Some(SanitizedUvcDescriptor {
            bcd_device: 0x0013,
            bcd_uvc: None,
            ms_xu: None,
        })));
        let partial_text = render(&partial);
        assert!(
            partial_text.contains("    uvc: rev 0.13 msxu=unavailable\n"),
            "{partial_text}"
        );

        // Parser-to-report regression: duplicate Microsoft XUs fail closed on
        // ms_xu (None) while keeping bcd_device and bcd_uvc, so the report
        // must print msxu=unavailable rather than falsely claiming msxu=absent.
        let ms_xu_guid: [u8; 16] = [
            0x29, 0xe7, 0x12, 0x0f, 0x04, 0x96, 0x04, 0x42, 0xa3, 0xd3, 0x14, 0x00, 0x26, 0x5c,
            0x0c, 0x2c,
        ];
        let build_xu = |unit_id: u8| {
            let mut d = vec![28, 0x24, 0x06, unit_id];
            d.extend_from_slice(&ms_xu_guid);
            d.extend_from_slice(&[2, 0, 4, 0x20, 0x01, 0x00, 0x00, 0]);
            d
        };
        let mut dev = vec![
            18, 0x01, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 0xf2, 0x04, 0xbf, 0xb6, 0x13, 0x00, 0, 0,
            0, 1,
        ];
        let mut cfg = vec![9, 0x02, 0, 0, 1, 1, 0, 0x80, 50];
        cfg.extend_from_slice(&[9, 0x04, 2, 0, 0, 0x0e, 0x01, 0, 0]);
        cfg.extend_from_slice(&[13, 0x24, 0x01, 0x50, 0x01, 13, 0, 0, 0, 0, 0, 1, 3]);
        cfg.extend_from_slice(&build_xu(10));
        cfg.extend_from_slice(&build_xu(11));
        let cfg_len = cfg.len() as u16;
        cfg[2..4].copy_from_slice(&cfg_len.to_le_bytes());
        dev.extend_from_slice(&cfg);
        let parsed_dup = irlume_camera::uvc_descriptor::parse_uvc_descriptor_summary(&dev, 2)
            .expect("duplicate MS-XU retains bcd_device and bcd_uvc");
        assert!(parsed_dup.ms_xu.is_none());
        let dup_report = report_with(make_camera(Some(SanitizedUvcDescriptor::from(parsed_dup))));
        let dup_text = render(&dup_report);
        assert!(
            dup_text.contains("    uvc: rev 0.13 uvc=1.50 msxu=unavailable\n"),
            "{dup_text}"
        );
        assert!(!dup_text.contains("msxu=absent"), "{dup_text}");

        // MS-XU with all three tracked bits clear -> msxu=unit10(none).
        let empty_xu = report_with(make_camera(Some(SanitizedUvcDescriptor {
            bcd_device: 0x0317,
            bcd_uvc: Some(0x0100),
            ms_xu: Some(SanitizedMsXu {
                unit_id: 10,
                face_auth: false,
                metadata: false,
                ir_torch: false,
            }),
        })));
        let empty_xu_text = render(&empty_xu);
        assert!(
            empty_xu_text.contains("    uvc: rev 3.17 uvc=1.00 msxu=unit10(none)\n"),
            "{empty_xu_text}"
        );

        // Absent uvc_descriptor omits both text line and JSON field.
        let absent = report_with(make_camera(None));
        let absent_text = render(&absent);
        assert!(!absent_text.contains("    uvc:"), "{absent_text}");
        let absent_json = serde_json::to_value(&absent).unwrap();
        assert!(absent_json["daemon"]["cameras"][0]
            .get("uvc_descriptor")
            .is_none());
    }

    #[test]
    fn failed_probe_renders_no_probe_qualification_and_isolates_retained_pair_as_historical() {
        let mut report = fixture_camera_report();
        let snap = report.daemon.as_mut().unwrap();
        let cap = snap.capture.as_mut().unwrap();
        cap.context_source = Some(CaptureContextSource::Retained);
        cap.context_age = Some(CaptureContextAge::Over30m);
        snap.events.clear();
        let retained_snapshot = snap.clone();

        // Passive snapshot must never label a retained decision "current".
        let passive_text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(!passive_text.contains("  current:"), "{passive_text}");
        assert!(
            passive_text.contains("retained (historical): sequential via stored_qualification"),
            "{passive_text}"
        );
        assert!(
            passive_text.contains("age=>30m; current connection unverified"),
            "{passive_text}"
        );

        // Failed probe B must never inherit pair A's qualification as its own.
        report.probe = Some(SupportProbeResult {
            snapshot: retained_snapshot,
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::RuntimeHealth,
            outcome: ProbeOutcome::Unavailable,
            fallback_reason: None,
            rgb: ProbeRoleOutcome::Missing,
            ir: ProbeRoleOutcome::Missing,
            completed_route: None,
            acquisition_failure: Some(ProbeAcquisitionFailure::LeaseDeadlineExpired),
            roles_sampled: Some(false),
            context_produced: Some(false),
        });
        let probe_text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(
            probe_text
                .contains("probe qualification: none (this probe did not publish camera context)"),
            "{probe_text}"
        );
        assert!(
            probe_text.contains(
                "previous retained context (historical; not attributed to this probe; age=>30m)"
            ),
            "{probe_text}"
        );
        assert!(
            probe_text.contains("not sampled by this probe; age=>30m"),
            "{probe_text}"
        );
    }

    #[test]
    fn lease_failure_probe_reports_roles_not_sampled_while_rgb_only_keeps_ir_missing() {
        for (reason, label) in [
            (
                ProbeAcquisitionFailure::LeaseDeadlineExpired,
                "lease_deadline_expired",
            ),
            (ProbeAcquisitionFailure::StaleInventory, "stale_inventory"),
            (ProbeAcquisitionFailure::UnknownEndpoint, "unknown_endpoint"),
        ] {
            let mut report = fixture_report();
            report.probe = Some(SupportProbeResult {
                snapshot: SupportSnapshot::bounded(
                    0,
                    60_000,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                schedule: CaptureSchedule::Sequential,
                source: CaptureScheduleSource::RuntimeHealth,
                outcome: ProbeOutcome::Unavailable,
                fallback_reason: None,
                rgb: ProbeRoleOutcome::Missing,
                ir: ProbeRoleOutcome::Missing,
                completed_route: None,
                acquisition_failure: Some(reason),
                roles_sampled: Some(false),
                context_produced: Some(false),
            });
            let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
            assert!(
                text.contains(&format!(
                    "  roles: probe unavailable, roles not sampled (reason={label})\n"
                )),
                "{text}"
            );
            assert!(!text.contains("RGB=missing IR=missing"), "{text}");
            assert!(text.contains("  completed route: unknown\n"), "{text}");
        }

        // RGB-only path with genuinely missing IR stays distinct.
        let mut rgb_only = fixture_report();
        rgb_only.probe = Some(SupportProbeResult {
            snapshot: SupportSnapshot::bounded(0, 60_000, None, Vec::new(), Vec::new(), Vec::new()),
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::NoIrPair,
            outcome: ProbeOutcome::RgbOnlyCaptured,
            fallback_reason: None,
            rgb: ProbeRoleOutcome::Captured,
            ir: ProbeRoleOutcome::Missing,
            completed_route: Some(ProbeCompletedRoute::RgbOnly),
            acquisition_failure: None,
            roles_sampled: Some(true),
            context_produced: Some(true),
        });
        let rgb_text = String::from_utf8(render_text(&rgb_only).unwrap()).unwrap();
        assert!(
            rgb_text.contains("  roles: RGB=captured IR=missing\n"),
            "{rgb_text}"
        );
        assert!(
            rgb_text.contains("  completed route: rgb_only\n"),
            "{rgb_text}"
        );
    }

    #[test]
    fn sequential_recovery_probe_separates_selected_fallback_and_completed_route() {
        for fallback in [
            RuntimeViolationLabel::PairArmFailure,
            RuntimeViolationLabel::PairRateEstablishmentFailure,
        ] {
            let mut report = fixture_report();
            report.probe = Some(SupportProbeResult {
                snapshot: SupportSnapshot::bounded(
                    0,
                    60_000,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
                outcome: ProbeOutcome::FallbackCaptured,
                fallback_reason: Some(fallback),
                rgb: ProbeRoleOutcome::Captured,
                ir: ProbeRoleOutcome::Captured,
                completed_route: Some(ProbeCompletedRoute::Sequential),
                acquisition_failure: None,
                roles_sampled: Some(true),
                context_produced: Some(true),
            });
            let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
            assert!(
                text.contains("  selected: concurrent via stored_qualification\n"),
                "{text}"
            );
            assert!(
                text.contains(&format!(
                    "  fallback reason: {}\n",
                    runtime_violation_name(fallback)
                )),
                "{text}"
            );
            assert!(text.contains("  completed route: sequential\n"), "{text}");
        }

        // Failed retry with an empty event window must leave completed route unknown.
        let mut failed = fixture_report();
        failed.probe = Some(SupportProbeResult {
            snapshot: SupportSnapshot::bounded(0, 60_000, None, Vec::new(), Vec::new(), Vec::new()),
            schedule: CaptureSchedule::Concurrent,
            source: CaptureScheduleSource::StoredQualification,
            outcome: ProbeOutcome::Failed,
            fallback_reason: Some(RuntimeViolationLabel::PairArmFailure),
            rgb: ProbeRoleOutcome::Failed,
            ir: ProbeRoleOutcome::Failed,
            completed_route: None,
            acquisition_failure: None,
            roles_sampled: Some(true),
            context_produced: Some(true),
        });
        let failed_text = String::from_utf8(render_text(&failed).unwrap()).unwrap();
        assert!(
            failed_text.contains("  selected: concurrent via stored_qualification\n"),
            "{failed_text}"
        );
        assert!(
            failed_text.contains("  fallback reason: pair_arm_failure\n"),
            "{failed_text}"
        );
        assert!(
            failed_text.contains("  completed route: unknown\n"),
            "{failed_text}"
        );
    }

    #[test]
    fn passive_last_observed_delimits_fallback_window_on_schedule_restoration() {
        let op = irlume_common::diagnostics::OperationId::from_bytes([0x42; 16]);
        let mk_snapshot = |kinds: Vec<ShareSafeEventKind>| {
            let events = kinds
                .into_iter()
                .enumerate()
                .map(|(idx, kind)| irlume_common::diagnostics::ShareSafeEvent {
                    sequence: u64::try_from(idx + 1).unwrap(),
                    age_ms: 1_000,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind,
                })
                .collect();
            SupportSnapshot::bounded(60_000, MAX_HISTORY_MS, None, Vec::new(), events, Vec::new())
        };

        // Concurrent -> Fallback -> Concurrent -> Granted (standalone RGB
        // self-heal recapture closed the fallback window and returned to
        // concurrent mode before completing): must NOT claim sequential
        // fallback completed.
        let restored = mk_snapshot(vec![
            ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            },
            ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::StreamRecovery,
            },
            ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            },
            ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Granted,
            },
        ]);
        let restored_line = passive_last_observed_line(&restored).expect("observed line");
        assert_eq!(
            restored_line,
            "concurrent selected; fallback stream_recovery; operation completed. Current connection unverified."
        );
        assert!(!restored_line.contains("sequential fallback completed"));

        // Active fallback completion without frame-delivery proof: Concurrent -> Fallback -> Granted
        // (R2-DIAG-BUG-007: never upgrade into "sequential fallback completed").
        let fallback_done = mk_snapshot(vec![
            ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            },
            ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::PairArmFailure,
            },
            ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Granted,
            },
        ]);
        assert_eq!(
            passive_last_observed_line(&fallback_done).expect("observed line"),
            "concurrent selected; fallback pair_arm_failure; fallback requested; operation completed; delivery unverified. Current connection unverified."
        );

        // Restored concurrent followed by a later active fallback before completion.
        let second_fallback = mk_snapshot(vec![
            ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            },
            ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::StreamRecovery,
            },
            ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            },
            ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::PairArmFailure,
            },
            ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Granted,
            },
        ]);
        assert_eq!(
            passive_last_observed_line(&second_fallback).expect("observed line"),
            "concurrent selected; fallback pair_arm_failure; fallback requested; operation completed; delivery unverified. Current connection unverified."
        );

        // Failure after fallback keeps completed route unknown.
        let failed = mk_snapshot(vec![
            ShareSafeEventKind::CaptureScheduleSelected {
                schedule: CaptureSchedule::Concurrent,
                source: CaptureScheduleSource::StoredQualification,
            },
            ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::PairArmFailure,
            },
            ShareSafeEventKind::OperationFinished {
                outcome: CategoricalOutcome::Failed,
            },
        ]);
        assert_eq!(
            passive_last_observed_line(&failed).expect("observed line"),
            "concurrent selected; fallback pair_arm_failure; operation failed (completed route unknown). Current connection unverified."
        );
    }

    #[test]
    fn classify_daemon_response_separates_reachability_from_section_errors() {
        let secret_prose = "SYNTH_SECRET_DAEMON_PROSE_991";
        let op_failed = Response::OperationError {
            code: irlume_common::OperationErrorCode::OperationFailed,
            retryable: false,
            cause: None,
        };
        let not_auth = Response::OperationError {
            code: irlume_common::OperationErrorCode::NotAuthorized,
            retryable: false,
            cause: None,
        };

        for (probe, expected_section) in [
            (false, SupportSection::Daemon),
            (true, SupportSection::SupportProbe),
        ] {
            let (d, p, unavail, reach, responded) =
                classify_daemon_response(Ok(op_failed.clone()), probe);
            assert!(d.is_none() && p.is_none() && responded);
            assert!(matches!(reach, CheckState::Pass));
            assert_eq!(
                unavail,
                vec![SupportUnavailable {
                    section: expected_section,
                    reason: UnavailableReason::CollectionFailed,
                }]
            );

            let (d, p, unavail, reach, responded) =
                classify_daemon_response(Ok(not_auth.clone()), probe);
            assert!(d.is_none() && p.is_none() && responded);
            assert!(matches!(reach, CheckState::Pass));
            assert_eq!(
                unavail,
                vec![SupportUnavailable {
                    section: expected_section,
                    reason: UnavailableReason::NotAuthorized,
                }]
            );

            // Plain Error prose and unexpected replies count as reachable + collection_failed
            // and never carry daemon prose into the report.
            for reply in [Response::Error(secret_prose.into()), Response::Pong] {
                let (d, p, unavail, reach, responded) = classify_daemon_response(Ok(reply), probe);
                assert!(d.is_none() && p.is_none() && responded);
                assert!(matches!(reach, CheckState::Pass));
                assert_eq!(
                    unavail,
                    vec![SupportUnavailable {
                        section: expected_section,
                        reason: UnavailableReason::CollectionFailed,
                    }]
                );
                let json = serde_json::to_string(&unavail).unwrap();
                assert!(!json.contains(secret_prose), "{json}");
            }

            // Invalid/corrupt protocol replies prove the daemon answered on the
            // socket: keep reachability Pass and record CollectionFailed so
            // independent Health collection can still run.
            let (d, p, unavail, reach, responded) =
                classify_daemon_response(Err(DaemonRequestError::InvalidReply), probe);
            assert!(d.is_none() && p.is_none() && responded);
            assert!(matches!(reach, CheckState::Pass));
            assert_eq!(
                unavail,
                vec![SupportUnavailable {
                    section: expected_section,
                    reason: UnavailableReason::CollectionFailed,
                }]
            );

            // Transport failure alone produces daemon_unavailable + Unknown reachability.
            let (d, p, unavail, reach, responded) =
                classify_daemon_response(Err(DaemonRequestError::Transport), probe);
            assert!(d.is_none() && p.is_none() && !responded);
            assert!(matches!(reach, CheckState::Unknown));
            assert_eq!(
                unavail,
                vec![SupportUnavailable {
                    section: SupportSection::Daemon,
                    reason: UnavailableReason::DaemonUnavailable,
                }]
            );
        }

        // Verify io::ErrorKind -> DaemonRequestError mapping directly.
        assert_eq!(
            classify_daemon_request_error(&std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad json"
            )),
            DaemonRequestError::InvalidReply
        );
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::TimedOut,
        ] {
            assert_eq!(
                classify_daemon_request_error(&std::io::Error::new(kind, "transport")),
                DaemonRequestError::Transport
            );
        }
    }

    #[test]
    fn event_query_and_text_state_window_uptime_cap_scope_and_restart_boundary() {
        let make_snap = |uptime_ms: u64, queried_ms: u64, cap_hit: bool, withheld: bool| {
            let unavail = if withheld {
                vec![SupportUnavailable {
                    section: SupportSection::RecentEvents,
                    reason: UnavailableReason::NotAuthorized,
                }]
            } else {
                Vec::new()
            };
            SupportSnapshot::bounded(
                uptime_ms,
                MAX_HISTORY_MS,
                None,
                Vec::new(),
                Vec::new(),
                unavail,
            )
            .with_query_metadata(queried_ms, cap_hit)
        };

        // 1s window with uptime 42s -> complete coverage.
        let w_1s = parse_since_window(Some("1s")).unwrap();
        let snap_1s = make_snap(42_000, 1_000, false, true);
        let q_1s = build_event_query(w_1s, Some(&snap_1s));
        assert_eq!(q_1s.requested_since_ms, 1_000);
        assert_eq!(q_1s.effective_since_ms, 1_000);
        assert!(!q_1s.clamped_to_retention);
        assert_eq!(q_1s.account_scope, EventAccountScope::OwnAndDaemon);
        assert!(q_1s.incomplete_reasons.is_empty());

        // 1h clamped to 30m + recent restart (42s uptime) + cap eviction.
        let w_1h = parse_since_window(Some("1h")).unwrap();
        let snap_clamped = make_snap(42_000, MAX_HISTORY_MS, true, false);
        let q_clamped = build_event_query(w_1h, Some(&snap_clamped));
        assert_eq!(q_clamped.requested_since_ms, 3_600_000);
        assert_eq!(q_clamped.effective_since_ms, MAX_HISTORY_MS);
        assert!(q_clamped.clamped_to_retention);
        assert_eq!(q_clamped.account_scope, EventAccountScope::AllAccounts);
        assert_eq!(
            q_clamped.incomplete_reasons,
            vec![
                IncompleteCoverageReason::ClampedToRetentionCeiling,
                IncompleteCoverageReason::DaemonStartedWithinWindow,
                IncompleteCoverageReason::EventCapReached,
            ]
        );
        let mut report = fixture_report();
        report.daemon = Some(snap_clamped);
        report.event_query = Some(q_clamped);
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(
            text.contains(
                "window: effective 30m (requested 1h, clamped to retention ceiling; retention ceiling 30m; cap 256 events; history clears on restart)"
            ),
            "{text}"
        );
        assert!(text.contains("daemon uptime: 42s\n"), "{text}");
        assert!(
            text.contains("requested window clamped to retention ceiling; daemon started within requested window; event retention cap reached"),
            "{text}"
        );

        // Daemon absent still states window, cap, and restart boundary.
        let w_default = SinceWindow::default_window();
        let q_absent = build_event_query(w_default, None);
        assert_eq!(q_absent.daemon_uptime_ms, None);
        assert_eq!(q_absent.account_scope, EventAccountScope::Unknown);
        let mut absent_report = fixture_report();
        absent_report.event_query = Some(q_absent);
        let absent_text = String::from_utf8(render_text(&absent_report).unwrap()).unwrap();
        assert!(
            absent_text.contains("history clears on restart"),
            "{absent_text}"
        );
        assert!(
            absent_text.contains("daemon uptime: unavailable"),
            "{absent_text}"
        );
    }

    #[test]
    fn parse_human_args_strips_at_most_one_inline_prefix_and_validates_like_spaced_form() {
        for bad in [
            vec!["support-report".into(), "--since=--since=10m".into()],
            vec!["support-report".into(), "--output=--output=case.txt".into()],
            vec!["support-report".into(), "--output=-case.txt".into()],
            vec!["support-report".into(), "--output=".into()],
            vec!["support-report".into(), "--since=".into()],
        ] {
            assert!(
                parse_human_args(&bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // Explicit ./ prefix for dash-leading filenames and `=` inside paths remain accepted.
        let dash_rel = parse_human_args(&[
            "support-report".into(),
            "--output=./-case.txt".into(),
            "--since=1h".into(),
        ])
        .unwrap();
        assert_eq!(dash_rel.output, Some(PathBuf::from("./-case.txt")));
        assert!(dash_rel.since.clamped);
        assert_eq!(dash_rel.since.requested_ms, 3_600_000);
        assert_eq!(dash_rel.since.effective_ms, MAX_HISTORY_MS);

        let eq_path =
            parse_human_args(&["support-report".into(), "--output=dir/a=b.txt".into()]).unwrap();
        assert_eq!(eq_path.output, Some(PathBuf::from("dir/a=b.txt")));
    }

    #[test]
    fn readiness_covers_starting_old_daemon_litert_pad_routes_version_skew_and_unstable_selection()
    {
        use crate::backend_control::BackendObservation;
        use irlume_common::backend::{Backend, Selection};
        use irlume_common::backend_status::{BackendReadiness, BackendStatus};

        let hybrid_sel = Selection {
            backend: Backend::Hybrid,
            generation: [1; 16],
        };
        let litert_sel = Selection {
            backend: Backend::LiteRt,
            generation: [2; 16],
        };

        // 1. Starting daemon with valid ring.
        let starting_obs = BackendObservation {
            configured: Ok(hybrid_sel),
            selection_stable: true,
            active: None,
            starting: true,
            query_error: None,
            reported: Some(BackendStatus::starting()),
        };
        let starting = build_readiness(
            "0.22.0",
            Some(&Response::Error("irlumed is still starting".into())),
            Some(&Response::Ok("starting".into())),
            &starting_obs,
        );
        assert_eq!(starting.state, DaemonReadinessState::Starting);
        assert_eq!(starting.required_pad_ready, RequiredPadState::Unknown);
        assert_eq!(starting.daemon_version, None);

        // 2. Old daemon omitting optional Health fields.
        let old_health = Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: true,
            adapter: true,
            rgb_pad: None,
            ir_pad: None,
            version: String::new(),
            apparmor: None,
            split_trust: None,
            model_cache: None,
            capture_blocked: None,
            debug_logging_active: None,
        };
        let unconfirmed_obs = BackendObservation {
            configured: Ok(hybrid_sel),
            selection_stable: true,
            active: None,
            starting: false,
            query_error: Some(std::io::ErrorKind::NotFound),
            reported: None,
        };
        let old = build_readiness("0.22.0", Some(&old_health), None, &unconfirmed_obs);
        assert_eq!(old.state, DaemonReadinessState::Ready);
        assert_eq!(old.daemon_version, None);
        assert_eq!(old.version_match, VersionMatch::Unknown);
        assert_eq!(old.required_pad_ready, RequiredPadState::Unknown);
        assert_eq!(old.model_cache, ModelCacheState::Unknown);
        assert_eq!(old.capture_blocked, None);

        // 3. Confirmed LiteRT + version skew.
        let litert_obs = BackendObservation {
            configured: Ok(litert_sel),
            selection_stable: true,
            active: Some(litert_sel),
            starting: false,
            query_error: None,
            reported: Some(BackendStatus::ready(litert_sel)),
        };
        let litert_health = Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: true,
            adapter: true,
            rgb_pad: Some(PadModelStatus::Loaded),
            ir_pad: Some(PadModelStatus::Loaded),
            version: "0.21.0".into(),
            apparmor: Some("irlumed (enforce)".into()),
            split_trust: Some(false),
            model_cache: None,
            capture_blocked: Some(false),
            debug_logging_active: None,
        };
        let litert = build_readiness("0.22.0", Some(&litert_health), None, &litert_obs);
        assert_eq!(litert.configured_backend, InferenceBackendState::Litert);
        assert_eq!(litert.active_backend, InferenceBackendState::Litert);
        assert_eq!(litert.configured_vs_active, BackendMatchState::Match);
        assert_eq!(litert.model_cache, ModelCacheState::NotApplicable);
        assert_eq!(litert.version_match, VersionMatch::Mismatch);
        assert_eq!(litert.required_pad_ready, RequiredPadState::Ready);

        // 4. Hybrid secure without required IR PAD explains password fallback without calibration.
        let missing_ir_pad = Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: true,
            adapter: true,
            rgb_pad: Some(PadModelStatus::Loaded),
            ir_pad: Some(PadModelStatus::LoadFailed),
            version: "0.22.0".into(),
            apparmor: None,
            split_trust: Some(false),
            model_cache: Some(ModelCacheStatus::Fallback {
                reason: "/var/cache/irlume/secret-path-error".into(),
            }),
            capture_blocked: Some(true),
            debug_logging_active: None,
        };
        let hybrid_fail = build_readiness("0.22.0", Some(&missing_ir_pad), None, &unconfirmed_obs);
        assert_eq!(
            hybrid_fail.required_pad_ready,
            RequiredPadState::UnavailablePasswordFallback
        );
        assert_eq!(hybrid_fail.model_cache, ModelCacheState::Fallback);
        assert_eq!(hybrid_fail.capture_blocked, Some(true));
        let mut r = fixture_report();
        r.readiness = Some(hybrid_fail);
        let text = String::from_utf8(render_text(&r).unwrap()).unwrap();
        assert!(text.contains("fall back to password"), "{text}");
        assert!(!text.contains("/var/cache/irlume"), "{text}");

        // 5. RGB-only convenience with loaded RGB PAD and missing IR PAD is ready.
        let rgb_only_health = Response::Health {
            tier: "convenience".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: false,
            adapter: false,
            rgb_pad: Some(PadModelStatus::Loaded),
            ir_pad: Some(PadModelStatus::Missing),
            version: "0.22.0".into(),
            apparmor: None,
            split_trust: None,
            model_cache: Some(ModelCacheStatus::Disabled),
            capture_blocked: Some(false),
            debug_logging_active: None,
        };
        let rgb_ready = build_readiness("0.22.0", Some(&rgb_only_health), None, &unconfirmed_obs);
        assert_eq!(rgb_ready.required_pad_ready, RequiredPadState::Ready);

        // 6. Changed selection during observation + configured-vs-active mismatch.
        let unstable_obs = BackendObservation {
            configured: Ok(litert_sel),
            selection_stable: false,
            active: None,
            starting: false,
            query_error: None,
            reported: Some(BackendStatus::ready(hybrid_sel)),
        };
        let unstable = build_readiness("0.22.0", Some(&rgb_only_health), None, &unstable_obs);
        assert_eq!(unstable.active_backend, InferenceBackendState::Unknown);
        assert_eq!(
            unstable.configured_vs_active,
            BackendMatchState::SelectionChanged
        );

        let mismatch_obs = BackendObservation {
            configured: Ok(litert_sel),
            selection_stable: true,
            active: None,
            starting: false,
            query_error: None,
            reported: Some(BackendStatus {
                active: Some(hybrid_sel),
                readiness: BackendReadiness::Ready,
            }),
        };
        let mismatch = build_readiness("0.22.0", Some(&rgb_only_health), None, &mismatch_obs);
        assert_eq!(mismatch.active_backend, InferenceBackendState::Unknown);
        assert_eq!(mismatch.configured_vs_active, BackendMatchState::Differs);
    }

    #[test]
    fn environment_classifiers_handle_systemd_lightdm_pam_nixos_sessions_and_confinement() {
        // Distro allowlist and kernel series.
        assert_eq!(
            classify_distro_series("ID=fedora\nVERSION_ID=44\n"),
            (DistroSeriesFamily::Fedora, Some("44".into()))
        );
        assert_eq!(
            classify_distro_series("ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            (DistroSeriesFamily::Ubuntu, Some("24.04".into()))
        );
        assert_eq!(
            classify_distro_series("ID=nixos\nVERSION_ID=\"25.05.20260101.deadbeef\"\n"),
            (DistroSeriesFamily::Nixos, Some("25.05".into()))
        );
        assert_eq!(
            classify_distro_series("ID=arch\n"),
            (DistroSeriesFamily::Arch, Some("rolling".into()))
        );
        assert_eq!(
            classify_distro_series("ID=custom-secret-distro\nVERSION_ID=myhost-1\n"),
            (DistroSeriesFamily::OtherUnknown, None)
        );
        assert_eq!(
            kernel_series_from("6.12.1-custom-secret-hostname"),
            Some("6.12".into())
        );

        // Systemd socket-only activation, admin-disabled timer, LightDM absent vs present.
        let show_no_lightdm = "\
Id=irlumed.socket\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n\
Id=irlumed.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=static\n\n\
Id=irlume-reconcile.path\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n\
Id=irlume-reconcile.timer\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n";
        let (mgr, units) = parse_systemd_show_units(show_no_lightdm, false);
        assert_eq!(mgr, ServiceManagerState::Systemd);
        assert_eq!(units.irlumed_socket, UnitState::Active);
        assert_eq!(units.irlumed_service, UnitState::Inactive);
        assert_eq!(units.reconcile_path, UnitState::Active);
        assert_eq!(units.reconcile_timer, UnitState::Disabled);
        assert_eq!(units.lightdm_refresh_path, UnitState::NotApplicable);
        assert_eq!(units.lightdm_refresh_timer, UnitState::NotApplicable);

        let show_lightdm = format!(
            "{show_no_lightdm}\n\
             Id=irlume-lightdm-refresh.path\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n\
             Id=irlume-lightdm-refresh.timer\nLoadState=masked\nActiveState=inactive\nUnitFileState=masked\n"
        );
        let (_, units_ldm) = parse_systemd_show_units(&show_lightdm, true);
        assert_eq!(units_ldm.lightdm_refresh_path, UnitState::Active);
        assert_eq!(units_ldm.lightdm_refresh_timer, UnitState::Masked);

        // Non-systemd host units.
        let non_sys = unsupported_host_units(false);
        assert_eq!(non_sys.irlumed_socket, UnitState::UnsupportedHost);
        assert_eq!(non_sys.lightdm_refresh_path, UnitState::NotApplicable);

        // Session types and desktop families.
        assert_eq!(
            classify_session_type(Some("wayland"), false, false),
            SessionType::Wayland
        );
        assert_eq!(
            classify_session_type(Some("x11"), false, false),
            SessionType::X11
        );
        assert_eq!(
            classify_session_type(None, false, false),
            SessionType::Unknown
        );
        assert_eq!(
            classify_desktop_family(Some("KDE"), None),
            DesktopFamily::Kde
        );
        assert_eq!(
            classify_desktop_family(Some("secret-custom-wm"), None),
            DesktopFamily::Other
        );
        assert_eq!(classify_desktop_family(None, None), DesktopFamily::Unknown);

        // Confinement enums never leak raw labels, and unreadable kernel
        // apparmor flag stays Unknown instead of Disabled (R2-DIAG-BUG-019).
        assert_eq!(
            classify_apparmor_confinement(Some(true), Some("irlumed (enforce)")),
            AppArmorConfinement::Enforce
        );
        assert_eq!(
            classify_apparmor_confinement(Some(true), Some("irlumed (complain)")),
            AppArmorConfinement::Complain
        );
        assert_eq!(
            classify_apparmor_confinement(Some(true), Some("unconfined")),
            AppArmorConfinement::Unconfined
        );
        assert_eq!(
            classify_apparmor_confinement(Some(false), None),
            AppArmorConfinement::Disabled
        );
        assert_eq!(
            classify_apparmor_confinement(Some(true), None),
            AppArmorConfinement::Unknown
        );
        assert_eq!(
            classify_apparmor_confinement(None, None),
            AppArmorConfinement::Unknown
        );
        assert_eq!(
            classify_selinux_mode(true, Some("1\n")),
            SelinuxMode::Enforcing
        );
        assert_eq!(
            classify_selinux_module(true, false, None),
            SelinuxModuleSummary::UnknownRequiresRoot
        );
        assert_eq!(
            classify_selinux_socket_label(true, Some("system_u:object_r:irlume_runtime_t:s0")),
            SelinuxSocketState::ExpectedType
        );
        assert_eq!(
            classify_selinux_socket_label(true, Some("system_u:object_r:var_run_t:s0")),
            SelinuxSocketState::OtherType
        );
    }

    #[test]
    fn map_pam_role_matches_pamwire_constants_and_surface_facts() {
        assert_eq!(crate::pamwire::ROLE_LOGIN, "login-screen");
        assert_eq!(crate::pamwire::ROLE_LOGIN_FP, "login-screen-fingerprint");
        assert_eq!(crate::pamwire::ROLE_LOCK, "lock-screen");
        assert_eq!(crate::pamwire::ROLE_SUDO, "sudo");
        assert_eq!(crate::pamwire::ROLE_POLKIT, "polkit");

        assert_eq!(
            map_pam_role(crate::pamwire::ROLE_LOGIN),
            Some(PamRole::Login)
        );
        assert_eq!(
            map_pam_role(crate::pamwire::ROLE_LOGIN_FP),
            Some(PamRole::LoginFingerprint)
        );
        assert_eq!(map_pam_role(crate::pamwire::ROLE_LOCK), Some(PamRole::Lock));
        assert_eq!(map_pam_role(crate::pamwire::ROLE_SUDO), Some(PamRole::Sudo));
        assert_eq!(
            map_pam_role(crate::pamwire::ROLE_POLKIT),
            Some(PamRole::Polkit)
        );
        assert_eq!(map_pam_role("unknown-role"), None);

        // Every row emitted by pamwire::surface_facts() must map cleanly so
        // login, fingerprint-login, and lock-screen surfaces are never dropped.
        let facts = crate::pamwire::surface_facts();
        assert!(!facts.is_empty());
        for fact in facts {
            assert!(
                map_pam_role(fact.role).is_some(),
                "pamwire surface role {:?} was unexpectedly dropped",
                fact.role
            );
        }
    }

    #[test]
    fn override_drift_summary_covers_all_five_states_and_precedence() {
        let vendor_path = "/usr/lib/pam.d/sddm";
        let vendor_v1 = "auth substack system-auth\naccount include system-auth\n";
        let vendor_v2 = "auth required pam_faillock.so preauth\nauth substack system-auth\naccount include system-auth\n";
        let wired_v1 =
            "auth sufficient pam_irlume.so\nauth substack system-auth\naccount include system-auth\n";
        let tracked_v1 = crate::pamwire::render_test_override(vendor_path, vendor_v1, wired_v1);
        let edited_v1 = format!("{tracked_v1}auth optional pam_custom.so\n");
        let stock_non_override = "auth include system-auth\n";

        // 1. No overrides (absent or plain stock /etc files).
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([
                (true, Ok(None), Ok(Some(vendor_v1))),
                (true, Ok(Some(stock_non_override)), Ok(Some(vendor_v1))),
            ])),
            PamOverrideDriftState::None
        );

        // 2. In-sync (tracked override matches its current vendor copy).
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([
                (true, Ok(None), Ok(Some(vendor_v1))),
                (true, Ok(Some(tracked_v1.as_str())), Ok(Some(vendor_v1))),
            ])),
            PamOverrideDriftState::InSync
        );

        // 3. Drifted (admin-edited override whose vendor copy changed: E2).
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([(
                true,
                Ok(Some(edited_v1.as_str())),
                Ok(Some(vendor_v2)),
            )])),
            PamOverrideDriftState::Drifted
        );

        // 4. Vendor-changed (unedited tracked override whose vendor copy changed: U2).
        // Must report Drifted, never InSync.
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([(
                true,
                Ok(Some(tracked_v1.as_str())),
                Ok(Some(vendor_v2)),
            )])),
            PamOverrideDriftState::Drifted
        );

        // 5. Unreadable (unreadable /etc file, unreadable vendor file, or
        // unmaintained symlink/hardlink override).
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([(
                true,
                Err(()),
                Ok(Some(vendor_v1)),
            )])),
            PamOverrideDriftState::Unknown
        );
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([(
                true,
                Ok(Some(tracked_v1.as_str())),
                Err(()),
            )])),
            PamOverrideDriftState::Unknown
        );
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([(
                false,
                Ok(Some(tracked_v1.as_str())),
                Ok(Some(vendor_v1)),
            )])),
            PamOverrideDriftState::Unknown
        );

        // Precedence: InSync + Unknown -> Unknown; Drifted + Unknown -> Drifted.
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([
                (true, Ok(Some(tracked_v1.as_str())), Ok(Some(vendor_v1))),
                (true, Err(()), Ok(Some(vendor_v1))),
            ])),
            PamOverrideDriftState::Unknown
        );
        assert_eq!(
            map_override_drift(crate::pamwire::override_drift_summary_for_test([
                (true, Ok(Some(tracked_v1.as_str())), Ok(Some(vendor_v2))),
                (true, Err(()), Ok(Some(vendor_v1))),
            ])),
            PamOverrideDriftState::Drifted
        );
    }

    #[test]
    fn selinux_module_list_parser_handles_loaded_absent_and_truncation() {
        assert_eq!(
            parse_selinux_module_list(b"abrt\t1.0.0\nirlume\t0.22.0\nsshd\t1.0.0\n", false),
            Some(true)
        );
        assert_eq!(
            parse_selinux_module_list(b"abrt\t1.0.0\nsshd\t1.0.0\n", false),
            Some(false)
        );
        // Truncated output containing a complete "irlume" line still confirms loaded.
        assert_eq!(
            parse_selinux_module_list(b"abrt\nirlume\nsshd_parti", true),
            Some(true)
        );
        // Truncated output without a complete "irlume" line degrades to Unknown (None),
        // even if a partial trailing fragment starts with "irlume".
        assert_eq!(parse_selinux_module_list(b"abrt\nsshd\nirlume", true), None);
    }

    #[test]
    fn run_command_bounded_drains_excess_stdout_without_sigpipe_and_times_out_promptly() {
        // Produce 1024 bytes of stdout while capping capture at 256 bytes: child
        // must not fail with SIGPIPE, capture stays bounded, and truncated is true.
        let mut big = Command::new("/bin/sh");
        big.args([
            "-c",
            "i=0; while [ $i -lt 64 ]; do printf '0123456789abcdef'; i=$((i+1)); done",
        ]);
        let res = run_command_bounded(&mut big, Instant::now() + Duration::from_secs(2), 256)
            .expect("command completes without SIGPIPE");
        assert!(res.success, "excess stdout must be drained without SIGPIPE");
        assert_eq!(res.stdout.len(), 256);
        assert!(res.truncated);

        // max_bytes == 0 discards stdout via Stdio::null() without creating a pipe.
        let mut discarded = Command::new("/bin/sh");
        discarded.args([
            "-c",
            "i=0; while [ $i -lt 64 ]; do printf '0123456789abcdef'; i=$((i+1)); done",
        ]);
        let res_null =
            run_command_bounded(&mut discarded, Instant::now() + Duration::from_secs(2), 0)
                .expect("Stdio::null command completes");
        assert!(res_null.success);
        assert!(res_null.stdout.is_empty());
        assert!(!res_null.truncated);

        // Timeout returns promptly even when a background grandchild inherits stdout
        // and keeps the pipe open past the timeout.
        let mut slow = Command::new("/bin/sh");
        slow.args(["-c", "sleep 2 & sleep 2"]);
        let started = Instant::now();
        let timed_out =
            run_command_bounded(&mut slow, Instant::now() + Duration::from_millis(120), 256);
        let elapsed = started.elapsed();
        assert!(timed_out.is_none(), "timed-out subprocess must return None");
        assert!(
            elapsed < Duration::from_millis(900),
            "timeout must return promptly without blocking on grandchild stdout (took {elapsed:?})"
        );
    }

    #[test]
    fn readiness_configured_error_is_unknown_and_ping_starting_is_exact() {
        use crate::backend_control::BackendObservation;
        use irlume_common::backend::SelectionError;

        let err_obs = BackendObservation {
            configured: Err(SelectionError::Invalid),
            selection_stable: false,
            active: None,
            starting: false,
            query_error: None,
            reported: None,
        };
        let readiness = build_readiness("0.22.0", None, None, &err_obs);
        assert_eq!(readiness.configured_backend, InferenceBackendState::Unknown);
        assert_eq!(
            readiness.configured_vs_active,
            BackendMatchState::Unknown,
            "configured Err must map to Unknown rather than SelectionChanged"
        );
        assert_eq!(readiness.state, DaemonReadinessState::Unknown);

        // Ping returning exact "starting" marks DaemonReadinessState::Starting,
        // while any other Response::Ok payload leaves state Unknown.
        let ping_starting = Response::Ok("starting".into());
        let starting_readiness = build_readiness("0.22.0", None, Some(&ping_starting), &err_obs);
        assert_eq!(starting_readiness.state, DaemonReadinessState::Starting);

        let ping_other = Response::Ok("pong".into());
        let other_readiness = build_readiness("0.22.0", None, Some(&ping_other), &err_obs);
        assert_eq!(other_readiness.state, DaemonReadinessState::Unknown);
    }

    #[test]
    fn event_query_trusts_explicit_false_truncation_and_falls_back_when_absent() {
        let events: Vec<_> = (1_u64..=256)
            .map(|seq| irlume_common::diagnostics::ShareSafeEvent {
                sequence: seq,
                age_ms: 1_000,
                operation_id: irlume_common::diagnostics::OperationId::from_bytes([seq as u8; 16]),
                operation: OperationClass::Authentication,
                kind: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Granted,
                },
            })
            .collect();

        // Modern daemon explicitly says events_truncated_by_cap = Some(false) even
        // when all 256 slots fit without eviction: CLI must trust Some(false).
        let snap_explicit_false = SupportSnapshot::bounded(
            1_200_000,
            MAX_HISTORY_MS,
            None,
            Vec::new(),
            events.clone(),
            Vec::new(),
        )
        .with_query_metadata(600_000, false);
        let q_false = build_event_query(SinceWindow::default_window(), Some(&snap_explicit_false));
        assert!(
            !q_false
                .incomplete_reasons
                .contains(&IncompleteCoverageReason::EventCapReached),
            "Some(false) must not be overridden by len() >= max_events"
        );

        // Older daemon omits events_truncated_by_cap (None): CLI falls back to
        // len() >= max_events.
        let snap_legacy = SupportSnapshot::bounded(
            1_200_000,
            MAX_HISTORY_MS,
            None,
            Vec::new(),
            events,
            Vec::new(),
        );
        assert_eq!(snap_legacy.events_truncated_by_cap(), None);
        let q_legacy = build_event_query(SinceWindow::default_window(), Some(&snap_legacy));
        assert!(
            q_legacy
                .incomplete_reasons
                .contains(&IncompleteCoverageReason::EventCapReached),
            "None should fall back to len() >= max_events"
        );
        assert_eq!(q_legacy.truncation_coverage_unknown, None);

        // Current daemon explicitly reports unknown truncation coverage
        // (queried_since_ms = Some, events_truncated_by_cap = None) even with
        // fewer than 256 events and daemon uptime exceeding the window: CLI
        // must NOT claim complete coverage in text or JSON.
        let snap_unknown_overflow = SupportSnapshot::bounded(
            1_200_000,
            MAX_HISTORY_MS,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .with_query_metadata_opt(600_000, None);
        let q_unknown =
            build_event_query(SinceWindow::default_window(), Some(&snap_unknown_overflow));
        assert_eq!(
            q_unknown.incomplete_reasons,
            vec![IncompleteCoverageReason::EvictionTrackingOverflow]
        );
        assert_eq!(q_unknown.truncation_coverage_unknown, Some(true));
        let mut report = fixture_report();
        report.daemon = Some(snap_unknown_overflow);
        report.event_query = Some(q_unknown);
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(
            text.contains(
                "  coverage: unknown (daemon eviction tracking overflowed within window; earlier events may have been omitted)\n"
            ),
            "{text}"
        );
        assert!(
            !text.contains("coverage: within daemon uptime and retention bounds"),
            "unknown overflow coverage must never render as complete: {text}"
        );
    }

    #[test]
    fn end_to_end_synthetic_marker_privacy_projection_blocks_all_forbidden_data() {
        use crate::backend_control::BackendObservation;
        use irlume_camera::capture_qualification::{
            AcceptedStream, CameraEndpoint, ConnectionContext, ExactInterval, ExactRate,
            QualificationContext, QualifiedStreamRole, RequestedStream, StreamContract,
        };
        use irlume_common::backend::{Backend, Selection};
        use irlume_common::backend_status::BackendStatus;

        const MARKER_ACCOUNT: &str = "SYNTH_ACCT_991";
        const MARKER_HOST: &str = "SYNTH_HOST_772";
        const MARKER_HOME: &str = "/home/SYNTH_ACCT_991/private";
        const MARKER_PROFILE: &str = "SYNTH_PROFILE_334";
        const MARKER_SERIAL: &str = "SYNTH_SERIAL_556";
        const MARKER_NODE: &str = "/dev/video77";
        const MARKER_SCORE: &str = "0.873421";
        const MARKER_PROSE: &str = "SYNTH_DEBUG_PROSE_889";
        const MARKER_AA: &str = "SYNTH_AA_CUSTOM_LABEL";
        const MARKER_SELINUX: &str = "SYNTH_SELINUX_TYPE_445";

        // Feed MARKER_SERIAL through real CameraEndpoint -> QualificationContext
        // -> diagnostic_camera_contexts() to verify raw serial stripping while
        // serial_present stays true.
        let synth_endpoint = |role, interface_number, descriptor: &str| {
            CameraEndpoint::new(
                descriptor.repeat(32),
                0x046d,
                0x085e,
                Some(MARKER_SERIAL.into()),
                interface_number,
                FIXTURE_USB_DEVPATH.into(),
                role,
                ConnectionContext::new(
                    FIXTURE_CONTROLLER.into(),
                    5_000_000,
                    "uvcvideo".into(),
                    "uvc-v4l2".into(),
                )
                .unwrap(),
            )
            .unwrap()
        };
        let synth_stream = |role, fourcc: &str, height: u32, floor: ExactRate| {
            StreamContract::new(
                role,
                RequestedStream::new(
                    640,
                    height,
                    fourcc.into(),
                    ExactInterval::new(1, 30).unwrap(),
                )
                .unwrap(),
                AcceptedStream::new(
                    640,
                    height,
                    fourcc.into(),
                    1_280,
                    640 * height * 2,
                    0,
                    8,
                    1,
                    1,
                    0,
                    ExactInterval::new(1, 30).unwrap(),
                )
                .unwrap(),
                floor,
            )
            .unwrap()
        };
        let synth_pair = QualificationContext::new(
            synth_endpoint(QualifiedStreamRole::Rgb, 0, "ab"),
            synth_endpoint(QualifiedStreamRole::Ir, 2, "cd"),
            synth_stream(
                QualifiedStreamRole::Rgb,
                "YUYV",
                480,
                ExactRate::new(15, 2).unwrap(),
            ),
            synth_stream(
                QualifiedStreamRole::Ir,
                "GREY",
                400,
                ExactRate::new(15, 1).unwrap(),
            ),
        )
        .unwrap();
        let projected_cameras = synth_pair.diagnostic_camera_contexts(3, 3).unwrap();
        assert!(
            projected_cameras.iter().all(|camera| camera.serial_present),
            "MARKER_SERIAL must be ingested and projected as serial_present=true"
        );

        let sel = Selection {
            backend: Backend::Hybrid,
            generation: [
                0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x13, 0x37, 0x42, 0x99, 0x55, 0xaa,
                0xf0, 0x0d,
            ],
        };
        let obs = BackendObservation {
            configured: Ok(sel),
            selection_stable: true,
            active: Some(sel),
            starting: false,
            query_error: None,
            reported: Some(BackendStatus::ready(sel)),
        };
        let health = Response::Health {
            tier: "secure".into(),
            rgb_dev: Some(MARKER_NODE.into()),
            ir_dev: Some("/dev/video78".into()),
            mesh: true,
            adapter: true,
            rgb_pad: Some(PadModelStatus::Loaded),
            ir_pad: Some(PadModelStatus::Loaded),
            version: "0.22.0".into(),
            apparmor: Some(format!("{MARKER_AA} (enforce)")),
            split_trust: Some(false),
            model_cache: Some(ModelCacheStatus::Fallback {
                reason: format!("{MARKER_HOME} {MARKER_PROSE} score={MARKER_SCORE}"),
            }),
            capture_blocked: Some(false),
            debug_logging_active: None,
        };
        let readiness = build_readiness("0.22.0", Some(&health), None, &obs);

        let (distro_family, release_series) = classify_distro_series(&format!(
            "ID={MARKER_HOST}\nVERSION_ID={MARKER_PROFILE}\nPRETTY_NAME=\"{MARKER_ACCOUNT}\"\n"
        ));
        let environment = SupportEnvironment {
            distro_family,
            release_series,
            kernel_series: kernel_series_from(&format!("6.12.1-{MARKER_HOST}")),
            caller_session: CallerSessionSummary {
                desktop_family: classify_desktop_family(Some(MARKER_PROFILE), None),
                session_type: classify_session_type(Some(MARKER_HOST), true, false),
                elevated_caller: false,
            },
            login_manager: classify_display_manager(Some(MARKER_ACCOUNT), false),
            pam: SupportPamSummary {
                surfaces: vec![SupportPamSurface {
                    role: PamRole::Login,
                    wired: true,
                    mode: Some(PamMode::OnDemand),
                    read_state: PamReadState::Unreadable,
                }],
                override_drift: PamOverrideDriftState::Drifted,
                regenerator: PamRegeneratorState::None,
            },
            service_manager: ServiceManagerState::NonSystemd,
            units: unsupported_host_units(false),
            confinement: ConfinementSummary {
                apparmor: classify_apparmor_confinement(
                    Some(true),
                    Some(&format!("{MARKER_AA} (enforce)")),
                ),
                selinux_mode: classify_selinux_mode(true, Some("1")),
                selinux_module: classify_selinux_module(true, false, None),
                selinux_socket_label: classify_selinux_socket_label(
                    true,
                    Some(&format!("system_u:object_r:{MARKER_SELINUX}:s0")),
                ),
            },
        };

        // Build a report with 256 events so the TUI preview truncates while
        // preserving the account-scope / privacy-checklist [!] warning.
        let mut report = fixture_camera_report();
        report.effective_privilege = EffectivePrivilege::Root;
        report.readiness = Some(readiness);
        report.environment = Some(environment);
        let events: Vec<_> = (1_u64..=256)
            .map(|seq| irlume_common::diagnostics::ShareSafeEvent {
                sequence: seq,
                age_ms: 1_000,
                operation_id: irlume_common::diagnostics::OperationId::from_bytes([seq as u8; 16]),
                operation: OperationClass::Authentication,
                kind: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Denied,
                },
            })
            .collect();
        let snap = report.daemon.as_mut().unwrap();
        snap.cameras = projected_cameras.to_vec();
        if let Some(capture) = snap.capture.as_mut() {
            capture.qualification_context = projected_cameras[0].qualification_token;
        }
        snap.events = events;
        ReportTokenKey::fresh().apply(snap);
        report.event_query = Some(build_event_query(
            SinceWindow::default_window(),
            report.daemon.as_ref(),
        ));

        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        let json = serde_json::to_string(&report).unwrap();
        let preview_lines =
            crate::tui::sheets::support_report_sheet::preview_lines_from_text(&text);
        let preview = preview_lines.join("\n");

        assert!(
            preview.contains("preview truncated"),
            "256-event report must trigger TUI preview truncation"
        );
        assert!(
            preview_lines.iter().any(|line| line.starts_with("  [!] ")),
            "truncated TUI preview must preserve [!] account-scope privacy warnings:\n{preview}"
        );
        assert!(
            preview_lines
                .iter()
                .any(|line| line.starts_with("  account scope: ")),
            "truncated TUI preview must preserve account scope line:\n{preview}"
        );

        for surface in [&text, &json, &preview] {
            for marker in [
                MARKER_ACCOUNT,
                MARKER_HOST,
                MARKER_HOME,
                MARKER_PROFILE,
                MARKER_SERIAL,
                MARKER_NODE,
                "/dev/video78",
                MARKER_SCORE,
                MARKER_PROSE,
                MARKER_AA,
                MARKER_SELINUX,
                "deadbeefcafebabe",
            ] {
                assert!(
                    !surface.contains(marker),
                    "synthetic marker {marker} leaked into shareable output"
                );
            }
        }
    }

    #[test]
    fn passive_last_observed_uses_segment_boundaries_and_never_claims_verified_fallback_delivery() {
        use irlume_common::diagnostics::{
            CaptureSchedule, CaptureScheduleSource, OperationId, RuntimeViolationLabel,
            ShareSafeEvent,
        };
        let op = OperationId::from_bytes([7; 16]);

        // Fallback + Completed without delivery evidence -> delivery unverified.
        let snap = SupportSnapshot::bounded(
            10_000,
            60_000,
            None,
            Vec::new(),
            vec![
                ShareSafeEvent {
                    sequence: 1,
                    age_ms: 500,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: CaptureSchedule::Concurrent,
                        source: CaptureScheduleSource::StoredQualification,
                    },
                },
                ShareSafeEvent {
                    sequence: 2,
                    age_ms: 400,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::CaptureFallback {
                        reason: RuntimeViolationLabel::PairArmFailure,
                    },
                },
                ShareSafeEvent {
                    sequence: 3,
                    age_ms: 100,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
            ],
            Vec::new(),
        );
        let line = passive_last_observed_line(&snap).unwrap();
        assert!(
            line.contains("fallback requested; operation completed; delivery unverified")
                && !line.contains("sequential fallback completed"),
            "{line}"
        );

        // Segment reset: second CaptureScheduleSelected clears earlier fallback.
        let snap_reset = SupportSnapshot::bounded(
            10_000,
            60_000,
            None,
            Vec::new(),
            vec![
                ShareSafeEvent {
                    sequence: 1,
                    age_ms: 900,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: CaptureSchedule::Concurrent,
                        source: CaptureScheduleSource::StoredQualification,
                    },
                },
                ShareSafeEvent {
                    sequence: 2,
                    age_ms: 800,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::CaptureFallback {
                        reason: RuntimeViolationLabel::PairArmFailure,
                    },
                },
                ShareSafeEvent {
                    sequence: 3,
                    age_ms: 300,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: CaptureSchedule::Sequential,
                        source: CaptureScheduleSource::RuntimeHealth,
                    },
                },
                ShareSafeEvent {
                    sequence: 4,
                    age_ms: 100,
                    operation_id: op,
                    operation: OperationClass::Authentication,
                    kind: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
            ],
            Vec::new(),
        );
        let line = passive_last_observed_line(&snap_reset).unwrap();
        assert!(
            line.contains("sequential selected; fallback pair_arm_failure; operation completed")
                && !line.contains("fallback requested")
                && !line.contains("sequential fallback completed"),
            "{line}"
        );
    }

    #[test]
    fn legacy_and_conflicting_probe_provenance_stay_unverified() {
        use irlume_common::diagnostics::{
            CaptureSchedule, CaptureScheduleSource, QualificationState,
        };
        let mut report = fixture_camera_report();
        if let Some(capture) = report.daemon.as_mut().and_then(|s| s.capture.as_mut()) {
            capture.context_source = None;
            capture.context_age = None;
            capture.qualification_state = QualificationState::QualifiedConcurrent;
        }
        // Legacy daemon reply: successful probe without context_produced or context_source.
        report.probe = Some(SupportProbeResult {
            snapshot: report.daemon.clone().unwrap(),
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            outcome: ProbeOutcome::Captured,
            fallback_reason: None,
            rgb: ProbeRoleOutcome::Captured,
            ir: ProbeRoleOutcome::Captured,
            completed_route: Some(ProbeCompletedRoute::Sequential),
            acquisition_failure: None,
            roles_sampled: Some(true),
            context_produced: None,
        });
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(text.contains("provenance unverified"), "{text}");
        assert!(!text.contains("live_probe"), "{text}");
        assert!(!text.contains("age=current_operation"), "{text}");

        // Conflicting markers: context_produced=true vs context_source=Retained.
        let mut conflicting_capture = report.daemon.as_ref().unwrap().capture.clone().unwrap();
        conflicting_capture.context_source = Some(CaptureContextSource::Retained);
        let mut conflicting_probe = report.probe.clone().unwrap();
        conflicting_probe.context_produced = Some(true);
        assert_eq!(
            classify_probe_context_provenance(&conflicting_probe, Some(&conflicting_capture)),
            ProbeContextProvenance::Unverified
        );
    }

    #[test]
    fn truncated_systemd_show_drops_partial_trailing_block_and_split_opt_in_renders() {
        let partial = "\
Id=irlumed.socket\n\
LoadState=loaded\n\
ActiveState=active\n\
UnitFileState=enabled\n\
\n\
Id=irlumed.service\n\
LoadState=loaded\n\
ActiveState=inac";
        let (mgr, units) = parse_systemd_show_units_bounded(partial, true, false);
        assert_eq!(mgr, ServiceManagerState::Systemd);
        assert_eq!(units.irlumed_socket, UnitState::Active);
        assert_eq!(
            units.irlumed_service,
            UnitState::Unknown,
            "trailing truncated unit block must stay Unknown"
        );

        // R2-DIAG-BUG-020: split_trust renders in text readiness block, and
        // R2-DIAG-IMP-005: Now & Visible history blocks render without raw op IDs.
        let mut report = fixture_camera_report();
        let sel = irlume_common::backend::Selection {
            backend: irlume_common::backend::Backend::LiteRt,
            generation: [1u8; 16],
        };
        let backend_obs = crate::backend_control::BackendObservation {
            configured: Ok(sel),
            active: Some(sel),
            reported: None,
            selection_stable: true,
            starting: false,
            query_error: None,
        };
        let health = Response::Health {
            tier: "secure".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: true,
            adapter: true,
            rgb_pad: Some(PadModelStatus::Loaded),
            ir_pad: Some(PadModelStatus::Loaded),
            version: env!("CARGO_PKG_VERSION").into(),
            apparmor: None,
            split_trust: Some(true),
            model_cache: None,
            capture_blocked: Some(false),
            debug_logging_active: None,
        };
        report.readiness = Some(build_readiness(
            env!("CARGO_PKG_VERSION"),
            Some(&health),
            None,
            &backend_obs,
        ));
        let text = String::from_utf8(render_text(&report).unwrap()).unwrap();
        assert!(text.contains("running split-pair opt-in: yes"), "{text}");
        assert!(
            text.contains("\nNow\n") && text.contains("\nVisible history\n"),
            "{text}"
        );
    }

    #[test]
    fn empty_ready_snapshot_does_not_emit_collection_failed_for_camera_or_capture() {
        // R2-VM-BACK-003: a ready daemon with no retained camera context yet
        // must NOT report CameraContext/CaptureSchedule as CollectionFailed.
        let empty_snap =
            SupportSnapshot::bounded(5_000, 60_000, None, Vec::new(), Vec::new(), Vec::new());
        let backend_obs = crate::backend_control::BackendObservation {
            configured: Err(irlume_common::backend::SelectionError::Invalid),
            active: None,
            reported: None,
            selection_stable: true,
            starting: false,
            query_error: None,
        };
        let ready_secure = build_readiness(
            env!("CARGO_PKG_VERSION"),
            Some(&Response::Health {
                tier: "secure".into(),
                rgb_dev: None,
                ir_dev: None,
                mesh: true,
                adapter: false,
                rgb_pad: Some(PadModelStatus::Loaded),
                ir_pad: Some(PadModelStatus::Loaded),
                version: env!("CARGO_PKG_VERSION").into(),
                apparmor: None,
                split_trust: None,
                model_cache: None,
                capture_blocked: None,
                debug_logging_active: None,
            }),
            None,
            &backend_obs,
        );
        let mut unavailable = Vec::new();
        record_empty_snapshot_sections(Some(&empty_snap), &ready_secure, &mut unavailable);
        assert!(
            unavailable.is_empty(),
            "ready daemon without retained capture must not emit CollectionFailed: {unavailable:?}"
        );

        // When daemon confirms tier=none, emit NoCamera (not CollectionFailed).
        let ready_none = build_readiness(
            env!("CARGO_PKG_VERSION"),
            Some(&Response::Health {
                tier: "none".into(),
                rgb_dev: None,
                ir_dev: None,
                mesh: true,
                adapter: false,
                rgb_pad: None,
                ir_pad: None,
                version: env!("CARGO_PKG_VERSION").into(),
                apparmor: None,
                split_trust: None,
                model_cache: None,
                capture_blocked: None,
                debug_logging_active: None,
            }),
            None,
            &backend_obs,
        );
        let mut unavailable_none = Vec::new();
        record_empty_snapshot_sections(Some(&empty_snap), &ready_none, &mut unavailable_none);
        assert_eq!(
            unavailable_none,
            vec![
                SupportUnavailable {
                    section: SupportSection::CameraContext,
                    reason: UnavailableReason::NoCamera,
                },
                SupportUnavailable {
                    section: SupportSection::CaptureSchedule,
                    reason: UnavailableReason::NoCamera,
                },
            ]
        );
    }

    #[test]
    fn prepare_output_rejects_occupied_and_missing_parent_before_running_probe() {
        // R2-DIAG-IMP-011: invalid/occupied output destinations must fail
        // before the collector/probe callback is ever invoked.
        let (dir, _guard) = crate::testenv::scratch("support-preprobe");
        let existing = dir.join("already-here.txt");
        std::fs::write(&existing, b"original-contents").unwrap();

        let called = std::cell::Cell::new(false);
        let args = vec![
            "support-report".into(),
            "--probe".into(),
            "--output".into(),
            existing.to_string_lossy().into_owned(),
        ];
        let code = run_with_collector(&args, 0, |_, _| {
            called.set(true);
            fixture_report()
        });
        assert_ne!(code, ExitCode::SUCCESS);
        assert!(!called.get(), "occupied output must trigger zero probes");
        assert_eq!(std::fs::read(&existing).unwrap(), b"original-contents");

        let missing_parent = dir.join("no-such-dir/report.txt");
        let called2 = std::cell::Cell::new(false);
        let args2 = vec![
            "support-report".into(),
            "--probe".into(),
            "--output".into(),
            missing_parent.to_string_lossy().into_owned(),
        ];
        let code2 = run_with_collector(&args2, 0, |_, _| {
            called2.set(true);
            fixture_report()
        });
        assert_ne!(code2, ExitCode::SUCCESS);
        assert!(
            !called2.get(),
            "missing parent dir must trigger zero probes"
        );
    }

    #[test]
    fn apparmor_kernel_enabled_reader_is_tristate() {
        let (dir, _guard) = crate::testenv::scratch("apparmor-tristate");
        assert_eq!(
            read_apparmor_kernel_enabled(&dir.join("absent")),
            Some(false)
        );
        let yes = dir.join("yes");
        std::fs::write(&yes, "Y\n").unwrap();
        assert_eq!(read_apparmor_kernel_enabled(&yes), Some(true));
        let no = dir.join("no");
        std::fs::write(&no, "N\n").unwrap();
        assert_eq!(read_apparmor_kernel_enabled(&no), Some(false));
        // Directory read fails with EISDIR (non-NotFound error) -> None (Unknown).
        assert_eq!(read_apparmor_kernel_enabled(&dir), None);
    }

    #[test]
    fn run_command_bounded_kills_runaway_stdout_spammer_at_deadline() {
        let mut spam = Command::new("/bin/sh");
        spam.args([
            "-c",
            "while :; do printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; done",
        ]);
        let started = Instant::now();
        let res = run_command_bounded(&mut spam, started + Duration::from_millis(120), 256);
        let elapsed = started.elapsed();
        assert!(res.is_none(), "runaway stdout spammer must time out");
        assert!(
            elapsed < Duration::from_millis(900),
            "stdout spammer must not bypass cmd_deadline (took {elapsed:?})"
        );
    }

    #[test]
    fn staged_artifact_cleans_up_partial_file_on_drop_and_commit_failure() {
        let (dir, _guard) = crate::testenv::scratch("support-staged-cleanup");

        // 1. Drop without commit (simulates render error, write error, or unwind).
        let target1 = dir.join("uncommitted.txt");
        let staged = prepare_output_artifact(&target1).expect("stage artifact");
        let partial1 = staged.partial_path().unwrap().to_path_buf();
        assert!(partial1.exists(), "partial file exists while staged");
        drop(staged);
        assert!(
            !partial1.exists(),
            "dropping StagedArtifact must remove orphaned partial file {}",
            partial1.display()
        );

        // 2. Destination appears after prepare (commit failure): no partial left behind.
        let target2 = dir.join("race.txt");
        let staged2 = prepare_output_artifact(&target2).expect("stage artifact 2");
        let partial2 = staged2.partial_path().unwrap().to_path_buf();
        std::fs::write(&target2, b"existing").unwrap();
        let err = publish_prepared(fixture_report(), staged2, &target2);
        assert!(err.is_err(), "commit must fail when destination appears");
        assert!(
            !partial2.exists(),
            "failed commit must not leave orphaned partial file {}",
            partial2.display()
        );
        assert_eq!(std::fs::read(&target2).unwrap(), b"existing");
    }

    #[test]
    fn immutable_install_origins_map_onto_contract_1_install_channels() {
        use crate::commands::InstallOrigin;

        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::OstreeCopr)),
            "fedora_copr"
        );
        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::OstreeCoprNightly)),
            "fedora_copr_nightly"
        );
        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::OstreeLocalRpm(
                "irlume-0.22.0-1.fc44.x86_64".into()
            ))),
            "local_rpm"
        );
        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::BootcImage(
                "ghcr.io/ublue-os/bluefin:stable".into()
            ))),
            "local_rpm"
        );
        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::TransactionalRpm)),
            "local_rpm"
        );
        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::SystemdSysext(
                "/run/extensions/irlume".into()
            ))),
            "source"
        );
        assert_eq!(
            install_channel_name(map_install_origin(&InstallOrigin::NixOs)),
            "source"
        );
    }
}
