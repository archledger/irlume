// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Live observation snapshots, daemon polling, probes, and camera role resolution.

use super::*;

/// What one background `ListProfiles` produced (see `App::profiles_load`).
pub(super) enum ProfilesOutcome {
    Loaded {
        backend_generation: Option<[u8; 16]>,
        profiles: Vec<ProfileSummary>,
        camera_groups: Vec<irlume_common::CameraGroupSummary>,
        camera_store_error: Option<String>,
        primary_camera: Option<irlume_common::PrimaryCameraBinding>,
        ir_ratio_calibrated: bool,
        require_eyes_open: bool,
    },
    /// The daemon answered with a confirmed store/enrollment error (corrupt
    /// enrollment, missing template key): real state, shown on Repair.
    DaemonError(String),
    /// Typed non-store daemon query failure (authorization refusal, daemon
    /// starting/busy/unsupported, or socket access denied) (`R2-PARITY-004`).
    QueryFailure(crate::doctor::DaemonQueryFailure),
    /// The request itself failed (daemon down mid-load, timeout). Not state:
    /// the previous list stays and the next refresh retries.
    Transport(String),
}

/// Packaged AppArmor profile path for `irlumed`.
pub(super) const APPARMOR_PACKAGE_PROFILE: &str = "/etc/apparmor.d/usr.bin.irlumed";
/// Source-install AppArmor profile path for `irlumed`.
pub(super) const APPARMOR_SOURCE_PROFILE: &str = "/etc/apparmor.d/usr.local.bin.irlumed";

/// Observed on-disk presence of an `irlumed` AppArmor profile file.
///
/// Separate from live runtime confinement (`Health.apparmor`): a profile file
/// on disk does not prove it is loaded, and an unconfined daemon does not
/// prove a profile file exists at a specific path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum AppArmorProfilePresence {
    /// Not probed yet, or profile directory access failed (for example EACCES).
    #[default]
    Unknown,
    /// Neither candidate profile path exists on disk.
    Absent,
    /// A candidate profile file was observed on disk at this exact path.
    Present(&'static str),
}

impl AppArmorProfilePresence {
    /// Probe the two standard candidate paths (package install, then source
    /// install) without blocking on UI render or guessing a path on I/O errors.
    pub(super) fn probe() -> Self {
        Self::probe_candidates([
            (
                APPARMOR_PACKAGE_PROFILE,
                std::path::Path::new(APPARMOR_PACKAGE_PROFILE),
            ),
            (
                APPARMOR_SOURCE_PROFILE,
                std::path::Path::new(APPARMOR_SOURCE_PROFILE),
            ),
        ])
    }

    pub(super) fn probe_candidates(candidates: [(&'static str, &std::path::Path); 2]) -> Self {
        let mut saw_error = false;
        for (label, path) in candidates {
            match path.try_exists() {
                Ok(true) => return Self::Present(label),
                Ok(false) => {}
                Err(_) => saw_error = true,
            }
        }
        if saw_error {
            Self::Unknown
        } else {
            Self::Absent
        }
    }
}

/// Everything the PAM screen renders, gathered off the draw path.
#[derive(Default, Clone)]
pub(super) struct PamCache {
    /// `(label, present, wired)` per service, as `login status` reports.
    pub(super) rows: Vec<(String, bool, bool)>,
    /// Observed PAM wiring mode per entry in `rows` (`face-first`, `on-demand`,
    /// `keyring`, `verify`, or `None` when unwired or absent).
    pub(super) row_modes: Vec<Option<&'static str>>,
    /// Per-row read outcome (`Readable`, `NonUtf8`, `Unreadable`) from
    /// `pamwire::surface_facts()` so unreadable or non-UTF-8 stacks are never
    /// shown as clean "Password / not wired" rows (`R2-PARITY-016`).
    pub(super) row_read_states: Vec<crate::pamwire::SurfaceReadState>,
    /// `/sys/fs/selinux` existed at refresh time (Fedora-family).
    pub(super) selinux_present: bool,
    /// SELinux module state when present (`None` = needs root to tell).
    pub(super) selinux: Option<bool>,
    /// AppArmor enabled this boot (Debian/Ubuntu-family).
    pub(super) apparmor_enabled: bool,
    /// An irlume AppArmor profile is installed on disk.
    pub(super) apparmor_profiled: bool,
    /// Observed on-disk profile path state (separate from live confinement).
    pub(super) apparmor_profile: AppArmorProfilePresence,
    /// Wired greeters whose released password nothing turns into an open
    /// wallet (#200's advisory, the same walk `login status` prints).
    pub(super) handoffs: Vec<crate::pamwire::HandoffWarning>,
}

impl PamCache {
    /// Effective on-disk profile presence, preserving compatibility with tests
    /// that toggle only the boolean `apparmor_profiled` field.
    pub(super) fn observed_apparmor_profile(&self) -> AppArmorProfilePresence {
        match self.apparmor_profile {
            AppArmorProfilePresence::Unknown if self.apparmor_profiled => {
                AppArmorProfilePresence::Present(APPARMOR_PACKAGE_PROFILE)
            }
            other => other,
        }
    }
}

/// Every observation of the MACHINE the diagnostics and screens read,
/// gathered on a background thread. The sweep behind this struct spawns
/// fprintd-list two to three times, busctl three times, walks $PATH for
/// semodule, runs `ls -Z`, and touches V4L2 and sysfs; on a ThinkPad with a
/// slow TPM keeping the daemon busy, running it inline put every keypress
/// behind ~8.8s of it (measured), because each slow iteration made the next
/// sweep due immediately. The UI thread only ever READS the last snapshot;
/// tests construct one directly, which also makes the Repair checklist
/// deterministic under test for the first time.
/// Observed state of the daemon debug-tracing systemd drop-in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DebugTracingState {
    /// Background probe has not run yet.
    #[default]
    Unprobed,
    /// Persistent debug-tracing drop-in is active (`IRLUME_LOG=debug`).
    Active,
    /// Persistent debug-tracing drop-in is absent.
    Inactive,
    /// Drop-in directory could not be read by this user.
    Unreadable,
}

/// Unified freshness-aware TPM presence across Diagnostics, Wallet, and
/// Overview (`R2-PARITY-010`). A daemon-configured transport-only TPM (with no
/// local `/dev/tpm*` node visible to this user) resolves consistently as
/// `DaemonConfigured` everywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum TpmPresence {
    /// Daemon `RecoveryStatus` affirmatively reported a configured TPM.
    DaemonConfigured,
    /// Local probe observed a `/dev/tpm*` device node.
    NodeObserved,
    /// Daemon `RecoveryStatus` affirmatively reported no configured TPM.
    Absent,
    /// No local `/dev/tpm*` node observed and daemon recovery status unavailable.
    Unknown,
}

impl TpmPresence {
    pub(in crate::tui) const fn is_present(self) -> bool {
        matches!(self, Self::DaemonConfigured | Self::NodeObserved)
    }
}

/// Combined debug-tracing state unifying the systemd drop-in probe and the
/// running daemon's live `Health.debug_logging_active` observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum EffectiveDebugTracing {
    /// Managed drop-in is present and daemon is active, stopped, or unobserved.
    ActiveManaged,
    /// Managed drop-in is absent/unreadable, yet the running daemon actively logs debug detail.
    ActiveRuntimeOnly { dropin_unreadable: bool },
    /// Managed drop-in is present (activates on next daemon start), while running daemon reports inactive.
    PendingDropin,
    /// Confirmed off: drop-in absent AND daemon confirmed inactive or not running.
    Inactive,
    /// Cannot confirm off: drop-in unreadable without active daemon, or daemon debug state unconfirmed.
    Unknown,
    /// Background probe has not settled yet (and daemon is not known active).
    Unprobed,
}

#[derive(Default, Clone)]
pub(super) struct Probes {
    pub(super) runtime_checks: Vec<Check>,
    pub(super) fprintd_wired: bool,
    pub(super) foreign_pam: Vec<&'static str>,
    pub(super) caps: irlume_camera::Caps,
    /// Whether `caps` came from an actual device probe. False means the
    /// daemon was up and the probe was skipped to avoid opening nodes it may
    /// be streaming (#187); the caller must then take capabilities from the
    /// daemon's Health rather than believing this all-false default.
    pub(super) caps_probed: bool,
    /// None is an unavailable observation, not a missing reader.
    pub(super) fp_present: Option<bool>,
    pub(super) fp_enrollment_observed: bool,
    pub(super) fp: FpInfo,
    pub(super) pam_cache: PamCache,
    pub(super) fp_coverage: Vec<(&'static str, &'static str, bool)>,
    /// A reader listing reported a claim error; the owning session may be active.
    pub(super) reader_stuck: bool,
    /// SELinux is enforcing this boot.
    pub(super) selinux_enforcing: bool,
    /// The daemon socket carries the irlume SELinux label.
    pub(super) selinux_socket_labeled: bool,
    /// Face or fingerprint login is wired into at least one login surface,
    /// read from each stack's authentication mode as `login status` reads
    /// it: a greeter holding only irlume's reseal lines is not wired.
    pub(super) login_wired: bool,
    /// Face rules excluding keyring/reseal; None means wiring is unobserved.
    pub(super) face_login_wired: Option<bool>,
    /// irlume's module is in at least one login surface's stack, reseal
    /// lines alone included. Those lines reach the daemon at login too, so
    /// the SELinux row goes by this rather than by `login_wired`.
    pub(super) login_module_present: bool,
    /// The fingerprint keyring-unlock line is present in every service the
    /// active login manager consults.
    pub(super) fp_keyring_wired: bool,
    /// A TPM device exists.
    pub(super) tpm_present: bool,
    /// A distro PAM regeneration dropped the wiring (self-heal pending).
    pub(super) reconcile_needed: bool,
    /// A vendor PAM file changed under an irlume override nobody edited; the
    /// next reconcile rebuilds it.
    pub(super) override_refresh_due: bool,
    /// A confirmed locked/missing default keyring (`None` = no confirmed problem).
    pub(super) keyring_problem: Option<crate::secrets::LoginKeyringProblem>,
    /// Secure Boot: (firmware supports it, currently enabled, setup mode).
    pub(super) secureboot: (bool, bool, bool),
    /// Firmware boot mode label (UEFI/legacy), from efivars.
    pub(super) boot_mode: String,
    /// This release's pending keyring-token upgrade notice, if it is
    /// listed ([`crate::upgrade_notice`]).
    pub(super) token_upgrade_notice: Option<&'static crate::upgrade_notice::TokenUpgradeNotice>,
    /// Daemon debug tracing drop-in state (`crate::logs::debug_state()`),
    /// gathered off-thread so Diagnostics can warn or report unreadable
    /// without blocking the UI.
    pub(super) debug_tracing: DebugTracingState,
    /// Confirmed active inference backend from passive daemon status, gathered
    /// off-thread so Diagnostics never falsely claims ONNX Runtime on LiteRT.
    pub(super) active_backend: Option<Backend>,
    /// Passive summary of shipped `/usr/share/irlume/cameras.d` camera profiles
    /// and any active schema v2 RGB format policy (ADR-0045 Phase 2). Gathered
    /// off-thread without opening `/dev/video*`.
    pub(super) camera_profiles: Option<(crate::doctor_report::State, String)>,
    /// Passive Lenovo SMBIOS Type 11 camera privacy shutter classification
    /// (`irlume_camera::smbios_camera_shutter()`), gathered off-thread.
    pub(super) smbios_shutter: Option<irlume_camera::SmbiosCameraShutter>,
    /// Passive sysfs/PCI/ACPI/USB-ID advisories for non-UVC MIPI/ISP/IPU or
    /// vendor bridge camera pipelines (never opens `/dev/video*`).
    pub(super) mipi_advisories: Vec<String>,
    /// Off-thread GNOME keyring token delivery/session refusal (`R2-PARITY-033`)
    /// so Wallet `[a]` can explain missing login-stack delivery before
    /// collecting the user's password.
    pub(super) token_arm_refusal: Option<String>,
}

impl Probes {
    pub(super) fn runtime_fallback_checks() -> Vec<Check> {
        let mut v = Vec::new();
        let mk = |label: &str, sev, detail: String, fix| Check {
            label: label.into(),
            sev,
            detail,
            fix,
        };
        let ort = std::env::var("ORT_DYLIB_PATH")
            .ok()
            .filter(|p| std::path::Path::new(p).exists())
            .is_some()
            || ort_fallback_paths().any(|p| std::path::Path::new(p).exists());
        v.push(ort_fallback_check(ort));
        v.push(tflite_fallback_check(
            std::env::var(irlume_vision::tflite::TFLITE_LIB_ENV)
                .ok()
                .as_deref(),
            |p| p.exists(),
        ));

        // Resolve models the way the daemon does (env → /usr/share/irlume/models
        // → repo cwd), NOT just cwd-relative; a packaged install keeps them in
        // /usr/share and the TUI is rarely launched from the repo.
        let m1 = crate::commands::resolve_model("glintr100.onnx", "IRLUME_MODEL").is_some();
        let m2 =
            crate::commands::resolve_model("face_detection_yunet_2023mar.onnx", "IRLUME_DET_MODEL")
                .is_some();
        v.push(mk(
            "Models",
            if m1 && m2 { Sev::Ok } else { Sev::Fail },
            if m1 && m2 {
                "YuNet + AuraFace present".into()
            } else {
                "not found (daemon down; local probe)".into()
            },
            if m1 && m2 {
                Fix::None
            } else {
                Fix::Manual(
                    "install the irlume package (models ship in /usr/share/irlume/models)".into(),
                )
            },
        ));
        v
    }

    pub(super) fn foreign_pam_modules() -> Vec<&'static str> {
        let contents: Vec<_> = ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth"]
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect();
        ["howdy", "linhello"]
            .into_iter()
            .filter(|needle| {
                contents.iter().any(|text| {
                    text.lines()
                        .any(|line| crate::pamwire::directive(line).contains(needle))
                })
            })
            .collect()
    }

    /// Collect passive MIPI/ISP/IPU and vendor MIPI bridge advisories without
    /// opening any `/dev/video*` node.
    pub(super) fn passive_mipi_advisories() -> Vec<String> {
        let mut advisories = Vec::new();
        if let Some(ipu) = irlume_camera::intel_ipu_present() {
            advisories.push(format!(
                "Intel {ipu} MIPI/ISP camera pipeline detected (not a standard UVC webcam; irlume requires a UVC V4L2 camera pair)"
            ));
        }
        if let Some(amd) = irlume_camera::amd_isp_present() {
            let ev = if amd.evidence.is_empty() {
                String::new()
            } else {
                format!(" [{}]", amd.evidence.join(", "))
            };
            advisories.push(format!(
                "{} MIPI camera pipeline detected{ev} (not a standard UVC webcam; irlume requires a UVC V4L2 camera pair)",
                amd.generation
            ));
        }
        if let Some(qcom) = irlume_camera::qcom_camss_present() {
            let ev = if qcom.evidence.is_empty() {
                String::new()
            } else {
                format!(" [{}]", qcom.evidence.join(", "))
            };
            advisories.push(format!(
                "{} MIPI camera pipeline detected{ev} (not a standard UVC webcam; irlume requires a UVC V4L2 camera pair)",
                qcom.platform
            ));
        }
        if let Some(bridge) = irlume_camera::vendor_mipi_bridge_present() {
            advisories.push(format!(
                "Vendor MIPI camera bridge detected ({bridge}; requires a bridge driver rather than standard UVC)"
            ));
        }
        advisories
    }

    /// The full sweep, verbatim from the code that used to run inline. Runs
    /// on a worker thread; everything here may block on D-Bus activation, a
    /// subprocess, or a device open without costing the UI a frame.
    pub(super) fn gather(user: &str, rgb_dev: Option<&str>) -> Self {
        use irlume_common::secureboot;
        // No camera probe (#187): capabilities() classifies every node,
        // which opens it. Capabilities come from the daemon's Health.
        let caps = irlume_camera::Caps {
            ir_pair: false,
            rgb: false,
        };
        let fp_observed = irlume_fingerprint::available_until(
            std::time::Instant::now() + Duration::from_millis(1500),
        );
        let fp_present = fp_observed == Some(true);
        let listed = if fp_present {
            Some(irlume_fingerprint::list_fingers(user))
        } else {
            None
        };
        let fp_enrollment_observed =
            matches!(&listed, Some(irlume_fingerprint::ListOutcome::Fingers(_)))
                || fp_observed == Some(false);
        let fp = FpInfo {
            available: fp_present,
            device: fp_present.then(irlume_fingerprint::device_name).flatten(),
            enrolled: match listed {
                Some(irlume_fingerprint::ListOutcome::Fingers(fingers)) => fingers,
                _ => Vec::new(),
            },
            method: irlume_core::policy::method().as_str().to_string(),
        };
        let pam_status = crate::pamwire::status_report_with_modes();
        let apparmor_profile = AppArmorProfilePresence::probe();
        let pam_cache = PamCache {
            rows: pam_status.rows,
            row_modes: pam_status.modes,
            row_read_states: pam_status.read_states,
            selinux_present: std::path::Path::new("/sys/fs/selinux").exists(),
            selinux: crate::pamwire::selinux_state(),
            apparmor_enabled: std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
                .map(|s| s.trim() == "Y")
                .unwrap_or(false),
            apparmor_profiled: matches!(apparmor_profile, AppArmorProfilePresence::Present(_)),
            apparmor_profile,
            handoffs: crate::pamwire::keyring_handoff_warnings(),
        };
        let (profile_rgb_enabled, profile_rgb_blc_enabled, profile_ctx) =
            crate::doctor::resolve_camera_profiles_for_doctor();
        let profiles_summary = irlume_camera::camera_profiles_summary_with_controls(
            rgb_dev,
            profile_rgb_enabled,
            profile_rgb_blc_enabled,
        );
        let camera_profiles = Some(crate::doctor::format_camera_profiles_summary_with_context(
            &profiles_summary,
            profile_ctx,
        ));
        let smbios_shutter = irlume_camera::smbios_camera_shutter();
        let mipi_advisories = Self::passive_mipi_advisories();
        Probes {
            runtime_checks: Self::runtime_fallback_checks(),
            fprintd_wired: crate::fingerprint::pam_fprintd_wired_pub(
                &crate::fingerprint::PamSearchPath::live(),
            ),
            foreign_pam: Self::foreign_pam_modules(),
            caps,
            caps_probed: false,
            fp_present: fp_observed,
            fp_enrollment_observed,
            reader_stuck: fp_present && irlume_fingerprint::reader_stuck(user),
            fp,
            fp_coverage: if fp_present {
                crate::fingerprint::fprintd_coverage_live()
            } else {
                Vec::new()
            },
            pam_cache,
            selinux_enforcing: std::fs::read_to_string("/sys/fs/selinux/enforce")
                .map(|s| s.trim() == "1")
                .unwrap_or(false),
            selinux_socket_labeled: irlume_common::platform::SystemCommand::Ls
                .command()
                .ok()
                .and_then(|mut cmd| cmd.args(["-Z", "/run/irlume.sock"]).output().ok())
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("irlume_runtime_t"))
                .unwrap_or(false),
            login_wired: crate::pamwire::login_wired_by_mode(),
            face_login_wired: crate::pamwire::face_login_wired_by_mode(),
            login_module_present: crate::pamwire::login_wired(),
            fp_keyring_wired: crate::pamwire::fp_keyring_wired(),
            tpm_present: crate::tpm_device().is_some(),
            reconcile_needed: crate::pamwire::reconcile_needed(),
            override_refresh_due: crate::pamwire::override_refresh_due(),
            keyring_problem: crate::secrets::login_keyring_problem(),
            secureboot: (
                secureboot::secure_boot_present(),
                secureboot::is_secure_boot_enabled(),
                secureboot::is_setup_mode(),
            ),
            boot_mode: secureboot::detect_boot_mode().as_str().to_string(),
            token_upgrade_notice: crate::upgrade_notice::host_token_upgrade_notice(),
            debug_tracing: match crate::logs::debug_state() {
                Some(true) => DebugTracingState::Active,
                Some(false) => DebugTracingState::Inactive,
                None => DebugTracingState::Unreadable,
            },
            active_backend: crate::backend_control::read_backend_observation()
                .active
                .map(|selected| selected.backend),
            camera_profiles,
            smbios_shutter,
            mipi_advisories,
            token_arm_refusal: if crate::nixos::host_is_nixos() {
                None
            } else {
                // Strictly local check: never call `arm_kind_hint` or `seal_kind`
                // from `Probes::collect`, because both can issue live daemon RPCs
                // (`Request::KeyringInfo` / `Request::KeyringMetadata`) violating
                // the `Worker::Machine` local-only invariant.
                let wallet_salt = irlume_common::client::read_wallet_salt(user).ok().flatten();
                let oo7_owned = wallet_salt.is_none()
                    && crate::secrets::provider_name().as_deref()
                        == Some(crate::secrets::OO7_DAEMON);
                if oo7_owned {
                    None
                } else {
                    crate::gkr_session::token_arm_refusal(user, wallet_salt.as_ref())
                }
            },
        }
    }
}

/// The cheap live poll's results (daemon socket reads + camera enumeration),
/// also gathered off the UI thread: when the daemon is busy, even the SHORT
/// poll budget is 1.5s per request, and paying that between keystrokes is
/// what made the whole TUI feel wedged whenever the daemon was.
pub(super) struct LightState {
    pub(super) capture_blocked: Option<bool>,
    pub(super) observed_at: [Option<Instant>; 4],
    pub(super) daemon_up: bool,
    /// The classified Ping outcome behind `daemon_up`. Kept alongside the
    /// bool because Repair needs four answers where the gating logic needs
    /// one: "starting" must not be offered a restart (it kills a daemon
    /// seconds from ready) and EACCES must not read as "not reachable".
    pub(super) reach: crate::commands::DaemonReach,
    /// True only when the Ping error proved the daemon is absent
    /// (`NotFound` / `ConnectionRefused`), never on timeouts or reset sockets.
    pub(super) ping_proves_absent: bool,
    pub(super) health: Option<HealthInfo>,
    pub(super) preferences: Option<irlume_common::PreferencesState>,
    pub(super) keyring_armed: Option<bool>,
    pub(super) keyring_policy: Option<String>,
    pub(super) keyring_kind: Option<irlume_common::KeyringSecretKind>,
    pub(super) recovery: Option<RecoveryInfo>,
}

impl LightState {
    /// Verbatim the reads `refresh_light` used to make inline, EXCEPT that
    /// it no longer enumerates cameras at all: the daemon answers Health for
    /// capabilities and ListCameras for the picker (#187).
    pub(super) fn gather(user: &str) -> Self {
        // The raw client call, not `daemon_poll`: classification needs the
        // errno kind and daemon_poll flattens errors to String.
        let ping_reply = irlume_common::client::request_poll(&Request::Ping);
        let ping_proves_absent = ping_reply
            .as_ref()
            .err()
            .is_some_and(irlume_common::client::proves_daemon_absent);
        let reach = crate::commands::classify_reach(ping_reply);
        let daemon_up = reach == crate::commands::DaemonReach::Running;
        // Classifying a node OPENS it. While the daemon is reachable it may
        // be streaming those same nodes, and a second opener is EBUSY on
        // strict UVC modules (#187). Gating on "is the daemon up" was not
        // enough: a Ping that TIMES OUT reads as down, and a timing-out Ping
        // is exactly what a daemon busy with the camera produces, so the
        // fallback fired precisely when it was most dangerous. Capabilities
        // come from Health, the picker's listing from ListCameras, and both
        // are serialized against captures on the daemon's side.
        let mut out = LightState {
            capture_blocked: None,
            observed_at: [None; 4],
            daemon_up,
            reach,
            ping_proves_absent,
            health: None,
            preferences: None,
            keyring_armed: None,
            keyring_policy: None,
            keyring_kind: None,
            recovery: None,
        };
        if daemon_up || reach == crate::commands::DaemonReach::Starting {
            out.preferences = crate::preferences::daemon_state();
            out.observed_at[1] = out.preferences.map(|_| Instant::now());
        }
        if !daemon_up {
            return out;
        }
        out.health = match crate::daemon_poll(&Request::Health) {
            Ok(Response::Health {
                tier,
                rgb_dev,
                ir_dev,
                mesh,
                adapter,
                rgb_pad,
                ir_pad,
                version,
                apparmor,
                split_trust,
                model_cache,
                capture_blocked,
                debug_logging_active,
            }) => {
                out.capture_blocked = capture_blocked;
                Some(HealthInfo {
                    tier,
                    rgb_dev,
                    ir_dev,
                    mesh,
                    adapter,
                    rgb_pad,
                    ir_pad,
                    version,
                    apparmor,
                    split_trust,
                    model_cache,
                    debug_logging_active,
                })
            }
            _ => None, // older daemon / daemon down → Repair falls back to local probes
        };
        out.observed_at[0] = out.health.as_ref().map(|_| Instant::now());
        // Routine status reads envelope metadata only. An older daemon falls
        // back to the armed bit, never to implicit live PCR diagnosis.
        match crate::daemon_poll(&Request::KeyringMetadata {
            user: user.to_string(),
        }) {
            Ok(Response::KeyringInfo {
                armed,
                policy,
                kind,
                ..
            }) => {
                out.keyring_armed = Some(armed);
                out.keyring_policy = policy;
                out.keyring_kind = kind;
            }
            Ok(Response::Error(ref message)) if crate::is_legacy_unknown_request(message) => {
                out.keyring_armed = match crate::daemon_poll(&Request::HasSealedPassword {
                    user: user.to_string(),
                }) {
                    Ok(Response::HasPassword(b)) => Some(b),
                    _ => None,
                };
            }
            _ => {}
        }
        out.observed_at[2] = out.keyring_armed.map(|_| Instant::now());
        if let Ok(Response::RecoveryStatus {
            encrypted,
            recovery_set,
            tpm_present,
            key_present,
        }) = crate::daemon_poll(&Request::RecoveryStatus {
            user: user.to_string(),
        }) {
            out.observed_at[3] = Some(Instant::now());
            out.recovery = Some(RecoveryInfo {
                encrypted,
                key_present,
                recovery_set,
                tpm_present,
            });
        }
        out
    }
}

impl App {
    pub(super) fn now(&self) -> Instant {
        self.clock_override.unwrap_or_else(Instant::now)
    }

    pub(super) fn source_usable(&self, source: Source) -> bool {
        self.freshness.usable(source, self.now())
    }

    /// Active `(rgb_dev, ir_dev)` from a currently usable `Health` observation.
    pub(super) fn enroll_camera_pair(&self) -> Option<(Option<String>, Option<String>)> {
        self.source_usable(Source::Health)
            .then(|| {
                self.health
                    .as_ref()
                    .map(|h| (h.rgb_dev.clone(), h.ir_dev.clone()))
            })
            .flatten()
    }

    pub(super) fn source_loading(&self, source: Source) -> bool {
        match source {
            Source::Live => self.live_load.is_some(),
            Source::Health | Source::Wallet | Source::Recovery => self.light_load.is_some(),
            Source::Preferences => self.light_load.is_some() || self.settings_load.is_some(),
            Source::Profiles => self.profiles_load.is_some(),
            Source::Cameras | Source::CameraPrivacy => self.camera_load.is_some(),
            Source::Qualification => self.qualification_load.is_some(),
            Source::Machine | Source::FingerprintReader | Source::Fingerprint => {
                self.probes_load.is_some()
            }
            Source::Apps => self.heavy_load.is_some(),
            Source::Attempts => self.attempts_load.is_some(),
        }
    }

    pub(super) fn source_status(&self, source: Source) -> String {
        self.freshness.observation(source).describe(
            self.now(),
            source.max_age(),
            self.source_loading(source),
        )
    }

    #[cfg(test)]
    pub(super) fn mark_fixture_observations_fresh(&mut self, now: Instant) {
        for source in Source::ALL {
            self.freshness.observation_mut(source).record(true, now);
        }
        if self.preferences.is_some() && self.preferences_observed_at.is_none() {
            self.preferences_observed_at = Some(now);
        }
        if self.settings_snapshot.is_some()
            && self.settings_origin == Some(irlume_common::client::SettingsOrigin::Daemon)
            && self.settings_observed_at.is_none()
        {
            self.settings_observed_at = Some(now);
        }
    }

    pub(super) fn clear_source(&mut self, source: Source) {
        match source {
            Source::Live => {
                if self.live.take().is_some() {
                    self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                }
            }
            Source::Health => {
                if self.health.take().is_some() {
                    self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                }
            }
            Source::Preferences => {
                self.preferences = None;
                self.preferences_observed_at = None;
                if self.settings_origin == Some(irlume_common::client::SettingsOrigin::Daemon) {
                    self.settings_snapshot = None;
                    self.settings_origin = None;
                    self.settings_observed_at = None;
                }
            }
            Source::Wallet => {
                self.keyring_armed = None;
                self.keyring_policy = None;
                self.keyring_kind = None;
            }
            Source::Recovery => self.recovery = None,
            Source::Profiles => {
                if (self.profiles_loaded || !self.profiles.is_empty())
                    && self.selected_profile_identity.is_none()
                {
                    self.selected_profile_identity = Some(self.selected_profile_row());
                }
                // Nothing stays expanded while nothing is listed; the next
                // listing of this account restores it by name.
                let expanded = std::mem::take(&mut self.faces_expanded);
                if self.faces_expanded_parked.is_none() {
                    self.faces_expanded_parked = Some((self.user.clone(), expanded));
                }
                self.profiles.clear();
                self.profiles_loaded = false;
                // The role labels on Cameras derive from these: an
                // enrollment that became unreadable must not keep labelling
                // pairs from the last good load (ADR-0029).
                self.primary_camera = None;
                self.camera_groups.clear();
                self.camera_store_error = None;
                self.ir_ratio_calibrated = None;
                self.require_eyes_open = false;
            }
            Source::Cameras => {
                if (self.pairs_known || !self.pairs.is_empty())
                    && self.selected_camera_choice.is_none()
                {
                    self.selected_camera_choice = Some(
                        self.pairs
                            .get(self.cam_sel)
                            .and_then(|pair| self.camera_choice(&pair.rgb, &pair.ir)),
                    );
                }
                self.pairs.clear();
                self.pairs_known = false;
                self.cam_sel = 0;
            }
            Source::CameraPrivacy => {} // the renderer gates this mutable inspection field
            Source::Qualification => {} // retained only as explicitly historical text
            Source::Machine => {
                self.probes_landed = false;
                self.pam_cache = PamCache::default();
                self.probes.debug_tracing = DebugTracingState::Unprobed;
            }
            Source::FingerprintReader => {
                if self.fp_known {
                    self.fp_known = false;
                    self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                }
            }
            Source::Fingerprint => {
                self.fp.enrolled.clear();
            }
            Source::Apps => {
                self.heavy = None;
                self.heavy_known = false;
            }
            Source::Attempts => self.attempts = None,
        }
    }

    pub(super) fn invalidate_source(&mut self, source: Source) {
        self.freshness.observation_mut(source).invalidate();
        if matches!(source, Source::Health) {
            self.daemon_absent_confirmed = false;
        }
        self.clear_source(source);
    }

    /// Observed daemon debug-tracing drop-in state, gated on a usable
    /// `Source::Machine` observation so invalidated probes never present stale
    /// ON/OFF state.
    pub(in crate::tui) fn debug_tracing_state(&self) -> DebugTracingState {
        if !self.source_usable(Source::Machine) {
            return DebugTracingState::Unprobed;
        }
        self.probes.debug_tracing
    }

    /// Unified TPM presence state across Diagnostics, Wallet, and Overview
    /// (`R2-PARITY-010`).
    ///
    /// Matches `crate::tpm_presence` and `crate::doctor::tpm`: absence of a
    /// local `/dev/tpm*` node never proves TPM absence while `Source::Recovery`
    /// is unavailable, because `irlumed` may reach a TPM through `IRLUME_TCTI`
    /// or its own device namespace.
    pub(in crate::tui) fn tpm_presence(&self) -> TpmPresence {
        if self.source_usable(Source::Recovery) {
            if let Some(r) = self.recovery {
                return if r.tpm_present {
                    TpmPresence::DaemonConfigured
                } else {
                    TpmPresence::Absent
                };
            }
        }
        if self.source_usable(Source::Machine) && self.probes.tpm_present {
            return TpmPresence::NodeObserved;
        }
        TpmPresence::Unknown
    }

    /// Running daemon's observed runtime debug-tracing state, gated on a usable
    /// `Source::Health` observation so stale health snapshots are never reused.
    pub(in crate::tui) fn daemon_debug_observation(&self) -> crate::logs::DaemonDebugObservation {
        use crate::commands::DaemonReach;
        use crate::logs::DaemonDebugObservation;
        if self.source_usable(Source::Health) {
            if let Some(h) = &self.health {
                return match h.debug_logging_active {
                    Some(true) => DaemonDebugObservation::Active,
                    Some(false) => DaemonDebugObservation::Inactive,
                    None => DaemonDebugObservation::OlderDaemon,
                };
            }
        }
        let health_observed = self.source_usable(Source::Health)
            || self
                .freshness
                .observation(Source::Health)
                .last_request_failed();
        if !health_observed {
            return DaemonDebugObservation::Unobserved;
        }
        match self.daemon_reach {
            DaemonReach::Down if !self.daemon_up && self.daemon_absent_confirmed => {
                DaemonDebugObservation::NotRunning
            }
            DaemonReach::AccessDenied => DaemonDebugObservation::AccessDenied,
            DaemonReach::Starting | DaemonReach::Down | DaemonReach::Running => {
                DaemonDebugObservation::Unobserved
            }
        }
    }

    /// Single combined debug-tracing assessment uniting the systemd drop-in
    /// probe (`Source::Machine`) and live daemon `Health.debug_logging_active`
    /// (`Source::Health`). Diagnostics, Security action labels, and the `[t]`
    /// toggle all read this one table so an absent drop-in with an actively
    /// logging daemon never reports `OFF` or offers to turn logging on.
    pub(in crate::tui) fn effective_debug_tracing(&self) -> EffectiveDebugTracing {
        use crate::logs::DaemonDebugObservation;
        let dropin = self.debug_tracing_state();
        let daemon = self.daemon_debug_observation();
        match (dropin, daemon) {
            (DebugTracingState::Active, DaemonDebugObservation::Inactive) => {
                EffectiveDebugTracing::PendingDropin
            }
            (DebugTracingState::Active, _) => EffectiveDebugTracing::ActiveManaged,
            (DebugTracingState::Unreadable, DaemonDebugObservation::Active) => {
                EffectiveDebugTracing::ActiveRuntimeOnly {
                    dropin_unreadable: true,
                }
            }
            (
                DebugTracingState::Inactive | DebugTracingState::Unprobed,
                DaemonDebugObservation::Active,
            ) => EffectiveDebugTracing::ActiveRuntimeOnly {
                dropin_unreadable: false,
            },
            (
                DebugTracingState::Inactive,
                DaemonDebugObservation::Inactive | DaemonDebugObservation::NotRunning,
            ) => EffectiveDebugTracing::Inactive,
            (
                DebugTracingState::Inactive,
                DaemonDebugObservation::OlderDaemon
                | DaemonDebugObservation::AccessDenied
                | DaemonDebugObservation::Unobserved,
            )
            | (DebugTracingState::Unreadable, _) => EffectiveDebugTracing::Unknown,
            (DebugTracingState::Unprobed, _) => EffectiveDebugTracing::Unprobed,
        }
    }

    pub(super) fn invalidate_v4l2_inspect(&mut self) {
        self.v4l2_inspect_gen = self.v4l2_inspect_gen.wrapping_add(1);
        self.v4l2_inspect_load = None;
        self.v4l2_inspect = V4l2InspectState::Idle;
    }

    pub(super) fn invalidate_daemon_observations(&mut self) {
        for source in [
            Source::Health,
            Source::Preferences,
            Source::Wallet,
            Source::Recovery,
            Source::Profiles,
            Source::Qualification,
            Source::Attempts,
        ] {
            self.invalidate_source(source);
        }
        for worker in [
            Worker::Light,
            Worker::Profiles,
            Worker::Qualification,
            Worker::Attempts,
            Worker::Settings,
        ] {
            self.freshness.cycle_mut(worker).invalidate();
        }
        self.preferences_observed_at = None;
        self.settings_observed_at = None;
        self.invalidate_v4l2_inspect();
        self.invalidate_keyring_diagnostic();
    }

    pub(super) fn current_inventory(
        &self,
    ) -> Option<&irlume_common::live_camera::CameraInventorySnapshot> {
        use irlume_common::live_camera::CameraInventoryState;
        self.live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .map(|live| &live.cameras)
            .filter(|inventory| inventory.state == CameraInventoryState::Current)
    }

    pub(super) fn face_camera_presence(&self) -> Option<bool> {
        let health = self
            .health
            .as_ref()
            .filter(|_| self.source_usable(Source::Health))?;
        let rgb = health.rgb_dev.as_deref()?;
        let inventory = self.current_inventory()?;
        if inventory
            .candidates
            .iter()
            .any(|candidate| candidate.endpoint_paths.iter().any(|path| path == rgb))
        {
            Some(true)
        } else if self.known_uvc_paths.iter().any(|path| path == rgb) {
            Some(false)
        } else {
            // The passive inventory covers UVC. A platform/libcamera backend
            // absent from it is unobserved, not proven disconnected.
            None
        }
    }

    /// Display only. An unconfirmed IR endpoint does not establish an RGB-only tier.
    pub(super) fn observed_webcam_only(&self) -> bool {
        self.daemon_up
            && self
                .health
                .as_ref()
                .is_some_and(|h| h.tier == "convenience" && h.ir_dev.is_none())
            && self.face_camera_presence() == Some(true)
            && matches!(
                self.preference_state().face_sensor_policy.resolve(),
                Ok(irlume_common::config::FaceSensorPolicy::Dual)
            )
    }

    /// Display only. A cached tier or capability bit is not a live pair.
    pub(super) fn observed_ir_pair(&self) -> bool {
        self.daemon_up
            && self.source_usable(Source::Health)
            && self.health.as_ref().is_some_and(|health| {
                health.tier == "secure"
                    && health
                        .rgb_dev
                        .as_deref()
                        .zip(health.ir_dev.as_deref())
                        .is_some_and(|(rgb, ir)| {
                            rgb != ir && self.matched_camera_pair(rgb, ir).is_some()
                        })
            })
            && matches!(
                self.preference_state().face_sensor_policy.resolve(),
                Ok(irlume_common::config::FaceSensorPolicy::Dual)
            )
    }

    // Read the observations at render time, not when a review opens. Losing
    // evidence changes only the copy; the existing action and keys stay put.
    pub(super) fn webcam_setup_copy<'a>(
        &self,
        applies: bool,
        body: &'a str,
    ) -> std::borrow::Cow<'a, str> {
        if applies && self.observed_webcam_only() {
            format!("{WEBCAM_ONLY_NOTICE}\n\n{body}").into()
        } else {
            body.into()
        }
    }

    pub(super) fn capture_blocked(&self) -> bool {
        self.capture_blocked
    }

    pub(super) fn update_camera_availability(&mut self) {
        let rgb = !self.capture_blocked() && self.face_camera_presence() == Some(true);
        let ir_pair = rgb
            && self.health.as_ref().is_some_and(|health| {
                health.tier == "secure"
                    && health
                        .rgb_dev
                        .as_deref()
                        .zip(health.ir_dev.as_deref())
                        .is_some_and(|(rgb, ir)| {
                            rgb != ir && self.matched_camera_pair(rgb, ir).is_some()
                        })
            });
        if self.caps.rgb != rgb || self.caps.ir_pair != ir_pair {
            self.caps = irlume_camera::Caps { rgb, ir_pair };
            self.freshness.cycle_mut(Worker::PamPlan).invalidate();
        }
    }

    pub(super) fn refresh_qualification(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        if self.qualification_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Qualification).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(gather_capture_qualification());
        });
        self.qualification_load = Some(rx);
    }

    /// The selected account's role for a listed pair (ADR-0029). The
    /// enrollment is "known" once a profile listing arrived: before that,
    /// or from a daemon without the binding field, no role is claimed.
    pub(super) fn camera_role(&self, pair: &irlume_common::CameraPairInfo) -> CameraRole {
        // Known once the daemon described the enrollment: a binding, groups,
        // or a successfully observed empty enrollment (first-run account).
        // A loaded enrollment with neither (older daemon, or an unbound
        // legacy profile) stays unknown rather than claiming "not enrolled".
        // A binding with neither side set is an unbound legacy primary,
        // not evidence about any camera; and while the secondary store is
        // unreadable, a pair that matches nothing may be an enrolled group
        // the daemon could not summarize. Both keep the verdict unknown.
        // Groups alone establish nothing about an unmatched pair: with an
        // unbound (all-None) primary the authentication path accepts any
        // pair, so only a bound primary or an observed empty enrollment
        // lets an unmatched pair be called unenrolled. Group matches are
        // labelled regardless.
        let bound_primary = self
            .primary_camera
            .as_ref()
            .is_some_and(|binding| binding.rgb.is_some() || binding.ir.is_some());
        let known = self.camera_store_error.is_none()
            && (bound_primary || (self.profiles_loaded && self.profiles.is_empty()));
        // Handles correlate only within one inventory: after a docking
        // event the reply's handles belong to the previous inventory, and a
        // camera that was absent then is not "not enrolled" now — its role
        // is unknown until the queued reply lands.
        if pair.handle.is_some() && self.roles_epoch != self.camera_epoch {
            return CameraRole::Unknown;
        }
        camera_role_for(
            RoleCandidate {
                identity: pair.identity.as_deref(),
                id: pair.id.as_deref(),
                serial_present: pair.serial_present,
                handle: pair.handle.as_deref(),
            },
            self.primary_camera.as_ref(),
            &self.camera_groups,
            known,
        )
    }

    /// Whether the enrollment matched to `role` holds no template the
    /// daemon's loaded recognizer can use (#288): the primary's profiles by
    /// `scans_by_recognizer[live_recognizer]`, a group's by its compatible
    /// candidate counts. Absent facts (an older daemon) are not zero.
    pub(super) fn no_usable_scans_for(&self, role: CameraRole) -> bool {
        match role {
            CameraRole::Primary => {
                !self.profiles.is_empty()
                    && self.profiles.iter().all(|profile| {
                        profile.live_recognizer.as_deref().is_some_and(|live| {
                            profile.scans_by_recognizer.get(live).copied().unwrap_or(0) == 0
                        })
                    })
            }
            CameraRole::Secondary(index) => {
                self.camera_groups.get(index - 1).is_some_and(|group| {
                    !group.profiles.is_empty()
                        && group.profiles.iter().all(|profile| {
                            profile.compatible_rgb_candidates == 0
                                && profile.compatible_ir_pairs == 0
                        })
                })
            }
            CameraRole::Unenrolled | CameraRole::Unknown => false,
        }
    }

    pub(super) fn camera_choice(&self, rgb: &str, ir: &str) -> Option<CameraChoice> {
        let inventory = self.current_inventory()?;
        let candidate = inventory.candidates.iter().find(|candidate| {
            candidate.endpoint_paths.iter().any(|path| path == rgb)
                && candidate.endpoint_paths.iter().any(|path| path == ir)
        })?;
        Some(CameraChoice {
            supervisor: inventory.supervisor_id.clone()?,
            candidate: candidate.clone(),
            rgb: rgb.into(),
            ir: ir.into(),
        })
    }

    pub(super) fn split_camera_choice(&self, rgb: &str, ir: &str) -> Option<SplitCameraChoice> {
        if rgb == ir
            || self
                .health
                .as_ref()
                .is_none_or(|health| health.split_trust != Some(true))
        {
            return None;
        }
        let inventory = self.current_inventory()?;
        let supervisor = inventory.supervisor_id.clone()?;
        let (rgb_idx, rgb_candidate) = inventory
            .candidates
            .iter()
            .enumerate()
            .find(|(_, candidate)| candidate.endpoint_paths.iter().any(|path| path == rgb))?;
        let (_, ir_candidate) =
            inventory
                .candidates
                .iter()
                .enumerate()
                .find(|(idx, candidate)| {
                    *idx != rgb_idx && candidate.endpoint_paths.iter().any(|path| path == ir)
                })?;
        Some(SplitCameraChoice {
            supervisor,
            rgb_candidate: rgb_candidate.clone(),
            ir_candidate: ir_candidate.clone(),
            rgb: rgb.into(),
            ir: ir.into(),
        })
    }

    pub(super) fn matched_camera_pair(&self, rgb: &str, ir: &str) -> Option<MatchedCameraPair> {
        if let Some(single) = self.camera_choice(rgb, ir) {
            return Some(MatchedCameraPair::Single(single));
        }
        self.split_camera_choice(rgb, ir)
            .map(MatchedCameraPair::Split)
    }

    pub(super) fn camera_choice_current(&self, choice: &CameraChoice) -> bool {
        self.camera_choice(&choice.rgb, &choice.ir)
            .is_some_and(|current| {
                current.supervisor == choice.supervisor && current.candidate == choice.candidate
            })
    }

    pub(super) fn check_camera_confirmation(&mut self) {
        if self
            .camera_confirmation
            .as_ref()
            .is_some_and(|choice| !self.camera_choice_current(choice))
        {
            self.camera_confirmation = None;
            if matches!(
                self.confirm,
                Some((
                    _,
                    _,
                    ConfirmAct::Sus(Suspend::SetCameras(..) | Suspend::EnrollAddCamera { .. })
                ))
            ) {
                self.confirm = None;
                self.pending_repair_label = None;
                self.set_error("Camera connection changed or its current inventory is unavailable. Select the camera again.");
            }
            if matches!(
                self.input,
                Some((_, _, Pending::SecondaryCameraProfile { .. }))
            ) {
                self.input = None;
                self.pending_repair_label = None;
                self.set_error("Camera connection changed or its current inventory is unavailable. Select the camera again.");
            }
        }
    }

    pub(super) fn current_configured_pair_identity(&self) -> ConfiguredPairIdentity {
        let (rgb_dev, ir_dev) = if self.source_usable(Source::Health) {
            self.health.as_ref().map_or((None, None), |h| {
                (
                    h.rgb_dev.clone().filter(|s| !s.is_empty()),
                    h.ir_dev.clone().filter(|s| !s.is_empty()),
                )
            })
        } else {
            (None, None)
        };
        let (camera_choice, split_camera_choice) = match (rgb_dev.as_deref(), ir_dev.as_deref()) {
            (Some(rgb), Some(ir)) => match self.matched_camera_pair(rgb, ir) {
                Some(MatchedCameraPair::Single(single)) => (Some(single), None),
                Some(MatchedCameraPair::Split(split)) => (None, Some(split)),
                None => (None, None),
            },
            _ => (None, None),
        };
        let matched_pair = match (
            self.source_usable(Source::Cameras),
            rgb_dev.as_deref(),
            ir_dev.as_deref(),
        ) {
            (true, Some(rgb), Some(ir)) => self.pairs.iter().find(|p| p.rgb == rgb && p.ir == ir),
            _ => None,
        };
        ConfiguredPairIdentity {
            rgb_dev,
            ir_dev,
            camera_choice,
            split_camera_choice,
            pair_identity: matched_pair.and_then(|p| p.identity.clone()),
            pair_handle: matched_pair.and_then(|p| p.handle.clone()),
            pair_descriptor: matched_pair.and_then(|p| p.descriptor_token.clone()),
            pair_name: matched_pair.map(Self::camera_pair_safe_scope_name),
        }
    }

    pub(super) fn snapshot_configured_pair_confirmation(&mut self) {
        let target = self.current_configured_pair_identity();
        let scope_label = self.configured_pair_scope_label();
        self.configured_pair_confirmation = Some(ConfiguredPairConfirmation {
            target,
            scope_label,
        });
    }

    pub(super) fn is_configured_pair_confirm_act(act: &ConfirmAct) -> bool {
        matches!(
            act,
            ConfirmAct::CameraQualification
                | ConfirmAct::CameraDiagnostics
                | ConfirmAct::InspectV4l2
                | ConfirmAct::Sus(Suspend::CameraTune | Suspend::IrSetup)
        )
    }

    pub(super) fn check_configured_pair_confirmation(&mut self) {
        let Some(snap) = self.configured_pair_confirmation.as_ref() else {
            return;
        };
        let modal_matches = self
            .confirm
            .as_ref()
            .is_some_and(|(_, _, act)| Self::is_configured_pair_confirm_act(act));
        if !modal_matches {
            self.configured_pair_confirmation = None;
            return;
        }
        let current = self.current_configured_pair_identity();
        if current != snap.target {
            self.configured_pair_confirmation = None;
            self.confirm = None;
            self.pending_repair_label = None;
            self.set_error("The daemon's configured camera pair changed or expired while the confirmation was open. Review the target camera and try again.");
        }
    }

    pub(super) fn apply_live_snapshot(
        &mut self,
        snapshot: irlume_common::live::LiveStatusSnapshot,
        now: Instant,
    ) {
        let epoch = (snapshot.daemon_instance, snapshot.state_revision);
        let first_snapshot = self.live_epoch.is_none();
        let prev_capture_blocked = self.capture_blocked;
        // The fault belongs to a daemon instance, even when the next poll fails.
        if self
            .live_epoch
            .is_some_and(|(id, _)| id != snapshot.daemon_instance)
        {
            self.capture_blocked = false;
            self.unbound_health_fault = false;
        }
        if snapshot.stage == irlume_common::live::LiveStage::CaptureBlocked {
            if !self.capture_blocked || self.unbound_health_fault {
                // Health sent before this instance's fault was seen must not
                // later read as a replacement.
                self.freshness.cycle_mut(Worker::Light).invalidate();
            }
            self.capture_blocked = true;
            self.unbound_health_fault = false;
        }
        if self.capture_blocked != prev_capture_blocked {
            self.invalidate_v4l2_inspect();
        }
        if first_snapshot && (self.light_load.is_some() || self.unbound_health_fault) {
            // A Health reply already in flight can belong to the previous daemon.
            self.freshness.cycle_mut(Worker::Light).invalidate();
        }
        if self
            .live_epoch
            .as_ref()
            .is_some_and(|prior| prior != &epoch)
        {
            self.invalidate_daemon_observations();
        }
        self.live_epoch = Some(epoch);
        self.daemon_up = matches!(
            snapshot.stage,
            irlume_common::live::LiveStage::Ready
                | irlume_common::live::LiveStage::Rebuilding
                | irlume_common::live::LiveStage::CaptureBlocked
        );
        self.daemon_reach = if self.daemon_up {
            crate::commands::DaemonReach::Running
        } else {
            crate::commands::DaemonReach::Starting
        };
        self.daemon_absent_confirmed = false;
        let camera_epoch = if snapshot.cameras.state
            == irlume_common::live_camera::CameraInventoryState::Current
        {
            snapshot
                .cameras
                .supervisor_id
                .clone()
                .map(|supervisor| CameraEpoch {
                    supervisor,
                    revision: snapshot.cameras.revision,
                })
        } else {
            None
        };
        if self.camera_epoch != camera_epoch {
            self.invalidate_source(Source::Cameras);
            self.invalidate_source(Source::CameraPrivacy);
            self.invalidate_source(Source::Qualification);
            // Node paths are reused across hotplug, so an observation from
            // the previous inventory cannot be this hardware's.
            self.capture_mode = None;
            // The daemon correlates roles at reply time (ADR-0030 §4/§6):
            // a new inventory needs a new enrollment reply for its handles,
            // and until it lands the installed handles are not this
            // inventory's (`roles_epoch` keeps camera_role from using them).
            self.freshness.cycle_mut(Worker::Profiles).invalidate();
            self.freshness.cycle_mut(Worker::Cameras).invalidate();
            self.freshness.cycle_mut(Worker::Qualification).invalidate();
            // Whether each recorded camera is attached is decided when the
            // daemon serves the record (ADR-0030 §5), so a record from the
            // previous inventory may place a camera where it no longer is.
            // The first snapshot observes the inventory rather than a change
            // to it: the record asked for beside it at startup was served
            // against the same cameras. A read that got no answer (a daemon
            // that has only now come up) is still asked again.
            if !first_snapshot
                || self
                    .freshness
                    .observation(Source::Attempts)
                    .last_request_failed()
            {
                self.invalidate_source(Source::Attempts);
                self.freshness.cycle_mut(Worker::Attempts).invalidate();
            }
            self.classified_epoch = None;
            self.camera_epoch = camera_epoch;
            self.invalidate_v4l2_inspect();
        }
        if snapshot.cameras.state == irlume_common::live_camera::CameraInventoryState::Current {
            // Retain only the two configured endpoints needed to distinguish a
            // previously observed UVC removal from an unmonitored backend.
            if let Some(health) = &self.health {
                let configured: Vec<_> =
                    health.rgb_dev.iter().chain(health.ir_dev.iter()).collect();
                self.known_uvc_paths
                    .retain(|path| configured.contains(&path));
                for path in configured {
                    if snapshot
                        .cameras
                        .candidates
                        .iter()
                        .any(|candidate| candidate.endpoint_paths.contains(path))
                        && !self.known_uvc_paths.contains(path)
                    {
                        self.known_uvc_paths.push(path.clone());
                    }
                }
            }
        }
        self.live = Some(snapshot);
        self.freshness
            .observation_mut(Source::Live)
            .record(true, now);
        self.check_camera_confirmation();
        self.check_configured_pair_confirmation();
        self.update_camera_availability();
        self.run_checks();
        self.recompute_visible();
    }

    pub(super) fn refresh_live(&mut self) {
        if self.live_load.is_some() {
            return;
        }
        if !self.freshness.cycle_mut(Worker::Live).begin() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = match crate::daemon_poll(&Request::LiveStatus) {
                Ok(Response::LiveStatus(snapshot)) => Ok(*snapshot),
                Ok(_) => Err("live status is unavailable from this daemon".into()),
                Err(_) => Err("live status is unavailable".into()),
            };
            let _ = tx.send(result);
        });
        self.live_load = Some(rx);
    }

    pub(super) fn live_summary(&self) -> String {
        use irlume_common::live::LiveStage;
        if self.capture_blocked() {
            return crate::CAPTURE_BLOCKED.into();
        }
        let Some(live) = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
        else {
            return "Daemon activity unavailable".into();
        };
        let stage = match live.stage {
            LiveStage::Starting => "starting",
            LiveStage::Ready => "ready",
            LiveStage::CaptureBlocked => return crate::CAPTURE_BLOCKED.into(),
            LiveStage::Rebuilding => "rebuilding",
            LiveStage::Stopping => "stopping",
            LiveStage::Unknown => "state unknown",
        };
        if !live.tracking_available {
            return format!("Daemon {stage}; activity unavailable");
        }
        let waiting: u128 = live
            .waiting
            .iter()
            .map(|entry| u128::from(entry.count))
            .sum();
        if let Some(worker) = &live.worker {
            format!(
                "Daemon {stage}: {} · {}s{} · {waiting} waiting · {} background",
                live_kind_label(worker.kind),
                worker.elapsed_ms / 1000,
                if worker.cancellation_requested {
                    "; stop requested"
                } else {
                    ""
                },
                live.background.len()
            )
        } else if !live.background.is_empty() {
            let work = &live.background[0];
            format!(
                "Daemon {stage}: background {} · {}s{} · {} other background · {waiting} waiting",
                live_kind_label(work.kind),
                work.elapsed_ms / 1000,
                if work.cancellation_requested {
                    "; stop requested"
                } else {
                    ""
                },
                live.background.len() - 1
            )
        } else if live.stage == LiveStage::Ready && waiting == 0 {
            "Daemon ready · worker idle (Irlume only)".into()
        } else {
            format!("Daemon {stage} · {waiting} waiting")
        }
    }

    pub(super) fn live_details(&self) -> String {
        let mut lines = vec![
            self.live_summary(),
            self.source_status(Source::Live),
            "This observes Irlume's worker and known automatic tasks, not every application or physical camera power.".into(),
            format!("Managed account: {}", self.user),
        ];
        if let Some(live) = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
        {
            if live.tracking_available {
                if self.capture_blocked() {
                    if let Some(worker) = &live.worker {
                        lines.push(format!(
                            "Worker: {} · {}s{}",
                            live_kind_label(worker.kind),
                            worker.elapsed_ms / 1000,
                            if worker.cancellation_requested {
                                "; stop requested"
                            } else {
                                ""
                            }
                        ));
                    }
                }
                for waiting in &live.waiting {
                    lines.push(format!(
                        "Waiting: {} × {}",
                        waiting.count,
                        live_kind_label(waiting.kind)
                    ));
                }
            }
            if live.tracking_available {
                for work in &live.background {
                    lines.push(format!(
                        "Background: {} · {}s{}",
                        live_kind_label(work.kind),
                        work.elapsed_ms / 1000,
                        if work.cancellation_requested {
                            "; stop requested"
                        } else {
                            ""
                        }
                    ));
                }
            }
            lines.push(String::new());
            lines.push(match self.current_inventory() {
                Some(inventory) => format!(
                    "UVC inventory: {} connected candidate(s); roles require inspection",
                    inventory.candidates.len()
                ),
                None => "UVC inventory unavailable; no absence or idle state is inferred".into(),
            });
            if let Some(inventory) = self.current_inventory() {
                for camera in &inventory.candidates {
                    lines.push(format!("  {}", camera.endpoint_paths.join(" + ")));
                }
            }
        }
        lines.push("\nSource observations".into());
        for (source, label) in [
            (Source::Health, "Engine configuration"),
            (Source::Preferences, "Preferences"),
            (Source::Wallet, "Wallet metadata"),
            (Source::Recovery, "Recovery"),
            (Source::Profiles, "Faces"),
            (Source::Cameras, "Camera role inspection"),
            (Source::CameraPrivacy, "Camera privacy inspection"),
            (Source::Qualification, "Historical qualification"),
            (Source::Machine, "Machine setup"),
            (Source::FingerprintReader, "Fingerprint reader"),
            (Source::Fingerprint, "Fingerprint enrollment"),
            (Source::Apps, "Applications"),
            (Source::Attempts, "Last attempt"),
        ] {
            lines.push(format!("{label}: {}", self.source_status(source)));
            // The seal's policy in full, NV index included, under the age
            // of the read it came from: the Wallet page names only its tier
            // (ADR-0030 §1.10, §2). Daemon text, so control characters are
            // blanked: a line break would forge a line in this list.
            if let (Source::Wallet, Some(policy)) = (source, self.keyring_policy.as_deref()) {
                lines.push(format!("Wallet seal policy: {}", printable(policy)));
            }
            if matches!(source, Source::Preferences) {
                lines.push(format!(
                    "Backend status: {}",
                    self.backend.describe(self.now())
                ));
            }
        }
        lines.push("\nSession action history is separate (L). PCR and recognition results are explicit historical checks, not live guarantees.".into());
        lines.join("\n")
    }

    /// The daemon's state in one word for the page caption: what the
    /// bottom bar used to carry as "F4 Daemon …".
    pub(super) fn daemon_state_label(&self) -> &'static str {
        if self.capture_blocked() {
            "capture blocked"
        } else if !self.source_usable(Source::Live) || self.live.is_none() {
            "unavailable"
        } else if self
            .live
            .as_ref()
            .is_some_and(|live| !live.tracking_available)
        {
            "activity unknown"
        } else if self
            .live
            .as_ref()
            .is_some_and(|live| live.worker.is_some() || !live.background.is_empty())
        {
            "working"
        } else if self
            .live
            .as_ref()
            .is_some_and(|live| live.stage == irlume_common::live::LiveStage::Ready)
        {
            "ready"
        } else {
            "changing state"
        }
    }

    pub(super) fn page_sources(&self) -> &'static [Source] {
        match self.screen {
            SC_PROFILES => &[Source::Profiles],
            SC_CAMERAS => &[Source::Live, Source::Cameras, Source::CameraPrivacy],
            SC_CAMERA_CONTROLS => &[Source::Preferences],
            SC_RECOVERY => &[Source::Recovery],
            SC_KEYRING => &[Source::Wallet, Source::Machine],
            SC_FINGERPRINT => &[Source::FingerprintReader, Source::Fingerprint],
            SC_SETTINGS => &[Source::Preferences],
            SC_PAM => &[Source::Machine, Source::Apps],
            SC_REPAIR => &[Source::Health, Source::Machine, Source::Profiles],
            SC_WELCOME if self.shows_attempts() => &[
                Source::Health,
                Source::Profiles,
                Source::Machine,
                Source::Attempts,
            ],
            _ => &[Source::Health, Source::Profiles, Source::Machine],
        }
    }

    pub(super) fn page_observation(&self) -> String {
        let sources = self.page_sources();
        // One freshness indicator (ADR-0030 §1.9): the daemon's state and
        // the observation age share this caption; the bottom line is the
        // Activity log alone.
        let daemon = self.daemon_state_label();
        let now = self.now();
        // The backend section keeps its own clock (`BackendPreferences::MAX_AGE`).
        let backend_age = (self.screen == SC_SETTINGS).then(|| self.backend.current_age(now));
        if sources.iter().any(|source| !self.source_usable(*source))
            || backend_age.is_some_and(|age| age.is_none())
        {
            format!(" daemon {daemon} · some observations unavailable · F4 details ")
        } else {
            let age = sources
                .iter()
                .filter_map(|source| self.freshness.observation(*source).last_success)
                .map(|at| now.saturating_duration_since(at))
                .chain(backend_age.flatten())
                .max()
                .map_or(0, |age| age.as_secs());
            format!(" daemon {daemon} · observations ≤{age}s old · F4 details ")
        }
    }

    pub(super) fn background_idle(&self) -> bool {
        !self.daemon_task_running()
            && self.enroll.is_none()
            && self.input.is_none()
            && self.confirm.is_none()
            && self.enroll_merge.is_none()
            && self.suspend.is_none()
    }

    pub(super) fn profiles_refresh_due(&self, now: Instant, daemon_idle: bool) -> bool {
        let pending = self.freshness.cycle(Worker::Profiles).pending();
        // A post-repair recheck that waits on `Worker::Profiles` (e.g. "Method
        // wiring") must still launch its queued replacement after an
        // invalidated in-flight load finishes even when the daemon is
        // unavailable (`daemon_idle == false`), so the row settles with the
        // unavailable result instead of staying stuck on "Checking again".
        let repair_recheck_pending = pending
            && self.repair_recheck.as_ref().is_some_and(|r| {
                let (need_light, need_machine, need_profiles) =
                    Self::repair_recheck_workers(&r.label);
                need_profiles || (!need_light && !need_machine)
            });
        self.background_idle()
            && self.profiles_load.is_none()
            && (daemon_idle || repair_recheck_pending)
            && (pending
                || (matches!(
                    self.screen,
                    SC_WELCOME | SC_PROFILES | SC_REPAIR | SC_CAMERAS
                ) && self
                    .freshness
                    .cycle(Worker::Profiles)
                    .due(now, Duration::from_secs(30))))
    }

    /// The record does not advance the daemon's state revision, so an
    /// attempt made at the lock screen while the TUI is open reaches Overview
    /// and the Cameras latency sparkline only by asking again: every 15 s
    /// while either screen is shown and idle.
    pub(super) fn attempts_refresh_due(&self, now: Instant) -> bool {
        self.background_idle()
            && matches!(self.screen, SC_WELCOME | SC_CAMERAS)
            && self.attempts_load.is_none()
            && self
                .freshness
                .cycle(Worker::Attempts)
                .due(now, Duration::from_secs(ATTEMPTS_REFRESH_SECS))
    }

    pub(super) fn cameras_refresh_due(&self, daemon_idle: bool) -> bool {
        daemon_idle
            && !self.capture_blocked()
            && self.background_idle()
            && (self.screen == SC_CAMERAS
                || (self.screen == SC_REPAIR && self.camera_refresh_requested))
            && self.current_inventory().is_some()
            && self.camera_epoch.is_some()
            && (self.classified_epoch != self.camera_epoch
                || self.freshness.cycle(Worker::Cameras).pending())
            && self.camera_load.is_none()
    }

    pub(super) fn refresh_due(&mut self, now: Instant) {
        if self.screen == SC_SETTINGS && self.backend.cycle.due(now, BackendPreferences::INTERVAL) {
            self.backend.refresh(now, false);
        }
        if self.screen == SC_SETTINGS {
            self.backend.refresh_tier(now, false);
        }
        if matches!(self.screen, SC_CAMERA_CONTROLS | SC_SETTINGS)
            && self.background_idle()
            && self
                .freshness
                .cycle(Worker::Settings)
                .due(now, Duration::from_secs(5))
        {
            self.refresh_settings();
        }
        if self
            .freshness
            .cycle(Worker::Live)
            .due(now, Duration::from_secs(1))
        {
            self.refresh_live();
        }
        if !self.background_idle() {
            return;
        }
        if self
            .freshness
            .cycle(Worker::Light)
            .due(now, Duration::from_millis(LIGHT_REFRESH_MS))
        {
            self.refresh_light();
        }
        if self
            .freshness
            .cycle(Worker::Machine)
            .due(now, Duration::from_millis(HEAVY_REFRESH_MS))
        {
            self.request_probes();
        }
        if self.freshness.cycle(Worker::Apps).due(now, Self::HEAVY_TTL) {
            self.refresh_heavy();
        }
        if self.attempts_refresh_due(now) {
            self.refresh_attempts();
        }
        if self.screen == SC_PAM
            && self.pam_plan_load.is_none()
            && self.freshness.cycle(Worker::PamPlan).pending()
            && self.pam_plan_observations_usable()
        {
            self.refresh_pam_plan();
        }
        use irlume_common::live::LiveStage;
        let idle_stage = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .filter(|live| {
                live.tracking_available
                    && live.worker.is_none()
                    && live.background.is_empty()
                    && live.waiting.is_empty()
            })
            .map(|live| live.stage);
        let daemon_idle = idle_stage == Some(LiveStage::Ready);
        // Profile reads open no camera, so a capture fault does not stop them.
        let profiles_idle = daemon_idle || idle_stage == Some(LiveStage::CaptureBlocked);
        if self.profiles_refresh_due(now, profiles_idle) {
            self.refresh_profiles();
        }
        if self.cameras_refresh_due(daemon_idle) {
            self.refresh_camera_listing();
        }
    }

    pub(super) fn expire_observations(&mut self, now: Instant) {
        let mut changed = false;
        for source in Source::ALL {
            let usable = self.freshness.usable(source, now);
            changed |= self.usable_sources[source as usize] != usable;
            self.usable_sources[source as usize] = usable;
            if !usable {
                self.clear_source(source);
            }
        }
        self.check_camera_confirmation();
        self.check_configured_pair_confirmation();
        self.update_camera_availability();
        if changed {
            self.run_checks();
            self.recompute_visible();
        }
    }

    /// Request a CHEAP live poll (daemon state + camera nodes) on the worker;
    /// `poll()` lands it. Even the short poll budget is 1.5s PER REQUEST when
    /// the daemon is busy behind a slow TPM operation, and paying that
    /// between keystrokes is what made the whole TUI feel wedged whenever the
    /// daemon was. SILENT (no Activity spam).
    pub(super) fn refresh_light(&mut self) {
        if self.light_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Light).begin();
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        std::thread::spawn(move || {
            let _ = tx.send(LightState::gather(&user));
        });
        self.light_load = Some(rx);
    }

    /// Refresh the Cameras picker from the DAEMON.
    ///
    /// `ListCameras` is camera-class on the daemon side, so the arbiter
    /// serializes it against captures exactly like an enrollment: the
    /// enumeration still opens nodes, but only ever on the one thread that
    /// owns them (#187). A refusal (the camera is busy with other work) or
    /// any transport error makes role inspection unavailable. Passive inventory
    /// remains the authority for attachment, independently of classification.
    pub(super) fn refresh_camera_listing(&mut self) {
        // The enumeration opens nodes, which a capture fault forbids.
        if self.capture_blocked() {
            self.camera_refresh_requested = false;
            return;
        }
        if self.current_inventory().is_none() || self.camera_load.is_some() {
            if self.screen == SC_REPAIR {
                self.camera_refresh_requested = true;
            }
            return;
        }
        self.camera_refresh_requested = false;
        self.classified_epoch = self.camera_epoch.clone();
        self.freshness.cycle_mut(Worker::Cameras).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(CameraListing::gather());
        });
        self.camera_load = Some(rx);
    }

    /// Engine/configuration capabilities as reported by the daemon. Current
    /// presence is checked independently against passive inventory; this alone
    /// is not evidence of an open device or usable capture.
    pub(super) fn caps_from_health(h: &HealthInfo) -> irlume_camera::Caps {
        irlume_camera::Caps {
            ir_pair: h.tier == "secure",
            rgb: h.rgb_dev.is_some() || h.tier == "secure",
        }
    }

    /// Land a background light poll: the daemon reads plus the selection
    /// clamps the inline version used to apply.
    pub(super) fn apply_light(&mut self, l: LightState) {
        let became_up = !self.daemon_up && l.daemon_up;
        let has_fresh_daemon_settings = l.daemon_up
            && self.settings_origin == Some(irlume_common::client::SettingsOrigin::Daemon)
            && self.settings_snapshot.is_some()
            && self.settings_observed_at.is_some_and(|s_at| {
                self.now().saturating_duration_since(s_at) <= Source::Preferences.max_age()
            });
        for (index, source) in [
            Source::Health,
            Source::Preferences,
            Source::Wallet,
            Source::Recovery,
        ]
        .into_iter()
        .enumerate()
        {
            let observed = l.observed_at[index];
            if matches!(source, Source::Preferences)
                && observed.is_none()
                && has_fresh_daemon_settings
            {
                // Keep a valid, fresh daemon SettingsSnapshot intact if the
                // light PreferencesStatus sub-query failed; clear only the
                // light `self.preferences` fields.
                self.preferences = None;
                self.preferences_observed_at = None;
                continue;
            }
            let keep_newer_settings_ts = matches!(source, Source::Preferences)
                && observed
                    .is_some_and(|at| self.settings_observed_at.is_some_and(|s_at| s_at > at));
            if !keep_newer_settings_ts {
                let recorded_at = observed.unwrap_or_else(|| self.now());
                self.freshness
                    .observation_mut(source)
                    .record(observed.is_some(), recorded_at);
            }
            if observed.is_none() {
                self.clear_source(source);
            }
        }

        if (self.daemon_up && !l.daemon_up)
            || (self.keyring_armed.is_some()
                && (self.keyring_armed != l.keyring_armed
                    || self.keyring_policy != l.keyring_policy
                    || self.keyring_kind != l.keyring_kind))
        {
            self.invalidate_keyring_diagnostic();
        }
        self.daemon_up = l.daemon_up;
        self.daemon_reach = l.reach;
        self.light_reach = l.reach;
        self.daemon_absent_confirmed = !l.daemon_up && l.ping_proves_absent;
        let live_stage = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .map(|s| s.stage);
        let prev_capture_blocked = self.capture_blocked;
        if l.capture_blocked == Some(true) {
            if !self.capture_blocked || self.live_load.is_some() {
                // LiveStatus sent before this Health fault was seen can carry
                // an earlier Ready snapshot from a replacement daemon and must
                // not clear it.
                self.freshness.cycle_mut(Worker::Live).invalidate();
            }
            self.capture_blocked = true;
            self.unbound_health_fault = self.live_epoch.is_none();
        } else if self.capture_blocked
            && l.capture_blocked == Some(false)
            && l.health.is_some()
            && l.observed_at[0].is_some()
            // A fault lasts as long as its daemon process. Light replies run one
            // at a time and a live fault discards the one in flight, so this
            // Health was asked after the fault was seen and comes from a
            // replacement. A current live fault still decides.
            && live_stage.is_none_or(|stage| stage == irlume_common::live::LiveStage::Ready)
        {
            self.capture_blocked = false;
            self.unbound_health_fault = false;
        }
        if self.capture_blocked != prev_capture_blocked {
            self.invalidate_v4l2_inspect();
        }
        // Daemon down/unresponsive: show the down state; the local probes
        // still land via the heavy sweep so Repair can diagnose.
        let prev_rgb_dev = self.health.as_ref().and_then(|h| h.rgb_dev.clone());
        self.health = l.health;
        let new_rgb_dev = self.health.as_ref().and_then(|h| h.rgb_dev.clone());
        if prev_rgb_dev != new_rgb_dev {
            self.freshness.cycle_mut(Worker::Machine).invalidate();
        }
        self.check_configured_pair_confirmation();
        self.preferences = l.preferences;
        self.preferences_observed_at = l.observed_at[1].filter(|_| self.preferences.is_some());
        // The daemon is the authority on cameras while it is reachable.
        if let Some(h) = self.health.as_ref() {
            self.reported_caps = Self::caps_from_health(h);
        }
        if let Some(pair) = self.enroll_camera_pair() {
            if let Some(e) = self.enroll.as_mut() {
                e.camera_pair_at_start = Some(pair);
            }
        }
        if l.daemon_up {
            self.keyring_armed = l.keyring_armed;
            self.keyring_policy = l.keyring_policy;
            self.keyring_kind = l.keyring_kind;
            self.recovery = l.recovery;
        }
        // The daemon just became reachable and no list was ever loaded (the
        // startup attempt may have raced a still-booting daemon): fetch it
        // now instead of waiting for a tab visit.
        if became_up && !self.source_usable(Source::Profiles) && self.enroll_error.is_none() {
            self.refresh_profiles();
        }
        // A status reply cannot select a different profile or camera. List
        // publication preserves stable identities and deliberately allows an
        // unselected sentinel after the previous target disappeared.
    }

    /// Request the FULL machine sweep (fingerprint via fprintd, the PAM and
    /// coverage walks, LSM and TPM probes) on the worker; `poll()` lands it
    /// and recomputes the checks. See [`Probes`] for why this must never run
    /// on the UI thread.
    pub(super) fn request_probes(&mut self) {
        if self.probes_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Machine).begin();
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        let rgb_dev = self.health.as_ref().and_then(|h| h.rgb_dev.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Probes::gather(&user, rgb_dev.as_deref()));
        });
        self.probes_load = Some(rx);
    }

    /// Start a BACKGROUND enrollment-list load; `poll()` lands the result.
    /// This is the ONE slow read: ListProfiles triggers a TPM unseal of the
    /// template key to decrypt the profiles, ~350ms on the reference Zenbook
    /// and a MEASURED 10.8s on a ThinkPad X13 Yoga Gen 4 (its TPM workqueue
    /// hogging; dmesg said so). Run inline it froze the UI for the whole
    /// unseal, and the 1.5s poll budget then abandoned the reply entirely, so
    /// that machine never saw its profiles at all. The worker gets a budget
    /// sized to the slowest TPM observed, and the UI keeps drawing. Called
    /// only where a change can have happened: at startup, after a TUI
    /// mutation, and when entering the Profiles tab.
    pub(super) fn refresh_profiles(&mut self) {
        // No daemon_up gate: at startup the async light poll has not landed
        // yet, so the flag still reads false and gating on it meant the
        // profile list never loaded until the user visited the Profiles tab
        // (seen live: an enrolled machine's Repair row claiming "no face
        // enrolled"). A down daemon just costs the worker a fast connect
        // error, reported as a Transport outcome.
        if self.profiles_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Profiles).begin();
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        std::thread::spawn(move || {
            let reply = irlume_common::client::request_with_timeout(
                &Request::ListProfiles {
                    user,
                    structured_errors: true,
                    handles: true,
                    report_backend_generation: true,
                },
                std::time::Duration::from_secs(60),
            );
            let outcome = match reply {
                Ok(Response::Enrollment {
                    backend_generation,
                    profiles,
                    camera_groups,
                    camera_store_error,
                    primary_camera,
                    ir_ratio_calibrated,
                    require_eyes_open,
                    ..
                }) => ProfilesOutcome::Loaded {
                    backend_generation,
                    profiles,
                    camera_groups,
                    camera_store_error,
                    primary_camera,
                    ir_ratio_calibrated,
                    require_eyes_open,
                },
                other => {
                    use crate::doctor::DaemonQueryFailure as F;
                    let kind = crate::doctor::classify_daemon_query_failure(&other);
                    match (kind, other) {
                        (F::StoreError, Ok(Response::Error(e))) => ProfilesOutcome::DaemonError(e),
                        (F::StoreError, Ok(Response::OperationError { code, cause, .. })) => {
                            let detail = cause
                                .map(|c| attempts::cause_phrase(Some(c)).to_owned())
                                .unwrap_or_else(|| {
                                    format!("daemon profile store error ({code:?})")
                                });
                            ProfilesOutcome::DaemonError(detail)
                        }
                        (F::Unreachable | F::TransportError, Err(e)) => {
                            ProfilesOutcome::Transport(e.to_string())
                        }
                        (F::TransportError, Ok(_)) => {
                            ProfilesOutcome::Transport("unexpected daemon reply".into())
                        }
                        (non_store, _) => ProfilesOutcome::QueryFailure(non_store),
                    }
                }
            };
            let _ = tx.send(outcome);
        });
        self.profiles_load = Some(rx);
    }

    /// Diagnostics without the slow profile poll: fast daemon reads + hardware
    /// caps + fingerprint + the Repair checks (with the CACHED profile list).
    /// Tab switches use this so moving between tabs never pays the ListProfiles
    /// TPM-unseal cost.
    pub(super) fn refresh_diagnostics(&mut self) {
        self.refresh_light();
        self.request_probes();
    }

    /// Full refresh incl. the slow profile poll: startup, after mutations, and
    /// suspend-return. Order matters: refresh_light sets `daemon_up` (which
    /// refresh_profiles needs), profiles load, THEN recompute_checks runs so
    /// run_checks sees the fresh profile list (not the stale/empty one).
    /// Full refresh: request daemon state, enrollment state, and the complete
    /// machine snapshot. Invalidate old observations and discard pre-mutation
    /// worker replies; replacements arrive through `poll()` without blocking input.
    pub(super) fn refresh(&mut self) {
        self.invalidate_daemon_observations();
        for source in [
            Source::Live,
            Source::Machine,
            Source::FingerprintReader,
            Source::Fingerprint,
            Source::Apps,
        ] {
            self.invalidate_source(source);
        }
        self.freshness.cycle_mut(Worker::Live).invalidate();
        self.freshness.cycle_mut(Worker::Machine).invalidate();
        self.freshness.cycle_mut(Worker::Apps).invalidate();
        self.freshness.cycle_mut(Worker::PamPlan).invalidate();
        self.refresh_live();
        self.refresh_light();
        self.refresh_settings();
        self.refresh_profiles();
        self.request_probes();
        self.refresh_heavy();
        self.refresh_attempts();
        if self.screen == SC_PAM {
            self.refresh_pam_plan();
        }
    }

    /// Observe registered settings off the UI thread via `observe_settings()`
    /// (queries `irlumed` first with graceful fallback for older/unreachable
    /// daemons) and check whether `settings.conf` is a declarative read-only
    /// symlink (e.g. NixOS). Never opens cameras or reads secrets.
    pub(super) fn refresh_settings(&mut self) {
        if self.settings_load.is_some() {
            return;
        }
        let cycle = self.freshness.cycle_mut(Worker::Settings);
        if !cycle.begin() {
            return;
        }
        let generation = cycle.generation();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (snapshot, origin) = irlume_common::client::observe_settings();
            let read_only = crate::config_cmd::check_settings_writable(
                &irlume_common::config::config_path(irlume_common::config::SETTINGS_CONF),
            )
            .err();
            let _ = tx.send(SettingsPollOutcome {
                generation,
                snapshot,
                origin,
                read_only,
                observed_at: Instant::now(),
            });
        });
        self.settings_load = Some(rx);
    }

    /// On-demand live RGB V4L2 controls snapshot via daemon
    /// `Request::CameraDiagnostics` (Track #3 share-safe `rgb_controls`).
    /// Never runs passively on screen entry; callers confirm before opening
    /// the camera diagnostics session (temporary session controls are restored
    /// on close, best-effort; does not write persistent config).
    pub(super) fn start_v4l2_inspect(&mut self) {
        if self.capture_blocked() {
            let msg = crate::CAPTURE_BLOCKED.to_string();
            self.v4l2_inspect = V4l2InspectState::Error(msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        if self.v4l2_inspect_load.is_some() {
            return;
        }
        let generation = self.v4l2_inspect_gen;
        self.v4l2_inspect = V4l2InspectState::Probing;
        self.log(
            '→',
            "inspecting live RGB V4L2 controls via camera diagnostics",
        );
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancel = std::sync::Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = match irlume_common::client::request_cancellable(
                &Request::CameraDiagnostics,
                sheets::camera_diag_sheet::CAMERA_DIAG_TIMEOUT,
                &worker_cancel,
            ) {
                Ok(Response::CameraDiagnostics(report)) => match report.rgb.rgb_controls {
                    Some(controls) => Ok(controls),
                    None if !report.rgb.known || report.rgb.state == "missing" => {
                        Err("no RGB camera reported by daemon".into())
                    }
                    None => Err(
                        "daemon did not report RGB V4L2 controls (older daemon or non-V4L2 camera)"
                            .into(),
                    ),
                },
                Ok(Response::Error(err)) if err == "bad request" => {
                    Err("camera diagnostics requires a newer irlumed".into())
                }
                Ok(Response::Error(err)) => Err(printable(&err)),
                Ok(_) => Err("unexpected daemon reply to camera diagnostics".into()),
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionAborted => {
                    Err("V4L2 inspection cancelled".into())
                }
                Err(err) => Err(format!(
                    "could not query daemon: {}",
                    printable(&err.to_string())
                )),
            };
            let _ = tx.send((generation, outcome));
        });
        self.v4l2_inspect_load = Some(V4l2InspectLoad { rx, cancel });
    }

    /// Ask for the account's attempt record (ADR-0030 §5) on its own
    /// receiver. Not part of the light poll and not on `daemon_poll`'s short
    /// budget: the daemon may hold the read up to 2 s behind its record
    /// writer, so a busy moment would read as "not answering".
    pub(super) fn refresh_attempts(&mut self) {
        if self.attempts_load.is_some() {
            return;
        }
        let cycle = self.freshness.cycle_mut(Worker::Attempts);
        cycle.begin();
        let generation = cycle.generation();
        let user = self.user.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let reply = irlume_common::client::request_with_timeout(
                &Request::LastAttempts { user: user.clone() },
                Duration::from_secs(ATTEMPTS_BUDGET_SECS),
            );
            let _ = tx.send((user, generation, AttemptsReply::decode(reply)));
        });
        self.attempts_load = Some(rx);
    }

    pub(super) fn invalidate_keyring_diagnostic(&mut self) {
        self.keyring_drift = None;
        self.keyring_checked_at = None;
        self.keyring_generation = self.keyring_generation.wrapping_add(1);
    }

    /// Explicit diagnostic only. The daemon keeps live PCR reads serialized
    /// with authentication; this independent receiver cannot delay light status.
    pub(super) fn refresh_keyring_diagnostic(&mut self) {
        if self.keyring_load.is_some() {
            // An in-flight reply of an older generation will be discarded:
            // run again when it lands rather than dropping the request the
            // person just made. A reply of the current generation is this
            // request's answer already; a second identical measurement on
            // the serialized TPM queue would be waste.
            if self.keyring_running_generation != self.keyring_generation {
                self.keyring_refresh_queued = true;
            }
            return;
        }
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        let generation = self.keyring_generation;
        self.keyring_running_generation = generation;
        std::thread::spawn(move || {
            let reply = crate::daemon_poll(&Request::KeyringInfo { user });
            let _ = tx.send((generation, reply));
        });
        self.keyring_load = Some(rx);
    }

    /// Whether current daemon and hardware observations are complete enough to
    /// preview a truthful PAM wiring plan without guessing `false` capabilities
    /// (which would preview removing existing PAM lines while unobserved).
    pub(super) fn pam_plan_observations_usable(&self) -> bool {
        if self.is_nixos {
            return true;
        }
        if !self.daemon_up
            || self.health.is_none()
            || !self.source_usable(Source::Machine)
            || !self.source_usable(Source::Health)
            || !self.source_usable(Source::FingerprintReader)
            || !self.fp_known
        {
            return false;
        }
        if self.probes_landed && self.probes.fp_present.is_none() {
            return false;
        }
        if self.capture_blocked() {
            return false;
        }
        if self.health.as_ref().is_some_and(|h| h.rgb_dev.is_some())
            && self.face_camera_presence().is_none()
        {
            return false;
        }
        true
    }

    /// Off-thread read-only PAM login wiring plan preview
    /// (`pamwire::preview_plan_with_wants`). Driven strictly by TUI-observed
    /// capabilities (`self.caps`, observed `probes.fp_present`, and observed
    /// `probes.fp.method`) so it never consults process-global `OnceLock`
    /// `WANTS`/`CAPS`, never opens `/dev/video*` nodes, and never runs on the
    /// UI render thread.
    pub(super) fn refresh_pam_plan(&mut self) {
        if self.pam_plan_load.is_some() {
            return;
        }
        if !self.pam_plan_observations_usable() {
            // Keep pending so the preview dispatches automatically once
            // daemon and camera/fingerprint observations become usable.
            self.freshness.cycle_mut(Worker::PamPlan).invalidate();
            return;
        }
        self.freshness.cycle_mut(Worker::PamPlan).begin();
        let (fp_available, method) = if self.probes_landed {
            (
                self.probes.fp_present == Some(true),
                self.probes.fp.method.as_str(),
            )
        } else {
            (
                self.fp_present && self.fp.available,
                self.fp.method.as_str(),
            )
        };
        let is_fp_method = method.eq_ignore_ascii_case("fingerprint");
        let is_face_method = method.eq_ignore_ascii_case("face");
        let wants = crate::pamwire::Wants {
            face_login: self.caps.ir_pair && !is_fp_method,
            face_lock: self.caps.rgb && !is_fp_method,
            fp_keyring: fp_available && !is_face_method,
        };
        let with_sudo = self.pam_cache.rows.iter().any(|(label, present, wired)| {
            *present && *wired && label.eq_ignore_ascii_case("sudo")
        });
        let with_polkit = self.pam_cache.rows.iter().any(|(label, present, wired)| {
            *present && *wired && label.to_ascii_lowercase().contains("polkit")
        });
        let (tx, rx) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("tui-pam-plan".into())
            .spawn(move || {
                let plan =
                    crate::pamwire::preview_plan_with_wants(true, with_sudo, with_polkit, wants);
                let _ = tx.send(plan);
            });
        self.pam_plan_load = Some(rx);
    }

    /// How long the cached Bitwarden state may be reused before the poll
    /// takes it again. Long enough that a redraw storm costs nothing, short
    /// enough that a change made outside the TUI shows up while the user is
    /// still looking at the screen.
    pub(super) const HEAVY_TTL: std::time::Duration = std::time::Duration::from_secs(3);

    /// Re-read the state the draw path caches. Called on the poll's TTL, and
    /// immediately after any step that can change it.
    pub(super) fn refresh_heavy(&mut self) {
        self.refresh_heavy_with(crate::bitwarden::tui_observation);
    }

    pub(super) fn refresh_heavy_with(
        &mut self,
        gather: impl FnOnce() -> std::io::Result<Option<crate::bitwarden::TuiState>> + Send + 'static,
    ) {
        if self.heavy_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Apps).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(gather());
        });
        self.heavy_load = Some(rx);
    }
}

/// Which enrolled role a listed camera pair holds for the account whose
/// enrollment the TUI shows (ADR-0029): the primary binding, an added
/// camera group by its 1-based store position (the "Added camera #N" of
/// Cameras and Faces alike), or none. Labels only: the daemon decides
/// which store an attempt scores against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CameraRole {
    Primary,
    Secondary(usize),
    Unenrolled,
    /// The daemon predates the role fields or the pair has no identity.
    Unknown,
}

impl CameraRole {
    pub(super) fn label(self) -> &'static str {
        match self {
            CameraRole::Primary => "Primary camera",
            CameraRole::Secondary(_) => "Added camera",
            CameraRole::Unenrolled => "not enrolled",
            CameraRole::Unknown => "",
        }
    }
}

/// A binding (primary or group) names this identity when every bound side
/// equals it and at least one side is bound. An unbound side is unchecked,
/// as the dual path's `GroupPair::matches` treats it.
pub(super) fn binding_names(rgb: Option<&str>, ir: Option<&str>, identity: &str) -> bool {
    let sides = [rgb, ir];
    let bound = sides.iter().flatten().count();
    bound > 0 && sides.iter().flatten().all(|side| *side == identity)
}

/// `vid:pid` of a binding identity (`vid:pid[:serial]`), for matching a
/// listing that withholds the serial.
pub(super) fn without_serial(identity: &str) -> &str {
    match identity.match_indices(':').nth(1) {
        Some((at, _)) => &identity[..at],
        None => identity,
    }
}

/// What a listed pair tells the client about itself for role matching.
#[derive(Clone, Copy, Debug)]
pub(super) struct RoleCandidate<'a> {
    /// The full binding identity; a root peer only.
    pub(super) identity: Option<&'a str>,
    /// `vid:pid`, every peer.
    pub(super) id: Option<&'a str>,
    /// Whether the unit reports a serial (withheld from non-root peers).
    pub(super) serial_present: bool,
    /// The daemon's pair handle (ADR-0030 §4): when present, the daemon
    /// has correlated roles itself and the enrollment reply names this
    /// pair by `connected_handle`, so no identity matching is needed.
    pub(super) handle: Option<&'a str>,
}

/// Whether a binding names the candidate: `Some(true)` / `Some(false)`
/// when the client can tell, `None` when it cannot.
pub(super) fn binding_names_candidate(
    rgb: Option<&str>,
    ir: Option<&str>,
    candidate: RoleCandidate<'_>,
) -> Option<bool> {
    if let Some(identity) = candidate.identity {
        return Some(binding_names(rgb, ir, identity));
    }
    let id = candidate.id?;
    let bound_with_serial = [rgb, ir]
        .into_iter()
        .flatten()
        .any(|side| without_serial(side) != side);
    if !binding_names(rgb.map(without_serial), ir.map(without_serial), id) {
        return Some(false);
    }
    if !bound_with_serial {
        return Some(true);
    }
    // The binding carries a serial the daemon withheld. A unit without one
    // is definitely not it; with one, the client cannot tell this unit
    // from any other of the model (the enrolled one may be unplugged and a
    // twin attached alone), so no role is claimed: ADR-0030 moves this
    // correlation into the daemon.
    if candidate.serial_present {
        None
    } else {
        Some(false)
    }
}

pub(super) fn camera_role_for(
    candidate: RoleCandidate<'_>,
    primary: Option<&irlume_common::PrimaryCameraBinding>,
    groups: &[irlume_common::CameraGroupSummary],
    enrollment_known: bool,
) -> CameraRole {
    // A daemon that mints handles has done the correlation with the full
    // identities (ADR-0030 §4): a pair is enrolled exactly when a binding
    // carries its handle. The identity rule below is for older daemons
    // only — with handles present, the redacted `vid:pid` sides such a
    // daemon sends could not tell two units of one model apart.
    if let Some(handle) = candidate.handle {
        if primary.is_some_and(|binding| binding.connected_handle.as_deref() == Some(handle)) {
            return CameraRole::Primary;
        }
        if let Some(index) = groups
            .iter()
            .position(|group| group.connected_handle.as_deref() == Some(handle))
        {
            return CameraRole::Secondary(index + 1);
        }
        return if enrollment_known {
            CameraRole::Unenrolled
        } else {
            CameraRole::Unknown
        };
    }
    if candidate.identity.is_none() && candidate.id.is_none() {
        return CameraRole::Unknown;
    }
    if let Some(primary) = primary {
        match binding_names_candidate(primary.rgb.as_deref(), primary.ir.as_deref(), candidate) {
            Some(true) => return CameraRole::Primary,
            None => return CameraRole::Unknown,
            Some(false) => {}
        }
    }
    for (index, group) in groups.iter().enumerate() {
        match binding_names_candidate(group.rgb.as_deref(), group.ir.as_deref(), candidate) {
            Some(true) => return CameraRole::Secondary(index + 1),
            None => return CameraRole::Unknown,
            Some(false) => {}
        }
    }
    if enrollment_known {
        CameraRole::Unenrolled
    } else {
        CameraRole::Unknown
    }
}

/// The name a row leads with: the camera's own name, else its node pair.
/// Device text is scrubbed of control characters here too, so the TUI
/// stays safe against a daemon that predates the camera crate's own
/// scrubbing.
pub(super) fn camera_row_name(pair: &irlume_common::CameraPairInfo) -> String {
    pair.name
        .as_deref()
        .map(|name| {
            name.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}+{}",
                pair.rgb.trim_start_matches("/dev/"),
                pair.ir.trim_start_matches("/dev/")
            )
        })
}

/// Why the added cameras could not be read, in fixed words, from the kind
/// of the daemon's store error. The error's detail can name a camera group
/// by its internal id, which carries the camera's serial, and is never
/// shown (ADR-0030 §1.10); a kind this client does not know adds nothing.
pub(super) fn camera_store_cause(err: &str) -> Option<&'static str> {
    // The key failures are "invalid" store errors too, so they go first.
    if err.contains("template key is unavailable") {
        Some("the account's template key is unavailable")
    } else if err.starts_with("cannot read secondary store") {
        Some("the file could not be read")
    } else if err.starts_with("unsupported secondary store version") {
        Some("the file's format version is not supported")
    } else if err.starts_with("corrupt secondary store") {
        Some("the file is damaged")
    } else if err.starts_with("invalid secondary store") {
        Some("the file failed its checks")
    } else {
        None
    }
}
