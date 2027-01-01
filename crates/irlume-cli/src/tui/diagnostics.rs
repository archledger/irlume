// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Diagnostics checklist assembly, repair routing, and runtime fallback checks.

use super::*;

/// Stable identity for a Diagnostics check's repair action so an open context
/// menu can detect when a background refresh removes the check or changes its
/// remediation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) enum DiagnosticFixId {
    None,
    Manual(String),
    Root(u8),
    Goto(u8),
    Action(&'static str),
}

pub(in crate::tui) fn diagnostic_fix_id(fix: &Fix) -> DiagnosticFixId {
    match fix {
        Fix::None => DiagnosticFixId::None,
        Fix::Manual(text) => DiagnosticFixId::Manual(text.clone()),
        Fix::Root(root) => DiagnosticFixId::Root(match root {
            RootFix::LoginReconcile => 0,
            RootFix::RestartDaemon => 1,
            RootFix::RestartFprintd => 2,
            RootFix::LoginEnable => 3,
            RootFix::FingerprintAdd => 4,
            RootFix::SelinuxLoad => 5,
            RootFix::DisableDebugLogs => 6,
        }),
        Fix::Goto(goto) => DiagnosticFixId::Goto(match goto {
            GotoFix::Enroll => 0,
            GotoFix::RecoveryPass => 1,
            GotoFix::RecoveryRestore => 2,
            GotoFix::KeyringReseal => 3,
            GotoFix::KeyringArm => 4,
        }),
        Fix::Action(action) => DiagnosticFixId::Action(action.label),
    }
}

impl App {
    /// Keep any open Diagnostics context menu bound to the exact check label
    /// and repair identity it opened on; dismiss it if a background refresh
    /// removed that check or changed its remediation.
    pub(super) fn reconcile_diagnostic_context_menu(&mut self) {
        let Some((label, fix_id)) = self
            .page_context_menu
            .as_ref()
            .and_then(|menu| menu.diagnostic_binding())
            .map(|(l, f)| (l.to_string(), f.clone()))
        else {
            return;
        };
        let matching_idx = self.filtered_repair_indices().into_iter().find(|&idx| {
            self.repair
                .get(idx)
                .is_some_and(|c| c.label == label && diagnostic_fix_id(&c.fix) == fix_id)
        });
        match matching_idx {
            Some(new_idx) => {
                self.repair_sel = new_idx;
            }
            None => {
                self.page_context_menu = None;
                self.log(
                    '·',
                    "diagnostics updated; closed the menu because that check changed",
                );
            }
        }
    }
    /// Re-derive hardware caps + fingerprint + the PAM/coverage caches + the
    /// Repair checklist from the CURRENT state (daemon reads + self.profiles).
    /// Split out so both refresh paths run it AFTER their state reads, and
    /// run_checks never sees stale profiles (a startup ordering bug showed a
    /// spurious "no enrollment" warn; the async profile load closes the same
    /// hole by reporting "loading" instead of "none" while in flight).
    pub(super) fn recompute_checks(&mut self) {
        // Copy the landed snapshot into the fields draw reads (hardware caps
        // so a hot-plugged camera or reader reveals its tabs, the fingerprint
        // trio, the PAM screen's cache, the coverage table), then rebuild the
        // checklist. Everything here is in-memory: the machine was observed
        // by `Probes::gather` on the worker. Before the FIRST sweep lands the
        // snapshot holds defaults, and defaults are not observations: copying
        // them would erase the capabilities from Health and hide the
        // camera screens until the sweep arrives.
        if self.probes_landed {
            // Only adopt probed capabilities. When the daemon was up the
            // sweep skipped the device probe (#187), and its all-false
            // default is not an observation: `caps_from_health` already set
            // the authoritative value, and copying the default over it would
            // hide the camera screens on a machine that has cameras.
            if self.probes.caps_probed {
                self.caps = self.probes.caps;
            }
            if let Some(present) = self.probes.fp_present {
                self.fp_present = present;
                self.fp_known = true;
                self.fp = self.probes.fp.clone();
                self.fp_coverage = self.probes.fp_coverage.clone();
            }
            self.pam_cache = self.probes.pam_cache.clone();
        }
        self.run_checks();
        // Visibility is state-driven (Repair appears when something fails);
        // re-derive it from the fresh diagnostics.
        self.recompute_visible();
    }

    /// Confirmed active inference backend from Preferences' live observation
    /// (preferred even when unconfirmed so a stale probe cannot override a newer
    /// contradictory/unconfirmed snapshot) or the off-thread Probes sweep (`R2-PARITY-005`).
    pub(super) fn active_backend(&self) -> Option<Backend> {
        match self.backend.current(self.now()) {
            Ok(snapshot) => snapshot.observation.active.map(|selected| selected.backend),
            Err(_) => self.probes.active_backend,
        }
    }

    /// Build the Repair-tab diagnostics from current state + quick local probes.
    pub(super) fn run_checks(&mut self) {
        let mut v = Vec::new();
        let mk = |label: &str, sev, detail: String, fix| Check {
            label: label.into(),
            sev,
            detail,
            fix,
        };

        // refresh_light already pinged with the SHORT poll budget and both
        // refresh paths run it first; asking again here with daemon_request's
        // 120s budget meant every heavy tick blocked the UI for the whole
        // arbiter queue whenever the daemon was busy (measured: ~9s per tab
        // press on a ThinkPad while a TPM-bound ListProfiles was in flight).
        {
            use crate::commands::DaemonReach as R;
            // Four answers, not two. "Starting" got told "not reachable" about
            // a socket that had just answered, and its [f] restarted a daemon
            // seconds from ready, reopening the same window. EACCES is the
            // socket refusing THIS user (mode is 0666, so in practice a
            // SELinux denial), which a restart does not change either.
            let (sev, detail, fix) = match self.daemon_reach {
                R::Running => (Sev::Ok, "running, socket reachable".into(), Fix::None),
                R::Starting => (
                    Sev::Warn,
                    "starting (loading models); re-check in a few seconds".into(),
                    Fix::None,
                ),
                R::AccessDenied => (
                    Sev::Fail,
                    format!(
                        "socket access denied for this user (EACCES on {}); cannot confirm daemon state",
                        irlume_common::client::socket_path().display()
                    ),
                    Fix::Action(&actions::SELINUX_STATUS),
                ),
                // Name the socket the ping actually used: with IRLUME_SOCKET
                // set, "/run/irlume.sock" described a path nobody probed.
                R::Down => (
                    Sev::Fail,
                    format!(
                        "not reachable on {}",
                        irlume_common::client::socket_path().display()
                    ),
                    Fix::Root(RootFix::RestartDaemon),
                ),
            };
            let (sev, detail, fix) = if self.capture_blocked() {
                (Sev::Fail, crate::CAPTURE_BLOCKED.into(), Fix::None)
            } else if let Some(live) = self
                .live
                .as_ref()
                .filter(|_| self.source_usable(Source::Live))
            {
                let sev = if live.stage == irlume_common::live::LiveStage::Ready
                    && live.tracking_available
                {
                    Sev::Ok
                } else if live.stage == irlume_common::live::LiveStage::Unknown
                    || !live.tracking_available
                {
                    Sev::Unknown
                } else {
                    Sev::Warn
                };
                (sev, self.live_summary(), Fix::None)
            } else if !self.source_usable(Source::Health) && self.daemon_reach == R::Running {
                (
                    Sev::Unknown,
                    "daemon observations unavailable; last reachability result was running".into(),
                    Fix::None,
                )
            } else {
                (
                    sev,
                    format!("{detail}; current worker status unavailable"),
                    fix,
                )
            };
            v.push(mk("Daemon (irlumed)", sev, detail, fix));
        }

        if !self.source_usable(Source::Machine) {
            v.push(mk(
                "Setup observations",
                Sev::Unknown,
                self.source_status(Source::Machine),
                Fix::None,
            ));
            self.repair = v;
            if self.diagnostics_filtered() {
                self.clamp_selection_to_filter();
            } else {
                self.repair_sel = self.repair_sel.min(self.repair.len().saturating_sub(1));
            }
            self.reconcile_diagnostic_context_menu();
            return;
        }

        // Inference runtime + Models: match Some(LiteRt), Some(Hybrid), and
        // None explicitly so an unconfirmed backend never fabricates ONNX
        // Runtime / YuNet + AuraFace (`R2-PARITY-005`).
        if let Some(h) = self.health.clone() {
            let fp_only_no_camera = h.tier == "none"
                && h.rgb_dev.is_none()
                && h.ir_dev.is_none()
                && (self.fp_present || self.fp.available);
            if !fp_only_no_camera {
                match self.active_backend() {
                    Some(Backend::LiteRt) => {
                        v.push(mk(
                            "Inference runtime",
                            Sev::Ok,
                            "LiteRT active (reported by the daemon; ONNX Runtime is not used)"
                                .into(),
                            Fix::None,
                        ));
                        v.push(mk(
                            "Models",
                            Sev::Ok,
                            format!(
                                "LiteRT face models loaded{}{}",
                                if h.adapter { " + IR adapter" } else { "" },
                                if h.mesh { " + FaceMesh" } else { "" }
                            ),
                            Fix::None,
                        ));
                    }
                    Some(Backend::Hybrid) => {
                        v.push(mk(
                            "ONNX Runtime",
                            Sev::Ok,
                            "loaded (reported by the daemon)".into(),
                            Fix::None,
                        ));
                        v.push(mk(
                            "Models",
                            Sev::Ok,
                            format!(
                                "YuNet + AuraFace loaded{}{}",
                                if h.adapter { " + IR adapter" } else { "" },
                                if h.mesh { " + FaceMesh" } else { "" }
                            ),
                            Fix::None,
                        ));
                    }
                    None => {
                        v.push(mk(
                        "Inference runtime",
                        Sev::Unknown,
                        "unknown (active backend unconfirmed; run `irlume auth backend status`)"
                            .into(),
                        Fix::None,
                    ));
                        v.push(mk(
                            "Models",
                            Sev::Ok,
                            format!(
                                "face models loaded (active backend unconfirmed){}{}",
                                if h.adapter { " + IR adapter" } else { "" },
                                if h.mesh { " + FaceMesh" } else { "" }
                            ),
                            Fix::None,
                        ));
                    }
                }
                if let Some(cache) = &h.model_cache {
                    let (state, detail) = crate::doctor::format_model_cache_status(cache);
                    let sev = match state {
                        crate::doctor_report::State::Pass | crate::doctor_report::State::Info => {
                            Sev::Ok
                        }
                        crate::doctor_report::State::Warn => Sev::Warn,
                        crate::doctor_report::State::Fail => Sev::Fail,
                        crate::doctor_report::State::Unknown => Sev::Unknown,
                    };
                    v.push(mk("Model cache", sev, detail, Fix::None));
                }
                let status_name = |status: Option<irlume_common::PadModelStatus>| match status {
                    Some(irlume_common::PadModelStatus::Loaded) => "loaded",
                    Some(irlume_common::PadModelStatus::Disabled) => "disabled",
                    Some(irlume_common::PadModelStatus::Missing) => "missing",
                    Some(irlume_common::PadModelStatus::LoadFailed) => "load failed",
                    None => "unknown",
                };
                let rgb_ready = matches!(h.rgb_pad, Some(irlume_common::PadModelStatus::Loaded));
                let ir_ready = matches!(h.ir_pad, Some(irlume_common::PadModelStatus::Loaded));
                let (pad_ready, pad_note, pad_fix) = match h.tier.as_str() {
                "secure" if h.rgb_pad.is_none() || h.ir_pad.is_none() => (
                    false,
                    "; PAD availability is unknown",
                    Fix::Manual(
                        "upgrade or restart irlumed to obtain PAD health status".into(),
                    ),
                ),
                "secure" => match (rgb_ready, ir_ready) {
                    (true, true) => (true, "", Fix::None),
                    (false, true) => (
                        false,
                        "; RGB and RGB+IR authentication paths are password-only",
                        Fix::Manual(
                            "enable the shipped PAD controls and check their model paths, or reinstall the package"
                                .into(),
                        ),
                    ),
                    (true, false) => (
                        false,
                        "; IR and RGB+IR authentication paths are password-only",
                        Fix::Manual(
                            "enable the shipped PAD controls and check their model paths, or reinstall the package"
                                .into(),
                        ),
                    ),
                    (false, false) => (
                        false,
                        "; all face authentication paths are password-only",
                        Fix::Manual(
                            "enable the shipped PAD controls and check their model paths, or reinstall the package"
                                .into(),
                        ),
                    ),
                },
                "convenience" if h.rgb_pad.is_none() => (
                    false,
                    "; PAD availability is unknown",
                    Fix::Manual(
                        "upgrade or restart irlumed to obtain PAD health status".into(),
                    ),
                ),
                "convenience" if rgb_ready => (true, "", Fix::None),
                "convenience" => (
                    false,
                    "; RGB authentication paths are password-only",
                    Fix::Manual(
                        "enable the shipped PAD controls and check their model paths, or reinstall the package"
                            .into(),
                    ),
                ),
                _ => (true, "", Fix::None),
            };
                let pad_detail = format!(
                    "RGB {} + IR {}{pad_note}",
                    status_name(h.rgb_pad),
                    status_name(h.ir_pad),
                );
                v.push(mk(
                    "PAD",
                    if pad_ready { Sev::Ok } else { Sev::Warn },
                    pad_detail,
                    pad_fix,
                ));
                // The mesh ships as a .tflite (#295) and on Hybrid the packaged
                // unit points IRLUME_MESH_MODEL at it, so a running daemon
                // reporting the mesh is the ground truth that the TFLite runtime
                // loaded. Under LiteRT (ADR-0043 §5), IRLUME_MESH_MODEL overrides
                // are forbidden so never direct users to configure it there.
                let active_backend = self.active_backend();
                v.push(mk(
                "TFLite runtime",
                if h.mesh { Sev::Ok } else { Sev::Warn },
                if h.mesh {
                    if active_backend == Some(Backend::LiteRt) {
                        "loaded (FaceMesh active under LiteRT)".into()
                    } else {
                        "loaded (the daemon reports FaceMesh, which ships as a .tflite)".into()
                    }
                } else {
                    "FaceMesh is not loaded: BlazeFace rescue alignment is unavailable".into()
                },
                if h.mesh {
                    Fix::None
                } else if active_backend == Some(Backend::LiteRt) {
                    Fix::Manual(
                        "verify the packaged LiteRT model payload and daemon logs, or reinstall the package"
                            .into(),
                    )
                } else {
                    Fix::Manual(
                        "check IRLUME_MESH_MODEL in the irlumed unit, or reinstall the package"
                            .into(),
                    )
                },
            ));
            }
            // Camera row from the daemon's validated tier (never the raw fallback).
            let priv_on = self.current_inventory().is_some()
                && self.source_usable(Source::CameraPrivacy)
                && self.pairs.iter().any(|p| p.privacy);
            let shutter_advice = self.privacy_shutter_advice();
            let (csev, cdetail, cfix) = match h.tier.as_str() {
                _ if fp_only_no_camera => (
                    Sev::Ok,
                    "not required (fingerprint-only host)".to_string(),
                    Fix::None,
                ),
                _ if self.face_camera_presence() == Some(false) => {
                    let detail = if let Some(first) = self.probes.mipi_advisories.first() {
                        format!(
                            "no UVC camera connected ({first}); last engine configuration is historical"
                        )
                    } else {
                        "configured UVC camera disconnected; last engine configuration is historical"
                            .into()
                    };
                    (Sev::Warn, detail, Fix::None)
                }
                _ if self.face_camera_presence().is_none() => (Sev::Unknown,
                    "current camera presence unconfirmed; engine configuration is not an attachment observation".into(), Fix::None),
                _ if priv_on => (
                    Sev::Warn,
                    self.privacy_shutter_detail("camera present, but a privacy switch is ON"),
                    Fix::Manual(shutter_advice),
                ),
                "secure" => (
                    Sev::Ok,
                    format!(
                        "UVC endpoints present ({} + {}); engine configured secure",
                        h.rgb_dev.as_deref().unwrap_or("?"),
                        h.ir_dev.as_deref().unwrap_or("?")
                    ),
                    Fix::None,
                ),
                "convenience" => (
                    Sev::Warn,
                    format!(
                        "RGB-only ({}), convenience tier: face unlocks the screen only, never sudo/login",
                        h.rgb_dev.as_deref().unwrap_or("?")
                    ),
                    Fix::None,
                ),
                _ => (
                    Sev::Warn,
                    "camera role unclassified; no physical absence is inferred".to_string(),
                    Fix::None,
                ),
            };
            v.push(mk("Cameras", csev, cdetail, cfix));
            // Emitter setup is an action on the Cameras screen rather than a
            // diagnostic verdict, because no passive check measures emitter output.
        } else {
            v.extend(self.probes.runtime_checks.clone());

            let rgb = self
                .nodes
                .iter()
                .any(|(_, r)| matches!(r, irlume_camera::Role::Rgb));
            let ir = self
                .nodes
                .iter()
                .any(|(_, r)| matches!(r, irlume_camera::Role::Ir));
            let priv_on = self.current_inventory().is_some()
                && self.source_usable(Source::CameraPrivacy)
                && self.pairs.iter().any(|p| p.privacy);
            let shutter_advice = self.privacy_shutter_advice();
            let (csev, cdetail, cfix) = if self.nodes.is_empty() {
                // No observation is not proof of missing cameras. In particular,
                // restarting cannot fix a still-loading or inaccessible daemon.
                use crate::commands::DaemonReach as R;
                match self.daemon_reach {
                    R::Starting => (Sev::Warn, "camera status pending while models load; wait or re-check".into(), Fix::None),
                    R::AccessDenied => (Sev::Warn, "camera status unknown: this account cannot access the daemon; inspect the access-policy diagnosis".into(), Fix::None),
                    R::Running => (Sev::Warn, "camera status not reported by the daemon; re-check or inspect Full Diagnostics".into(), Fix::None),
                    R::Down => (Sev::Warn, "cannot check the cameras while the daemon is down; use Fix Selected Issue to start it".into(), Fix::Root(RootFix::RestartDaemon)),
                }
            } else if !rgb && !ir {
                (
                    Sev::Warn,
                    "camera role unclassified; no physical absence is inferred".to_string(),
                    Fix::None,
                )
            } else if !ir {
                (
                    Sev::Warn,
                    "RGB-only, convenience tier: face unlocks the screen only".to_string(),
                    Fix::None,
                )
            } else if priv_on {
                (
                    Sev::Warn,
                    self.privacy_shutter_detail("RGB+IR present, but a privacy switch is ON"),
                    Fix::Manual(shutter_advice),
                )
            } else {
                (Sev::Ok, "RGB + IR nodes present".to_string(), Fix::None)
            };
            v.push(mk("Cameras", csev, cdetail, cfix));
            // Emitter setup lives on the Cameras screen, never as an unmeasured diagnostic verdict.
        }

        // Passive MIPI / ISP / IPU pipeline advisory when UVC inventory is empty
        // or the daemon is unavailable and no local UVC nodes were observed.
        let uvc_empty = self.face_camera_presence() == Some(false)
            || self
                .current_inventory()
                .is_some_and(|inv| inv.candidates.is_empty())
            || (self.health.is_none() && self.nodes.is_empty());
        if uvc_empty && !self.probes.mipi_advisories.is_empty() {
            v.push(mk(
                "MIPI / ISP camera",
                Sev::Warn,
                self.probes.mipi_advisories.join("; "),
                Fix::Manual(
                    "MIPI/ISP/IPU cameras are not standard UVC devices; attach a supported USB UVC RGB+IR camera or run `irlume camera census`".into(),
                ),
            ));
        }

        // Passive camera-profiles policy & malformed-profile check (ADR-0045 Phase 2).
        if let Some((state, detail)) = &self.probes.camera_profiles {
            let warn = *state == crate::doctor_report::State::Warn;
            v.push(mk(
                "Camera profiles",
                if warn { Sev::Warn } else { Sev::Ok },
                detail.clone(),
                if warn {
                    Fix::Manual(
                        "inspect malformed files under /usr/share/irlume/cameras.d or run `irlume doctor`".into(),
                    )
                } else {
                    Fix::None
                },
            ));
        }

        if self.probes.selinux_enforcing {
            let labeled = self.probes.selinux_socket_labeled;
            // Only a FAILURE once a greeter carries irlume's lines (the
            // greeter actually needs it then, its reseal lines too).
            // Pre-wiring it's informational: `login enable --apply` loads the
            // module itself, so don't alarm a fresh install.
            let wired = self.probes.login_module_present;
            v.push(mk(
                "SELinux policy",
                if labeled {
                    Sev::Ok
                } else if wired {
                    Sev::Fail
                } else {
                    Sev::Warn
                },
                if labeled {
                    "irlume module loaded (socket labeled)".into()
                } else if wired {
                    "module not loaded: greeter can't reach the daemon".into()
                } else {
                    "loads automatically when you connect Login & Apps".into()
                },
                if labeled {
                    Fix::None
                } else {
                    Fix::Root(RootFix::SelinuxLoad)
                },
            ));
        }

        let face_hw_applicable = (self.caps.rgb
            || self.caps.ir_pair
            || self.reported_caps.rgb
            || self.reported_caps.ir_pair
            || self
                .health
                .as_ref()
                .is_some_and(|h| h.rgb_dev.is_some() || h.ir_dev.is_some()))
            && self.face_camera_presence() != Some(false);
        let face_enroll_applicable = face_hw_applicable && self.fp.method != "fingerprint";
        let fp_only_host = self.fp.method == "fingerprint"
            || (!face_hw_applicable
                && (self.face_camera_presence() == Some(false)
                    || (self.probes_landed && (self.fp_present || self.fp.available))));
        let enrolled = !self.profiles.is_empty();
        let show_unknown_enrollment = !fp_only_host || enrolled;
        if let Some(err) = &self.enroll_error {
            // Confirmed store/enrollment error; never silently read as "not enrolled".
            v.push(mk("Enrollment", Sev::Fail,
                format!("enrollment unreadable: {err}"),
                Fix::Manual("restore the backup, or re-enroll on the Faces page; if encrypted, the template key may be missing".into())));
        } else if let Some(failure) = self.enroll_query_failure {
            // Authorization, startup, busy, unsupported, or transport refusal:
            // never suggest backup restore or re-enrollment (`R2-PARITY-004`).
            v.push(mk(
                "Enrollment",
                Sev::Unknown,
                crate::doctor::enrollment_unknown_detail(failure).into(),
                Fix::None,
            ));
        } else if show_unknown_enrollment
            && self.profiles_load.is_some()
            && self.profiles.is_empty()
        {
            // The list is still loading in the background (a slow TPM makes
            // this take seconds): "no face enrolled" would be a claim about
            // state nobody has observed yet.
            v.push(mk(
                "Enrollment",
                Sev::Unknown,
                "loading profiles…".into(),
                Fix::None,
            ));
        } else if show_unknown_enrollment && !self.profiles_loaded {
            // No ListProfiles has ever landed (the daemon was down before the
            // first answer). "no face enrolled yet" here sent users with a
            // working encrypted enrollment to [e], overwriting good data; an
            // unanswered question renders as unknown, never as a negative.
            v.push(mk(
                "Enrollment",
                Sev::Unknown,
                "unknown (profile list not read yet)".into(),
                Fix::None,
            ));
        } else if enrolled {
            // Distinguish stored profiles from scans compatible with the active
            // recognizer (`R2-PARITY-020`); never convert None (unknown) into 0.
            match self.live_scans() {
                Some(0) => v.push(mk(
                    "Enrollment",
                    Sev::Warn,
                    format!(
                        "{} stored profile(s), but 0 scans are compatible with the active recognizer; add scans or re-enroll",
                        self.profiles.len()
                    ),
                    Fix::Goto(GotoFix::Enroll),
                )),
                Some(live) => v.push(mk(
                    "Enrollment",
                    Sev::Ok,
                    format!(
                        "{} profile(s) enrolled ({live} compatible scan(s))",
                        self.profiles.len()
                    ),
                    Fix::None,
                )),
                None => v.push(mk(
                    "Enrollment",
                    Sev::Ok,
                    format!("{} profile(s) enrolled", self.profiles.len()),
                    Fix::None,
                )),
            }
        } else if face_enroll_applicable {
            v.push(mk(
                "Enrollment",
                Sev::Warn,
                "no face enrolled yet".into(),
                Fix::Goto(GotoFix::Enroll),
            ));
        }
        if self.profiles_loaded && enrolled && self.caps.ir_pair {
            match self.ir_ratio_calibrated {
                Some(true) => v.push(mk(
                    "IR calibration",
                    Sev::Ok,
                    "per-user IR center/edge floor active".into(),
                    Fix::None,
                )),
                Some(false) => v.push(mk(
                    "IR calibration",
                    Sev::Warn,
                    "enrollment predates the per-user IR center/edge floor (anti-print check); re-enroll to activate it".into(),
                    Fix::Goto(GotoFix::Enroll),
                )),
                None => {}
            }
        }
        if self.require_eyes_open {
            v.push(mk(
                "Legacy eyes-open",
                Sev::Warn,
                "legacy eyes-open policy blocks face authentication; clear it to restore face unlock".into(),
                Fix::Action(&actions::CLEAR_EYES_OPEN),
            ));
        }
        match self.effective_debug_tracing() {
            EffectiveDebugTracing::ActiveManaged
            | EffectiveDebugTracing::ActiveRuntimeOnly { .. }
            | EffectiveDebugTracing::PendingDropin => {
                let dropin = match self.debug_tracing_state() {
                    DebugTracingState::Active => Some(true),
                    DebugTracingState::Inactive => Some(false),
                    DebugTracingState::Unreadable | DebugTracingState::Unprobed => None,
                };
                let daemon = self.daemon_debug_observation();
                let (_, detail) = crate::logs::assess_debug_tracing(dropin, daemon);
                v.push(mk(
                    "Debug tracing",
                    Sev::Warn,
                    detail.unwrap_or_else(|| crate::logs::DEBUG_ACTIVE_DETAIL.into()),
                    Fix::Root(RootFix::DisableDebugLogs),
                ));
            }
            EffectiveDebugTracing::Unknown => {
                let dropin = match self.debug_tracing_state() {
                    DebugTracingState::Active => Some(true),
                    DebugTracingState::Inactive => Some(false),
                    DebugTracingState::Unreadable | DebugTracingState::Unprobed => None,
                };
                let daemon = self.daemon_debug_observation();
                let (_, detail) = crate::logs::assess_debug_tracing(dropin, daemon);
                v.push(mk(
                    "Debug tracing",
                    Sev::Unknown,
                    detail.unwrap_or_else(|| crate::logs::DEBUG_UNKNOWN_DETAIL.into()),
                    Fix::None,
                ));
            }
            EffectiveDebugTracing::Inactive | EffectiveDebugTracing::Unprobed => {}
        }

        // ---- Checks distilled from live cross-distro debugging (2026-07-01):
        // every failure mode below cost a human diagnosis session once; Repair
        // detects and resolves them now.

        // Stale daemon build: the installed daemon predates this CLI (bit us on
        // Fedora: an old daemon silently missing new behavior).
        if let Some(h) = &self.health {
            if !h.version.is_empty() && h.version != env!("CARGO_PKG_VERSION") {
                v.push(mk(
                    "Daemon build",
                    Sev::Warn,
                    format!(
                        "daemon v{} ≠ CLI v{}; reinstall/restart the daemon",
                        h.version,
                        env!("CARGO_PKG_VERSION")
                    ),
                    Fix::Root(RootFix::RestartDaemon),
                ));
            }
        }
        // A positive claim error is independent of the enrollment list. The
        // same error can prevent listing, so retain both observations.
        if self.fp.available && self.source_usable(Source::FingerprintReader) {
            if self.probes.reader_stuck {
                v.push(mk(
                    "Fingerprint reader",
                    Sev::Fail,
                    "reader reported a claim error; another fingerprint session may be using it"
                        .into(),
                    Fix::Root(RootFix::RestartFprintd),
                ));
            }
            if !self.source_usable(Source::Fingerprint) {
                v.push(mk(
                    "Fingerprint enrollment",
                    Sev::Unknown,
                    "reader observed; enrollment list unavailable".into(),
                    Fix::None,
                ));
            } else if !self.probes.reader_stuck {
                v.push(mk(
                    "Fingerprint reader",
                    Sev::Ok,
                    format!("{} finger(s) enrolled", self.fp.enrolled.len()),
                    Fix::None,
                ));
            }
        }
        // Method ↔ PAM-wiring coherence: competing biometric stacks intercept
        // each other's prompts; a chosen method that isn't wired does nothing.
        // Matched on the DIRECTIVE part (everything before the first '#', all
        // libpam tokenizes), via the same shared semantics as the wiring: a
        // module named only in a trailing comment is not wired, and reading it
        // as wired would suppress this exact Fail diagnostic. `pam_has` stays
        // a substring scan because its callers hunt LEFTOVERS of other tools
        // wherever they appear on an active line; the fprintd check below
        // instead asks "does an auth RULE run this module", the same parsed
        // question the enable gate asks, so a session line or an argument
        // naming the file cannot suppress the not-wired Fail.
        let fprintd_wired = self.probes.fprintd_wired;
        match self.fp.method.as_str() {
            "fingerprint" if !self.source_usable(Source::Fingerprint) => {
                v.push(mk(
                    "Method wiring",
                    Sev::Unknown,
                    "fingerprint enrollment is unobserved".into(),
                    Fix::None,
                ));
            }
            "fingerprint" => {
                if !fprintd_wired {
                    v.push(mk(
                        "Method wiring",
                        Sev::Fail,
                        "method is fingerprint but pam_fprintd is not wired".into(),
                        Fix::Action(&actions::FINGERPRINT_ONLY),
                    ));
                } else if self.fp.enrolled.is_empty() {
                    v.push(mk(
                        "Method wiring",
                        Sev::Fail,
                        "method is fingerprint but no finger is enrolled".into(),
                        Fix::Root(RootFix::FingerprintAdd),
                    ));
                } else {
                    v.push(mk(
                        "Method wiring",
                        Sev::Ok,
                        "fingerprint drives; face stands down".into(),
                        Fix::None,
                    ));
                }
                // Fingerprint keyring unlock (ADR-0003): on a fingerprint box a
                // login leaves the wallet locked unless the keyring is armed
                // (TPM-seal the password) AND the greeter carries the `keyring`
                // line. Surface it so the user isn't left typing the keyring
                // password after every fingerprint login.
                if fprintd_wired && !self.fp.enrolled.is_empty() && self.tpm_presence().is_present()
                {
                    // DM-aware: verify wiring, PCR drift, wallet secret kind, and
                    // PAM handoff delivery before claiming fingerprint login unlocks
                    // the wallet (`R2-DIAG-BUG-011`).
                    let wired = self.probes.fp_keyring_wired;
                    if self.keyring_armed == Some(false) {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Warn,
                            "wallet won't auto-unlock on fingerprint login; arm the keyring".into(),
                            Fix::Goto(GotoFix::KeyringArm),
                        ));
                    } else if self.keyring_armed == Some(true) && !wired {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Warn,
                            "keyring armed but the login stack lacks the unlock line".into(),
                            Fix::Root(RootFix::LoginEnable),
                        ));
                    } else if self.keyring_armed == Some(true) && self.keyring_drift == Some(true) {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Warn,
                            "keyring seal has drifted PCRs; fingerprint login will not unseal the wallet until repaired".into(),
                            if self.keyring_kind == Some(irlume_common::KeyringSecretKind::GnomeKeyringToken) {
                                Fix::Manual("sign in once with your typed password on a wired login screen, then run `irlume keyring status`".into())
                            } else if self.keyring_kind.is_none() {
                                Fix::Manual("irlume keyring status".into())
                            } else {
                                Fix::Goto(GotoFix::KeyringReseal)
                            },
                        ));
                    } else if self.keyring_armed == Some(true)
                        && !self.pam_cache.handoffs.is_empty()
                    {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Warn,
                            "login stack has a keyring handoff warning (missing session unlock line); fingerprint login may still prompt for the wallet".into(),
                            Fix::Manual("irlume login status".into()),
                        ));
                    } else if self.keyring_armed == Some(true) {
                        use irlume_common::KeyringSecretKind as K;
                        match self.keyring_kind {
                            Some(K::GnomeKeyringToken) => v.push(mk(
                                "FP keyring unlock",
                                Sev::Ok,
                                "configured with a GNOME keyring token; delivery applies to GNOME Keyring sessions only (check `irlume login status` if using KWallet)".into(),
                                Fix::None,
                            )),
                            Some(K::KdeWalletKey) => v.push(mk(
                                "FP keyring unlock",
                                Sev::Ok,
                                "configured with a KDE Wallet key; delivery applies to KWallet sessions (pam_kwallet5)".into(),
                                Fix::None,
                            )),
                            Some(K::LoginPassword) => v.push(mk(
                                "FP keyring unlock",
                                Sev::Ok,
                                "configured with a login-password seal; delivery depends on a compatible PAM wallet consumer (check `irlume login status`)".into(),
                                Fix::None,
                            )),
                            None => v.push(mk(
                                "FP keyring unlock",
                                Sev::Unknown,
                                "configured; wallet secret kind and delivery unverified (run `irlume keyring status`)".into(),
                                Fix::Manual("irlume keyring status".into()),
                            )),
                        }
                    }
                }
            }
            // Explicit coexistence needs both enrollments and face rules, not
            // just a keyring landing marker. Auto does not require adding face
            // enrollment to a fingerprint-only machine.
            "both" | "auto"
                if fprintd_wired && self.fp.available && (enrolled || self.fp.method == "both") =>
            {
                let face_camera = self.face_camera_presence();
                let (sev, detail, fix) = if !self.source_usable(Source::FingerprintReader)
                    || !self.source_usable(Source::Fingerprint)
                    || !self.source_usable(Source::Profiles)
                    || !self.profiles_loaded
                    || self.enroll_error.is_some()
                {
                    (
                        Sev::Unknown,
                        "face or fingerprint enrollment is unavailable",
                        Fix::None,
                    )
                } else if face_camera.is_none() {
                    (
                        Sev::Unknown,
                        "face camera availability is unobserved",
                        Fix::None,
                    )
                } else if face_camera == Some(false) {
                    (
                        Sev::Warn,
                        "face camera is disconnected; fingerprint remains separate",
                        Fix::None,
                    )
                } else if self.probes.face_login_wired.is_none() {
                    (Sev::Unknown, "face login wiring is unavailable", Fix::None)
                } else if self.probes.face_login_wired == Some(false) {
                    (
                        Sev::Warn,
                        "face authentication is not wired for login or unlock",
                        Fix::Root(RootFix::LoginEnable),
                    )
                } else if !enrolled {
                    (
                        Sev::Warn,
                        "no face is enrolled for this account",
                        Fix::Goto(GotoFix::Enroll),
                    )
                } else if self.fp.enrolled.is_empty() {
                    (
                        Sev::Warn,
                        "no finger is enrolled for this account",
                        Fix::Root(RootFix::FingerprintAdd),
                    )
                } else {
                    (Sev::Ok, "face + fingerprint wiring and enrollment observed; login surfaces may differ", Fix::None)
                };
                v.push(mk("Method wiring", sev, detail.into(), fix));
            }
            // An EXPLICIT face-only method with a reader still wired: not harmful
            // (the fingerprint just works too), but it contradicts the chosen
            // method, so point at the two ways to resolve it. A vendor
            // pam_fprintd line with NO reader fails instantly and PAM moves on,
            // so the `self.fp.available` guard keeps this off reader-less boxes.
            _ if fprintd_wired && enrolled && self.fp.available => {
                v.push(mk(
                    "Method wiring",
                    Sev::Warn,
                    "method is face-only but a fingerprint reader is also wired; both will unlock"
                        .into(),
                    Fix::Manual(
                        "on the Fingerprint page, enable fingerprint login, or remove fingerprint from login".into(),
                    ),
                ));
            }
            _ => {}
        }
        // Wiring drift: login WAS enabled (marker) but the active greeter's
        // stack lost the module (authselect/pam-auth-update regenerated the
        // PAM files). Face silently falls back to password until re-applied.
        if self.probes.reconcile_needed {
            v.push(mk(
                "Login connection",
                Sev::Fail,
                "a distro PAM regeneration dropped the face-auth wiring; logins fall back to password".into(),
                Fix::Root(RootFix::LoginReconcile),
            ));
        } else if self.probes.override_refresh_due {
            // The wiring works; a vendor update has not reached irlume's copy
            // of that file yet. The reconcile timer does it within 30 minutes.
            v.push(mk(
                "Vendor PAM update",
                Sev::Warn,
                "a vendor PAM file changed; the next reconcile rebuilds irlume's copy of it".into(),
                Fix::Root(RootFix::LoginReconcile),
            ));
        }
        // Foreign face-auth modules left over from another tool hijack the same
        // PAM slots (a leftover module intercepted the greeter in live testing).
        for foreign in ["howdy", "linhello"] {
            if self.probes.foreign_pam.contains(&foreign) {
                v.push(mk("Other face auth", Sev::Warn,
                    format!("another face-auth module ({foreign}) is wired; it will conflict with irlume"),
                    Fix::Manual(format!("remove the {foreign} lines from /etc/pam.d (or uninstall it)"))));
            }
        }
        // RGB-only anti-spoof tuning: the moiré cue varies per camera (glasses
        // reflecting the screen can spike it on a live face).
        if self
            .health
            .as_ref()
            .is_some_and(|h| h.tier == "convenience")
        {
            v.push(mk("RGB anti-spoof", Sev::Ok,
                "moiré screen-detector active; if real faces read 'screen pattern', tune IRLUME_RGB_MOIRE_MAX on the unit".into(),
                Fix::None));
        }
        // AppArmor: prefer the daemon's SELF-REPORTED confinement (Health.apparmor
        // read from its /proc/self/attr). The on-disk profile file existing does
        // NOT prove the daemon is confined: apparmor_parser can fail to load it
        // (a swallowed install error) and leave irlumed unconfined while the file
        // is still present. Only fall back to the file heuristic for an older
        // daemon that doesn't report the field.
        let aa = self.health.as_ref().and_then(|h| h.apparmor.as_deref());
        let aa_profile = self.probes.pam_cache.observed_apparmor_profile();
        match aa {
            Some(label) if label.contains("unconfined") => {
                let (detail, fix) = match aa_profile {
                    observations::AppArmorProfilePresence::Present(path) => (
                        format!(
                            "daemon running unconfined ({label}); profile file present at {path} but not loaded"
                        ),
                        Fix::Manual(format!("fix: sudo apparmor_parser -r {path}")),
                    ),
                    observations::AppArmorProfilePresence::Absent => (
                        format!(
                            "daemon running unconfined ({label}); no irlume AppArmor profile file found on disk"
                        ),
                        Fix::Manual(
                            "reinstall the irlume package or install the AppArmor profile from packaging/apparmor/"
                                .into(),
                        ),
                    ),
                    observations::AppArmorProfilePresence::Unknown => (
                        format!(
                            "daemon running unconfined ({label}); profile file presence on disk could not be verified"
                        ),
                        Fix::Manual(
                            "check /etc/apparmor.d/ for an irlume profile, or reinstall the irlume package"
                                .into(),
                        ),
                    ),
                };
                v.push(mk("AppArmor", Sev::Warn, detail, fix));
            }
            Some(label) if label.contains("(complain)") => {
                let fix = match aa_profile {
                    observations::AppArmorProfilePresence::Present(path) => {
                        Fix::Manual(format!("enforce it: sudo aa-enforce {path}"))
                    }
                    observations::AppArmorProfilePresence::Absent
                    | observations::AppArmorProfilePresence::Unknown => Fix::Manual(
                        "enforce the loaded irlume AppArmor profile with aa-enforce".into(),
                    ),
                };
                v.push(mk(
                    "AppArmor",
                    Sev::Warn,
                    format!("profile loaded in COMPLAIN mode, not enforcing ({label})"),
                    fix,
                ));
            }
            Some(label) => v.push(mk(
                "AppArmor",
                Sev::Ok,
                format!("daemon confined ({label})"),
                Fix::None,
            )),
            None => {
                // No live confinement label: either `Health` came from an older
                // daemon predating `Health.apparmor` or `Health` is currently
                // unavailable. Fall back to the off-thread probe collected in
                // `Probes::gather` (covers both /usr/bin and /usr/local/bin
                // profiles without sync UI-thread fs I/O) and keep this
                // installation heuristic visibly distinct from live confinement.
                if self.probes.pam_cache.apparmor_enabled {
                    let health_present = self.health.is_some();
                    let unknown_cause = if health_present {
                        "older daemon"
                    } else {
                        "daemon health unavailable"
                    };
                    match aa_profile {
                        observations::AppArmorProfilePresence::Present(path) => v.push(mk(
                            "AppArmor",
                            Sev::Ok,
                            if health_present {
                                format!(
                                    "runtime confinement unknown ({unknown_cause}); irlume profile installed at {path} (update the daemon to confirm it is loaded)"
                                )
                            } else {
                                format!(
                                    "runtime confinement unknown ({unknown_cause}); irlume profile installed at {path}"
                                )
                            },
                            Fix::None,
                        )),
                        observations::AppArmorProfilePresence::Absent => v.push(mk(
                            "AppArmor",
                            Sev::Warn,
                            format!(
                                "runtime confinement unknown ({unknown_cause}); no irlume AppArmor profile file found on disk (likely unconfined)"
                            ),
                            Fix::Manual(
                                "reinstall the irlume package or install the AppArmor profile from packaging/apparmor/"
                                    .into(),
                            ),
                        )),
                        observations::AppArmorProfilePresence::Unknown => v.push(mk(
                            "AppArmor",
                            Sev::Warn,
                            format!(
                                "runtime confinement unknown ({unknown_cause}); profile file presence on disk could not be verified (may be unconfined)"
                            ),
                            Fix::Manual(
                                "check /etc/apparmor.d/ for an irlume profile, or reinstall the irlume package"
                                    .into(),
                            ),
                        )),
                    }
                }
            }
        }

        // A running Secret Service can have a locked default wallet or none
        // at all. Show the same reason/advice as doctor for an armed account.
        // An unavailable bus/provider does not establish either problem.
        if self.keyring_armed == Some(true) {
            if let Some(problem) = self.probes.keyring_problem {
                v.push(mk(
                    "Login keyring",
                    Sev::Warn,
                    problem.description().into(),
                    Fix::Manual(problem.advice().into()),
                ));
            }
        }
        // A token armed before this build learned the notice gets it here
        // and on the wallet page, not only right after an arm.
        if let Some(notice) = self.token_upgrade_notice() {
            v.push(mk(
                "Keyring upgrade",
                Sev::Warn,
                format!(
                    "the armed GNOME keyring token does not carry over an upgrade to {}",
                    notice.next_release
                ),
                Fix::Manual(notice.advice(&self.user)),
            ));
        }

        // Drift is an explicit historical observation. Metadata cannot detect
        // external resealing with the same policy/kind, so never present the
        // old result as a guarantee about the current wallet state.
        if self.keyring_drift == Some(true) {
            let now = self.now();
            let age = self
                .keyring_checked_at
                .map(|at| format!(" ({}s ago)", now.saturating_duration_since(at).as_secs()))
                .unwrap_or_default();
            // GNOME keyring tokens cannot be rebound by `irlume reseal`;
            // route them to one wired typed-password sign-in (`R2-PARITY-009`).
            // Unreported kinds still delegate to the CLI, which inspects the
            // envelope itself before choosing the safe path.
            let (detail, fix) = match self.keyring_kind {
                Some(irlume_common::KeyringSecretKind::GnomeKeyringToken) => (
                    format!(
                        "PCRs drifted since sealing at last explicit check{age}; reseal does not rebind a GNOME keyring token. Sign in once with your typed password on a wired login screen (keeping the existing envelope) and re-check PCRs."
                    ),
                    Fix::Manual(
                        "sign in once with your typed password on a wired login screen, then run `irlume keyring status`"
                            .into(),
                    ),
                ),
                Some(
                    irlume_common::KeyringSecretKind::LoginPassword
                    | irlume_common::KeyringSecretKind::KdeWalletKey,
                )
                | None => (
                    format!(
                        "PCRs drifted since sealing at last explicit check{age}; re-check before repairing"
                    ),
                    Fix::Goto(GotoFix::KeyringReseal),
                ),
            };
            v.push(mk("Keyring seal", Sev::Warn, detail, fix));
        }

        // (Historical: a third-party model enabled but with a CHECKSUM
        // MISMATCH used to be reported here PER ENTRY: a joined string
        // smeared one model's failure across every enabled stage (#285
        // review). The third-party lane was removed by ADR-0015; no such
        // row is emitted today.)

        // Keyring seal: check hardware + TPM prerequisites before advertising
        // an actionable in-TUI arm fix so pressing [f] on a no-TPM or camera-
        // free host never jumps onto an unrelated screen (`R2-VM-VIS-001`).
        if self.daemon_up && self.keyring_armed == Some(false) {
            let tpm = self.tpm_presence();
            let has_unlock_hw = self.caps.ir_pair
                || self.reported_caps.ir_pair
                || self.fp_present
                || self.fp.available;
            let fp_confirmed_absent = self.fp_known && self.probes.fp_present == Some(false);
            if has_unlock_hw && tpm != TpmPresence::Absent {
                v.push(mk(
                    "Keyring seal",
                    Sev::Warn,
                    "face login will not unlock your password wallet (not armed)".into(),
                    Fix::Goto(GotoFix::KeyringArm),
                ));
            } else if !has_unlock_hw {
                if !fp_confirmed_absent {
                    v.push(mk(
                        "Keyring seal",
                        Sev::Unknown,
                        "password wallet auto-unlock prerequisites could not be confirmed (fingerprint reader presence unknown)".into(),
                        Fix::None,
                    ));
                } else {
                    v.push(mk(
                        "Keyring seal",
                        Sev::Ok,
                        "password wallet auto-unlock requires an IR camera pair or fingerprint reader (none present)".into(),
                        Fix::None,
                    ));
                }
            } else {
                v.push(mk(
                    "Keyring seal",
                    Sev::Warn,
                    "password wallet auto-unlock unavailable (no TPM detected)".into(),
                    Fix::None,
                ));
            }
        }
        if let Some(r) = self.recovery {
            let enrolled = self.enrolled_known();
            if r.encrypted && !r.key_present {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Fail,
                    if r.recovery_set {
                        "template key is MISSING; restore it using the existing recovery passphrase"
                            .into()
                    } else {
                        "template key is MISSING and no recovery is set; re-enrollment is required"
                            .into()
                    },
                    if r.recovery_set {
                        Fix::Goto(GotoFix::RecoveryRestore)
                    } else {
                        Fix::Goto(GotoFix::Enroll)
                    },
                ));
            } else if r.encrypted && !r.recovery_set {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Warn,
                    "templates encrypted but no recovery passphrase".into(),
                    Fix::Goto(GotoFix::RecoveryPass),
                ));
            } else if r.encrypted {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Ok,
                    "encrypted + recovery set".into(),
                    Fix::None,
                ));
            } else if r.tpm_present {
                match enrolled {
                    Some(true) => v.push(mk(
                        "Recovery backstop",
                        Sev::Warn,
                        if r.recovery_set {
                            "enrolled templates are still plaintext on a TPM host (recovery passphrase set); set recovery passphrase again to encrypt at rest"
                                .into()
                        } else {
                            "enrolled templates stored plaintext on a TPM host; set a recovery passphrase to encrypt and back up the template key"
                                .into()
                        },
                        Fix::Goto(GotoFix::RecoveryPass),
                    )),
                    Some(false) => v.push(mk(
                        "Recovery backstop",
                        Sev::Ok,
                        "no enrollment yet (TPM available; encrypts at enroll)".into(),
                        Fix::None,
                    )),
                    None => v.push(mk(
                        "Recovery backstop",
                        Sev::Unknown,
                        "templates reported unencrypted; enrollment status unknown until profiles load"
                            .into(),
                        Fix::None,
                    )),
                }
            } else {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Ok,
                    match enrolled {
                        Some(false) => "no enrollment yet (no TPM on this device)".into(),
                        Some(true) | None => {
                            "templates not encrypted (no TPM on this device)".into()
                        }
                    },
                    Fix::None,
                ));
            }
        }

        // TPM presence: unified across Diagnostics, Wallet, and Overview (`R2-PARITY-010`).
        match self.tpm_presence() {
            TpmPresence::Unknown => {
                v.push(mk("TPM", Sev::Unknown, "not checked yet".into(), Fix::None));
            }
            TpmPresence::Absent => {
                v.push(mk("TPM", Sev::Warn,
                    "no TPM: templates stored root-only plaintext; keyring auto-unlock unavailable (face login/sudo still work)".into(),
                    Fix::Manual("optional: enable the firmware TPM (fTPM/PTT) in BIOS, then re-enroll to encrypt at rest".into())));
            }
            TpmPresence::DaemonConfigured | TpmPresence::NodeObserved => {
                // Secure Boot binds the TPM seal to the boot state (PCR-7). Off -> the
                // seal still works but isn't tamper-bound to a trusted boot chain.
                let (sb_present, sb_enabled, _) = self.probes.secureboot;
                if sb_present && !sb_enabled {
                    v.push(mk("Secure Boot", Sev::Warn,
                        "Secure Boot is OFF; TPM seals still work but aren't bound to a trusted boot chain (weaker tamper resistance)".into(),
                        Fix::Manual("optional: enable Secure Boot in firmware for boot-state-bound sealing".into())));
                }
            }
        }

        self.repair = v;
        self.maybe_clear_repair_recheck();
        if let Some(recheck) = &self.repair_recheck {
            if let Some(idx) = self.repair.iter().position(|c| c.label == recheck.label) {
                self.repair_sel = idx;
            }
        }
        if self.diagnostics_filtered() {
            self.clamp_selection_to_filter();
        } else if self.repair_sel >= self.repair.len().max(1) {
            self.repair_sel = self.repair.len().saturating_sub(1);
        }
        self.reconcile_diagnostic_context_menu();
    }

    /// True while a recently repaired Diagnostics check is waiting for fresh
    /// post-repair observations to settle (`R2-TUI-UX-002`).
    pub(in crate::tui) fn is_repair_rechecking(&self, label: &str) -> bool {
        self.repair_recheck
            .as_ref()
            .is_some_and(|r| r.label == label)
    }

    /// Effective severity of a Diagnostics check: a check currently showing
    /// `"Checking again"` is treated as `Sev::Unknown` across category filters,
    /// summary counts, and rendered rows so they never disagree.
    pub(in crate::tui) fn effective_check_sev(&self, check: &Check) -> Sev {
        if self.is_repair_rechecking(&check.label) {
            Sev::Unknown
        } else {
            check.sev
        }
    }

    /// Which refresh workers `(light, machine, profiles)` supply fresh data
    /// for a repaired Diagnostics check label so `"Checking again"` never
    /// clears early while a required post-repair worker is still pending.
    pub(super) fn repair_recheck_workers(label: &str) -> (bool, bool, bool) {
        match label {
            "Login connection" | "Vendor PAM update" | "SELinux policy" | "Fingerprint reader"
            | "Login keyring" | "Other face auth" | "Secure Boot" | "TPM" => (false, true, false),
            "Debug tracing" | "FP keyring unlock" | "AppArmor" | "Keyring seal"
            | "Inference runtime" | "ONNX Runtime" | "LiteRT runtime" => (true, true, false),
            "Method wiring" => (false, true, true),
            "Enrollment" | "IR calibration" | "Legacy eyes-open" => (false, false, true),
            "Recovery backstop" => (true, false, true),
            "Daemon (irlumed)" | "Daemon" | "Daemon version" | "Cameras" | "Camera" => {
                (true, false, false)
            }
            _ => (false, false, false),
        }
    }

    /// Arm the `"Checking again"` pending re-check state for `label`, bound to
    /// the current-generation worker completion counters at the time the repair
    /// was confirmed so stale pre-repair observations never clear it early.
    pub(in crate::tui) fn arm_repair_recheck(&mut self, label: String) {
        self.repair_recheck = Some(RepairRecheck {
            label,
            light_completions: self.freshness.cycle(Worker::Light).current_completions(),
            machine_completions: self.freshness.cycle(Worker::Machine).current_completions(),
            profiles_completions: self.freshness.cycle(Worker::Profiles).current_completions(),
        });
    }

    /// Clear `repair_recheck` only once every post-repair worker required for
    /// the repaired check has completed a fresh (current-generation) cycle.
    fn maybe_clear_repair_recheck(&mut self) {
        let Some(recheck) = &self.repair_recheck else {
            return;
        };
        let light_settled =
            self.light_load.is_none() && !self.freshness.cycle(Worker::Light).pending();
        let machine_settled =
            self.probes_load.is_none() && !self.freshness.cycle(Worker::Machine).pending();
        let profiles_settled =
            self.profiles_load.is_none() && !self.freshness.cycle(Worker::Profiles).pending();

        let light_ready = light_settled
            && self.freshness.cycle(Worker::Light).current_completions()
                != recheck.light_completions;
        let machine_ready = machine_settled
            && self.freshness.cycle(Worker::Machine).current_completions()
                != recheck.machine_completions;
        let profiles_ready = profiles_settled
            && self.freshness.cycle(Worker::Profiles).current_completions()
                != recheck.profiles_completions;

        let (need_light, need_machine, need_profiles) =
            Self::repair_recheck_workers(&recheck.label);
        let done = if need_light || need_machine || need_profiles {
            (!need_light || light_ready)
                && (!need_machine || machine_ready)
                && (!need_profiles || profiles_ready)
        } else {
            (light_ready || machine_ready || profiles_ready)
                && light_settled
                && machine_settled
                && profiles_settled
        };
        if done {
            let label = recheck.label.clone();
            self.repair_recheck = None;
            if let Some(idx) = self.repair.iter().position(|c| c.label == label) {
                self.repair_sel = idx;
                self.repair_reveal.set(true);
            }
        }
    }

    /// Deep-link from an Overview problem directly into the matching focused
    /// Diagnostics check (`R2-TUI-UX-002`), clearing any stale Diagnostics
    /// filter that would hide it and keeping Overview's `hub_sel` for Back.
    pub(in crate::tui) fn open_diagnostics_for_overview_problem(&mut self) {
        let preferred: Option<&str> = match self.overview_readiness() {
            views::overview::OverviewReadiness::DaemonAccessDenied
            | views::overview::OverviewReadiness::DaemonStarting
            | views::overview::OverviewReadiness::DaemonDown
            | views::overview::OverviewReadiness::Reconnecting
            | views::overview::OverviewReadiness::LiveTransition
            | views::overview::OverviewReadiness::LiveUnavailable => Some("Daemon"),
            views::overview::OverviewReadiness::CaptureBlocked
            | views::overview::OverviewReadiness::CameraUnconfirmed => Some("Camera"),
            views::overview::OverviewReadiness::NeedsLoginWiring
            | views::overview::OverviewReadiness::CheckingLogin => Some("Login"),
            views::overview::OverviewReadiness::NeedsEnroll => Some("Enrollment"),
            _ => None,
        };
        self.enter_screen(SC_REPAIR);
        self.repair_tab = DiagnosticsTab::All;
        if self
            .filter_bar
            .as_ref()
            .is_some_and(|fb| fb.screen == SC_REPAIR)
        {
            self.filter_bar = None;
        }
        let target_idx = preferred
            .and_then(|needle| {
                self.repair.iter().position(|c| {
                    c.sev != Sev::Ok
                        && c.label
                            .to_ascii_lowercase()
                            .contains(&needle.to_ascii_lowercase())
                })
            })
            .or_else(|| self.repair.iter().position(|c| c.sev == Sev::Fail))
            .or_else(|| self.repair.iter().position(|c| c.sev == Sev::Warn))
            .or_else(|| self.repair.iter().position(|c| c.sev == Sev::Unknown))
            .unwrap_or(0);
        if !self.repair.is_empty() {
            self.repair_sel = target_idx;
            self.repair_expanded = self.repair[target_idx].sev != Sev::Ok;
            self.repair_reveal.set(true);
            self.inspector_scroll = 0;
        }
    }

    /// True when the Diagnostics list is filtered by either an inline `/`
    /// query or a non-`All` category tab.
    pub(super) fn diagnostics_filtered(&self) -> bool {
        self.screen == SC_REPAIR
            && (self.active_filter_query().is_some() || self.repair_tab != DiagnosticsTab::All)
    }

    /// Currently selected visible Diagnostics check, respecting active inline
    /// and category filters.
    pub(super) fn selected_visible_diagnostic(&self) -> Option<&Check> {
        if self.diagnostics_filtered() && !self.filtered_repair_indices().contains(&self.repair_sel)
        {
            return None;
        }
        self.repair.get(self.repair_sel)
    }

    /// Button and `screen_actions` label for the `[f]` repair action on the
    /// currently selected visible Diagnostics check, or `None` when no check is
    /// selected or the check has `Fix::None`.
    pub(super) fn selected_diagnostic_fix_action(&self) -> Option<(&'static str, &'static str)> {
        let check = self.selected_visible_diagnostic()?;
        match &check.fix {
            Fix::None => None,
            Fix::Manual(_) => Some(("View instructions", "View instructions")),
            Fix::Root(_) | Fix::Goto(_) | Fix::Action(_) => {
                Some(("Fix Selected", "Fix Selected Issue…"))
            }
        }
    }

    /// Action key table for Diagnostics (`SC_REPAIR`), omitting `[f]` when no
    /// check is selected or the selected check has `Fix::None`, and labeling
    /// manual remedies as `View instructions`.
    pub(super) fn repair_screen_actions(&self) -> &'static [(&'static str, &'static str)] {
        let fix_kind = match self.selected_visible_diagnostic().map(|c| &c.fix) {
            None | Some(Fix::None) => 0u8,
            Some(Fix::Manual(_)) => 1u8,
            Some(Fix::Root(_) | Fix::Goto(_) | Fix::Action(_)) => 2u8,
        };
        let has_copy = self.selected_diagnostic_copy_command().is_some();
        match (self.advanced, fix_kind, has_copy) {
            (true, 2, true) => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("y", "Copy Command"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            (true, 2, false) => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            (true, 1, true) => &[
                ("f", "View instructions"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("y", "Copy Command"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            (true, 1, false) => &[
                ("f", "View instructions"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            (true, _, true) => &[
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("y", "Copy Command"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            (true, _, false) => &[
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            (false, 2, true) => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("y", "Copy Command"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
            (false, 2, false) => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
            (false, 1, true) => &[
                ("f", "View instructions"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("y", "Copy Command"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
            (false, 1, false) => &[
                ("f", "View instructions"),
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
            (false, _, true) => &[
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("y", "Copy Command"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
            (false, _, false) => &[
                ("r", "Recheck"),
                ("c", "Filter Category"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
        }
    }

    /// Safe runnable CLI command for the currently selected visible Diagnostics
    /// check, respecting active inline and category filters.
    pub(super) fn selected_diagnostic_copy_command(&self) -> Option<String> {
        self.selected_visible_diagnostic()
            .and_then(|check| diagnostic_copy_command(check, &self.user))
    }

    /// Copy the currently selected visible Diagnostics check's safe CLI command
    /// via OSC 52, logging a clear note if none is selected or copyable.
    pub(super) fn copy_selected_diagnostic_command(&mut self) {
        if let Some(cmd) = self.selected_diagnostic_copy_command() {
            self.copy_cli_command_osc52(&cmd);
        } else {
            self.log('·', "no copyable CLI command on the selected check");
        }
    }

    /// Apply the selected Repair check's fix: daemon fixes run in-place; root
    /// fixes suspend to a sudo prompt; manual fixes echo the command to Activity.
    pub(super) fn apply_fix(&mut self, idx: usize) {
        if self.confirm.is_none() && self.suspend.is_none() {
            self.cancel_parked_enrollment(Some(
                "paused enrollment cancelled: started another diagnostics action",
            ));
        }
        if self.diagnostics_filtered() && !self.filtered_repair_indices().contains(&idx) {
            self.log('·', "no matching check is selected to fix");
            return;
        }
        let fix = match self.repair.get(idx) {
            Some(c) => c.fix.clone(),
            // Empty list, or a selection left behind by a list that shrank. The
            // footer advertises [f], so pressing it has to answer: a silent
            // return reads as a broken key.
            None => {
                self.log('·', "no check is selected to fix");
                return;
            }
        };
        let check_label = self.repair[idx].label.clone();
        match fix {
            Fix::None => self.log(
                '·',
                if self.repair[idx].sev == Sev::Ok {
                    "nothing to fix on this row"
                } else if self.repair[idx].sev == Sev::Unknown {
                    "this check has not completed; wait or re-check"
                } else {
                    "no automatic repair; review the selected check's details and Full Diagnostics"
                },
            ),
            Fix::Action(action) => {
                self.pending_repair_label = Some(check_label);
                self.prepare_action(actions::Invocation {
                    action,
                    values: Vec::new(),
                });
                if self.confirm.is_none() && self.input.is_none() {
                    self.pending_repair_label = None;
                }
            }
            Fix::Manual(cmd) => self.log('·', format!("manual fix → {cmd}")),
            // Navigate-and-open: verify destination availability after enabling
            // session Advanced Mode so a fix never lands on an unrelated screen
            // or dispatches its shortcut over the wrong page (`R2-VM-VIS-001`).
            Fix::Goto(g) => {
                let (screen, key, what) = g.route();
                if Self::is_advanced_only_screen(screen) && !self.advanced {
                    self.enable_session_advanced();
                }
                if matches!(g, GotoFix::KeyringArm | GotoFix::KeyringReseal)
                    && !self.visible.contains(&screen)
                {
                    let reason = self.hidden_section_reason(screen);
                    let msg = format!(
                        "Cannot open {what}: {} is unavailable ({reason})",
                        self.screen_title(screen)
                    );
                    self.log('·', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
                self.log('→', format!("opening {what}…"));
                self.enter_screen(screen);
                if self.screen == screen {
                    self.on_key(key);
                }
            }
            // Emitter setup writes the persisted UVC control, a root op now.
            // A root fix runs as root: it is confirmed like every other
            // root operation (ADR-0030 §1.1), whether reached by [f] or by
            // Enter on the F6-focused chip, and the dialog names the command.
            Fix::Root(root) => {
                self.pending_repair_label = Some(check_label);
                let (command, suspend) = match root {
                    RootFix::RestartDaemon => (
                        "sudo systemctl enable irlumed; systemctl restart irlumed (enables the service and restarts it, so a running but outdated daemon is replaced)",
                        Suspend::RestartDaemon,
                    ),
                    RootFix::RestartFprintd => (
                        "sudo systemctl restart fprintd || pkill fprintd (interrupts fingerprint sessions; stops the process if the unit will not restart)",
                        Suspend::RestartFprintd,
                    ),
                    RootFix::LoginEnable => (
                        "sudo irlume login enable --apply (wires the login stack for your method)",
                        Suspend::LoginEnable,
                    ),
                    RootFix::FingerprintAdd => {
                        ("enroll a finger (interactive)", Suspend::FingerprintAdd)
                    }
                    RootFix::LoginReconcile => (
                        "sudo irlume login reconcile (re-applies the face-auth PAM wiring)",
                        Suspend::LoginReconcile,
                    ),
                    RootFix::SelinuxLoad => ("sudo irlume selinux load", Suspend::SelinuxLoad),
                    RootFix::DisableDebugLogs => (
                        "sudo irlume logs debug off (disables persistent debug logging and restarts irlumed)",
                        Suspend::LogsDebug(false),
                    ),
                };
                self.confirm = Some((
                    format!("Run this fix? {command}. You'll be asked for your password."),
                    "Fix",
                    ConfirmAct::Sus(suspend),
                ));
            }
        }
    }
}

/// Share-safe runnable CLI command string for a diagnostic check, used by the
/// Inspector `[y] Copy Command` control and `y` shortcut.
///
/// Prose-only `Fix::Manual` advice and any manual string containing shell
/// metacharacters, backticks, or newlines return `None` so copying never turns
/// English advice into unintended shell execution.
pub(super) fn diagnostic_copy_command(check: &Check, user: &str) -> Option<String> {
    match &check.fix {
        Fix::Manual(text) => sheets::doctor_sheet::extract_manual_cli_fix(text)
            .map(|cmd| sheets::doctor_sheet::scope_fix_command_to_user(&cmd, user)),
        Fix::Root(root) => Some(match root {
            RootFix::RestartDaemon => {
                "sudo systemctl enable irlumed && sudo systemctl restart irlumed".to_string()
            }
            RootFix::RestartFprintd => "sudo systemctl restart fprintd".to_string(),
            RootFix::LoginEnable => "sudo irlume login enable --apply".to_string(),
            RootFix::FingerprintAdd => format!(
                "irlume fingerprint add --user {}",
                crate::enroll_cmd::shell_single_quote(user)
            ),
            RootFix::LoginReconcile => "sudo irlume login reconcile".to_string(),
            RootFix::SelinuxLoad => "sudo irlume selinux load".to_string(),
            RootFix::DisableDebugLogs => "sudo irlume logs debug off".to_string(),
        }),
        Fix::Action(action) => {
            let mut cmd = String::new();
            if action.root {
                cmd.push_str("sudo ");
            }
            cmd.push_str("irlume");
            for arg in action.args {
                cmd.push(' ');
                cmd.push_str(arg);
            }
            if action.per_user {
                cmd.push_str(" --user ");
                cmd.push_str(&crate::enroll_cmd::shell_single_quote(user));
            }
            Some(cmd)
        }
        Fix::Goto(_) | Fix::None => None,
    }
}

/// Render one Diagnostics row and return the exact column range `(start, end)`
/// of its inline clickable `[ Fix ]` badge when the check has a runnable fix.
pub(super) fn repair_row_with_fix_cols(
    check: &Check,
    width: usize,
    open: bool,
    selected: bool,
) -> (Line<'static>, Option<(u16, u16)>) {
    let (icon, color) = match check.sev {
        Sev::Ok => ("●", th().ok),
        Sev::Warn => ("⚠", th().warn),
        Sev::Fail => ("✕", th().err),
        Sev::Unknown => ("◐", th().warn),
    };
    let actionable = matches!(check.fix, Fix::Root(_) | Fix::Goto(_) | Fix::Action(_));
    let theme = th();
    let lead = if selected && theme.uses_surface_elevation() {
        "▎"
    } else {
        " "
    };
    let icon_span_text = format!("{icon} ");
    let prefix_icon_w = Span::raw(lead).width() + Span::raw(icon_span_text.as_str()).width();
    // Reserve badge width BEFORE sizing the label and detail so narrow split
    // panes (e.g. 35% split at 120x40 = 29 cols) never clip the inline
    // clickable `[ Fix ]` badge or lose its click target.
    let fix_badge = match &check.fix {
        Fix::Root(_) => {
            if width >= prefix_icon_w + 10 + " [ Fix (sudo) ]".len() {
                " [ Fix (sudo) ]"
            } else if width >= prefix_icon_w + 6 + " [ Fix ]".len() {
                " [ Fix ]"
            } else {
                ""
            }
        }
        Fix::Goto(_) | Fix::Action(_) => {
            if width >= prefix_icon_w + 6 + " [ Fix ]".len() {
                " [ Fix ]"
            } else {
                ""
            }
        }
        Fix::Manual(_) => {
            if width >= prefix_icon_w + 10 + " · manual".len() {
                " · manual"
            } else {
                ""
            }
        }
        Fix::None => "",
    };
    let badge_w = Span::raw(fix_badge).width();
    let content_avail = width.saturating_sub(prefix_icon_w.saturating_add(badge_w));
    let raw_label_w = Span::raw(check.label.as_str()).width();

    let mut spans = vec![
        Span::styled(
            lead,
            if selected && theme.uses_surface_elevation() {
                Style::new().fg(theme.accent)
            } else {
                Style::new()
            },
        ),
        Span::styled(
            icon_span_text,
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        ),
    ];
    if open {
        let aligned_w = raw_label_w.max(19);
        let label = if content_avail >= aligned_w {
            format!("{:<19}", check.label)
        } else {
            clip_columns(&check.label, content_avail)
        };
        spans.push(Span::styled(
            label,
            Style::new().add_modifier(Modifier::BOLD),
        ));
    } else {
        let aligned_label_w = raw_label_w.max(19).saturating_add(3); // + " · "
        let compact_label_w = raw_label_w.saturating_add(3); // + " · "
        if content_avail >= aligned_label_w.saturating_add(4) {
            spans.push(Span::styled(
                format!("{:<19} · ", check.label),
                Style::new().add_modifier(Modifier::BOLD),
            ));
            let detail_avail = content_avail.saturating_sub(aligned_label_w);
            spans.push(Span::styled(
                clip_columns(&check.detail, detail_avail),
                theme.muted_style(),
            ));
        } else if content_avail >= compact_label_w.saturating_add(4) {
            spans.push(Span::styled(
                format!("{} · ", check.label),
                Style::new().add_modifier(Modifier::BOLD),
            ));
            let detail_avail = content_avail.saturating_sub(compact_label_w);
            spans.push(Span::styled(
                clip_columns(&check.detail, detail_avail),
                theme.muted_style(),
            ));
        } else {
            // Narrow split pane: reserve full badge width and fit the check
            // label cleanly without inline detail (Inspector / Enter displays
            // the full detail).
            spans.push(Span::styled(
                clip_columns(&check.label, content_avail),
                Style::new().add_modifier(Modifier::BOLD),
            ));
        }
    }
    let fix_cols = if actionable && !fix_badge.is_empty() {
        let prefix_w: usize = spans.iter().map(Span::width).sum();
        let start = prefix_w.saturating_add(1); // skip leading separator space
        let end = prefix_w.saturating_add(badge_w);
        let badge_style = if theme.uses_surface_elevation() {
            theme.btn_secondary_key_style(false)
        } else {
            Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
        };
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            fix_badge.trim_start().to_string(),
            badge_style,
        ));
        (end <= width && end > start).then(|| {
            (
                u16::try_from(start).unwrap_or(u16::MAX),
                u16::try_from(end).unwrap_or(u16::MAX),
            )
        })
    } else if !fix_badge.is_empty() {
        spans.push(Span::styled(fix_badge, Style::new().fg(theme.accent)));
        None
    } else {
        None
    };
    let mut line = clip_line(Line::from(spans), width);
    if selected {
        let pad = width.saturating_sub(line.width());
        line.spans.push(Span::raw(" ".repeat(pad)));
        line = line.style(list_selection_style());
    }
    (line, fix_cols)
}

/// What a Diagnostics row opens to, in place and in the details column
/// (ADR-0030 §1.7, §1.8): the full diagnosis, then the fix as an action
/// row (with `with_actions`) or, when nothing runs, what to do instead.
/// Returns the lines, the action rows among them and the row of a manual
/// fix's instruction, the remedy a details column must show whole.
pub(super) fn repair_details(
    check: &Check,
    fail: usize,
    with_actions: bool,
) -> (Vec<Line<'static>>, Vec<(usize, KeyCode)>, Option<usize>) {
    let mut lines = vec![Line::raw(format!("  {}", check.detail))];
    let mut actions = Vec::new();
    let manual = matches!(check.fix, Fix::Manual(_)).then_some(lines.len());
    let note = |text: &str| Line::from(Span::styled(format!("  {text}"), th().muted_style()));
    match &check.fix {
        Fix::None => lines.push(note(match check.sev {
            Sev::Unknown => "This check has not completed; wait or re-check.",
            Sev::Ok if fail > 0 => {
                "No action needed for this check; the failed checks are marked ✕."
            }
            Sev::Ok => "No action needed.",
            Sev::Warn | Sev::Fail => {
                "No automatic repair for this check; use its explanation and Full Diagnostics."
            }
        })),
        Fix::Manual(cmd) => lines.push(Line::from(vec![
            Span::styled("  manual: ", th().muted_style()),
            Span::raw(cmd.clone()),
        ])),
        _ if !with_actions => {}
        Fix::Root(root) => push_page_action(
            &mut lines,
            &mut actions,
            "f",
            root.label(),
            "asks first; may ask for your password",
        ),
        Fix::Goto(goto) => push_page_action(
            &mut lines,
            &mut actions,
            "f",
            goto.route().2,
            "opens the guided flow here",
        ),
        Fix::Action(action) => push_page_action(
            &mut lines,
            &mut actions,
            "f",
            action.label,
            "shows the command and asks first",
        ),
    }
    (lines, actions, manual)
}

/// System library fallbacks scanned after `irlume_common::PACKAGED_ORT_PATHS`
/// when `ORT_DYLIB_PATH` is unset and the daemon is unreachable.
const SYSTEM_ORT_FALLBACK_PATHS: &[&str] =
    &["/usr/lib64/libonnxruntime.so", "/usr/lib/libonnxruntime.so"];

/// Every path the down-mode fallback probe scans for `libonnxruntime.so`:
/// canonical packaged locations from `irlume_common::PACKAGED_ORT_PATHS`
/// followed by system library paths.
impl App {
    /// Actionable privacy-shutter guidance using Lenovo SMBIOS Type 11
    /// classification when available (mechanical slider vs electronic key),
    /// falling back to generic wording otherwise.
    pub(super) fn privacy_shutter_advice(&self) -> String {
        self.probes
            .smbios_shutter
            .and_then(irlume_camera::SmbiosCameraShutter::privacy_refusal_hint)
            .map(str::to_string)
            .unwrap_or_else(|| "turn off the camera privacy switch".to_string())
    }

    /// Format a camera privacy warning line with SMBIOS shutter detail when present.
    pub(super) fn privacy_shutter_detail(&self, base: &str) -> String {
        if let Some(shutter) = self.probes.smbios_shutter {
            if let Some(hint) = shutter.privacy_refusal_hint() {
                return format!("{base} ({}: {hint})", shutter.label());
            }
        }
        base.to_string()
    }
}

pub(super) fn ort_fallback_paths() -> impl Iterator<Item = &'static str> {
    irlume_common::PACKAGED_ORT_PATHS
        .iter()
        .chain(SYSTEM_ORT_FALLBACK_PATHS.iter())
        .copied()
}

/// The Repair row for the ONNX fallback probe (daemon down). Not-found is a
/// Warn, not a Fail: with the daemon down the probe is a guess about an env
/// it cannot see, and the Daemon row above already carries the real failure;
/// a Fail here sent users off to install packages they may already have.
pub(super) fn ort_fallback_check(found: bool) -> Check {
    Check {
        label: "ONNX Runtime".into(),
        sev: if found { Sev::Ok } else { Sev::Warn },
        detail: if found {
            "library found".into()
        } else {
            "not seen by a local probe; the daemon's unit may set its own path".into()
        },
        fix: if found {
            Fix::None
        } else {
            Fix::Manual("start the daemon first; it reports its real ONNX state".into())
        },
    }
}

/// The TFLite mirror of [`ort_fallback_check`], with one extra state: an
/// explicit `IRLUME_TFLITE_LIB` override is the WHOLE candidate list (the
/// resolver refuses to fall through a broken override), so an override
/// pointing at a missing file is an operator error this environment CAN see,
/// and that one is a Fail rather than the not-seen Warn. Existence only, no
/// dlopen: the TUI runs unconfined and a load that succeeds here can still
/// fail under the daemon's AppArmor profile, so "found" is the strongest
/// claim a local probe can honestly make.
pub(super) fn tflite_fallback_check(
    env_override: Option<&str>,
    exists: impl Fn(&std::path::Path) -> bool,
) -> Check {
    let candidates = irlume_vision::tflite::tflite_lib_candidates(env_override, &exists);
    let (sev, detail, fix) = match (env_override, candidates.first()) {
        (Some(_), Some(p)) if exists(p) => (
            Sev::Ok,
            format!("override found at {}", p.display()),
            Fix::None,
        ),
        (Some(_), Some(p)) => (
            Sev::Fail,
            format!(
                "IRLUME_TFLITE_LIB points at {}, which does not exist",
                p.display()
            ),
            Fix::Manual("fix or unset IRLUME_TFLITE_LIB; the resolver refuses to fall through a broken override".into()),
        ),
        (None, Some(p)) => (
            Sev::Ok,
            format!("library found at {}", p.display()),
            Fix::None,
        ),
        _ => (
            Sev::Warn,
            "not seen by a local probe; the daemon's unit may set its own path".into(),
            Fix::Manual(
                "install the irlume package's TFLite runtime (it ships at \
                 /usr/share/irlume/tflite/libtensorflowlite_c.so), or set \
                 IRLUME_TFLITE_LIB in the irlumed unit"
                    .into(),
            ),
        ),
    };
    Check {
        label: "TFLite runtime".into(),
        sev,
        detail,
        fix,
    }
}
