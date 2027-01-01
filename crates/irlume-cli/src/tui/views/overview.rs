// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Overview (`SC_WELCOME`) view.

use crate::tui::*;

/// Shared readiness classification used by both the Simple Mode content frame
/// header (`simple_status_title`) and the Overview hero (`draw_welcome`) so
/// Overview can never show contradictory `Checking` and `Ready` states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum OverviewReadiness {
    Reconnecting,
    CaptureBlocked,
    LiveTransition,
    DaemonAccessDenied,
    DaemonStarting,
    DaemonDown,
    LiveUnavailable,
    FailedChecks,
    NeedsEnroll,
    NeedsLoginWiring,
    CheckingLogin,
    CameraUnconfirmed,
    CheckingObservations,
    Warnings(usize),
    CheckingChecks,
    Ready,
    CheckingSetup,
}

impl App {
    /// How many enrolled scans the LOADED recognizer can match, or `None`
    /// when the daemon predates per-recognizer reporting (then nothing can be
    /// said and the flat total stands). Feeds [`count_badge`]: a profile full
    /// of another recognizer's scans is not healthy enrollment (#288).
    pub(in crate::tui) fn live_scans(&self) -> Option<usize> {
        // One daemon, one loaded recognizer: every summary carries the same
        // live_recognizer, so the first is the answer.
        let live = self
            .profiles
            .iter()
            .find_map(|p| p.live_recognizer.as_deref())?;
        Some(
            self.profiles
                .iter()
                .map(|p| p.scans_by_recognizer.get(live).copied().unwrap_or(0))
                .sum(),
        )
    }

    /// The few outcomes that matter on Overview. Advanced tools remain in the
    /// sidebar instead of turning the summary into a second copy of navigation.
    pub(in crate::tui) fn hub_rows(&self) -> Vec<(&'static str, Option<bool>, usize)> {
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        let diagnostics = if self
            .repair
            .iter()
            .any(|c| matches!(c.sev, Sev::Fail | Sev::Warn))
        {
            Some(false)
        } else if self.repair.iter().any(|c| c.sev == Sev::Unknown)
            || (!self.probes_landed && self.repair.is_empty())
        {
            None
        } else {
            Some(self.daemon_up)
        };
        // None means not observed yet, never "no". Order places the four primary
        // Overview subsystem tiles (Faces, Login & Apps, Password Wallet,
        // Diagnostics) first for the 2x2 interactive tile grid, followed by
        // Recovery and Fingerprint when visible.
        let compatible_scans = self.live_scans();
        let face_ready = self
            .profiles_loaded
            .then_some(scans > 0 && compatible_scans != Some(0));
        let all: [(&'static str, Option<bool>, usize); 6] = [
            ("Faces", face_ready, SC_PROFILES),
            ("Login & Apps", self.login_wired_known(), SC_PAM),
            ("Password Wallet", self.keyring_armed, SC_KEYRING),
            (self.screen_title(SC_REPAIR), diagnostics, SC_REPAIR),
            (
                "Recovery",
                self.recovery
                    .map(|r| r.encrypted && r.recovery_set && r.key_present),
                SC_RECOVERY,
            ),
            (
                "Fingerprint",
                (self.source_usable(Source::FingerprintReader)
                    && self.source_usable(Source::Fingerprint))
                .then_some(self.fp_present && !self.fp.enrolled.is_empty()),
                SC_FINGERPRINT,
            ),
        ];
        all.into_iter()
            .filter(|(_, _, sc)| self.visible.contains(sc))
            .collect()
    }

    /// Shared Simple Mode recovery action label used across the Overview
    /// checklist, Login & Apps body, `F6` focus caption, and Help (`?`).
    pub(in crate::tui) fn simple_recovery_action_label(&self) -> &'static str {
        if self.simple_recovery_needs_restore() {
            "Restore template key"
        } else if self.recovery.is_some_and(|r| r.recovery_set) {
            "Change passphrase"
        } else {
            "Set passphrase"
        }
    }

    /// Shared Simple Mode wallet action label used across Login & Apps, `F6`,
    /// and Help (`?`).
    pub(in crate::tui) fn simple_wallet_action_label(&self) -> &'static str {
        if self.keyring_armed == Some(true) {
            "Manage Wallet"
        } else {
            "Connect Wallet"
        }
    }

    /// Action key table for Overview (`SC_WELCOME`), shared by footer, `F6`,
    /// and Help (`?`). Omits camera-only shortcuts (`e`, `i`) when no RGB
    /// camera is available, and aligns Simple Mode recovery labels with the
    /// checklist row.
    pub(in crate::tui) fn welcome_screen_actions(&self) -> &'static [(&'static str, &'static str)] {
        let primary = self.overview_primary().0;
        let has_cam = self.face_method_active();
        let checklist = self.simple_checklist_active();
        // 0 = hidden, 1 = Set passphrase, 2 = Change passphrase, 3 = Restore template key
        let rec_kind = if !self.simple_checklist_recovery_visible() {
            0u8
        } else if self.simple_recovery_needs_restore() {
            3u8
        } else if self.recovery.is_some_and(|r| r.recovery_set) {
            2u8
        } else {
            1u8
        };
        match (primary, has_cam, checklist, rec_kind) {
            ("9", _, _, _) => &[
                ("9", "Open Fingerprint"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", true, true, 3) => &[
                ("d", "Open Diagnostics"),
                ("e", "Enroll Face"),
                ("w", "Connect Login…"),
                ("c", "Restore template key…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", true, true, 2) => &[
                ("d", "Open Diagnostics"),
                ("e", "Enroll Face"),
                ("w", "Connect Login…"),
                ("c", "Change passphrase…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", true, true, 1) => &[
                ("d", "Open Diagnostics"),
                ("e", "Enroll Face"),
                ("w", "Connect Login…"),
                ("c", "Set passphrase…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", true, true, _) => &[
                ("d", "Open Diagnostics"),
                ("e", "Enroll Face"),
                ("w", "Connect Login…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", true, false, _) => &[
                ("d", "Open Diagnostics"),
                ("e", "Enroll Face"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", false, true, 3) => &[
                ("d", "Open Diagnostics"),
                ("r", "Refresh Status"),
                ("w", "Connect Login…"),
                ("c", "Restore template key…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", false, true, 2) => &[
                ("d", "Open Diagnostics"),
                ("r", "Refresh Status"),
                ("w", "Connect Login…"),
                ("c", "Change passphrase…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", false, true, 1) => &[
                ("d", "Open Diagnostics"),
                ("r", "Refresh Status"),
                ("w", "Connect Login…"),
                ("c", "Set passphrase…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", false, true, _) => &[
                ("d", "Open Diagnostics"),
                ("r", "Refresh Status"),
                ("w", "Connect Login…"),
                ("x", "Dismiss Checklist"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("d", false, false, _) => &[
                ("d", "Open Diagnostics"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("e", _, _, _) => &[
                ("e", "Enroll Face"),
                ("i", "Test Recognition (RGB)"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", true, true, 3) => &[
                ("w", "Connect Login…"),
                ("c", "Restore template key…"),
                ("x", "Dismiss Checklist"),
                ("i", "Test Recognition (RGB)"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", true, true, 2) => &[
                ("w", "Connect Login…"),
                ("c", "Change passphrase…"),
                ("x", "Dismiss Checklist"),
                ("i", "Test Recognition (RGB)"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", true, true, 1) => &[
                ("w", "Connect Login…"),
                ("c", "Set passphrase…"),
                ("x", "Dismiss Checklist"),
                ("i", "Test Recognition (RGB)"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", true, true, _) => &[
                ("w", "Connect Login…"),
                ("x", "Dismiss Checklist"),
                ("i", "Test Recognition (RGB)"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", true, false, _) => &[
                ("w", "Connect Login…"),
                ("i", "Test Recognition (RGB)"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", false, true, 3) => &[
                ("w", "Connect Login…"),
                ("c", "Restore template key…"),
                ("x", "Dismiss Checklist"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", false, true, 2) => &[
                ("w", "Connect Login…"),
                ("c", "Change passphrase…"),
                ("x", "Dismiss Checklist"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", false, true, 1) => &[
                ("w", "Connect Login…"),
                ("c", "Set passphrase…"),
                ("x", "Dismiss Checklist"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", false, true, _) => &[
                ("w", "Connect Login…"),
                ("x", "Dismiss Checklist"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("w", false, false, _) => &[
                ("w", "Connect Login…"),
                ("r", "Refresh Status"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            ("i", _, _, _) => &[
                ("i", "Test Recognition (RGB)"),
                ("e", "Enroll Face"),
                ("u", "Update…"),
                ("r", "Refresh Status"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
            _ => &[
                ("r", "Refresh Status"),
                ("d", "Open Diagnostics"),
                ("u", "Update…"),
                ("enter", "Open Selected Section"),
                ("U", "Uninstall…"),
            ],
        }
    }

    pub(in crate::tui) fn overview_primary(&self) -> (&'static str, &'static str) {
        let has_failure = !self.daemon_up || self.repair.iter().any(|c| c.sev == Sev::Fail);
        if self.is_first_run() && !has_failure {
            return ("e", "Enroll Face");
        }
        if has_failure {
            return ("d", "Open Diagnostics");
        }
        if self.overview_fingerprint_only() {
            let fp_enrolled = self
                .source_usable(Source::Fingerprint)
                .then_some(!self.fp.enrolled.is_empty());
            return if fp_enrolled == Some(false) {
                if self.visible.contains(&SC_FINGERPRINT) {
                    ("9", "Open Fingerprint")
                } else {
                    ("r", "Refresh Status")
                }
            } else if fp_enrolled == Some(true)
                && self.login_wired_known() == Some(false)
                && !self.pam_writes_disabled_nixos()
            {
                ("w", "Connect Login")
            } else if self.repair.iter().any(|c| c.sev == Sev::Warn) {
                ("d", "Open Diagnostics")
            } else {
                ("r", "Refresh Status")
            };
        }
        if self.face_method_active() && self.enrolled_known() == Some(false) {
            ("e", "Enroll Face")
        } else if self.enrolled_known() == Some(true)
            && self.login_wired_known() == Some(false)
            && !self.pam_writes_disabled_nixos()
        {
            ("w", "Connect Login")
        } else if self.repair.iter().any(|c| c.sev == Sev::Warn) {
            ("d", "Open Diagnostics")
        } else if self.enrolled_known().is_none() {
            ("r", "Refresh Status")
        } else if self.face_method_active() {
            ("i", "Test Recognition (RGB)")
        } else {
            ("r", "Refresh Status")
        }
    }

    /// Concrete factual summary for an Overview status row (ADR-0030 §1.6:
    /// facts instead of bare "yes"/"no").
    pub(in crate::tui) fn overview_row_badge(
        &self,
        screen: usize,
        ok: Option<bool>,
        scans: usize,
    ) -> Span<'static> {
        match screen {
            SC_PROFILES => count_badge(
                self.profiles_loaded,
                self.profiles.len(),
                scans,
                self.live_scans(),
            ),
            SC_PAM => match ok {
                Some(true) => {
                    let wired: Vec<&str> = self
                        .pam_cache
                        .rows
                        .iter()
                        .filter(|(_, present, is_wired)| *present && *is_wired)
                        .map(|(label, _, _)| match label.as_str() {
                            "polkit (apps)" => "polkit",
                            other => other,
                        })
                        .collect();
                    let text = if wired.is_empty() {
                        "● wired".to_string()
                    } else {
                        format!("● wired: {}", wired.join(", "))
                    };
                    Span::styled(text, Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ not connected", th().muted_style()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_KEYRING => match ok {
                Some(true) if self.keyring_kind.is_none() => {
                    Span::styled("⚠ armed (kind unknown)", Style::new().fg(th().warn))
                }
                Some(true) => {
                    let text = match self.keyring_policy.as_deref().and_then(seal_tier_label) {
                        Some(tier) => format!("● armed · {tier}"),
                        None => "● armed".to_string(),
                    };
                    Span::styled(text, Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ not armed", th().muted_style()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_RECOVERY => match self.recovery {
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
                Some(r) if r.encrypted && !r.key_present => {
                    let text = if r.recovery_set {
                        "✕ key missing · passphrase set"
                    } else {
                        "✕ key missing · passphrase not set"
                    };
                    Span::styled(text, Style::new().fg(th().err))
                }
                Some(r) if r.recovery_set && r.encrypted => {
                    Span::styled("● passphrase set", Style::new().fg(th().ok))
                }
                Some(r) if r.recovery_set => {
                    let text = if r.key_present {
                        "⚠ passphrase set · not encrypted"
                    } else {
                        "⚠ passphrase set · unencrypted, no key"
                    };
                    Span::styled(text, Style::new().fg(th().warn))
                }
                Some(_) => Span::styled("○ not set", th().muted_style()),
            },
            SC_FINGERPRINT => match ok {
                Some(true) => {
                    let count = self.fp.enrolled.len();
                    let noun = if count == 1 { "finger" } else { "fingers" };
                    Span::styled(format!("● {count} {noun}"), Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ none enrolled", th().muted_style()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_REPAIR => {
                if !self.daemon_up {
                    use crate::commands::DaemonReach as R;
                    use irlume_common::live::LiveStage;
                    let live_stage = self
                        .live
                        .as_ref()
                        .filter(|_| self.source_usable(Source::Live))
                        .map(|live| live.stage);
                    return match (live_stage, self.daemon_reach) {
                        (Some(LiveStage::Starting), _) | (None, R::Starting) => {
                            Span::styled("◐ daemon starting", Style::new().fg(th().warn))
                        }
                        (Some(LiveStage::Stopping), _) => {
                            Span::styled("⚠ daemon stopping", Style::new().fg(th().warn))
                        }
                        (Some(LiveStage::Unknown), _) => {
                            Span::styled("◐ daemon state unknown", Style::new().fg(th().warn))
                        }
                        (None, R::AccessDenied) => {
                            Span::styled("✕ daemon access denied", Style::new().fg(th().err))
                        }
                        _ => Span::styled("✕ daemon stopped", Style::new().fg(th().err)),
                    };
                }
                let ok_n = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
                let warn_n = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
                let fail_n = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
                let unk_n = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();
                if fail_n > 0 {
                    let text = if warn_n > 0 {
                        format!("✕ {fail_n} failed, {warn_n} advisory")
                    } else {
                        format!("✕ {fail_n} failed")
                    };
                    Span::styled(text, Style::new().fg(th().err))
                } else if warn_n > 0 {
                    let text = if ok_n > 0 {
                        format!("⚠ {ok_n} ok, {warn_n} advisory")
                    } else {
                        format!("⚠ {warn_n} advisory")
                    };
                    Span::styled(text, Style::new().fg(th().warn))
                } else if unk_n > 0 || (!self.probes_landed && self.repair.is_empty()) {
                    Span::styled("◐ unknown", Style::new().fg(th().warn))
                } else if ok_n > 0 {
                    Span::styled(format!("● {ok_n} ok"), Style::new().fg(th().ok))
                } else {
                    Span::styled("● all ok", Style::new().fg(th().ok))
                }
            }
            _ => onoff_opt(ok),
        }
    }

    /// Whether the Overview leads with the attempt record: only where face
    /// authentication can happen at all (the same camera notion as the
    /// navigation), since the record is a face record (ADR-0030 §3).
    pub(in crate::tui) fn shows_attempts(&self) -> bool {
        self.caps.rgb || self.reported_caps.rgb
    }

    /// Unix seconds now, for the "when" of the attempt line and of the
    /// Faces recognition-test line.
    pub(in crate::tui) fn wall_now(&self) -> u64 {
        self.wall_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        })
    }

    /// The local zone's offset from UTC at `at` (unix seconds), for the
    /// attempt line's dates, the Faces capture dates and the recognition-test
    /// line. A pinned wall clock pins the zone too, so tests read the same
    /// dates in every time zone.
    pub(in crate::tui) fn utc_offset(&self, at: u64) -> i64 {
        if self.wall_override.is_some() {
            0
        } else {
            local_utc_offset(at).unwrap_or(0)
        }
    }

    /// The Overview's attempt block (ADR-0030 §2) for a pane `width` cells
    /// wide, the camera on a `spare_row` of its own when it needs one;
    /// `None` on a machine without face authentication.
    pub(in crate::tui) fn attempt_lines(
        &self,
        width: usize,
        spare_row: bool,
    ) -> Option<Vec<String>> {
        if !self.shows_attempts() {
            return None;
        }
        // Only a listing that is still current places a camera; the
        // Overview never asks for one (ADR-0030 §6: it opens devices).
        let listed = self
            .source_usable(Source::Cameras)
            .then_some(self.pairs.as_slice());
        Some(attempts::block(
            self.attempts.as_ref(),
            self.freshness
                .observation(Source::Attempts)
                .last_request_failed(),
            &self.user,
            self.wall_now(),
            &|at| self.utc_offset(at),
            listed,
            width,
            spare_row,
        ))
    }

    /// True when face authentication is the active/applicable biometric method
    /// (camera available AND the user has not selected fingerprint-only mode).
    pub(in crate::tui) fn face_method_active(&self) -> bool {
        self.caps.rgb && self.fp.method != "fingerprint"
    }

    /// True when face authentication is not applicable on this host (either no
    /// face camera or `method = fingerprint`) and fingerprint is the active
    /// biometric path (`R2-PARITY-031`).
    pub(in crate::tui) fn overview_fingerprint_only(&self) -> bool {
        self.fp.method == "fingerprint"
            || (!self.caps.rgb && (self.fp_present || self.fp.available))
    }

    /// Compute the unified readiness verdict shared between the Simple Mode
    /// header and the Overview hero card.
    pub(in crate::tui) fn overview_readiness(&self) -> OverviewReadiness {
        let fails = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warns = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let unknowns = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();
        let face_applicable = self.caps.rgb && self.fp.method != "fingerprint";
        let fp_only = self.overview_fingerprint_only();
        let any_unusable = if fp_only {
            !self.source_usable(Source::Health)
                || !self.source_usable(Source::Machine)
                || !self.source_usable(Source::Fingerprint)
                || !self.source_usable(Source::FingerprintReader)
        } else {
            self.page_sources()
                .iter()
                .any(|source| !self.source_usable(*source))
        };
        let live_usable = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live));
        let live_transition = live_usable.is_some_and(|live| {
            live.stage != irlume_common::live::LiveStage::Ready || !live.tracking_available
        });
        let live_ready = live_usable.is_some_and(|live| {
            live.stage == irlume_common::live::LiveStage::Ready && live.tracking_available
        });

        if self.daemon_reconnecting() {
            OverviewReadiness::Reconnecting
        } else if self.capture_blocked() {
            OverviewReadiness::CaptureBlocked
        } else if live_transition {
            OverviewReadiness::LiveTransition
        } else if !self.daemon_up {
            match self.daemon_reach {
                crate::commands::DaemonReach::AccessDenied => OverviewReadiness::DaemonAccessDenied,
                crate::commands::DaemonReach::Starting => OverviewReadiness::DaemonStarting,
                crate::commands::DaemonReach::Down | crate::commands::DaemonReach::Running => {
                    OverviewReadiness::DaemonDown
                }
            }
        } else if !live_ready {
            OverviewReadiness::LiveUnavailable
        } else if fails > 0 {
            OverviewReadiness::FailedChecks
        } else if fp_only {
            let fp_enrolled = self
                .source_usable(Source::Fingerprint)
                .then_some(!self.fp.enrolled.is_empty());
            if fp_enrolled == Some(false) {
                OverviewReadiness::NeedsEnroll
            } else if fp_enrolled == Some(true) && self.login_wired_known() == Some(false) {
                OverviewReadiness::NeedsLoginWiring
            } else if fp_enrolled == Some(true) && self.login_wired_known().is_none() {
                OverviewReadiness::CheckingLogin
            } else if !self.source_usable(Source::Machine) {
                OverviewReadiness::CheckingObservations
            } else if warns > 0 {
                OverviewReadiness::Warnings(warns)
            } else if fp_enrolled != Some(true) {
                OverviewReadiness::CheckingSetup
            } else if !self.probes_landed || unknowns > 0 || any_unusable {
                OverviewReadiness::CheckingChecks
            } else {
                OverviewReadiness::Ready
            }
        } else if face_applicable && self.enrolled_known() == Some(false) {
            OverviewReadiness::NeedsEnroll
        } else if self.enrolled_known() == Some(true) && self.live_scans() == Some(0) {
            OverviewReadiness::Warnings(warns.max(1))
        } else if self.enrolled_known() == Some(true) && self.login_wired_known() == Some(false) {
            OverviewReadiness::NeedsLoginWiring
        } else if self.enrolled_known() == Some(true) && self.login_wired_known().is_none() {
            OverviewReadiness::CheckingLogin
        } else if self.enrolled_known() == Some(true) && self.face_camera_presence() != Some(true) {
            OverviewReadiness::CameraUnconfirmed
        } else if !self.source_usable(Source::Machine) {
            OverviewReadiness::CheckingObservations
        } else if warns > 0 {
            OverviewReadiness::Warnings(warns)
        } else if self.enrolled_known() != Some(true) {
            OverviewReadiness::CheckingSetup
        } else if !self.probes_landed || unknowns > 0 || any_unusable {
            OverviewReadiness::CheckingChecks
        } else {
            OverviewReadiness::Ready
        }
    }

    pub(in crate::tui) fn draw_welcome(&self, f: &mut Frame, area: Rect) {
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        let fails = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warns = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let fp_only = self.overview_fingerprint_only();
        let (headline, detail, hero_tone, hero_badge_text) = match self.overview_readiness() {
            OverviewReadiness::Reconnecting => (
                "Reconnecting to irlumed",
                "Waiting for the background service to answer.",
                widgets::CardTone::Neutral,
                "Checking",
            ),
            OverviewReadiness::CaptureBlocked => (
                "Camera capture blocked",
                crate::CAPTURE_BLOCKED,
                widgets::CardTone::Err,
                "Action Needed",
            ),
            OverviewReadiness::LiveTransition => (
                "Checking daemon readiness",
                "The daemon responded; its work state is changing or unavailable. F4 shows the current observation.",
                widgets::CardTone::Neutral,
                "Checking",
            ),
            OverviewReadiness::DaemonAccessDenied => (
                "Daemon socket access denied",
                "This user cannot connect to irlumed (EACCES). Open Diagnostics to check permissions or SELinux.",
                widgets::CardTone::Err,
                "Action Needed",
            ),
            OverviewReadiness::DaemonStarting => (
                "Daemon is starting",
                "irlumed is loading models; wait a few seconds and refresh.",
                widgets::CardTone::Neutral,
                "Starting",
            ),
            OverviewReadiness::DaemonDown => (
                "Irlume needs attention",
                "The background service is not responding.",
                widgets::CardTone::Err,
                "Action Needed",
            ),
            OverviewReadiness::LiveUnavailable => (
                "Checking daemon readiness",
                "Current daemon work state is unavailable or changing; F4 shows the latest observation.",
                widgets::CardTone::Neutral,
                "Checking",
            ),
            OverviewReadiness::FailedChecks => (
                "Irlume needs attention",
                "Diagnostics explains what failed and how to repair it.",
                widgets::CardTone::Err,
                "Action Needed",
            ),
            OverviewReadiness::NeedsEnroll => (
                if fp_only {
                    "Set up fingerprint unlock"
                } else {
                    "Set up face unlock"
                },
                if fp_only {
                    "Enroll a finger on the Fingerprint page; your password always remains available."
                } else {
                    "Your password remains available during and after setup."
                },
                widgets::CardTone::Accent,
                "Setup Needed",
            ),
            OverviewReadiness::NeedsLoginWiring => (
                "Finish login setup",
                if fp_only {
                    "Your fingerprint is enrolled; connect it to login and the lock screen."
                } else {
                    "Your face is enrolled; connect it to login and the lock screen."
                },
                widgets::CardTone::Warn,
                "Setup Needed",
            ),
            OverviewReadiness::CheckingLogin => (
                "Checking login integration",
                if fp_only {
                    "Your fingerprint is enrolled; login wiring has not been observed yet."
                } else {
                    "Your face is enrolled; login wiring has not been observed yet."
                },
                widgets::CardTone::Neutral,
                "Checking",
            ),
            OverviewReadiness::CameraUnconfirmed => (
                "Camera availability unconfirmed",
                "The saved enrollment remains; current face-camera availability is not established.",
                widgets::CardTone::Warn,
                "Setup Needed",
            ),
            OverviewReadiness::CheckingObservations => (
                "Checking setup observations",
                "Current diagnostics are unavailable; previous checks are not a readiness result.",
                widgets::CardTone::Neutral,
                "Checking",
            ),
            OverviewReadiness::Warnings(_) => (
                "Setup has advisories",
                "Diagnostics has an advisory worth reviewing.",
                widgets::CardTone::Warn,
                "Setup Needed",
            ),
            OverviewReadiness::CheckingChecks => (
                "Checking setup observations",
                "Some diagnostic checks have not completed yet; Diagnostics shows what is pending.",
                widgets::CardTone::Neutral,
                "Checking",
            ),
            OverviewReadiness::Ready => (
                if fp_only {
                    "Fingerprint unlock is ready"
                } else {
                    "Face unlock is ready"
                },
                if fp_only {
                    "Fingerprint unlock active; your password always remains available."
                } else {
                    "Face unlock active; your password always remains available."
                },
                widgets::CardTone::Ok,
                "Ready",
            ),
            OverviewReadiness::CheckingSetup => (
                "Checking your setup",
                "Status fills in as the local service responds.",
                widgets::CardTone::Neutral,
                "Checking",
            ),
        };
        // ADR-0030 §2: the Overview leads with the account's last face
        // attempt across the full pane width, and the one recommended step
        // stays on screen under it. On wide viewports (`>= 90` content cols,
        // i.e. `>= 118` terminal cols with sidebar) the area below the attempt
        // banner splits into Status/CTA on the left and a scrollable System
        // Summary & Recent Sign-ins Inspector on the right.
        let full_width = usize::from(area.width);
        let rows = self.hub_rows();
        let show_checklist = self.simple_checklist_active() && area.height >= 16;
        let checklist_rows = if show_checklist { 4 } else { 0 };
        let needed = |block: &Option<Vec<(String, bool)>>| {
            block.as_ref().map_or(0, |block| block.len() + 1) + rows.len() + checklist_rows + 8
        };
        // The camera takes a row of its own only when the pane has one to
        // spare at full spacing.
        let mut block = self
            .attempt_lines(full_width, false)
            .map(|raw| attempts::fit_banner_lines(raw, full_width));
        if needed(&block) < usize::from(area.height) {
            let expanded = self
                .attempt_lines(full_width, true)
                .map(|raw| attempts::fit_banner_lines(raw, full_width));
            if needed(&expanded) <= usize::from(area.height) {
                block = expanded;
            }
        }
        let needed = needed(&block);
        let mut excess = needed.saturating_sub(usize::from(area.height));
        let mut keep = || {
            if excess == 0 {
                return true;
            }
            excess -= 1;
            false
        };
        let gap_after_block = block.is_some() && keep();
        let gap_before_status = keep();
        let gap_before_action = keep();
        let method_label = keep();
        let overlay_open = self.any_overlay_open();

        // Render the full-width attempt banner at the top when present, then
        // split the remaining body on wide viewports so the attempt banner
        // keeps full width while wide dashboards eliminate the right void.
        let body_area = if let Some(block) = block {
            let banner_lines: Vec<Line<'static>> = block
                .into_iter()
                .map(|(text, is_primary)| {
                    let style = if is_primary {
                        Style::new()
                    } else {
                        th().muted_style()
                    };
                    clip_line(Line::from(Span::styled(text, style)), full_width)
                })
                .collect();
            let banner_h = u16::try_from(banner_lines.len())
                .unwrap_or(0)
                .min(area.height);
            if banner_h > 0 {
                f.render_widget(
                    Paragraph::new(banner_lines),
                    Rect::new(area.x, area.y, area.width, banner_h),
                );
            }
            let skip = banner_h
                .saturating_add(u16::from(gap_after_block))
                .min(area.height);
            Rect::new(
                area.x,
                area.y.saturating_add(skip),
                area.width,
                area.height.saturating_sub(skip),
            )
        } else {
            area
        };

        let (left_area, inspector_area) =
            self.wide_split_layout(body_area, 94, Self::DETAILS_COLUMN_WIDTH);
        let area = Self::split_left_with_gutter(left_area, inspector_area.is_some());
        let width = usize::from(area.width);
        if let Some(right_area) = inspector_area {
            let spec = self.overview_inspector_spec(scans, fails, warns);
            self.draw_inspector_pane(f, right_area, spec);
        }

        // Recommended method color: never style unknown or unconfirmed hardware
        // green (`th().ok`); pair unknown/unconfirmed states with a `◐` glyph.
        let theme = th();
        let rec_text = self.recommended();
        let rec_unknown = rec_text.starts_with("Hardware availability unknown")
            || rec_text.contains("availability unconfirmed");
        let rec_line = if rec_unknown {
            Line::from(Span::styled(
                format!("◐ {rec_text}"),
                Style::new().fg(theme.warn),
            ))
        } else {
            Line::from(Span::styled(
                rec_text.to_string(),
                Style::new().fg(theme.ok),
            ))
        };

        let color = match hero_tone {
            widgets::CardTone::Neutral => {
                if headline.contains("login integration") || headline.contains("your setup") {
                    theme.accent
                } else {
                    theme.warn
                }
            }
            _ => hero_tone.color(theme),
        };

        let (primary_key, primary_label) = self.overview_primary();
        let mut hero_buttons = vec![widgets::ActionButton::primary(primary_key, primary_label)];
        if self.face_method_active()
            && (primary_key == "i" || (primary_key == "d" && self.enrolled_known() == Some(false)))
        {
            hero_buttons.push(widgets::ActionButton::secondary("e", "Enroll Face"));
        } else if primary_key == "w" && self.face_method_active() {
            hero_buttons.push(widgets::ActionButton::secondary(
                "i",
                "Test Recognition (RGB)",
            ));
        } else if primary_key != "r" {
            hero_buttons.push(widgets::ActionButton::secondary("r", "Refresh Status"));
        }

        // Choose between the full elevated Hero Card + 2x2 Interactive
        // Subsystem Tile Grid on roomy viewports and a sleek single-column
        // compact layout on tight/short terminals (`80x24`, `64x18`).
        let tile_pairs = rows.len().div_ceil(2);
        let tile_grid_h = (tile_pairs as u16).saturating_mul(4);
        let checklist_h = if show_checklist { 4u16 } else { 0u16 };
        let hero_card_h = 6u16;
        let use_tile_grid = area.width >= 68
            && area.height
                >= hero_card_h
                    .saturating_add(checklist_h)
                    .saturating_add(tile_grid_h)
                    .saturating_add(1);

        if use_tile_grid {
            let mut cur_y = area.y;
            let hero_rect = Rect::new(area.x, cur_y, area.width, hero_card_h.min(area.height));
            let hero_blk = widgets::status_card_block(None, hero_tone, false, false)
                .padding(ratatui::widgets::Padding::horizontal(1));
            let hero_inner = hero_blk.inner(hero_rect);
            f.render_widget(hero_blk, hero_rect);
            if hero_inner.height >= 1 && hero_inner.width > 0 {
                let badge = widgets::status_badge_span(hero_tone, hero_badge_text);
                let title_line = clip_line(
                    Line::from(vec![
                        badge,
                        Span::raw("  "),
                        Span::styled(
                            headline,
                            Style::new().fg(color).add_modifier(Modifier::BOLD),
                        ),
                    ]),
                    usize::from(hero_inner.width),
                );
                f.render_widget(
                    Paragraph::new(title_line),
                    Rect::new(hero_inner.x, hero_inner.y, hero_inner.width, 1),
                );
            }
            if hero_inner.height >= 2 && hero_inner.width > 0 {
                let detail_line = clip_line(
                    Line::from(Span::styled(detail, theme.muted_style())),
                    usize::from(hero_inner.width),
                );
                f.render_widget(
                    Paragraph::new(detail_line),
                    Rect::new(
                        hero_inner.x,
                        hero_inner.y.saturating_add(1),
                        hero_inner.width,
                        1,
                    ),
                );
            }
            if hero_inner.height >= 3 && hero_inner.width > 0 {
                let rec_clipped = clip_line(rec_line, usize::from(hero_inner.width));
                f.render_widget(
                    Paragraph::new(rec_clipped),
                    Rect::new(
                        hero_inner.x,
                        hero_inner.y.saturating_add(2),
                        hero_inner.width,
                        1,
                    ),
                );
            }
            if hero_inner.height >= 4 && hero_inner.width > 0 {
                self.draw_action_bar_on_card(
                    f,
                    Rect::new(
                        hero_inner.x,
                        hero_inner.y.saturating_add(3),
                        hero_inner.width,
                        1,
                    ),
                    &hero_buttons,
                    0,
                    false,
                );
            }
            cur_y = cur_y.saturating_add(hero_rect.height);

            if show_checklist && cur_y.saturating_add(4) <= area.bottom() {
                let cl_rect = Rect::new(area.x, cur_y, area.width, 4);
                self.draw_overview_checklist(f, cl_rect, overlay_open);
                cur_y = cur_y.saturating_add(4);
            }
            if cur_y < area.bottom() {
                cur_y = cur_y.saturating_add(1);
            }

            let grid_avail_h = area.bottom().saturating_sub(cur_y);
            let grid_rect = Rect::new(area.x, cur_y, area.width, grid_avail_h);
            self.draw_overview_tile_grid(f, grid_rect, &rows, scans, overlay_open);
            return;
        }

        // Compact / narrow fallback (single-column stack; preserves every
        // hub row, checklist, recommended method, and tactile ActionBar CTA).
        let mut lines = Vec::new();
        lines.push(Line::from(vec![
            Span::raw("  "),
            widgets::status_badge_span(hero_tone, hero_badge_text),
            Span::raw("  "),
            Span::styled(
                headline,
                Style::new().fg(color).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!("  {detail}"),
            theme.muted_style(),
        )));
        if show_checklist {
            let focused_key = self.focused_action().map(|(key, _)| key);
            let hdr_y = area.y.saturating_add(lines.len() as u16);
            let hdr_prefix = Span::styled(
                "  Setup checklist  ",
                Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
            );
            let dismiss_lbl = "[x] Dismiss";
            let dismiss_x = area.x.saturating_add(hdr_prefix.width() as u16);
            let dismiss_w = (dismiss_lbl.len() as u16).min(area.right().saturating_sub(dismiss_x));
            let dismiss_rect = Rect::new(dismiss_x, hdr_y, dismiss_w, 1);
            let dismiss_style = if focused_key == Some("x") {
                selected_style()
            } else if !overlay_open && !dismiss_rect.is_empty() && self.is_hovered(dismiss_rect) {
                hover_style()
            } else {
                theme.muted_style()
            };
            if hdr_y < area.bottom() && !dismiss_rect.is_empty() {
                self.hit(dismiss_rect, Click::Key(KeyCode::Char('x')));
            }
            lines.push(Line::from(vec![
                hdr_prefix,
                Span::styled(dismiss_lbl, dismiss_style),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  ● ", Style::new().fg(theme.ok)),
                Span::raw("1. Face enrolled"),
            ]));
            let wire_y = area.y.saturating_add(lines.len() as u16);
            let wire_prefix = Span::raw("  ○ 2. Connect login & lock  ");
            let wire_btn = "[w] Connect Login";
            let wire_x = area.x.saturating_add(wire_prefix.width() as u16);
            let wire_w = (wire_btn.len() as u16).min(area.right().saturating_sub(wire_x));
            let wire_rect = Rect::new(wire_x, wire_y, wire_w, 1);
            let wire_style = if focused_key == Some("w") {
                selected_style()
            } else if !overlay_open && !wire_rect.is_empty() && self.is_hovered(wire_rect) {
                button_hover_style()
            } else {
                Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
            };
            if wire_y < area.bottom() && !wire_rect.is_empty() {
                self.hit(wire_rect, Click::Key(KeyCode::Char('w')));
            }
            lines.push(Line::from(vec![
                wire_prefix,
                Span::styled(wire_btn, wire_style),
            ]));
            let rec_done = !self.simple_checklist_recovery_visible();
            let rec_y = area.y.saturating_add(lines.len() as u16);
            if rec_done {
                lines.push(Line::from(vec![
                    Span::styled("  ● ", Style::new().fg(theme.ok)),
                    Span::raw("3. Recovery backup set"),
                ]));
            } else {
                let rec_btn = format!("[c] {}", self.simple_recovery_action_label());
                let rec_prefix = if self.simple_recovery_needs_restore() {
                    Span::raw("  ✕ 3. Template key missing  ")
                } else {
                    Span::raw("  ○ 3. Recovery backup (optional)  ")
                };
                let rec_x = area.x.saturating_add(rec_prefix.width() as u16);
                let rec_w = (rec_btn.len() as u16).min(area.right().saturating_sub(rec_x));
                let rec_rect = Rect::new(rec_x, rec_y, rec_w, 1);
                let rec_style = if focused_key == Some("c") {
                    selected_style()
                } else if !overlay_open && !rec_rect.is_empty() && self.is_hovered(rec_rect) {
                    button_hover_style()
                } else {
                    Style::new().fg(theme.accent)
                };
                if rec_y < area.bottom() && !rec_rect.is_empty() {
                    self.hit(rec_rect, Click::Key(KeyCode::Char('c')));
                }
                lines.push(Line::from(vec![
                    rec_prefix,
                    Span::styled(rec_btn, rec_style),
                ]));
            }
        }
        if gap_before_status {
            lines.push(Line::raw(""));
        }

        // Reserve bottom rows for the pinned CTA dock whenever the Overview
        // pane would otherwise clip the primary action (e.g. 80x24 with
        // expanded Session activity).
        let cta_tail_rows = usize::from(gap_before_action) + usize::from(method_label) + 2;
        let total_if_all = lines.len() + 1 + rows.len() + cta_tail_rows;
        let avail_h = usize::from(area.height);
        let (show_rec_value, visible_hub_count) = if total_if_all <= avail_h {
            (true, rows.len())
        } else {
            let pinned_cta = if avail_h >= 7 { 2 } else { 1 };
            let room_for_hub = avail_h.saturating_sub(lines.len() + 1 + pinned_cta);
            (pinned_cta == 2, room_for_hub.min(rows.len()))
        };
        let hub_total = rows.len();
        let hub_start = if visible_hub_count == 0 || hub_total <= visible_hub_count {
            0
        } else {
            let sel = self.hub_sel.min(hub_total.saturating_sub(1));
            let ideal = sel.saturating_sub(visible_hub_count.saturating_sub(1));
            ideal.min(hub_total.saturating_sub(visible_hub_count))
        };
        let hub_scrolled = visible_hub_count < hub_total;
        let status_hdr = if hub_scrolled && visible_hub_count > 0 {
            format!(
                "Status  (↑↓ select · {}/{} · Enter open)",
                self.hub_sel.min(hub_total.saturating_sub(1)) + 1,
                hub_total
            )
        } else {
            "Status  (↑↓ select · Enter open)".to_string()
        };
        if lines.len() + usize::from(show_rec_value) + 1 < avail_h {
            lines.push(section(&status_hdr));
        }
        for (i, (label, ok, screen)) in rows
            .into_iter()
            .enumerate()
            .skip(hub_start)
            .take(visible_hub_count)
        {
            let selected = i == self.hub_sel;
            let y = area.y.saturating_add(lines.len() as u16);
            let row_rect = Rect::new(area.x, y, area.width, 1);
            let hovered = !overlay_open
                && y < area.y.saturating_add(area.height)
                && self.is_hovered(row_rect);
            let mut style = Style::new();
            if selected {
                style = style.fg(theme.accent).add_modifier(Modifier::BOLD);
            } else if hovered {
                style = hover_style();
            }
            let badge = self.overview_row_badge(screen, ok, scans);
            let marker = if selected { '▸' } else { ' ' };
            if y < area.y.saturating_add(area.height) {
                self.hit(row_rect, Click::Hub(i));
            }
            lines.push(Line::from(vec![
                Span::styled(format!("  {marker} {label:<20}"), style),
                badge,
            ]));
        }
        if gap_before_action && !hub_scrolled {
            lines.push(Line::raw(""));
        }
        if method_label && !hub_scrolled {
            lines.push(Line::from(Span::styled(
                "  Recommended method",
                theme.muted_style(),
            )));
        }
        if show_rec_value {
            let mut rec_indented = vec![Span::raw("  ")];
            rec_indented.extend(rec_line.spans);
            lines.push(Line::from(rec_indented));
        }
        // Guarantee the primary CTA fits inside `area` even on short panes.
        if avail_h > 0 && lines.len() >= avail_h {
            lines.truncate(avail_h.saturating_sub(1));
        }
        let action_y = area.y.saturating_add(lines.len() as u16);
        let lines: Vec<Line> = lines
            .into_iter()
            .map(|line| clip_line(line, width))
            .collect();
        let text_h = u16::try_from(lines.len()).unwrap_or(0).min(area.height);
        if text_h > 0 {
            f.render_widget(
                Paragraph::new(lines),
                Rect::new(area.x, area.y, area.width, text_h),
            );
        }
        if action_y < area.bottom() {
            self.draw_action_bar(
                f,
                Rect::new(area.x, action_y, area.width, 1),
                &hero_buttons,
                2,
                false,
            );
        }
    }

    fn draw_overview_checklist(&self, f: &mut Frame, area: Rect, overlay_open: bool) {
        let theme = th();
        let focused_key = self.focused_action().map(|(key, _)| key);
        let mut lines: Vec<Line<'static>> = Vec::with_capacity(4);
        let hdr_y = area.y;
        let hdr_prefix = Span::styled(
            "  Setup checklist  ",
            Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
        );
        let dismiss_lbl = "[x] Dismiss";
        let dismiss_x = area.x.saturating_add(hdr_prefix.width() as u16);
        let dismiss_rect = Rect::new(
            dismiss_x,
            hdr_y,
            (dismiss_lbl.len() as u16).min(area.right().saturating_sub(dismiss_x)),
            1,
        );
        let dismiss_style = if focused_key == Some("x") {
            selected_style()
        } else if !overlay_open && self.is_hovered(dismiss_rect) {
            hover_style()
        } else {
            theme.muted_style()
        };
        if !dismiss_rect.is_empty() && hdr_y < area.bottom() {
            self.hit(dismiss_rect, Click::Key(KeyCode::Char('x')));
        }
        lines.push(Line::from(vec![
            hdr_prefix,
            Span::styled(dismiss_lbl, dismiss_style),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  ● ", Style::new().fg(theme.ok)),
            Span::raw("1. Face enrolled"),
        ]));
        let wire_y = area.y.saturating_add(2);
        let wire_prefix = Span::raw("  ○ 2. Connect login & lock  ");
        let wire_btn = "[w] Connect Login";
        let wire_x = area.x.saturating_add(wire_prefix.width() as u16);
        let wire_rect = Rect::new(
            wire_x,
            wire_y,
            (wire_btn.len() as u16).min(area.right().saturating_sub(wire_x)),
            1,
        );
        let wire_style = if focused_key == Some("w") {
            selected_style()
        } else if !overlay_open && self.is_hovered(wire_rect) {
            button_hover_style()
        } else {
            Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
        };
        if !wire_rect.is_empty() && wire_y < area.bottom() {
            self.hit(wire_rect, Click::Key(KeyCode::Char('w')));
        }
        lines.push(Line::from(vec![
            wire_prefix,
            Span::styled(wire_btn, wire_style),
        ]));
        let rec_done = !self.simple_checklist_recovery_visible();
        let rec_y = area.y.saturating_add(3);
        if rec_done {
            lines.push(Line::from(vec![
                Span::styled("  ● ", Style::new().fg(theme.ok)),
                Span::raw("3. Recovery backup set"),
            ]));
        } else {
            let rec_btn = format!("[c] {}", self.simple_recovery_action_label());
            let rec_prefix = if self.simple_recovery_needs_restore() {
                Span::raw("  ✕ 3. Template key missing  ")
            } else {
                Span::raw("  ○ 3. Recovery backup (optional)  ")
            };
            let rec_x = area.x.saturating_add(rec_prefix.width() as u16);
            let rec_rect = Rect::new(
                rec_x,
                rec_y,
                (rec_btn.len() as u16).min(area.right().saturating_sub(rec_x)),
                1,
            );
            let rec_style = if focused_key == Some("c") {
                selected_style()
            } else if !overlay_open && self.is_hovered(rec_rect) {
                button_hover_style()
            } else {
                Style::new().fg(theme.accent)
            };
            if !rec_rect.is_empty() && rec_y < area.bottom() {
                self.hit(rec_rect, Click::Key(KeyCode::Char('c')));
            }
            lines.push(Line::from(vec![
                rec_prefix,
                Span::styled(rec_btn, rec_style),
            ]));
        }
        let clipped: Vec<Line<'static>> = lines
            .into_iter()
            .map(|l| clip_line(l, usize::from(area.width)))
            .collect();
        f.render_widget(Paragraph::new(clipped), area);
    }

    /// Render the interactive 2-column subsystem tile grid for Overview.
    /// Every tile maps directly to `hub_rows()[idx]` (`Click::Hub(idx)`),
    /// shows live telemetry visuals (pose coverage bar, PAM surface pills,
    /// TPM arm/tier state, segmented health bar), and preserves keyboard
    /// selection (`self.hub_sel`) and pointer hover highlights.
    fn draw_overview_tile_grid(
        &self,
        f: &mut Frame,
        area: Rect,
        rows: &[(&'static str, Option<bool>, usize)],
        scans: usize,
        overlay_open: bool,
    ) {
        if rows.is_empty() || area.width < 20 || area.height < 4 {
            return;
        }
        let tile_h = 4u16;
        let row_pairs = rows.chunks(2);
        let mut y = area.y;
        for (pair_idx, pair) in row_pairs.enumerate() {
            if y.saturating_add(tile_h) > area.bottom() {
                break;
            }
            let row_rect = Rect::new(area.x, y, area.width, tile_h);
            let tile_rects: Vec<(usize, Rect)> = if pair.len() == 2 {
                let [left, _, right] = Layout::horizontal([
                    Constraint::Fill(1),
                    Constraint::Length(1),
                    Constraint::Fill(1),
                ])
                .areas(row_rect);
                vec![(pair_idx * 2, left), (pair_idx * 2 + 1, right)]
            } else {
                vec![(pair_idx * 2, row_rect)]
            };
            for (hub_idx, rect) in tile_rects {
                let (label, ok, screen) = rows[hub_idx];
                let selected = hub_idx == self.hub_sel;
                let hovered = !overlay_open && self.is_hovered(rect);
                let tone = self.overview_tile_tone(screen, ok);
                let title = if selected {
                    format!("▸ {label}")
                } else {
                    label.to_string()
                };
                let blk = widgets::status_card_block(Some(&title), tone, hovered, selected)
                    .padding(ratatui::widgets::Padding::horizontal(1));
                let inner = blk.inner(rect);
                f.render_widget(blk, rect);
                self.hit(rect, Click::Hub(hub_idx));
                if inner.width == 0 || inner.height == 0 {
                    continue;
                }
                let tile_lines =
                    self.overview_tile_lines(screen, ok, scans, usize::from(inner.width));
                let clipped: Vec<Line<'static>> = tile_lines
                    .into_iter()
                    .take(usize::from(inner.height))
                    .map(|l| clip_line(l, usize::from(inner.width)))
                    .collect();
                f.render_widget(Paragraph::new(clipped), inner);
            }
            y = y.saturating_add(tile_h);
        }
    }

    pub(in crate::tui) fn overview_tile_tone(
        &self,
        screen: usize,
        ok: Option<bool>,
    ) -> widgets::CardTone {
        use widgets::CardTone;
        match screen {
            SC_REPAIR => {
                let fails = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
                let warns = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
                if !self.daemon_up || fails > 0 {
                    CardTone::Err
                } else if warns > 0 {
                    CardTone::Warn
                } else if ok == Some(true) {
                    CardTone::Ok
                } else {
                    CardTone::Neutral
                }
            }
            SC_RECOVERY => match self.recovery {
                Some(r) if r.encrypted && !r.key_present => CardTone::Err,
                Some(r) if r.recovery_set && r.encrypted => CardTone::Ok,
                Some(r) if r.recovery_set => CardTone::Warn,
                Some(r) if !r.encrypted && r.tpm_present && self.enrolled_known() == Some(true) => {
                    CardTone::Warn
                }
                _ => CardTone::Neutral,
            },
            SC_KEYRING => match ok {
                Some(true) if self.keyring_kind.is_none() || self.keyring_drift == Some(true) => {
                    CardTone::Warn
                }
                Some(true) => CardTone::Ok,
                Some(false) => CardTone::Neutral,
                None => CardTone::Warn,
            },
            _ => match ok {
                Some(true) => CardTone::Ok,
                Some(false) => CardTone::Neutral,
                None => CardTone::Warn,
            },
        }
    }

    fn overview_tile_lines(
        &self,
        screen: usize,
        ok: Option<bool>,
        scans: usize,
        width: usize,
    ) -> Vec<Line<'static>> {
        let theme = th();
        match screen {
            SC_PROFILES => {
                let live = self.live_scans();
                let incompatible = !self.profiles.is_empty() && scans > 0 && live == Some(0);
                if incompatible {
                    return vec![
                        Line::from(Span::styled(
                            format!("⚠ {} profile(s), 0 usable", self.profiles.len()),
                            Style::new().fg(theme.warn),
                        )),
                        Line::from(Span::styled(
                            "none for the loaded recognizer",
                            Style::new().fg(theme.warn),
                        )),
                    ];
                }
                let line1 = Line::from(count_badge(
                    self.profiles_loaded,
                    self.profiles.len(),
                    scans,
                    live,
                ));
                let combined_yaw = self.combined_yaw_bins();
                let line2 = if let Some(bins) = combined_yaw {
                    let mut spans = vec![Span::styled("Pose ", theme.muted_style())];
                    spans.extend(widgets::pose_heatbar_spans(&bins));
                    Line::from(spans)
                } else if !self.profiles_loaded {
                    Line::from(Span::styled(
                        "Waiting for profile list",
                        theme.muted_style(),
                    ))
                } else if self.profiles.is_empty() {
                    Line::from(Span::styled("Enroll a face to start", theme.muted_style()))
                } else {
                    Line::from(Span::styled(
                        "Pose coverage unobserved",
                        theme.muted_style(),
                    ))
                };
                vec![line1, line2]
            }
            SC_PAM => {
                let line1 = Line::from(self.overview_row_badge(SC_PAM, ok, scans));
                let present: Vec<(&str, bool)> = self
                    .pam_cache
                    .rows
                    .iter()
                    .filter(|(_, present, _)| *present)
                    .map(|(lbl, _, wired)| {
                        let short = match lbl.as_str() {
                            "polkit (apps)" => "polkit",
                            "kde (screenlock)" | "kscreenlocker" => "KDE",
                            "sddm" => "SDDM",
                            other => other,
                        };
                        (short, *wired)
                    })
                    .collect();
                let line2 = if present.is_empty() {
                    Line::from(Span::styled(
                        if self.probes_landed {
                            "No PAM surfaces detected"
                        } else {
                            "Checking login surfaces…"
                        },
                        theme.muted_style(),
                    ))
                } else {
                    let mut spans = Vec::new();
                    for (idx, (name, wired)) in present.into_iter().take(4).enumerate() {
                        if idx > 0 {
                            spans.push(Span::raw(" "));
                        }
                        if wired {
                            spans
                                .push(Span::styled(format!("● {name}"), Style::new().fg(theme.ok)));
                        } else {
                            spans.push(Span::styled(format!("○ {name}"), theme.muted_style()));
                        }
                    }
                    Line::from(spans)
                };
                vec![line1, line2]
            }
            SC_KEYRING => {
                let line1 = Line::from(self.overview_row_badge(SC_KEYRING, ok, scans));
                let tpm_span = match self.tpm_presence() {
                    TpmPresence::Unknown => {
                        Span::styled("◐ TPM checking", Style::new().fg(theme.warn))
                    }
                    TpmPresence::DaemonConfigured | TpmPresence::NodeObserved => {
                        Span::styled("● TPM 2.0 present", Style::new().fg(theme.ok))
                    }
                    TpmPresence::Absent => {
                        Span::styled("✕ No TPM detected", Style::new().fg(theme.err))
                    }
                };
                vec![line1, Line::from(tpm_span)]
            }
            SC_REPAIR => {
                let ok_n = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
                let warn_n = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
                let fail_n = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
                let unk_n = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();
                let bar_w = width.clamp(8, 28);
                let line1 = widgets::segmented_health_bar_line(ok_n, warn_n, fail_n, unk_n, bar_w);
                let line2 = Line::from(self.overview_row_badge(SC_REPAIR, ok, scans));
                vec![line1, line2]
            }
            SC_RECOVERY => {
                let line1 = Line::from(self.overview_row_badge(SC_RECOVERY, ok, scans));
                let line2 = match self.recovery {
                    Some(r) if r.encrypted && r.key_present => Line::from(Span::styled(
                        "● Templates encrypted",
                        Style::new().fg(theme.ok),
                    )),
                    Some(r) if r.encrypted => Line::from(Span::styled(
                        "✕ Template key missing",
                        Style::new().fg(theme.err),
                    )),
                    Some(_) if self.enrolled_known() == Some(false) => {
                        Line::from(Span::styled("○ No enrollment yet", theme.muted_style()))
                    }
                    Some(r) if r.tpm_present && self.enrolled_known() == Some(true) => Line::from(
                        Span::styled("⚠ Plaintext at rest", Style::new().fg(theme.warn)),
                    ),
                    Some(r) if r.tpm_present && self.enrolled_known().is_none() => {
                        Line::from(Span::styled("◐ Enrollment unknown", theme.muted_style()))
                    }
                    Some(_) => Line::from(Span::styled("○ Plaintext at rest", theme.muted_style())),
                    None => Line::from(Span::styled(
                        "◐ Status pending",
                        Style::new().fg(theme.warn),
                    )),
                };
                vec![line1, line2]
            }
            SC_FINGERPRINT => {
                let line1 = Line::from(self.overview_row_badge(SC_FINGERPRINT, ok, scans));
                let reader = self
                    .fp
                    .device
                    .as_deref()
                    .map(printable)
                    .unwrap_or_else(|| "Companion unlock".into());
                let line2 = Line::from(Span::styled(reader, theme.muted_style()));
                vec![line1, line2]
            }
            _ => vec![Line::from(self.overview_row_badge(screen, ok, scans))],
        }
    }

    fn combined_yaw_bins(&self) -> Option<[usize; 6]> {
        let mut combined = [0usize; 6];
        let mut any = false;
        for p in &self.profiles {
            if let Some(cov) = &p.coverage {
                if cov.classified_scans > 0 {
                    if let Some(bins) = cov.yaw_bins_6 {
                        any = true;
                        for (dst, src) in combined.iter_mut().zip(bins) {
                            *dst = dst.saturating_add(src);
                        }
                    }
                }
            }
        }
        any.then_some(combined)
    }

    /// Wide-viewport right-hand System Summary & Recent Activity Inspector for
    /// Overview (`>= 118` cols). Never opens cameras, never leaks listed camera
    /// names into moved-unit attempts, and uses strictly plain-word ADR-0030 §5
    /// vocabulary (zero scores, thresholds, or matcher terms).
    fn overview_inspector_spec(
        &self,
        scans: usize,
        fails: usize,
        warns: usize,
    ) -> widgets::InspectorSpec {
        use widgets::InspectorItem;
        let theme = th();
        let service = if self.daemon_up {
            ("running".to_string(), Style::new().fg(theme.ok))
        } else {
            use crate::commands::DaemonReach as R;
            let (lbl, col) = match self.daemon_reach {
                R::Starting => ("starting", theme.warn),
                R::AccessDenied => ("access denied", theme.err),
                R::Down | R::Running => ("stopped", theme.err),
            };
            (lbl.to_string(), Style::new().fg(col))
        };
        let sensor = if self.observed_ir_pair() {
            (
                "IR + RGB camera pair".to_string(),
                Style::new().fg(theme.ok),
            )
        } else if self.observed_webcam_only() {
            (
                "RGB camera only (lock screen)".to_string(),
                Style::new().fg(theme.warn),
            )
        } else if self.fp_present {
            (
                "fingerprint reader".to_string(),
                Style::new().fg(theme.accent),
            )
        } else {
            ("hardware unobserved".to_string(), theme.muted_style())
        };
        let profiles_val = if !self.profiles_loaded {
            if self.profiles_load.is_some() {
                ("checking…".to_string(), Style::new().fg(theme.warn))
            } else if !self.daemon_up {
                use crate::commands::DaemonReach as R;
                let label = match self.daemon_reach {
                    R::Starting => "unknown (daemon starting)",
                    R::AccessDenied => "unknown (access denied)",
                    R::Down | R::Running => "unknown (daemon stopped)",
                };
                (label.to_string(), theme.muted_style())
            } else {
                ("unavailable".to_string(), theme.muted_style())
            }
        } else if self.profiles.is_empty() {
            ("none enrolled".to_string(), theme.muted_style())
        } else {
            (
                format!("{} profile(s), {scans} scan(s)", self.profiles.len()),
                Style::new().fg(theme.ok),
            )
        };
        let unknowns = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();
        let checks_val = if fails > 0 {
            (
                format!("{fails} failed, {warns} advisory"),
                Style::new().fg(theme.err),
            )
        } else if warns > 0 {
            (format!("{warns} advisory"), Style::new().fg(theme.warn))
        } else if unknowns > 0 {
            let noun = if unknowns == 1 { "check" } else { "checks" };
            (
                format!("{unknowns} unknown {noun}"),
                Style::new().fg(theme.warn),
            )
        } else if self.probes_landed {
            ("all checks healthy".to_string(), Style::new().fg(theme.ok))
        } else {
            ("checks pending".to_string(), theme.muted_style())
        };

        let mut items = vec![
            InspectorItem::Section("System summary".into()),
            InspectorItem::Kv {
                label: "account".into(),
                value: printable(&self.user),
                value_style: Style::new(),
            },
            InspectorItem::Kv {
                label: "service".into(),
                value: service.0,
                value_style: service.1,
            },
            InspectorItem::Kv {
                label: "hardware".into(),
                value: sensor.0,
                value_style: sensor.1,
            },
            InspectorItem::Kv {
                label: "profiles".into(),
                value: profiles_val.0,
                value_style: profiles_val.1,
            },
            InspectorItem::Kv {
                label: "checks".into(),
                value: checks_val.0,
                value_style: checks_val.1,
            },
        ];

        if self.shows_attempts() {
            items.push(InspectorItem::Blank);
            items.push(InspectorItem::Section("Recent sign-ins".into()));
            if let Some(attempts::AttemptsReply::Loaded(record)) = &self.attempts {
                let mut auth_entries: Vec<&irlume_common::AttemptEntry> = record
                    .cameras
                    .iter()
                    .flat_map(|bucket| bucket.attempts.iter())
                    .filter(|entry| entry.kind == irlume_common::AttemptKind::Authenticate)
                    .collect();
                auth_entries.sort_by(|a, b| b.seq.cmp(&a.seq).then_with(|| b.at.cmp(&a.at)));
                auth_entries.truncate(5);
                if auth_entries.is_empty() {
                    items.push(InspectorItem::Text {
                        line: Line::from(Span::styled(
                            "  No sign-in attempts retained yet.",
                            theme.muted_style(),
                        )),
                        indent: 2,
                        action: None,
                        required: false,
                    });
                } else {
                    let now = self.wall_now();
                    for entry in auth_entries {
                        let when =
                            attempts::relative_time(entry.at, now, &|at| self.utc_offset(at));
                        let status = match entry.result {
                            irlume_common::AttemptResult::Granted => "granted".to_string(),
                            irlume_common::AttemptResult::Refused
                            | irlume_common::AttemptResult::Failed => {
                                format!(
                                    "{}: {}",
                                    attempts::outcome(entry.result),
                                    attempts::cause_phrase(entry.cause)
                                )
                            }
                        };
                        let style = match entry.result {
                            irlume_common::AttemptResult::Granted => Style::new().fg(theme.ok),
                            irlume_common::AttemptResult::Refused => Style::new().fg(theme.warn),
                            irlume_common::AttemptResult::Failed => Style::new().fg(theme.err),
                        };
                        let timing = entry
                            .capture_ms
                            .map_or_else(String::new, |ms| format!(" · {ms} ms"));
                        items.push(InspectorItem::Kv {
                            label: when,
                            value: format!("{status}{timing}"),
                            value_style: style,
                        });
                    }
                }
            } else {
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(
                        "  Waiting for attempt history from daemon.",
                        theme.muted_style(),
                    )),
                    indent: 2,
                    action: None,
                    required: false,
                });
            }
        }

        items.push(InspectorItem::Blank);
        items.push(InspectorItem::Section("Recent session activity".into()));
        let recent = self.activity.recent_lines(3);
        if recent.is_empty() {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Press Ctrl+K for commands or F4 for live details.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        } else {
            for (icon, msg) in recent {
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(format!("  {icon} {msg}"), theme.muted_style())),
                    indent: 4,
                    action: None,
                    required: false,
                });
            }
        }

        widgets::InspectorSpec::new(items).with_label_width(10)
    }
}
