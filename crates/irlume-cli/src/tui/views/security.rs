// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Login & Apps, Password Wallet, Recovery, Diagnostics, and Preferences views.

use crate::tui::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalletAuthTrigger {
    FaceIr,
    Fingerprint,
    FaceAndFingerprint,
    Unknown,
}

impl WalletAuthTrigger {
    fn short_noun(self) -> &'static str {
        match self {
            Self::FaceIr => "face",
            Self::Fingerprint => "fingerprint",
            Self::FaceAndFingerprint => "face or fingerprint",
            Self::Unknown => "biometric",
        }
    }
}

impl App {
    /// Derive a consistent `PreferencesState` from a daemon-observed
    /// `SettingsSnapshot` so legacy Settings rows and registry rows / Inspector
    /// never contradict each other.
    pub(in crate::tui) fn preferences_from_settings_snapshot(
        snap: &irlume_common::SettingsSnapshot,
    ) -> irlume_common::PreferencesState {
        use irlume_common::config::{FaceSensorPolicy, FaceSensorPolicyObservation};
        use irlume_common::settings::{SettingKey, SettingSource};

        let face_sensor_policy = match snap.get(SettingKey::FaceSensorPolicy) {
            Some(obs) => match obs.source {
                SettingSource::Unreadable | SettingSource::Unknown => {
                    FaceSensorPolicyObservation::Unreadable
                }
                SettingSource::Invalid => FaceSensorPolicyObservation::Invalid,
                _ => match obs.effective_value.as_deref() {
                    Some("ir-only-experimental") => {
                        FaceSensorPolicyObservation::Explicit(FaceSensorPolicy::IrOnlyExperimental)
                    }
                    Some("dual") => {
                        if obs.source == SettingSource::File || obs.file_value.is_some() {
                            FaceSensorPolicyObservation::Explicit(FaceSensorPolicy::Dual)
                        } else {
                            FaceSensorPolicyObservation::DefaultDual
                        }
                    }
                    _ => FaceSensorPolicyObservation::Unreadable,
                },
            },
            None => FaceSensorPolicyObservation::Unreadable,
        };
        let bool_val = |key: SettingKey| -> (Option<bool>, bool) {
            match snap.get(key) {
                Some(obs) => {
                    let val = match obs.effective_value.as_deref() {
                        Some("1") => Some(true),
                        Some("0") => Some(false),
                        _ => None,
                    };
                    (val, obs.env_overridden)
                }
                None => (None, false),
            }
        };
        let (privileged_face_consent, consent_overridden) =
            bool_val(SettingKey::PrivilegedFaceConsent);
        let (enforce_biopolicy, biopolicy_overridden) = bool_val(SettingKey::EnforceBiopolicy);
        let (forbid_external_cameras, _) = bool_val(SettingKey::ForbidExternalCameras);
        irlume_common::PreferencesState {
            face_sensor_policy,
            privileged_face_consent,
            enforce_biopolicy,
            consent_overridden,
            biopolicy_overridden,
            forbid_external_cameras,
        }
    }

    /// True when `light_load`'s `PreferencesState` is usable and strictly newer
    /// than the latest daemon `SettingsSnapshot` observation (so external config
    /// updates observed by `light_load` are never masked by an older snapshot).
    pub(in crate::tui) fn preferences_strictly_newer_than_settings(&self) -> bool {
        if !self.source_usable(Source::Preferences) || self.preferences.is_none() {
            return false;
        }
        match (self.preferences_observed_at, self.settings_observed_at) {
            (Some(p_at), Some(s_at)) => p_at > s_at,
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    pub(in crate::tui) fn preference_state(&self) -> irlume_common::PreferencesState {
        if self.source_usable(Source::Preferences) {
            if self.preferences_strictly_newer_than_settings() {
                if let Some(pref) = self.preferences {
                    return pref;
                }
            }
            if self.settings_origin == Some(irlume_common::client::SettingsOrigin::Daemon) {
                if let Some(snap) = self.settings_snapshot.as_ref() {
                    return Self::preferences_from_settings_snapshot(snap);
                }
            }
            if let Some(pref) = self.preferences {
                return pref;
            }
        }
        irlume_common::PreferencesState {
            face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::Unreadable,
            privileged_face_consent: None,
            enforce_biopolicy: None,
            consent_overridden: false,
            biopolicy_overridden: false,
            forbid_external_cameras: None,
        }
    }

    pub(in crate::tui) fn consent_override_active(&self) -> bool {
        crate::consent::overridden() || self.preference_state().consent_overridden
    }

    pub(in crate::tui) fn biopolicy_override_active(&self) -> bool {
        irlume_common::settings::active_env_var(
            irlume_common::settings::SettingKey::EnforceBiopolicy,
        )
        .is_some()
            || self.preference_state().biopolicy_overridden
    }

    pub(in crate::tui) fn draw_settings(&self, f: &mut Frame, area: Rect) {
        self.draw_settings_upgraded(f, area);
    }

    pub(in crate::tui) fn push_backend_preferences(
        &self,
        lines: &mut Vec<Line<'_>>,
        actions: &mut Vec<(usize, KeyCode)>,
    ) {
        self.push_backend_preferences_impl(lines, actions, None);
    }

    /// Compact 4-line Inference backend summary for 80x24 and 90x24 Preferences
    /// viewports so actionable settings below remain visible on screen entry.
    pub(in crate::tui) fn push_backend_preferences_compact(
        &self,
        lines: &mut Vec<Line<'_>>,
        actions: &mut Vec<(usize, KeyCode)>,
        width: usize,
    ) {
        self.push_backend_preferences_impl(lines, actions, Some(width));
    }

    fn push_backend_preferences_impl(
        &self,
        lines: &mut Vec<Line<'_>>,
        actions: &mut Vec<(usize, KeyCode)>,
        compact_width: Option<usize>,
    ) {
        if compact_width.is_none() {
            lines.push(Line::raw(""));
        }
        lines.push(section("Inference backend (machine-wide)"));
        let now = self.now();
        let current = self.backend.current(now);
        match current {
            Ok(snapshot) => {
                let status = &snapshot.observation;
                let configured = match &status.configured {
                    Ok(selected) if status.selection_stable => backend_name(selected.backend),
                    Ok(_) => "unconfirmed (selection changed during check)",
                    Err(SelectionError::Invalid) => "invalid selection",
                    Err(_) => "unconfirmed",
                };
                let active = if let Some(selected) = status.active {
                    format!(
                        "{} (engine ready; not a face sign-in check)",
                        backend_name(selected.backend)
                    )
                } else if status.starting {
                    "unconfirmed (engine starting)".into()
                } else if status.reported.is_some_and(|reply| reply.active.is_some()) {
                    "unconfirmed (stale or mismatched report)".into()
                } else {
                    match status.query_error {
                        Some(
                            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidData,
                        ) => "unconfirmed (passive status refused)",
                        _ if snapshot.litert == LiteRtEligibility::Unsupported
                            && status.reported.is_none() =>
                        {
                            "unconfirmed (not reported on this install)"
                        }
                        Some(_) => "unconfirmed (daemon absent, older or not reporting)",
                        None => "unconfirmed (no ready engine reported)",
                    }
                    .into()
                };
                let litert_line = match (snapshot.litert, self.backend.tier(now)) {
                    (LiteRtEligibility::Unsupported, _) => {
                        "  LiteRT: unsupported install (needs an admitted system and capable base package).".to_owned()
                    }
                    (LiteRtEligibility::MissingPayload, _) => {
                        "  LiteRT: optional payload missing (needs matching package).".to_owned()
                    }
                    (LiteRtEligibility::Unconfirmed, _) => {
                        "  LiteRT: eligibility unconfirmed.".to_owned()
                    }
                    (
                        LiteRtEligibility::NeedsPreflight,
                        Some(TierLine::Tier {
                            tier: Tier::Admitted,
                            ..
                        }),
                    ) => "  LiteRT: selection requires CLI preflight; admitted, not yet live-qualified on this system.".to_owned(),
                    (
                        LiteRtEligibility::NeedsPreflight,
                        Some(TierLine::NotAdmitted { property, detail }),
                    ) => format!(
                        "  LiteRT: not admitted on this system ({}: {}).",
                        printable(property),
                        printable(detail)
                    ),
                    (
                        LiteRtEligibility::NeedsPreflight,
                        Some(TierLine::Unconfirmed { property, detail }),
                    ) => format!(
                        "  LiteRT: admission unconfirmed on this system ({}: {}).",
                        printable(property),
                        printable(detail)
                    ),
                    (LiteRtEligibility::NeedsPreflight, _) => {
                        "  LiteRT: selection requires CLI preflight.".to_owned()
                    }
                };
                if let Some(w) = compact_width {
                    lines.push(clip_line(
                        Line::raw(format!("  Configured: {configured}")),
                        w,
                    ));
                    lines.push(clip_line(Line::raw(format!("  Active: {active}")), w));
                    lines.push(clip_line(Line::raw(litert_line), w));
                } else {
                    lines.push(Line::raw(format!("  Configured: {configured}")));
                    lines.push(Line::raw(format!("  Active: {active}")));
                    lines.push(Line::raw(litert_line));
                    match (snapshot.litert, self.backend.tier(now)) {
                        // The notes belong to a drawn tier label: only where the
                        // selection needs preflight and admission admitted.
                        (LiteRtEligibility::NeedsPreflight, Some(tier @ TierLine::Tier { .. })) => {
                            lines.extend(
                                crate::backend_control::tier_notes(tier)
                                    .into_iter()
                                    .map(Line::raw),
                            );
                        }
                        // Drawn in the line above.
                        (LiteRtEligibility::NeedsPreflight, _) => {}
                        // A refusal is a fact about the system whatever the
                        // install's eligibility, so it follows that line.
                        (_, Some(TierLine::NotAdmitted { property, detail })) => {
                            lines.push(Line::raw(format!(
                                "  LiteRT: not admitted on this system ({}: {}).",
                                printable(property),
                                printable(detail)
                            )));
                        }
                        // So is a busy system manager's unconfirmed admission.
                        (_, Some(TierLine::Unconfirmed { property, detail })) => {
                            lines.push(Line::raw(format!(
                                "  LiteRT: admission unconfirmed on this system ({}: {}).",
                                printable(property),
                                printable(detail)
                            )));
                        }
                        _ => {}
                    }
                }
            }
            Err(reason) => {
                if let Some(w) = compact_width {
                    lines.push(clip_line(
                        Line::raw(format!("  Configured: {reason} · Active: unconfirmed")),
                        w,
                    ));
                    lines.push(clip_line(
                        Line::raw("  LiteRT: eligibility not confirmed."),
                        w,
                    ));
                } else {
                    lines.push(Line::raw(format!("  Configured: {reason}")));
                    lines.push(Line::raw("  Active: unconfirmed"));
                    lines.push(Line::raw("  LiteRT: eligibility not confirmed."));
                }
            }
        }
        let target = self.backend.target(now);
        let label = match target {
            Ok(Backend::Hybrid) => "Restore Hybrid (asks first)",
            Ok(Backend::LiteRt) => "Select LiteRT (asks first)",
            Err(_) => "Change unavailable (details)",
        };
        push_page_actions(lines, actions, &[("s", label)]);
        if compact_width.is_none() && target.is_err() {
            let help = if current
                .is_ok_and(|snapshot| snapshot.litert == LiteRtEligibility::Unsupported)
            {
                BackendPreferences::STATUS_HELP
            } else {
                BackendPreferences::ADMIN_HELP
            };
            lines.push(Line::raw(format!("  {help}")));
        }
    }

    /// Why a fact `source` carries is unknown, in the row that shows it
    /// (ADR-0030 §1.6): the daemon's reachability at the last status poll
    /// and, with the daemon running, whether its last answer left the fact
    /// out or no answer has landed since the page was refreshed. A failed
    /// read counts as the daemon's answer only when the light poll that
    /// made it saw the daemon running; one made while it was down reads as
    /// no answer yet.
    pub(in crate::tui) fn unanswered_reason(&self, source: Source) -> &'static str {
        use crate::commands::DaemonReach as R;
        match self.daemon_reach {
            R::Down => "daemon not answering",
            R::Starting => "daemon still starting",
            R::AccessDenied => "this account may not connect to the daemon",
            R::Running
                if self.light_reach == R::Running
                    && self.freshness.observation(source).last_request_failed() =>
            {
                "daemon did not report it"
            }
            R::Running => "no answer yet",
        }
    }

    /// The remedy the current page draws under its facts while one of them
    /// is unknown (ADR-0030 §1.6), each action as its key, its label on the
    /// row and its name in the bottom bar; none while every fact is known.
    /// Refresh, and Diagnostics, whose Daemon check carries the fix, while
    /// the daemon is down or refuses this account. The row and the F6 walk
    /// (`focus_actions`) both read this, so a remedy is focusable exactly
    /// when it is drawn.
    pub(in crate::tui) fn unanswered_remedy(
        &self,
    ) -> &'static [(&'static str, &'static str, &'static str)] {
        use crate::commands::DaemonReach as R;
        let unknown = match self.screen {
            // The wallet's state and binding, or the TPM row.
            SC_KEYRING => {
                self.keyring_armed.is_none() || self.tpm_presence() == TpmPresence::Unknown
            }
            SC_RECOVERY => self.recovery.is_none(),
            _ => false,
        };
        match self.daemon_reach {
            _ if !unknown => &[],
            R::Down | R::AccessDenied => &[
                ("r", "refresh", "Refresh Status"),
                ("6", "open Diagnostics", "Open Diagnostics"),
            ],
            R::Starting | R::Running => &[("r", "refresh", "Refresh Status")],
        }
    }

    /// The action row under a page's facts while one of them is unknown
    /// (ADR-0030 §1.6), from `unanswered_remedy`; nothing while every fact
    /// is known.
    pub(in crate::tui) fn push_unanswered_remedy(
        &self,
        lines: &mut Vec<Line<'_>>,
        targets: &mut Vec<PageTarget>,
        width: u16,
    ) {
        let items: Vec<(&str, &str)> = self
            .unanswered_remedy()
            .iter()
            .map(|&(key, label, _)| (key, label))
            .collect();
        push_action_row(lines, targets, &items, width);
    }

    pub(in crate::tui) fn draw_recovery(&self, f: &mut Frame, area: Rect) {
        let (left_area, inspector_area) =
            self.wide_split_layout(area, 94, Self::DETAILS_COLUMN_WIDTH);
        let wide = inspector_area.is_some();
        let area = Self::split_left_with_gutter(left_area, wide);
        if let Some(right_area) = inspector_area {
            let spec = self.recovery_inspector_spec();
            self.draw_inspector_pane(f, right_area, spec);
        }

        let theme = th();
        let enrolled = self.enrolled_known();
        let vault_tone = match self.recovery {
            Some(r) if !r.tpm_present || (r.encrypted && !r.key_present) => widgets::CardTone::Err,
            Some(r) if r.encrypted && !r.recovery_set => widgets::CardTone::Warn,
            Some(r) if !r.encrypted && r.tpm_present && enrolled == Some(true) => {
                widgets::CardTone::Warn
            }
            Some(r) if r.encrypted && r.recovery_set && r.key_present => widgets::CardTone::Ok,
            _ => widgets::CardTone::Neutral,
        };

        // Render the single-layer elevated Recovery Vault Card with a 3-slot
        // status strip (Passphrase | Encryption | Password Fallback) when
        // vertical room permits; fall back cleanly on ultra-short panes.
        let card_h = if area.width >= 54 { 5u16 } else { 6u16 };
        let body_area = if area.height >= card_h.saturating_add(5) && area.width >= 30 {
            let card_rect = Rect::new(area.x, area.y, area.width, card_h);
            let blk = widgets::status_card_block(Some("Recovery Vault"), vault_tone, false, false)
                .padding(ratatui::widgets::Padding::horizontal(1));
            let inner = blk.inner(card_rect);
            f.render_widget(blk, card_rect);
            if inner.width > 0 && inner.height > 0 {
                let pass_slot = match self.recovery {
                    Some(r) if r.recovery_set => (
                        "● Set",
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ),
                    Some(_) => ("○ Not set", theme.muted_style()),
                    None => ("◐ Unknown", Style::new().fg(theme.warn)),
                };
                let enc_slot = match self.recovery {
                    Some(r) if r.encrypted && r.key_present => (
                        "● Active",
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ),
                    Some(r) if r.encrypted => (
                        "✕ Key Missing",
                        Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
                    ),
                    Some(_) if enrolled == Some(false) => {
                        ("○ No enrollment yet", theme.muted_style())
                    }
                    Some(r) if enrolled == Some(true) && r.tpm_present => (
                        "⚠ Plaintext",
                        Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
                    ),
                    Some(_) if enrolled == Some(true) => ("○ Plaintext", theme.muted_style()),
                    Some(r) if !r.tpm_present => ("○ Plaintext", theme.muted_style()),
                    Some(_) => ("◐ Unknown", Style::new().fg(theme.warn)),
                    None => ("◐ Unknown", Style::new().fg(theme.warn)),
                };
                let fb_slot = (
                    "● Always Available",
                    Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                );
                if inner.width >= 50 && inner.height >= 2 {
                    let [c1, c2, c3] = Layout::horizontal([
                        Constraint::Fill(1),
                        Constraint::Fill(1),
                        Constraint::Fill(1),
                    ])
                    .areas(inner);
                    for (col, title, (val, style)) in [
                        (c1, "Passphrase", pass_slot),
                        (c2, "Encryption", enc_slot),
                        (c3, "Password Fallback", fb_slot),
                    ] {
                        let slot_lines = vec![
                            clip_line(
                                Line::from(Span::styled(title, theme.muted_style())),
                                usize::from(col.width),
                            ),
                            clip_line(Line::from(Span::styled(val, style)), usize::from(col.width)),
                        ];
                        f.render_widget(Paragraph::new(slot_lines), col);
                    }
                } else {
                    let stacked = vec![
                        clip_line(
                            Line::from(vec![
                                Span::styled("Passphrase        ", theme.muted_style()),
                                Span::styled(pass_slot.0, pass_slot.1),
                            ]),
                            usize::from(inner.width),
                        ),
                        clip_line(
                            Line::from(vec![
                                Span::styled("Encryption        ", theme.muted_style()),
                                Span::styled(enc_slot.0, enc_slot.1),
                            ]),
                            usize::from(inner.width),
                        ),
                        clip_line(
                            Line::from(vec![
                                Span::styled("Password Fallback ", theme.muted_style()),
                                Span::styled(fb_slot.0, fb_slot.1),
                            ]),
                            usize::from(inner.width),
                        ),
                    ];
                    f.render_widget(Paragraph::new(stacked), inner);
                }
            }
            let skip = card_h.saturating_add(1).min(area.height);
            Rect::new(
                area.x,
                area.y.saturating_add(skip),
                area.width,
                area.height.saturating_sub(skip),
            )
        } else {
            area
        };

        let mut targets = Vec::new();
        let unknown = || {
            Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Recovery)),
                Style::new().fg(theme.warn),
            )
        };
        let enc = match self.recovery {
            Some(r) if r.encrypted && r.key_present => Span::styled(
                "● encrypted",
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            ),
            Some(r) if r.encrypted => Span::styled(
                if r.recovery_set {
                    "⚠ encrypted, TEMPLATE KEY MISSING (restore with passphrase)"
                } else {
                    "⚠ encrypted, TEMPLATE KEY MISSING (re-enroll; no recovery set)"
                },
                Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
            ),
            Some(_) if enrolled == Some(false) => {
                Span::styled("○ no enrollment yet", theme.muted_style())
            }
            Some(r) if enrolled == Some(true) && r.tpm_present => Span::styled(
                "⚠ plaintext at rest (set recovery passphrase to encrypt)",
                Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
            ),
            Some(_) if enrolled == Some(true) => {
                Span::styled("○ plaintext at rest", theme.muted_style())
            }
            Some(r) if !r.tpm_present => Span::styled(
                "○ plaintext at rest (enrollment status unknown)",
                theme.muted_style(),
            ),
            Some(_) => Span::styled(
                "◐ unencrypted metadata (enrollment status unknown)",
                Style::new().fg(theme.warn),
            ),
            None => unknown(),
        };
        let rec = match self.recovery {
            Some(r) if r.recovery_set => Span::styled(
                "● set",
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            ),
            Some(_) => Span::styled("○ not set", theme.muted_style()),
            None => unknown(),
        };
        let mut lines = vec![
            section("Recovery + template encryption"),
            Line::raw(format!("  {}", self.source_status(Source::Recovery))),
            state_row("templates", 12, enc),
            state_row("passphrase", 12, rec),
        ];
        // An unanswered status reads unknown with its reason in the rows
        // above; the remedy is this action row (ADR-0030 §1.6).
        self.push_unanswered_remedy(&mut lines, &mut targets, body_area.width);
        if !wide {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "  A recovery passphrase backs up the face-template key after a TPM clear, firmware/dbx update, or disk move.",
                theme.muted_style(),
            )));
        }
        match self.recovery {
            Some(r) if !r.tpm_present => {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  No TPM on this host: templates stay plaintext; recovery N/A.",
                    Style::new().fg(theme.err),
                )));
            }
            Some(r) if r.encrypted && !r.key_present => {
                lines.push(Line::raw(""));
                lines.push(Line::raw(if r.recovery_set {
                    "  Restore the existing backup; the passphrase is entered privately."
                } else {
                    "  No template key or recovery backup remains. Open Faces to re-enroll."
                }));
            }
            Some(r) if r.encrypted && !r.recovery_set => {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  ⚠ No backstop: set one now, or a broken seal means re-enrolling.",
                    Style::new().fg(theme.err),
                )));
            }
            Some(r) if !r.encrypted && r.tpm_present && enrolled == Some(true) => {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  ⚠ Enrolled templates are stored plaintext; set a recovery passphrase to encrypt and back up the template key.",
                    Style::new().fg(theme.warn),
                )));
            }
            Some(r) if !r.encrypted && r.tpm_present && enrolled == Some(false) => {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  No enrollment yet; enroll a face on Faces to encrypt templates with the TPM before setting a recovery passphrase.",
                    theme.muted_style(),
                )));
            }
            Some(_) | None => {}
        }
        lines.push(Line::raw(""));
        let needs_restore = self
            .recovery
            .is_some_and(|r| r.encrypted && !r.key_present && r.recovery_set);
        let setup_blocked = self.recovery_setup_blocker().is_some();
        let mut buttons = Vec::new();
        if !setup_blocked {
            buttons.push(if needs_restore {
                widgets::ActionButton::secondary("s", "Set Passphrase")
            } else {
                widgets::ActionButton::primary("s", "Set Passphrase")
            });
        }
        buttons.push(if needs_restore {
            widgets::ActionButton::primary("t", "Restore")
        } else {
            widgets::ActionButton::secondary("t", "Restore")
        });
        buttons.push(widgets::ActionButton::destructive("f", "Forget"));
        let bar_w = if wide && body_area.width > 8 {
            body_area.width.saturating_sub(2)
        } else {
            body_area.width
        };
        self.push_action_bar_lines(&mut lines, &mut targets, &buttons, bar_w, 2, false);
        self.draw_page_paragraph(f, body_area, lines, &targets, None);
    }

    /// Wide-viewport right-hand Recovery & Template Encryption Guide Inspector.
    fn recovery_inspector_spec(&self) -> widgets::InspectorSpec {
        use widgets::InspectorItem;
        let theme = th();
        let mut items = vec![
            InspectorItem::Section("Recovery Guide".into()),
            InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  A recovery passphrase backs up the TPM-sealed face-template key so you can restore access without re-enrolling.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            },
            InspectorItem::Blank,
            InspectorItem::Section("When Recovery Helps".into()),
            InspectorItem::Kv {
                label: "TPM clear".into(),
                value: "Re-seals the template key after a TPM reset or motherboard swap.".into(),
                value_style: Style::new(),
            },
            InspectorItem::Kv {
                label: "Firmware".into(),
                value: "Recovers access if a BIOS or Secure Boot dbx update invalidates the seal."
                    .into(),
                value_style: Style::new(),
            },
            InspectorItem::Kv {
                label: "Disk move".into(),
                value: "Lets your encrypted templates open on a new host TPM.".into(),
                value_style: Style::new(),
            },
            InspectorItem::Blank,
            InspectorItem::Section("Password Fallback".into()),
            InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Your Linux login password always remains available even if the template key is lost.",
                    Style::new().fg(theme.ok),
                )),
                indent: 2,
                action: None,
                required: false,
            },
        ];
        if let Some(r) = self.recovery {
            items.push(InspectorItem::Blank);
            items.push(InspectorItem::Section("Hardware".into()));
            items.push(InspectorItem::Kv {
                label: "TPM 2.0".into(),
                value: if r.tpm_present {
                    "● present".into()
                } else {
                    "✕ not detected".into()
                },
                value_style: Style::new().fg(if r.tpm_present { theme.ok } else { theme.err }),
            });
        }
        widgets::InspectorSpec::new(items).with_label_width(11)
    }

    /// The release's upgrade notice when the daemon reports a GNOME keyring
    /// token armed for this account; `None` for any other kind, an unknown
    /// kind, or a release with nothing listed.
    pub(in crate::tui) fn token_upgrade_notice(
        &self,
    ) -> Option<&'static crate::upgrade_notice::TokenUpgradeNotice> {
        let token = self.keyring_armed == Some(true)
            && self.keyring_kind == Some(irlume_common::KeyringSecretKind::GnomeKeyringToken);
        self.probes.token_upgrade_notice.filter(|_| token)
    }

    pub(in crate::tui) fn draw_keyring(&self, f: &mut Frame, area: Rect) {
        let armed = self.keyring_armed.unwrap_or(false);
        let tier2 = self
            .keyring_policy
            .as_deref()
            .is_some_and(|p| p.contains("Tier 2"));
        let (left_area, inspector_area) =
            self.wide_split_layout(area, 94, Self::DETAILS_COLUMN_WIDTH);
        let wide = inspector_area.is_some();
        let area = Self::split_left_with_gutter(left_area, wide);
        if let Some(right_area) = inspector_area {
            let spec = self.keyring_inspector_spec(armed, tier2);
            self.draw_inspector_pane(f, right_area, spec);
        }

        let theme = th();
        let tpm_state = self.tpm_presence();
        let tpm = tpm_state.is_present();
        let tpm_known = tpm_state != TpmPresence::Unknown;
        let pipe_tone = if !tpm_known || self.keyring_armed.is_none() {
            widgets::CardTone::Neutral
        } else if !tpm {
            widgets::CardTone::Err
        } else if armed && (self.keyring_drift == Some(true) || self.keyring_kind.is_none()) {
            widgets::CardTone::Warn
        } else if armed {
            widgets::CardTone::Ok
        } else {
            widgets::CardTone::Neutral
        };

        // Build the 3 TPM Unlock Pipeline node labels first, then measure the
        // full horizontal pipeline width against the actual inner width (4 cols
        // reserved for border + horizontal padding) so narrow split panes (such
        // as 45% on 160x45) automatically stack vertically without truncating
        // the third node.
        let (n1_txt, n1_style) = match self.wallet_auth_trigger() {
            WalletAuthTrigger::FaceIr => (
                "● IR Face Login".to_string(),
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            ),
            WalletAuthTrigger::Fingerprint => (
                "● Fingerprint Login".to_string(),
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            ),
            WalletAuthTrigger::FaceAndFingerprint => (
                "● Face / Fingerprint".to_string(),
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            ),
            WalletAuthTrigger::Unknown => ("◐ Biometric Login".to_string(), theme.muted_style()),
        };
        let tier_short = self.keyring_policy.as_deref().and_then(|p| {
            ["Tier 1", "Tier 2", "Tier 3"]
                .into_iter()
                .find(|t| p.contains(t))
        });
        let (n2_txt, n2_style) = if !tpm_known {
            ("◐ TPM Checking".to_string(), Style::new().fg(theme.warn))
        } else if !tpm {
            (
                "✕ No TPM 2.0".to_string(),
                Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
            )
        } else if let Some(tier) = tier_short {
            (
                format!("● TPM 2.0 · {tier}"),
                Style::new()
                    .fg(if self.keyring_drift == Some(true) {
                        theme.warn
                    } else {
                        theme.ok
                    })
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            (
                "● TPM 2.0".to_string(),
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            )
        };
        let (n3_txt, n3_style) = match self.keyring_armed {
            Some(true) => {
                use irlume_common::KeyringSecretKind as K;
                match self.keyring_kind {
                    Some(K::LoginPassword) => (
                        "● Login Password".to_string(),
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ),
                    Some(K::KdeWalletKey) => (
                        "● KDE Wallet Key".to_string(),
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ),
                    Some(K::GnomeKeyringToken) => (
                        "● GNOME Token".to_string(),
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ),
                    None => (
                        "⚠ Kind Unknown".to_string(),
                        Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
                    ),
                }
            }
            Some(false) => ("○ Not Armed".to_string(), theme.muted_style()),
            None => ("◐ Unknown".to_string(), Style::new().fg(theme.warn)),
        };
        let horiz_inner_avail = usize::from(area.width.saturating_sub(4));
        let horiz_needed = Line::raw(n1_txt.as_str()).width()
            + Line::raw(n2_txt.as_str()).width()
            + Line::raw(n3_txt.as_str()).width()
            + 16; // 3 * "[]" (6) + 2 * " ──▶ " (10)
        let horiz_pipe = horiz_needed <= horiz_inner_avail;
        let pipe_card_h = if horiz_pipe { 3u16 } else { 7u16 };
        let body_area = if area.height >= pipe_card_h.saturating_add(6) && area.width >= 30 {
            let card_rect = Rect::new(area.x, area.y, area.width, pipe_card_h);
            let blk =
                widgets::status_card_block(Some("TPM Unlock Pipeline"), pipe_tone, false, false)
                    .padding(ratatui::widgets::Padding::horizontal(1));
            let inner = blk.inner(card_rect);
            f.render_widget(blk, card_rect);
            if inner.width > 0 && inner.height > 0 {
                if horiz_pipe {
                    let arrow = Span::styled(" ──▶ ", theme.muted_style());
                    let line = clip_line(
                        Line::from(vec![
                            Span::styled("[", theme.muted_style()),
                            Span::styled(n1_txt, n1_style),
                            Span::styled("]", theme.muted_style()),
                            arrow.clone(),
                            Span::styled("[", theme.muted_style()),
                            Span::styled(n2_txt, n2_style),
                            Span::styled("]", theme.muted_style()),
                            arrow,
                            Span::styled("[", theme.muted_style()),
                            Span::styled(n3_txt, n3_style),
                            Span::styled("]", theme.muted_style()),
                        ]),
                        usize::from(inner.width),
                    );
                    f.render_widget(Paragraph::new(line), inner);
                } else {
                    let stacked = vec![
                        clip_line(
                            Line::from(Span::styled(n1_txt, n1_style)),
                            usize::from(inner.width),
                        ),
                        Line::from(Span::styled("  ▼", theme.muted_style())),
                        clip_line(
                            Line::from(Span::styled(n2_txt, n2_style)),
                            usize::from(inner.width),
                        ),
                        Line::from(Span::styled("  ▼", theme.muted_style())),
                        clip_line(
                            Line::from(Span::styled(n3_txt, n3_style)),
                            usize::from(inner.width),
                        ),
                    ];
                    f.render_widget(Paragraph::new(stacked), inner);
                }
            }
            let skip = pipe_card_h.saturating_add(1).min(area.height);
            Rect::new(
                area.x,
                area.y.saturating_add(skip),
                area.width,
                area.height.saturating_sub(skip),
            )
        } else {
            area
        };

        let mut targets = Vec::new();
        let status = match self.keyring_armed {
            Some(true) if self.keyring_kind.is_none() => Span::styled(
                "⚠ armed (kind unknown)",
                Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
            ),
            Some(true) => Span::styled(
                "● armed",
                Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
            ),
            Some(false) => Span::styled("○ not armed", theme.muted_style()),
            None => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(theme.warn),
            ),
        };
        let mut lines = vec![
            section("TPM keyring unlock"),
            Line::raw(format!("  wallet {}", self.source_status(Source::Wallet))),
            state_row("state", 10, status),
        ];
        if armed {
            use irlume_common::KeyringSecretKind as K;
            let (what, what_style, note) = match self.keyring_kind {
                Some(K::LoginPassword) => ("login password", Style::new(), ""),
                Some(K::KdeWalletKey) => (
                    "KDE wallet key",
                    Style::new(),
                    " (a typed password still opens it)",
                ),
                Some(K::GnomeKeyringToken) => (
                    "GNOME keyring token",
                    Style::new(),
                    " (after a completed arm your password alone does not open it; token disarm \
                     is currently unavailable)",
                ),
                None => (
                    crate::keyring_kind_label(None),
                    Style::new().fg(theme.warn),
                    "",
                ),
            };
            lines.push(Line::from(vec![
                Span::raw("  sealed    "),
                Span::styled(what.to_string(), what_style),
                Span::styled(note.to_string(), theme.muted_style()),
            ]));
            if let Some(notice) = self.token_upgrade_notice() {
                lines.push(Line::from(Span::styled(
                    format!("  ⚠ {}", notice.advice(&self.user)),
                    Style::new().fg(theme.warn),
                )));
            }
        }
        if armed {
            let now = self.now();
            let drift = match (self.keyring_checked_at, self.keyring_drift) {
                (_, _) if self.keyring_load.is_some() => "checking…".into(),
                (Some(at), Some(drifted)) => format!(
                    "{} at last explicit check ({}s ago)",
                    if drifted {
                        "drifted since sealing"
                    } else {
                        "matched"
                    },
                    now.saturating_duration_since(at).as_secs(),
                ),
                (Some(at), None) => format!(
                    "unknown (the check {}s ago gave no verdict)",
                    now.saturating_duration_since(at).as_secs()
                ),
                (None, _) => "unknown (not checked yet)".into(),
            };
            lines.push(state_row(
                "PCR check",
                10,
                Span::styled(drift, theme.muted_style()),
            ));
        }
        let binding = match (&self.keyring_policy, self.keyring_armed) {
            (Some(p), _) => Span::styled(
                seal_tier_label(p).unwrap_or_else(|| {
                    "tier not recognized; full text under current observations".into()
                }),
                theme.muted_style(),
            ),
            (None, None) => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(theme.warn),
            ),
            (None, Some(true)) => Span::styled(
                "policy unavailable (older irlumed or unreadable envelope)",
                Style::new().fg(theme.warn),
            ),
            (None, Some(false)) => {
                Span::styled("not armed; tier decided at arm time", theme.muted_style())
            }
        };
        let tpm_val = match tpm_state {
            TpmPresence::Unknown => Span::styled(
                if self
                    .freshness
                    .observation(Source::Machine)
                    .last_request_failed()
                {
                    "◐ unknown (system checks did not finish)".to_string()
                } else if !self.source_usable(Source::Machine) {
                    if self.probes_landed {
                        "◐ unknown (system checks out of date)".to_string()
                    } else {
                        "◐ unknown (system checks pending)".to_string()
                    }
                } else {
                    format!("◐ unknown ({})", self.unanswered_reason(Source::Recovery))
                },
                Style::new().fg(theme.warn),
            ),
            TpmPresence::DaemonConfigured => {
                Span::styled("● present (daemon-configured)", Style::new().fg(theme.ok))
            }
            TpmPresence::NodeObserved => Span::styled("● present", Style::new().fg(theme.ok)),
            TpmPresence::Absent => Span::styled("✕ none", Style::new().fg(theme.err)),
        };
        lines.push(state_row("TPM", 10, tpm_val));
        lines.push(state_row("binding", 10, binding));
        self.push_unanswered_remedy(&mut lines, &mut targets, body_area.width);
        let wallet_trigger = self.wallet_auth_trigger();
        if !wide {
            lines.push(Line::raw(""));
            match wallet_trigger {
                WalletAuthTrigger::FaceIr => {
                    lines.push(Line::from(Span::styled(
                        "  At a face login the daemon unseals your TPM-protected secret so your wallet opens without a second prompt.",
                        theme.muted_style(),
                    )));
                }
                WalletAuthTrigger::Fingerprint => {
                    lines.push(Line::from(Span::styled(
                        "  At a fingerprint login the daemon unseals your TPM-protected secret so your wallet opens without a second prompt.",
                        theme.muted_style(),
                    )));
                }
                WalletAuthTrigger::FaceAndFingerprint => {
                    lines.push(Line::from(Span::styled(
                        "  At a face or fingerprint login the daemon unseals your TPM-protected secret so your wallet opens without a second prompt.",
                        theme.muted_style(),
                    )));
                }
                WalletAuthTrigger::Unknown => {}
            }
            if armed {
                use irlume_common::KeyringSecretKind as K;
                match (tier2, self.keyring_kind) {
                    (_, Some(K::GnomeKeyringToken)) => {
                        lines.push(Line::from(Span::styled(
                            "  GNOME keyring token: resealing re-binds password or KDE wallet seals only, not a GNOME token. If PCRs drift, sign in once with your typed password on a wired login screen (keeping the existing envelope) and re-check PCRs.",
                            Style::new().fg(theme.warn),
                        )));
                    }
                    (_, None) => {
                        lines.push(Line::from(Span::styled(
                            "  ⚠ Sealed secret kind is unknown (older irlumed or unreadable envelope); inspect with `irlume diag` before repairing and do not erase the envelope.",
                            Style::new().fg(theme.warn),
                        )));
                    }
                    (true, _) => {
                        lines.push(Line::from(Span::styled(
                            "  Tier 2 seal survives kernel updates; refreshing the pcrlock policy updates boot measurements without re-arming. Resealing re-binds to the current PCRs.",
                            theme.muted_style(),
                        )));
                    }
                    (false, _) => {
                        lines.push(Line::from(Span::styled(
                            "  ⚠ A firmware/dbx update can move bound PCRs; resealing re-binds to the current PCRs with the same secret.",
                            Style::new().fg(theme.warn),
                        )));
                    }
                }
                if self.keyring_kind == Some(K::LoginPassword) {
                    lines.push(Line::from(Span::styled(
                        "  Re-arm after a login password change so the new password is sealed.",
                        theme.muted_style(),
                    )));
                }
            } else if self.keyring_armed == Some(false) {
                let how = wallet_trigger.short_noun();
                lines.push(Line::from(Span::styled(
                    format!("  Not armed; {how} login won't open your wallet yet."),
                    theme.muted_style(),
                )));
            }
        } else if self.keyring_armed == Some(false) {
            let how = wallet_trigger.short_noun();
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                format!("  Not armed; {how} login won't open your wallet yet."),
                theme.muted_style(),
            )));
        }
        lines.push(Line::raw(""));
        let buttons = match (armed, tier2) {
            (true, true) => vec![
                widgets::ActionButton::secondary("a", "Re-arm"),
                widgets::ActionButton::secondary("b", "Reseal"),
                widgets::ActionButton::destructive("f", "Forget"),
                widgets::ActionButton::secondary("p", "Refresh pcrlock"),
                widgets::ActionButton::secondary("d", "Check PCRs"),
            ],
            (true, false) => vec![
                widgets::ActionButton::secondary("a", "Re-arm"),
                widgets::ActionButton::secondary("b", "Reseal"),
                widgets::ActionButton::destructive("f", "Forget"),
                widgets::ActionButton::secondary("d", "Check PCRs"),
            ],
            (false, _) => vec![
                widgets::ActionButton::primary("a", "Arm Wallet"),
                widgets::ActionButton::destructive("f", "Forget"),
            ],
        };
        let bar_w = if wide && body_area.width > 8 {
            body_area.width.saturating_sub(2)
        } else {
            body_area.width
        };
        self.push_action_bar_lines(&mut lines, &mut targets, &buttons, bar_w, 2, false);
        self.draw_page_paragraph(f, body_area, lines, &targets, None);
    }

    /// Authentication method that triggers TPM wallet unlock, derived from
    /// observed auth method, enrollment, and wiring rather than hardware alone.
    fn wallet_auth_trigger(&self) -> WalletAuthTrigger {
        let machine_ok = self.source_usable(Source::Machine) && self.probes_landed;
        let method = if machine_ok {
            self.fp.method.as_str()
        } else {
            ""
        };
        let fp_has_hw = self.fp_present || self.fp.available;
        let fp_enrolled = self.source_usable(Source::Fingerprint) && !self.fp.enrolled.is_empty();
        let fp_wired = machine_ok && self.probes.fprintd_wired;
        let face_enrolled = self.enrolled_known() == Some(true);
        let face_wired = machine_ok && self.probes.face_login_wired == Some(true);

        if method == "fingerprint" {
            return if fp_has_hw {
                WalletAuthTrigger::Fingerprint
            } else {
                WalletAuthTrigger::Unknown
            };
        }
        if method == "both" {
            if self.caps.ir_pair && fp_has_hw {
                return if fp_enrolled && fp_wired && !face_enrolled && !face_wired {
                    WalletAuthTrigger::Fingerprint
                } else if face_enrolled && face_wired && !fp_enrolled && !fp_wired {
                    WalletAuthTrigger::FaceIr
                } else {
                    WalletAuthTrigger::FaceAndFingerprint
                };
            }
        } else if self.caps.ir_pair && fp_has_hw {
            if fp_wired && fp_enrolled && !face_wired && !face_enrolled {
                return WalletAuthTrigger::Fingerprint;
            }
            if fp_wired && fp_enrolled && (face_wired || face_enrolled) {
                return WalletAuthTrigger::FaceAndFingerprint;
            }
        }
        if self.caps.ir_pair {
            WalletAuthTrigger::FaceIr
        } else if fp_has_hw {
            WalletAuthTrigger::Fingerprint
        } else {
            WalletAuthTrigger::Unknown
        }
    }

    /// Wide-viewport right-hand Password Wallet Guide Inspector ("How Automatic
    /// Unlock Works"), keeping the primary pane focused on live pipeline status.
    fn keyring_inspector_spec(&self, armed: bool, tier2: bool) -> widgets::InspectorSpec {
        use widgets::InspectorItem;
        let theme = th();
        let trigger_copy = match self.wallet_auth_trigger() {
            WalletAuthTrigger::FaceIr => {
                "  At a face login the daemon unseals your TPM-protected secret and delivers it to PAM, so your desktop wallet opens with no extra prompt."
            }
            WalletAuthTrigger::Fingerprint => {
                "  At a fingerprint login the daemon unseals your TPM-protected secret (ADR-0003) and delivers it, so your wallet opens with no extra prompt."
            }
            WalletAuthTrigger::FaceAndFingerprint => {
                "  At a face or fingerprint login the daemon unseals your TPM-protected secret (ADR-0003) and delivers it, so your wallet opens with no extra prompt."
            }
            WalletAuthTrigger::Unknown => {
                "  On hosts with an IR face camera or fingerprint reader, biometric login unseals the TPM-bound wallet secret automatically."
            }
        };
        let mut items = vec![
            InspectorItem::Section("How Automatic Unlock Works".into()),
            InspectorItem::Text {
                line: Line::from(Span::styled(trigger_copy, theme.muted_style())),
                indent: 2,
                action: None,
                required: false,
            },
            InspectorItem::Blank,
            InspectorItem::Section("Seal Tiers & Maintenance".into()),
        ];
        if armed && self.keyring_kind.is_none() {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Sealed secret kind is unknown (older irlumed or unreadable envelope); inspect with `irlume diag` before repairing and keep the envelope intact.",
                    Style::new().fg(theme.warn),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        } else if armed && tier2 {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Tier 2 pcrlock seal survives kernel updates automatically. After a firmware/dbx update, refreshing the pcrlock policy keeps automatic unlock working without re-arming.",
                    Style::new().fg(theme.ok),
                )),
                indent: 2,
                action: None,
                required: false,
            });
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Resealing re-binds the same sealed secret to the current TPM boot measurements.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        } else if armed {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  If a firmware/dbx update moves bound PCRs, unseal fails cleanly and falls back to your password; resealing re-binds to the current PCRs.",
                    Style::new().fg(theme.warn),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        } else {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Seal tier is chosen automatically when you arm the wallet (preferring Tier 2 pcrlock when provisioned).",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        }
        if armed && self.keyring_kind == Some(irlume_common::KeyringSecretKind::LoginPassword) {
            items.push(InspectorItem::Blank);
            items.push(InspectorItem::Section("Password Changes".into()));
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Re-arm after a login password change so the updated password is sealed into the TPM.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        }
        widgets::InspectorSpec::new(items).with_label_width(11)
    }

    /// Diagnostics (ADR-0030 §2): the counts, one row per check (●/⚠/✕/◐)
    /// of everything irlume needs to run, then the platform trust anchors
    /// and the page's actions, in one scrolling page. The selected check
    /// opens in place on Enter (its full diagnosis, then its fix as an
    /// action row); at 120 columns or wider the same details also stand in
    /// a right-hand column (§1.8). Covers the `irlume doctor`/`diag`/`deps`
    /// checks that have a remediation or that a TUI-only user would
    /// otherwise miss (daemon, models, cameras, SELinux/AppArmor, wiring
    /// drift, keyring drift, login-keyring locked, recovery, TPM). Some
    /// advisory-only doctor lines (fingerprint vendor-stack, polkit sandbox,
    /// install hygiene) stay in `doctor`, which the page's actions open.
    pub(in crate::tui) fn draw_repair(&self, f: &mut Frame, area: Rect) {
        let (mut area, details_area) = self.details_split(area, Self::DIAGNOSTICS_LIST_MIN_WIDTH);
        if details_area.is_some() && area.width > 1 {
            // Keep a 1-column breathing gap between left-pane text and the split divider.
            area.width -= 1;
        }
        // In wide split mode, `draw_page_paragraph_rects` reserves 2 cols at
        // the right of `area` when content overflows (1 blank gap + 1 scrollbar
        // track), so format `repair_row` lines to match and keep fix tags on a
        // single line without double-wrapping.
        let width = if details_area.is_some() && area.width > 8 {
            usize::from(area.width.saturating_sub(2))
        } else {
            usize::from(area.width)
        };
        let reveal_selected = self.repair_reveal.replace(false);
        let visible_checks = self.filtered_repair_indices();
        let filtering =
            self.active_filter_query().is_some() || self.repair_tab != DiagnosticsTab::All;
        let selected = if filtering {
            visible_checks
                .contains(&self.repair_sel)
                .then_some(self.repair_sel)
        } else {
            (!self.repair.is_empty())
                .then(|| self.repair_sel.min(self.repair.len().saturating_sub(1)))
        };
        let check = selected.and_then(|idx| self.repair.get(idx));
        let ok = self
            .repair
            .iter()
            .filter(|c| self.effective_check_sev(c) == Sev::Ok)
            .count();
        let fail = self
            .repair
            .iter()
            .filter(|c| self.effective_check_sev(c) == Sev::Fail)
            .count();
        let warn = self
            .repair
            .iter()
            .filter(|c| self.effective_check_sev(c) == Sev::Warn)
            .count();
        let unknown = self
            .repair
            .iter()
            .filter(|c| self.effective_check_sev(c) == Sev::Unknown)
            .count();
        let theme = th();

        // ---- details column ---------------------------------------------
        // Drawn first via the scrollable InspectorPane so the page knows
        // whether the column holds the fix. An open check carries its fix
        // under its row instead, so the fix's action row is drawn once.
        let column_holds_fix = match details_area {
            Some(column) => {
                use widgets::{ButtonVariant, InspectorItem, InspectorSpec};
                let mut items = Vec::new();
                match check {
                    Some(c) => {
                        let rechecking = self.is_repair_rechecking(&c.label);
                        items.push(InspectorItem::Section(c.label.clone()));
                        if rechecking {
                            items.push(InspectorItem::Text {
                                line: Line::from(Span::styled(
                                    "  ◐ Checking again… waiting for fresh post-repair observations.",
                                    Style::new().fg(theme.warn),
                                )),
                                indent: 2,
                                action: None,
                                required: false,
                            });
                        } else {
                            let (details, actions, manual) =
                                repair_details(c, fail, !self.repair_expanded);
                            for (row_idx, line) in details.into_iter().enumerate() {
                                let action = actions
                                    .iter()
                                    .find(|(r, _)| *r == row_idx)
                                    .map(|(_, key)| *key);
                                let required = manual == Some(row_idx);
                                items.push(InspectorItem::Text {
                                    line,
                                    indent: 2,
                                    action,
                                    required,
                                });
                            }
                            if diagnostic_copy_command(c, &self.user).is_some() {
                                items.push(InspectorItem::Blank);
                                items.push(InspectorItem::Button {
                                    key: "y",
                                    label: "Copy Command".into(),
                                    variant: ButtonVariant::Secondary,
                                    click: Click::Key(KeyCode::Char('y')),
                                });
                            }
                        }
                    }
                    None => {
                        items.push(InspectorItem::Text {
                            line: Line::from(Span::styled(
                                "  no check selected",
                                theme.muted_style(),
                            )),
                            indent: 2,
                            action: None,
                            required: false,
                        });
                    }
                }
                // A manual instruction the column cuts is shown nowhere, so
                // the page keeps `f`, which echoes it to Activity.
                self.draw_inspector_pane(f, column, InspectorSpec::new(items))
            }
            None => false,
        };

        // ---- segmented health bar, category tabs, and checklist ---------
        let bar_w = width.saturating_sub(4).clamp(10, 44);
        let mut bar_spans = vec![Span::raw("  ")];
        bar_spans.extend(widgets::segmented_health_bar_line(ok, warn, fail, unknown, bar_w).spans);
        let mut lines = vec![
            Line::from(bar_spans),
            Line::from(vec![
                Span::styled(format!("  ● {ok} ok"), Style::new().fg(theme.ok)),
                Span::styled(
                    format!("   {} {warn} advisory", widgets::CardTone::Warn.glyph()),
                    Style::new().fg(theme.warn),
                ),
                Span::styled(format!("   ✕ {fail} fail"), Style::new().fg(theme.err)),
                Span::styled(
                    format!("   ◐ {unknown} unknown"),
                    Style::new().fg(theme.warn),
                ),
            ]),
        ];

        // Clickable category filter pills (`All`, `Failed`, `Advisory`, `Unknown`, `Passed`),
        // wrapping cleanly onto a second line on narrow or 120-col split panes so
        // every category stays visible and clickable.
        let mut targets = Vec::new();
        let tab_count = |tab: DiagnosticsTab| -> usize {
            match tab {
                DiagnosticsTab::All => self.repair.len(),
                DiagnosticsTab::Failed => fail,
                DiagnosticsTab::Advisory => warn,
                DiagnosticsTab::Unknown => unknown,
                DiagnosticsTab::Passed => ok,
            }
        };
        let mut tab_line_idx = lines.len();
        let mut tab_spans: Vec<Span<'static>> = vec![Span::raw("  ")];
        let mut tab_col = 2usize;
        for &tab in DiagnosticsTab::ALL.iter() {
            let count = tab_count(tab);
            let active = self.repair_tab == tab;
            let lbl = match (active, width >= 66) {
                (true, true) => format!("[ {} ({count}) ]", tab.label()),
                (false, true) => format!(" {} ({count}) ", tab.label()),
                (true, false) => format!("[ {} ]", tab.label()),
                (false, false) => format!(" {} ", tab.label()),
            };
            let w = Line::raw(&lbl).width();
            let has_items_on_row = tab_spans.len() > 1;
            let needed = if has_items_on_row { 1 + w } else { w };
            if has_items_on_row && tab_col + needed > width {
                lines.push(Line::from(std::mem::take(&mut tab_spans)));
                tab_line_idx = lines.len();
                tab_spans.push(Span::raw("  "));
                tab_col = 2;
            }
            if tab_spans.len() > 1 {
                tab_spans.push(Span::raw(" "));
                tab_col += 1;
            }
            let avail_w = width.saturating_sub(tab_col);
            if avail_w == 0 {
                continue;
            }
            let drawn_lbl = if w > avail_w {
                clip_columns(&lbl, avail_w)
            } else {
                lbl
            };
            let drawn_w = Line::raw(&drawn_lbl).width();
            let style = if active {
                theme.pill_active_style()
            } else {
                theme.pill_inactive_style()
            };
            let start = tab_col;
            let end = tab_col + drawn_w;
            tab_spans.push(Span::styled(drawn_lbl, style));
            if drawn_w > 0 {
                targets.push(PageTarget {
                    line: tab_line_idx,
                    columns: Some((
                        u16::try_from(start).unwrap_or(u16::MAX),
                        u16::try_from(end).unwrap_or(u16::MAX),
                    )),
                    click: Click::DiagnosticsTab(tab),
                });
            }
            tab_col = end;
        }
        if tab_spans.len() > 1 {
            lines.push(Line::from(tab_spans));
        }

        // The line under the tabs is always there, and is clipped to one
        // measured row at every split width so periodic refreshes never shift
        // check rows under a stationary pointer.
        lines.push(if !self.probes_landed {
            let notice = if width < 48 {
                "  Checks pending…"
            } else {
                "  System checks pending; setup state is not fully established."
            };
            clip_line(Line::raw(notice), width)
        } else if self.probes_load.is_some() {
            clip_line(Line::raw("  Refreshing checks…"), width)
        } else {
            Line::raw("")
        });
        let mut check_line_rows: Vec<(usize, usize)> = Vec::new();
        let mut reveal = None;
        if self.repair.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No checks have run yet.",
                theme.muted_style(),
            )));
        } else if filtering && visible_checks.is_empty() {
            lines.push(Line::from(Span::styled(
                if self.repair_tab != DiagnosticsTab::All {
                    "  No checks in this category (click All or press c to switch)."
                } else {
                    "  No checks match the active filter (press Esc to clear)."
                },
                theme.muted_style(),
            )));
        }
        for &i in &visible_checks {
            let c = &self.repair[i];
            let start = lines.len();
            let is_selected = selected == Some(i);
            let open = is_selected && self.repair_expanded;
            let rechecking = self.is_repair_rechecking(&c.label);
            let display_check;
            let shown = if rechecking {
                display_check = Check {
                    label: c.label.clone(),
                    sev: Sev::Unknown,
                    detail: "Checking again… waiting for fresh observations".into(),
                    fix: Fix::None,
                };
                &display_check
            } else {
                c
            };
            let (row_line, fix_cols) = repair_row_with_fix_cols(shown, width, open, is_selected);
            if let Some(cols) = fix_cols {
                targets.push(PageTarget {
                    line: start,
                    columns: Some(cols),
                    click: Click::FixCheck(i),
                });
            }
            targets.push(PageTarget::whole(start, Click::Select(i)));
            check_line_rows.push((start, i));
            lines.push(row_line);
            if open {
                // The diagnosis under the row is explanatory text and never
                // acts; only the fix's action row does.
                let offset = lines.len();
                let (details, actions, _) = repair_details(shown, fail, true);
                lines.extend(details);
                targets.extend(
                    actions
                        .into_iter()
                        .map(|(row, key)| PageTarget::whole(offset + row, Click::Key(key))),
                );
            }
            if is_selected && reveal_selected {
                // The first check also brings the summary bar into view.
                let first = if i == 0 { 0 } else { start };
                reveal = Some(first..lines.len());
            }
        }

        // ---- platform ---------------------------------------------------
        let (sb_present, sb_enabled, sb_setup) = self.probes.secureboot;
        let sb = if !self.probes_landed {
            ("◐", "unknown", th().warn)
        } else if sb_enabled {
            ("●", "enabled", th().ok)
        } else if sb_setup {
            ("⚠", "setup mode", th().warn)
        } else if sb_present {
            ("⚠", "disabled", th().warn)
        } else {
            ("○", "n/a", th().warn)
        };
        let (tpm_text, tpm_style) = match self.tpm_presence() {
            TpmPresence::Unknown => ("◐ TPM unknown", Style::new().fg(th().warn)),
            TpmPresence::DaemonConfigured | TpmPresence::NodeObserved => {
                ("● TPM", Style::new().fg(th().ok))
            }
            TpmPresence::Absent => ("✕ no TPM", Style::new().fg(th().err)),
        };
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::styled("  platform  ", th().muted_style()),
            Span::styled(tpm_text, tpm_style),
            Span::styled(" · ", th().muted_style()),
            Span::styled(
                format!("{} Secure Boot {}", sb.0, sb.1),
                Style::new().fg(sb.2),
            ),
            Span::styled(" · ", th().muted_style()),
            Span::styled(self.probes.boot_mode.clone(), th().muted_style()),
        ]));
        // The seal is pcrlock NV where provisioned, else literal PCR-7 (see
        // irlume-core/src/tpm.rs `seal`); a signed PCR-11 seal is only what an
        // earlier release left behind. The daemon's KeyringInfo names the
        // armed envelope's actual policy, shown here in full while the Wallet
        // page names only its tier; no local probe can predict it, so without
        // an answer this line says only whether anything is armed, and that
        // it does not know when the wallet state itself went unobserved.
        if self.advanced {
            lines.push(Line::from(vec![
                Span::styled("  PCR policy ", th().muted_style()),
                Span::styled(
                    if let Some(p) = &self.keyring_policy {
                        p.clone()
                    } else if !self.daemon_up {
                        "unknown (observation unavailable)".to_string()
                    } else if self.keyring_armed == Some(true) {
                        "unavailable (older irlumed or unreadable envelope)".to_string()
                    } else if self.keyring_armed == Some(false) {
                        "not armed; tier decided at arm time".to_string()
                    } else {
                        "unknown (wallet state not observed)".to_string()
                    },
                    th().muted_style(),
                ),
            ]));
        }
        lines.push(Line::from(Span::styled(
            "  Support reports are read-only; captures no camera data.",
            theme.muted_style(),
        )));
        if self.advanced {
            lines.push(Line::from(Span::styled(
                "  IR self-test runs the IR PAD self-test with sudo; look at the camera.",
                theme.muted_style(),
            )));
        }
        lines.push(Line::raw(""));

        // ---- tactile action bar -----------------------------------------
        let fix_shown = check.is_some() && (self.repair_expanded || column_holds_fix);
        let fix_action = self.selected_diagnostic_fix_action();
        let mut buttons = Vec::new();
        if !fix_shown {
            if let Some((btn_label, _)) = fix_action {
                buttons.push(widgets::ActionButton::primary("f", btn_label));
            }
        }
        buttons.push(if fix_shown || fix_action.is_none() {
            widgets::ActionButton::primary("r", "Re-check")
        } else {
            widgets::ActionButton::secondary("r", "Re-check")
        });
        buttons.push(widgets::ActionButton::secondary("s", "Support Report"));
        buttons.push(widgets::ActionButton::secondary("c", "Filter"));
        if self.advanced {
            let debug_lbl = match self.effective_debug_tracing() {
                EffectiveDebugTracing::ActiveManaged
                | EffectiveDebugTracing::ActiveRuntimeOnly { .. }
                | EffectiveDebugTracing::PendingDropin => "Debug Logs (ON)",
                EffectiveDebugTracing::Inactive => "Debug Logs (OFF)",
                EffectiveDebugTracing::Unknown => "Debug Logs (?)",
                EffectiveDebugTracing::Unprobed => "Debug Logs",
            };
            buttons.extend([
                widgets::ActionButton::secondary("d", "Doctor"),
                widgets::ActionButton::secondary("D", "Doctor (sudo)"),
                widgets::ActionButton::secondary("w", "Watch Logs"),
                widgets::ActionButton::secondary("l", "IR Self-Test"),
                widgets::ActionButton::secondary("a", "TPM Diagnostics"),
                widgets::ActionButton::secondary("T", "Record 60s Trace"),
                widgets::ActionButton::secondary("t", debug_lbl),
            ]);
        }
        self.push_action_bar_lines(
            &mut lines,
            &mut targets,
            &buttons,
            u16::try_from(width).unwrap_or(u16::MAX),
            2,
            false,
        );
        let rects = self.draw_page_paragraph_rects(f, area, lines, &targets, reveal);
        for (line_idx, check_idx) in check_line_rows {
            if let Some(rect) = rects.get(line_idx).and_then(|r| *r) {
                self.register_page_row_hit(rect, PageRowHit::DiagnosticCheck(check_idx));
            }
        }
    }

    /// Observed reason why setting a new recovery passphrase (`[s]`) cannot
    /// succeed right now (`R2-PARITY-011`). Returns `None` when prerequisites
    /// are satisfied or not yet observed.
    pub(in crate::tui) fn recovery_setup_blocker(&self) -> Option<&'static str> {
        if self.tpm_presence() == TpmPresence::Absent {
            Some("Recovery passphrase is unavailable: no TPM detected (templates stay plaintext).")
        } else if self.recovery.is_some_and(|r| r.encrypted && !r.key_present) {
            Some(
                "Template key is missing; use [t] Restore with your existing recovery passphrase or re-enroll on Faces.",
            )
        } else if self.enrolled_known() == Some(false) {
            Some("Enroll a face profile on Faces before setting a recovery passphrase.")
        } else {
            None
        }
    }

    /// True when local PAM write commands are disabled because this host is
    /// managed declaratively by NixOS (`R2-PARITY-017`).
    pub(in crate::tui) fn pam_writes_disabled_nixos(&self) -> bool {
        self.is_nixos || self.pam_plan.as_ref().is_some_and(|p| p.is_nixos)
    }

    /// Action key table for Login & Apps (`SC_PAM`), aligning Simple Mode
    /// wallet and recovery labels with the inline body rows.
    pub(in crate::tui) fn pam_screen_actions(&self) -> &'static [(&'static str, &'static str)] {
        let bw = self.bitwarden_setup_needed();
        // 0 = hidden, 1 = Connect Wallet, 2 = Manage Wallet
        let wallet = if !self.simple_pam_wallet_visible() {
            0u8
        } else if self.keyring_armed == Some(true) {
            2u8
        } else {
            1u8
        };
        // 0 = hidden, 1 = Set passphrase, 2 = Change passphrase, 3 = Restore template key
        let rec = if !self.simple_pam_recovery_visible() {
            0u8
        } else if self.simple_recovery_needs_restore() {
            3u8
        } else if self.recovery.is_some_and(|r| r.recovery_set) {
            2u8
        } else {
            1u8
        };
        if self.pam_writes_disabled_nixos() {
            return match (bw, wallet, rec) {
                (true, 1, 1) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Set passphrase…"),
                ],
                (true, 1, 2) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Change passphrase…"),
                ],
                (true, 1, 3) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Restore template key…"),
                ],
                (true, 1, _) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                ],
                (true, 2, 1) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                    ("c", "Set passphrase…"),
                ],
                (true, 2, 2) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                    ("c", "Change passphrase…"),
                ],
                (true, 2, 3) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                    ("c", "Restore template key…"),
                ],
                (true, 2, _) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                ],
                (true, _, 1) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("c", "Set passphrase…"),
                ],
                (true, _, 2) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("c", "Change passphrase…"),
                ],
                (true, _, 3) => &[
                    ("b", "Configure App Unlock…"),
                    ("s", "Show Status"),
                    ("c", "Restore template key…"),
                ],
                (true, _, _) => &[("b", "Configure App Unlock…"), ("s", "Show Status")],
                (false, 1, 1) => &[
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Set passphrase…"),
                ],
                (false, 1, 2) => &[
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Change passphrase…"),
                ],
                (false, 1, 3) => &[
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Restore template key…"),
                ],
                (false, 1, _) => &[("s", "Show Status"), ("a", "Connect Wallet…")],
                (false, 2, 1) => &[
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                    ("c", "Set passphrase…"),
                ],
                (false, 2, 2) => &[
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                    ("c", "Change passphrase…"),
                ],
                (false, 2, 3) => &[
                    ("s", "Show Status"),
                    ("a", "Manage Wallet…"),
                    ("c", "Restore template key…"),
                ],
                (false, 2, _) => &[("s", "Show Status"), ("a", "Manage Wallet…")],
                (false, _, 1) => &[("s", "Show Status"), ("c", "Set passphrase…")],
                (false, _, 2) => &[("s", "Show Status"), ("c", "Change passphrase…")],
                (false, _, 3) => &[("s", "Show Status"), ("c", "Restore template key…")],
                (false, _, _) => &[("s", "Show Status")],
            };
        }
        match (bw, wallet, rec) {
            (true, 1, 1) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
                ("c", "Set passphrase…"),
            ],
            (true, 1, 2) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
                ("c", "Change passphrase…"),
            ],
            (true, 1, 3) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
                ("c", "Restore template key…"),
            ],
            (true, 1, _) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
            ],
            (true, 2, 1) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
                ("c", "Set passphrase…"),
            ],
            (true, 2, 2) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
                ("c", "Change passphrase…"),
            ],
            (true, 2, 3) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
                ("c", "Restore template key…"),
            ],
            (true, 2, _) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
            ],
            (true, _, 1) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("c", "Set passphrase…"),
            ],
            (true, _, 2) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("c", "Change passphrase…"),
            ],
            (true, _, 3) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("c", "Restore template key…"),
            ],
            (true, _, _) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
            ],
            (false, 1, 1) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
                ("c", "Set passphrase…"),
            ],
            (false, 1, 2) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
                ("c", "Change passphrase…"),
            ],
            (false, 1, 3) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
                ("c", "Restore template key…"),
            ],
            (false, 1, _) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Connect Wallet…"),
            ],
            (false, 2, 1) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
                ("c", "Set passphrase…"),
            ],
            (false, 2, 2) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
                ("c", "Change passphrase…"),
            ],
            (false, 2, 3) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
                ("c", "Restore template key…"),
            ],
            (false, 2, _) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("a", "Manage Wallet…"),
            ],
            (false, _, 1) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("c", "Set passphrase…"),
            ],
            (false, _, 2) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("c", "Change passphrase…"),
            ],
            (false, _, 3) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
                ("c", "Restore template key…"),
            ],
            (false, _, _) => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
            ],
        }
    }

    /// Shared by the body, help and F6; never probes the host while drawing.
    pub(in crate::tui) fn bitwarden_setup_needed(&self) -> bool {
        self.heavy_known
            && matches!(
                self.heavy.as_ref(),
                Some(crate::bitwarden::TuiState::NeedsSetup)
            )
    }

    pub(in crate::tui) fn draw_pam(&self, f: &mut Frame, area: Rect) {
        let (left_area, inspector_area) =
            self.wide_split_layout(area, 94, Self::DETAILS_COLUMN_WIDTH);
        let wide = inspector_area.is_some();
        let area = Self::split_left_with_gutter(left_area, wide);
        if let Some(right_area) = inspector_area {
            let spec = self.pam_plan_inspector_spec();
            self.draw_inspector_pane(f, right_area, spec);
        }

        let theme = th();
        let row_w = if wide && area.width > 8 {
            usize::from(area.width.saturating_sub(2))
        } else {
            usize::from(area.width)
        };
        let secure_face = self.observed_ir_pair();
        let webcam_only = self.observed_webcam_only();
        let mut targets: Vec<PageTarget> = Vec::new();
        let mut lines = vec![
            section("PAM integration matrix"),
            Line::raw(format!("  {}", self.source_status(Source::Machine))),
        ];

        let nixos_pam = self.pam_writes_disabled_nixos();
        let mut installed: Vec<(
            &str,
            bool,
            Option<&'static str>,
            crate::pamwire::SurfaceReadState,
        )> = Vec::new();
        let mut absent: Vec<&str> = Vec::new();
        for (i, (label, present, wired)) in self.pam_cache.rows.iter().enumerate() {
            if *present {
                let mode = self.pam_cache.row_modes.get(i).copied().flatten();
                let read_state = self
                    .pam_cache
                    .row_read_states
                    .get(i)
                    .copied()
                    .unwrap_or(crate::pamwire::SurfaceReadState::Readable);
                installed.push((label.as_str(), *wired, mode, read_state));
            } else {
                absent.push(label.as_str());
            }
        }
        let remote_seat_blocked = |label: &str| -> bool {
            self.pam_plan.as_ref().is_some_and(|plan| {
                plan.surfaces.iter().any(|surface| {
                    surface.face_blocked
                        && (surface.id.eq_ignore_ascii_case(label)
                            || (label == "polkit (apps)" && surface.role == "polkit"))
                })
            })
        };

        let pam_role = |label: &str| -> &'static str {
            let lower = label.to_ascii_lowercase();
            if lower.contains("sudo") {
                "Elevation"
            } else if lower.contains("polkit") {
                "App prompts"
            } else if lower.contains("kde")
                || lower.contains("lock")
                || lower.contains("screensaver")
            {
                "Lock screen"
            } else if lower.contains("sddm")
                || lower.contains("gdm")
                || lower.contains("lightdm")
                || lower.contains("greetd")
            {
                "Greeter"
            } else {
                "Login"
            }
        };
        let pam_mode = |wired: bool, mode: Option<&str>| -> &'static str {
            if !wired {
                return "Password";
            }
            match mode {
                Some("face-first") => "Face-first",
                Some("on-demand") => "On-demand",
                Some("keyring") => "Keyring",
                Some("verify") => "Verify",
                _ => "Wired",
            }
        };

        let show_mode = row_w >= 54;
        let show_role = row_w >= 64;
        let unwired_badge = "[ ○ not wired ]";
        let unwired_badge_w = Line::raw(unwired_badge).width();
        let stat_w = if show_mode { 16usize } else { unwired_badge_w };
        let surf_w = if row_w >= 64 {
            18
        } else if row_w >= 54 {
            16
        } else {
            // Reserve the full `[ ○ not wired ]` badge plus 1-col separation
            // before spending width on the service name on narrow splits.
            row_w.saturating_sub(2 + unwired_badge_w + 1).clamp(6, 16)
        };
        let badge_gap = usize::from(!show_mode);
        let mode_w = 11usize;

        // Crisp column header row for the PAM Integration Matrix.
        let mut hdr_spans = vec![
            Span::styled(
                format!("  {:<surf_w$}", fit_columns("Surface", surf_w)),
                theme.muted_style().add_modifier(Modifier::BOLD),
            ),
            Span::raw(" ".repeat(badge_gap)),
            Span::styled(
                format!("{:<stat_w$}", "Status"),
                theme.muted_style().add_modifier(Modifier::BOLD),
            ),
        ];
        if show_mode {
            hdr_spans.push(Span::styled(
                format!("{:<mode_w$}", "Mode"),
                theme.muted_style().add_modifier(Modifier::BOLD),
            ));
        }
        if show_role {
            hdr_spans.push(Span::styled(
                "Role",
                theme.muted_style().add_modifier(Modifier::BOLD),
            ));
        }
        lines.push(clip_line(Line::from(hdr_spans), row_w));

        let reveal_selected = self.pam_reveal.replace(false);
        let mut reveal = None;
        let total_sel = installed.len() + usize::from(!absent.is_empty());
        let clamped_sel = if total_sel == 0 {
            usize::MAX
        } else {
            self.pam_sel.min(total_sel.saturating_sub(1))
        };

        if installed.is_empty() && absent.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No PAM services observed yet.",
                theme.muted_style(),
            )));
        }

        let mut any_unreadable = false;
        let mut any_non_utf8 = false;
        let mut any_remote_seat_excluded = false;
        let mut has_cosmic_ondemand = false;
        let mut has_standard_ondemand = false;

        for (idx, &(label, wired, mode, read_state)) in installed.iter().enumerate() {
            use crate::pamwire::SurfaceReadState;
            let is_sel = idx == clamped_sel;
            let row_line_idx = lines.len();
            let blocked_remote = remote_seat_blocked(label);
            if blocked_remote {
                any_remote_seat_excluded = true;
            }
            match read_state {
                SurfaceReadState::Unreadable => any_unreadable = true,
                SurfaceReadState::NonUtf8 => any_non_utf8 = true,
                SurfaceReadState::Readable => {}
            }
            if wired && mode == Some("on-demand") {
                if label.eq_ignore_ascii_case("cosmic-greeter") {
                    has_cosmic_ondemand = true;
                } else {
                    has_standard_ondemand = true;
                }
            }
            let lead = if is_sel {
                if theme.uses_surface_elevation() {
                    Span::styled(
                        "▎ ",
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled("› ", Style::new().add_modifier(Modifier::BOLD))
                }
            } else {
                Span::raw("  ")
            };
            let surf_span = Span::styled(
                fit_columns(label, surf_w),
                if is_sel {
                    Style::new().add_modifier(Modifier::BOLD)
                } else {
                    Style::new()
                },
            );
            let badge_start = 2 + surf_w + badge_gap;
            let badge_end = badge_start + unwired_badge_w;
            let badge_fits_completely = badge_end <= row_w;
            let (status_span, mode_text, mode_style) = match read_state {
                SurfaceReadState::Unreadable => (
                    Span::styled(
                        fit_columns("⚠ unverified", stat_w),
                        Style::new().fg(theme.warn),
                    ),
                    "Unreadable",
                    Style::new().fg(theme.warn),
                ),
                SurfaceReadState::NonUtf8 if wired => (
                    Span::styled(
                        fit_columns("⚠ wired*", stat_w),
                        Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
                    ),
                    "Non-UTF-8",
                    Style::new().fg(theme.warn),
                ),
                SurfaceReadState::NonUtf8 => (
                    Span::styled(
                        fit_columns("⚠ unverified", stat_w),
                        Style::new().fg(theme.warn),
                    ),
                    "Non-UTF-8",
                    Style::new().fg(theme.warn),
                ),
                SurfaceReadState::Readable if wired => (
                    Span::styled(
                        fit_columns("[ ● wired ]", stat_w),
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ),
                    pam_mode(true, mode),
                    Style::new().fg(theme.accent),
                ),
                SurfaceReadState::Readable if blocked_remote => (
                    Span::styled(
                        fit_columns("○ remote-seat", stat_w),
                        Style::new().fg(theme.warn),
                    ),
                    "Excluded",
                    Style::new().fg(theme.warn),
                ),
                SurfaceReadState::Readable if nixos_pam => (
                    Span::styled(fit_columns("○ not wired", stat_w), theme.muted_style()),
                    pam_mode(false, mode),
                    theme.muted_style(),
                ),
                SurfaceReadState::Readable if badge_fits_completely => {
                    let lower = label.to_ascii_lowercase();
                    let key = if lower.contains("sudo") {
                        KeyCode::Char('u')
                    } else if lower.contains("polkit") {
                        KeyCode::Char('p')
                    } else {
                        KeyCode::Char('w')
                    };
                    targets.push(PageTarget {
                        line: row_line_idx,
                        columns: Some((badge_start as u16, badge_end as u16)),
                        click: Click::Key(key),
                    });
                    (
                        Span::styled(fit_columns(unwired_badge, stat_w), theme.muted_style()),
                        pam_mode(false, mode),
                        theme.muted_style(),
                    )
                }
                SurfaceReadState::Readable => (
                    // Ultra-narrow viewport: never expose a truncated inline button.
                    Span::styled("○ not wired", theme.muted_style()),
                    pam_mode(false, mode),
                    theme.muted_style(),
                ),
            };
            let mut spans = vec![lead, surf_span];
            if badge_gap > 0 {
                spans.push(Span::raw(" ".repeat(badge_gap)));
            }
            spans.push(status_span);
            if show_mode {
                spans.push(Span::styled(fit_columns(mode_text, mode_w), mode_style));
            }
            if show_role {
                spans.push(Span::styled(pam_role(label), theme.muted_style()));
            }
            let mut line = clip_line(Line::from(spans), row_w);
            if is_sel {
                let pad = row_w.saturating_sub(line.width());
                line.spans.push(Span::raw(" ".repeat(pad)));
                line = line.style(list_selection_style());
            }
            targets.push(PageTarget::whole(row_line_idx, Click::PamRow(idx)));
            lines.push(line);
            if reveal_selected && is_sel {
                reveal = Some(row_line_idx..lines.len());
            }
        }

        // Interactive collapsible uninstalled surfaces disclosure row
        // (`▸ N uninstalled hidden` / `▾ N uninstalled shown`).
        if !absent.is_empty() {
            let toggle_idx = installed.len();
            let is_sel = toggle_idx == clamped_sel;
            let row_line_idx = lines.len();
            let glyph = if self.pam_show_uninstalled {
                "▾"
            } else {
                "▸"
            };
            let state_word = if self.pam_show_uninstalled {
                "shown"
            } else {
                "hidden"
            };
            let lead = if is_sel && theme.uses_surface_elevation() {
                Span::styled(
                    "▎ ",
                    Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                )
            } else if is_sel {
                Span::styled("› ", Style::new().add_modifier(Modifier::BOLD))
            } else {
                Span::raw("  ")
            };
            let mut toggle_line = clip_line(
                Line::from(vec![
                    lead,
                    Span::styled(
                        format!("{glyph} {} uninstalled {state_word}", absent.len()),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        if self.pam_show_uninstalled {
                            "  (Enter or click to collapse)"
                        } else {
                            "  (Enter or click to inspect)"
                        },
                        theme.muted_style(),
                    ),
                ]),
                row_w,
            );
            if is_sel {
                let pad = row_w.saturating_sub(toggle_line.width());
                toggle_line.spans.push(Span::raw(" ".repeat(pad)));
                toggle_line = toggle_line.style(list_selection_style());
            }
            targets.push(PageTarget::whole(row_line_idx, Click::TogglePamUninstalled));
            lines.push(toggle_line);

            if self.pam_show_uninstalled {
                for name in &absent {
                    let mut spans = vec![
                        Span::raw("    "),
                        Span::styled(
                            fit_columns(name, surf_w.saturating_sub(2)),
                            theme.muted_style(),
                        ),
                        Span::styled(fit_columns("○ not installed", stat_w), theme.muted_style()),
                    ];
                    if show_mode {
                        spans.push(Span::styled(fit_columns("-", mode_w), theme.muted_style()));
                    }
                    if show_role {
                        spans.push(Span::styled(pam_role(name), theme.muted_style()));
                    }
                    lines.push(clip_line(Line::from(spans), row_w));
                }
            }
            if reveal_selected && is_sel {
                reveal = Some(row_line_idx..lines.len());
            }
        }

        // Read-state, governance, and on-demand trigger notices (`R2-PARITY-015/016/017`).
        if any_unreadable {
            lines.push(Line::from(Span::styled(
                "  ⚠ Unreadable PAM file(s): wiring is unverified without administrator access; run `sudo irlume login status`.",
                Style::new().fg(theme.warn),
            )));
        }
        if any_non_utf8 {
            lines.push(Line::from(Span::styled(
                "  ⚠ Non-UTF-8 PAM file(s): parsed lossily (*); inspect with `sudo irlume login status` before modifying.",
                Style::new().fg(theme.warn),
            )));
        }
        if any_remote_seat_excluded {
            lines.push(Line::from(Span::styled(
                "  ⚠ Governed remote-seat exclusion: face login is excluded on LightDM while remote seats are configured; password login remains.",
                Style::new().fg(theme.warn),
            )));
        }
        if has_cosmic_ondemand {
            lines.push(Line::from(Span::styled(
                "  On-demand (COSMIC): type `yes` at the hidden password prompt to start face verification, or enter your password.",
                theme.muted_style(),
            )));
        }
        if has_standard_ondemand {
            lines.push(Line::from(Span::styled(
                "  On-demand: leave password empty and press Enter to start face verification, or enter your password.",
                theme.muted_style(),
            )));
        }
        if nixos_pam {
            lines.push(Line::from(Span::styled(
                "  NixOS manages PAM declaratively; local PAM edits are disabled on this host.",
                Style::new().fg(theme.warn),
            )));
            lines.push(Line::from(Span::styled(
                format!("  {}", crate::nixos::PAM_POINTER),
                theme.muted_style(),
            )));
        }

        // The #200 advisory, same walk as `login status`: a wired greeter
        // whose released password nothing turns into an open wallet.
        for w in &self.pam_cache.handoffs {
            let detail = match w.auth_only {
                Some(m) => format!(
                    "  ⚠ {}: {m} reads the password but has no session line; the wallet will still prompt",
                    w.service
                ),
                None => format!(
                    "  ⚠ {}: nothing reads the released password; the wallet will still prompt",
                    w.service
                ),
            };
            lines.push(Line::from(Span::styled(detail, Style::new().fg(theme.err))));
        }

        // LSM row is distro-aware: SELinux or AppArmor (`R2-DIAG-BUG-019`).
        if self.pam_cache.selinux_present {
            let sel = match self.pam_cache.selinux {
                Some(true) => Span::styled("● loaded", Style::new().fg(theme.ok)),
                Some(false) => Span::styled("✕ not loaded", Style::new().fg(theme.err)),
                None => Span::styled("unknown (needs root)", theme.muted_style()),
            };
            lines.push(Line::from(vec![
                Span::raw(format!("  {:<16}", "SELinux module")),
                sel,
            ]));
        } else {
            use crate::tui::observations::AppArmorProfilePresence;
            let aa = self.health.as_ref().and_then(|h| h.apparmor.as_deref());
            let profile = self.pam_cache.observed_apparmor_profile();
            let val = match aa {
                Some(l) if l.contains("unconfined") => Some(match profile {
                    AppArmorProfilePresence::Present(path) => Span::styled(
                        format!("⚠ daemon UNCONFINED (profile at {path} not loaded)"),
                        Style::new().fg(theme.err),
                    ),
                    AppArmorProfilePresence::Absent => Span::styled(
                        "⚠ daemon UNCONFINED (no irlume AppArmor profile installed)",
                        Style::new().fg(theme.warn),
                    ),
                    AppArmorProfilePresence::Unknown => Span::styled(
                        "⚠ daemon UNCONFINED (profile presence unverified)",
                        Style::new().fg(theme.warn),
                    ),
                }),
                Some(l) if l.contains("(complain)") => Some(Span::styled(
                    "◐ profile loaded in complain mode (not enforcing)",
                    Style::new().fg(theme.warn),
                )),
                Some(l) if l.contains("(enforce)") => Some(Span::styled(
                    "● daemon confined (enforce)",
                    Style::new().fg(theme.ok),
                )),
                Some(l) => Some(Span::styled(
                    format!(
                        "◐ daemon AppArmor state: {} (confinement mode unconfirmed)",
                        printable(l)
                    ),
                    Style::new().fg(theme.warn),
                )),
                None if self.pam_cache.apparmor_enabled => Some(match profile {
                    AppArmorProfilePresence::Present(_) => Span::styled(
                        "irlume profile on disk (runtime confinement unobserved)",
                        theme.muted_style(),
                    ),
                    AppArmorProfilePresence::Absent => {
                        Span::styled("active; no irlume profile on disk", theme.muted_style())
                    }
                    AppArmorProfilePresence::Unknown => Span::styled(
                        "active; irlume profile presence unverified",
                        theme.muted_style(),
                    ),
                }),
                None => None,
            };
            if let Some(val) = val {
                lines.push(Line::from(vec![
                    Span::raw(format!("  {:<16}", "AppArmor")),
                    val,
                ]));
            }
        }

        if !wide {
            lines.push(Line::raw(""));
            if secure_face {
                lines.push(Line::from(Span::styled(
                    "  IR greeter can TPM-unseal password; at sudo/apps type yes for one face attempt (unless hands-free). Services always fail-safe to the password.",
                    theme.muted_style(),
                )));
                lines.push(Line::from(Span::styled(
                    "  On-demand greeters: leave password empty and press Enter (COSMIC: type yes).",
                    theme.muted_style(),
                )));
            } else if webcam_only {
                lines.push(Line::from(Span::styled(
                    "  RGB-only: face is not accepted for login.",
                    theme.muted_style(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Works on supported lock screens after you sign in; password remains the fallback.",
                    theme.muted_style(),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "  Hardware tier unknown (observation unavailable); password remains the fallback.",
                    theme.muted_style(),
                )));
            }
        }

        if !self.heavy_known {
            lines.push(Line::from(Span::styled(
                "  Bitwarden status unknown (background observation pending)",
                theme.muted_style(),
            )));
        } else if self.bitwarden_setup_needed() {
            lines.push(Line::from(vec![
                Span::raw("  Bitwarden   "),
                Span::styled("○ Set up Bitwarden", Style::new().fg(theme.accent)),
                Span::styled(
                    "  (installs its polkit action for system authentication)",
                    theme.muted_style(),
                ),
            ]));
        }

        lines.push(Line::raw(""));
        let mut buttons = Vec::new();
        if !nixos_pam {
            buttons.push(widgets::ActionButton::primary("w", "Connect Login"));
            buttons.push(widgets::ActionButton::secondary("u", "Wire Sudo"));
            buttons.push(widgets::ActionButton::secondary("p", "Wire Apps"));
        }
        if self.bitwarden_setup_needed() {
            buttons.push(widgets::ActionButton::secondary("b", "Set up Bitwarden"));
        }
        buttons.push(if nixos_pam {
            widgets::ActionButton::primary("s", "Show Full Status")
        } else {
            widgets::ActionButton::secondary("s", "Show Full Status")
        });
        if !nixos_pam {
            buttons.push(widgets::ActionButton::destructive("x", "Unwire All"));
        }
        self.push_action_bar_lines(
            &mut lines,
            &mut targets,
            &buttons,
            u16::try_from(row_w).unwrap_or(u16::MAX),
            2,
            false,
        );

        match &self.heavy {
            Some(crate::bitwarden::TuiState::Ready) => {
                let hint = if secure_face {
                    "  (turn on \"unlock with system authentication\"; if prompted, type yes for one face attempt)"
                } else {
                    "  (turn on \"unlock with system authentication\")"
                };
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::raw("  Bitwarden   "),
                    Span::styled("● polkit action installed", Style::new().fg(theme.ok)),
                    Span::styled(hint, theme.muted_style()),
                ]));
            }
            Some(crate::bitwarden::TuiState::SnapMissing) => {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::raw("  Bitwarden   "),
                    Span::styled("○ snap action missing", Style::new().fg(theme.warn)),
                    Span::styled(
                        "  run: sudo snap connect bitwarden:polkit",
                        theme.muted_style(),
                    ),
                ]));
            }
            _ => {}
        }

        // In Simple Mode, surface Password Wallet and Recovery essentials inline.
        let show_wallet = self.simple_pam_wallet_visible();
        let show_recovery = self.simple_pam_recovery_visible();
        if show_wallet || show_recovery {
            lines.push(Line::raw(""));
            lines.push(section("Wallet & recovery"));
            if show_wallet {
                let wallet_state = match self.keyring_armed {
                    Some(true) if self.keyring_kind.is_none() => {
                        Span::styled("⚠ armed (kind unknown)", Style::new().fg(theme.warn))
                    }
                    Some(true) => Span::styled("● armed", Style::new().fg(theme.ok)),
                    Some(false) => Span::styled("○ not armed", theme.muted_style()),
                    None => Span::styled("◐ unknown", Style::new().fg(theme.warn)),
                };
                let btn_lbl = format!("[a] {}", self.simple_wallet_action_label());
                let prefix = Span::raw("  Password Wallet  ");
                let sep = Span::raw("  ");
                let start = (prefix.width() + wallet_state.width() + sep.width()) as u16;
                let end = start.saturating_add(btn_lbl.len() as u16);
                targets.push(PageTarget {
                    line: lines.len(),
                    columns: Some((start, end)),
                    click: Click::Key(KeyCode::Char('a')),
                });
                lines.push(Line::from(vec![
                    prefix,
                    wallet_state,
                    sep,
                    Span::styled(btn_lbl, Style::new().fg(theme.accent)),
                ]));
            }
            if show_recovery {
                let rec_set = self
                    .recovery
                    .is_some_and(|r| r.encrypted && r.recovery_set && r.key_present);
                let rec_state = match self.recovery {
                    Some(_) if rec_set => {
                        Span::styled("● passphrase set", Style::new().fg(theme.ok))
                    }
                    Some(r) if r.encrypted && !r.key_present => {
                        Span::styled("✕ key missing", Style::new().fg(theme.err))
                    }
                    Some(r) if r.recovery_set => Span::styled(
                        "⚠ passphrase set · not encrypted",
                        Style::new().fg(theme.warn),
                    ),
                    Some(_) => Span::styled("○ not set", theme.muted_style()),
                    None => Span::styled("◐ unknown", Style::new().fg(theme.warn)),
                };
                let btn_lbl = format!("[c] {}", self.simple_recovery_action_label());
                let prefix = Span::raw("  Recovery backup  ");
                let sep = Span::raw("  ");
                let start = (prefix.width() + rec_state.width() + sep.width()) as u16;
                let end = start.saturating_add(btn_lbl.len() as u16);
                targets.push(PageTarget {
                    line: lines.len(),
                    columns: Some((start, end)),
                    click: Click::Key(KeyCode::Char('c')),
                });
                lines.push(Line::from(vec![
                    prefix,
                    rec_state,
                    sep,
                    Span::styled(btn_lbl, Style::new().fg(theme.accent)),
                ]));
            }
        }
        self.draw_page_paragraph(f, area, lines, &targets, reveal);
        self.register_page_row_hit(area, PageRowHit::LoginService);
    }

    /// Wide-viewport right-hand Live PAM Plan Preview Inspector powered by the
    /// off-thread read-only `pamwire::preview_plan_with_wants` worker.
    fn pam_plan_inspector_spec(&self) -> widgets::InspectorSpec {
        use crate::pamwire::PlannedChange;
        use widgets::InspectorItem;

        let theme = th();
        let mut items = vec![InspectorItem::Section("Live PAM plan preview".into())];
        if let Some(plan) = &self.pam_plan {
            let stale_or_refreshing = self.pam_plan_load.is_some()
                || self.freshness.cycle(Worker::PamPlan).pending()
                || !self.pam_plan_observations_usable();
            if stale_or_refreshing {
                let note = if self.pam_plan_observations_usable() {
                    "  ◐ Previous preview (refreshing…)"
                } else {
                    "  ◐ Previous preview (waiting for current observations…)"
                };
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(note, Style::new().fg(theme.warn))),
                    indent: 2,
                    action: None,
                    required: false,
                });
            }
            if plan.is_nixos {
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(
                        "  NixOS manages PAM declaratively via services.irlume (local PAM edits are disabled on this host).",
                        Style::new().fg(theme.warn),
                    )),
                    indent: 2,
                    action: None,
                    required: false,
                });
            } else {
                let surface_present = |s: &crate::pamwire::PlannedSurface| -> bool {
                    if matches!(s.change, PlannedChange::NotInstalled) {
                        return false;
                    }
                    if matches!(s.change, PlannedChange::NotWired)
                        && !s.state.is_empty()
                        && s.state
                            .split_whitespace()
                            .all(|part| part == crate::logintx::ABSENT)
                    {
                        return false;
                    }
                    true
                };
                let writes = plan
                    .surfaces
                    .iter()
                    .filter(|s| surface_present(s) && s.change.writes())
                    .count();
                let installed = plan.surfaces.iter().filter(|s| surface_present(s)).count();
                let already_correct = plan
                    .surfaces
                    .iter()
                    .filter(|s| {
                        surface_present(s) && matches!(s.change, PlannedChange::AlreadyCorrect)
                    })
                    .count();
                let unreadable = plan.unreadable.len();

                let summary = if installed == 0 && unreadable > 0 {
                    format!(
                        "Could not read {unreadable} PAM stack(s) without administrator privileges ({}); run sudo irlume login status to inspect.",
                        plan.unreadable.join(", ")
                    )
                } else if installed == 0 {
                    "No supported PAM login surfaces detected on this host.".to_string()
                } else if writes > 0 {
                    format!(
                        "{writes} of {installed} detected login surface(s) would change on Wire."
                    )
                } else if unreadable == 0 && already_correct == installed {
                    format!("All {installed} detected login surface(s) are already wired.")
                } else if already_correct > 0 {
                    let other = installed.saturating_sub(already_correct);
                    format!(
                        "{already_correct} of {installed} surface(s) already wired; {other} unchanged (not wanted, kept override, or missing anchor)."
                    )
                } else {
                    format!(
                        "{installed} detected surface(s): none would be written by Wire (not wanted by current method/hardware, kept override, or missing anchor)."
                    )
                };
                let summary_style = if unreadable > 0 && installed == 0 {
                    Style::new().fg(theme.warn)
                } else {
                    theme.muted_style()
                };
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(format!("  {summary}"), summary_style)),
                    indent: 2,
                    action: None,
                    required: false,
                });
                if unreadable > 0 && installed > 0 {
                    items.push(InspectorItem::Text {
                        line: Line::from(Span::styled(
                            format!(
                                "  ⚠ Unreadable without root: {}",
                                plan.unreadable.join(", ")
                            ),
                            Style::new().fg(theme.warn),
                        )),
                        indent: 2,
                        action: None,
                        required: false,
                    });
                }
                items.push(InspectorItem::Blank);
                for surface in &plan.surfaces {
                    if !surface_present(surface) {
                        continue;
                    }
                    let (label, style) = match surface.change {
                        PlannedChange::AlreadyCorrect => {
                            ("● already wired", Style::new().fg(theme.ok))
                        }
                        PlannedChange::Wire => {
                            ("+ wire in place (backup)", Style::new().fg(theme.accent))
                        }
                        PlannedChange::MaterializeOverride => {
                            ("+ create /etc override", Style::new().fg(theme.accent))
                        }
                        PlannedChange::RewireOverride => {
                            ("~ update override", Style::new().fg(theme.accent))
                        }
                        PlannedChange::KeepEditedOverride if surface.kept => {
                            ("⚠ custom override kept", Style::new().fg(theme.warn))
                        }
                        PlannedChange::KeepEditedOverride => {
                            ("● custom override kept", Style::new().fg(theme.ok))
                        }
                        PlannedChange::RemoveOverride | PlannedChange::RestoreBackup => {
                            ("- restore original", Style::new().fg(theme.warn))
                        }
                        PlannedChange::StripInPlace => {
                            ("- remove irlume lines", Style::new().fg(theme.warn))
                        }
                        PlannedChange::NoAnchor => {
                            ("⚠ no PAM anchor found", Style::new().fg(theme.warn))
                        }
                        PlannedChange::NotWired => ("○ not wired", theme.muted_style()),
                        PlannedChange::NotInstalled => continue,
                    };
                    let suffix = if surface.face_blocked {
                        " (blocked by remote seats)"
                    } else {
                        ""
                    };
                    items.push(InspectorItem::Kv {
                        label: surface.id.to_string(),
                        value: format!("{label}{suffix}"),
                        value_style: style,
                    });
                }
                for name in &plan.unreadable {
                    items.push(InspectorItem::Kv {
                        label: (*name).to_string(),
                        value: "◐ unreadable (needs root)".to_string(),
                        value_style: Style::new().fg(theme.warn),
                    });
                }
            }
        } else if self.pam_plan_load.is_some() {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Inspecting PAM surfaces (read-only)…",
                    Style::new().fg(theme.warn),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        } else if !self.pam_plan_observations_usable() {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  PAM plan preview unavailable until daemon and hardware observations are current.",
                    Style::new().fg(theme.warn),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        } else {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  PAM preview pending; read-only and never modifies files.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        }

        items.push(InspectorItem::Blank);
        items.push(InspectorItem::Section("How Surfaces Work".into()));
        if self.observed_ir_pair() {
            items.push(InspectorItem::Kv {
                label: "Greeter".into(),
                value: "Face can TPM-unseal password for your configured wallet. On-demand uses empty Enter (COSMIC: type yes); face-first scans immediately.".into(),
                value_style: Style::new(),
            });
            items.push(InspectorItem::Kv {
                label: "Sudo & apps".into(),
                value: "Type yes for one face attempt at sudo/polkit prompts (unless hands-free)."
                    .into(),
                value_style: Style::new(),
            });
            items.push(InspectorItem::Kv {
                label: "Lock screen".into(),
                value: "Face verification only; no wallet release.".into(),
                value_style: Style::new(),
            });
        } else if self.observed_webcam_only() {
            items.push(InspectorItem::Kv {
                label: "Greeter".into(),
                value: "RGB-only is not accepted for initial sign-in.".into(),
                value_style: Style::new().fg(theme.warn),
            });
            items.push(InspectorItem::Kv {
                label: "Lock screen".into(),
                value: "Supported after you sign in with your password.".into(),
                value_style: Style::new(),
            });
        } else {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Hardware tier unknown (observation unavailable); password remains the fallback.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        }

        items.push(InspectorItem::Blank);
        items.push(InspectorItem::Section("Fail-safe guarantee".into()));
        items.push(InspectorItem::Text {
            line: Line::from(Span::styled(
                "  Password login stays wired as the fallback when face verification fails or is unavailable.",
                Style::new().fg(theme.ok),
            )),
            indent: 2,
            action: None,
            required: false,
        });
        if !self.pam_writes_disabled_nixos() {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  Disconnect removes managed irlume PAM wiring across configured scopes.",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            });
        }

        widgets::InspectorSpec::new(items).with_label_width(14)
    }
}
