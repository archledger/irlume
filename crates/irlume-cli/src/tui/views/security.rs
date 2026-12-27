// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Login & Apps, Password Wallet, Recovery, Diagnostics, and Preferences views.

use crate::tui::*;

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
        lines.push(Line::raw(""));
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
                lines.push(Line::raw(format!("  Configured: {configured}")));
                lines.push(Line::raw(format!("  Active: {active}")));
                lines.push(Line::raw(match (snapshot.litert, self.backend.tier(now)) {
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
                }));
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
            Err(reason) => {
                lines.push(Line::raw(format!("  Configured: {reason}")));
                lines.push(Line::raw("  Active: unconfirmed"));
                lines.push(Line::raw("  LiteRT: eligibility not confirmed."));
            }
        }
        let target = self.backend.target(now);
        let label = match target {
            Ok(Backend::Hybrid) => "Restore Hybrid (asks first)",
            Ok(Backend::LiteRt) => "Select LiteRT (asks first)",
            Err(_) => "Change unavailable (details)",
        };
        push_page_actions(lines, actions, &[("s", label)]);
        if target.is_err() {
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
            SC_KEYRING => self.keyring_armed.is_none() || !self.source_usable(Source::Machine),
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
        let mut targets = Vec::new();
        // None = RecoveryStatus never answered. The old default here claimed
        // "plaintext at rest" and "No TPM" about templates that are encrypted
        // on a TPM machine, one Tab away from the Keyring tab saying "TPM
        // ● present"; a failed read establishes nothing (docs/reference/MACHINE-API.md).
        let unknown = || {
            Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Recovery)),
                Style::new().fg(th().warn),
            )
        };
        let enc = match self.recovery {
            Some(r) if r.encrypted && r.key_present => Span::styled(
                "● encrypted",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(r) if r.encrypted => Span::styled(
                if r.recovery_set {
                    "⚠ encrypted, TEMPLATE KEY MISSING (restore with passphrase)"
                } else {
                    "⚠ encrypted, TEMPLATE KEY MISSING (re-enroll; no recovery set)"
                },
                Style::new().fg(th().err).add_modifier(Modifier::BOLD),
            ),
            Some(_) => Span::styled("○ plaintext at rest", th().muted_style()),
            None => unknown(),
        };
        let rec = match self.recovery {
            Some(r) if r.recovery_set => Span::styled(
                "● set",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(_) => Span::styled("○ not set", th().muted_style()),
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
        self.push_unanswered_remedy(&mut lines, &mut targets, area.width);
        lines.extend([
            Line::raw(""),
            Line::from(Span::styled(
                "  A recovery passphrase backs up the face-template key, the manual",
                th().muted_style(),
            )),
            Line::from(Span::styled(
                "  backstop after a TPM clear, firmware/dbx update, or disk move.",
                th().muted_style(),
            )),
            Line::raw(""),
        ]);
        match self.recovery {
            Some(r) if !r.tpm_present => {
                lines.push(Line::from(Span::styled(
                    "  No TPM on this host: templates stay plaintext; recovery N/A.",
                    Style::new().fg(th().err),
                )));
            }
            Some(r) if r.encrypted && !r.key_present => {
                lines.push(Line::raw(if r.recovery_set {
                    "  Restore the existing backup; the passphrase is entered privately."
                } else {
                    "  No template key or recovery backup remains. Open Faces to re-enroll."
                }));
            }
            Some(r) if r.encrypted && !r.recovery_set => {
                lines.push(Line::from(Span::styled(
                    "  ⚠ No backstop: set one now, or a broken seal means re-enrolling.",
                    Style::new().fg(th().err),
                )));
            }
            Some(_) | None => {}
        }
        lines.push(Line::raw(""));
        push_action_row(
            &mut lines,
            &mut targets,
            &[("s", "set passphrase"), ("t", "restore"), ("f", "forget")],
            area.width,
        );
        self.draw_page_paragraph(f, area, lines, &targets, None);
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
        let mut targets = Vec::new();
        let armed = self.keyring_armed.unwrap_or(false);
        let status = match self.keyring_armed {
            Some(true) => Span::styled(
                "● armed",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(false) => Span::styled("○ not armed", th().muted_style()),
            None => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(th().warn),
            ),
        };
        let tpm = self.probes.tpm_present;
        let mut lines = vec![
            section("TPM keyring unlock"),
            Line::raw(format!("  wallet {}", self.source_status(Source::Wallet))),
            Line::from(vec![Span::raw("  state     "), status]),
        ];
        // WHAT is sealed, not just whether something is. A GNOME token means
        // this user's password no longer opens that keyring on its own, which
        // is not a thing to leave them to discover at a prompt.
        if armed {
            use irlume_common::KeyringSecretKind as K;
            let (what, note) = match self.keyring_kind {
                Some(K::LoginPassword) => ("login password", ""),
                Some(K::KdeWalletKey) => ("KDE wallet key", " (a typed password still opens it)"),
                Some(K::GnomeKeyringToken) => (
                    "GNOME keyring token",
                    // `[f]` runs the CLI's `keyring forget`, which refuses
                    // this kind.
                    " (after a completed arm your password alone does not open it; token disarm \
                     is currently unavailable)",
                ),
                None => ("unreported by this daemon", ""),
            };
            lines.push(Line::from(vec![
                Span::raw("  sealed    "),
                Span::raw(what.to_string()),
                Span::styled(note.to_string(), th().muted_style()),
            ]));
            if let Some(notice) = self.token_upgrade_notice() {
                lines.push(Line::from(Span::styled(
                    format!("  ⚠ {}", notice.advice(&self.user)),
                    Style::new().fg(th().warn),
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
                // The check ran and the daemon gave no verdict.
                (Some(at), None) => format!(
                    "unknown (the check {}s ago gave no verdict)",
                    now.saturating_duration_since(at).as_secs()
                ),
                (None, _) => "unknown (not checked yet)".into(),
            };
            lines.push(Line::from(vec![
                Span::raw("  PCR check "),
                Span::styled(drift, th().muted_style()),
            ]));
        }
        // The envelope's policy tier when the daemon reports it, in words:
        // its text also carries the pcrlock NV index, an identifier, which
        // F4 lists instead (ADR-0030 §1.10). The static text is the
        // pre-KeyringInfo default; it only applies once the daemon has
        // ANSWERED (an old daemon, or a fresh arm landing on the literal
        // tier). Unanswered, it read as this machine's binding.
        let binding = match (&self.keyring_policy, self.keyring_armed) {
            (Some(p), _) => Span::styled(
                seal_tier_label(p).unwrap_or_else(|| {
                    "tier not recognized; full text under current observations".into()
                }),
                th().muted_style(),
            ),
            (None, None) => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(th().warn),
            ),
            (None, Some(true)) => Span::styled("policy unreported by daemon", th().muted_style()),
            (None, Some(false)) => {
                Span::styled("not armed; tier decided at arm time", th().muted_style())
            }
        };
        lines.extend([
            Line::from(vec![
                Span::raw("  TPM       "),
                if !self.source_usable(Source::Machine) {
                    Span::styled(
                        if self
                            .freshness
                            .observation(Source::Machine)
                            .last_request_failed()
                        {
                            "◐ unknown (system checks did not finish)"
                        } else if self.probes_landed {
                            "◐ unknown (system checks out of date)"
                        } else {
                            "◐ unknown (system checks pending)"
                        },
                        Style::new().fg(th().warn),
                    )
                } else if tpm {
                    Span::styled("● present", Style::new().fg(th().ok))
                } else {
                    Span::styled("✕ none", Style::new().fg(th().err))
                },
            ]),
            Line::from(vec![Span::raw("  binding   "), binding]),
        ]);
        // A fact above that reads unknown says why; its remedy is this
        // action row (ADR-0030 §1.6). `r` here re-reads the wallet and the
        // machine checks and re-runs the PCR check.
        self.push_unanswered_remedy(&mut lines, &mut targets, area.width);
        lines.push(Line::raw(""));
        // The unlock trigger depends on this box's hardware.
        if self.caps.ir_pair {
            lines.push(Line::from(Span::styled(
                "  At a face login the daemon unseals that secret and delivers it,",
                th().muted_style(),
            )));
            lines.push(Line::from(Span::styled(
                "  so your wallet opens with no prompt.",
                th().muted_style(),
            )));
        } else if self.fp_present {
            lines.push(Line::from(Span::styled(
                "  At a fingerprint login the daemon unseals that secret (ADR-0003)",
                th().muted_style(),
            )));
            lines.push(Line::from(Span::styled(
                "  and delivers it, so your wallet opens with no prompt.",
                th().muted_style(),
            )));
        }
        lines.push(Line::raw(""));
        let tier2 = self
            .keyring_policy
            .as_deref()
            .is_some_and(|p| p.contains("Tier 2"));
        if armed {
            if tier2 {
                lines.push(Line::from(Span::styled(
                    "  Tier 2 seal (survives kernel updates). After a firmware or Secure",
                    th().muted_style(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Boot change, the boot measurements move; refreshing the pcrlock",
                    th().muted_style(),
                )));
                lines.push(Line::from(Span::styled(
                    "  policy keeps face unlock working (no re-arm needed).",
                    th().muted_style(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Resealing re-binds the same password to the current TPM state.",
                    th().muted_style(),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "  ⚠ if a firmware/dbx update moves the bound PCRs, unseal fails;",
                    Style::new().fg(th().warn),
                )));
                lines.push(Line::from(Span::styled(
                    "    resealing re-binds to the current PCRs with the same password.",
                    th().muted_style(),
                )));
            }
            // The action row's labels are short; the prose says what re-arm
            // is for. Only a sealed login password goes stale when it changes.
            if self.keyring_kind == Some(irlume_common::KeyringSecretKind::LoginPassword) {
                lines.push(Line::from(Span::styled(
                    "  Re-arm after a login password change so the new password is sealed.",
                    th().muted_style(),
                )));
            }
        } else if self.keyring_armed == Some(false) {
            // Only an OBSERVED not-armed earns this line; with the daemon
            // unreachable the state row above already says unknown, and
            // "won't open your wallet" would contradict it.
            let how = if self.caps.ir_pair {
                "face"
            } else {
                "fingerprint"
            };
            lines.push(Line::from(Span::styled(
                format!("  Not armed; {how} login won't open your wallet yet."),
                th().muted_style(),
            )));
        }
        lines.push(Line::raw(""));
        // One action row (ADR-0030 §1.4), in `screen_actions`' order so the
        // F6 walk moves left to right. Reseal and the PCR check need a seal
        // that exists, so `b` and `d` show once armed; `p` refreshes the
        // policy a Tier 2 seal is bound to. The handlers keep their guards.
        let actions: &[(&str, &str)] = match (armed, tier2) {
            (true, true) => &[
                ("a", "re-arm"),
                ("b", "reseal"),
                ("f", "forget"),
                ("p", "refresh pcrlock"),
                ("d", "check PCRs"),
            ],
            (true, false) => &[
                ("a", "re-arm"),
                ("b", "reseal"),
                ("f", "forget"),
                ("d", "check PCRs"),
            ],
            (false, _) => &[("a", "arm with your login password"), ("f", "forget")],
        };
        push_action_row(&mut lines, &mut targets, actions, area.width);
        self.draw_page_paragraph(f, area, lines, &targets, None);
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
        let filtering = self.active_filter_query().is_some();
        let selected = if filtering {
            visible_checks
                .contains(&self.repair_sel)
                .then_some(self.repair_sel)
        } else {
            (!self.repair.is_empty())
                .then(|| self.repair_sel.min(self.repair.len().saturating_sub(1)))
        };
        let check = selected.and_then(|idx| self.repair.get(idx));
        let ok = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
        let fail = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warn = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let unknown = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();

        // ---- details column ---------------------------------------------
        // Drawn first via the scrollable InspectorPane so the page knows
        // whether the column holds the fix. An open check carries its fix
        // under its row instead, so the fix's action row is drawn once.
        let column_holds_fix = match details_area {
            Some(column) => {
                use widgets::{InspectorItem, InspectorSpec};
                let mut items = Vec::new();
                match check {
                    Some(c) => {
                        let (details, actions, manual) =
                            repair_details(c, fail, !self.repair_expanded);
                        items.push(InspectorItem::Section(c.label.clone()));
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
                    }
                    None => {
                        items.push(InspectorItem::Text {
                            line: Line::from(Span::styled(
                                "  no check selected",
                                th().muted_style(),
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

        // ---- counts and checklist ---------------------------------------
        let mut lines = vec![Line::from(vec![
            Span::styled(format!("  {ok} ok"), Style::new().fg(th().ok)),
            Span::styled(format!("   {warn} warn"), Style::new().fg(th().warn)),
            Span::styled(format!("   {fail} fail"), Style::new().fg(th().err)),
            Span::styled(format!("   {unknown} unknown"), Style::new().fg(th().warn)),
        ])];
        // The line under the counts is always there, and the refresh note
        // fits one row beside the details column: the periodic refresh
        // never moves the rows under the pointer.
        lines.push(if !self.probes_landed {
            Line::raw("  System checks pending; setup state is not fully established.")
        } else if self.probes_load.is_some() {
            Line::raw("  Refreshing; showing the last completed checks.")
        } else {
            Line::raw("")
        });
        let mut targets = Vec::new();
        let mut check_line_rows: Vec<(usize, usize)> = Vec::new();
        let mut reveal = None;
        if self.repair.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No checks have run yet.",
                th().muted_style(),
            )));
        } else if filtering && visible_checks.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No checks match the active filter (press Esc to clear).",
                th().muted_style(),
            )));
        }
        for &i in &visible_checks {
            let c = &self.repair[i];
            let start = lines.len();
            let is_selected = selected == Some(i);
            let open = is_selected && self.repair_expanded;
            targets.push(PageTarget::whole(start, Click::Select(i)));
            check_line_rows.push((start, i));
            lines.push(repair_row(c, width, open, is_selected));
            if open {
                // The diagnosis under the row is explanatory text and never
                // acts; only the fix's action row does.
                let offset = lines.len();
                let (details, actions, _) = repair_details(c, fail, true);
                lines.extend(details);
                targets.extend(
                    actions
                        .into_iter()
                        .map(|(row, key)| PageTarget::whole(offset + row, Click::Key(key))),
                );
            }
            if is_selected && reveal_selected {
                // The first check also brings the counts into view.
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
        let (tpm_text, tpm_style) = if !self.probes_landed {
            ("◐ TPM unknown", Style::new().fg(th().warn))
        } else if self.probes.tpm_present {
            ("● TPM", Style::new().fg(th().ok))
        } else {
            ("✕ no TPM", Style::new().fg(th().err))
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
                        "unreported by this daemon".to_string()
                    } else if self.keyring_armed == Some(false) {
                        "not armed; tier decided at arm time".to_string()
                    } else {
                        "unknown (wallet state not observed)".to_string()
                    },
                    th().muted_style(),
                ),
            ]));
        }
        lines.push(Line::raw(""));

        // ---- actions ----------------------------------------------------
        let mut page_actions = Vec::new();
        if self.advanced {
            push_page_action(
                &mut lines,
                &mut page_actions,
                "l",
                "IR test",
                "runs the IR PAD self-test with sudo; look at the camera",
            );
        }
        push_page_action(
            &mut lines,
            &mut page_actions,
            "s",
            "Create Support Report",
            "read-only; captures no camera data",
        );
        // The selected check's details carry its fix row, or say what to
        // do when nothing runs, wherever they show: under the open row, or
        // in a details column that drew the fix row, or the manual
        // instruction, whole.
        let fix_shown = check.is_some() && (self.repair_expanded || column_holds_fix);
        if !fix_shown {
            push_page_action(&mut lines, &mut page_actions, "f", "fix selected", "");
        }
        if self.advanced {
            let debug_lbl = match self.probes.debug_tracing {
                DebugTracingState::Active => "debug logs (ON)",
                DebugTracingState::Inactive => "debug logs (OFF)",
                DebugTracingState::Unreadable => "debug logs (unreadable)",
                DebugTracingState::Unprobed => "debug logs",
            };
            push_page_actions(
                &mut lines,
                &mut page_actions,
                &[
                    ("r", "re-check"),
                    ("d", "doctor"),
                    ("D", "doctor as administrator"),
                    ("a", "TPM diagnostics"),
                    ("T", "record 60s trace"),
                    ("w", "watch logs"),
                    ("t", debug_lbl),
                ],
            );
        } else {
            push_page_actions(&mut lines, &mut page_actions, &[("r", "re-check")]);
        }
        targets.extend(
            page_actions
                .into_iter()
                .map(|(row, key)| PageTarget::whole(row, Click::Key(key))),
        );
        let rects = self.draw_page_paragraph_rects(f, area, lines, &targets, reveal);
        for (line_idx, check_idx) in check_line_rows {
            if let Some(rect) = rects.get(line_idx).and_then(|r| *r) {
                self.register_page_row_hit(rect, PageRowHit::DiagnosticCheck(check_idx));
            }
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
        let area = Self::split_left_with_gutter(left_area, inspector_area.is_some());
        if let Some(right_area) = inspector_area {
            let spec = self.pam_plan_inspector_spec();
            self.draw_inspector_pane(f, right_area, spec);
        }
        let mut page_actions = Vec::new();
        let mut switch_targets = Vec::new();
        let mut lines = vec![
            section("PAM services (face auth wiring)"),
            Line::raw(format!("  {}", self.source_status(Source::Machine))),
        ];
        // Everything below renders `self.pam_cache`, computed with the
        // diagnostics: draw used to re-read every PAM service file and probe
        // the LSM on EVERY FRAME, which is I/O in a render loop.
        let mut absent = Vec::new();
        for (label, present, wired) in &self.pam_cache.rows {
            if !present {
                absent.push(label.as_str());
                continue;
            }
            let prefix = Span::raw(format!("  {label:<16}"));
            let val = if *wired {
                Span::styled(
                    "[ ● wired ]",
                    Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
                )
            } else {
                let lower = label.to_ascii_lowercase();
                let key = if lower.contains("sudo") {
                    KeyCode::Char('u')
                } else if lower.contains("polkit") {
                    KeyCode::Char('p')
                } else {
                    KeyCode::Char('w')
                };
                let badge = Span::styled("[ ○ not wired ]", th().muted_style());
                let start = prefix.width() as u16;
                let end = start.saturating_add(badge.width() as u16);
                switch_targets.push(PageTarget {
                    line: lines.len(),
                    columns: Some((start, end)),
                    click: Click::Key(key),
                });
                badge
            };
            lines.push(Line::from(vec![prefix, val]));
        }
        if !absent.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("  Not installed: {}", absent.join(", ")),
                th().muted_style(),
            )));
        }
        // The #200 advisory, same walk as `login status`: a wired greeter
        // whose released password nothing turns into an open wallet is the
        // one failure the user sees as "KWallet prompts anyway", and every
        // other row here says wired ✓ while it happens.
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
            lines.push(Line::from(Span::styled(detail, Style::new().fg(th().err))));
        }
        // LSM row is distro-aware: SELinux (Fedora-family), AppArmor
        // (Debian/Ubuntu-family), or nothing (e.g. Arch default); showing a
        // SELinux row on a non-SELinux system reads as a fault that isn't one.
        if self.pam_cache.selinux_present {
            let sel = match self.pam_cache.selinux {
                Some(true) => Span::styled("● loaded", Style::new().fg(th().ok)),
                Some(false) => Span::styled("✕ not loaded", Style::new().fg(th().err)),
                None => Span::styled("unknown (needs root)", th().muted_style()),
            };
            lines.push(Line::from(vec![
                Span::raw(format!("  {:<16}", "SELinux module")),
                sel,
            ]));
        } else {
            // AppArmor row: prefer the daemon's real confinement (Health.apparmor
            // from its /proc/self/attr). The on-disk profile existing does not
            // prove the daemon is confined (apparmor_parser can fail silently at
            // install). Fall back to the on-disk-profile heuristic only for an
            // older daemon that doesn't report the field.
            let aa = self.health.as_ref().and_then(|h| h.apparmor.as_deref());
            let val = match aa {
                Some(l) if l.contains("unconfined") => Some(Span::styled(
                    "⚠ daemon UNCONFINED (profile installed but not loaded)",
                    Style::new().fg(th().err),
                )),
                Some(l) if l.contains("(complain)") => Some(Span::styled(
                    "◐ profile loaded in complain mode (not enforcing)",
                    th().muted_style(),
                )),
                Some(_) => Some(Span::styled(
                    "● daemon confined (enforce)",
                    Style::new().fg(th().ok),
                )),
                None if self.pam_cache.apparmor_enabled => {
                    Some(if self.pam_cache.apparmor_profiled {
                        Span::styled("● irlume profile installed", Style::new().fg(th().ok))
                    } else {
                        Span::styled(
                            "active; irlume unconfined (profile optional)",
                            th().muted_style(),
                        )
                    })
                }
                None => None, // AppArmor not enabled this boot: no row
            };
            if let Some(val) = val {
                lines.push(Line::from(vec![
                    Span::raw(format!("  {:<16}", "AppArmor")),
                    val,
                ]));
            }
        }
        lines.push(Line::raw(""));
        lines.push(section("What each does"));
        let secure_face = self.observed_ir_pair();
        if secure_face {
            lines.push(Line::from(Span::styled(
                "  supported greeter: face can TPM-unseal password for a configured wallet",
                th().muted_style(),
            )));
            lines.push(Line::from(Span::styled(
                "  lock screen: face verification only, no wallet release",
                th().muted_style(),
            )));
        } else if self.observed_webcam_only() {
            lines.push(Line::from(Span::styled(
                "  greeter (RGB-only): face is not accepted for login",
                th().muted_style(),
            )));
            lines.push(Line::from(Span::styled(
                "  face is only for supported lock screens after you sign in",
                th().muted_style(),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  tier unknown (observation unavailable); password remains the fallback",
                th().muted_style(),
            )));
        }
        lines.push(Line::from(Span::styled(
            "  always fail-safe to the password: no lockout.",
            th().muted_style(),
        )));
        lines.push(Line::raw(""));
        lines.push(section("Change (root)"));
        // One consistent shape per action: [key] in a fixed accent column, a
        // verb-first label padded to a common width, then a dim detail column.
        // Scannable as a command list instead of a paragraph; the key never
        // wanders into the middle of a sentence.
        push_page_action(
            &mut lines,
            &mut page_actions,
            "w",
            "Wire login + lock",
            "connect login and lock screen where supported",
        );
        let extra_wiring_hint = if secure_face {
            "optional; if prompted, type yes for one face attempt"
        } else {
            "optional; connects the current method where supported"
        };
        push_page_action(
            &mut lines,
            &mut page_actions,
            "u",
            "Wire face-sudo",
            extra_wiring_hint,
        );
        push_page_action(
            &mut lines,
            &mut page_actions,
            "p",
            "Wire app prompts",
            extra_wiring_hint,
        );
        // [b] is an ACTION only when Bitwarden is installed without its polkit
        // action; otherwise its state shows as a status line below.
        if !self.heavy_known {
            lines.push(Line::from(Span::styled(
                "  Bitwarden status unknown (background observation pending)",
                th().muted_style(),
            )));
        }
        if self.bitwarden_setup_needed() {
            push_page_action(
                &mut lines,
                &mut page_actions,
                "b",
                "Set up Bitwarden",
                "installs its polkit action for system authentication",
            );
        }
        push_page_action(
            &mut lines,
            &mut page_actions,
            "x",
            "Un-wire everything",
            "removes face auth from login/lock/sudo/apps; asks first",
        );
        push_page_action(
            &mut lines,
            &mut page_actions,
            "s",
            "Show full status",
            "opens the detailed console status view",
        );
        // Bitwarden status line (not an action): only when installed and the
        // action is present or snapd owns it. Set apart by a blank line.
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
                    Span::styled("● polkit action installed", Style::new().fg(th().ok)),
                    Span::styled(hint, th().muted_style()),
                ]));
            }
            Some(crate::bitwarden::TuiState::SnapMissing) => {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::raw("  Bitwarden   "),
                    Span::styled("○ snap action missing", Style::new().fg(th().warn)),
                    Span::styled(
                        "  run: sudo snap connect bitwarden:polkit",
                        th().muted_style(),
                    ),
                ]));
            }
            _ => {}
        }
        // In Simple Mode, surface Password Wallet and Recovery essentials
        // inline so everyday users never need to switch to Advanced Mode for
        // routine setup while keeping full PCR/TPM controls in Advanced.
        let show_wallet = self.simple_pam_wallet_visible();
        let show_recovery = self.simple_pam_recovery_visible();
        if show_wallet || show_recovery {
            lines.push(Line::raw(""));
            lines.push(section("Wallet & recovery"));
            if show_wallet {
                let wallet_state = match self.keyring_armed {
                    Some(true) => Span::styled("● armed", Style::new().fg(th().ok)),
                    Some(false) => Span::styled("○ not armed", th().muted_style()),
                    None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
                };
                let btn_lbl = if self.keyring_armed == Some(true) {
                    "[a] Manage Wallet"
                } else {
                    "[a] Connect Wallet"
                };
                let prefix = Span::raw("  Password Wallet  ");
                let sep = Span::raw("  ");
                let start = (prefix.width() + wallet_state.width() + sep.width()) as u16;
                let end = start.saturating_add(btn_lbl.len() as u16);
                switch_targets.push(PageTarget {
                    line: lines.len(),
                    columns: Some((start, end)),
                    click: Click::Key(KeyCode::Char('a')),
                });
                lines.push(Line::from(vec![
                    prefix,
                    wallet_state,
                    sep,
                    Span::styled(btn_lbl, Style::new().fg(th().accent)),
                ]));
            }
            if show_recovery {
                let rec_set = self
                    .recovery
                    .is_some_and(|r| r.encrypted && r.recovery_set && r.key_present);
                let rec_state = match self.recovery {
                    Some(_) if rec_set => {
                        Span::styled("● passphrase set", Style::new().fg(th().ok))
                    }
                    Some(r) if r.encrypted && !r.key_present => {
                        Span::styled("✕ key missing", Style::new().fg(th().err))
                    }
                    Some(r) if r.recovery_set => Span::styled(
                        "⚠ passphrase set · not encrypted",
                        Style::new().fg(th().warn),
                    ),
                    Some(_) => Span::styled("○ not set", th().muted_style()),
                    None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
                };
                let btn_lbl = if self.simple_recovery_needs_restore() {
                    "[c] Restore template key"
                } else if self.recovery.is_some_and(|r| r.recovery_set) {
                    "[c] Change passphrase"
                } else {
                    "[c] Set passphrase"
                };
                let prefix = Span::raw("  Recovery backup  ");
                let sep = Span::raw("  ");
                let start = (prefix.width() + rec_state.width() + sep.width()) as u16;
                let end = start.saturating_add(btn_lbl.len() as u16);
                switch_targets.push(PageTarget {
                    line: lines.len(),
                    columns: Some((start, end)),
                    click: Click::Key(KeyCode::Char('c')),
                });
                lines.push(Line::from(vec![
                    prefix,
                    rec_state,
                    sep,
                    Span::styled(btn_lbl, Style::new().fg(th().accent)),
                ]));
            }
        }
        let mut targets: Vec<PageTarget> = page_actions
            .into_iter()
            .map(|(row, key)| PageTarget::whole(row, Click::Key(key)))
            .collect();
        targets.extend(switch_targets);
        self.draw_page_paragraph(f, area, lines, &targets, None);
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
                let writes = plan.surfaces.iter().filter(|s| s.change.writes()).count();
                let installed = plan
                    .surfaces
                    .iter()
                    .filter(|s| !matches!(s.change, PlannedChange::NotInstalled))
                    .count();
                let already_correct = plan
                    .surfaces
                    .iter()
                    .filter(|s| matches!(s.change, PlannedChange::AlreadyCorrect))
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
                    if matches!(surface.change, PlannedChange::NotInstalled) {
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
        if !self.pam_plan.as_ref().is_some_and(|p| p.is_nixos) {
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
