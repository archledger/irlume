// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Login & Apps, Password Wallet, Recovery, Diagnostics, and Preferences views.

use crate::tui::*;

impl App {
    pub(in crate::tui) fn preference_state(&self) -> irlume_common::PreferencesState {
        self.preferences
            .filter(|_| self.source_usable(Source::Preferences))
            .unwrap_or(irlume_common::PreferencesState {
                face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::Unreadable,
                privileged_face_consent: None,
                enforce_biopolicy: None,
                consent_overridden: false,
                biopolicy_overridden: false,
                forbid_external_cameras: None,
            })
    }

    pub(in crate::tui) fn consent_override_active(&self) -> bool {
        crate::consent::overridden() || self.preference_state().consent_overridden
    }

    pub(in crate::tui) fn draw_settings(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        let mut switch_targets = Vec::new();
        // The shared reader, which agrees with the daemon's truthy set (`yes` and
        // `on` count too) and admits when the root-only file cannot be read. The
        // local `biopolicy_on` accepted only `1`/`true`, so `enforce_biopolicy=yes`
        // drew "turn it on" while the daemon was already enforcing.
        let bio = self.preference_state().enforce_biopolicy;
        let lines = {
            let mut v = Vec::new();
            let consent = self.preference_state().privileged_face_consent;
            let state = self.preference_state();
            v.push(Line::raw(if self.preferences.is_some() {
                "  State: daemon observed (refreshes automatically)"
            } else {
                "  State: daemon preferences unavailable"
            }));
            v.push(Line::raw(format!(
                "  {}",
                self.source_status(Source::Preferences)
            )));
            v.push(Line::raw(""));
            v.push(section("Face sensor policy"));
            let ir_only = state.face_sensor_policy.resolve().ok().map(|policy| {
                policy == irlume_common::config::FaceSensorPolicy::IrOnlyExperimental
            });
            let ir_prefix = Span::raw("  IR-only: ");
            let ir_badge = setting_badge(ir_only);
            let ir_start = ir_prefix.width() as u16;
            let ir_end = ir_start.saturating_add(ir_badge.width() as u16);
            switch_targets.push(PageTarget {
                line: v.len(),
                columns: Some((ir_start, ir_end)),
                click: Click::Key(KeyCode::Char('o')),
            });
            v.push(Line::from(vec![ir_prefix, ir_badge]));
            v.push(Line::from(Span::styled(
                format!(
                    "    {}",
                    crate::sensor_policy::state_label(state.face_sensor_policy)
                ),
                Style::new().dim(),
            )));
            push_page_actions(
                &mut v,
                &mut page_actions,
                &[
                    (
                        "o",
                        match ir_only {
                            Some(true) => "turn IR-only off (use dual cameras)",
                            Some(false) => "turn IR-only on (experimental; asks first)",
                            None => "IR-only unavailable (inspect settings)",
                        },
                    ),
                    ("c", "check IR-only readiness for this account"),
                ],
            );
            v.push(Line::raw(
                "  Enabled policy does not guarantee readiness or a successful login.",
            ));
            self.push_backend_preferences(&mut v, &mut page_actions);
            v.push(Line::raw(""));
            v.push(section("Face authentication at privileged prompts"));
            v.push(Line::raw(""));
            let hf_prefix = Span::raw("  Hands-free: ");
            let hf_badge = setting_badge(consent.map(|required| !required));
            if !self.consent_override_active() {
                let hf_start = hf_prefix.width() as u16;
                let hf_end = hf_start.saturating_add(hf_badge.width() as u16);
                switch_targets.push(PageTarget {
                    line: v.len(),
                    columns: Some((hf_start, hf_end)),
                    click: Click::Key(KeyCode::Char('p')),
                });
            }
            v.push(Line::from(vec![
                hf_prefix,
                hf_badge,
                Span::raw(format!(" · {}", crate::consent::state_label(consent))),
            ]));
            v.push(Line::raw(
                "  Machine-wide for configured sudo/polkit and other privileged services.",
            ));
            v.push(Line::raw(
                "  Login and lock-screen start behavior is separate.",
            ));
            v.push(Line::raw(""));
            if self.consent_override_active() {
                v.push(Line::raw(if state.consent_overridden {
                    "  Daemon environment override controls this setting."
                } else {
                    "  Local environment override; daemon policy may differ."
                }));
                v.push(Line::raw(
                    "  Remove IRLUME_PRIVILEGED_FACE_CONSENT before changing this setting.",
                ));
            } else {
                let unavailable = format!(
                    "state unavailable; open {} to check the daemon",
                    self.screen_title(SC_REPAIR)
                );
                let action = match consent {
                    Some(true) => "enable hands-free (asks first)",
                    Some(false) => "restore required confirmation",
                    None => unavailable.as_str(),
                };
                push_page_actions(&mut v, &mut page_actions, &[("p", action)]);
            }
            v.push(Line::raw(""));
            v.push(section("Biopolicy operation-class gate"));
            {
                let detail = match bio {
                    Some(true) => " · ENFORCING",
                    Some(false) => " · off (default)",
                    None => " · settings unavailable",
                };
                let bio_prefix = Span::raw("  state  ");
                let bio_badge = setting_badge(bio);
                let bio_start = bio_prefix.width() as u16;
                let bio_end = bio_start.saturating_add(bio_badge.width() as u16);
                switch_targets.push(PageTarget {
                    line: v.len(),
                    columns: Some((bio_start, bio_end)),
                    click: Click::Key(KeyCode::Char('b')),
                });
                v.push(Line::from(vec![bio_prefix, bio_badge, Span::raw(detail)]));
            }
            v.extend(vec![
                Line::from(Span::styled(
                    "  When on: only Login/Elevation may release the keyring; lock-screen",
                    Style::new().dim(),
                )),
                Line::from(Span::styled(
                    "  is verify-only; remote/unknown services are denied. Advanced; the",
                    Style::new().dim(),
                )),
                Line::from(Span::styled(
                    "  password is always available, so this can restrict but never lock out.",
                    Style::new().dim(),
                )),
            ]);
            if state.biopolicy_overridden {
                v.push(Line::raw(if self.preferences.is_some_and(|state| state.biopolicy_overridden) { "  Daemon environment override controls biopolicy; the saved value has no effect." } else { "  Local environment override; daemon policy may differ. Remove it before changing this setting." }));
            }
            let bio_unavailable = format!(
                "state unavailable; open {} to check the daemon",
                self.screen_title(SC_REPAIR)
            );
            push_page_actions(
                &mut v,
                &mut page_actions,
                &[(
                    "b",
                    match bio {
                        Some(true) => "turn it off (sudo)",
                        Some(false) => "turn it on (sudo; asks first)",
                        None => bio_unavailable.as_str(),
                    },
                )],
            );
            v.extend([
                Line::raw(""),
                section("Match thresholds (read-only)"),
                Line::from(Span::styled(
                    "  Calibrated per modality (RGB/IR), auto-scaled by enrolled scan count.",
                    Style::new().dim(),
                )),
            ]);
            v
        };
        let mut targets: Vec<PageTarget> = page_actions
            .into_iter()
            .map(|(row, key)| PageTarget::whole(row, Click::Key(key)))
            .collect();
        targets.extend(switch_targets);
        self.draw_page_paragraph(f, area, lines, &targets, None);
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
            Some(_) => Span::styled("○ plaintext at rest", Style::new().dim()),
            None => unknown(),
        };
        let rec = match self.recovery {
            Some(r) if r.recovery_set => Span::styled(
                "● set",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(_) => Span::styled("○ not set", Style::new().dim()),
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
                Style::new().dim(),
            )),
            Line::from(Span::styled(
                "  backstop after a TPM clear, firmware/dbx update, or disk move.",
                Style::new().dim(),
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
            Some(false) => Span::styled("○ not armed", Style::new().dim()),
            None => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(th().warn),
            ),
        };
        let tpm = self.probes.tpm_present;
        let mut lines = vec![
            section("TPM keyring unlock"),
            Line::raw(format!("  wallet {}", self.source_status(Source::Wallet))),
            Line::from(vec![Span::raw("  state    "), status]),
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
                Span::raw("  sealed   "),
                Span::raw(what.to_string()),
                Span::styled(note.to_string(), Style::new().dim()),
            ]));
            if let Some(notice) = self.token_upgrade_notice() {
                lines.push(Line::from(Span::styled(
                    format!("  ⚠ {}", notice.advice(&self.user)),
                    Style::new().fg(th().warn),
                )));
            }
        }
        if armed {
            let drift = match (self.keyring_checked_at, self.keyring_drift) {
                (_, _) if self.keyring_load.is_some() => "checking…".into(),
                (Some(at), Some(drifted)) => format!(
                    "{} at last explicit check ({}s ago)",
                    if drifted {
                        "drifted since sealing"
                    } else {
                        "matched"
                    },
                    at.elapsed().as_secs(),
                ),
                // The check ran and the daemon gave no verdict.
                (Some(at), None) => format!(
                    "unknown (the check {}s ago gave no verdict)",
                    at.elapsed().as_secs()
                ),
                (None, _) => "unknown (not checked yet)".into(),
            };
            lines.push(Line::from(vec![
                Span::raw("  PCR check "),
                Span::styled(drift, Style::new().dim()),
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
                Style::new().dim(),
            ),
            (None, None) => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(th().warn),
            ),
            (None, Some(true)) => Span::styled("policy unreported by daemon", Style::new().dim()),
            (None, Some(false)) => {
                Span::styled("not armed; tier decided at arm time", Style::new().dim())
            }
        };
        lines.extend([
            Line::from(vec![
                Span::raw("  TPM      "),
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
            Line::from(vec![Span::raw("  binding  "), binding]),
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
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  so your wallet opens with no prompt.",
                Style::new().dim(),
            )));
        } else if self.fp_present {
            lines.push(Line::from(Span::styled(
                "  At a fingerprint login the daemon unseals that secret (ADR-0003)",
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  and delivers it, so your wallet opens with no prompt.",
                Style::new().dim(),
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
                    Style::new().dim(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Boot change, the boot measurements move; refreshing the pcrlock",
                    Style::new().dim(),
                )));
                lines.push(Line::from(Span::styled(
                    "  policy keeps face unlock working (no re-arm needed).",
                    Style::new().dim(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Resealing re-binds the same password to the current TPM state.",
                    Style::new().dim(),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "  ⚠ if a firmware/dbx update moves the bound PCRs, unseal fails;",
                    Style::new().fg(th().warn),
                )));
                lines.push(Line::from(Span::styled(
                    "    resealing re-binds to the current PCRs with the same password.",
                    Style::new().dim(),
                )));
            }
            // The action row's labels are short; the prose says what re-arm
            // is for. Only a sealed login password goes stale when it changes.
            if self.keyring_kind == Some(irlume_common::KeyringSecretKind::LoginPassword) {
                lines.push(Line::from(Span::styled(
                    "  Re-arm after a login password change so the new password is sealed.",
                    Style::new().dim(),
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
                Style::new().dim(),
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
        let (area, details_area) = Self::details_split(area, Self::DIAGNOSTICS_LIST_MIN_WIDTH);
        let width = usize::from(area.width);
        let reveal_selected = self.repair_reveal.replace(false);
        let selected = self.repair_sel.min(self.repair.len().saturating_sub(1));
        let check = self.repair.get(selected);
        let ok = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
        let fail = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warn = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let unknown = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();

        // ---- details column ---------------------------------------------
        // Drawn first, so the page knows whether the column holds the fix.
        // An open check carries its fix under its row instead, so the fix's
        // action row is drawn once.
        let column_holds_fix = match details_area {
            Some(column) => {
                let (lines, actions, manual) = match check {
                    Some(c) => {
                        let (details, actions, manual) =
                            repair_details(c, fail, !self.repair_expanded);
                        let mut lines = vec![section(&c.label)];
                        lines.extend(details);
                        let actions: Vec<(usize, KeyCode)> = actions
                            .into_iter()
                            .map(|(row, key)| (row + 1, key))
                            .collect();
                        (lines, actions, manual.map(|row| row + 1))
                    }
                    None => (
                        vec![Line::from(Span::styled(
                            "  no check selected",
                            Style::new().dim(),
                        ))],
                        Vec::new(),
                        None,
                    ),
                };
                // A manual instruction the column cuts is shown nowhere, so
                // the page keeps `f`, which echoes it to Activity.
                self.draw_details_column(f, column, lines, &actions, manual.as_slice())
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
        let mut reveal = None;
        if self.repair.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No checks have run yet.",
                Style::new().dim(),
            )));
        }
        for (i, c) in self.repair.iter().enumerate() {
            let start = lines.len();
            let open = i == selected && self.repair_expanded;
            targets.push(PageTarget::whole(start, Click::Select(i)));
            lines.push(repair_row(c, width, open, i == selected));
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
            if i == selected && reveal_selected {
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
            Span::styled("  platform  ", Style::new().dim()),
            Span::styled(tpm_text, tpm_style),
            Span::styled(" · ", Style::new().dim()),
            Span::styled(
                format!("{} Secure Boot {}", sb.0, sb.1),
                Style::new().fg(sb.2),
            ),
            Span::styled(" · ", Style::new().dim()),
            Span::styled(self.probes.boot_mode.clone(), Style::new().dim()),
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
                Span::styled("  PCR policy ", Style::new().dim()),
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
                    Style::new().dim(),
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
            push_page_actions(
                &mut lines,
                &mut page_actions,
                &[
                    ("r", "re-check"),
                    ("d", "doctor"),
                    ("D", "doctor as administrator"),
                    ("w", "watch logs"),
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
        self.draw_page_paragraph(f, area, lines, &targets, reveal);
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
                let badge = Span::styled("[ ○ not wired ]", Style::new().dim());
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
                Style::new().dim(),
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
                None => Span::styled("unknown (needs root)", Style::new().dim()),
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
                    Style::new().dim(),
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
                            Style::new().dim(),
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
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  lock screen: face verification only, no wallet release",
                Style::new().dim(),
            )));
        } else if self.observed_webcam_only() {
            lines.push(Line::from(Span::styled(
                "  greeter (RGB-only): face is not accepted for login",
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  face is only for supported lock screens after you sign in",
                Style::new().dim(),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  tier unknown (observation unavailable); password remains the fallback",
                Style::new().dim(),
            )));
        }
        lines.push(Line::from(Span::styled(
            "  always fail-safe to the password: no lockout.",
            Style::new().dim(),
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
                Style::new().dim(),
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
                    Span::styled(hint, Style::new().dim()),
                ]));
            }
            Some(crate::bitwarden::TuiState::SnapMissing) => {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::raw("  Bitwarden   "),
                    Span::styled("○ snap action missing", Style::new().fg(th().warn)),
                    Span::styled(
                        "  run: sudo snap connect bitwarden:polkit",
                        Style::new().dim(),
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
                    Some(false) => Span::styled("○ not armed", Style::new().dim()),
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
                    Some(_) => Span::styled("○ not set", Style::new().dim()),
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
    }
}
