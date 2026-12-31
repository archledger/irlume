// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI tier-aware Authentication Test coaching sheet (`AuthTestSheet`).
//!
//! Elevates `Request::VerifyTest` (ADR-0046, honoring both dual RGB+IR and
//! IR-only sensor policies) into a live coaching overlay reusing
//! [`framing_viewfinder::draw_auth_viewfinder`], the 8-state [`AuthGuidance`]
//! badge, an elapsed timer, and a plain-word final verdict/reason.
//!
//! Strict invariants:
//! - Routed through `ConfirmAct::AuthTest` disclosing camera open.
//! - Enforces `App::capture_blocked()` upfront AND on confirm.
//! - Participates in `App::daemon_task_running()`.
//! - Cancels cleanly on `Esc` or Drop via `verify_with_detailed_guidance_cancellable`.
//! - NEVER displays biometric match scores, similarity values, PAD spoof
//!   probabilities, or numeric thresholds (ADR-0030 §5).

use super::super::*;
use super::{render_sheet_frame, sheet_bounds};
use crate::machine::{SessionGuard, SessionRefusal};
use irlume_common::{AuthGuidance, OperationErrorCode, OutcomeCause, Response};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

/// Matches `machine::auth_test`'s 120 s budget so configured `grace_ms`
/// overrides (up to 60 s) complete without premature client timeout.
pub(in crate::tui) const AUTH_TEST_BUDGET: Duration = Duration::from_secs(120);

/// Plain-word user-facing coaching text for each of the 8 [`AuthGuidance`] states.
pub(in crate::tui) fn guidance_badge(hint: AuthGuidance) -> (&'static str, &'static str) {
    match hint {
        AuthGuidance::LookTowardCamera => ("Look toward camera", "Face the camera directly."),
        AuthGuidance::HoldStill => ("Hold still", "Stay steady while verifying."),
        AuthGuidance::MoveCloser => ("Move closer", "Bring your face closer to the camera."),
        AuthGuidance::MoveFarther => (
            "Move slightly back",
            "Step slightly farther from the camera.",
        ),
        AuthGuidance::CenterFace => (
            "Center your face",
            "Move your face into the center reticle.",
        ),
        AuthGuidance::SingleFaceOnly => (
            "One face at a time",
            "Make sure only one person is in front of the camera.",
        ),
        AuthGuidance::TooDark => ("Too dark", "Add a little light or face the screen."),
        AuthGuidance::TooBright => ("Reduce bright glare", "Turn away from direct bright light."),
        AuthGuidance::Clear => (
            "Checking face…",
            "No active coaching hint; waiting for verification verdict.",
        ),
        AuthGuidance::Unknown => ("Verifying", "Position your face in front of the camera."),
    }
}

/// Distinguishes a real daemon verification decision from policy/method/throttle
/// stops, user cancellation, or an incomplete/transport failure so policy stops
/// and unreachable daemons are never misreported as `"Not recognized"`
/// (`R2-PARITY-021`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum AuthTestVerdict {
    Recognized,
    /// Genuine face mismatch, no-face, or liveness refusal.
    Refused,
    /// Policy, method-unavailable, or retry throttle/cooldown stop.
    PolicyRefused,
    Cancelled,
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct AuthTestOutcome {
    pub verdict: AuthTestVerdict,
    pub tier: Option<String>,
    pub reason: String,
    pub elapsed_ms: u64,
}

pub(in crate::tui) enum AuthTestMsg {
    Guidance(AuthGuidance),
    Finished(AuthTestOutcome),
}

pub(in crate::tui) enum AuthTestState {
    Running {
        started: Instant,
        guidance: Option<AuthGuidance>,
    },
    Done(AuthTestOutcome),
}

pub(in crate::tui) struct AuthTestSheet {
    pub user: String,
    pub state: AuthTestState,
    pub cancel: Arc<AtomicBool>,
    pub rx: Option<mpsc::Receiver<AuthTestMsg>>,
}

impl Drop for AuthTestSheet {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl AuthTestSheet {
    pub(in crate::tui) fn spawn(user: String, now: Instant) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_user = user.clone();
        let (tx, rx) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("tui-auth-test".into())
            .spawn(move || {
                // Honor the same per-user session exclusion lock as `machine::auth_test`
                // so concurrent TUI/KCM/CLI auth tests never collide on the camera.
                // Dropping `_session` on return or unwind releases the flock cleanly.
                let _session = match SessionGuard::acquire() {
                    Ok(guard) => guard,
                    Err(refusal) => {
                        let _ =
                            tx.send(AuthTestMsg::Finished(outcome_from_session_refusal(refusal)));
                        return;
                    }
                };
                let started = Instant::now();
                let tx_hint = tx.clone();
                let reply = irlume_common::client::verify_with_detailed_guidance_cancellable(
                    worker_user,
                    AUTH_TEST_BUDGET,
                    &worker_cancel,
                    move |hint| {
                        let _ = tx_hint.send(AuthTestMsg::Guidance(hint));
                    },
                );
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let outcome = outcome_from_reply(reply, elapsed_ms);
                let _ = tx.send(AuthTestMsg::Finished(outcome));
            });
        Self {
            user,
            state: AuthTestState::Running {
                started: now,
                guidance: None,
            },
            cancel,
            rx: Some(rx),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_state(user: impl Into<String>, state: AuthTestState) -> Self {
        Self {
            user: user.into(),
            state,
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
        }
    }

    pub(in crate::tui) fn is_running(&self) -> bool {
        matches!(self.state, AuthTestState::Running { .. }) || self.rx.is_some()
    }

    pub(in crate::tui) fn poll(&mut self) -> Option<AuthTestOutcome> {
        let rx = self.rx.as_ref()?;
        let mut finished = None;
        for _ in 0..32 {
            match rx.try_recv() {
                Ok(AuthTestMsg::Guidance(hint)) => {
                    if let AuthTestState::Running { guidance, .. } = &mut self.state {
                        *guidance = Some(hint);
                    }
                }
                Ok(AuthTestMsg::Finished(outcome)) => {
                    self.state = AuthTestState::Done(outcome.clone());
                    finished = Some(outcome);
                    self.rx = None;
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    if let AuthTestState::Running { started, .. } = self.state {
                        let out = AuthTestOutcome {
                            verdict: AuthTestVerdict::Incomplete,
                            tier: None,
                            reason: "Authentication test ended without a final reply.".into(),
                            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
                        };
                        self.state = AuthTestState::Done(out.clone());
                        finished = Some(out);
                    }
                    self.rx = None;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        finished
    }
}

/// Convert a per-user session lock refusal into an honest `Incomplete` outcome
/// without ever reporting `"Not recognized"`.
pub(in crate::tui) fn outcome_from_session_refusal(refusal: SessionRefusal) -> AuthTestOutcome {
    let reason = match refusal {
        SessionRefusal::Busy => {
            "Another authentication test or session is already active for this user. Wait for it to finish and retry."
        }
        SessionRefusal::Unavailable => {
            "Could not acquire the per-user session lock; check runtime directory permissions."
        }
    };
    AuthTestOutcome {
        verdict: AuthTestVerdict::Incomplete,
        tier: None,
        reason: reason.into(),
        elapsed_ms: 0,
    }
}

/// Convert a daemon verification reply into a plain-word [`AuthTestOutcome`].
/// Explicitly discards `score` and never surfaces numeric thresholds or raw
/// matcher telemetry (ADR-0030 §5).
pub(in crate::tui) fn outcome_from_reply(
    reply: std::io::Result<Response>,
    elapsed_ms: u64,
) -> AuthTestOutcome {
    match reply {
        Ok(Response::AuthResult {
            granted: true,
            score: _,
            live: _,
            reason: _,
            cause: _,
            tier,
            ..
        }) => {
            let tier_label = match tier {
                Some(irlume_common::AuthTier::Secure) => Some("Secure (IR-verified)".to_string()),
                Some(irlume_common::AuthTier::Convenience) => Some("Convenience (RGB)".to_string()),
                _ => None,
            };
            AuthTestOutcome {
                verdict: AuthTestVerdict::Recognized,
                tier: tier_label,
                reason: "Face recognized under your configured login sensor policy.".into(),
                elapsed_ms,
            }
        }
        Ok(Response::AuthResult {
            granted: false,
            score: _,
            live: _,
            reason: _,
            refused_by_policy,
            declined_by_gesture,
            cause,
            ..
        }) => {
            let verdict = match cause {
                Some(OutcomeCause::Cancelled) => AuthTestVerdict::Cancelled,
                Some(
                    OutcomeCause::Policy
                    | OutcomeCause::MethodNotAvailable
                    | OutcomeCause::RetryThrottled,
                ) => AuthTestVerdict::PolicyRefused,
                Some(
                    OutcomeCause::Configuration
                    | OutcomeCause::DaemonStarting
                    | OutcomeCause::CameraUnavailable
                    | OutcomeCause::CameraInUse
                    | OutcomeCause::SetupUnavailable
                    | OutcomeCause::CaptureBlocked
                    | OutcomeCause::StartupTimedOut
                    | OutcomeCause::TimedOut
                    | OutcomeCause::PrivacyShutter
                    | OutcomeCause::LidClosed
                    | OutcomeCause::NotEnrolledOnThisCamera
                    | OutcomeCause::Other,
                ) => AuthTestVerdict::Incomplete,
                Some(
                    OutcomeCause::NoFace
                    | OutcomeCause::LivenessRefused
                    | OutcomeCause::BelowThreshold
                    | OutcomeCause::Unknown,
                )
                | None => {
                    if refused_by_policy {
                        AuthTestVerdict::PolicyRefused
                    } else {
                        AuthTestVerdict::Refused
                    }
                }
            };
            let reason = if cause.is_some() {
                attempts::cause_phrase(cause)
            } else if refused_by_policy {
                attempts::cause_phrase(Some(OutcomeCause::Policy))
            } else if declined_by_gesture {
                "declined by gesture"
            } else {
                attempts::cause_phrase(Some(OutcomeCause::BelowThreshold))
            };
            AuthTestOutcome {
                verdict,
                tier: None,
                reason: reason.into(),
                elapsed_ms,
            }
        }
        Ok(Response::OperationError { code, cause, .. }) => {
            let reason = match code {
                OperationErrorCode::CameraBusy => {
                    "Camera is in use by another app. Close it and retry."
                }
                OperationErrorCode::NotAuthorized => {
                    "This account is not permitted to verify this profile."
                }
                OperationErrorCode::DeadlineExpired => "Authentication test timed out.",
                OperationErrorCode::StartupTimedOut => "Camera did not start in time.",
                OperationErrorCode::EnrollmentWaitExhausted => {
                    "Enrollment data took too long to load; try again shortly."
                }
                OperationErrorCode::OperationFailed | OperationErrorCode::Unknown => {
                    if cause.is_some() {
                        attempts::cause_phrase(cause)
                    } else {
                        "Authentication test could not complete; check Diagnostics."
                    }
                }
            };
            AuthTestOutcome {
                verdict: AuthTestVerdict::Incomplete,
                tier: None,
                reason: reason.into(),
                elapsed_ms,
            }
        }
        Ok(Response::Error(msg)) if msg == "bad request" => AuthTestOutcome {
            verdict: AuthTestVerdict::Incomplete,
            tier: None,
            reason: "Running irlumed needs an upgrade or restart for guided auth tests.".into(),
            elapsed_ms,
        },
        Ok(Response::Error(msg)) => {
            let clean = printable(&msg);
            let bounded: String = clean.chars().take(180).collect();
            AuthTestOutcome {
                verdict: AuthTestVerdict::Incomplete,
                tier: None,
                reason: if bounded.is_empty() {
                    "Daemon reported an error.".into()
                } else {
                    bounded
                },
                elapsed_ms,
            }
        }
        Ok(_) => AuthTestOutcome {
            verdict: AuthTestVerdict::Incomplete,
            tier: None,
            reason: "Unexpected reply from daemon.".into(),
            elapsed_ms,
        },
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => AuthTestOutcome {
            verdict: AuthTestVerdict::Cancelled,
            tier: None,
            reason: "Cancelled.".into(),
            elapsed_ms,
        },
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => AuthTestOutcome {
            verdict: AuthTestVerdict::Incomplete,
            tier: None,
            reason: "Timed out waiting for daemon.".into(),
            elapsed_ms,
        },
        Err(_) => AuthTestOutcome {
            verdict: AuthTestVerdict::Incomplete,
            tier: None,
            reason: "Could not reach irlumed; check Diagnostics.".into(),
            elapsed_ms,
        },
    }
}

impl App {
    /// Prompt with explicit camera-open disclosure before starting `AuthTestSheet`.
    /// Enforces `capture_blocked()` upfront.
    pub(in crate::tui) fn prompt_auth_test(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        let policy_note = match self.preference_state().face_sensor_policy {
            irlume_common::config::FaceSensorPolicyObservation::Explicit(
                irlume_common::config::FaceSensorPolicy::IrOnlyExperimental,
            ) => "Honors your configured IR-only login sensor policy.",
            irlume_common::config::FaceSensorPolicyObservation::Explicit(
                irlume_common::config::FaceSensorPolicy::Dual,
            )
            | irlume_common::config::FaceSensorPolicyObservation::DefaultDual => {
                "Honors your configured dual RGB+IR login sensor policy."
            }
            _ => "Honors the daemon's configured login sensor policy.",
        };
        self.confirm = Some((
            format!(
                "Test face authentication for {}?\n\n\
                 Engages the camera to verify this account without releasing a password. \
                 {policy_note} This does not test a system approval dialog.",
                self.user
            ),
            "Start test",
            ConfirmAct::AuthTest,
        ));
    }

    pub(in crate::tui) fn start_auth_test_sheet(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        self.close_active_sheets();
        self.log(
            '→',
            format!(
                "testing face authentication for {} (live coaching)…",
                self.user
            ),
        );
        self.auth_test_sheet = Some(AuthTestSheet::spawn(self.user.clone(), self.now()));
    }

    pub(in crate::tui) fn handle_auth_test_sheet_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => {
                if let Some(sheet) = self.auth_test_sheet.take() {
                    if sheet.is_running() {
                        sheet.cancel.store(true, Ordering::Relaxed);
                        self.log('·', "authentication test cancellation requested");
                    }
                }
            }
            KeyCode::Char('q') => {
                self.request_quit();
            }
            KeyCode::Char('r') => {
                let running = self
                    .auth_test_sheet
                    .as_ref()
                    .is_some_and(AuthTestSheet::is_running);
                if !running {
                    self.auth_test_sheet = None;
                    self.prompt_auth_test();
                }
            }
            _ => {}
        }
    }

    pub(in crate::tui) fn draw_auth_test_sheet(&self, f: &mut Frame) {
        let Some(sheet) = &self.auth_test_sheet else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let bounds = self.modal_bounds(f.area());
        let rect = sheet_bounds(bounds, 78, 22);
        let title = format!("Authentication Test ({})", printable(&sheet.user));
        let close = (!sheet.is_running()).then_some(Click::CloseSheet);
        let inner = render_sheet_frame(self, f, rect, &title, close);
        if inner.width < 18 || inner.height < 5 {
            return;
        }
        let theme = th();
        let policy_badge = match self.preference_state().face_sensor_policy {
            irlume_common::config::FaceSensorPolicyObservation::Explicit(
                irlume_common::config::FaceSensorPolicy::IrOnlyExperimental,
            ) => "Policy: IR-only (experimental)",
            irlume_common::config::FaceSensorPolicyObservation::Explicit(
                irlume_common::config::FaceSensorPolicy::Dual,
            )
            | irlume_common::config::FaceSensorPolicyObservation::DefaultDual => {
                "Policy: Dual RGB + IR"
            }
            _ => "Policy: Daemon configured",
        };

        let [header_row, body_area, footer_row] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .areas(inner);

        match &sheet.state {
            AuthTestState::Running { started, guidance } => {
                let elapsed = self.now().saturating_duration_since(*started);
                let elapsed_s = format!("{:.1} s", elapsed.as_secs_f64());
                let (badge_title, badge_hint) = guidance.map(guidance_badge).unwrap_or((
                    "Looking for your face…",
                    "Face the camera; no password is released.",
                ));
                let badge_col = match guidance {
                    Some(AuthGuidance::HoldStill) => theme.ok,
                    Some(AuthGuidance::Clear | AuthGuidance::Unknown) | None => theme.accent,
                    Some(_) => theme.warn,
                };
                let spin = if self.reduce_motion {
                    "●"
                } else {
                    SPIN[self.spin]
                };
                let hdr = vec![
                    Line::from(vec![
                        Span::styled(
                            format!("{spin} {badge_title}"),
                            Style::new().fg(badge_col).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("   {elapsed_s}   ·   {policy_badge}"),
                            theme.muted_style(),
                        ),
                    ]),
                    Line::from(Span::styled(badge_hint, theme.muted_style())),
                ];
                f.render_widget(Paragraph::new(hdr).wrap(Wrap { trim: false }), header_row);
                framing_viewfinder::draw_auth_viewfinder(
                    f,
                    body_area,
                    *guidance,
                    true,
                    self.reduce_motion,
                );
                let cancel_label = " [ Cancel ] ";
                let cancel_w = u16::try_from(cancel_label.len())
                    .unwrap_or(12)
                    .min(footer_row.width);
                let cancel_rect = Rect::new(footer_row.x, footer_row.y, cancel_w, 1);
                let cancel_style = if self.is_hovered(cancel_rect) {
                    button_hover_style()
                } else {
                    theme.chrome_pill_style()
                };
                if cancel_rect.width > 0 {
                    self.hit(cancel_rect, Click::DialogKey(KeyCode::Esc));
                }
                f.render_widget(
                    Paragraph::new(clip_line(
                        Line::from(vec![
                            Span::styled(cancel_label, cancel_style),
                            Span::styled(
                                " Esc cancel & close · no password released",
                                theme.muted_style(),
                            ),
                        ]),
                        usize::from(footer_row.width),
                    )),
                    footer_row,
                );
            }
            AuthTestState::Done(outcome) => {
                let elapsed_s = format!("{:.1} s", outcome.elapsed_ms as f64 / 1000.0);
                let (pill, col) = match outcome.verdict {
                    AuthTestVerdict::Recognized => ("● Recognized", theme.ok),
                    AuthTestVerdict::Refused => ("⚠ Not recognized", theme.warn),
                    AuthTestVerdict::PolicyRefused => {
                        let lower = outcome.reason.to_ascii_lowercase();
                        let heading = if lower.contains("retry")
                            || lower.contains("too many")
                            || lower.contains("wait")
                            || lower.contains("cooldown")
                            || lower.contains("limit")
                        {
                            "⚠ Face attempt limited"
                        } else if lower.contains("not configured")
                            || lower.contains("not enabled")
                            || lower.contains("method")
                            || lower.contains("fingerprint")
                        {
                            "⚠ Method unavailable"
                        } else {
                            "⚠ Blocked by policy"
                        };
                        (heading, theme.warn)
                    }
                    AuthTestVerdict::Cancelled => ("○ Cancelled", theme.muted),
                    AuthTestVerdict::Incomplete => ("✕ Did not complete", theme.warn),
                };
                let hdr = vec![
                    Line::from(vec![
                        Span::styled(pill, Style::new().fg(col).add_modifier(Modifier::BOLD)),
                        Span::styled(
                            format!("   {elapsed_s}   ·   {policy_badge}"),
                            theme.muted_style(),
                        ),
                    ]),
                    Line::from(Span::styled(
                        "No password was released.",
                        theme.muted_style(),
                    )),
                ];
                f.render_widget(Paragraph::new(hdr), header_row);
                let body_w = usize::from(body_area.width).max(1);
                let mut lines = vec![Line::raw("")];
                if let Some(tier) = &outcome.tier {
                    lines.extend(widgets::inspector_pane::format_kv_hanging(
                        "Auth tier",
                        tier,
                        11,
                        body_w,
                        theme.muted_style(),
                        Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                    ));
                }
                lines.extend(widgets::inspector_pane::format_kv_hanging(
                    "Result",
                    &outcome.reason,
                    11,
                    body_w,
                    theme.muted_style(),
                    Style::default(),
                ));
                lines.extend(widgets::inspector_pane::format_kv_hanging(
                    "Duration",
                    &elapsed_s,
                    11,
                    body_w,
                    theme.muted_style(),
                    theme.muted_style(),
                ));
                lines.push(Line::raw(""));
                lines.extend(widgets::inspector_pane::wrap_styled_line(
                    &Line::from(Span::styled(
                        "  Your password always remains available for login and unlock.",
                        theme.muted_style(),
                    )),
                    2,
                    body_w,
                ));
                f.render_widget(Paragraph::new(lines), body_area);
                f.render_widget(
                    Paragraph::new(clip_line(
                        Line::from(Span::styled(
                            "r run again (asks first) · Esc close",
                            theme.muted_style(),
                        )),
                        usize::from(footer_row.width),
                    )),
                    footer_row,
                );
            }
        }
    }
}
