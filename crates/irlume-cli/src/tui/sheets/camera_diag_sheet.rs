// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI visual Camera Diagnostics sheet (`CameraDiagSheet`).
//!
//! Consumes `Request::CameraDiagnosticsWithOptions` (with graceful fallback to
//! legacy `Request::CameraDiagnostics` on older daemons) off-thread via
//! `request_cancellable`. Strictly gated through `ConfirmAct::CameraDiagnostics`
//! (disclosing camera open + best-effort temporary session control restoration),
//! guarded by `App::capture_blocked()` upfront and on confirm, and tracked by
//! `App::daemon_task_running()`.

use super::super::*;
use super::{render_sheet_frame, sheet_bounds};
use irlume_common::{
    format_rgb_control_diagnostics, CameraDiagnosticsOptions, CameraDiagnosticsReport,
    CameraIlluminationNode, CameraIlluminationState, CameraRoleDiagnostic,
    CameraStreamRateEvidence, OperationErrorCode, Request, Response,
};
use ratatui::widgets::{LineGauge, Scrollbar, ScrollbarOrientation, ScrollbarState};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

/// Matches `daemon_client::CAMERA_DIAGNOSTICS_TIMEOUT` (120 s) so slow USB
/// cameras and AE warmup windows are never cut off prematurely.
pub(in crate::tui) const CAMERA_DIAG_TIMEOUT: Duration = Duration::from_secs(120);

pub(in crate::tui) enum CameraDiagState {
    Running { started: Instant },
    Ready(Box<CameraDiagnosticsReport>),
    Failed(String),
}

pub(in crate::tui) struct CameraDiagSheet {
    pub state: CameraDiagState,
    pub cancel: Arc<AtomicBool>,
    pub rx: Option<mpsc::Receiver<Result<CameraDiagnosticsReport, String>>>,
    pub scroll: u16,
    pub max_scroll: Cell<u16>,
}

impl Drop for CameraDiagSheet {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// Map a daemon `Request::CameraDiagnostics` reply into a structured report or
/// plain-word error message (including `"bad request"` version guidance).
pub(in crate::tui) fn map_camera_diag_reply(
    reply: std::io::Result<Response>,
) -> Result<CameraDiagnosticsReport, String> {
    match reply {
        Ok(Response::CameraDiagnostics(report)) => Ok(*report),
        Ok(Response::OperationError { code, cause, .. }) => {
            let phrase = match code {
                OperationErrorCode::CameraBusy => {
                    "Camera is in use by another app. Close it and retry."
                }
                OperationErrorCode::NotAuthorized => {
                    "This account is not permitted to run camera diagnostics."
                }
                OperationErrorCode::DeadlineExpired => "Camera diagnostics timed out.",
                OperationErrorCode::StartupTimedOut => "Camera did not start in time.",
                OperationErrorCode::EnrollmentWaitExhausted => {
                    "Camera initialization wait expired; try again shortly."
                }
                OperationErrorCode::OperationFailed | OperationErrorCode::Unknown => {
                    if cause.is_some() {
                        attempts::cause_phrase(cause)
                    } else {
                        "Camera diagnostics could not complete; check Diagnostics."
                    }
                }
            };
            Err(phrase.into())
        }
        Ok(Response::Error(msg)) if msg == "bad request" => {
            Err("Camera diagnostics requires a newer irlumed.".into())
        }
        Ok(Response::Error(msg)) => Err(printable(&msg)),
        Ok(_) => Err("Unexpected daemon reply to camera diagnostics.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {
            Err("Camera diagnostics cancelled.".into())
        }
        Err(e) => Err(format!(
            "Camera diagnostics failed: {}",
            printable(&e.to_string())
        )),
    }
}

impl CameraDiagSheet {
    pub(in crate::tui) fn spawn(now: Instant) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("tui-cam-diag-sheet".into())
            .spawn(move || {
                let deadline = Instant::now() + CAMERA_DIAG_TIMEOUT;
                let req = Request::CameraDiagnosticsWithOptions(CameraDiagnosticsOptions {
                    structured_errors: true,
                    ..Default::default()
                });
                let reply = match irlume_common::client::request_cancellable(
                    &req,
                    CAMERA_DIAG_TIMEOUT,
                    &worker_cancel,
                ) {
                    Ok(Response::Error(msg))
                        if msg == "bad request" && !worker_cancel.load(Ordering::Relaxed) =>
                    {
                        // Older daemon predating `CameraDiagnosticsWithOptions`:
                        // fall back gracefully to legacy `Request::CameraDiagnostics`
                        // within the same monotonic deadline budget.
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "camera diagnostics timed out",
                            ))
                        } else {
                            irlume_common::client::request_cancellable(
                                &Request::CameraDiagnostics,
                                remaining,
                                &worker_cancel,
                            )
                        }
                    }
                    other => other,
                };
                let _ = tx.send(map_camera_diag_reply(reply));
            });
        Self {
            state: CameraDiagState::Running { started: now },
            cancel,
            rx: Some(rx),
            scroll: 0,
            max_scroll: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_report(report: CameraDiagnosticsReport) -> Self {
        Self {
            state: CameraDiagState::Ready(Box::new(report)),
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
            scroll: 0,
            max_scroll: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_running(started: Instant) -> Self {
        Self {
            state: CameraDiagState::Running { started },
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
            scroll: 0,
            max_scroll: Cell::new(0),
        }
    }

    pub(in crate::tui) fn is_running(&self) -> bool {
        matches!(self.state, CameraDiagState::Running { .. }) || self.rx.is_some()
    }

    pub(in crate::tui) fn poll(&mut self) -> bool {
        let Some(rx) = &self.rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(Ok(report)) => {
                self.state = CameraDiagState::Ready(Box::new(report));
                self.rx = None;
                true
            }
            Ok(Err(err)) => {
                self.state = CameraDiagState::Failed(err);
                self.rx = None;
                true
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if matches!(self.state, CameraDiagState::Running { .. }) {
                    self.state = CameraDiagState::Failed(
                        "Camera diagnostics worker ended unexpectedly.".into(),
                    );
                }
                self.rx = None;
                true
            }
            Err(mpsc::TryRecvError::Empty) => false,
        }
    }

    pub(in crate::tui) fn scroll_by(&mut self, delta: isize) {
        let max = self.max_scroll.get();
        let cur = self.scroll.min(max);
        if delta < 0 {
            let step = u16::try_from(delta.unsigned_abs()).unwrap_or(u16::MAX);
            self.scroll = cur.saturating_sub(step);
        } else {
            let step = u16::try_from(delta).unwrap_or(u16::MAX);
            self.scroll = cur.saturating_add(step).min(max);
        }
    }
}

fn fps_value(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        num as f64 / den as f64
    }
}

/// Format an FPS floor without rounding fractional floors like `7.5` to `8`.
pub(in crate::tui) fn format_fps_floor(flr: f64) -> String {
    if !flr.is_finite() {
        return "0".into();
    }
    if (flr - flr.round()).abs() < 0.05 {
        format!("{:.0}", flr.round())
    } else {
        format!("{flr:.1}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoleRateVerdict {
    Pass,
    Fail,
    Missing,
    Unknown,
}

fn role_rate_verdict(role: &CameraRoleDiagnostic) -> RoleRateVerdict {
    match role.state.as_str() {
        "measured" => match role.evidence.as_ref() {
            Some(ev) if ev.meets_floor => RoleRateVerdict::Pass,
            Some(_) => RoleRateVerdict::Fail,
            None => RoleRateVerdict::Unknown,
        },
        "fail" => RoleRateVerdict::Fail,
        "missing" => RoleRateVerdict::Missing,
        _ => RoleRateVerdict::Unknown,
    }
}

fn role_verdict_label(role: &CameraRoleDiagnostic) -> (&'static str, RoleRateVerdict) {
    let verdict = role_rate_verdict(role);
    let label = match verdict {
        RoleRateVerdict::Pass => "PASS (meets floor)",
        RoleRateVerdict::Fail => "FAIL (under floor)",
        RoleRateVerdict::Missing => "missing",
        RoleRateVerdict::Unknown => "unknown (no rate evidence)",
    };
    (label, verdict)
}

fn format_evidence_lines(title: &str, role: &CameraRoleDiagnostic) -> Vec<Line<'static>> {
    let theme = th();
    let (verdict_text, verdict) = role_verdict_label(role);
    let verdict_style = match verdict {
        RoleRateVerdict::Pass => Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
        RoleRateVerdict::Missing => theme.muted_style(),
        RoleRateVerdict::Unknown => Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
        RoleRateVerdict::Fail => Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!("{title}  "),
            Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled(verdict_text, verdict_style),
    ])];
    let Some(ev) = &role.evidence else {
        lines.push(Line::from(Span::styled(
            if !role.known {
                "  Role not present on this device."
            } else {
                "  No stream rate evidence returned."
            },
            theme.muted_style(),
        )));
        return lines;
    };
    let fmt = match (ev.fourcc.as_deref(), ev.width, ev.height) {
        (Some(fourcc), Some(w), Some(h)) => format!("{} {w}x{h}", printable(fourcc)),
        (Some(fourcc), _, _) => printable(fourcc),
        _ => "unreported".into(),
    };
    let del = fps_value(ev.delivered_num, ev.delivered_den);
    let flr = fps_value(u64::from(ev.floor_num), u64::from(ev.floor_den));
    let eff_flr = flr * f64::from(ev.tolerance_percent) / 100.0;
    lines.push(Line::from(vec![
        Span::styled("  format     ", theme.muted_style()),
        Span::raw(fmt),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  delivered  ", theme.muted_style()),
        Span::styled(
            format!(
                "{del:.1} fps (floor {flr:.1} fps, {}% = {eff_flr:.1} fps)",
                ev.tolerance_percent
            ),
            Style::new().fg(if ev.meets_floor { theme.ok } else { theme.err }),
        ),
    ]));
    if let Some(startup) = ev.startup_ms {
        lines.push(Line::from(vec![
            Span::styled("  startup    ", theme.muted_style()),
            Span::raw(format!("{startup} ms")),
        ]));
    }
    match (ev.ae_warmup_frames, ev.ae_warmup_ms) {
        (Some(frames), Some(ms)) => {
            lines.push(Line::from(vec![
                Span::styled("  AE warmup  ", theme.muted_style()),
                Span::raw(format!("{frames} frames ({ms} ms)")),
            ]));
        }
        (Some(frames), None) => {
            lines.push(Line::from(vec![
                Span::styled("  AE warmup  ", theme.muted_style()),
                Span::raw(format!("{frames} frames")),
            ]));
        }
        (None, Some(ms)) => {
            lines.push(Line::from(vec![
                Span::styled("  AE warmup  ", theme.muted_style()),
                Span::raw(format!("{ms} ms")),
            ]));
        }
        (None, None) => {}
    }
    let span_s = ev.window_span_us as f64 / 1_000_000.0;
    lines.push(Line::from(vec![
        Span::styled("  window     ", theme.muted_style()),
        Span::raw(format!("{} deltas over {span_s:.2} s", ev.window_count)),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  drops      ", theme.muted_style()),
        Span::raw(format!(
            "{} cumulative drops (latest gap {})",
            ev.cumulative_drops, ev.sequence_gap
        )),
    ]));
    if let Some(parked) = ev.parked_startup_buffers {
        lines.push(Line::from(vec![
            Span::styled("  parked     ", theme.muted_style()),
            Span::raw(format!("{parked} startup buffers")),
        ]));
    }
    lines.push(Line::from(vec![
        Span::styled("  clock      ", theme.muted_style()),
        Span::styled(
            format!("{} ({})", printable(&ev.clock), printable(&ev.source)),
            theme.muted_style(),
        ),
    ]));
    lines
}

fn format_illumination_lines(illum: &CameraIlluminationState) -> Vec<Line<'static>> {
    let theme = th();
    let node = match illum.node {
        CameraIlluminationNode::Present => "present",
        CameraIlluminationNode::Absent => "absent",
    };
    let summary = match (
        illum.frames_classified,
        illum.frames_lit,
        illum.ambient_observed,
    ) {
        (Some(classified), Some(lit), Some(ambient)) => {
            let ambient_text = if ambient {
                "ambient observed"
            } else {
                "ambient not observed"
            };
            format!("metadata node {node} · {classified} classified, {lit} lit, {ambient_text}")
        }
        _ => format!("metadata node {node} · illumination statistics unavailable"),
    };
    let mut lines = vec![
        Line::from(Span::styled(
            "IR illumination metadata:",
            Style::new().fg(theme.accent),
        )),
        Line::from(Span::styled(summary, theme.muted_style())),
    ];
    if let Some(stats) = &illum.capture_stats {
        let mut parts = Vec::with_capacity(3);
        if let Some(exposure_100ns) = stats.exposure_time_100ns {
            let ms = exposure_100ns as f64 / 10_000.0;
            parts.push(format!("Exposure: {ms:.1} ms"));
        }
        if let Some(iso) = stats.iso_speed {
            parts.push(format!("ISO {iso}"));
        }
        if let (Some(num), Some(den)) = (stats.sensor_framerate_num, stats.sensor_framerate_den) {
            if den > 0 {
                let fps = f64::from(num) / f64::from(den);
                parts.push(format!("Sensor: {fps:.1} fps"));
            }
        }
        if !parts.is_empty() {
            lines.push(Line::from(Span::styled(
                parts.join(" · "),
                theme.muted_style(),
            )));
        }
    }
    if illum.metadata_inverted == Some(true) {
        lines.push(Line::from(Span::styled(
            "⚠ Illumination metadata inverted (dark frames brighter than lit; firmware flags ignored)",
            Style::new().fg(theme.warn),
        )));
    }
    lines
}

fn draw_fps_gauge(f: &mut Frame, area: Rect, label: &str, ev: &CameraStreamRateEvidence) {
    if area.width < 16 || area.height == 0 {
        return;
    }
    let theme = th();
    let mono = theme.depth == theme::ColorDepth::Monochrome;
    let del = fps_value(ev.delivered_num, ev.delivered_den);
    let flr = fps_value(u64::from(ev.floor_num), u64::from(ev.floor_den));
    let flr_text = format_fps_floor(flr);
    let raw_ratio = if flr > 0.0 { del / flr } else { 0.0 };
    let ratio = if raw_ratio.is_finite() {
        raw_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let color = if ev.meets_floor { theme.ok } else { theme.err };
    let filled = if mono {
        Style::default()
    } else {
        Style::new().fg(color)
    };
    let unfilled = if mono {
        Style::default()
    } else {
        theme.muted_style()
    };
    let gauge = LineGauge::default()
        .ratio(ratio)
        .filled_symbol("━")
        .unfilled_symbol("─")
        .filled_style(filled)
        .unfilled_style(unfilled)
        .label(Span::styled(
            format!("{label} {del:.1}/{flr_text} fps"),
            filled,
        ));
    f.render_widget(gauge, area);
}

impl App {
    /// Prompt with explicit camera-open + session-control-restore disclosure
    /// before starting `CameraDiagSheet`. Enforces `capture_blocked()` upfront.
    pub(in crate::tui) fn prompt_camera_diagnostics(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        self.snapshot_configured_pair_confirmation();
        self.confirm = Some((
            "Run live camera diagnostics?\n\n\
             Opens the camera and captures gated samples to measure negotiated format, delivered FPS, startup/AE warmup, skew, and pre-tuning RGB controls. \
             Temporary session controls are restored on close (best-effort); no persistent config is written."
                .into(),
            "Run diagnostics",
            ConfirmAct::CameraDiagnostics,
        ));
    }

    pub(in crate::tui) fn start_camera_diag_sheet(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        self.close_active_sheets();
        self.log(
            '→',
            "running camera diagnostics (measuring format, delivered FPS, warmup, and skew)…",
        );
        self.camera_diag_sheet = Some(CameraDiagSheet::spawn(self.now()));
    }

    pub(in crate::tui) fn handle_camera_diag_sheet_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => {
                if let Some(sheet) = self.camera_diag_sheet.take() {
                    if sheet.is_running() {
                        sheet.cancel.store(true, Ordering::Relaxed);
                        self.log('·', "camera diagnostics cancellation requested");
                    }
                }
            }
            KeyCode::Char('q') => {
                self.request_quit();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll_by(-1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll_by(1);
                }
            }
            KeyCode::PageUp => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll_by(-6);
                }
            }
            KeyCode::PageDown => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll_by(6);
                }
            }
            KeyCode::Home => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll = 0;
                }
            }
            KeyCode::End => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll = sheet.max_scroll.get();
                }
            }
            KeyCode::Char('r') => {
                let running = self
                    .camera_diag_sheet
                    .as_ref()
                    .is_some_and(CameraDiagSheet::is_running);
                if !running {
                    self.camera_diag_sheet = None;
                    self.prompt_camera_diagnostics();
                }
            }
            _ => {}
        }
    }

    pub(in crate::tui) fn draw_camera_diag_sheet(&self, f: &mut Frame) {
        let Some(sheet) = &self.camera_diag_sheet else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let bounds = self.modal_bounds(f.area());
        let rect = sheet_bounds(bounds, 90, 26);
        let close = (!sheet.is_running()).then_some(Click::CloseSheet);
        let inner = render_sheet_frame(self, f, rect, "Camera Diagnostics", close);
        if inner.width < 16 || inner.height < 4 {
            return;
        }
        let theme = th();
        let [body_area, footer_row] =
            Layout::vertical([Constraint::Min(2), Constraint::Length(1)]).areas(inner);

        match &sheet.state {
            CameraDiagState::Running { started } => {
                let elapsed = self.now().saturating_duration_since(*started).as_secs();
                let spin = if self.reduce_motion {
                    "·"
                } else {
                    SPIN[self.spin]
                };
                let lines = vec![
                    Line::raw(""),
                    Line::from(Span::styled(
                        format!("{spin} Capturing gated camera samples… ({elapsed}s)"),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    )),
                    Line::raw(""),
                    Line::from(Span::styled(
                        "Measuring RGB/IR negotiated format, delivered FPS, startup/AE warmup, and pairing skew.",
                        theme.muted_style(),
                    )),
                    Line::from(Span::styled(
                        "Temporary session controls are restored on close (best-effort).",
                        theme.muted_style(),
                    )),
                ];
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body_area);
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
                            Span::styled(" Esc cancel & close", theme.muted_style()),
                        ]),
                        usize::from(footer_row.width),
                    )),
                    footer_row,
                );
            }
            CameraDiagState::Failed(msg) => {
                let lines = vec![
                    Line::from(Span::styled(
                        "✕ Camera diagnostics did not complete",
                        Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
                    )),
                    Line::raw(""),
                    Line::raw(msg.clone()),
                ];
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body_area);
                f.render_widget(
                    Paragraph::new(clip_line(
                        Line::from(Span::styled(
                            "r retry (asks first) · Esc close",
                            theme.muted_style(),
                        )),
                        usize::from(footer_row.width),
                    )),
                    footer_row,
                );
            }
            CameraDiagState::Ready(report) => {
                let rgb_verdict = role_rate_verdict(&report.rgb);
                let ir_verdict = role_rate_verdict(&report.ir);
                let rgb_ok = rgb_verdict == RoleRateVerdict::Pass;
                let ir_measured = ir_verdict == RoleRateVerdict::Pass;
                let ir_ok = !report.ir.known || ir_measured;
                let any_fail = rgb_verdict == RoleRateVerdict::Fail
                    || (report.ir.known && ir_verdict == RoleRateVerdict::Fail);
                let any_unknown = rgb_verdict == RoleRateVerdict::Unknown
                    || (report.ir.known && ir_verdict == RoleRateVerdict::Unknown);
                let (pill, pill_col) = if rgb_ok && ir_ok {
                    ("● RATE FLOOR PASSED", theme.ok)
                } else if rgb_ok || ir_measured {
                    ("⚠ PARTIAL / DEGRADED", theme.warn)
                } else if !any_fail && any_unknown {
                    ("◐ UNKNOWN / UNVERIFIED", theme.warn)
                } else {
                    ("✕ FAILED", theme.err)
                };
                let skew_text = match report.skew_us {
                    Some(us) => format!("{:.1} ms ({us} us)", us as f64 / 1000.0),
                    None => "n/a".into(),
                };
                let header_line = Line::from(vec![
                    Span::styled(
                        format!(" {pill} "),
                        Style::new().fg(pill_col).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("  strategy: ", theme.muted_style()),
                    Span::raw(printable(&report.capture_strategy)),
                    Span::styled("  ·  skew: ", theme.muted_style()),
                    Span::raw(skew_text),
                ]);

                // Optional top FPS gauge strip if height >= 10.
                let has_gauges = body_area.height >= 10
                    && (report.rgb.evidence.is_some() || report.ir.evidence.is_some());
                let [hdr_rect, gauge_rect, content_area] = Layout::vertical([
                    Constraint::Length(1),
                    Constraint::Length(if has_gauges { 2 } else { 0 }),
                    Constraint::Min(2),
                ])
                .areas(body_area);
                f.render_widget(
                    Paragraph::new(clip_line(header_line, usize::from(hdr_rect.width))),
                    hdr_rect,
                );
                if has_gauges {
                    let g_row = Rect::new(
                        gauge_rect.x,
                        gauge_rect.y.saturating_add(1),
                        gauge_rect.width,
                        1,
                    );
                    let [g_left, _, g_right] = Layout::horizontal([
                        Constraint::Fill(1),
                        Constraint::Length(2),
                        Constraint::Fill(1),
                    ])
                    .areas(g_row);
                    if let Some(ev) = &report.rgb.evidence {
                        draw_fps_gauge(f, g_left, "RGB", ev);
                    }
                    if let Some(ev) = &report.ir.evidence {
                        draw_fps_gauge(f, g_right, "IR", ev);
                    }
                }

                // Side-by-side RGB + IR detail blocks on wide sheets, stacked on narrow.
                let rgb_lines = format_evidence_lines("RGB stream", &report.rgb);
                let ir_lines = format_evidence_lines("IR stream", &report.ir);
                let controls_text = report
                    .rgb
                    .rgb_controls
                    .as_deref()
                    .map(|c| printable(&format_rgb_control_diagnostics(c)))
                    .unwrap_or_else(|| "not reported".into());

                let [probe_left, probe_right] =
                    Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                        .areas(content_area);
                let left_w = probe_left.width.max(1);
                let right_w = probe_right.width.saturating_sub(1).max(1);
                let rgb_para = Paragraph::new(rgb_lines.clone()).wrap(Wrap { trim: false });
                let ir_para = Paragraph::new(ir_lines.clone()).wrap(Wrap { trim: false });
                let wrapped_role_h =
                    u16::try_from(rgb_para.line_count(left_w).max(ir_para.line_count(right_w)))
                        .unwrap_or(u16::MAX);
                let fits_side_by_side = content_area.width >= 66
                    && content_area.height >= 9
                    && wrapped_role_h <= content_area.height.saturating_sub(3);

                if fits_side_by_side {
                    let [cols_area, extra_area] =
                        Layout::vertical([Constraint::Length(wrapped_role_h), Constraint::Min(2)])
                            .areas(content_area);
                    let [left_col, right_col] = Layout::horizontal([
                        Constraint::Percentage(50),
                        Constraint::Percentage(50),
                    ])
                    .areas(cols_area);
                    f.render_widget(rgb_para, left_col);
                    let right_blk = Block::new()
                        .borders(ratatui::widgets::Borders::LEFT)
                        .border_style(theme.muted_style());
                    let right_inner = right_blk.inner(right_col);
                    f.render_widget(right_blk, right_col);
                    f.render_widget(ir_para, right_inner);

                    let mut extra_lines = vec![
                        Line::from(Span::styled(
                            "Pre-tuning RGB V4L2 controls (restored on close, best-effort):",
                            Style::new().fg(theme.accent),
                        )),
                        Line::from(Span::styled(controls_text, theme.muted_style())),
                    ];
                    if let Some(illum) = &report.illumination {
                        extra_lines.push(Line::raw(""));
                        extra_lines.extend(format_illumination_lines(illum));
                    }
                    let extra_p = Paragraph::new(extra_lines).wrap(Wrap { trim: false });
                    let full_h =
                        u16::try_from(extra_p.line_count(extra_area.width)).unwrap_or(u16::MAX);
                    let needs_sb = full_h > extra_area.height && extra_area.width > 4;
                    let extra_text_w = if needs_sb {
                        extra_area.width.saturating_sub(2).max(1)
                    } else {
                        extra_area.width
                    };
                    let total_h =
                        u16::try_from(extra_p.line_count(extra_text_w)).unwrap_or(u16::MAX);
                    let max_s = total_h.saturating_sub(extra_area.height);
                    sheet.max_scroll.set(max_s);
                    let scroll = sheet.scroll.min(max_s);
                    f.render_widget(
                        extra_p.scroll((scroll, 0)),
                        Rect::new(extra_area.x, extra_area.y, extra_text_w, extra_area.height),
                    );
                    if max_s > 0 {
                        draw_sheet_scrollbar(
                            self,
                            f,
                            extra_area,
                            scroll,
                            max_s,
                            ScrollbarKind::CameraDiagSheet,
                            Click::ScrollCameraDiagSheet,
                        );
                    }
                } else {
                    let mut all_lines = rgb_lines;
                    all_lines.push(Line::raw(""));
                    all_lines.extend(ir_lines);
                    all_lines.push(Line::raw(""));
                    all_lines.push(Line::from(Span::styled(
                        "Pre-tuning RGB controls:",
                        Style::new().fg(theme.accent),
                    )));
                    all_lines.push(Line::from(Span::styled(controls_text, theme.muted_style())));
                    if let Some(illum) = &report.illumination {
                        all_lines.push(Line::raw(""));
                        all_lines.extend(format_illumination_lines(illum));
                    }
                    let para = Paragraph::new(all_lines).wrap(Wrap { trim: false });
                    let full_h =
                        u16::try_from(para.line_count(content_area.width)).unwrap_or(u16::MAX);
                    let needs_sb = full_h > content_area.height && content_area.width > 4;
                    let text_w = if needs_sb {
                        content_area.width.saturating_sub(2).max(1)
                    } else {
                        content_area.width
                    };
                    let total_h = u16::try_from(para.line_count(text_w)).unwrap_or(u16::MAX);
                    let max_s = total_h.saturating_sub(content_area.height);
                    sheet.max_scroll.set(max_s);
                    let scroll = sheet.scroll.min(max_s);
                    f.render_widget(
                        para.scroll((scroll, 0)),
                        Rect::new(content_area.x, content_area.y, text_w, content_area.height),
                    );
                    if max_s > 0 {
                        draw_sheet_scrollbar(
                            self,
                            f,
                            content_area,
                            scroll,
                            max_s,
                            ScrollbarKind::CameraDiagSheet,
                            Click::ScrollCameraDiagSheet,
                        );
                    }
                }
                f.render_widget(
                    Paragraph::new(clip_line(
                        Line::from(Span::styled(
                            "↑↓ scroll · r re-run (asks first) · Esc close",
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

pub(super) fn draw_sheet_scrollbar<F>(
    app: &App,
    f: &mut Frame,
    area: Rect,
    scroll: u16,
    max: u16,
    kind: ScrollbarKind,
    make_click: F,
) where
    F: Fn(u16) -> Click,
{
    if max == 0 || area.width < 2 || area.height == 0 {
        return;
    }
    let track = Rect::new(area.right().saturating_sub(1), area.y, 1, area.height);
    let mut state =
        ScrollbarState::new(usize::from(max).saturating_add(1)).position(usize::from(scroll));
    let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .track_symbol(Some("│"))
        .thumb_symbol("█")
        .thumb_style(Style::new().fg(th().accent))
        .track_style(th().muted_style());
    f.render_stateful_widget(bar, track, &mut state);
    app.register_drag(
        track,
        DragTarget::ModalScrollbar {
            kind,
            track,
            max: usize::from(max),
        },
    );
    let h = track.height;
    for r in 0..h {
        let target = if h <= 1 {
            0
        } else {
            ((u32::from(r) * u32::from(max)) / u32::from(h - 1)) as u16
        };
        app.hit(
            Rect::new(track.x, track.y.saturating_add(r), 1, 1),
            make_click(target),
        );
    }
}
