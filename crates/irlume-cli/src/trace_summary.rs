// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Structurally share-safe summary renderer for validated diagnostic traces.

use std::collections::HashMap;
use std::fmt::Write as _;

use irlume_common::diagnostics::{
    CameraRoleLabel, CaptureSchedule, CaptureScheduleSource, CategoricalOutcome,
    EmitterTraceOutcome, ExactFraction, ExactStreamContract, IrFaceRoiTraceOutcome, OperationClass,
    QualificationReason, QualificationState, RateEvidenceDecision, RuntimeViolationLabel,
    ShareSafeEventKind, SpeculativeIdentityOutcome, TraceEventKind, TraceRecord,
    TraceRefusalReason, TraceStage, V5_TRACE_SCHEMA_VERSION,
};

use crate::trace::{
    collect_segments, ir_washout_exposure_suffix, ir_washout_summary, merge_intervals,
    recorded_ir_clipping, sequential_intervals, stage_interval_observed, union_us, SegmentRule,
    StageInterval,
};

const STAGES_PER_LINE: usize = 4;

/// Render a structurally share-safe summary from already-validated trace records.
///
/// Every `TraceEventKind` variant is matched exhaustively without a wildcard so
/// future variants cannot silently appear in share-safe output. `Decision`
/// scores, thresholds, metric names, verdicts, and raw `OperationId` hex strings
/// are never rendered.
pub(crate) fn summarize_records(records: &[TraceRecord]) -> Result<String, String> {
    let mut group_index: HashMap<[u8; 16], usize> = HashMap::new();
    let mut groups: Vec<Vec<&TraceRecord>> = Vec::new();
    let mut dropped = 0_u64;
    let mut stream_finish: Option<CategoricalOutcome> = None;

    for record in records {
        let key = *record.operation_id.as_bytes();
        let idx = match group_index.get(&key) {
            Some(&idx) => idx,
            None => {
                let idx = groups.len();
                group_index.insert(key, idx);
                groups.push(Vec::new());
                idx
            }
        };
        groups[idx].push(record);

        match record.event {
            TraceEventKind::EventsDropped { count } => {
                dropped = dropped.saturating_add(count);
            }
            TraceEventKind::Finished { outcome } => {
                stream_finish = Some(outcome);
            }
            TraceEventKind::TraceStarted { .. }
            | TraceEventKind::Shared { .. }
            | TraceEventKind::StreamContract { .. }
            | TraceEventKind::StreamEvidence { .. }
            | TraceEventKind::Emitter { .. }
            | TraceEventKind::IrFaceRoi { .. }
            | TraceEventKind::StageTiming { .. }
            | TraceEventKind::DetectorCount { .. }
            | TraceEventKind::RateEvidence { .. }
            | TraceEventKind::Decision { .. }
            | TraceEventKind::AuthenticationRefusal { .. }
            | TraceEventKind::SpeculativeIdentity { .. } => {}
        }
    }

    // CLOCK_MONOTONIC cannot move backward within a single operation group.
    for group in &groups {
        if group
            .windows(2)
            .any(|pair| pair[1].monotonic_us < pair[0].monotonic_us)
        {
            return Err("trace timestamps are not monotonic; summary refused".into());
        }
    }

    let mut output = String::new();
    let trace_schema = records.first().map(|record| record.trace_schema);
    if let Some(schema) = trace_schema {
        writeln!(output, "Irlume share-safe trace summary (schema {schema})").unwrap();
    } else {
        writeln!(output, "Irlume share-safe trace summary (empty)").unwrap();
    }
    writeln!(
        output,
        "Privacy: inspect before sharing. Contains no scores, thresholds, match/liveness measurements, frames, templates, usernames, operation IDs, or device paths."
    )
    .unwrap();
    writeln!(output, "Records: {}", records.len()).unwrap();
    if dropped == 0 {
        writeln!(output, "Events dropped before recording: 0").unwrap();
    } else {
        writeln!(
            output,
            "Events dropped before recording: {dropped} (incomplete trace: timing envelopes and negative washout claims omitted)"
        )
        .unwrap();
    }
    if let Some(outcome) = stream_finish {
        if outcome != CategoricalOutcome::Completed {
            writeln!(output, "Stream end: {outcome:?}").unwrap();
        }
    }

    let substantive: Vec<&[&TraceRecord]> = groups
        .iter()
        .map(Vec::as_slice)
        .filter(|group| !group.iter().all(|record| is_control_event(&record.event)))
        .collect();

    if substantive.is_empty() {
        writeln!(output).unwrap();
        writeln!(
            output,
            "Operations: 0 (no operations recorded in this trace)"
        )
        .unwrap();
        return Ok(output);
    }

    let schema = trace_schema.unwrap_or(0);
    for (index, operation_records) in substantive.into_iter().enumerate() {
        writeln!(output).unwrap();
        render_operation(&mut output, index + 1, schema, dropped, operation_records);
    }

    Ok(output)
}

const fn is_control_event(event: &TraceEventKind) -> bool {
    match event {
        TraceEventKind::TraceStarted { .. }
        | TraceEventKind::EventsDropped { .. }
        | TraceEventKind::Finished { .. } => true,
        TraceEventKind::Shared { .. }
        | TraceEventKind::StreamContract { .. }
        | TraceEventKind::StreamEvidence { .. }
        | TraceEventKind::Emitter { .. }
        | TraceEventKind::IrFaceRoi { .. }
        | TraceEventKind::StageTiming { .. }
        | TraceEventKind::DetectorCount { .. }
        | TraceEventKind::RateEvidence { .. }
        | TraceEventKind::Decision { .. }
        | TraceEventKind::AuthenticationRefusal { .. }
        | TraceEventKind::SpeculativeIdentity { .. } => false,
    }
}

struct StageStats {
    stage: TraceStage,
    count: u64,
    min_us: u64,
    max_us: u64,
    total_us: u64,
}

struct CountStats {
    samples: u64,
    min: u32,
    max: u32,
}

impl CountStats {
    fn record(&mut self, value: u32) {
        self.samples = self.samples.saturating_add(1);
        self.min = self.min.min(value);
        self.max = self.max.max(value);
    }

    fn format(&self, role: &str) -> String {
        if self.samples == 1 {
            format!("{role}: {}", self.min)
        } else if self.min == self.max {
            format!("{role}: {} ({}x)", self.min, self.samples)
        } else {
            format!("{role}: {}..{} ({}x)", self.min, self.max, self.samples)
        }
    }
}

struct StreamSegment {
    samples: u64,
    min_delivered_fps: f64,
    max_delivered_fps: f64,
    min_floor_fps: f64,
    max_dropped_frames: u64,
    last_dropped_frames: u64,
    max_continuity_epoch: u64,
    last_continuity_epoch: u64,
    active_ir_true: u64,
    active_ir_classified: u64,
    contract_ref: Option<usize>,
}

impl StreamSegment {
    fn new(
        delivered_fps: f64,
        min_fps: f64,
        dropped_frames: u64,
        continuity_epoch: u64,
        active_ir: Option<bool>,
        contract_ref: Option<usize>,
    ) -> Self {
        let mut segment = Self {
            samples: 1,
            min_delivered_fps: delivered_fps,
            max_delivered_fps: delivered_fps,
            min_floor_fps: min_fps,
            max_dropped_frames: dropped_frames,
            last_dropped_frames: dropped_frames,
            max_continuity_epoch: continuity_epoch,
            last_continuity_epoch: continuity_epoch,
            active_ir_true: 0,
            active_ir_classified: 0,
            contract_ref,
        };
        segment.record_active_ir(active_ir);
        segment
    }

    fn update(
        &mut self,
        delivered_fps: f64,
        min_fps: f64,
        dropped_frames: u64,
        continuity_epoch: u64,
        active_ir: Option<bool>,
    ) {
        self.samples = self.samples.saturating_add(1);
        self.min_delivered_fps = self.min_delivered_fps.min(delivered_fps);
        self.max_delivered_fps = self.max_delivered_fps.max(delivered_fps);
        self.min_floor_fps = self.min_floor_fps.min(min_fps);
        self.max_dropped_frames = self.max_dropped_frames.max(dropped_frames);
        self.last_dropped_frames = dropped_frames;
        self.max_continuity_epoch = self.max_continuity_epoch.max(continuity_epoch);
        self.last_continuity_epoch = continuity_epoch;
        self.record_active_ir(active_ir);
    }

    fn record_active_ir(&mut self, active_ir: Option<bool>) {
        if let Some(active) = active_ir {
            self.active_ir_classified = self.active_ir_classified.saturating_add(1);
            if active {
                self.active_ir_true = self.active_ir_true.saturating_add(1);
            }
        }
    }
}

#[derive(Default)]
struct RoleStreamTracker {
    segments: Vec<StreamSegment>,
    split_next: bool,
    last_contract: Option<(usize, ExactStreamContract, ExactStreamContract)>,
}

impl RoleStreamTracker {
    fn mark_split(&mut self) {
        if !self.segments.is_empty() {
            self.split_next = true;
        }
    }

    fn mark_fallback_split(&mut self) {
        self.mark_split();
        self.last_contract = None;
    }

    fn observe_contract(
        &mut self,
        contract_id: usize,
        requested: &ExactStreamContract,
        accepted: &ExactStreamContract,
    ) {
        let changed = match &self.last_contract {
            Some((_, prev_req, prev_acc)) => prev_req != requested || prev_acc != accepted,
            None => true,
        };
        if changed {
            self.mark_split();
            self.last_contract = Some((contract_id, requested.clone(), accepted.clone()));
        }
    }

    fn push(
        &mut self,
        delivered: ExactFraction,
        minimum: ExactFraction,
        dropped_frames: u64,
        continuity_epoch: u64,
        active_ir: Option<bool>,
    ) {
        let delivered_fps = fraction_to_f64(delivered);
        let min_fps = fraction_to_f64(minimum);
        let needs_new = match self.segments.last() {
            None => true,
            Some(last) => {
                self.split_next
                    || dropped_frames < last.last_dropped_frames
                    || continuity_epoch < last.last_continuity_epoch
            }
        };
        if needs_new {
            let contract_ref = self.last_contract.as_ref().map(|(id, _, _)| *id);
            self.segments.push(StreamSegment::new(
                delivered_fps,
                min_fps,
                dropped_frames,
                continuity_epoch,
                active_ir,
                contract_ref,
            ));
            self.split_next = false;
        } else if let Some(last) = self.segments.last_mut() {
            last.update(
                delivered_fps,
                min_fps,
                dropped_frames,
                continuity_epoch,
                active_ir,
            );
        }
    }

    fn render_lines(&self, role: &str, out: &mut Vec<String>) {
        let multi = self.segments.len() > 1;
        for (idx, seg) in self.segments.iter().enumerate() {
            let mut line = String::new();
            write!(line, "{role}").unwrap();
            if multi {
                write!(line, " [{}]", idx + 1).unwrap();
            }
            if seg.samples > 1 {
                write!(line, " ({}x)", seg.samples).unwrap();
            }
            if seg.samples == 1 {
                write!(line, ": {:.2} fps delivered", seg.min_delivered_fps).unwrap();
            } else {
                write!(
                    line,
                    ": {:.2}..{:.2} fps delivered",
                    seg.min_delivered_fps, seg.max_delivered_fps
                )
                .unwrap();
            }
            write!(
                line,
                " (min {:.2} fps), drops {}",
                seg.min_floor_fps, seg.max_dropped_frames
            )
            .unwrap();
            if seg.max_continuity_epoch > 0 {
                write!(line, ", max_epoch {}", seg.max_continuity_epoch).unwrap();
            }
            if seg.active_ir_classified > 0 {
                if seg.active_ir_classified == 1 && seg.samples == 1 {
                    if seg.active_ir_true == 1 {
                        line.push_str(", active_ir=true");
                    } else {
                        line.push_str(", active_ir=false");
                    }
                } else if seg.active_ir_true > 0 {
                    write!(
                        line,
                        ", active_ir=true ({}/{})",
                        seg.active_ir_true, seg.active_ir_classified
                    )
                    .unwrap();
                } else if seg.active_ir_classified == seg.samples {
                    line.push_str(", active_ir=false");
                } else {
                    write!(line, ", active_ir=false (0/{})", seg.active_ir_classified).unwrap();
                }
            }
            if let Some(contract_id) = seg.contract_ref {
                write!(line, ", contract [{contract_id}]").unwrap();
            }
            out.push(line);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IrFaceRoiSummaryEntry {
    outcome: IrFaceRoiTraceOutcome,
    proactive: bool,
    settle_frames: Option<(u32, u32, u32)>,
    count: u64,
}

#[derive(Default)]
struct OperationAccumulator {
    schedules: Vec<String>,
    fallbacks: Vec<&'static str>,
    qualifications: Vec<String>,
    lifecycles: Vec<String>,
    contracts: Vec<String>,
    rate_evidence: Vec<String>,
    rgb_streams: RoleStreamTracker,
    ir_streams: RoleStreamTracker,
    intervals: Vec<StageInterval>,
    left_clipped: bool,
    stages: Vec<StageStats>,
    speculative_identity: Vec<(SpeculativeIdentityOutcome, u64)>,
    emitters: Vec<(EmitterTraceOutcome, u64)>,
    ir_face_roi: Vec<IrFaceRoiSummaryEntry>,
    rgb_detections: Option<CountStats>,
    ir_detections: Option<CountStats>,
    refusals: Vec<(TraceRefusalReason, u64)>,
    outcome: Option<CategoricalOutcome>,
    finalization_count: usize,
}

impl OperationAccumulator {
    fn absorb(&mut self, record: &TraceRecord) {
        match &record.event {
            TraceEventKind::TraceStarted { .. }
            | TraceEventKind::EventsDropped { .. }
            | TraceEventKind::Finished { .. } => {}
            TraceEventKind::Shared { transition } => self.absorb_shared(transition),
            TraceEventKind::StreamContract {
                role,
                requested,
                accepted,
            } => {
                let line = format!(
                    "{}: requested {}, accepted {}",
                    camera_role_name(*role),
                    format_contract(requested),
                    format_contract(accepted),
                );
                let contract_id = match self.contracts.iter().position(|existing| existing == &line)
                {
                    Some(idx) => idx + 1,
                    None => {
                        self.contracts.push(line);
                        self.contracts.len()
                    }
                };
                match role {
                    CameraRoleLabel::Rgb => {
                        self.rgb_streams
                            .observe_contract(contract_id, requested, accepted);
                    }
                    CameraRoleLabel::Ir => {
                        self.ir_streams
                            .observe_contract(contract_id, requested, accepted);
                    }
                }
            }
            TraceEventKind::RateEvidence {
                role,
                decision,
                deltas,
                probe_deltas,
                offset_us,
                elapsed_us,
                parked_startup_buffers,
            } => {
                let mut line = format!(
                    "{}: {} ({deltas} deltas",
                    camera_role_name(*role),
                    rate_decision_name(*decision)
                );
                if let Some(probe) = probe_deltas {
                    write!(line, ", probe {probe} deltas").unwrap();
                }
                write!(
                    line,
                    ", offset {}, window {}",
                    format_duration_us(*offset_us),
                    format_duration_us(*elapsed_us)
                )
                .unwrap();
                if let Some(parked) = parked_startup_buffers {
                    if *parked > 0 {
                        write!(line, ", parked {parked}").unwrap();
                    }
                }
                line.push(')');
                self.rate_evidence.push(line);
            }
            TraceEventKind::StreamEvidence {
                role,
                delivered,
                minimum,
                dropped_frames,
                continuity_epoch,
                active_ir,
            } => {
                let tracker = match role {
                    CameraRoleLabel::Rgb => &mut self.rgb_streams,
                    CameraRoleLabel::Ir => &mut self.ir_streams,
                };
                tracker.push(
                    *delivered,
                    *minimum,
                    *dropped_frames,
                    *continuity_epoch,
                    *active_ir,
                );
            }
            TraceEventKind::StageTiming { stage, elapsed_us } => {
                if *stage == TraceStage::Finalization {
                    self.finalization_count += 1;
                }
                let observed = stage_interval_observed(*stage, record.monotonic_us, *elapsed_us);
                self.left_clipped |= observed.left_clipped;
                self.intervals.push(observed.interval);
                if let Some(existing) = self.stages.iter_mut().find(|entry| entry.stage == *stage) {
                    existing.count = existing.count.saturating_add(1);
                    existing.min_us = existing.min_us.min(*elapsed_us);
                    existing.max_us = existing.max_us.max(*elapsed_us);
                    existing.total_us = existing.total_us.saturating_add(*elapsed_us);
                } else {
                    self.stages.push(StageStats {
                        stage: *stage,
                        count: 1,
                        min_us: *elapsed_us,
                        max_us: *elapsed_us,
                        total_us: *elapsed_us,
                    });
                }
            }
            TraceEventKind::SpeculativeIdentity { outcome } => {
                if let Some((last, count)) = self.speculative_identity.last_mut() {
                    if *last == *outcome {
                        *count = count.saturating_add(1);
                        return;
                    }
                }
                self.speculative_identity.push((*outcome, 1));
            }
            TraceEventKind::Emitter { outcome } => {
                if let Some((last, count)) = self.emitters.last_mut() {
                    if *last == *outcome {
                        *count = count.saturating_add(1);
                        return;
                    }
                }
                self.emitters.push((*outcome, 1));
            }
            TraceEventKind::IrFaceRoi {
                outcome,
                proactive,
                settle_ir_frames,
                settle_lit_frames,
                settle_rgb_frames,
            } => {
                let settle_frames = settle_ir_frames
                    .zip(*settle_lit_frames)
                    .zip(*settle_rgb_frames)
                    .map(|((ir, lit), rgb)| (ir, lit, rgb));
                if let Some(last) = self.ir_face_roi.last_mut() {
                    if last.outcome == *outcome
                        && last.proactive == *proactive
                        && last.settle_frames == settle_frames
                    {
                        last.count = last.count.saturating_add(1);
                        return;
                    }
                }
                self.ir_face_roi.push(IrFaceRoiSummaryEntry {
                    outcome: *outcome,
                    proactive: *proactive,
                    settle_frames,
                    count: 1,
                });
            }
            TraceEventKind::DetectorCount { role, count } => {
                let slot = match role {
                    CameraRoleLabel::Rgb => &mut self.rgb_detections,
                    CameraRoleLabel::Ir => &mut self.ir_detections,
                };
                match slot {
                    Some(stats) => stats.record(*count),
                    None => {
                        *slot = Some(CountStats {
                            samples: 1,
                            min: *count,
                            max: *count,
                        });
                    }
                }
            }
            TraceEventKind::AuthenticationRefusal { reason } => {
                if let Some((_, count)) = self.refusals.iter_mut().find(|(r, _)| r == reason) {
                    *count = count.saturating_add(1);
                } else {
                    self.refusals.push((*reason, 1));
                }
            }
            TraceEventKind::Decision {
                verdict: _,
                measurements: _,
            } => {
                // Intentionally never printed. Only fixed categorical IR
                // washout prose is derived separately via ir_washout_summary.
            }
        }
    }

    fn absorb_shared(&mut self, transition: &ShareSafeEventKind) {
        match transition {
            ShareSafeEventKind::CaptureScheduleSelected { schedule, source } => {
                let entry = format!(
                    "{} ({})",
                    capture_schedule_name(*schedule),
                    capture_schedule_source_name(*source)
                );
                if self.schedules.last() != Some(&entry) {
                    self.schedules.push(entry);
                }
            }
            ShareSafeEventKind::CaptureFallback { reason } => {
                self.fallbacks.push(runtime_violation_name(*reason));
                self.rgb_streams.mark_fallback_split();
                self.ir_streams.mark_fallback_split();
            }
            ShareSafeEventKind::QualificationChanged { state, reason } => {
                let entry = match reason {
                    Some(reason) => format!(
                        "{} ({})",
                        qualification_state_name(*state),
                        qualification_reason_name(*reason)
                    ),
                    None => qualification_state_name(*state).to_owned(),
                };
                if self.qualifications.last() != Some(&entry) {
                    self.qualifications.push(entry);
                }
            }
            ShareSafeEventKind::LifecycleChanged { role, generation } => {
                self.lifecycles
                    .push(format!("{} gen {generation}", camera_role_name(*role)));
            }
            ShareSafeEventKind::OperationFinished { outcome } => {
                if self.outcome.is_none() {
                    self.outcome = Some(*outcome);
                }
            }
        }
    }
}

fn render_operation(
    output: &mut String,
    index: usize,
    trace_schema: u32,
    dropped: u64,
    operation_records: &[&TraceRecord],
) {
    let first_class = operation_records[0].operation;
    let mut seen_finished = false;
    let mut reused_or_mixed = false;

    for record in operation_records {
        if record.operation != first_class || seen_finished {
            reused_or_mixed = true;
            break;
        }
        if matches!(
            record.event,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished { .. },
            }
        ) {
            seen_finished = true;
        }
    }

    if reused_or_mixed {
        writeln!(
            output,
            "Operation {index} (ambiguous) | outcome: omitted (integrity anomaly) | envelope: omitted (integrity anomaly)"
        )
        .unwrap();
        writeln!(
            output,
            "  integrity: reused or mixed operation ID; outcome, per-operation aggregates, washout, and timing envelope omitted"
        )
        .unwrap();
        return;
    }

    let mut acc = OperationAccumulator::default();
    for record in operation_records {
        acc.absorb(record);
    }

    let multiple_finalizations = acc.finalization_count > 1;
    let outcome_text = match acc.outcome {
        Some(outcome) => format!("{outcome:?}"),
        None => "incomplete (no OperationFinished)".to_owned(),
    };

    write!(
        output,
        "Operation {index} ({first_class:?}) | outcome: {outcome_text}"
    )
    .unwrap();

    let envelope_allowed = !multiple_finalizations && dropped == 0 && acc.outcome.is_some();
    if multiple_finalizations {
        writeln!(output, " | envelope: omitted (integrity anomaly)").unwrap();
    } else if dropped > 0 {
        writeln!(output, " | envelope: omitted (events dropped)").unwrap();
    } else if envelope_allowed && !acc.intervals.is_empty() {
        let span_start_us = operation_records
            .iter()
            .map(|record| record.monotonic_us)
            .chain(acc.intervals.iter().map(|interval| interval.start_us))
            .min()
            .unwrap_or(0);
        let span_end_us = operation_records
            .last()
            .map(|record| record.monotonic_us)
            .unwrap_or(span_start_us);
        let span_us = span_end_us.saturating_sub(span_start_us);
        let blocks = merge_intervals(acc.intervals);
        let stage_union = union_us(&blocks);
        let residual_us = span_us.saturating_sub(stage_union);

        let sequential_res = if trace_schema >= V5_TRACE_SCHEMA_VERSION {
            compute_sequential_union_us(operation_records)
        } else {
            None
        };
        let any_left_clipped =
            acc.left_clipped || sequential_res.is_some_and(|(_, clipped)| clipped);
        if any_left_clipped {
            write!(
                output,
                " | observed-window (left-clipped; stage started before subscription): {} (observed stages: {}, residual: {}",
                format_duration_us(span_us),
                format_duration_us(stage_union),
                format_duration_us(residual_us),
            )
            .unwrap();
        } else {
            write!(
                output,
                " | span: {} (stages: {}, residual: {}",
                format_duration_us(span_us),
                format_duration_us(stage_union),
                format_duration_us(residual_us),
            )
            .unwrap();
        }
        if let Some((seq_us, _)) = sequential_res {
            if seq_us > 0 {
                let seq_label = if any_left_clipped {
                    "observed sequential"
                } else {
                    "sequential"
                };
                write!(output, ", {seq_label}: {}", format_duration_us(seq_us)).unwrap();
            }
        }
        writeln!(output, ")").unwrap();
    } else {
        writeln!(output).unwrap();
    }

    if multiple_finalizations {
        writeln!(
            output,
            "  integrity: multiple Finalization records; timing envelope omitted"
        )
        .unwrap();
    }

    if !acc.schedules.is_empty() {
        writeln!(output, "  schedule: {}", acc.schedules.join(" -> ")).unwrap();
    }
    if !acc.fallbacks.is_empty() {
        writeln!(output, "  fallbacks: {}", acc.fallbacks.join(", ")).unwrap();
    }
    if !acc.qualifications.is_empty() {
        writeln!(
            output,
            "  qualification: {}",
            acc.qualifications.join(" -> ")
        )
        .unwrap();
    }
    if !acc.lifecycles.is_empty() {
        writeln!(output, "  lifecycle: {}", acc.lifecycles.join(", ")).unwrap();
    }
    if !acc.contracts.is_empty() {
        writeln!(output, "  contracts:").unwrap();
        for (idx, line) in acc.contracts.iter().enumerate() {
            writeln!(output, "    [{}] {line}", idx + 1).unwrap();
        }
    }
    if !acc.rate_evidence.is_empty() {
        writeln!(output, "  rate-establishment:").unwrap();
        for line in &acc.rate_evidence {
            writeln!(output, "    {line}").unwrap();
        }
    }

    let mut stream_lines = Vec::new();
    acc.rgb_streams.render_lines("rgb", &mut stream_lines);
    acc.ir_streams.render_lines("ir", &mut stream_lines);
    if !stream_lines.is_empty() {
        writeln!(output, "  streams:").unwrap();
        for line in &stream_lines {
            writeln!(output, "    {line}").unwrap();
        }
    }

    if !acc.stages.is_empty() {
        let stage_label = if dropped > 0 || acc.outcome.is_none() || acc.left_clipped {
            "observed stages (incomplete):"
        } else {
            "stages:"
        };
        let stage_items: Vec<String> = acc
            .stages
            .iter()
            .map(|s| {
                if s.count == 1 {
                    format!("{:?} {}", s.stage, format_duration_us(s.total_us))
                } else {
                    format!(
                        "{:?} x{} ({}..{}, total {})",
                        s.stage,
                        s.count,
                        format_duration_us(s.min_us),
                        format_duration_us(s.max_us),
                        format_duration_us(s.total_us)
                    )
                }
            })
            .collect();
        let chunks: Vec<&[String]> = stage_items.chunks(STAGES_PER_LINE).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let suffix = if idx + 1 < chunks.len() { "," } else { "" };
            if idx == 0 {
                writeln!(output, "  {stage_label} {}{suffix}", chunk.join(", ")).unwrap();
            } else {
                writeln!(output, "    {}{suffix}", chunk.join(", ")).unwrap();
            }
        }
    }

    if !acc.speculative_identity.is_empty() {
        let items: Vec<String> = acc
            .speculative_identity
            .iter()
            .map(|(outcome, count)| {
                if *count == 1 {
                    format!("{outcome:?}")
                } else {
                    format!("{outcome:?} x{count}")
                }
            })
            .collect();
        writeln!(output, "  speculative-identity: {}", items.join(", ")).unwrap();
    }

    if !acc.emitters.is_empty() {
        let items: Vec<String> = acc
            .emitters
            .iter()
            .map(|(outcome, count)| {
                if *count == 1 {
                    format!("{outcome:?}")
                } else {
                    format!("{outcome:?} x{count}")
                }
            })
            .collect();
        writeln!(output, "  emitter: {}", items.join(", ")).unwrap();
    }

    if !acc.ir_face_roi.is_empty() {
        let items: Vec<String> = acc
            .ir_face_roi
            .iter()
            .map(|entry| {
                let base = match entry.settle_frames {
                    Some((ir, lit, rgb)) => {
                        format!(
                            "{:?} (drained {ir} IR, {lit} lit, {rgb} RGB; convergence unknown)",
                            entry.outcome
                        )
                    }
                    None if entry.proactive => {
                        format!("{:?} (proactive)", entry.outcome)
                    }
                    None if entry.outcome == IrFaceRoiTraceOutcome::Applied => {
                        "Applied (settle incomplete)".to_owned()
                    }
                    None => format!("{:?}", entry.outcome),
                };
                if entry.count == 1 {
                    base
                } else {
                    format!("{base} x{}", entry.count)
                }
            })
            .collect();
        writeln!(output, "  ir-face-roi: {}", items.join(", ")).unwrap();
    }

    let mut detection_items = Vec::new();
    if let Some(rgb) = &acc.rgb_detections {
        detection_items.push(rgb.format("rgb"));
    }
    if let Some(ir) = &acc.ir_detections {
        detection_items.push(ir.format("ir"));
    }
    if !detection_items.is_empty() {
        writeln!(output, "  detections: {}", detection_items.join(", ")).unwrap();
    }

    if !acc.refusals.is_empty() {
        let items: Vec<String> = acc
            .refusals
            .iter()
            .map(|(reason, count)| format!("{reason:?} x{count}"))
            .collect();
        writeln!(output, "  refusals: {}", items.join(", ")).unwrap();
    }

    if matches!(
        first_class,
        OperationClass::Authentication
            | OperationClass::Enrollment
            | OperationClass::Identification
    ) {
        let exposure_suffix = ir_washout_exposure_suffix(operation_records, dropped);
        if dropped > 0 {
            let observed_above = operation_records
                .iter()
                .any(|record| recorded_ir_clipping(&record.event) == Some(true));
            let status = if observed_above {
                "saturation observed above the recorded limit"
            } else {
                "inconclusive (events dropped before recording)"
            };
            writeln!(output, "  ir-washout: {status}{exposure_suffix}").unwrap();
        } else if let Some(status) = ir_washout_summary(operation_records) {
            writeln!(output, "  ir-washout: {status}{exposure_suffix}").unwrap();
        }
    }
}

fn compute_sequential_union_us(operation_records: &[&TraceRecord]) -> Option<(u64, bool)> {
    let segments = collect_segments(operation_records);
    let has_generic_captures = operation_records.iter().any(|record| {
        matches!(
            record.event,
            TraceEventKind::StageTiming {
                stage: TraceStage::RgbCapture | TraceStage::IrCapture,
                ..
            }
        )
    });
    let any_evidence = segments.iter().any(SegmentRule::has_evidence);
    let capture_route_ran = operation_records.iter().any(|record| {
        matches!(
            record.event,
            TraceEventKind::StageTiming {
                stage: TraceStage::CaptureSetup | TraceStage::Finalization,
                ..
            }
        )
    });
    let sequential = if !any_evidence && (has_generic_captures || capture_route_ran) {
        None
    } else {
        sequential_intervals(operation_records, &segments)
    };
    sequential.map(|(intervals, clipped)| (union_us(&merge_intervals(intervals)), clipped))
}

fn format_duration_us(us: u64) -> String {
    if us < 1_000 {
        format!("{us} us")
    } else if us < 1_000_000 {
        format!("{:.1} ms", us as f64 / 1_000.0)
    } else {
        format!("{:.3} s", us as f64 / 1_000_000.0)
    }
}

fn fraction_to_f64(value: ExactFraction) -> f64 {
    f64::from(value.numerator.get()) / f64::from(value.denominator.get())
}

fn format_contract(contract: &ExactStreamContract) -> String {
    let fourcc = std::str::from_utf8(contract.fourcc.as_bytes()).unwrap_or("????");
    let fps = f64::from(contract.interval.denominator.get())
        / f64::from(contract.interval.numerator.get());
    format!(
        "{}x{} {} @ {:.2} fps",
        contract.width, contract.height, fourcc, fps
    )
}

const fn camera_role_name(role: CameraRoleLabel) -> &'static str {
    match role {
        CameraRoleLabel::Rgb => "rgb",
        CameraRoleLabel::Ir => "ir",
    }
}

pub(crate) const fn capture_schedule_name(value: CaptureSchedule) -> &'static str {
    match value {
        CaptureSchedule::Sequential => "sequential",
        CaptureSchedule::Concurrent => "concurrent",
    }
}

pub(crate) const fn capture_schedule_source_name(value: CaptureScheduleSource) -> &'static str {
    match value {
        CaptureScheduleSource::EnvironmentOverride => "environment_override",
        CaptureScheduleSource::StoredQualification => "stored_qualification",
        CaptureScheduleSource::SequentialDefault => "sequential_default",
        CaptureScheduleSource::RuntimeHealth => "runtime_health",
        CaptureScheduleSource::NoIrPair => "no_ir_pair",
    }
}

pub(crate) const fn qualification_state_name(value: QualificationState) -> &'static str {
    match value {
        QualificationState::QualifiedConcurrent => "qualified_concurrent",
        QualificationState::MeasuredSequential => "measured_sequential",
        QualificationState::UnqualifiedNoAuthority => "unqualified_no_authority",
        QualificationState::UnqualifiedContextChanged => "unqualified_context_changed",
        QualificationState::Inconclusive => "inconclusive",
        QualificationState::Unreadable => "unreadable",
        QualificationState::NoIrPair => "no_ir_pair",
    }
}

pub(crate) const fn qualification_reason_name(value: QualificationReason) -> &'static str {
    match value {
        QualificationReason::ConcurrentUnavailable => "concurrent_unavailable",
        QualificationReason::DeliveredRateShortfall => "delivered_rate_shortfall",
        QualificationReason::SignalLoss => "signal_loss",
        QualificationReason::InvalidProvenance => "invalid_provenance",
        QualificationReason::NoStoredAuthority => "no_stored_authority",
        QualificationReason::ContextChanged => "context_changed",
        QualificationReason::IncompleteRounds => "incomplete_rounds",
        QualificationReason::DimScene => "dim_scene",
        QualificationReason::ContractDrift => "contract_drift",
        QualificationReason::MissingProvenance => "missing_provenance",
        QualificationReason::StoreUnreadable => "store_unreadable",
    }
}

pub(crate) const fn runtime_violation_name(value: RuntimeViolationLabel) -> &'static str {
    match value {
        RuntimeViolationLabel::ConcurrentCaptureFailure => "concurrent_capture_failure",
        RuntimeViolationLabel::PairOpenFailure => "pair_open_failure",
        RuntimeViolationLabel::PairArmFailure => "pair_arm_failure",
        RuntimeViolationLabel::PairRateEstablishmentFailure => "pair_rate_establishment_failure",
        RuntimeViolationLabel::StreamRecovery => "stream_recovery",
        RuntimeViolationLabel::MissingRuntimeContract => "missing_runtime_contract",
        RuntimeViolationLabel::CameraGenerationChanged => "camera_generation_changed",
        RuntimeViolationLabel::StreamContractMismatch => "stream_contract_mismatch",
        RuntimeViolationLabel::DeliveredRateShortfall => "delivered_rate_shortfall",
        RuntimeViolationLabel::ContinuityLoss => "continuity_loss",
        RuntimeViolationLabel::ActiveIrMissing => "active_ir_missing",
        RuntimeViolationLabel::ConfirmedSignalLoss => "confirmed_signal_loss",
    }
}

const fn rate_decision_name(value: RateEvidenceDecision) -> &'static str {
    match value {
        RateEvidenceDecision::FullWindow => "full_window",
        RateEvidenceDecision::StaleFullWindow => "stale_full_window",
        RateEvidenceDecision::DisabledFullWindow => "disabled_full_window",
        RateEvidenceDecision::ProbeAdmitted => "probe_admitted",
        RateEvidenceDecision::ProbeMissed => "probe_missed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::diagnostics::{
        CameraRoleLabel, CaptureSchedule, CaptureScheduleSource, CategoricalOutcome,
        EmitterTraceOutcome, ExactFraction, ExactStreamContract, FourCc, OperationClass,
        OperationId, QualificationReason, QualificationState, RateEvidenceDecision,
        RuntimeViolationLabel, ShareSafeEventKind, TraceEventKind, TraceLimits, TraceMeasurement,
        TraceMetric, TraceRefusalReason, TraceStage, TraceVerdict, TraceWarning,
        CURRENT_TRACE_SCHEMA_VERSION, LEGACY_TRACE_SCHEMA_VERSION, V4_TRACE_SCHEMA_VERSION,
    };

    fn rec(
        schema: u32,
        sequence: u64,
        monotonic_us: u64,
        op_id: [u8; 16],
        operation: OperationClass,
        event: TraceEventKind,
        terminal: bool,
    ) -> TraceRecord {
        TraceRecord {
            trace_schema: schema,
            sequence,
            monotonic_us,
            utc_unix_ms: 1,
            operation_id: OperationId::from_bytes(op_id),
            operation,
            event,
            terminal,
        }
    }

    fn contract(w: u32, h: u32, fourcc: [u8; 4], fps: u32) -> ExactStreamContract {
        ExactStreamContract {
            width: w,
            height: h,
            fourcc: FourCc::new(fourcc).unwrap(),
            interval: ExactFraction::new(1, fps).unwrap(),
        }
    }

    fn stream_ev(
        role: CameraRoleLabel,
        delivered: (u32, u32),
        minimum: (u32, u32),
        dropped_frames: u64,
        continuity_epoch: u64,
        active_ir: Option<bool>,
    ) -> TraceEventKind {
        TraceEventKind::StreamEvidence {
            role,
            delivered: ExactFraction::new(delivered.0, delivered.1).unwrap(),
            minimum: ExactFraction::new(minimum.0, minimum.1).unwrap(),
            dropped_frames,
            continuity_epoch,
            active_ir,
        }
    }

    #[test]
    fn summary_omits_all_decision_scores_metrics_verdicts_and_operation_ids() {
        let ctrl_id = [0xaa; 16];
        let op_id = [
            0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22,
            0x33, 0x44,
        ];
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                100_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::QualificationChanged {
                        state: QualificationState::QualifiedConcurrent,
                        reason: Some(QualificationReason::NoStoredAuthority),
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                105_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::LifecycleChanged {
                        role: CameraRoleLabel::Rgb,
                        generation: 2,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                110_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::CaptureScheduleSelected {
                        schedule: CaptureSchedule::Concurrent,
                        source: CaptureScheduleSource::StoredQualification,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                120_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: contract(640, 480, *b"YUYV", 30),
                    accepted: contract(640, 480, *b"YUYV", 30),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                125_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Emitter {
                    outcome: EmitterTraceOutcome::Applied,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                2_000_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::RateEvidence {
                    role: CameraRoleLabel::Rgb,
                    decision: RateEvidenceDecision::FullWindow,
                    deltas: 30,
                    probe_deltas: None,
                    offset_us: 368_231,
                    elapsed_us: 4_159_648,
                    parked_startup_buffers: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                2_100_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RateEstablishment,
                    elapsed_us: 1_900_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                2_300_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(
                    CameraRoleLabel::Rgb,
                    (15_000_000, 2_011_961),
                    (15, 2),
                    0,
                    0,
                    None,
                ),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                9,
                2_310_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(
                    CameraRoleLabel::Ir,
                    (3_750_000, 251_497),
                    (15, 1),
                    0,
                    0,
                    Some(true),
                ),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                10,
                2_350_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::DetectorCount {
                    role: CameraRoleLabel::Rgb,
                    count: 1,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                11,
                2_400_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Decision {
                    verdict: TraceVerdict::Uncertain,
                    measurements: vec![
                        TraceMeasurement::new(TraceMetric::LivenessScore, 0.432199, Some(0.654321))
                            .unwrap(),
                        TraceMeasurement::new(TraceMetric::MatchCosine, 0.876543, Some(0.574321))
                            .unwrap(),
                        TraceMeasurement::new(
                            TraceMetric::FusionProbability,
                            0.912345,
                            Some(0.777777),
                        )
                        .unwrap(),
                        TraceMeasurement::new(
                            TraceMetric::IrSaturatedFraction,
                            0.141592,
                            Some(0.100001),
                        )
                        .unwrap(),
                    ],
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                12,
                2_410_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Decision {
                    verdict: TraceVerdict::NoMatch,
                    measurements: vec![TraceMeasurement::new(
                        TraceMetric::MatchCosine,
                        0.314159,
                        Some(0.555555),
                    )
                    .unwrap()],
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                13,
                2_420_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::AuthenticationRefusal {
                    reason: TraceRefusalReason::RgbPadPending,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                14,
                2_450_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                15,
                2_500_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).expect("valid trace must summarize");
        // Zero scores, thresholds, metric names, decision verdicts, or raw OperationIds.
        for forbidden in [
            "0.432",
            "0.654",
            "0.876",
            "0.574",
            "0.912",
            "0.777",
            "0.141",
            "0.100",
            "0.314",
            "0.555",
            "LivenessScore",
            "MatchCosine",
            "FusionProbability",
            "IrSaturatedFraction",
            "Decision",
            "NoMatch",
            "deadbeef",
            "aaaaaaaa",
            "\u{2014}",
        ] {
            assert!(
                !out.contains(forbidden),
                "summary leaked forbidden token {forbidden:?}:\n{out}"
            );
        }
        let expected_header =
            format!("Irlume share-safe trace summary (schema {CURRENT_TRACE_SCHEMA_VERSION})");
        for required in [
            expected_header.as_str(),
            "Operation 1 (Authentication)",
            "outcome: Failed",
            "schedule: concurrent (stored_qualification)",
            "contracts:",
            "rate-establishment:",
            "streams:",
            "stages:",
            "emitter: Applied",
            "detections:",
            "refusals: RgbPadPending",
            "ir-washout: saturation observed above the recorded limit; exposure response: no application observed in this window",
        ] {
            assert!(
                out.contains(required),
                "summary missing expected line {required:?}:\n{out}"
            );
        }
    }

    #[test]
    fn summary_orders_operations_chronologically_and_omits_control_group() {
        let ctrl_id = [0x00; 16];
        let first_op = [0xff; 16];
        let second_op = [0x01; 16];
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                first_op,
                OperationClass::Enrollment,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                20_000,
                second_op,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                30_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        let pos1 = out
            .find("Operation 1 (Enrollment)")
            .expect("earlier op must be Operation 1");
        let pos2 = out
            .find("Operation 2 (Authentication)")
            .expect("later op must be Operation 2");
        assert!(pos1 < pos2);
        assert!(!out.contains("Operation 3"));
    }

    #[test]
    fn summary_segments_cumulative_drops_and_epochs_without_double_counting() {
        let ctrl_id = [0x00; 16];
        let op_id = [0x11; 16];
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 2, 1, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                20_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 3, 1, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                30_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 3, 1, None),
                false,
            ),
            // IR has mixed active_ir (true, false, None) across one segment.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                35_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, Some(true)),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                40_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, Some(false)),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                45_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, None),
                false,
            ),
            // Mid-operation fallback opens a fresh stream session for RGB only.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                50_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::CaptureFallback {
                        reason: RuntimeViolationLabel::DeliveredRateShortfall,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                60_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 1), (15, 2), 1, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                9,
                70_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 1), (15, 2), 1, 0, None),
                false,
            ),
            // Single-role StreamContract splits RGB again without splitting IR.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                10,
                75_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: contract(640, 480, *b"MJPG", 30),
                    accepted: contract(640, 480, *b"MJPG", 30),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                11,
                80_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (30, 1), (15, 2), 0, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                12,
                90_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                13,
                100_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        assert!(out.contains("drops 3, max_epoch 1"), "{out}");
        assert!(
            !out.contains("drops 8"),
            "must not sum cumulative drops: {out}"
        );
        assert!(
            !out.contains("max_epoch 3"),
            "must not sum continuity_epoch: {out}"
        );
        assert!(out.contains("rgb [1] (3x):"), "{out}");
        assert!(out.contains("rgb [2] (2x):"), "{out}");
        assert!(out.contains("rgb [3]:"), "{out}");
        assert!(out.contains("drops 1"), "{out}");
        assert!(out.contains("ir (3x):"), "{out}");
        assert!(out.contains("active_ir=true (1/2)"), "{out}");

        // Companion-role isolation: a single-role RGB StreamContract splits only
        // RGB even when IR continues emitting StreamEvidence afterward.
        let op2 = [0x12; 16];
        let companion = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                op2,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 1, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                15_000,
                op2,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, Some(true)),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                20_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: contract(640, 480, *b"MJPG", 30),
                    accepted: contract(640, 480, *b"MJPG", 30),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                25_000,
                op2,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (30, 1), (15, 2), 0, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                30_000,
                op2,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, Some(false)),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                35_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                40_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let out_companion = summarize_records(&companion).unwrap();
        assert!(out_companion.contains("rgb [1]:"), "{out_companion}");
        assert!(out_companion.contains("rgb [2]:"), "{out_companion}");
        assert!(
            out_companion.contains("ir (2x):"),
            "RGB-only StreamContract must not split IR segment: {out_companion}"
        );
        assert!(
            !out_companion.contains("ir [1]"),
            "IR must stay a single segment: {out_companion}"
        );
        assert!(
            out_companion.contains("active_ir=true (1/2)"),
            "{out_companion}"
        );
    }

    #[test]
    fn summary_degrades_fail_closed_on_dropped_events_and_saturates_counts() {
        let ctrl_id = [0x00; 16];
        let op_id = [0x22; 16];
        let limits = TraceLimits::bounded(60_000);
        let below_limit = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::EventsDropped { count: u64::MAX },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                15_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::EventsDropped { count: 1 },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                20_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 5_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                25_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Decision {
                    verdict: TraceVerdict::Live,
                    measurements: vec![TraceMeasurement::new(
                        TraceMetric::IrSaturatedFraction,
                        0.02,
                        Some(0.10),
                    )
                    .unwrap()],
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                30_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                40_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&below_limit).unwrap();
        assert!(out.contains(&u64::MAX.to_string()), "{out}");
        assert!(out.contains("envelope: omitted (events dropped)"), "{out}");
        assert!(out.contains("observed stages (incomplete):"), "{out}");
        assert!(
            out.contains(
                "ir-washout: inconclusive (events dropped before recording); exposure response unknown (events dropped before recording)"
            ),
            "{out}"
        );
        assert!(!out.contains("did not exceed"), "{out}");

        // Affirmative above-limit clipping still reports saturation even when events dropped.
        let mut above_limit = below_limit;
        above_limit[4].event = TraceEventKind::Decision {
            verdict: TraceVerdict::Uncertain,
            measurements: vec![TraceMeasurement::new(
                TraceMetric::IrSaturatedFraction,
                0.25,
                Some(0.10),
            )
            .unwrap()],
        };
        let out_above = summarize_records(&above_limit).unwrap();
        assert!(
            out_above.contains(
                "ir-washout: saturation observed above the recorded limit; exposure response unknown (events dropped before recording)"
            ),
            "{out_above}"
        );
    }

    #[test]
    fn summary_rejects_decreasing_monotonic_timestamps() {
        let ctrl_id = [0x00; 16];
        let op_id = [0x33; 16];
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                50_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                40_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                60_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let err = summarize_records(&records).unwrap_err();
        assert!(err.contains("not monotonic"), "{err}");
    }

    #[test]
    fn summary_handles_empty_incomplete_reused_id_zero_stage_and_legacy_schemas() {
        let ctrl_id = [0x00; 16];
        let limits = TraceLimits::bounded(60_000);

        // 1. Control-only trace -> Operations: 0.
        let control_only = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let out_empty = summarize_records(&control_only).unwrap();
        assert!(
            out_empty.contains("Operations: 0 (no operations recorded in this trace)"),
            "{out_empty}"
        );

        // 2. Incomplete op, zero-duration stage, and leading-edge elapsed_us > monotonic_us.
        let incomplete_id = [0x44; 16];
        let reused_id = [0x55; 16];
        let dup_fin_id = [0x66; 16];
        let mixed = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                500,
                incomplete_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 2_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                500,
                incomplete_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::QueueWait,
                    elapsed_us: 0,
                },
                false,
            ),
            // Reused OperationId with mixed class / post-finish record.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                1_000,
                reused_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                2_000,
                reused_id,
                OperationClass::Enrollment,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 100,
                },
                false,
            ),
            // Duplicate Finalization records.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                3_000,
                dup_fin_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Finalization,
                    elapsed_us: 100,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                4_000,
                dup_fin_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Finalization,
                    elapsed_us: 200,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                5_000,
                dup_fin_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                6_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let out_mixed = summarize_records(&mixed).unwrap();
        assert!(
            out_mixed.contains("outcome: incomplete (no OperationFinished)"),
            "{out_mixed}"
        );
        assert!(out_mixed.contains("QueueWait 0 us"), "{out_mixed}");
        assert!(
            out_mixed.contains("integrity: reused or mixed operation ID"),
            "{out_mixed}"
        );
        assert!(
            out_mixed.contains("integrity: multiple Finalization records"),
            "{out_mixed}"
        );

        // 3. Schema 1 and Schema 4 traces summarize cleanly without schema-5 refusal.
        for schema in [LEGACY_TRACE_SCHEMA_VERSION, V4_TRACE_SCHEMA_VERSION] {
            let legacy = vec![
                rec(
                    schema,
                    0,
                    0,
                    ctrl_id,
                    OperationClass::Status,
                    TraceEventKind::TraceStarted {
                        limits,
                        warning: TraceWarning::PrivilegedDiagnosticOracle,
                    },
                    false,
                ),
                rec(
                    schema,
                    1,
                    10_000,
                    [0x77; 16],
                    OperationClass::Authentication,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::CameraOpen,
                        elapsed_us: 5_000,
                    },
                    false,
                ),
                rec(
                    schema,
                    2,
                    20_000,
                    [0x77; 16],
                    OperationClass::Authentication,
                    TraceEventKind::Shared {
                        transition: ShareSafeEventKind::OperationFinished {
                            outcome: CategoricalOutcome::Failed,
                        },
                    },
                    false,
                ),
                rec(
                    schema,
                    3,
                    30_000,
                    ctrl_id,
                    OperationClass::Status,
                    TraceEventKind::Finished {
                        outcome: CategoricalOutcome::Completed,
                    },
                    true,
                ),
            ];
            let out_legacy = summarize_records(&legacy).unwrap();
            assert!(
                out_legacy.contains(&format!(
                    "Irlume share-safe trace summary (schema {schema})"
                )),
                "{out_legacy}"
            );
        }
    }

    #[test]
    fn summary_aggregates_repeated_identical_contracts_in_multi_round_capture() {
        let ctrl_id = [0x00; 16];
        let op_id = [0x88; 16];
        let limits = TraceLimits::bounded(60_000);
        let rgb_yuyv = contract(640, 480, *b"YUYV", 30);
        let rgb_mjpg = contract(640, 480, *b"MJPG", 30);
        let ir_grey = contract(640, 360, *b"GREY", 15);

        // Production RuntimePairContract::diagnostic_trace_events emits identical
        // StreamContract + StreamEvidence for RGB and IR on every capture round.
        let mut records = vec![rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            0,
            0,
            ctrl_id,
            OperationClass::Status,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
        )];
        let mut seq = 1_u64;
        for (round, drops) in [(0_u64, 0_u64), (1, 1), (2, 2)] {
            let t = (round + 1) * 100_000;
            records.push(rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                seq,
                t,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_yuyv.clone(),
                    accepted: rgb_yuyv.clone(),
                },
                false,
            ));
            seq += 1;
            records.push(rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                seq,
                t + 1_000,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Ir,
                    requested: ir_grey.clone(),
                    accepted: ir_grey.clone(),
                },
                false,
            ));
            seq += 1;
            records.push(rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                seq,
                t + 2_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), drops, 0, None),
                false,
            ));
            seq += 1;
            records.push(rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                seq,
                t + 3_000,
                op_id,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, Some(true)),
                false,
            ));
            seq += 1;
        }
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq,
            500_000,
            op_id,
            OperationClass::Authentication,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Granted,
                },
            },
            false,
        ));
        seq += 1;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq,
            510_000,
            ctrl_id,
            OperationClass::Status,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        ));

        let out = summarize_records(&records).unwrap();
        assert!(
            out.contains("rgb (3x): 7.50..7.50 fps delivered (min 7.50 fps), drops 2"),
            "identical repeated contracts must aggregate into one RGB segment:\n{out}"
        );
        assert!(
            out.contains(
                "ir (3x): 15.00..15.00 fps delivered (min 15.00 fps), drops 0, active_ir=true (3/3)"
            ),
            "identical repeated contracts must aggregate into one IR segment:\n{out}"
        );
        assert!(
            !out.contains("rgb [1]"),
            "repeated identical contract must not fragment RGB:\n{out}"
        );
        assert!(
            !out.contains("ir [1]"),
            "repeated identical contract must not fragment IR:\n{out}"
        );

        // Now add a 4th round where RGB changes contract to MJPG while IR stays GREY:
        // only RGB must split, and IR must aggregate across all 4 rounds.
        records.truncate(records.len() - 2);
        let mut seq2 = records.len() as u64;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq2,
            400_000,
            op_id,
            OperationClass::Authentication,
            TraceEventKind::StreamContract {
                role: CameraRoleLabel::Rgb,
                requested: rgb_mjpg.clone(),
                accepted: rgb_mjpg,
            },
            false,
        ));
        seq2 += 1;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq2,
            401_000,
            op_id,
            OperationClass::Authentication,
            TraceEventKind::StreamContract {
                role: CameraRoleLabel::Ir,
                requested: ir_grey.clone(),
                accepted: ir_grey,
            },
            false,
        ));
        seq2 += 1;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq2,
            402_000,
            op_id,
            OperationClass::Authentication,
            stream_ev(CameraRoleLabel::Rgb, (30, 1), (15, 2), 0, 0, None),
            false,
        ));
        seq2 += 1;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq2,
            403_000,
            op_id,
            OperationClass::Authentication,
            stream_ev(CameraRoleLabel::Ir, (15, 1), (15, 1), 0, 0, Some(true)),
            false,
        ));
        seq2 += 1;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq2,
            500_000,
            op_id,
            OperationClass::Authentication,
            TraceEventKind::Shared {
                transition: ShareSafeEventKind::OperationFinished {
                    outcome: CategoricalOutcome::Granted,
                },
            },
            false,
        ));
        seq2 += 1;
        records.push(rec(
            CURRENT_TRACE_SCHEMA_VERSION,
            seq2,
            510_000,
            ctrl_id,
            OperationClass::Status,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        ));

        let out_changed = summarize_records(&records).unwrap();
        assert!(
            out_changed.contains("rgb [1] (3x):"),
            "first RGB segment must keep 3 rounds:\n{out_changed}"
        );
        assert!(
            out_changed.contains("rgb [2]: 30.00 fps delivered"),
            "changed RGB contract must start segment 2:\n{out_changed}"
        );
        assert!(
            out_changed.contains("ir (4x):"),
            "unchanged IR contract must stay one 4x segment:\n{out_changed}"
        );
        assert!(
            !out_changed.contains("ir [1]"),
            "IR must not split when only RGB contract changed:\n{out_changed}"
        );
    }

    #[test]
    fn summary_computes_completed_envelope_with_zero_duration_and_leading_edge_stage() {
        let ctrl_id = [0x00; 16];
        let op_id = [0x99; 16];
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                500,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 2_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                1_500,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::QueueWait,
                    elapsed_us: 0,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                1_500,
                op_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                2_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        assert!(
            out.contains(
                "outcome: Granted | observed-window (left-clipped; stage started before subscription): 1.5 ms (observed stages: 500 us, residual: 1.0 ms)"
            ),
            "left-clipped leading-edge stage must clamp observed window at 0 without underflow and mark window left-clipped:\n{out}"
        );
        assert!(
            out.contains("observed stages (incomplete): CameraOpen 2.0 ms, QueueWait 0 us"),
            "{out}"
        );
    }

    #[test]
    fn summary_omits_outcome_and_aggregates_for_ambiguous_operation_groups() {
        let ctrl_id = [0x00; 16];
        let mixed_id = [0xa1; 16];
        let post_finish_id = [0xa2; 16];
        let normal_id = [0xa3; 16];
        let limits = TraceLimits::bounded(60_000);
        let rgb_yuyv = contract(640, 480, *b"YUYV", 30);

        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            // Group 1: mixed operation classes sharing one ID. The Enrollment
            // record's outcome and aggregates must not be printed under Authentication.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                mixed_id,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_yuyv.clone(),
                    accepted: rgb_yuyv.clone(),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                15_000,
                mixed_id,
                OperationClass::Enrollment,
                TraceEventKind::StageTiming {
                    stage: TraceStage::CameraOpen,
                    elapsed_us: 1_200,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                16_000,
                mixed_id,
                OperationClass::Enrollment,
                TraceEventKind::Emitter {
                    outcome: EmitterTraceOutcome::Applied,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                17_000,
                mixed_id,
                OperationClass::Enrollment,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrFaceRoiSettle,
                    elapsed_us: 1_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                18_000,
                mixed_id,
                OperationClass::Enrollment,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(10),
                    settle_lit_frames: Some(6),
                    settle_rgb_frames: Some(4),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                20_000,
                mixed_id,
                OperationClass::Enrollment,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Completed,
                    },
                },
                false,
            ),
            // Group 2: same class, but records continue after OperationFinished.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                30_000,
                post_finish_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                35_000,
                post_finish_id,
                OperationClass::Authentication,
                TraceEventKind::AuthenticationRefusal {
                    reason: TraceRefusalReason::RgbPadPending,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                9,
                36_000,
                post_finish_id,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Rejected,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            // Group 3: ordinary clean operation must still render completely.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                10,
                40_000,
                normal_id,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::QueueWait,
                    elapsed_us: 500,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                11,
                45_000,
                normal_id,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                12,
                50_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        let blocks: Vec<&str> = out.split("\n\n").collect();
        let op1 = blocks
            .iter()
            .find(|block| block.starts_with("Operation 1 "))
            .expect("Operation 1 block present");
        let op2 = blocks
            .iter()
            .find(|block| block.starts_with("Operation 2 "))
            .expect("Operation 2 block present");
        let op3 = blocks
            .iter()
            .find(|block| block.starts_with("Operation 3 "))
            .expect("Operation 3 block present");

        for (label, block) in [("op1", op1), ("op2", op2)] {
            assert!(
                block.contains("outcome: omitted (integrity anomaly)"),
                "{label} must omit single outcome:\n{block}"
            );
            assert!(
                block.contains("integrity: reused or mixed operation ID"),
                "{label} must keep integrity notice:\n{block}"
            );
            for leaked in [
                "Completed",
                "Failed",
                "contracts:",
                "stages:",
                "emitter:",
                "ir-face-roi:",
                "refusals:",
                "streams:",
                "ir-washout:",
            ] {
                assert!(
                    !block.contains(leaked),
                    "{label} must omit mixed outcome/aggregate {leaked:?}:\n{block}"
                );
            }
        }
        assert!(
            !op1.contains("Authentication") && !op1.contains("Enrollment"),
            "mixed-class group must not claim a single operation class:\n{op1}"
        );
        assert!(
            op3.contains("Operation 3 (Authentication) | outcome: Granted"),
            "ordinary group must stay unchanged:\n{op3}"
        );
        assert!(op3.contains("QueueWait 500 us"), "{op3}");
    }

    #[test]
    fn summary_distinguishes_contract_return_from_counter_reset_by_segment_contract_ref() {
        let ctrl_id = [0x00; 16];
        let op_return = [0xb1; 16];
        let op_reset = [0xb2; 16];
        let limits = TraceLimits::bounded(60_000);
        let rgb_yuyv = contract(640, 480, *b"YUYV", 30);
        let rgb_mjpg = contract(640, 480, *b"MJPG", 30);

        // Case 1: RGB YUYV -> MJPG -> YUYV (returns to contract [1]).
        let return_trace = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                op_return,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_yuyv.clone(),
                    accepted: rgb_yuyv.clone(),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                15_000,
                op_return,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 0, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                20_000,
                op_return,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_mjpg.clone(),
                    accepted: rgb_mjpg.clone(),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                25_000,
                op_return,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (30, 1), (15, 2), 2, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                30_000,
                op_return,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_yuyv.clone(),
                    accepted: rgb_yuyv.clone(),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                35_000,
                op_return,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 0, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                40_000,
                op_return,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                45_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        // Case 2: RGB YUYV -> MJPG -> counter reset under MJPG (stays on contract [2]).
        let reset_trace = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                op_reset,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_yuyv.clone(),
                    accepted: rgb_yuyv,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                15_000,
                op_reset,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 0, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                20_000,
                op_reset,
                OperationClass::Authentication,
                TraceEventKind::StreamContract {
                    role: CameraRoleLabel::Rgb,
                    requested: rgb_mjpg.clone(),
                    accepted: rgb_mjpg,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                25_000,
                op_reset,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (30, 1), (15, 2), 2, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                35_000,
                op_reset,
                OperationClass::Authentication,
                stream_ev(CameraRoleLabel::Rgb, (15, 2), (15, 2), 0, 0, None),
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                40_000,
                op_reset,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                45_000,
                ctrl_id,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out_return = summarize_records(&return_trace).unwrap();
        let out_reset = summarize_records(&reset_trace).unwrap();

        assert!(
            out_return.contains("[1] rgb: requested 640x480 YUYV"),
            "{out_return}"
        );
        assert!(
            out_return.contains("[2] rgb: requested 640x480 MJPG"),
            "{out_return}"
        );
        assert!(
            out_return
                .contains("rgb [1]: 7.50 fps delivered (min 7.50 fps), drops 0, contract [1]"),
            "{out_return}"
        );
        assert!(
            out_return
                .contains("rgb [2]: 30.00 fps delivered (min 7.50 fps), drops 2, contract [2]"),
            "{out_return}"
        );
        assert!(
            out_return
                .contains("rgb [3]: 7.50 fps delivered (min 7.50 fps), drops 0, contract [1]"),
            "returning to YUYV must point segment 3 at contract [1]:\n{out_return}"
        );
        assert!(
            out_reset.contains("rgb [3]: 7.50 fps delivered (min 7.50 fps), drops 0, contract [2]"),
            "counter reset under MJPG must keep segment 3 on contract [2]:\n{out_reset}"
        );
    }

    #[test]
    fn summary_renders_parked_startup_buffers_only_when_nonzero() {
        use irlume_common::diagnostics::{V6_TRACE_SCHEMA_VERSION, V7_TRACE_SCHEMA_VERSION};

        let ctrl = [0x00; 16];
        let op = [0x44; 16];
        let limits = TraceLimits::bounded(60_000);

        let schema7 = vec![
            rec(
                V7_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                V7_TRACE_SCHEMA_VERSION,
                1,
                100_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::RateEvidence {
                    role: CameraRoleLabel::Rgb,
                    decision: RateEvidenceDecision::FullWindow,
                    deltas: 30,
                    probe_deltas: None,
                    offset_us: 410_000,
                    elapsed_us: 1_980_000,
                    parked_startup_buffers: None,
                },
                false,
            ),
            rec(
                V7_TRACE_SCHEMA_VERSION,
                2,
                110_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::RateEvidence {
                    role: CameraRoleLabel::Ir,
                    decision: RateEvidenceDecision::FullWindow,
                    deltas: 30,
                    probe_deltas: None,
                    offset_us: 412_000,
                    elapsed_us: 1_000_000,
                    parked_startup_buffers: Some(2),
                },
                false,
            ),
            rec(
                V7_TRACE_SCHEMA_VERSION,
                3,
                120_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                V7_TRACE_SCHEMA_VERSION,
                4,
                130_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let out7 = summarize_records(&schema7).unwrap();
        assert!(
            out7.contains(&format!(
                "Irlume share-safe trace summary (schema {V7_TRACE_SCHEMA_VERSION})\n"
            )),
            "{out7}"
        );
        assert!(
            out7.contains("rgb: full_window (30 deltas, offset 410.0 ms, window 1.980 s)\n"),
            "{out7}"
        );
        assert!(
            out7.contains(
                "ir: full_window (30 deltas, offset 412.0 ms, window 1.000 s, parked 2)\n"
            ),
            "{out7}"
        );

        let schema6 = vec![
            rec(
                V6_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                V6_TRACE_SCHEMA_VERSION,
                1,
                100_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::RateEvidence {
                    role: CameraRoleLabel::Ir,
                    decision: RateEvidenceDecision::FullWindow,
                    deltas: 30,
                    probe_deltas: None,
                    offset_us: 412_000,
                    elapsed_us: 1_000_000,
                    parked_startup_buffers: None,
                },
                false,
            ),
            rec(
                V6_TRACE_SCHEMA_VERSION,
                2,
                120_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let out6 = summarize_records(&schema6).unwrap();
        assert!(
            out6.contains("Irlume share-safe trace summary (schema 6)\n"),
            "{out6}"
        );
        assert!(
            out6.contains("ir: full_window (30 deltas, offset 412.0 ms, window 1.000 s)\n"),
            "{out6}"
        );
        assert!(!out6.contains("parked"), "{out6}");
    }

    #[test]
    fn summary_renders_ir_face_roi_and_settle_stage_in_schema_8() {
        let ctrl = [0x00; 16];
        let op = [0x55; 16];
        let limits = TraceLimits::bounded(60_000);

        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                1_250_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrFaceRoiSettle,
                    elapsed_us: 1_201_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                1_250_500,
                op,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(24),
                    settle_lit_frames: Some(12),
                    settle_rgb_frames: Some(9),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                1_500_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Rejected,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                1_600_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Rejected,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                1_650_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                1_700_000,
                op,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                1_710_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        assert!(
            out.contains(&format!(
                "Irlume share-safe trace summary (schema {CURRENT_TRACE_SCHEMA_VERSION})\n"
            )),
            "{out}"
        );
        assert!(out.contains("IrFaceRoiSettle 1.201 s"), "{out}");
        assert!(
            out.contains(
                "  ir-face-roi: Applied (drained 24 IR, 12 lit, 9 RGB; convergence unknown), Rejected x2, Applied (settle incomplete)\n"
            ),
            "{out}"
        );

        // Under backpressure drops (EventsDropped > 0), observed ir-face-roi outcomes
        // remain visible while stage timings are marked incomplete.
        let mut dropped_records = records;
        dropped_records.insert(
            1,
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::EventsDropped { count: 3 },
                false,
            ),
        );
        for (idx, record) in dropped_records.iter_mut().enumerate() {
            record.sequence = idx as u64;
        }
        let out_dropped = summarize_records(&dropped_records).unwrap();
        assert!(
            out_dropped.contains("observed stages (incomplete): IrFaceRoiSettle 1.201 s"),
            "{out_dropped}"
        );
        assert!(
            out_dropped.contains(
                "  ir-face-roi: Applied (drained 24 IR, 12 lit, 9 RGB; convergence unknown), Rejected x2, Applied (settle incomplete)\n"
            ),
            "{out_dropped}"
        );
    }

    #[test]
    fn summary_renders_proactive_ir_face_roi_distinct_from_incomplete_reactive_settle() {
        let ctrl = [0x00; 16];
        let op1 = [0x66; 16];
        let op2 = [0x77; 16];
        let limits = TraceLimits::bounded(60_000);

        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            // Operation 1: healthy proactive Round-1 Applied (no settle drain),
            // followed by a reactive interrupted settle on a later attempt to
            // confirm they never merge or confuse labels.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                500_000,
                op1,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: true,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                600_000,
                op1,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            // Operation 2: proactive Unsupported + proactive Applied followed by
            // reactive settle completion AND reactive interrupted settle.
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                1_000_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Unsupported,
                    proactive: true,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                1_100_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: true,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                1_200_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(14),
                    settle_lit_frames: Some(7),
                    settle_rgb_frames: Some(5),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                1_300_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                1_350_000,
                op2,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Failed,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                1_400_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        assert!(
            out.contains("  ir-face-roi: Applied (proactive)\n"),
            "proactive Applied must never render as settle incomplete: {out}"
        );
        assert!(
            out.contains(
                "  ir-face-roi: Unsupported (proactive), Applied (proactive), Applied (drained 14 IR, 7 lit, 5 RGB; convergence unknown), Applied (settle incomplete)\n"
            ),
            "reactive interrupted settles must still render as settle incomplete: {out}"
        );
    }

    #[test]
    fn summary_ir_washout_reflects_applied_ir_face_roi_instead_of_not_tested() {
        let ctrl = [0x00; 16];
        let op_settled = [0x81; 16];
        let op_proactive = [0x82; 16];
        let op_unsupported = [0x83; 16];
        let limits = TraceLimits::bounded(60_000);

        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                100_000,
                op_settled,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IrFaceRoiSettle,
                    elapsed_us: 90_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                105_000,
                op_settled,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(24),
                    settle_lit_frames: Some(12),
                    settle_rgb_frames: Some(9),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                110_000,
                op_settled,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                200_000,
                op_proactive,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: true,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                210_000,
                op_proactive,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                250_000,
                [0x2a; 16],
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(0),
                    settle_lit_frames: Some(0),
                    settle_rgb_frames: Some(0),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                260_000,
                [0x2a; 16],
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                300_000,
                op_unsupported,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Unsupported,
                    proactive: false,
                    settle_ir_frames: None,
                    settle_lit_frames: None,
                    settle_rgb_frames: None,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                9,
                310_000,
                op_unsupported,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                10,
                320_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        let washout_lines: Vec<&str> = out
            .lines()
            .filter(|line| line.trim_start().starts_with("ir-washout:"))
            .collect();
        assert_eq!(washout_lines.len(), 4, "{out}");
        assert!(
            washout_lines[0].ends_with(
                "; IR Face-AE ROI applied; drained 24 IR, 12 lit, 9 RGB; convergence unknown"
            ),
            "drained Face-AE ROI must report counts with convergence unknown and never settled: {:?}",
            washout_lines[0]
        );
        assert!(
            !washout_lines[0].contains("settled")
                && !washout_lines[0].contains("exposure response not tested"),
            "{:?}",
            washout_lines[0]
        );
        assert!(
            washout_lines[1].ends_with("; IR Face-AE ROI applied; convergence unknown"),
            "proactive Face-AE ROI must report convergence unknown: {:?}",
            washout_lines[1]
        );
        assert!(
            !washout_lines[1].contains("exposure response not tested"),
            "{:?}",
            washout_lines[1]
        );
        assert!(
            washout_lines[2].ends_with(
                "; IR Face-AE ROI applied; drained 0 IR, 0 lit, 0 RGB; convergence unknown"
            ),
            "zero settle_ir_frames must report counts with convergence unknown: {:?}",
            washout_lines[2]
        );
        assert!(
            washout_lines[3]
                .ends_with("; exposure response: no application observed in this window"),
            "unsupported Face-AE ROI must report no application observed in this window: {:?}",
            washout_lines[3]
        );

        let mut dropped_records = records;
        dropped_records.insert(
            1,
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                10_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::EventsDropped { count: 2 },
                false,
            ),
        );
        for (idx, record) in dropped_records.iter_mut().enumerate() {
            record.sequence = idx as u64;
        }
        let out_dropped = summarize_records(&dropped_records).unwrap();
        let dropped_washout: Vec<&str> = out_dropped
            .lines()
            .filter(|line| line.trim_start().starts_with("ir-washout:"))
            .collect();
        assert_eq!(dropped_washout.len(), 4, "{out_dropped}");
        assert!(
            dropped_washout[0].ends_with(
                "; IR Face-AE ROI applied; drained 24 IR, 12 lit, 9 RGB; convergence unknown"
            ),
            "{:?}",
            dropped_washout[0]
        );
        assert!(
            dropped_washout[2].ends_with(
                "; IR Face-AE ROI applied; drained 0 IR, 0 lit, 0 RGB; convergence unknown"
            ),
            "{:?}",
            dropped_washout[2]
        );
        assert!(
            dropped_washout[3]
                .ends_with("; exposure response unknown (events dropped before recording)"),
            "dropped events must not produce categorical 'exposure response not tested': {:?}",
            dropped_washout[3]
        );
    }

    #[test]
    fn summary_unlit_1_0_0_never_claims_settled_and_renders_speculative_identity() {
        let ctrl = [0x00; 16];
        let op_accepted = [0x91; 16];
        let op_discarded = [0x92; 16];
        let limits = TraceLimits::bounded(60_000);

        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                30_000,
                op_accepted,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 20_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                45_000,
                op_accepted,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::RgbCapture,
                    elapsed_us: 35_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                70_000,
                op_accepted,
                OperationClass::Authentication,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Consumed,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                72_000,
                op_accepted,
                OperationClass::Authentication,
                TraceEventKind::IrFaceRoi {
                    outcome: IrFaceRoiTraceOutcome::Applied,
                    proactive: false,
                    settle_ir_frames: Some(1),
                    settle_lit_frames: Some(0),
                    settle_rgb_frames: Some(0),
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                75_000,
                op_accepted,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                6,
                130_000,
                op_discarded,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 20_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                7,
                170_000,
                op_discarded,
                OperationClass::Authentication,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Discarded,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                8,
                190_000,
                op_discarded,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IdentityInference,
                    elapsed_us: 20_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                9,
                195_000,
                op_discarded,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                10,
                200_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        assert!(
            !out.contains("settled"),
            "1/0/0 must never say settled: {out}"
        );
        assert!(
            out.contains("Applied (drained 1 IR, 0 lit, 0 RGB; convergence unknown)"),
            "{out}"
        );
        assert!(
            out.contains(
                "; IR Face-AE ROI applied; drained 1 IR, 0 lit, 0 RGB; convergence unknown"
            ),
            "{out}"
        );
        assert!(out.contains("  speculative-identity: Consumed\n"), "{out}");
        assert!(out.contains("  speculative-identity: Discarded\n"), "{out}");
        assert!(
            out.contains("stages: 35.0 ms, residual: 30.0 ms"),
            "overlapped worker [10..30ms] inside capture [10..45ms] keeps stage union 35.0 ms (span 65.0 ms): {out}"
        );
    }

    #[test]
    fn summary_marks_left_clipped_late_subscription_and_schema_7_honestly() {
        let ctrl = [0x00; 16];
        let op_late = [0xa1; 16];
        let op_cut = [0xa2; 16];
        let limits = TraceLimits::bounded(60_000);

        // Late subscription: 20 ms stage finishes at +5 ms, finished at +7 ms.
        let records = vec![
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                1,
                5_000,
                op_late,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 20_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                2,
                6_000,
                op_late,
                OperationClass::Authentication,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Consumed,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                3,
                7_000,
                op_late,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Granted,
                    },
                },
                false,
            ),
            // Cut off at right boundary (no OperationFinished).
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                4,
                15_000,
                op_cut,
                OperationClass::Authentication,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 5_000,
                },
                false,
            ),
            rec(
                CURRENT_TRACE_SCHEMA_VERSION,
                5,
                20_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];

        let out = summarize_records(&records).unwrap();
        assert!(
            out.contains(
                "observed-window (left-clipped; stage started before subscription): 7.0 ms"
            ) && out.contains("observed stages (incomplete): SpeculativeIdentityInference 20.0 ms")
                && !out.contains(" | span: 7.0 ms"),
            "left-clipped summary must label observed window and preserve full 20 ms stage:\n{out}"
        );
        assert!(
            out.contains("no application observed in this window (incomplete operation)")
                && !out.contains("exposure response not tested"),
            "incomplete operation must not claim exposure response not tested:\n{out}"
        );

        // Schema 7 trace -> "not recorded by this schema".
        let v7 = vec![
            rec(
                7,
                0,
                0,
                ctrl,
                OperationClass::Status,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            rec(
                7,
                1,
                5_000,
                op_late,
                OperationClass::Authentication,
                TraceEventKind::Shared {
                    transition: ShareSafeEventKind::OperationFinished {
                        outcome: CategoricalOutcome::Denied,
                    },
                },
                false,
            ),
            rec(
                7,
                2,
                6_000,
                ctrl,
                OperationClass::Status,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let out_v7 = summarize_records(&v7).unwrap();
        assert!(
            out_v7.contains("exposure response not recorded by this schema")
                && !out_v7.contains("exposure response not tested"),
            "{out_v7}"
        );
    }
}
