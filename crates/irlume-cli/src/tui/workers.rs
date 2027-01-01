// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Background async tasks, event loop, suspended root actions, IPC handoff, and enrollment workers.

use super::*;

impl App {
    /// Run a daemon request on a worker thread, mapping its response to
    /// (ok, message) with `map`. Result is logged + routed by `tag` in `poll`.
    pub(super) fn start_async(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        req: Request,
        map: impl FnOnce(Response) -> (bool, String) + Send + 'static,
    ) {
        let req = match self.profile_generation {
            Some(generation) => req.bind_profile_generation(generation),
            None => req,
        };
        self.start_async_observed(label, tag, req, map);
    }

    pub(super) fn start_async_observed(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        req: Request,
        map: impl FnOnce(Response) -> (bool, String) + Send + 'static,
    ) {
        self.start_async_result(label, tag, req, move |result| {
            result.map_or_else(|error| (false, error), map)
        });
    }

    /// [`Self::start_async_observed`] for work whose message must also cover
    /// a request that failed before any reply reached it.
    pub(super) fn start_async_result(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        req: Request,
        map: impl FnOnce(Result<Response, String>) -> (bool, String) + Send + 'static,
    ) {
        let label = label.into();
        self.log('→', format!("daemon: {label}\n{}", request_effect(&req)));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(map(crate::daemon_request_observed(&req)));
        });
        self.op = Some(Op { label, tag, rx });
    }

    /// `start_async` for work that is more than one request→map: the whole
    /// closure runs on the worker thread. Exists for the token arm (#250),
    /// where a `TokenSealed` reply must be followed by the keyring re-key,
    /// which needs the password and user the plain fn-pointer mapper cannot
    /// capture.
    pub(super) fn start_async_task(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        task: Box<dyn FnOnce() -> (bool, String) + Send>,
    ) {
        let label = label.into();
        self.log('→', format!("daemon: {label}"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(task());
        });
        self.op = Some(Op { label, tag, rx });
    }

    /// Start guided enrollment (new profile) or add-scan (`add` = existing name).
    pub(super) fn start_enroll(&mut self, add: Option<String>) {
        let resume = match &add {
            Some(name) => ResumeEnroll::Add(name.clone()),
            None => ResumeEnroll::New,
        };
        if !self.daemon_gate(resume) {
            return;
        }
        let (profile, target) = match &add {
            Some(name) => (name.clone(), ADD_SCANS),
            None => (self.next_profile_name(), ENROLL_SCANS),
        };
        let user = self.user.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (st, pn, addc) = (stop.clone(), profile.clone(), add.clone());
        let generation = self.profile_generation;
        let viewfinder = !self.reduce_motion;
        std::thread::spawn(move || {
            enroll_worker_scoped(user, pn, addc, target, st, tx, generation, viewfinder)
        });
        self.log(
            '→',
            format!("guided enroll → '{profile}' ({target} scan(s))"),
        );
        self.enroll = Some(EnrollUi {
            generation,
            session_merge: None,
            rx,
            stop,
            profile,
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_started_at: None,
            saw_capture_framing: false,
            camera_pair_at_start: self.enroll_camera_pair(),
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target,
            base: 0,
            ambient_base: 0,
            improve: add.is_some(),
        });
        self.enrollment_result = None;
    }

    /// User confirmed the merge: keep the scan already added and, if the profile
    /// still has room and more scans were requested, capture the rest via
    /// AddScan targeting the resolved profile (never a new merge).
    pub(super) fn confirm_enroll_merge(&mut self, mc: MergeConfirm) {
        if mc.generation != self.profile_generation {
            self.stale_saved_merge();
            return;
        }
        self.log(
            '·',
            format!("adding these scans to '{}' (already your face)", mc.profile),
        );
        if mc.remaining == 0 {
            self.log('✓', format!("scan added to '{}'", mc.profile));
            self.refresh();
            return;
        }
        let user = self.user.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (st, pn) = (stop.clone(), mc.profile.clone());
        let add = Some(mc.profile.clone());
        let base = mc.added_scans.len(); // the merged scan(s), for a continuous count
        let ambient_base = mc.ambient_lit;
        let generation = mc.generation;
        let viewfinder = !self.reduce_motion;
        std::thread::spawn(move || {
            enroll_worker_scoped(user, pn, add, mc.remaining, st, tx, generation, viewfinder)
        });
        self.enroll = Some(EnrollUi {
            generation,
            session_merge: None,
            rx,
            stop,
            profile: mc.profile,
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_started_at: None,
            saw_capture_framing: false,
            camera_pair_at_start: self.enroll_camera_pair(),
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target: mc.remaining,
            base,
            ambient_base,
            improve: true,
        });
        self.enrollment_result = None;
    }

    /// User declined the merge: remove the scan(s) scan 1 already added, so the
    /// cancel leaves the existing profile exactly as it was.
    pub(super) fn cancel_enroll_merge(&mut self, mc: MergeConfirm) {
        if mc.generation != self.profile_generation {
            self.stale_saved_merge();
            return;
        }
        self.log(
            '·',
            format!(
                "cancelled; removing the scan added to '{}' (a face can only own one profile)",
                mc.profile
            ),
        );
        // The split-protocol merge added exactly one scan (scan 1 was Enroll
        // scans:1). Undo it async so a slow/wedged daemon can't hitch the UI,
        // and so a delete failure surfaces instead of being silently ignored
        // (which would leave the scan on the profile).
        // The scan was saved before the user declined its continuation, so an
        // undo that fails for any reason must say what to check: a daemon
        // refusal, and a request that never reached the daemon.
        const UNDO_UNCONFIRMED: &str =
            ". The undo was not confirmed. Check Faces on the original backend before trying to remove the scan.";
        let undo = |outcome: Result<Response, String>| {
            let (ok, message) = outcome.map_or_else(|error| (false, error), map_confirm);
            if ok {
                (ok, message)
            } else {
                (false, format!("{message}{UNDO_UNCONFIRMED}"))
            }
        };
        if let Some(scan) = mc.added_scans.into_iter().next() {
            let req = Request::DeleteScan {
                user: self.user.clone(),
                profile: mc.profile,
                scan,
            };
            let req = match mc.generation {
                Some(generation) => req.bind_profile_generation(generation),
                None => req,
            };
            self.start_async_result("(undo merge)", OpTag::Generic, req, undo);
        } else {
            self.refresh();
        }
    }

    pub(super) fn stale_saved_merge(&mut self) {
        self.set_error("The face store changed. No continuation or undo was sent. The scan was already saved on the original backend. To undo it, return to that backend, refresh Faces, and remove the saved scan there.");
    }

    pub(super) fn poll(&mut self) {
        let now = self.now();
        let prev_layer = self.top_layer();
        let prev_screen = self.screen;
        self.backend.poll(now);
        self.poll_live_apps_and_cameras(now);
        if let Some(result) = receive_finished(&self.qualification_load) {
            self.qualification_load = None;
            if self.freshness.cycle_mut(Worker::Qualification).finish(now) {
                let value = result.ok().flatten();
                self.freshness
                    .observation_mut(Source::Qualification)
                    .record(value.is_some(), now);
                if let Some(value) = value {
                    self.capture_mode = Some(value);
                }
            }
        }
        if let Some(result) = receive_finished(&self.light_load) {
            self.light_load = None;
            if self.freshness.cycle_mut(Worker::Light).finish(now) {
                match result {
                    Ok(light) => self.apply_light(light),
                    Err(()) => {
                        self.daemon_absent_confirmed = false;
                        for source in [
                            Source::Health,
                            Source::Preferences,
                            Source::Wallet,
                            Source::Recovery,
                        ] {
                            self.freshness.observation_mut(source).record(false, now);
                            self.clear_source(source);
                        }
                        self.log('!', "status refresh ended without a result; current status is unavailable. Refresh to retry.");
                    }
                }
                self.run_checks();
                self.recompute_visible();
            }
        }
        if let Some(result) = receive_finished(&self.settings_load) {
            self.settings_load = None;
            let current = self.freshness.cycle_mut(Worker::Settings).finish(now);
            let generation = self.freshness.cycle(Worker::Settings).generation();
            if current {
                match result {
                    Ok(outcome) if outcome.generation == generation => {
                        if outcome.origin == irlume_common::client::SettingsOrigin::Daemon {
                            self.settings_observed_at = Some(outcome.observed_at);
                            if self
                                .preferences_observed_at
                                .is_none_or(|p_at| outcome.observed_at >= p_at)
                            {
                                self.freshness
                                    .observation_mut(Source::Preferences)
                                    .record(true, outcome.observed_at);
                            }
                        } else {
                            self.settings_observed_at = None;
                        }
                        self.settings_snapshot = Some(outcome.snapshot);
                        self.settings_origin = Some(outcome.origin);
                        self.settings_read_only = outcome.read_only;
                    }
                    Ok(_) => {
                        // Reply predates an invalidation or abort: discard and re-queue.
                        self.freshness.cycle_mut(Worker::Settings).invalidate();
                    }
                    Err(()) => {
                        self.log(
                            '!',
                            "settings refresh ended without a result; press r to retry.",
                        );
                    }
                }
            }
        }
        if let Some(result) = self
            .v4l2_inspect_load
            .as_ref()
            .and_then(V4l2InspectLoad::try_recv)
        {
            self.v4l2_inspect_load = None;
            match result {
                Ok((gen, _)) if gen != self.v4l2_inspect_gen => {
                    // Discard stale V4L2 inspection from before daemon/camera invalidation.
                }
                Ok((_, Ok(controls))) if controls.is_empty() => {
                    self.v4l2_inspect = V4l2InspectState::Empty(
                        "No tunable RGB V4L2 controls reported by this camera.".into(),
                    );
                    self.log('·', "RGB V4L2 inspection: no tunable controls reported");
                }
                Ok((_, Ok(controls))) => {
                    let count = controls.len();
                    self.v4l2_inspect = V4l2InspectState::Loaded {
                        controls,
                        checked_at: now,
                    };
                    self.log(
                        '✓',
                        format!("RGB V4L2 inspection: {count} controls observed"),
                    );
                    self.show_toast_kind(
                        format!("Probed {count} read-only RGB V4L2 controls."),
                        ToastKind::Info,
                    );
                }
                Ok((_, Err(msg))) => {
                    let scrubbed = printable(&msg);
                    self.v4l2_inspect = V4l2InspectState::Error(scrubbed.clone());
                    self.log('!', format!("RGB V4L2 inspection: {scrubbed}"));
                }
                Err(()) => {
                    let msg = "V4L2 inspection worker ended without a result.".to_string();
                    self.v4l2_inspect = V4l2InspectState::Error(msg.clone());
                    self.log('!', msg);
                }
            }
        }
        if let Some(result) = receive_finished(&self.probes_load) {
            self.probes_load = None;
            if self.freshness.cycle_mut(Worker::Machine).finish(now) {
                self.freshness
                    .observation_mut(Source::Machine)
                    .record(result.is_ok(), now);
                match result {
                    Ok(probes) => {
                        self.freshness
                            .observation_mut(Source::FingerprintReader)
                            .record(probes.fp_present.is_some(), now);
                        self.freshness
                            .observation_mut(Source::Fingerprint)
                            .record(probes.fp_enrollment_observed, now);
                        let prev_fp_present = self.probes.fp_present;
                        let prev_fp_avail = self.fp.available;
                        let prev_fp_method = self.fp.method.clone();
                        let prev_pam_rows = self.pam_cache.rows.clone();
                        self.probes = probes;
                        self.probes_landed = true;
                        self.recompute_checks();
                        if self.probes.fp_present.is_none() {
                            self.fp_known = false;
                        }
                        if self.probes.fp_present != prev_fp_present
                            || self.fp.available != prev_fp_avail
                            || self.fp.method != prev_fp_method
                            || self.pam_cache.rows != prev_pam_rows
                        {
                            self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                        }
                    }
                    Err(()) => {
                        for source in [
                            Source::Machine,
                            Source::FingerprintReader,
                            Source::Fingerprint,
                        ] {
                            self.freshness.observation_mut(source).record(false, now);
                            self.clear_source(source);
                        }
                        self.log('!', "diagnostics refresh ended without a result; current checks are unavailable. Refresh to retry.");
                    }
                }
            }
        }
        if let Some(result) = receive_finished(&self.keyring_load) {
            self.keyring_load = None;
            let queued = std::mem::take(&mut self.keyring_refresh_queued);
            match result {
                Ok((generation, reply)) if generation == self.keyring_generation => {
                    self.keyring_drift = match reply {
                        Ok(Response::KeyringInfo { drifted, .. }) => drifted,
                        _ => None,
                    };
                    self.keyring_checked_at = Some(now);
                    self.run_checks();
                    self.recompute_visible();
                }
                Err(()) => {
                    self.keyring_drift = None;
                    self.log('!', "wallet check ended without a result; current PCR state is unavailable. Check again to retry.");
                }
                _ => {}
            }
            if queued {
                self.refresh_keyring_diagnostic();
            }
        }
        if let Some(result) = receive_finished(&self.attempts_load) {
            self.attempts_load = None;
            let current = self.freshness.cycle_mut(Worker::Attempts).finish(now);
            let generation = self.freshness.cycle(Worker::Attempts).generation();
            match result {
                Ok((user, asked, reply)) if current && asked == generation && user == self.user => {
                    let answered = reply != AttemptsReply::Unavailable;
                    self.freshness
                        .observation_mut(Source::Attempts)
                        .record(answered, now);
                    if answered {
                        self.attempts = Some(reply);
                    } else {
                        self.clear_source(Source::Attempts);
                    }
                }
                // Asked for another account or before an invalidation: never
                // installed (ADR-0030 §6). `finish` already queued the
                // replacement for an invalidated request; this queues it for
                // an account change.
                Ok(_) => {
                    if current {
                        self.freshness.cycle_mut(Worker::Attempts).invalidate();
                    }
                }
                Err(()) => {
                    if current {
                        self.freshness
                            .observation_mut(Source::Attempts)
                            .record(false, now);
                        self.clear_source(Source::Attempts);
                        self.log('!', "last-attempt check ended without a result; the attempt record is unavailable. Refresh to retry.");
                    }
                }
            }
        }
        if let Some(result) = receive_finished(&self.pam_plan_load) {
            self.pam_plan_load = None;
            if self.freshness.cycle_mut(Worker::PamPlan).finish(now) {
                if let Ok(plan) = result {
                    self.pam_plan = Some(plan);
                }
            } else if self.screen == SC_PAM {
                self.refresh_pam_plan();
            }
        }
        if let Some(sheet) = self.doctor_sheet.as_mut() {
            let _ = sheet.poll();
        }
        if let Some((_, rx)) = &self.doctor_sheet_bg {
            match rx.try_recv() {
                Ok(rows) => {
                    let count = rows.len();
                    self.doctor_sheet_bg = None;
                    self.log(
                        '✓',
                        format!("passive diagnostics finished ({count} checks)"),
                    );
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.doctor_sheet_bg = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(sheet) = self.camera_diag_sheet.as_mut() {
            let _ = sheet.poll();
        }
        let support_done = self
            .support_report_sheet
            .as_mut()
            .and_then(SupportReportSheet::poll);
        if let Some(res) = support_done {
            match res {
                Ok((notice, warning)) => {
                    self.log('✓', notice);
                    if let Some(warn) = warning {
                        self.log('⚠', format!("support report durability warning: {warn}"));
                    }
                    self.show_toast("Support report created", false);
                }
                Err(err) => {
                    self.log('✗', format!("support report failed: {err}"));
                }
            }
        }
        let bg_support = self
            .support_report_bg
            .as_ref()
            .and_then(|(_, rx)| match rx.try_recv() {
                Ok(res) => Some(Ok(res)),
                Err(mpsc::TryRecvError::Disconnected) => Some(Err(())),
                Err(mpsc::TryRecvError::Empty) => None,
            });
        if let Some(res) = bg_support {
            self.support_report_bg = None;
            match res {
                Ok(Ok(outcome)) => {
                    self.log('✓', outcome.notice);
                    if let Some(warn) = outcome.durability_warning {
                        self.log('⚠', format!("support report durability warning: {warn}"));
                    }
                    self.show_toast(
                        format!("Support report saved: {}", outcome.display_path),
                        false,
                    );
                }
                Ok(Err(err)) => {
                    self.log('✗', format!("support report failed: {err}"));
                    self.show_toast_kind(format!("Support report failed: {err}"), ToastKind::Error);
                }
                Err(()) => {
                    self.log('✗', "support report worker ended unexpectedly");
                }
            }
        }
        if let Some(drawer) = self.logs_drawer.as_mut() {
            let _ = drawer.poll();
        }
        let auth_done = self.auth_test_sheet.as_mut().and_then(AuthTestSheet::poll);
        if let Some(outcome) = auth_done {
            use sheets::auth_test_sheet::AuthTestVerdict;
            match outcome.verdict {
                AuthTestVerdict::Recognized => match outcome.tier.as_deref() {
                    Some(tier) => self.log('✓', format!("auth test recognized ({tier})")),
                    None => self.log('✓', "auth test recognized"),
                },
                AuthTestVerdict::Refused => {
                    self.log('!', format!("auth test not recognized: {}", outcome.reason));
                }
                AuthTestVerdict::PolicyRefused => {
                    self.log(
                        '!',
                        format!("auth test blocked by policy: {}", outcome.reason),
                    );
                }
                AuthTestVerdict::Cancelled => {
                    self.log('·', "auth test cancelled");
                }
                AuthTestVerdict::Incomplete => {
                    self.log(
                        '✗',
                        format!("auth test did not complete: {}", outcome.reason),
                    );
                }
            }
            self.freshness.cycle_mut(Worker::Attempts).invalidate();
            self.refresh_attempts();
        }
        if let Some(result) = receive_finished(&self.profiles_load) {
            self.profiles_load = None;
            if self.freshness.cycle_mut(Worker::Profiles).finish(now) {
                let outcome = result.unwrap_or_else(|()| ProfilesOutcome::Transport("profile refresh ended without a result; current profiles are unavailable. Refresh to retry.".into()));
                self.freshness
                    .observation_mut(Source::Profiles)
                    .record(matches!(&outcome, ProfilesOutcome::Loaded { .. }), now);
                match outcome {
                    ProfilesOutcome::Loaded {
                        backend_generation,
                        profiles,
                        camera_groups,
                        camera_store_error,
                        primary_camera,
                        ir_ratio_calibrated,
                        require_eyes_open,
                    } => {
                        // Compared against the generation held before this reply,
                        // not only while a listing is loaded: a backend switch
                        // restarts the daemon, which clears the listing and parks
                        // the selected row, and the next listing is another
                        // store's. On the initial load (before any store was
                        // observed), leave row 0 selected so `--page faces`
                        // populates its Inspector immediately. A stock host is
                        // the all-zero generation.
                        let had_prior_store = self.profile_generation.is_some()
                            || self.profiles_loaded
                            || !self.profiles.is_empty()
                            || self.selected_profile_identity.is_some();
                        let changed_generation = had_prior_store
                            && self.profile_generation.unwrap_or([0; 16])
                                != backend_generation.unwrap_or([0; 16]);
                        self.profile_generation = backend_generation;
                        if changed_generation {
                            self.selected_profile_identity = None;
                            self.faces_expanded.clear();
                            self.faces_expanded_parked = None;
                            if self.screen == SC_PROFILES {
                                self.page_context_menu = None;
                            }
                        }
                        let selected = self.selected_profile_identity.take().or_else(|| {
                            (self.profiles_loaded || !self.profiles.is_empty()).then(|| {
                                if changed_generation {
                                    None
                                } else {
                                    self.selected_profile_row()
                                }
                            })
                        });
                        // Another store's listing: a row index left in place would
                        // act on whatever row now sits there.
                        let selection_cleared =
                            changed_generation || matches!(selected, Some(None));
                        let selected = selected.flatten();
                        self.profiles = profiles;
                        self.camera_groups = camera_groups;
                        self.camera_store_error = camera_store_error;
                        self.primary_camera = primary_camera;
                        self.ir_ratio_calibrated = Some(ir_ratio_calibrated);
                        self.require_eyes_open = require_eyes_open;
                        // What was open stays open, by profile name, and
                        // only for the account it was opened on.
                        if let Some((user, expanded)) = self.faces_expanded_parked.take() {
                            if user == self.user {
                                self.faces_expanded.extend(expanded);
                            }
                        }
                        let profiles = &self.profiles;
                        self.faces_expanded
                            .retain(|name| profiles.iter().any(|profile| profile.name == *name));
                        // A reply that outlived an inventory change was
                        // discarded above, so this one was correlated
                        // under the current epoch.
                        self.roles_epoch = self.camera_epoch.clone();
                        if let Some(selected) = selected {
                            self.sel = self.rows().iter().position(|row| self.face_row_id(*row) == selected).unwrap_or_else(|| {
                                self.log('·', match selected {
                                    FaceRowId::AddedCamera { .. } => "the selected added camera is no longer listed; select a row before acting",
                                    _ => "the selected profile or scan was removed or renamed; select a row before acting",
                                });
                                self.rows().len()
                            });
                        }
                        if selection_cleared {
                            self.sel = self.rows().len();
                        }
                        if self.screen == SC_PROFILES && self.active_filter_query().is_some() {
                            self.clamp_selection_to_filter();
                        }
                        self.enroll_error = None;
                        self.enroll_query_failure = None;
                        self.profiles_loaded = true;
                        if let Some(parked) = self.resume_new_enroll_on_load.take() {
                            // Parked before any store was observed, the intent
                            // names no store; otherwise it must be the same one.
                            if self.screen != SC_PROFILES
                                || self.any_overlay_open()
                                || self.filter_bar.is_some()
                                || self.daemon_task_running()
                                || self.enroll.is_some()
                            {
                                // What the user opened in the gap wins; the
                                // paused enrollment is dropped, not deferred.
                                self.log('·', "paused enrollment not resumed: another page or action is open; begin enrollment again from Faces");
                            } else if parked.is_none() || parked == self.profile_generation {
                                self.begin_enroll();
                            } else {
                                self.set_error("The face store changed while enrollment was paused. Refresh Faces and begin enrollment again.");
                            }
                        }
                    }
                    ProfilesOutcome::DaemonError(error) => {
                        self.clear_source(Source::Profiles);
                        self.enroll_error = Some(error);
                        self.enroll_query_failure = None;
                        if self.resume_new_enroll_on_load.take().is_some() {
                            self.log('·', "paused enrollment not resumed: the face list did not load; begin enrollment again from Faces");
                        }
                    }
                    ProfilesOutcome::QueryFailure(failure) => {
                        self.clear_source(Source::Profiles);
                        self.enroll_error = None;
                        self.enroll_query_failure = Some(failure);
                        self.log(
                            '·',
                            format!(
                                "profile list not refreshed: {}",
                                crate::doctor::enrollment_unknown_detail(failure)
                            ),
                        );
                        if self.resume_new_enroll_on_load.take().is_some() {
                            self.log('·', "paused enrollment not resumed: the face list did not load; begin enrollment again from Faces");
                        }
                    }
                    ProfilesOutcome::Transport(error) => {
                        self.clear_source(Source::Profiles);
                        self.enroll_error = None;
                        self.enroll_query_failure = None;
                        self.log('·', format!("profile list not refreshed: {error}"));
                        if self.resume_new_enroll_on_load.take().is_some() {
                            self.log('·', "paused enrollment not resumed: the face list did not load; begin enrollment again from Faces");
                        }
                    }
                }
                self.recompute_checks();
            }
        }
        if let Some(op) = &self.op {
            let tag = op.tag;
            let result = match op.rx.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    let msg = format!("The {} task ended without a result. Its outcome is unknown; refresh status before retrying.", op.label);
                    self.op = None;
                    if matches!(tag, OpTag::Identify) {
                        self.identify_result = Some((false, msg.clone()));
                        self.identify_checked_at = Some(now);
                    }
                    self.set_error(msg);
                    None
                }
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some((ok, msg)) = result {
                let log_seq = self.log_seq;
                let toast_seq = self.toast_seq;
                if ok {
                    self.log('✓', msg.clone());
                } else if !matches!(tag, OpTag::Identify) {
                    self.set_error(msg.clone());
                } else {
                    self.log('·', msg.clone());
                }
                if matches!(tag, OpTag::Identify) {
                    self.identify_result = Some((ok, msg));
                    self.identify_checked_at = Some(now);
                }
                self.op = None;
                self.surface_hidden_activity_feedback(log_seq, toast_seq);
                self.refresh();
            }
        }
        if let Some(e) = &self.enroll {
            let target = e.target;
            let generation = e.generation;
            let continuing_saved_merge = e.base != 0;
            let mut msgs = Vec::new();
            let disconnected = loop {
                match e.rx.try_recv() {
                    Ok(m) => msgs.push(m),
                    Err(mpsc::TryRecvError::Empty) => break false,
                    Err(mpsc::TryRecvError::Disconnected) => break true,
                }
            };
            let mut finished = false;
            let mut merge: Option<MergeConfirm> = None;
            for m in msgs {
                match m {
                    WMsg::SessionMerge(prompt) => {
                        if let Some(e) = &mut self.enroll {
                            e.profile = prompt.profile.clone();
                            e.session_merge = Some(prompt);
                            e.count = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::Authorizing => {
                        self.log('·', "approve the system authentication dialog if prompted");
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Authorizing;
                            e.capture_started_at = None;
                            e.saw_capture_framing = false;
                            e.count = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                            e.last = None;
                            e.stalled = None;
                        }
                    }
                    WMsg::CaptureStarted => {
                        let started_at = self.now();
                        let camera_pair = self.enroll_camera_pair();
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Capturing;
                            e.capture_started_at = Some(started_at);
                            e.saw_capture_framing = false;
                            if camera_pair.is_some() {
                                e.camera_pair_at_start = camera_pair;
                            }
                            e.count = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::LegacyScanRequested => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::LegacyScan;
                            e.capture_started_at = None;
                            e.saw_capture_framing = false;
                            e.last = None;
                            e.count = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::CaptureFraming {
                        position,
                        sampled_mono_ms,
                    } => {
                        if let Some(e) = self.enroll.as_mut().filter(|e| {
                            e.phase == EnrollmentPhase::Capturing && e.session_merge.is_none()
                        }) {
                            e.saw_capture_framing = true;
                            e.capture_framing = position
                                .filter(|position| position.in_bounds())
                                .filter(|_| {
                                    irlume_common::enrollment_monotonic_ms().is_some_and(|now| {
                                        irlume_common::enrollment_framing_is_fresh(
                                            sampled_mono_ms,
                                            now,
                                        )
                                    })
                                })
                                .map(|position| (position, sampled_mono_ms));
                        }
                    }
                    WMsg::Cue {
                        mut report,
                        sampled_at,
                    } => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Framing;
                            e.capture_started_at = None;
                            e.saw_capture_framing = false;
                            e.capture_framing = None;
                            let position = report
                                .viewfinder
                                .take()
                                .filter(|p| report.face && p.in_bounds());
                            e.last = Some((report, sampled_at));
                            e.viewfinder = Some(ViewfinderSample {
                                position,
                                sampled_at,
                            });
                            e.count = None;
                            e.stalled = None;
                        }
                    }
                    WMsg::Viewfinder {
                        position,
                        sampled_at,
                    } => {
                        if let Some(e) = self
                            .enroll
                            .as_mut()
                            .filter(|e| e.phase == EnrollmentPhase::Framing && e.count.is_some())
                        {
                            e.viewfinder = Some(ViewfinderSample {
                                position: position.filter(|p| p.in_bounds()),
                                sampled_at,
                            });
                        }
                    }
                    WMsg::Stall(err) => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Framing;
                            e.capture_started_at = None;
                            e.saw_capture_framing = false;
                            e.stalled = Some(err);
                            e.count = None;
                            e.last = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::Count(c) => {
                        if let Some(e) = &mut self.enroll {
                            e.count = Some(c);
                        }
                    }
                    WMsg::Captured(n, t) => {
                        let base = self.enroll.as_ref().map(|e| e.base).unwrap_or(0);
                        if let Some(e) = &mut self.enroll {
                            e.captured = n;
                            e.target = t;
                            e.phase = EnrollmentPhase::Capturing;
                            e.count = None;
                            e.viewfinder = None;
                        }
                        self.log(
                            '✓',
                            format!("{CAPTURED_SCAN_LOG_PREFIX}{}/{}", n + base, t + base),
                        );
                    }
                    WMsg::Done { ambient_lit } => {
                        self.enrollment_result = self
                            .enroll
                            .as_ref()
                            .map(|e| e.result_view("Enrollment complete"));
                        // Before the completion: the collapsed Activity strip
                        // shows the newest entry, which stays the completion
                        // or the ambient-light warning below.
                        self.log(
                            '·',
                            "If face sign-in stops working, the Overview shows why.",
                        );
                        self.log('✓', "enrollment complete");
                        let ambient_lit =
                            ambient_lit + self.enroll.as_ref().map(|e| e.ambient_base).unwrap_or(0);
                        if ambient_lit > 0 {
                            self.log(
                                '!',
                                format!(
                                    "{ambient_lit} scan(s) were lit mainly by the room, not \
                                     provably by the IR emitter; dark-room login is unverified. \
                                     Check it with the lights off: irlume identify"
                                ),
                            );
                        }
                        finished = true;
                    }
                    WMsg::Err(e) => {
                        self.enrollment_result = self
                            .enroll
                            .as_ref()
                            .map(|e| e.result_view("Enrollment failed"));
                        let e = e.strip_prefix("hardware: ").unwrap_or(&e);
                        if continuing_saved_merge {
                            self.set_error(format!("Enrollment failed: {e}. Check Faces on the original backend for the scan saved before this continuation."));
                        } else {
                            self.set_error(format!("Enrollment failed: {e}"));
                        }
                        finished = true;
                    }
                    WMsg::Unknown(e) => {
                        self.enrollment_result = self
                            .enroll
                            .as_ref()
                            .map(|e| e.result_view("Enrollment outcome unknown"));
                        if continuing_saved_merge {
                            self.set_error(format!("{e}. Check Faces on the original backend for the scan saved before this continuation."));
                        } else {
                            self.set_error(e);
                        }
                        finished = true;
                    }
                    WMsg::MergePrompt {
                        profile,
                        room,
                        added_scans,
                        ambient_lit,
                    } => {
                        // The rest of the requested scans, capped at the room
                        // the DAEMON reports for the loaded recognizer. It was
                        // computed here from the profile's total scan count,
                        // which is wrong since the limit became per-recognizer
                        // (#290): a profile holding two models' templates
                        // under-counted and the UI refused scans the daemon
                        // would have accepted.
                        //
                        // A daemon older than 0.9.0 does not report room at
                        // all. Treating that silence as zero offered no
                        // continuation scans and silently under-enrolled, the
                        // very failure #290 exists to prevent, in the window
                        // every upgrade passes through between the package
                        // swap and the daemon restart. Unknown means ask for
                        // what the user wanted and let the daemon refuse what
                        // it will; it is the authority either way.
                        let rest = target.saturating_sub(1);
                        let remaining = match room {
                            Some(room) => rest.min(room),
                            None => rest,
                        };
                        merge = Some(MergeConfirm {
                            generation,
                            profile,
                            added_scans,
                            remaining,
                            ambient_lit: ambient_lit.unwrap_or(0),
                        });
                        finished = true; // the worker has ended; the modal takes over
                    }
                }
            }
            if disconnected && !finished {
                if let Some(enrollment) = &self.enroll {
                    enrollment.stop.store(true, Ordering::Relaxed);
                    self.enrollment_result =
                        Some(enrollment.result_view("Enrollment outcome unknown"));
                }
                self.set_error("The enrollment task ended without a result. Its outcome is unknown; refreshing saved profiles before you retry.");
                finished = true;
            }
            if finished {
                self.enroll = None;
                self.enroll_merge = merge;
                self.refresh();
            }
        }
        self.retire_obsolete_quit_confirm();
        self.apply_pending_handoff();
        self.poll_reconnect(now);
        self.expire_observations(now);
        if self.launch_destination.is_some() {
            self.recompute_visible();
        }
        if self.top_layer() != prev_layer || self.screen != prev_screen {
            self.cancel_active_drag();
        }
        self.prune_expired_toasts();
    }

    fn retire_obsolete_quit_confirm(&mut self) {
        if matches!(self.confirm, Some((_, _, ConfirmAct::Quit))) && !self.quit_needs_confirmation()
        {
            self.confirm = None;
        }
    }

    fn invalidate_live_observation(&mut self) {
        self.invalidate_source(Source::Live);
        self.freshness.cycle_mut(Worker::Live).invalidate();
    }

    /// True while a non-blocking post-suspend daemon reconnect sweep is active.
    pub(super) fn daemon_reconnecting(&self) -> bool {
        self.reconnect_deadline.is_some() || self.reconnect_load.is_some()
    }

    /// Begin a bounded, non-blocking off-thread reconnect sweep after a
    /// suspended action returns while `irlumed` is still starting up.
    pub(super) fn begin_daemon_reconnect(&mut self) {
        let now = self.now();
        self.invalidate_live_observation();
        self.reconnect_deadline = Some(now + Duration::from_millis(RECONNECT_TIMEOUT_MS));
        self.reconnect_next_probe = Some(now);
        self.reconnect_load = None;
        self.freshness.cycle_mut(Worker::Reconnect).abort();
        self.log('·', "reconnecting to irlumed…");
    }

    /// Drive the non-blocking post-suspend reconnect worker without stalling
    /// redraw, resize, navigation, or quit handling.
    pub(super) fn poll_reconnect(&mut self, now: Instant) {
        if let Some(result) = receive_finished(&self.reconnect_load) {
            self.reconnect_load = None;
            let current = self.freshness.cycle_mut(Worker::Reconnect).finish(now);
            if current {
                if result == Ok(true) {
                    self.daemon_up = true;
                    self.daemon_reach = crate::commands::DaemonReach::Running;
                    self.daemon_absent_confirmed = false;
                    self.reconnect_deadline = None;
                    self.reconnect_next_probe = None;
                    self.log('✓', "reconnected to irlumed");
                    self.refresh();
                    self.resume_parked_enrollment();
                    return;
                }
                if self
                    .reconnect_deadline
                    .is_some_and(|deadline| now < deadline)
                {
                    self.reconnect_next_probe =
                        Some(now + Duration::from_millis(RECONNECT_POLL_MS));
                } else {
                    self.reconnect_deadline = None;
                    self.reconnect_next_probe = None;
                    self.resume_parked_enrollment();
                }
            }
        }
        if !self.daemon_reconnecting() {
            return;
        }
        if self.daemon_up {
            self.reconnect_deadline = None;
            self.reconnect_next_probe = None;
            self.reconnect_load = None;
            self.freshness.cycle_mut(Worker::Reconnect).abort();
            if self.profiles_load.is_none() && matches!(self.resume_enroll, Some(ResumeEnroll::New))
            {
                self.refresh_profiles();
            }
            self.resume_parked_enrollment();
            return;
        }
        if self
            .reconnect_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            if self.reconnect_load.is_none() {
                self.reconnect_deadline = None;
                self.reconnect_next_probe = None;
                self.resume_parked_enrollment();
            }
            return;
        }
        if self.reconnect_load.is_none()
            && self.reconnect_next_probe.is_some_and(|next| now >= next)
            && self.freshness.cycle_mut(Worker::Reconnect).begin()
        {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let ok = matches!(crate::daemon_poll(&Request::Ping), Ok(Response::Pong));
                let _ = tx.send(ok);
            });
            self.reconnect_load = Some(rx);
        }
    }

    /// True when any visual spinner, active drag, enrollment, background load,
    /// reconnect sweep, or expiring toast needs active-rate event polling.
    pub(super) fn is_visually_active(&self) -> bool {
        self.active_drag.is_some()
            || self.enroll.is_some()
            || self.daemon_task_running()
            || self.daemon_reconnecting()
            || self.live_load.is_some()
            || self.light_load.is_some()
            || self.profiles_load.is_some()
            || self.probes_load.is_some()
            || self.camera_load.is_some()
            || self.qualification_load.is_some()
            || self.settings_load.is_some()
            || self.keyring_load.is_some()
            || self.attempts_load.is_some()
            || self.heavy_load.is_some()
            || self.pam_plan_load.is_some()
            || self.doctor_sheet.as_ref().is_some_and(|s| s.loading)
            || self.doctor_sheet_bg.is_some()
            || self
                .support_report_sheet
                .as_ref()
                .is_some_and(|s| s.rx.is_some())
            || self.support_report_bg.is_some()
            || self.logs_drawer.as_ref().is_some_and(|d| d.streaming)
            || !self.toasts.is_empty()
    }

    /// Adaptive event-loop poll interval: fast (~66 ms) only while animating,
    /// loading, reconnecting, or dragging; relaxed when idle so idle CPU stays
    /// minimal. Respects `IRLUME_REDUCE_MOTION=1`.
    pub(super) fn event_poll_interval(&self) -> Duration {
        if self.active_drag.is_some() {
            Duration::from_millis(TICK_ACTIVE_MS)
        } else if self.is_visually_active() {
            if self.reduce_motion {
                Duration::from_millis(TICK_REDUCE_MOTION_MS)
            } else {
                Duration::from_millis(TICK_ACTIVE_MS)
            }
        } else {
            Duration::from_millis(TICK_IDLE_MS)
        }
    }

    pub(super) fn main_loop(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        modes: &mut TerminalModes,
    ) -> std::io::Result<()> {
        while !self.quit {
            terminal.draw(|f| self.draw_window(f))?;
            if event::poll(self.event_poll_interval())? {
                let input = event::read()?;
                // Re-read dimensions at input time: a shrink between drawing
                // and pressing Enter must not approve a hidden confirmation.
                let size = terminal.size()?;
                self.on_window_event(input, Rect::new(0, 0, size.width, size.height));
                modes.sync_mouse_capture(!self.mouse_select);
            }
            // Serve any pending single-instance handoff (navigate-only).
            self.drain_handoff();
            if !self.reduce_motion && self.is_visually_active() {
                self.spin = (self.spin + 1) % SPIN.len();
            }
            self.poll();
            self.refresh_due(self.now());
            // Interactive flows that need a cooked terminal: tear down, run, re-enter.
            if let Some(s) = self.suspend.take() {
                let backend_switch = matches!(s, Suspend::BackendSwitch(_));
                let daemon_restarted =
                    matches!(s, Suspend::RestartDaemon | Suspend::RestartDaemonOnly);
                modes.leave();
                ratatui::restore();
                // Cooked terminal here: Ctrl-C raises SIGINT to the whole
                // foreground group, and the TUI parent has the default (fatal)
                // disposition. Install a no-op HANDLER around every suspended
                // flow so the TUI survives an abort during the in-process arms
                // too (fingerprint prompt, update, doctor, login status), not
                // just the sudo_step ones. A caught signal is reset to the
                // default across exec, so a child (sudo, dnf, the prompt) still
                // gets SIGINT and is cancelled; only the parent is shielded.
                extern "C" fn noop_sigint(_: libc::c_int) {}
                // Cast through a fn pointer then a data pointer: a direct
                // fn-item-to-integer cast trips clippy::fn_to_numeric_cast_any.
                let handler =
                    noop_sigint as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
                #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
                let old_int = unsafe { libc::signal(libc::SIGINT, handler) };
                self.run_suspended(s);
                #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
                unsafe {
                    libc::signal(libc::SIGINT, old_int);
                }
                if self.quit {
                    break;
                }
                *terminal = ratatui::init();
                modes.resume(!self.mouse_select);
                terminal.clear()?;
                self.refresh_after_suspend(backend_switch);
                if backend_switch {
                    continue;
                }
                // irlumed binds its socket only after loading models: return
                // to the TUI immediately and reconnect off-thread so resize,
                // navigation, and quit stay 100% responsive.
                if (self.resume_enroll.is_some() || daemon_restarted) && !self.daemon_up {
                    self.begin_daemon_reconnect();
                } else {
                    self.resume_parked_enrollment();
                }
            }
        }
        if let Some(e) = &self.enroll {
            e.stop.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Cancel any parked enrollment continuation (both pre-reconnect and
    /// post-reconnect profile-load continuation) when the user navigates away
    /// or begins another interaction.
    pub(super) fn cancel_parked_enrollment(&mut self, reason: Option<&str>) {
        let had_parked =
            self.resume_enroll.take().is_some() || self.resume_new_enroll_on_load.take().is_some();
        self.resume_enroll_generation = None;
        if had_parked {
            if let Some(msg) = reason {
                self.log('·', msg);
            }
        }
    }

    /// A parked enrollment resumes exactly once: only if the daemon now
    /// answers (the fix worked) AND the user has not navigated away, opened an
    /// overlay, or started another operation; otherwise drop it.
    pub(super) fn resume_parked_enrollment(&mut self) {
        let Some(r) = self.resume_enroll.take() else {
            return;
        };
        let parked_generation = self.resume_enroll_generation.take();
        if !self.daemon_up {
            return;
        }
        if self.screen != SC_REPAIR
            || self.any_overlay_open()
            || self.filter_bar.is_some()
            || self.daemon_task_running()
            || self.enroll.is_some()
            || self.suspend.is_some()
        {
            self.log(
                '·',
                "paused enrollment not resumed: another page or action is open; begin enrollment again from Faces",
            );
            return;
        }
        if matches!(r, ResumeEnroll::New) {
            // The name prompt binds the store the restarted daemon
            // lists, so it opens when that profile load lands (#1450).
            self.resume_new_enroll_on_load = Some(parked_generation);
            self.action_focus = None;
            self.action_reveal.set(false);
            self.filter_bar = None;
            self.screen = SC_PROFILES;
            self.log('✓', "daemon is up; waiting for the face list");
        } else if parked_generation == self.profile_generation {
            self.action_focus = None;
            self.action_reveal.set(false);
            self.filter_bar = None;
            self.screen = SC_PROFILES;
            self.log('✓', "daemon is up; continuing enrollment");
            match r {
                ResumeEnroll::New => self.begin_enroll(),
                ResumeEnroll::Add(p) => self.start_enroll(Some(p)),
                ResumeEnroll::Named(n) => self.start_enroll_named(n),
            }
        } else {
            self.set_error("The face store changed while enrollment was paused. Refresh Faces and begin enrollment again.");
        }
    }

    /// Terminal boundary: keep hidden controls inactive until this exact size
    /// has been drawn. Internal page handlers retain their ordinary behavior.
    pub(super) fn on_window_event(&mut self, input: Event, area: Rect) {
        use ratatui::crossterm::event::{MouseButton, MouseEventKind};
        // Window focus and resize events are neutral layout/lifecycle signals:
        // they never cancel a pending launch deep link, while focus loss and
        // resize cleanly cancel any in-flight drag gesture and stale menus.
        match input {
            Event::FocusLost => {
                self.window_focused = false;
                self.cancel_active_drag();
                self.pointer = None;
                return;
            }
            Event::FocusGained => {
                self.window_focused = true;
                if self.background_idle() && self.live_load.is_none() {
                    self.refresh_live();
                }
                return;
            }
            Event::Resize(_, _) => {
                self.cancel_active_drag();
                self.pointer = None;
                self.context_menu = None;
                self.page_context_menu = None;
                self.click_targets.borrow_mut().clear();
                self.drag_regions.borrow_mut().clear();
                self.drag_thumbs.borrow_mut().clear();
                return;
            }
            _ => {}
        }
        // Passive pointer motion and non-Press key events never cancel a
        // pending launch deep link; intentional user input cancels it.
        let is_neutral = matches!(
            input,
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Moved
        ) || matches!(input, Event::Key(key) if key.kind != KeyEventKind::Press);
        if !is_neutral {
            self.launch_destination = None;
        }
        if !window_fits(area) || self.window_area.get() != Some(area) {
            self.click_targets.borrow_mut().clear();
            self.drag_regions.borrow_mut().clear();
            self.drag_thumbs.borrow_mut().clear();
            self.pointer = None;
            self.cancel_active_drag();
            self.context_menu = None;
            self.page_context_menu = None;
            if let Event::Key(key) = input {
                if key.kind == KeyEventKind::Press {
                    let is_ctrl_q = key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('q' | 'Q'));
                    if is_ctrl_q
                        || (!key.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(key.code, KeyCode::Char('q')))
                    {
                        if let Some(enrollment) = &self.enroll {
                            enrollment.stop.store(true, Ordering::Relaxed);
                        }
                        self.invalidate_v4l2_inspect();
                        self.close_active_sheets();
                        self.quit = true;
                    } else if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Esc)
                    {
                        if let Some(enrollment) = &self.enroll {
                            enrollment.stop.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
            return;
        }
        match input {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                self.on_key_event(key.code, key.modifiers);
            }
            Event::Paste(mut text) => {
                self.on_paste(&text);
                zeroize::Zeroize::zeroize(&mut text);
            }
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::Moved => {
                    self.pointer = Some((mouse.column, mouse.row));
                }
                MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => self.on_scroll(
                    mouse.column,
                    mouse.row,
                    area,
                    if mouse.kind == MouseEventKind::ScrollUp {
                        -1
                    } else {
                        1
                    },
                ),
                MouseEventKind::Down(MouseButton::Left) => {
                    self.pointer = Some((mouse.column, mouse.row));
                    self.on_mouse_down(mouse.column, mouse.row, area);
                }
                MouseEventKind::Drag(MouseButton::Left) => {
                    self.pointer = Some((mouse.column, mouse.row));
                    self.on_mouse_drag(mouse.column, mouse.row, area);
                }
                MouseEventKind::Up(MouseButton::Left) => {
                    self.pointer = Some((mouse.column, mouse.row));
                    self.on_mouse_up(mouse.column, mouse.row, area);
                }
                MouseEventKind::Down(MouseButton::Right) => {
                    self.pointer = Some((mouse.column, mouse.row));
                    self.on_right_click(mouse.column, mouse.row, area);
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Flip mouse capture so the terminal's native selection (highlight +
    /// copy) works while released. State survives suspend/resume, and
    /// `main_loop` synchronizes the terminal escape sequences through
    /// `TerminalModes::sync_mouse_capture` so teardown always matches.
    pub(super) fn toggle_mouse(&mut self) {
        self.mouse_select = !self.mouse_select;
        // Release/re-enable always clears any active drag or pending
        // double-click so `mouse_select == true` and `active_drag.is_some()`
        // can never coexist, and a mouse-up lost outside capture cannot stick.
        self.cancel_active_drag();
        if self.mouse_select {
            self.pointer = None;
            #[cfg(test)]
            {
                let _ = ratatui::crossterm::execute!(
                    &mut self.mouse_output,
                    ratatui::crossterm::event::DisableMouseCapture
                );
            }
            self.log(
                '·',
                "mouse released: highlight + copy with your terminal as usual; [M] restores wheel scroll",
            );
            self.show_toast("Mouse released for native text copy (M to restore)", false);
        } else {
            #[cfg(test)]
            {
                let _ = ratatui::crossterm::execute!(
                    &mut self.mouse_output,
                    ratatui::crossterm::event::EnableMouseCapture
                );
            }
            self.log('·', "mouse captured: the wheel scrolls the TUI again");
            self.show_toast("Mouse controls restored", false);
        }
    }

    const SELF_EXE_FALLBACK_CANDIDATES: [&'static str; 3] = [
        "/usr/bin/irlume",
        "/usr/local/bin/irlume",
        "/run/current-system/sw/bin/irlume",
    ];

    /// Resolve `relative` inside `root` via fd-anchored `openat(..., O_PATH |
    /// O_NOFOLLOW | O_CLOEXEC)` and `readlinkat`, enforcing root confinement
    /// and a 16-hop symlink cap (mirroring `irlume-fingerprint`'s policy):
    /// - Strict `uid == expected_root_uid && (mode & 0o022) == 0` on the direct
    ///   parent of every symlink hop and of the final regular executable (so
    ///   non-sticky group-writable dirs like Debian/Ubuntu `2775 root:staff`
    ///   `/usr/local/bin` are rejected).
    /// - Strictly higher intermediate ancestors (and `root` itself) may have
    ///   group write only when protected by the sticky bit (`(mode & 0o002) ==
    ///   0 && ((mode & 0o020) == 0 || (mode & 0o1000) != 0)`), supporting
    ///   NixOS `1775 root:nixbld` `/nix/store` while rejecting `2775`
    ///   ancestors.
    /// - Every symlink hop must be owned by `expected_root_uid` and stay
    ///   confined under `root`.
    /// - Returns the canonical, symlink-free path under `root` for a regular
    ///   executable owned by `expected_root_uid` with `(mode & 0o022) == 0`
    ///   and `(mode & 0o111) != 0`.
    pub(super) fn resolve_trusted_executable_in(
        root: &std::path::Path,
        relative: &std::path::Path,
        expected_root_uid: u32,
    ) -> Option<std::path::PathBuf> {
        use std::collections::VecDeque;
        use std::ffi::{CString, OsString};
        use std::fs::{File, Metadata, OpenOptions};
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::os::unix::io::{AsRawFd, FromRawFd};
        use std::path::{Component, Path, PathBuf};

        const MAX_SYMLINK_HOPS: usize = 16;
        const MAX_PENDING_STEPS: usize = 256;

        enum PathStep {
            Parent,
            Normal(OsString),
        }

        fn dir_mode_strict(meta: &Metadata, expected_uid: u32) -> bool {
            meta.file_type().is_dir() && meta.uid() == expected_uid && (meta.mode() & 0o022) == 0
        }

        fn dir_mode_ancestor(meta: &Metadata, expected_uid: u32) -> bool {
            let mode = meta.mode();
            meta.file_type().is_dir()
                && meta.uid() == expected_uid
                && (mode & 0o002) == 0
                && ((mode & 0o020) == 0 || (mode & 0o1000) != 0)
        }

        fn parse_relative_steps(path: &Path) -> Option<Vec<PathStep>> {
            let mut steps = Vec::new();
            for comp in path.components() {
                match comp {
                    Component::CurDir => {}
                    Component::ParentDir => steps.push(PathStep::Parent),
                    Component::Normal(name) => steps.push(PathStep::Normal(name.to_os_string())),
                    Component::RootDir | Component::Prefix(_) => return None,
                }
            }
            Some(steps)
        }

        fn open_at_no_follow(dir: &File, name: &CString, flags: libc::c_int) -> Option<File> {
            // SAFETY: `dir` stays open for the call, `name` is a valid
            // NUL-terminated CString, and O_PATH takes no mode argument.
            let fd =
                unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
            if fd < 0 {
                return None;
            }
            // SAFETY: `fd` was just returned as a fresh owned descriptor by `openat`.
            Some(unsafe { File::from_raw_fd(fd) })
        }

        fn read_link_at_fd(link_fd: &File) -> Option<PathBuf> {
            let mut buf = vec![0u8; 4096];
            // SAFETY: `link_fd` is an open O_PATH|O_NOFOLLOW symlink descriptor,
            // `c""` is a valid empty NUL-terminated pathname (Linux >= 2.6.39),
            // and `buf` is valid for writes up to `buf.len()` bytes.
            let n = unsafe {
                libc::readlinkat(
                    link_fd.as_raw_fd(),
                    c"".as_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                )
            };
            if n <= 0 || (n as usize) >= buf.len() {
                return None;
            }
            buf.truncate(n as usize);
            Some(PathBuf::from(OsString::from_vec(buf)))
        }

        let root_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(root)
            .ok()?;
        let root_meta = root_file.metadata().ok()?;
        if !dir_mode_ancestor(&root_meta, expected_root_uid) {
            return None;
        }

        let initial_steps = parse_relative_steps(relative)?;
        if initial_steps.is_empty() {
            return None;
        }

        let mut pending: VecDeque<PathStep> = VecDeque::from(initial_steps);
        let mut rel_parts: Vec<OsString> = Vec::new();
        let mut dirs: Vec<(File, Metadata)> = vec![(root_file, root_meta)];
        let mut hops: usize = 0;

        while let Some(step) = pending.pop_front() {
            match step {
                PathStep::Parent => {
                    if rel_parts.is_empty() {
                        return None;
                    }
                    rel_parts.pop();
                    dirs.pop();
                }
                PathStep::Normal(part) => {
                    let c_name = CString::new(part.as_bytes()).ok()?;
                    let entry_fd = {
                        let (parent_fd, _) = dirs.last()?;
                        open_at_no_follow(parent_fd, &c_name, libc::O_PATH | libc::O_NOFOLLOW)?
                    };
                    let meta = entry_fd.metadata().ok()?;
                    let parent_meta = &dirs.last()?.1;
                    let ft = meta.file_type();

                    if ft.is_symlink() {
                        if !dir_mode_strict(parent_meta, expected_root_uid) {
                            return None;
                        }
                        if meta.uid() != expected_root_uid {
                            return None;
                        }
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return None;
                        }
                        let target = read_link_at_fd(&entry_fd)?;
                        if target.as_os_str().is_empty() {
                            return None;
                        }
                        let target_steps = if target.is_absolute() {
                            let stripped = target.strip_prefix(root).ok()?;
                            rel_parts.clear();
                            dirs.truncate(1);
                            parse_relative_steps(stripped)?
                        } else {
                            parse_relative_steps(&target)?
                        };
                        if pending.len().saturating_add(target_steps.len()) > MAX_PENDING_STEPS {
                            return None;
                        }
                        for target_step in target_steps.into_iter().rev() {
                            pending.push_front(target_step);
                        }
                    } else if ft.is_dir() {
                        if pending.is_empty() {
                            return None;
                        }
                        if !dir_mode_ancestor(&meta, expected_root_uid) {
                            return None;
                        }
                        rel_parts.push(part);
                        dirs.push((entry_fd, meta));
                    } else if ft.is_file() {
                        if !pending.is_empty() {
                            return None;
                        }
                        if !dir_mode_strict(parent_meta, expected_root_uid) {
                            return None;
                        }
                        let mode = meta.mode();
                        if meta.uid() != expected_root_uid
                            || (mode & 0o022) != 0
                            || (mode & 0o111) == 0
                        {
                            return None;
                        }
                        let mut out = root.to_path_buf();
                        for p in &rel_parts {
                            out.push(p);
                        }
                        out.push(&part);
                        return Some(out);
                    } else {
                        return None;
                    }
                }
            }
        }

        None
    }

    /// Resolve a trusted executable for privileged (`sudo`) invocation:
    /// validates `current_exe` itself through `resolve_trusted_executable_in`
    /// before falling back to verified fixed system candidates, returning a
    /// canonical symlink-free path or `None` (fail-closed).
    pub(super) fn resolve_privileged_self_exe_from(
        current_exe: Option<std::path::PathBuf>,
        root: &std::path::Path,
        candidates: &[&str],
        expected_root_uid: u32,
    ) -> Option<String> {
        if let Some(current) = current_exe {
            let not_deleted = current.to_str().is_some_and(|s| !s.ends_with(" (deleted)"));
            if not_deleted {
                if let Ok(rel) = current.strip_prefix(root) {
                    if let Some(canonical) =
                        Self::resolve_trusted_executable_in(root, rel, expected_root_uid)
                    {
                        if let Some(path_str) = canonical.to_str() {
                            return Some(path_str.to_string());
                        }
                    }
                }
            }
        }
        for candidate in candidates {
            let Ok(rel) = std::path::Path::new(candidate).strip_prefix("/") else {
                continue;
            };
            if let Some(canonical) =
                Self::resolve_trusted_executable_in(root, rel, expected_root_uid)
            {
                if let Some(path_str) = canonical.to_str() {
                    return Some(path_str.to_string());
                }
            }
        }
        None
    }

    /// Resolve an executable for unprivileged same-UID child invocations:
    /// prefers an existing non-deleted `current_exe` (preserving developer
    /// builds under `target/`), falling back to verified fixed system prefixes.
    pub(super) fn self_exe_from(
        current_exe: Option<std::path::PathBuf>,
        root: &std::path::Path,
        candidates: &[&str],
        expected_root_uid: u32,
    ) -> Option<String> {
        if let Some(current) = current_exe
            .filter(|p| p.exists())
            .and_then(|p| p.to_str().map(String::from))
            .filter(|s| !s.ends_with(" (deleted)"))
        {
            return Some(current);
        }
        for candidate in candidates {
            let Ok(rel) = std::path::Path::new(candidate).strip_prefix("/") else {
                continue;
            };
            if let Some(canonical) =
                Self::resolve_trusted_executable_in(root, rel, expected_root_uid)
            {
                if let Some(path_str) = canonical.to_str() {
                    return Some(path_str.to_string());
                }
            }
        }
        None
    }

    fn resolve_privileged_self_exe() -> std::io::Result<String> {
        Self::resolve_privileged_self_exe_from(
            std::env::current_exe().ok(),
            std::path::Path::new("/"),
            &Self::SELF_EXE_FALLBACK_CANDIDATES,
            0,
        )
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "trusted root-owned irlume executable not found",
            )
        })
    }

    /// Absolute path to the running binary for unprivileged same-UID child
    /// invocations (preferring `/proc/self/exe` and falling back to verified
    /// fixed system prefixes, never bare `"irlume"` through `PATH`).
    pub(super) fn self_exe() -> String {
        Self::self_exe_from(
            std::env::current_exe().ok(),
            std::path::Path::new("/"),
            &Self::SELF_EXE_FALLBACK_CANDIDATES,
            0,
        )
        .unwrap_or_else(|| "/usr/bin/irlume".to_string())
    }

    fn resolve_system_command(
        command: irlume_common::platform::SystemCommand,
        fallback: &'static str,
        allow_missing_default: bool,
    ) -> std::io::Result<String> {
        if let Some(path) = command.path() {
            return Ok(path.to_string_lossy().into_owned());
        }
        if allow_missing_default {
            return Ok(fallback.to_string());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("trusted {} executable not found", command.basename()),
        ))
    }

    fn resolve_privileged_program(
        program: &str,
        allow_missing_default: bool,
    ) -> std::io::Result<String> {
        use irlume_common::platform::SystemCommand;
        match program {
            "irlume" => {
                if allow_missing_default {
                    Ok(Self::self_exe())
                } else {
                    Self::resolve_privileged_self_exe()
                }
            }
            "systemctl" => Self::resolve_system_command(
                SystemCommand::Systemctl,
                "/usr/bin/systemctl",
                allow_missing_default,
            ),
            "systemd-pcrlock" => Self::resolve_system_command(
                SystemCommand::SystemdPcrlock,
                "/usr/lib/systemd/systemd-pcrlock",
                allow_missing_default,
            ),
            "pkill" => Self::resolve_system_command(
                SystemCommand::Pkill,
                "/usr/bin/pkill",
                allow_missing_default,
            ),
            other if std::path::Path::new(other).is_absolute() => Ok(other.to_string()),
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing untrusted privileged command '{other}'"),
            )),
        }
    }

    /// The command a privileged step runs: fixed-path `<sudo> <args>` normally,
    /// or `<args>` directly when the TUI is ALREADY root.
    ///
    /// A second `sudo` from a root process resets `SUDO_USER` to `root`, because
    /// root is then the invoking user. Every per-user command resolves its target
    /// from `SUDO_USER` (see `user_arg`), so nested privilege elevation silently
    /// retargets every per-user step (enrol, keyring).
    ///
    /// Running the command directly when root keeps the OUTER sudo's
    /// `SUDO_USER`, which names the person who started the TUI.
    #[cfg(test)]
    pub(super) fn privileged_cmd(
        args: &[&str],
        already_root: bool,
    ) -> std::io::Result<std::process::Command> {
        Self::build_privileged_cmd(args, already_root, true)
    }

    fn build_privileged_cmd(
        args: &[&str],
        already_root: bool,
        allow_missing_default: bool,
    ) -> std::io::Result<std::process::Command> {
        let Some(&program) = args.first() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty privileged command",
            ));
        };
        let resolved_program = Self::resolve_privileged_program(program, allow_missing_default)?;
        if already_root {
            let mut cmd = std::process::Command::new(resolved_program);
            cmd.args(&args[1..]);
            Ok(cmd)
        } else {
            let sudo = Self::resolve_system_command(
                irlume_common::platform::SystemCommand::Sudo,
                "/usr/bin/sudo",
                allow_missing_default,
            )?;
            let mut cmd = std::process::Command::new(sudo);
            cmd.arg(resolved_program);
            cmd.args(&args[1..]);
            Ok(cmd)
        }
    }

    fn after_sudo_child_exited(&mut self) {
        // A child can change app policy before failing. Refresh after any
        // exit, since the exit status alone says nothing about rollback.
        self.preferences = None;
        self.preferences_observed_at = None;
        self.light_load = None; // discard observations begun before the mutation
        self.freshness.cycle_mut(Worker::Light).abort();
        self.settings_load = None;
        self.freshness.cycle_mut(Worker::Settings).abort();
        self.refresh_heavy();
    }

    /// Run a privileged command and report its exit outcome. Failure does not
    /// prove rollback: a command can change state before exiting unsuccessfully.
    /// Suspend-return refreshes diagnostics; refresh the app cache here too.
    pub(super) fn sudo_step(&mut self, what: &str, args: &[&str]) {
        let _ = self.sudo_step_ok(what, args);
    }

    pub(super) fn sudo_step_ok(&mut self, what: &str, args: &[&str]) -> bool {
        // SAFETY: geteuid() reads the caller's own credentials and cannot fail.
        let already_root = unsafe { libc::geteuid() } == 0;
        self.sudo_step_as_ok(what, args, already_root)
    }

    #[cfg(test)]
    pub(super) fn sudo_step_as(&mut self, what: &str, args: &[&str], already_root: bool) {
        let _ = self.sudo_step_as_ok(what, args, already_root);
    }

    fn sudo_step_as_ok(&mut self, what: &str, args: &[&str], already_root: bool) -> bool {
        let status = self.run_sudo_command(what, args, already_root);
        if status.is_ok() {
            self.after_sudo_child_exited();
        }
        match status {
            Ok(st) if st.success() => {
                self.log('✓', format!("{what}: done"));
                true
            }
            Ok(st) => {
                // Without confirmed success, do not automatically continue a
                // parked enrollment, even if the daemon may have started.
                self.resume_enroll = None;
                self.set_error(format!(
                    "{what}: command did not complete ({st}); some changes may already be applied; \
                     review its output and current status before retrying"
                ));
                false
            }
            Err(e) => {
                self.resume_enroll = None;
                self.set_error(format!("{what}: could not start command: {e}"));
                false
            }
        }
    }

    pub(super) fn run_sudo_command(
        &self,
        what: &str,
        args: &[&str],
        already_root: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        #[cfg(test)]
        let mock_active = self.mock_sudo_status.is_some();
        #[cfg(not(test))]
        let mock_active = false;

        // Invoke OUR OWN binary or a fixed-prefix SystemCommand as root, never
        // resolving privileged commands through PATH.
        use std::os::unix::process::CommandExt;
        let mut cmd = Self::build_privileged_cmd(args, already_root, mock_active)?;
        let display_args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        if already_root {
            eprintln!(
                "\n{what}; running: {}{}{}…",
                cmd.get_program().to_string_lossy(),
                if display_args.is_empty() { "" } else { " " },
                display_args.join(" ")
            );
        } else {
            eprintln!("\n{what}; running: sudo {}…", display_args.join(" "));
        }
        // In the cooked terminal, Ctrl-C goes to the whole foreground group:
        // a user aborting the CHILD (a sudo prompt, the models license flow)
        // must not also kill the TUI. Ignore SIGINT here while the child runs;
        // the child gets the default disposition back pre-exec so Ctrl-C still
        // cancels IT. (Found live: Ctrl-C in the license prompt took the whole
        // TUI down.)
        #[cfg(test)]
        if let Some(mock) = &self.mock_sudo_status {
            return mock(&cmd);
        }
        // SAFETY: signal() is async-signal-safe; this runs in the forked child
        // just before exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                Ok(())
            });
        }
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        let old_int = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        let status = cmd.status();
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::signal(libc::SIGINT, old_int)
        };
        status
    }

    pub(super) fn refresh_after_suspend(&mut self, backend_switch: bool) {
        if let Some(label) = self.suspended_repair_label.take() {
            self.arm_repair_recheck(label);
        } else if let Some(recheck) = self.repair_recheck.as_mut() {
            recheck.light_completions = self.freshness.cycle(Worker::Light).current_completions();
            recheck.machine_completions =
                self.freshness.cycle(Worker::Machine).current_completions();
            recheck.profiles_completions =
                self.freshness.cycle(Worker::Profiles).current_completions();
        }
        if self.screen == SC_SETTINGS {
            // Nothing polled while the terminal was handed over, so the tier
            // drawn, or a read still running, can be minutes old: supersede
            // it and read again, as entering the page does.
            let now = self.now();
            self.backend.tier_load = None;
            self.backend.refresh_tier(now, true);
        }
        if backend_switch {
            // The command may have left the daemon stopped. Supersede any
            // pre-switch live observation without spawning a new socket poll.
            self.invalidate_live_observation();
            let now = self.now();
            let had_load = self.backend.load.is_some();
            self.backend.refresh(now, true);
            if had_load {
                // If the old worker has already finished, replace it now;
                // otherwise the normal poll replaces it when it finishes.
                self.backend.poll(now);
            }
        } else {
            self.refresh();
        }
    }

    /// Run an interactive sub-flow outside the alt-screen via the CLI handlers
    /// (no-echo passphrase / fprintd prompts), then wait for the user to return.
    /// The arms that call a CLI handler returning `ExitCode` drop it
    /// (`let _ =`): the handler prints its result, failures included, above
    /// the Enter prompt below, and the TUI refreshes on return.
    pub(super) fn run_suspended(&mut self, s: Suspend) {
        let toast_seq = self.toast_seq;
        self.run_suspended_action(s);
        if self.quit {
            eprint!("\nPress Enter to exit… ");
        } else {
            eprint!("\nPress Enter to return to the TUI… ");
        }
        let _ = std::io::Write::flush(&mut std::io::stderr());
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        // Start the toast auto-expiry timer after returning to the alt-screen.
        if self.toast_seq != toast_seq {
            let now = self.now();
            if let Some(last) = self.toasts.back_mut() {
                last.created_at = now;
            }
        }
    }

    pub(super) fn run_suspended_action(&mut self, s: Suspend) {
        let log_seq = self.log_seq;
        let toast_seq = self.toast_seq;
        self.run_suspended_action_inner(s);
        self.surface_hidden_activity_feedback(log_seq, toast_seq);
    }

    fn run_suspended_action_inner(&mut self, s: Suspend) {
        // A stop can fail while a confirmation dialog is open.
        if self.capture_blocked()
            && (matches!(
                s,
                Suspend::CameraTune
                    | Suspend::IrSetup
                    | Suspend::SelfTestLiveness
                    | Suspend::EnrollAddCamera { .. }
            ) || matches!(&s, Suspend::MoreAction(action) if action.uses_camera()))
        {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        let none: [String; 0] = [];
        // The account this TUI is managing, for the steps that act on ONE user.
        // `irlume tui --user bob` shows bob everywhere and sends bob in every
        // daemon request, but a step that shells out re-resolves its own subject
        // from SUDO_USER/$USER, which names whoever launched the TUI: an admin
        // managing bob could otherwise change their own enrolled fingerprints.
        // Built here so every per-user arm passes the same target.
        let for_user: [String; 2] = ["--user".to_string(), self.user.clone()];
        // A local copy for the shell-out slices: `sudo_step` takes `&mut self`,
        // so they cannot hold a borrow of `self.user` across the call.
        let target = self.user.clone();
        match s {
            Suspend::TraceRecord => self.sudo_step(
                "record a 60-second diagnostic trace",
                &["irlume", "trace", "record", "--duration", "60s"],
            ),
            Suspend::MoreAction(invocation) => {
                let args = invocation.args(&self.user);
                if invocation
                    .action
                    .args
                    .starts_with(&["auth", "test", "--events=jsonl"])
                {
                    println!("Look at the camera for the authentication test.");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                    match run_streaming_auth_test(Self::self_exe(), &args) {
                        Ok(outcome) if outcome.granted => self.log('✓', outcome.message),
                        Ok(outcome) => self.set_error(outcome.message),
                        Err(message) => self.set_error(message),
                    }
                } else if invocation.action.root {
                    let mut command = vec!["irlume"];
                    command.extend(args.iter().map(String::as_str));
                    self.sudo_step(invocation.action.label, &command);
                } else {
                    // Exec our current build, with literal argument values. A
                    // child gets normal Ctrl-C behavior while the TUI survives.
                    let result = std::process::Command::new(Self::self_exe())
                        .args(&args)
                        .status();
                    match result {
                        Ok(status) if status.success() => self.log(
                            '✓',
                            format!(
                                "{}: command completed; see the result above",
                                invocation.action.label
                            ),
                        ),
                        Ok(status) => self.set_error(format!(
                            "{}: command failed or was cancelled ({status}); review its output",
                            invocation.action.label
                        )),
                        Err(error) => self.set_error(format!(
                            "{}: could not start: {error}",
                            invocation.action.label
                        )),
                    }
                }
                if matches!(
                    invocation.action.args.first().copied(),
                    Some("login" | "fingerprint")
                ) {
                    self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                }
            }
            Suspend::FingerprintAdd => {
                let _ = crate::fingerprint::run(Some("add"), &for_user);
            }
            Suspend::LoginStatus => {
                let _ = crate::pamwire::run(Some("status"), &none);
            }
            // Wire the login stack for the current method+tier (adds the keyring
            // line where the DM needs it). Idempotent; runs as root.
            Suspend::LoginEnable => {
                self.sudo_step(
                    "wire the login stack",
                    &["irlume", "login", "enable", "--apply"],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                self.refresh_pam_plan();
            }
            Suspend::SetCameras(rgb, ir, expected) => {
                let guard =
                    serde_json::to_string(&expected).expect("camera selection is serializable");
                self.sudo_step(
                    "switch the same connected camera pair",
                    &[
                        "irlume",
                        "set-cameras",
                        &rgb,
                        &ir,
                        "--expected-camera",
                        &guard,
                    ],
                );
            }
            Suspend::IrSetup => self.sudo_step("enable the IR emitter", &["irlume", "ir-setup"]),
            Suspend::CameraTune => self.sudo_step(
                "measure simultaneous RGB+IR capture",
                &["irlume", "camera-tune"],
            ),
            Suspend::BitwardenSetup => self.sudo_step(
                "install Bitwarden's polkit action",
                &["irlume", "bitwarden", "setup", "--apply"],
            ),
            Suspend::LoginEnableSudo => {
                self.sudo_step(
                    "wire face-sudo (opt-in)",
                    &["irlume", "login", "enable", "--with-sudo", "--apply"],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                self.refresh_pam_plan();
            }
            Suspend::LoginEnablePolkit => {
                self.sudo_step(
                    "wire app prompts / polkit (opt-in)",
                    &["irlume", "login", "enable", "--with-polkit", "--apply"],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                self.refresh_pam_plan();
            }
            Suspend::LoginDisable => {
                self.sudo_step(
                    "un-wire face auth from PAM",
                    &["irlume", "login", "disable", "--apply"],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                self.refresh_pam_plan();
            }
            Suspend::LoginReconcile => {
                self.sudo_step(
                    "re-apply the login wiring",
                    &["irlume", "login", "reconcile"],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                self.refresh_pam_plan();
            }
            Suspend::LogsDebug(on) => self.sudo_step(
                if on {
                    "turn daemon debug logging ON"
                } else {
                    "turn daemon debug logging OFF"
                },
                &["irlume", "logs", "debug", if on { "on" } else { "off" }],
            ),
            Suspend::FingerprintVerify => {
                let _ = crate::fingerprint::run(Some("verify"), &for_user);
            }
            Suspend::FingerprintEnable => {
                self.sudo_step(
                    "enable fingerprint login",
                    &["irlume", "fingerprint", "enable", "--user", &target],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
            }
            Suspend::FingerprintDisable => {
                self.sudo_step(
                    "disable fingerprint for login",
                    &["irlume", "fingerprint", "disable", "--user", &target],
                );
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
            }
            Suspend::FingerprintReset => self.sudo_step(
                "delete ALL enrolled fingerprints",
                &["irlume", "fingerprint", "reset", "--user", &target],
            ),
            Suspend::Update => {
                let _ = crate::commands::update(&none);
            }
            Suspend::Diag => {
                let _ = crate::commands::diag(&["--user".to_string(), self.user.clone()]);
            }
            Suspend::DoctorAsRoot => self.sudo_step(
                "run the full diagnostics as administrator",
                &["irlume", "doctor", "--user", &target],
            ),
            Suspend::PcrlockMakePolicy => self.sudo_step(
                "refresh the pcrlock policy (re-predict the boot measurements)",
                &["systemd-pcrlock", "make-policy"],
            ),
            Suspend::FaceSensorPolicy(ir_only) => self.sudo_step(
                if ir_only {
                    "enable experimental IR-only"
                } else {
                    "restore dual-camera authentication"
                },
                if ir_only {
                    &["irlume", "auth", "sensor", "ir-only", "--yes"]
                } else {
                    &["irlume", "auth", "sensor", "dual"]
                },
            ),
            Suspend::BackendSwitch(target) => {
                let status = self.run_sudo_command(
                    "change the machine-wide inference backend",
                    &actions::backend_set_args(target),
                    crate::is_root(),
                );
                match status {
                    Ok(status) if status.success() => {
                        self.log('✓', "Backend command finished; checking current status.");
                    }
                    Ok(status) => self.set_error(format!(
                        "Backend command did not complete ({status}). The selection may have changed. Review its output and current status before retrying. If approval failed, ask an administrator to use the matching CLI."
                    )),
                    Err(error) => self.set_error(format!(
                        "Could not start the backend command: {error}. {}",
                        BackendPreferences::ADMIN_HELP
                    )),
                }
            }
            Suspend::PrivilegedConsent(required) => self.sudo_step(
                if required {
                    "require confirmation for privileged face authentication"
                } else {
                    "enable hands-free privileged face authentication"
                },
                if required {
                    &["irlume", "auth", "consent", "required"]
                } else {
                    &["irlume", "auth", "consent", "hands-free", "--yes"]
                },
            ),
            Suspend::Biopolicy(on) => self.sudo_step(
                if on {
                    "enable the biopolicy gate"
                } else {
                    "disable the biopolicy gate"
                },
                &["irlume", "biopolicy", if on { "on" } else { "off" }],
            ),
            Suspend::SelfTestLiveness => self.sudo_step(
                "run the IR liveness self-test",
                &["irlume", "selftest", "liveness"],
            ),
            Suspend::ConfigSet {
                key,
                value,
                needs_yes,
            } => {
                let mut args = vec!["irlume", "config", "set", key.as_str(), value.as_str()];
                if needs_yes {
                    args.push("--yes");
                }
                let what = format!("save {}={value}", key.as_str());
                if self.sudo_step_ok(&what, &args)
                    && matches!(
                        key.def().apply_mode,
                        irlume_common::settings::SettingApplyMode::RestartRequired
                            | irlume_common::settings::SettingApplyMode::RestartRecommended
                    )
                {
                    self.restart_needed = true;
                }
            }
            Suspend::ConfigReset { target, needs_yes } => {
                let (what, restart_affected) = match target {
                    ConfigResetTarget::Key(key) => (
                        format!("reset {} to default", key.as_str()),
                        matches!(
                            key.def().apply_mode,
                            irlume_common::settings::SettingApplyMode::RestartRequired
                                | irlume_common::settings::SettingApplyMode::RestartRecommended
                        ),
                    ),
                    ConfigResetTarget::Section(section) => (
                        format!("reset {} settings to defaults", section.as_str()),
                        irlume_common::settings::ALL_SETTINGS.iter().any(|def| {
                            def.section() == section
                                && matches!(
                                    def.apply_mode,
                                    irlume_common::settings::SettingApplyMode::RestartRequired
                                        | irlume_common::settings::SettingApplyMode::RestartRecommended
                                )
                        }),
                    ),
                    ConfigResetTarget::All => (
                        "reset all settings to defaults".to_string(),
                        irlume_common::settings::ALL_SETTINGS.iter().any(|def| {
                            matches!(
                                def.apply_mode,
                                irlume_common::settings::SettingApplyMode::RestartRequired
                                    | irlume_common::settings::SettingApplyMode::RestartRecommended
                            )
                        }),
                    ),
                };
                let mut args: Vec<&str> = vec!["irlume", "config", "reset"];
                match target {
                    ConfigResetTarget::Key(key) => args.push(key.as_str()),
                    ConfigResetTarget::Section(section) => {
                        args.push("--section");
                        args.push(section.as_str());
                    }
                    ConfigResetTarget::All => {
                        args.push("--all");
                    }
                }
                if needs_yes {
                    args.push("--yes");
                }
                if self.sudo_step_ok(&what, &args) && restart_affected {
                    self.restart_needed = true;
                }
            }
            Suspend::Logs => self.sudo_step("show the face-auth journal", &["irlume", "logs"]),
            // The TUI already double-confirmed, so pass --yes; the CLI still
            // does the teardown (un-wire PAM, stop daemon, wipe data) as root
            // and prints the package-removal command.
            Suspend::Uninstall => {
                if self.sudo_step_ok("uninstall irlume", &["irlume", "uninstall", "--yes"]) {
                    self.quit = true; // irlume was removed; leave the TUI after confirmed success
                }
                // On failure, `sudo_step_ok` already refreshed post-sudo state and raised
                // the error modal, and `refresh_after_suspend` refreshes on return to the TUI.
            }
            // enable + restart: `enable` makes the unit survive reboots (fresh
            // installs ship disabled under distro preset policy) and `restart`
            // also revives an enabled-but-wedged daemon; either alone misses a case.
            // Run both directly via SystemCommand (no `sh -c`) and propagate
            // both exit statuses so an enable failure is never masked by restart.
            Suspend::RestartDaemon => {
                let already_root = crate::is_root();
                let enable_res = self.run_sudo_command(
                    "enable irlumed",
                    &["systemctl", "enable", "irlumed"],
                    already_root,
                );
                let enable_st = match enable_res {
                    Ok(st) => st,
                    Err(e) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "enable + start irlumed: could not start systemctl enable irlumed: {e}"
                        ));
                        return;
                    }
                };
                let restart_res = self.run_sudo_command(
                    "restart irlumed",
                    &["systemctl", "restart", "irlumed"],
                    already_root,
                );
                self.after_sudo_child_exited();
                match (enable_st.success(), restart_res) {
                    (true, Ok(rs)) if rs.success() => {
                        self.log('✓', "enable + start irlumed: done");
                        self.restart_needed = false;
                        self.daemon_up = false;
                        self.daemon_reach = crate::commands::DaemonReach::Starting;
                        self.invalidate_live_observation();
                    }
                    (false, Ok(rs)) if rs.success() => {
                        // The daemon restarted, so refresh reconnection state,
                        // but report the partial failure and do not claim
                        // enable-and-start succeeded or auto-resume enrollment.
                        self.restart_needed = false;
                        self.daemon_up = false;
                        self.daemon_reach = crate::commands::DaemonReach::Starting;
                        self.invalidate_live_observation();
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "enable + start irlumed: systemctl restart irlumed succeeded, but systemctl enable irlumed did not complete ({enable_st}); irlumed may not start after reboot; review its output and current status before retrying"
                        ));
                    }
                    (true, Ok(rs)) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "enable + start irlumed: systemctl enable irlumed succeeded, but systemctl restart irlumed did not complete ({rs}); review its output and current status before retrying"
                        ));
                    }
                    (true, Err(e)) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "enable + start irlumed: systemctl enable irlumed succeeded, but could not start systemctl restart irlumed: {e}"
                        ));
                    }
                    (false, Ok(rs)) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "enable + start irlumed: systemctl enable irlumed did not complete ({enable_st}) and systemctl restart irlumed did not complete ({rs}); review its output and current status before retrying"
                        ));
                    }
                    (false, Err(e)) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "enable + start irlumed: systemctl enable irlumed did not complete ({enable_st}) and could not start systemctl restart irlumed: {e}"
                        ));
                    }
                }
            }
            Suspend::RestartDaemonOnly => {
                if self.sudo_step_ok("restart irlumed", &["systemctl", "restart", "irlumed"]) {
                    self.restart_needed = false;
                    self.daemon_up = false;
                    self.daemon_reach = crate::commands::DaemonReach::Starting;
                    self.invalidate_live_observation();
                }
            }
            Suspend::EnrollAddCamera { choice, profile } => {
                let args = match enroll_add_camera_args(&self.user, &choice, profile.as_deref()) {
                    Ok(args) => args,
                    Err(err) => {
                        self.set_error(err);
                        return;
                    }
                };
                match std::process::Command::new(Self::self_exe())
                    .args(&args)
                    .status()
                {
                    Ok(status) if status.success() => {
                        self.log('✓', "secondary camera pair enrolled; refreshing status");
                    }
                    Ok(status) => self.set_error(format!(
                        "secondary camera enrollment did not complete ({status}); review its output"
                    )),
                    Err(error) => self.set_error(format!(
                        "could not start secondary camera enrollment: {error}"
                    )),
                }
            }
            // Restarting may clear a claim error, but also interrupts active
            // fingerprint sessions. The confirmation explains that effect.
            // Run systemctl directly, then pkill as fallback, with no `sh -c`.
            Suspend::RestartFprintd => {
                let already_root = crate::is_root();
                let what = "restart fprintd (interrupt fingerprint sessions)";
                let restart_res =
                    self.run_sudo_command(what, &["systemctl", "restart", "fprintd"], already_root);
                if matches!(restart_res, Ok(st) if st.success()) {
                    self.after_sudo_child_exited();
                    self.log('✓', format!("{what}: done"));
                    return;
                }
                let pkill_res = self.run_sudo_command(what, &["pkill", "fprintd"], already_root);
                if restart_res.is_ok() || pkill_res.is_ok() {
                    self.after_sudo_child_exited();
                }
                match pkill_res {
                    Ok(st) if st.success() => {
                        self.log('✓', format!("{what}: done"));
                    }
                    Ok(st) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "{what}: systemctl restart fprintd failed and pkill fprintd did not complete ({st}); review its output and current status before retrying"
                        ));
                    }
                    Err(e) => {
                        self.resume_enroll = None;
                        self.set_error(format!(
                            "{what}: could not restart fprintd or start pkill fprintd: {e}"
                        ));
                    }
                }
            }
            // `selinux load` does the whole job: semodule -i, try-restart, and
            // the restorecon that actually settles the label. The old command
            // here appended its own `systemctl restart irlumed`, which under
            // socket activation relabels nothing (systemd owns the socket file
            // and a service restart never recreates it), so the step reported
            // done while the row stayed red.
            Suspend::SelinuxLoad => {
                // sudo_step resolves the leading "irlume" to the running
                // binary, so the rpm-path .pp lookup this build ships is the
                // one that runs, not an older PATH `irlume`.
                self.sudo_step(
                    "load the SELinux module + relabel the socket",
                    &["irlume", "selinux", "load"],
                );
            }
        }
    }

    /// Serves pending handoff connections from the single-instance guard's
    /// listener. One message per connection, navigate-only vocabulary,
    /// same-uid peers only. Also applies any previously deferred handoff
    /// destination once foreground sheets, prompts, or confirmations close.
    pub(super) fn drain_handoff(&mut self) {
        if let Some(listener) = self.handoff_listener.take() {
            // Lazy so every install site (run, tests) needs no ordering
            // agreement; repeated calls are cheap no-ops.
            let _ = listener.set_nonblocking(true);
            loop {
                let Ok((stream, _)) = listener.accept() else {
                    break; // EWOULDBLOCK: nothing pending
                };
                self.serve_handoff(stream);
            }
            self.handoff_listener = Some(listener);
        }
        self.apply_pending_handoff();
    }

    fn apply_handoff_screen(&mut self, screen: usize) {
        self.pending_handoff = None;
        if Self::is_advanced_only_screen(screen) && !self.advanced {
            self.enable_session_advanced();
        }
        if !self.visible.contains(&screen) {
            let label = launch::page_name(screen).unwrap_or("?");
            let reason = self.hidden_section_reason(screen);
            self.log(
                '·',
                format!("another irlume launch requested {label}, but {reason}"),
            );
            return;
        }
        self.show_help = false;
        self.show_live = false;
        self.more_actions = None;
        self.sections = None;
        self.activity_history_open = false;
        self.enter_screen(screen);
        self.log(
            '·',
            format!(
                "another irlume launch switched to {}",
                launch::page_name(screen).unwrap_or("?")
            ),
        );
    }

    /// Apply a deferred second-instance handoff navigation once no foreground
    /// camera sheet, operation, enrollment, prompt, or confirmation owns the UI.
    pub(super) fn apply_pending_handoff(&mut self) {
        if self.handoff_navigation_deferred() {
            return;
        }
        if let Some(screen) = self.pending_handoff.take() {
            self.apply_handoff_screen(screen);
        }
    }

    /// One accepted handoff connection: check the peer's credentials, read
    /// one bounded message, navigate if it parses (or defer if a foreground
    /// camera sheet, prompt, or confirmation currently owns the UI). Never
    /// errors: a bad or unreadable peer is dropped, the TUI keeps running.
    pub(super) fn serve_handoff(&mut self, mut stream: std::os::unix::net::UnixStream) {
        use std::io::Read;
        if !launch::stream_peer_is_self(&stream) {
            return;
        }
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(150)));
        let mut buf = [0u8; 128];
        let mut len = 0usize;
        loop {
            match stream.read(&mut buf[len..]) {
                Ok(0) => break,
                Ok(n) => {
                    len += n;
                    if len == buf.len() || buf[..len].contains(&b'\n') {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let Ok(message) = std::str::from_utf8(&buf[..len]) else {
            return;
        };
        match launch::parse_handoff(message) {
            Some(launch::Navigation::Goto(screen)) => {
                if self.handoff_navigation_deferred() {
                    self.pending_handoff = Some(screen);
                    self.log(
                        '·',
                        format!(
                            "another irlume launch requested {}; waiting for current sheet or dialog to finish",
                            launch::page_name(screen).unwrap_or("?")
                        ),
                    );
                } else {
                    self.pending_handoff = None;
                    self.apply_handoff_screen(screen);
                }
            }
            Some(launch::Navigation::Focus) | None => {}
        }
    }
}

/// Describe the requested effect without formatting request fields. Activity
/// records intent here; only the later response can establish an outcome.
pub(super) fn request_effect(request: &Request) -> &'static str {
    match request {
        Request::BackendProfileMutation { mutation, .. } => request_effect(&mutation.clone().into_legacy_operation()),
        Request::IdentifyFor { .. } => {
            "Tests RGB recognition against this account's enrolled faces only, even with IR-only login. To check your login sensor policy, choose F2: Test authentication for this account."
        }
        Request::SetupIrEmitter { dry_run: true } => {
            "Inspects the IR emitter controls without applying their configuration."
        }
        Request::SetupIrEmitter { dry_run: false } => {
            "Requests configuration of the camera's IR emitter controls."
        }
        Request::DeleteProfile { .. } => {
            "Requests deletion of the selected face profile and its saved scans."
        }
        Request::DeleteScan { .. } => "Requests deletion of the selected saved face scan.",
        Request::RemoveCameraGroup { .. } => {
            "Requests removal of the selected added camera with its scans and calibration; the primary camera is unchanged."
        }
        Request::RefreshScan { .. } => {
            "Captures fresh scans on the primary profile (appending while under 30 scans, or replacing the oldest eligible scans while keeping the protected baseline)."
        }
        Request::AddCameraGroup { .. } | Request::AddCameraGroupOn { .. } => {
            "Enrolls the chosen secondary camera pair for this account."
        }
        Request::RenameProfile { .. } | Request::RenameScan { .. } => {
            "Requests a new name for the selected saved profile or scan; no new capture."
        }
        Request::ForgetPassword { .. } => {
            "Requests removal of the sealed wallet secret; wallet unlock will need its password."
        }
        Request::RecoverySetup { .. } => {
            "Creates a passphrase-protected recovery backup for this account's template key."
        }
        Request::RecoveryRestore { .. } => {
            "Restores the template key from its recovery backup and seals it to the current TPM state."
        }
        Request::RecoveryForget { .. } => {
            "Requests removal of the recovery backup while keeping the current template key."
        }
        _ => "Requests an operation from the daemon. Waiting for its result.",
    }
}

pub(super) fn unexpected_response() -> String {
    "unexpected daemon response; the operation's result was not confirmed. Refresh status before retrying.".into()
}

pub(super) fn map_ok(resp: Response) -> (bool, String) {
    match resp {
        Response::Ok(m) => (true, m),
        Response::Error(e) => (false, e),
        _ => (false, unexpected_response()),
    }
}

/// A recognition test's result in plain words (ADR-0030 §2): who matched,
/// or the outcome and why nothing matched, in the Overview's words and from
/// its one cause table. It never shows how the matcher measured: no score,
/// no threshold.
pub(super) fn map_identify(resp: Response) -> (bool, String) {
    use irlume_common::{AttemptResult, OutcomeCause};
    match resp {
        // The account is the one the page shows; the profile names who.
        Response::Identified {
            user: Some(_),
            profile,
            ..
        } => (
            true,
            match profile {
                Some(profile) => format!("recognized: {profile}"),
                None => "recognized".into(),
            },
        ),
        // As the daemon files the same reply in the attempt record: a face
        // verdict, or a cause this client cannot place, was a decision
        // against a face, and so were the probe throttle and a face method
        // that is not configured, which it decides before any camera. Any
        // other cause stopped the test first: it did not complete.
        Response::Identified {
            mut cause, reason, ..
        } => {
            // Older daemons sent this fixed error before the typed cause existed.
            if cause == Some(OutcomeCause::Other)
                && reason == "hardware: capture unavailable: a stream stop was not confirmed; kernel-facing resources are retained"
            {
                cause = Some(OutcomeCause::CaptureBlocked);
            }
            let decided = matches!(
                cause,
                Some(OutcomeCause::RetryThrottled | OutcomeCause::MethodNotAvailable)
            ) || !cause.is_some_and(OutcomeCause::is_operational);
            let outcome = attempts::outcome(if decided {
                AttemptResult::Refused
            } else {
                AttemptResult::Failed
            });
            (
                false,
                format!("{outcome}: {}", attempts::cause_phrase(cause)),
            )
        }
        // What a daemon without `IdentifyFor` answers any unknown request.
        Response::Error(e) if e == "bad request" => (
            false,
            "recognition test needs a newer irlumed; restart it after the upgrade".into(),
        ),
        // A daemon still loading its models answers in a login's words
        // ("use your password") and files the test as not completed
        // because it was still starting: the Overview's words for it.
        Response::Error(e) if e.starts_with("irlumed is still starting") => (
            false,
            format!(
                "{}: {}",
                attempts::outcome(AttemptResult::Failed),
                attempts::cause_phrase(Some(OutcomeCause::DaemonStarting))
            ),
        ),
        // Any other refusal (the camera busy, the account not allowed) ran
        // no test; the daemon's own words say why and when to retry.
        Response::Error(e) => (
            false,
            format!("{}: {e}", attempts::outcome(AttemptResult::Failed)),
        ),
        _ => (false, unexpected_response()),
    }
}

/// Removing an added camera (ADR-0024). The daemon names the group by the
/// id it was sent (`group`), which is never shown (ADR-0030 §1.10): its
/// acknowledgement and its "no such group" refusal (`protocol: no camera
/// group '<id>' is enrolled` on the wire) read in the TUI's words, and any
/// other refusal has the id replaced.
pub(super) fn map_camera_removed(resp: Response, group: &str) -> (bool, String) {
    match resp {
        Response::Ok(_) => (
            true,
            "added camera removed with its scans and calibration; the primary camera is unchanged"
                .into(),
        ),
        Response::Error(e) if e.contains("no camera group '") => (
            false,
            "that added camera is no longer enrolled; nothing was removed".into(),
        ),
        Response::Error(e) if group.is_empty() => (false, e),
        Response::Error(e) => (
            false,
            e.replace(&format!("'{group}'"), "this added camera")
                .replace(group, "this added camera"),
        ),
        _ => (false, unexpected_response()),
    }
}

/// Build the literal argument vector for `irlume enroll --add-camera` with
/// optional `--name <profile>` and exact `--camera-choice <json>` (`R2-PARITY-034`).
pub(in crate::tui) fn enroll_add_camera_args(
    user: &str,
    choice: &irlume_common::live_camera::EnrollmentCameraChoice,
    profile: Option<&str>,
) -> Result<Vec<String>, &'static str> {
    let json = serde_json::to_string(choice)
        .map_err(|_| "could not encode the selected camera pair for enrollment")?;
    let mut args = vec![
        "enroll".to_string(),
        "--add-camera".to_string(),
        "--user".to_string(),
        user.to_string(),
    ];
    if let Some(name) = profile.filter(|s| !s.is_empty()) {
        // Use `--name=<profile>` so option-shaped stored profile names (e.g. `--reset`)
        // are parsed unambiguously as the profile name rather than a CLI flag.
        args.push(format!("--name={name}"));
    }
    args.push("--camera-choice".to_string());
    args.push(json);
    Ok(args)
}

/// Map `Request::RefreshScan` responses (generational scan refresh on the
/// primary profile), reporting added/total without unconditionally claiming
/// scans were pruned when the profile had spare capacity (`R2-PARITY-018`).
pub(super) fn map_refresh_scan(resp: Response) -> (bool, String) {
    match resp {
        Response::Enrolled {
            profile,
            added,
            total,
            ambient_lit,
            ..
        } => {
            let mut msg = format!("refreshed {added} scan(s) for '{profile}' ({total} total)");
            if ambient_lit.unwrap_or(0) > 0 {
                msg.push_str(
                    "; room light reached the IR sensor, so dark-room unlock is unverified",
                );
            }
            (true, msg)
        }
        Response::Ok(m) => (true, m),
        Response::Error(e) if e == "bad request" => (
            false,
            "generational scan refresh needs a newer irlumed; restart it after the upgrade".into(),
        ),
        Response::Error(e) => (false, e),
        _ => (false, unexpected_response()),
    }
}

/// Confirm-flow ops (delete profile/scan, forget keyring/recovery). Delete and
/// recovery-forget ack with `Ok`; keyring-forget acks with `PasswordForgotten`.
pub(super) fn map_confirm(resp: Response) -> (bool, String) {
    match resp {
        Response::Ok(m) => (true, m),
        Response::PasswordForgotten => (
            true,
            "sealed keyring secret erased; keyring unlock disarmed".into(),
        ),
        Response::Error(e) => (false, e),
        _ => (false, unexpected_response()),
    }
}

/// The first prompt of a keyring arm. Off NixOS irlumed picks what is sealed,
/// and one kind, a GNOME keyring token, has no disarm in this release, so the
/// prompt says so before a password is typed, as `irlume keyring arm` and the
/// `irlume setup` question do. On NixOS only the login password is sealed.
pub(super) fn keyring_arm_prompt(nixos: bool) -> String {
    const PASSWORD: &str = "Login password to seal (••):";
    if nixos {
        PASSWORD.into()
    } else {
        format!(
            "A GNOME keyring token arm cannot be undone in this release: token disarm is \
             unavailable.\n\n{PASSWORD}"
        )
    }
}

/// Arm the TPM-sealed login password (a slow op worth keeping off the UI thread).
/// A keyring arm's result, with the sealed-storage guidance after a
/// successful one, as `keyring arm` prints it ([`crate::seal_storage_advice`]).
pub(super) fn with_seal_note(user: &str, (ok, msg): (bool, String)) -> (bool, String) {
    if !ok {
        return (ok, msg);
    }
    match crate::seal_storage_advice(user) {
        Some(advice) => {
            let label = if advice.warn { "Warning" } else { "Note" };
            (ok, format!("{msg}. {label}: {}", advice.text))
        }
        None => (ok, msg),
    }
}

pub(super) fn map_sealed(resp: Response) -> (bool, String) {
    match resp {
        Response::PasswordSealed => (true, "keyring armed".into()),
        Response::Error(e) => (false, format!("arm failed: {e}")),
        _ => (false, unexpected_response()),
    }
}

/// One transport miss against the framing guide, counted toward
/// [`GUIDE_MISS_LIMIT`]. Sends the stall (or the final give-up error) to the
/// UI. Returns what the caller must do next.
pub(super) fn guide_miss(
    misses: &mut u32,
    e: String,
    send: &impl Fn(WMsg) -> bool,
) -> GuideOutcome {
    *misses += 1;
    if *misses >= GUIDE_MISS_LIMIT {
        let _ = send(WMsg::Err(format!(
            "the camera guide never answered ({e}); this is not a \
             detection result. Check: journalctl -u irlumed -n 50"
        )));
        return GuideOutcome::Halt;
    }
    if !send(WMsg::Stall(e)) {
        return GuideOutcome::Halt;
    }
    GuideOutcome::Reframe
}

pub(super) enum GuideOutcome {
    /// Well-framed streak held through the countdown: fire the capture.
    Ready,
    /// Framing drifted or a sample was missed (under the limit): re-frame.
    /// The consecutive-miss counter lives with the SCAN, not this attempt,
    /// so countdown misses cannot reset it by re-entering (Codex round on
    /// #309: the re-entry reset made a flapping daemon loop forever).
    Reframe,
    /// Stop was requested, the UI hung up, or a fatal error was sent.
    Halt,
}

pub(super) fn framing_direction(
    report: &PositionReport,
    position: FramingPosition,
) -> Option<&'static str> {
    if !report.face
        || report.centered
        || report.guidance != "Center your face in the frame"
        || !position.in_bounds()
        || position.size != 1
    {
        return None;
    }
    match framing_viewfinder::horizontal_offset(position) {
        2.. => Some("Move slightly to your left"),
        ..=-2 => Some("Move slightly to your right"),
        _ => None,
    }
}

/// Framing streak + 3-2-1 countdown for one capture attempt, over an
/// injectable sampler so the miss/give-up state machine is testable without
/// a daemon socket.
pub(super) fn guide_until_capture(
    user: &str,
    stop: &AtomicBool,
    send: &impl Fn(WMsg) -> bool,
    sample: &mut impl FnMut(&Request) -> Result<Response, String>,
    misses: &mut u32,
) -> GuideOutcome {
    // Framing loop: wait for a well-framed streak. Samples use a bounded
    // budget: a guide that does not answer is a transport fact, not a
    // framing fact, and must never leave the last cue on screen reading as
    // a current biometric verdict (#309). A missed sample shows a visible
    // "not answering" state; GUIDE_MISS_LIMIT consecutive misses (across
    // framing AND countdown) end the enrollment saying so plainly.
    let mut streak = 0u32;
    let mut seen_viewfinder = false;
    loop {
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        let result = sample(&Request::PositionSample {
            user: Some(user.to_owned()),
        });
        // A blocking sample may finish after the UI has cancelled. Do not
        // publish its cue or let it advance the countdown in that case.
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        match result {
            Ok(Response::Position(r)) => {
                *misses = 0;
                let good = r.well_framed;
                seen_viewfinder |= r.face && r.viewfinder.is_some();
                if !send(WMsg::Cue {
                    report: r,
                    sampled_at: Instant::now(),
                }) {
                    return GuideOutcome::Halt;
                }
                streak = if good { streak + 1 } else { 0 };
                if streak >= GOOD_STREAK {
                    break;
                }
            }
            Ok(Response::Error(e)) => {
                let _ = send(WMsg::Err(e));
                return GuideOutcome::Halt;
            }
            // A response of the wrong type is a protocol break, not a cue to
            // retry: swallowing it here would spin a tight request loop
            // against a confused daemon.
            Ok(_) => {
                let _ = send(WMsg::Err(unexpected_response()));
                return GuideOutcome::Halt;
            }
            Err(e) => {
                streak = 0;
                match guide_miss(misses, e, send) {
                    GuideOutcome::Reframe => {} // stay in the framing loop
                    halt => return halt,
                }
            }
        }
    }
    // 3-2-1 countdown: re-verify framing at each beat (the poll lands
    // just before the next beat / the capture). Drift off-angle aborts.
    for c in (1..=3).rev() {
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        if !send(WMsg::Count(c)) {
            return GuideOutcome::Halt;
        }
        std::thread::sleep(Duration::from_millis(650));
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        let result = sample(&Request::PositionSample {
            user: Some(user.to_owned()),
        });
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        match result {
            // Still framed: keep counting (don't send a Cue; that would
            // clear the on-screen count). Only surface a cue on abort.
            Ok(Response::Position(r)) if r.well_framed => {
                *misses = 0;
                let position = r.viewfinder.filter(|_| r.face);
                seen_viewfinder |= position.is_some();
                if seen_viewfinder
                    && !send(WMsg::Viewfinder {
                        position,
                        sampled_at: Instant::now(),
                    })
                {
                    return GuideOutcome::Halt;
                }
            }
            Ok(Response::Position(r)) => {
                *misses = 0;
                let _ = send(WMsg::Cue {
                    report: r,
                    sampled_at: Instant::now(),
                });
                return GuideOutcome::Reframe;
            }
            Ok(Response::Error(e)) => {
                let _ = send(WMsg::Err(e));
                return GuideOutcome::Halt;
            }
            Ok(_) => {
                let _ = send(WMsg::Err(unexpected_response()));
                return GuideOutcome::Halt;
            }
            // A mid-countdown miss counts like any other: the counter
            // survives the trip back through the framing loop.
            Err(e) => match guide_miss(misses, e, send) {
                GuideOutcome::Reframe => return GuideOutcome::Reframe,
                halt => return halt,
            },
        }
    }
    GuideOutcome::Ready
}

pub(super) fn merge_confirmation_required(first_new_profile_scan: bool, created: bool) -> bool {
    first_new_profile_scan && !created
}

pub(super) fn enrollment_position_sample(request: &Request) -> Result<Response, String> {
    crate::daemon_sample(request).map(|mut response| {
        if let Response::Position(report) = &mut response {
            report.viewfinder = None;
        }
        response
    })
}

/// One framing/countdown phase followed by one authorized batch connection.
#[cfg(test)]
pub(super) fn enroll_worker(
    user: String,
    profile: String,
    add: Option<String>,
    target: usize,
    viewfinder: bool,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<WMsg>,
) {
    enroll_worker_scoped(user, profile, add, target, stop, tx, None, viewfinder);
}

#[expect(
    clippy::too_many_arguments,
    reason = "the framing request joins the store generation"
)]
pub(super) fn enroll_worker_scoped(
    user: String,
    profile: String,
    add: Option<String>,
    target: usize,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<WMsg>,
    generation: Option<[u8; 16]>,
    viewfinder: bool,
) {
    use irlume_common::client::PositionSession;

    let send = |m| tx.send(m).is_ok();
    if generation.is_none() && !crate::profile_backend_record_absent() {
        let _ = send(WMsg::Err(
            "refresh face profiles before enrolling on this backend".into(),
        ));
        return;
    }
    let mut misses = 0;
    let connect = if viewfinder {
        PositionSession::connect_with_viewfinder
    } else {
        PositionSession::connect
    };
    let mut session = match connect(&user, &stop) {
        Ok(session) => session,
        Err(error) => {
            let _ = send(WMsg::Err(format!("camera guide could not start: {error}")));
            return;
        }
    };
    loop {
        let mut sample = |request: &Request| match session.as_mut() {
            Some(session) => Ok(match session.sample(&stop) {
                Ok(mut report) => {
                    if !viewfinder || !report.face {
                        report.viewfinder = None;
                    }
                    Response::Position(report)
                }
                // An accepted session cannot safely resume through another
                // connection after a framing, transport or deadline failure.
                Err(error) => Response::Error(format!("camera guide stopped: {error}")),
            }),
            None => enrollment_position_sample(request),
        };
        match guide_until_capture(&user, &stop, &send, &mut sample, &mut misses) {
            GuideOutcome::Ready => break,
            GuideOutcome::Reframe => continue,
            GuideOutcome::Halt => return,
        }
    }
    // Await release, not just socket close: the daemon polls disconnects, so
    // a second camera request could otherwise overtake release of this one.
    if let Some(session) = session {
        if let Err(error) = session.finish(&stop) {
            let _ = send(WMsg::Err(format!("camera guide could not finish: {error}")));
            return;
        }
    }
    if stop.load(Ordering::Relaxed) || !send(WMsg::Authorizing) {
        return;
    }
    let request = Request::EnrollmentSession {
        user: user.clone(),
        profile: Some(profile.clone()),
        scans: target,
        improve: add.is_some(),
        viewfinder,
    };
    let request = match generation {
        Some(generation) => request.bind_profile_generation(generation),
        None => request,
    };
    let mut started = false;
    let result = irlume_common::client::enrollment_session(&request, &stop, |event| {
        match event {
            irlume_common::EnrollmentEvent::Started => {
                started = true;
                if !send(WMsg::CaptureStarted) {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
            }
            irlume_common::EnrollmentEvent::Framing {
                position,
                sampled_mono_ms,
            } => {
                if viewfinder
                    && started
                    && !send(WMsg::CaptureFraming {
                        position,
                        sampled_mono_ms,
                    })
                {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
            }
            irlume_common::EnrollmentEvent::Progress { captured, target } => {
                if !send(WMsg::Captured(captured, target)) {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
            }
            irlume_common::EnrollmentEvent::Merge { profile, remaining } => {
                let (answer, reply) = mpsc::channel();
                if !send(WMsg::SessionMerge(SessionMerge {
                    profile,
                    remaining,
                    answer,
                })) {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                loop {
                    if stop.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::other("enrollment cancelled"));
                    }
                    match reply.recv_timeout(Duration::from_millis(100)) {
                        Ok(accept) => return Ok(Some(accept)),
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(std::io::Error::other("enrollment UI closed"));
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            }
        }
        Ok(None)
    });
    if stop.load(Ordering::Relaxed) {
        return;
    }
    match result {
        Ok(Response::Enrolled { ambient_lit, .. }) => {
            let _ = send(WMsg::Done {
                ambient_lit: ambient_lit.unwrap_or(0),
            });
        }
        // The old daemon answers an unknown request with exactly "bad request".
        // Only that pre-acceptance parse refusal permits the old path. Never repeat an accepted operation after a lost reply.
        Ok(Response::Error(error))
            if generation.is_none()
                && !started
                && error == "bad request"
                && crate::profile_backend_record_absent() =>
        {
            let _ = send(WMsg::Stall("older daemon: using per-scan enrollment; update and restart irlumed for the faster flow".into()));
            legacy_enroll_worker(user, profile, add, target, stop, tx);
        }
        Ok(Response::Error(error)) => {
            let _ = send(WMsg::Err(if error == "bad request" {
                "this operation needs a newer irlumed; restart it after the upgrade and list profiles again".into()
            } else {
                error
            }));
        }
        Ok(_) => {
            let _ = send(WMsg::Err(unexpected_response()));
        }
        Err(error) => {
            let _ = send(WMsg::Unknown(format!(
                "enrollment connection ended: {error}; refresh profiles before retrying"
            )));
        }
    }
}

/// Guided-enroll worker: poll the framing guide, count down on a good streak,
/// then capture, repeating until `target` scans. Streams cues to the UI.
pub(super) fn legacy_enroll_worker(
    user: String,
    profile: String,
    add: Option<String>,
    target: usize,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<WMsg>,
) {
    let send = |m: WMsg| tx.send(m).is_ok();
    // Scans this worker added whose IR burst the room mostly lit (#312);
    // summed across captures and reported once at Done.
    let mut ambient_lit_total = 0usize;
    for i in 0..target {
        if !crate::profile_backend_record_absent() {
            let _ = send(WMsg::Err(
                "the face store changed; refresh profiles before enrolling again".into(),
            ));
            return;
        }
        // Consecutive guide misses for THIS scan, framing and countdown
        // together; only a successful sample resets it.
        let mut misses = 0u32;
        // Retry this scan until it's captured while well-framed: a drift during
        // the 3-2-1 aborts the countdown and re-frames instead of firing capture.
        'scan: loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match guide_until_capture(
                &user,
                &stop,
                &send,
                &mut enrollment_position_sample,
                &mut misses,
            ) {
                GuideOutcome::Ready => {}
                GuideOutcome::Reframe => continue 'scan,
                GuideOutcome::Halt => return,
            }
            // Capture: first scan of a NEW profile creates it; the rest append.
            let first_new_profile_scan = i == 0 && add.is_none();
            let req = if first_new_profile_scan {
                Request::Enroll {
                    user: user.clone(),
                    profile: Some(profile.clone()),
                    scans: Some(1),
                    reset: false,
                }
            } else {
                Request::AddScan {
                    user: user.clone(),
                    profile: profile.clone(),
                    scans: None,
                    // Every scan after the first arrives via AddScan, so
                    // without the structured reply the #312 ambient-lit
                    // count would cover only scan 1 (Codex round).
                    report_enrollment: true,
                }
            };
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if !send(WMsg::LegacyScanRequested) {
                return;
            }
            match irlume_common::client::request_cancellable(
                &req,
                std::time::Duration::from_secs(380),
                &stop,
            )
            .map_err(|error| error.to_string())
            {
                // Scan 1 of a new-profile enroll matched an existing identity:
                // the daemon merged it. Hand off to the UI to confirm before
                // adding the rest; the worker ends here (the UI spawns a
                // continuation on confirm, or undoes the scan on decline).
                Ok(Response::Enrolled {
                    created,
                    profile: resolved,
                    room,
                    added_scans,
                    ambient_lit,
                    ..
                }) if merge_confirmation_required(first_new_profile_scan, created) => {
                    let _ = send(WMsg::MergePrompt {
                        profile: resolved,
                        room,
                        added_scans,
                        ambient_lit,
                    });
                    return;
                }
                // A brand-new profile (created) or an AddScan success.
                Ok(Response::Enrolled { ambient_lit, .. }) => {
                    ambient_lit_total += ambient_lit.unwrap_or(0);
                    if !send(WMsg::Captured(i + 1, target)) {
                        return;
                    }
                    break 'scan;
                }
                Ok(Response::Ok(_)) => {
                    if !send(WMsg::Captured(i + 1, target)) {
                        return;
                    }
                    break 'scan;
                }
                Ok(Response::Error(e)) => {
                    let _ = send(WMsg::Err(e));
                    return;
                }
                Ok(_) => {
                    let _ = send(WMsg::Err(unexpected_response()));
                    return;
                }
                Err(e) => {
                    let _ = send(WMsg::Err(e));
                    return;
                }
            }
        }
    }
    let _ = send(WMsg::Done {
        ambient_lit: ambient_lit_total,
    });
}

fn run_streaming_auth_test(
    exe: String,
    args: &[String],
) -> Result<actions::AuthTestOutcome, &'static str> {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let mut child = Command::new(exe)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not start the authentication test.")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("Could not capture authentication test output.")?;
    let mut last_line: Option<String> = None;
    let mut last_printed: Option<&'static str> = None;
    for line in BufReader::new(stdout).lines() {
        let Ok(line) = line else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(msg) = actions::guidance_line_for_event(&line) {
            if last_printed != Some(msg) {
                println!("  {msg}");
                let _ = std::io::stdout().flush();
                last_printed = Some(msg);
            }
        } else if actions::is_guidance_clear_event(&line) {
            last_printed = None;
        }
        last_line = Some(line);
    }
    let status = child
        .wait()
        .map_err(|_| "Authentication test ended before exit status was available.")?;
    actions::auth_test_feedback_from_stream(status, last_line.as_deref())
}
