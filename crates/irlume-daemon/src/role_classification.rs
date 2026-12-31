// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! Background role classification of the passive camera inventory
//! (ADR-0029 §1).
//!
//! Account routing, split pairs and the split listing read each camera's
//! RGB/IR role from the roles recorded when discovery last classified its
//! capture nodes, for the camera's current connection generation. The
//! passive coordinator never opens a node, and a udev change starts a new
//! generation, so after a daemon start or a replug nothing recorded a
//! camera's roles until a client sent the classifying `ListCameras` (the
//! TUI's Cameras page): authentication refused with
//! `NoEnrolledCameraConnected` until then (#887).
//!
//! ADR-0029 §1 classifies each node's role when the device appears, on the
//! camera worker, and this does that. While the Current publication lists a
//! camera as unclassified, the capture nodes of the cameras due a try, and no
//! others, are classified as discovery does: each is opened for its
//! capabilities and formats under a diagnostics lease, with no stream started
//! and no emitter fired. The scan is the worker's background camera work: the
//! arbiter refuses it while an authentication is pending, and an
//! authentication arriving during it stops it before the next node. The
//! classifier thread parks on the camera supervisor's inventory-change
//! `Condvar` while every camera has its roles and wakes on inventory changes
//! or scheduled retry/spacing deadlines; nothing is opened while every camera
//! has its roles. Authentication itself stays camera-free until its capture.

use irlume_auth::ConnectedPairs;
use irlume_common::live_camera::CameraInventoryState;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How often the in-memory publication is read; no device is touched.
pub(crate) const POLL: Duration = Duration::from_secs(2);

/// The wait before each further try at one camera generation that stayed
/// unclassified (a node busy past its lease wait, an open that failed).
/// After the last, that generation is left alone until it changes.
const RETRY_AFTER: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
];

/// Tries at one camera generation, the first included.
pub(crate) const MAX_TRIES: usize = RETRY_AFTER.len() + 1;

/// The least time between two scans for one camera, by how many scans its
/// current run has made. A camera that answered a scan with a udev change
/// would come back as a new, unclassified generation each time (or, after a
/// reset, a new instance at the same port); this keeps such a camera from
/// being opened every few seconds. The first four scans of a run follow at
/// the poll interval, so a few changes from outside in quick succession
/// after the roles held (a switch to a text console, a login there, the
/// logout and the switch back) are each classified at the next poll; within
/// [`SCAN_HELD`] of another scan, such as the one at a daemon start, the
/// switch back is the fifth scan and waits 10 seconds. Runs are per USB
/// topology path, so other cameras keep their own, and one appearing
/// meanwhile is still classified at once. A run ends once its camera has
/// not been seen unclassified for [`SCAN_HELD`], so a change that comes
/// later is not spaced.
const SCAN_GAP: [Duration; 7] = [
    POLL,
    POLL,
    POLL,
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(600),
];

/// A scan this long after the previous one at a camera's port starts a new
/// run for it.
const RUN_ENDS_AFTER: Duration = Duration::from_secs(900);

/// A run ends when this long has passed since its camera was last seen
/// unclassified (at its last scan, or at a later poll of a Current
/// publication that listed it): in that time the camera had its roles or
/// was gone. It did not answer that scan with a change within this time, so
/// its next new generation is taken to have another cause (a session switch
/// on the seat, a replug) and is classified at the next poll. A camera seen
/// unclassified again sooner keeps its run, whatever the cause, and whether
/// it had its roles or was gone in between. A publication that is not
/// Current shows neither: it ends no run and counts as no sighting, and the
/// next Current one decides.
const SCAN_HELD: Duration = Duration::from_secs(30);

/// The scans in a run at which the classifier says it is spacing them: the
/// first whose next scan waits a minute or more.
const THROTTLE_NOTICE_AT: usize = 5;

/// One camera's connection generation, as the publication names it.
pub(crate) type CameraKey = (String, u64);

/// The current run of scans at one USB topology path.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// The end of its last scan.
    scanned: Instant,
    /// The scans it has made.
    scans: usize,
    /// When its camera was last seen unclassified: at a scan, or at a later
    /// poll of a Current publication that listed it.
    unclassified: Instant,
}

/// The tries made at each camera generation that is still unclassified, and
/// each camera's current run of scans.
#[derive(Debug, Default)]
pub(crate) struct RoleClassifier {
    tries: BTreeMap<CameraKey, (usize, Instant)>,
    /// Per USB topology path: its run of scans.
    runs: BTreeMap<String, Run>,
}

impl RoleClassifier {
    /// The unclassified cameras due a try at `now`. A camera no longer
    /// listed as unclassified (classified, removed, or a new generation) is
    /// forgotten. A publication other than Current asks for nothing: its
    /// view is incomplete, and a scan would not record roles into it.
    pub(crate) fn due(&mut self, view: &ConnectedPairs, now: Instant) -> Vec<CameraKey> {
        if view.state != CameraInventoryState::Current {
            return Vec::new();
        }
        let listed: Vec<CameraKey> = view
            .unclassified
            .iter()
            .map(|camera| (camera.instance_id.clone(), camera.generation))
            .collect();
        self.tries.retain(|key, _| listed.contains(key));
        // A run ends before this poll's sightings count: a camera first
        // seen unclassified again SCAN_HELD or more after the last sighting
        // starts a new run with that sighting.
        self.runs.retain(|_, run| {
            now.saturating_duration_since(run.scanned) < RUN_ENDS_AFTER
                && now.saturating_duration_since(run.unclassified) < SCAN_HELD
        });
        for camera in &view.unclassified {
            if let Some(run) = self.runs.get_mut(&camera.topology) {
                run.unclassified = run.unclassified.max(now);
            }
        }
        view.unclassified
            .iter()
            .filter(|camera| match self.runs.get(&camera.topology) {
                Some(run) => {
                    now.saturating_duration_since(run.scanned)
                        >= SCAN_GAP[run.scans.min(SCAN_GAP.len()) - 1]
                }
                None => true,
            })
            .map(|camera| (camera.instance_id.clone(), camera.generation))
            .filter(|key| match self.tries.get(key) {
                None => true,
                Some((made, last)) => RETRY_AFTER
                    .get(made - 1)
                    .is_some_and(|wait| now.saturating_duration_since(*last) >= *wait),
            })
            .collect()
    }

    /// Record that a scan of the cameras at `topologies` ran at `now`;
    /// returns the most scans any of their runs has now made.
    pub(crate) fn scanned(&mut self, topologies: &[String], now: Instant) -> usize {
        let mut most = 0;
        for topology in topologies {
            let scans = match self.runs.get(topology) {
                Some(run) if now.saturating_duration_since(run.scanned) < RUN_ENDS_AFTER => {
                    run.scans + 1
                }
                _ => 1,
            };
            self.runs.insert(
                topology.clone(),
                Run {
                    scanned: now,
                    scans,
                    unclassified: now,
                },
            );
            most = most.max(scans);
        }
        most
    }

    /// Record a try at `keys` at `now`; returns the cameras whose last try
    /// this was.
    pub(crate) fn tried(&mut self, keys: &[CameraKey], now: Instant) -> Vec<CameraKey> {
        let mut exhausted = Vec::new();
        for key in keys {
            let entry = self.tries.entry(key.clone()).or_insert((0, now));
            entry.0 += 1;
            entry.1 = now;
            if entry.0 == MAX_TRIES {
                exhausted.push(key.clone());
            }
        }
        exhausted
    }

    /// Time until the next scheduled classification attempt, or `None` when no
    /// timer is pending (idle, non-Current inventory, or all unclassified
    /// cameras exhausted [`MAX_TRIES`]) and the worker should park until the
    /// camera inventory changes.
    pub(crate) fn next_wake(
        &self,
        view: &ConnectedPairs,
        now: Instant,
        scan_deferred: bool,
    ) -> Option<Duration> {
        if view.state != CameraInventoryState::Current || view.unclassified.is_empty() {
            return None;
        }
        if scan_deferred {
            return Some(POLL);
        }
        let mut earliest: Option<Instant> = None;
        for camera in &view.unclassified {
            let key = (camera.instance_id.clone(), camera.generation);
            let retry_at = match self.tries.get(&key) {
                None => now,
                Some((made, last)) => match RETRY_AFTER.get(made - 1) {
                    Some(wait) => *last + *wait,
                    None => continue,
                },
            };
            let run_at = match self.runs.get(&camera.topology) {
                None => now,
                Some(run) => {
                    let gap = SCAN_GAP[run.scans.min(SCAN_GAP.len()) - 1];
                    (run.scanned + gap).min(run.scanned + RUN_ENDS_AFTER)
                }
            };
            let mut ready_at = retry_at.max(run_at);
            if let Some(run) = self.runs.get(&camera.topology) {
                // Keep active runs alive across waits >= SCAN_HELD (30 s): wake
                // at half the hold window so `due()` refreshes `run.unclassified`
                // before `SCAN_HELD` evicts the run and resets spacing back to 2 s.
                if ready_at >= run.unclassified + SCAN_HELD {
                    ready_at = run.unclassified + SCAN_HELD / 2;
                }
            }
            earliest = Some(match earliest {
                Some(prev) => prev.min(ready_at),
                None => ready_at,
            });
        }
        earliest.map(|at| {
            at.saturating_duration_since(now)
                .max(Duration::from_millis(10))
        })
    }
}

/// One pass at `now`: returns the cameras tried, the inventory sequence read
/// before the decisive view, and the optional timer until the next due retry
/// (`None` means park until the camera inventory changes).
pub(crate) fn tick_with_wait(
    classifier: &mut RoleClassifier,
    permitted: &dyn Fn() -> bool,
    scan: &dyn Fn(Vec<String>) -> bool,
    now: Instant,
) -> (Vec<CameraKey>, u64, Option<Duration>) {
    let seq = irlume_auth::inventory_change_seq();
    let view = irlume_auth::connected_pairs();
    let due = classifier.due(&view, now);
    if due.is_empty() {
        let next_wait = classifier.next_wake(&view, now, false);
        return (Vec::new(), seq, next_wait);
    }
    if !permitted() {
        // Park with no timer while sensor policy forbids classification (0 Hz
        // idle wakeups): policy re-evaluates on the next inventory event, which
        // trades immediate pickup of a live policy toggle for zero idle polling.
        return (Vec::new(), seq, None);
    }
    let cameras: Vec<_> = view
        .unclassified
        .iter()
        .filter(|camera| due.contains(&(camera.instance_id.clone(), camera.generation)))
        .collect();
    let endpoints = cameras
        .iter()
        .flat_map(|camera| camera.endpoints.iter().cloned())
        .collect();
    let mut topologies: Vec<String> = cameras
        .iter()
        .map(|camera| camera.topology.clone())
        .collect();
    topologies.sort();
    topologies.dedup();
    if !scan(endpoints) {
        return (Vec::new(), seq, Some(POLL));
    }
    // Backoff counts from the end of the scan: one slowed by busy nodes must
    // not use up its own wait. (`now` is later than the clock in tests.)
    let now = now.max(Instant::now());
    irlume_common::jout_info!(
        "irlumed: classified the capture nodes of {} connected camera(s) \
         that had no roles yet (ADR-0029 §1)",
        due.len()
    );
    if classifier.scanned(&topologies, now) == THROTTLE_NOTICE_AT {
        irlume_common::jout_notice!(
            "irlumed: a camera was unclassified again, or still, within {} s of each of \
             {} scans in a row (a udev change each time, or nodes that could not be \
             read); its next scans are spaced up to {} s apart",
            SCAN_HELD.as_secs(),
            THROTTLE_NOTICE_AT - 1,
            SCAN_GAP[SCAN_GAP.len() - 1].as_secs()
        );
    }
    // A last try that classified the camera leaves nothing to warn about.
    let exhausted = classifier.tried(&due, now);
    let after_seq = irlume_auth::inventory_change_seq();
    let after = irlume_auth::connected_pairs();
    for (instance, _) in still_unclassified(exhausted, &after) {
        irlume_common::jout_warn!(
            "irlumed: camera {} is still unclassified after {MAX_TRIES} tries; \
             face authentication cannot route to it until it is replugged \
             or the TUI's Cameras page lists it",
            crate::journal_safe(&instance)
        );
    }
    let next_wait = classifier.next_wake(&after, now, false);
    (due, after_seq, next_wait)
}

/// One poll at `now`: when a camera is due a try and `permitted` (read only
/// then) allows it, `scan` classifies the capture nodes of exactly the due
/// cameras; it answers whether the scan ran to the end. A scan refused or
/// stopped for an authentication is not a try. Returns the cameras tried.
#[cfg(test)]
pub(crate) fn tick(
    classifier: &mut RoleClassifier,
    permitted: &dyn Fn() -> bool,
    scan: &dyn Fn(Vec<String>) -> bool,
    now: Instant,
) -> Vec<CameraKey> {
    tick_with_wait(classifier, permitted, scan, now).0
}

/// The worker's scan of `endpoints`: true when it ran to the end, false when
/// a stop (an authentication waiting, or the face sensor policy no longer
/// permitting it) ended it before a node. A stop that comes once the last node
/// is classified ends nothing, so the scan counts.
pub(crate) fn run_scan(
    endpoints: &[String],
    token: &crate::arbiter::CancelToken,
    permitted: fn() -> bool,
    classify: Classify,
) -> bool {
    let halted = std::cell::Cell::new(false);
    classify(endpoints, &|| {
        // The watchdog reads worker progress; a scan of many busy nodes is
        // progress at each one, as a long capture is between scans.
        crate::note_worker_progress();
        let stop = token.stop_requested() || !permitted();
        halted.set(halted.get() || stop);
        stop
    });
    !halted.get()
}

/// The cameras of `keys` that `view` still lists as unclassified.
pub(crate) fn still_unclassified(keys: Vec<CameraKey>, view: &ConnectedPairs) -> Vec<CameraKey> {
    keys.into_iter()
        .filter(|(instance, generation)| {
            view.unclassified
                .iter()
                .any(|camera| &camera.instance_id == instance && camera.generation == *generation)
        })
        .collect()
}

/// What classifies the named endpoints, asking `stop` before each:
/// [`irlume_auth::classify_endpoints`] outside tests.
pub(crate) type Classify = fn(&[String], &dyn Fn() -> bool);

/// Classify `endpoints` as the camera worker's background work, and wait for
/// it: true when the scan ran to the end; false when the arbiter refused it
/// (an authentication pending), an authentication or the face sensor policy
/// stopped it, or the worker shut down without running it. `permitted` is
/// asked again before each node, on the worker: a policy switched to IR-only
/// while the scan queued opens nothing more.
pub(crate) fn scan_on_worker<T: Send + 'static>(
    arbiter: &crate::arbiter::Arbiter<T>,
    endpoints: Vec<String>,
    permitted: fn() -> bool,
    classify: Classify,
) -> bool {
    let (done, finished) = std::sync::mpsc::channel();
    let task: crate::arbiter::BackgroundTask = Box::new(move |token| {
        let _ = done.send(run_scan(&endpoints, token, permitted, classify));
    });
    match arbiter.submit_background(task) {
        Ok(()) => finished.recv().unwrap_or(false),
        Err(_) => false,
    }
}

/// Event-driven worker loop: parks on `wait(seen_seq, next_wait)` until an
/// inventory change or scheduled retry deadline, returning when `wait` signals
/// `false` (shutdown).
fn run_worker_loop(
    classifier: &mut RoleClassifier,
    mut initial_seq: u64,
    mut initial_wait: Option<Duration>,
    permitted: &dyn Fn() -> bool,
    scan: &dyn Fn(Vec<String>) -> bool,
    mut wait: impl FnMut(u64, Option<Duration>) -> bool,
) {
    while wait(initial_seq, initial_wait) {
        let (_, seq, next_wait) = tick_with_wait(classifier, permitted, scan, Instant::now());
        initial_seq = seq;
        initial_wait = next_wait;
    }
}

/// Run a first pass and wait for it, then start the classifier thread, which
/// hands its scans to `arbiter`'s camera worker and parks on the camera
/// supervisor's inventory-change `Condvar` while idle. Called once the worker
/// runs and before the daemon reports ready. `permitted` is read only when a
/// camera is due a try: the face sensor policy decides, as for background
/// requalification, so the IR-only policy's "no discovery" stays true.
pub(crate) fn spawn<T: Send + 'static>(
    arbiter: std::sync::Arc<crate::arbiter::Arbiter<T>>,
    permitted: fn() -> bool,
) {
    // The first pass at once, before the daemon reports ready, so the first
    // authentication finds the cameras already classified.
    let mut classifier = RoleClassifier::default();
    let (_, initial_seq, initial_wait) = {
        let scan = |endpoints| {
            scan_on_worker(
                &arbiter,
                endpoints,
                permitted,
                irlume_auth::classify_endpoints,
            )
        };
        tick_with_wait(&mut classifier, &permitted, &scan, Instant::now())
    };
    let spawned = std::thread::Builder::new()
        .name("irlume-camera-roles".into())
        .spawn(move || {
            let scan = |endpoints| {
                scan_on_worker(
                    &arbiter,
                    endpoints,
                    permitted,
                    irlume_auth::classify_endpoints,
                )
            };
            run_worker_loop(
                &mut classifier,
                initial_seq,
                initial_wait,
                &permitted,
                &scan,
                |seq, timeout| {
                    let _ = irlume_auth::wait_for_inventory_change(seq, timeout);
                    true
                },
            );
        });
    if let Err(error) = spawned {
        irlume_common::jout_warn!(
            "irlumed: camera role classification did not start ({error}); \
             cameras are classified when the TUI's Cameras page lists them"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_camera::test_support::{Call, Camera, Endpoint, Guard};
    use irlume_camera::UnclassifiedCamera;

    /// One RGB+IR USB camera, published with no role recorded.
    fn unclassified_camera() -> Guard {
        let endpoint = |path: &str, format| Endpoint {
            path: path.into(),
            formats: vec![format],
        };
        Guard::install_unclassified(&[Camera {
            topology: "/devices/role-classification/cam".into(),
            identity: "1234:00aa:roles".into(),
            fixed: true,
            controller: "0000:00:14.0".into(),
            domain: irlume_common::split_key::SplitDomain::Usb2,
            ports: vec![4],
            endpoints: vec![
                endpoint("/dev/irlume-roles-rgb", *b"YUYV"),
                endpoint("/dev/irlume-roles-ir", *b"GREY"),
            ],
        }])
        .unwrap()
    }

    /// The worker task's scan, run on the test thread the fixture lives on.
    fn scan_here(endpoints: Vec<String>) -> bool {
        irlume_auth::classify_endpoints(&endpoints, &|| false);
        true
    }

    #[test]
    fn a_tick_classifies_an_unclassified_camera_into_a_pair() {
        // #887: after a daemon start the camera was listed but unclassified,
        // so account routing found no enrolled camera until a client listed
        // the cameras. One tick records its roles and it pairs.
        let guard = unclassified_camera();
        let before = irlume_auth::connected_pairs();
        assert!(before.pairs.is_empty());
        assert_eq!(before.unclassified.len(), 1);
        let mut classifier = RoleClassifier::default();
        let now = Instant::now();
        assert_eq!(tick(&mut classifier, &|| true, &scan_here, now).len(), 1);
        let after = irlume_auth::connected_pairs();
        assert!(after.unclassified.is_empty(), "{after:?}");
        assert_eq!(after.pairs.len(), 1);
        assert_eq!(after.pairs[0].rgb, "/dev/irlume-roles-rgb");
        assert_eq!(after.pairs[0].ir, "/dev/irlume-roles-ir");
        // Classified: the next ticks scan nothing more. The fixture opens no
        // device; the one boundary call is a scan of that camera's nodes.
        assert!(tick(&mut classifier, &|| true, &scan_here, now + RETRY_AFTER[3]).is_empty());
        assert_eq!(
            guard.calls(),
            [Call::ScanEndpoints(vec![
                "/dev/irlume-roles-ir".into(),
                "/dev/irlume-roles-rgb".into(),
            ])]
        );
    }

    #[test]
    fn a_camera_back_after_its_roles_held_is_scanned_on_the_next_tick() {
        // End to end over the fixture: after each scan the camera keeps its
        // roles past the hold, then comes back unclassified at the same port
        // as a fresh instance (a replug). Each return is scanned on the first
        // tick that lists it, and every run stays at one scan.
        let first = unclassified_camera();
        let port = irlume_auth::connected_pairs().unclassified[0]
            .topology
            .clone();
        let mut classifier = RoleClassifier::default();
        let mut polled = Instant::now();
        assert_eq!(tick(&mut classifier, &|| true, &scan_here, polled).len(), 1);
        assert_eq!(first.calls().len(), 1);
        let mut returns = Vec::new();
        for back in 1..=THROTTLE_NOTICE_AT {
            assert_eq!(classifier.runs[&port].scans, 1, "return {back}");
            // tick() records a scan at its end, no later than this.
            let scanned_by = polled.max(Instant::now());
            // The roles held: a poll past the hold scans nothing.
            assert!(tick(
                &mut classifier,
                &|| true,
                &scan_here,
                scanned_by + SCAN_HELD
            )
            .is_empty());
            assert_eq!(irlume_auth::connected_pairs().pairs.len(), 1);
            returns.push(unclassified_camera());
            polled = scanned_by + SCAN_HELD + POLL;
            assert_eq!(
                tick(&mut classifier, &|| true, &scan_here, polled).len(),
                1,
                "return {back}"
            );
            assert_eq!(returns[back - 1].calls().len(), 1);
        }
        assert_eq!(classifier.runs[&port].scans, 1);
    }

    #[test]
    fn a_refused_or_stopped_scan_is_not_a_try() {
        // An authentication pending (refused) or arriving (stopped): the
        // camera is due again on the next poll, its tries untouched.
        let guard = unclassified_camera();
        let mut classifier = RoleClassifier::default();
        let now = Instant::now();
        assert!(tick(&mut classifier, &|| true, &|_| false, now).is_empty());
        assert!(guard.calls().is_empty());
        assert_eq!(
            tick(&mut classifier, &|| true, &scan_here, now + POLL).len(),
            1
        );
        assert!(irlume_auth::connected_pairs().unclassified.is_empty());
    }

    #[test]
    fn only_the_due_cameras_nodes_are_scanned() {
        // A camera held back by its backoff is not opened on another
        // camera's schedule.
        let endpoint = |path: &str, format| Endpoint {
            path: path.into(),
            formats: vec![format],
        };
        let camera = |topology: &str, identity: &str, port: u8, rgb: &str, ir: &str| Camera {
            topology: topology.into(),
            identity: identity.into(),
            fixed: true,
            controller: "0000:00:14.0".into(),
            domain: irlume_common::split_key::SplitDomain::Usb2,
            ports: vec![port],
            endpoints: vec![endpoint(rgb, *b"YUYV"), endpoint(ir, *b"GREY")],
        };
        let guard = Guard::install_unclassified(&[
            camera(
                "/devices/role-classification/a",
                "1234:00ac:a",
                6,
                "/dev/irlume-a-rgb",
                "/dev/irlume-a-ir",
            ),
            camera(
                "/devices/role-classification/b",
                "1234:00ad:b",
                7,
                "/dev/irlume-b-rgb",
                "/dev/irlume-b-ir",
            ),
        ])
        .unwrap();
        let view = irlume_auth::connected_pairs();
        let a = view
            .unclassified
            .iter()
            .find(|camera| camera.endpoints.contains(&"/dev/irlume-a-rgb".to_owned()))
            .unwrap();
        let now = Instant::now();
        // `a` was tried a poll ago and is backing off; `b` is new.
        let mut classifier = RoleClassifier::default();
        classifier.tried(&[(a.instance_id.clone(), a.generation)], now);
        assert_eq!(
            tick(&mut classifier, &|| true, &scan_here, now + POLL).len(),
            1
        );
        assert_eq!(
            guard.calls(),
            [Call::ScanEndpoints(vec![
                "/dev/irlume-b-ir".into(),
                "/dev/irlume-b-rgb".into(),
            ])]
        );
    }

    /// Endpoints the recording classifier was asked to open, per test.
    static OPENED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    /// A classifier for worker threads, which have no fixture supervisor:
    /// records each endpoint it would open, asking `stop` first as the real
    /// one does.
    fn recording_classify(endpoints: &[String], stop: &dyn Fn() -> bool) {
        for endpoint in endpoints {
            if stop() {
                break;
            }
            OPENED.lock().unwrap().push(endpoint.clone());
        }
    }

    /// Run the next piece of worker work on its own thread.
    fn worker<T: Send + 'static>(
        arbiter: &std::sync::Arc<crate::arbiter::Arbiter<T>>,
    ) -> std::thread::JoinHandle<bool> {
        let arbiter = std::sync::Arc::clone(arbiter);
        std::thread::spawn(move || match arbiter.take_work() {
            Some(crate::arbiter::Work::Background(task)) => {
                task(&arbiter.cancel_token());
                true
            }
            _ => false,
        })
    }

    #[test]
    fn the_scan_runs_on_the_worker_and_waits_for_it() {
        // Refused while an authentication is pending; otherwise run by the
        // worker, and answered once it ran.
        let arbiter = std::sync::Arc::new(crate::arbiter::Arbiter::<()>::new());
        arbiter.submit(crate::arbiter::Class::Auth, 0, ()).unwrap();
        let endpoints = vec!["/dev/irlume-worker-a".to_owned()];
        assert!(!scan_on_worker(
            &arbiter,
            endpoints.clone(),
            || true,
            recording_classify
        ));
        let Some(crate::arbiter::Work::Job(job)) = arbiter.take_work() else {
            panic!("the authentication was not taken first");
        };
        arbiter.finish(job.class, job.uid);
        let worker = worker(&arbiter);
        assert!(scan_on_worker(
            &arbiter,
            endpoints,
            || true,
            recording_classify
        ));
        assert!(worker.join().unwrap());
        assert!(OPENED
            .lock()
            .unwrap()
            .contains(&"/dev/irlume-worker-a".to_owned()));
    }

    #[test]
    fn a_policy_switched_off_while_the_scan_queued_opens_nothing() {
        // `irlume auth sensor ir-only` rewrites settings.conf at once; the
        // worker asks again before each node.
        let arbiter = std::sync::Arc::new(crate::arbiter::Arbiter::<()>::new());
        let worker = worker(&arbiter);
        let endpoints = vec!["/dev/irlume-worker-off".to_owned()];
        assert!(!scan_on_worker(
            &arbiter,
            endpoints,
            || false,
            recording_classify
        ));
        assert!(worker.join().unwrap());
        assert!(!OPENED
            .lock()
            .unwrap()
            .contains(&"/dev/irlume-worker-off".to_owned()));
    }

    /// Set by a test to stop a token once the recording classifier finishes.
    static STOP_AFTER: std::sync::Mutex<Option<crate::arbiter::CancelToken>> =
        std::sync::Mutex::new(None);

    fn classify_then_stop(endpoints: &[String], stop: &dyn Fn() -> bool) {
        recording_classify(endpoints, stop);
        if let Some(token) = STOP_AFTER.lock().unwrap().take() {
            token.request_stop();
        }
    }

    #[test]
    fn a_stop_after_the_last_node_still_counts_the_scan() {
        // An authentication arriving during the last open takes the worker
        // next; the scan itself finished, so it is a try.
        let token = crate::arbiter::CancelToken::new();
        *STOP_AFTER.lock().unwrap() = Some(token.clone());
        let endpoints = vec!["/dev/irlume-worker-late".to_owned()];
        assert!(run_scan(&endpoints, &token, || true, classify_then_stop));
        assert!(token.stop_requested());
        // A stop seen before a node does end it.
        let stopped = crate::arbiter::CancelToken::new();
        stopped.request_stop();
        assert!(!run_scan(&endpoints, &stopped, || true, recording_classify));
    }

    #[test]
    fn backoff_counts_from_the_end_of_a_slow_scan() {
        let guard = unclassified_camera();
        let mut classifier = RoleClassifier::default();
        let start = Instant::now();
        let slow = |endpoints: Vec<String>| {
            std::thread::sleep(Duration::from_millis(300));
            // Nothing recorded: the camera stays unclassified.
            let _ = endpoints;
            true
        };
        assert_eq!(tick(&mut classifier, &|| true, &slow, start).len(), 1);
        let listed = irlume_auth::connected_pairs();
        // Measured from the scan's start the wait would be over; from its
        // end it is not.
        assert!(classifier.due(&listed, start + RETRY_AFTER[0]).is_empty());
        assert_eq!(
            classifier
                .due(&listed, start + RETRY_AFTER[0] + Duration::from_secs(1))
                .len(),
            1
        );
        assert!(guard.calls().is_empty());
    }

    #[test]
    fn only_a_camera_still_unclassified_is_warned_about() {
        // The last try classified `a`; `b` stayed unclassified.
        let after = view(CameraInventoryState::Current, &[("b", 1)]);
        assert_eq!(
            still_unclassified(vec![key("a", 1), key("b", 1)], &after),
            [key("b", 1)]
        );
        assert!(still_unclassified(vec![key("b", 2)], &after).is_empty());
    }

    #[test]
    fn a_tick_the_policy_forbids_scans_nothing() {
        // The IR-only policy disables discovery, as for requalification.
        let guard = unclassified_camera();
        let mut classifier = RoleClassifier::default();
        assert!(tick(&mut classifier, &|| false, &scan_here, Instant::now()).is_empty());
        assert!(guard.calls().is_empty());
        assert_eq!(irlume_auth::connected_pairs().unclassified.len(), 1);
    }

    #[test]
    fn a_classified_inventory_never_asks_the_policy_or_scans() {
        let endpoint = |path: &str, format| Endpoint {
            path: path.into(),
            formats: vec![format],
        };
        let guard = Guard::install(&[Camera {
            topology: "/devices/role-classification/known".into(),
            identity: "1234:00ab:known".into(),
            fixed: true,
            controller: "0000:00:14.0".into(),
            domain: irlume_common::split_key::SplitDomain::Usb2,
            ports: vec![5],
            endpoints: vec![
                endpoint("/dev/irlume-known-rgb", *b"YUYV"),
                endpoint("/dev/irlume-known-ir", *b"GREY"),
            ],
        }])
        .unwrap();
        let mut classifier = RoleClassifier::default();
        let asked = std::cell::Cell::new(false);
        let permitted = || {
            asked.set(true);
            true
        };
        assert!(tick(&mut classifier, &permitted, &scan_here, Instant::now()).is_empty());
        assert!(!asked.get());
        assert!(guard.calls().is_empty());
    }

    fn view(state: CameraInventoryState, unclassified: &[(&str, u64)]) -> ConnectedPairs {
        ConnectedPairs {
            state,
            unclassified: unclassified
                .iter()
                .map(|(instance, generation)| UnclassifiedCamera {
                    instance_id: (*instance).to_owned(),
                    generation: *generation,
                    endpoints: vec!["/dev/video0".into()],
                    topology: topology(instance),
                })
                .collect(),
            ..ConnectedPairs::default()
        }
    }

    fn key(instance: &str, generation: u64) -> CameraKey {
        (instance.to_owned(), generation)
    }

    /// The USB topology path `view` gives camera `instance`.
    fn topology(instance: &str) -> String {
        format!("/devices/test/{instance}")
    }

    #[test]
    fn nothing_is_due_while_every_camera_has_its_roles() {
        let mut classifier = RoleClassifier::default();
        assert!(classifier
            .due(&view(CameraInventoryState::Current, &[]), Instant::now())
            .is_empty());
    }

    #[test]
    fn an_incomplete_publication_asks_for_nothing() {
        let now = Instant::now();
        for state in [
            CameraInventoryState::Uninitialized,
            CameraInventoryState::Refreshing,
            CameraInventoryState::Unavailable,
        ] {
            let mut classifier = RoleClassifier::default();
            assert!(
                classifier.due(&view(state, &[("a", 1)]), now).is_empty(),
                "{state:?}"
            );
        }
    }

    #[test]
    fn an_unclassified_camera_is_due_at_once_then_backs_off() {
        // A daemon start or a replug: classified on the next poll, not when
        // a client happens to list the cameras.
        let mut classifier = RoleClassifier::default();
        let start = Instant::now();
        let listed = view(CameraInventoryState::Current, &[("a", 1)]);
        assert_eq!(classifier.due(&listed, start), [key("a", 1)]);
        assert!(classifier.tried(&[key("a", 1)], start).is_empty());
        assert!(classifier.due(&listed, start + POLL).is_empty());
        assert_eq!(
            classifier.due(&listed, start + RETRY_AFTER[0]),
            [key("a", 1)]
        );
    }

    #[test]
    fn a_generation_that_stays_unclassified_stops_after_max_tries() {
        let mut classifier = RoleClassifier::default();
        let listed = view(CameraInventoryState::Current, &[("a", 1)]);
        let mut now = Instant::now();
        let mut exhausted = Vec::new();
        for _ in 0..MAX_TRIES {
            let due = classifier.due(&listed, now);
            assert_eq!(due, [key("a", 1)]);
            exhausted = classifier.tried(&due, now);
            now += Duration::from_secs(3600);
        }
        assert_eq!(exhausted, [key("a", 1)]);
        assert!(classifier.due(&listed, now).is_empty());
        // A replug is a new generation, due at once.
        let replugged = view(CameraInventoryState::Current, &[("a", 2)]);
        assert_eq!(classifier.due(&replugged, now), [key("a", 2)]);
    }

    #[test]
    fn a_camera_that_returns_unclassified_after_each_scan_is_scanned_ever_less_often() {
        // A camera answering each open with a udev change is a new
        // generation every time; the gap between scans grows to the cap.
        let mut classifier = RoleClassifier::default();
        let start = Instant::now();
        let mut now = start;
        let mut scans = Vec::new();
        for generation in 1..=200u64 {
            // Each return is a fresh instance at the same port, as after a
            // reset that retired the old one.
            let mut listed = view(CameraInventoryState::Current, &[("a", generation)]);
            listed.unclassified[0].instance_id = format!("a-{generation}");
            listed.unclassified[0].topology = topology("a");
            // Poll until it is due again, at most an hour on.
            let deadline = now + Duration::from_secs(3600);
            while classifier.due(&listed, now).is_empty() {
                assert!(
                    now < deadline,
                    "never due again after {} scans",
                    scans.len()
                );
                now += POLL;
            }
            classifier.scanned(&[topology("a")], now);
            classifier.tried(&[key(&format!("a-{generation}"), generation)], now);
            scans.push(now);
            if now.duration_since(start) > Duration::from_secs(4 * 3600) {
                break;
            }
        }
        let gaps: Vec<Duration> = scans.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.windows(2).all(|w| w[1] >= w[0]), "{gaps:?}");
        assert!(gaps
            .iter()
            .all(|gap| *gap <= SCAN_GAP[SCAN_GAP.len() - 1] + POLL));
        assert!(*gaps.last().unwrap() >= SCAN_GAP[SCAN_GAP.len() - 1]);
        // Four hours of a misbehaving camera open it a few dozen times, not
        // once every poll.
        assert!(scans.len() < 40, "{} scans", scans.len());
    }

    #[test]
    fn a_change_after_the_roles_held_is_classified_at_once() {
        // A session switch on the seat, a replug: each is a new generation
        // long after the last scan, with the camera classified meanwhile.
        // None is spaced, however many come within the quarter hour.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        let classified = view(CameraInventoryState::Current, &[]);
        for generation in 1..=6u64 {
            let listed = view(CameraInventoryState::Current, &[("a", generation)]);
            let due = classifier.due(&listed, now);
            assert_eq!(due, [key("a", generation)], "generation {generation}");
            assert_eq!(classifier.scanned(&[topology("a")], now), 1);
            classifier.tried(&due, now);
            // Not listed at the hold: the roles are recorded (or the camera
            // is gone; this view does not tell the two apart).
            assert!(classifier.due(&classified, now + SCAN_HELD).is_empty());
            now += SCAN_HELD + POLL;
        }
    }

    #[test]
    fn a_camera_unclassified_again_before_the_hold_keeps_its_spacing() {
        // Not listed at the polls after each scan, and a new generation at
        // the last poll short of the hold: the run goes on, and the scans
        // are spaced.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        let classified = view(CameraInventoryState::Current, &[]);
        for generation in 1..=SCAN_GAP.len() as u64 {
            let listed = view(CameraInventoryState::Current, &[("a", generation)]);
            let waited_from = now;
            while classifier.due(&listed, now).is_empty() {
                now += POLL;
                assert!(now < waited_from + Duration::from_secs(3600));
            }
            let scans = classifier.scanned(&[topology("a")], now);
            assert_eq!(scans as u64, generation);
            classifier.tried(&[key("a", generation)], now);
            if generation > 1 {
                // The wait since the previous scan covered its gap.
                let gap = SCAN_GAP[scans - 2];
                assert!(
                    now.duration_since(waited_from) + SCAN_HELD - POLL >= gap,
                    "{gap:?}"
                );
            }
            let mut poll = now + POLL;
            while poll < now + SCAN_HELD - POLL {
                assert!(classifier.due(&classified, poll).is_empty());
                poll += POLL;
            }
            now += SCAN_HELD - POLL;
        }
    }

    #[test]
    fn a_camera_first_seen_again_at_the_hold_starts_a_new_run() {
        // No poll saw the camera between its last scan and the hold (the
        // publications were incomplete, or the classifier was busy), and
        // the first that does lists a new generation. The run ended before
        // that sighting counts, so it starts a new one and is due at once.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        for _ in 0..SCAN_GAP.len() {
            classifier.scanned(&[topology("a")], now);
            now += POLL;
        }
        let last_scan = now - POLL;
        let refreshing = view(CameraInventoryState::Refreshing, &[]);
        assert!(classifier
            .due(&refreshing, last_scan + SCAN_HELD - POLL)
            .is_empty());
        let back = view(CameraInventoryState::Current, &[("a", 9)]);
        assert_eq!(classifier.due(&back, last_scan + SCAN_HELD), [key("a", 9)]);
        assert_eq!(
            classifier.scanned(&[topology("a")], last_scan + SCAN_HELD),
            1
        );
    }

    #[test]
    fn session_changes_minutes_apart_never_reach_the_spacing_notice() {
        // The sequence of an attended pass: a daemon start, then a console
        // switch, a console login, a console logout and the switch back, at
        // 168, 177, 237 and 239 seconds. Each new generation is due at the
        // first poll that lists it, and no run reaches the notice.
        let mut classifier = RoleClassifier::default();
        let start = Instant::now();
        let classified = view(CameraInventoryState::Current, &[]);
        let mut previous = 0u64;
        for (generation, at) in [(1u64, 0u64), (2, 168), (3, 177), (4, 237), (5, 239)] {
            // The polls in between see the camera with its roles.
            let mut poll = previous + POLL.as_secs();
            while poll < at {
                assert!(classifier
                    .due(&classified, start + Duration::from_secs(poll))
                    .is_empty());
                poll += POLL.as_secs();
            }
            let now = start + Duration::from_secs(at);
            let listed = view(CameraInventoryState::Current, &[("a", generation)]);
            let due = classifier.due(&listed, now);
            assert_eq!(due, [key("a", generation)], "at {at} s");
            assert!(classifier.scanned(&[topology("a")], now) <= 2, "at {at} s");
            classifier.tried(&due, now);
            previous = at;
        }
    }

    #[test]
    fn a_short_console_visit_is_classified_at_each_step() {
        // A switch to a text console, a login, the logout and the switch
        // back, six seconds apart: each new generation is due at the first
        // poll that lists it, short of the notice. A fifth change in the
        // same run is the first that waits.
        let mut classifier = RoleClassifier::default();
        let step = Duration::from_secs(6);
        let mut now = Instant::now();
        for generation in 1..=4u64 {
            let listed = view(CameraInventoryState::Current, &[("a", generation)]);
            let due = classifier.due(&listed, now);
            assert_eq!(due, [key("a", generation)], "generation {generation}");
            assert!(classifier.scanned(&[topology("a")], now) < THROTTLE_NOTICE_AT);
            classifier.tried(&due, now);
            now += step;
        }
        let fourth_scan = now - step;
        let fifth = view(CameraInventoryState::Current, &[("a", 5)]);
        assert!(classifier.due(&fifth, now).is_empty());
        assert_eq!(
            classifier.due(&fifth, fourth_scan + SCAN_GAP[3]),
            [key("a", 5)]
        );
    }

    #[test]
    fn an_incomplete_publication_never_ends_a_run() {
        // A view that is not Current says nothing about the camera's roles.
        let mut classifier = RoleClassifier::default();
        let now = Instant::now();
        assert_eq!(classifier.scanned(&[topology("a")], now), 1);
        for state in [
            CameraInventoryState::Uninitialized,
            CameraInventoryState::Refreshing,
            CameraInventoryState::Unavailable,
        ] {
            assert!(classifier
                .due(&view(state, &[]), now + SCAN_HELD + POLL)
                .is_empty());
        }
        assert_eq!(
            classifier.scanned(&[topology("a")], now + SCAN_HELD + POLL),
            2
        );
    }

    #[test]
    fn a_camera_that_left_starts_a_new_run_when_it_returns() {
        // Unplugged past the hold: the replug is not the answer to a scan.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        for _ in 0..THROTTLE_NOTICE_AT {
            classifier.scanned(&[topology("a")], now);
            now += POLL;
        }
        let gone = view(CameraInventoryState::Current, &[]);
        assert!(classifier.due(&gone, now + SCAN_HELD).is_empty());
        let back = view(CameraInventoryState::Current, &[("a", 9)]);
        assert_eq!(classifier.due(&back, now + SCAN_HELD + POLL), [key("a", 9)]);
        assert_eq!(
            classifier.scanned(&[topology("a")], now + SCAN_HELD + POLL),
            1
        );
    }

    #[test]
    fn a_camera_gone_for_less_than_the_hold_keeps_its_run() {
        // A camera that never held its roles and drops off the bus for
        // less than the hold is the same camera when it returns: its run
        // goes on.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        for _ in 0..THROTTLE_NOTICE_AT {
            classifier.scanned(&[topology("a")], now);
            now += POLL;
        }
        // Still unclassified at every poll until past the hold.
        let listed = view(CameraInventoryState::Current, &[("a", 7)]);
        let until = now + SCAN_HELD;
        while now <= until {
            assert!(classifier.due(&listed, now).is_empty());
            now += POLL;
        }
        let last_seen = now - POLL;
        // Gone for less than the hold since it was last seen, then back.
        let gone = view(CameraInventoryState::Current, &[]);
        assert!(classifier.due(&gone, last_seen + POLL).is_empty());
        assert!(classifier
            .due(&gone, last_seen + SCAN_HELD - POLL * 2)
            .is_empty());
        let back = view(CameraInventoryState::Current, &[("a", 8)]);
        classifier.due(&back, last_seen + SCAN_HELD - POLL);
        assert_eq!(
            classifier.scanned(&[topology("a")], last_seen + SCAN_HELD - POLL),
            THROTTLE_NOTICE_AT + 1
        );
    }

    #[test]
    fn a_held_camera_starts_a_new_run_while_another_stays_unclassified() {
        // `b` is listed as unclassified at every poll (its nodes cannot be
        // read) while `a`, spaced to the cap, keeps its roles past the hold.
        // The hold is per port: `b`'s sightings do not keep `a`'s run, so
        // `a`'s next change starts a new run and is due at once.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        for _ in 0..SCAN_GAP.len() {
            classifier.scanned(&[topology("a")], now);
            now += POLL;
        }
        let only_b = view(CameraInventoryState::Current, &[("b", 1)]);
        let held = now + SCAN_HELD;
        while now < held {
            classifier.due(&only_b, now);
            now += POLL;
        }
        let both = view(CameraInventoryState::Current, &[("a", 9), ("b", 1)]);
        assert!(classifier.due(&both, now).contains(&key("a", 9)));
        assert_eq!(classifier.scanned(&[topology("a")], now), 1);
    }

    #[test]
    fn a_throttled_camera_never_delays_another_and_a_quiet_period_ends_its_run() {
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        // Camera `a` has come back unclassified enough to be spaced out.
        for _ in 0..SCAN_GAP.len() {
            classifier.scanned(&[topology("a")], now);
            now += POLL;
        }
        let a_again = view(CameraInventoryState::Current, &[("a", 99)]);
        assert!(classifier.due(&a_again, now).is_empty());
        // A different camera plugged in meanwhile is due at once.
        let both = view(CameraInventoryState::Current, &[("a", 99), ("b", 1)]);
        assert_eq!(classifier.due(&both, now), [key("b", 1)]);
        assert_eq!(classifier.scanned(&[topology("b")], now), 1);
        // After a quiet quarter hour, `a` starts a fresh run.
        let later = now + RUN_ENDS_AFTER;
        assert_eq!(classifier.due(&a_again, later), [key("a", 99)]);
        assert_eq!(classifier.scanned(&[topology("a")], later), 1);
    }

    #[test]
    fn a_classified_camera_is_forgotten_and_others_keep_their_tries() {
        let mut classifier = RoleClassifier::default();
        let now = Instant::now();
        let both = view(CameraInventoryState::Current, &[("a", 1), ("b", 1)]);
        let due = classifier.due(&both, now);
        assert_eq!(due, [key("a", 1), key("b", 1)]);
        classifier.tried(&due, now);
        // `a` got its roles; `b` waits out its backoff.
        let only_b = view(CameraInventoryState::Current, &[("b", 1)]);
        assert!(classifier.due(&only_b, now + POLL).is_empty());
        assert_eq!(classifier.tries.len(), 1);
        assert_eq!(classifier.due(&only_b, now + RETRY_AFTER[0]), [key("b", 1)]);
    }

    #[test]
    fn next_wake_is_none_when_idle_non_current_or_exhausted_and_matches_backoff() {
        let mut classifier = RoleClassifier::default();
        let now = Instant::now();

        // Classified / idle inventory -> indefinite park (None).
        assert_eq!(
            classifier.next_wake(&view(CameraInventoryState::Current, &[]), now, false),
            None
        );
        // Non-Current inventory -> indefinite park (None).
        assert_eq!(
            classifier.next_wake(
                &view(CameraInventoryState::Refreshing, &[("a", 1)]),
                now,
                false
            ),
            None
        );
        // Deferred scan (auth in flight) -> bounded retry at POLL.
        let listed = view(CameraInventoryState::Current, &[("a", 1)]);
        assert_eq!(classifier.next_wake(&listed, now, true), Some(POLL));

        // After try #1, next_wake matches RETRY_AFTER[0] rather than polling at 2 s.
        classifier.tried(&[key("a", 1)], now);
        assert_eq!(
            classifier.next_wake(&listed, now, false),
            Some(RETRY_AFTER[0])
        );

        // Once MAX_TRIES is exhausted, next_wake returns None (park until replug).
        for _ in 1..MAX_TRIES {
            classifier.tried(&[key("a", 1)], now);
        }
        assert_eq!(classifier.next_wake(&listed, now, false), None);
    }

    #[test]
    fn next_wake_refreshes_active_runs_before_scan_held_across_scan_gap_and_retry_backoff() {
        // 1. Stepping `now += next_wake(...)` across all SCAN_GAP tiers
        // (2s -> 2s -> 2s -> 10s -> 60s -> 300s -> 600s) must never evict the
        // run at SCAN_HELD (30 s) and must reach the 600 s spacing cap.
        let mut classifier = RoleClassifier::default();
        let mut now = Instant::now();
        let mut gen = 1u64;
        let first_view = view(CameraInventoryState::Current, &[("a", gen)]);
        let due = classifier.due(&first_view, now);
        assert_eq!(due, [key("a", gen)]);
        assert_eq!(classifier.scanned(&[topology("a")], now), 1);
        classifier.tried(&due, now);

        let mut scan_intervals = Vec::new();
        let mut last_scan = now;
        for expected_scans in 2..=(SCAN_GAP.len() + 1) {
            gen += 1;
            let current = view(CameraInventoryState::Current, &[("a", gen)]);
            let mut steps = 0usize;
            loop {
                steps += 1;
                assert!(
                    steps <= 100,
                    "stuck waiting for scan {expected_scans} at {:?}",
                    now.saturating_duration_since(last_scan)
                );
                let wait = classifier
                    .next_wake(&current, now, false)
                    .expect("unclassified camera with active spacing must schedule a wake");
                assert!(
                    wait < SCAN_HELD,
                    "wake wait {wait:?} must stay strictly below SCAN_HELD ({SCAN_HELD:?}) to refresh run.unclassified"
                );
                now += wait;
                let due = classifier.due(&current, now);
                if !due.is_empty() {
                    assert_eq!(due, [key("a", gen)]);
                    scan_intervals.push(now.saturating_duration_since(last_scan));
                    last_scan = now;
                    let scans = classifier.scanned(&[topology("a")], now);
                    assert_eq!(
                        scans, expected_scans,
                        "run must never be evicted and reset back to scan 1 across long gaps"
                    );
                    classifier.tried(&due, now);
                    break;
                }
            }
        }
        assert_eq!(
            scan_intervals,
            SCAN_GAP.to_vec(),
            "elapsed scan intervals must match every SCAN_GAP step up to 600 s"
        );

        // 2. Stepping `now += next_wake(...)` across all RETRY_AFTER tiers
        // (5s -> 30s -> 120s -> 600s) on a single stuck generation must keep
        // the run intact across every retry and park (None) once exhausted.
        let mut retry_classifier = RoleClassifier::default();
        let mut now = Instant::now();
        let stuck = view(CameraInventoryState::Current, &[("b", 1)]);
        let due = retry_classifier.due(&stuck, now);
        assert_eq!(due, [key("b", 1)]);
        assert_eq!(retry_classifier.scanned(&[topology("b")], now), 1);
        assert!(retry_classifier.tried(&due, now).is_empty());

        let mut retry_intervals = Vec::new();
        let mut last_try = now;
        for expected_try in 2..=MAX_TRIES {
            let mut steps = 0usize;
            loop {
                steps += 1;
                assert!(
                    steps <= 100,
                    "stuck waiting for retry {expected_try} at {:?}",
                    now.saturating_duration_since(last_try)
                );
                let wait = retry_classifier
                    .next_wake(&stuck, now, false)
                    .expect("unexhausted retry must schedule a wake");
                assert!(
                    wait < SCAN_HELD,
                    "retry wake wait {wait:?} must stay strictly below SCAN_HELD ({SCAN_HELD:?})"
                );
                now += wait;
                let due = retry_classifier.due(&stuck, now);
                if !due.is_empty() {
                    assert_eq!(due, [key("b", 1)]);
                    retry_intervals.push(now.saturating_duration_since(last_try));
                    last_try = now;
                    let scans = retry_classifier.scanned(&[topology("b")], now);
                    assert_eq!(
                        scans, expected_try,
                        "run must survive 30s/120s/600s RETRY_AFTER waits without eviction"
                    );
                    let exhausted = retry_classifier.tried(&due, now);
                    if expected_try == MAX_TRIES {
                        assert_eq!(exhausted, [key("b", 1)]);
                    } else {
                        assert!(exhausted.is_empty());
                    }
                    break;
                }
            }
        }
        assert_eq!(
            retry_intervals,
            RETRY_AFTER.to_vec(),
            "elapsed retry intervals must match every RETRY_AFTER tier"
        );
        assert_eq!(
            retry_classifier.next_wake(&stuck, now, false),
            None,
            "exhausted generation must park indefinitely with zero idle wakeups"
        );
    }

    #[test]
    fn worker_loop_parks_on_condvar_wakes_on_event_and_shuts_down_cleanly() {
        use std::sync::{Arc, Condvar, Mutex};

        struct FakeNotifier {
            state: Mutex<(u64, bool, usize)>,
            cvar: Condvar,
        }
        impl FakeNotifier {
            fn new() -> Self {
                Self {
                    state: Mutex::new((0, false, 0)),
                    cvar: Condvar::new(),
                }
            }
            fn wait(&self, seen_seq: u64, timeout: Option<Duration>) -> Option<u64> {
                let mut guard = self.state.lock().unwrap();
                guard.2 += 1;
                let deadline = timeout.map(|d| Instant::now() + d);
                while !guard.1 && guard.0 == seen_seq {
                    match deadline {
                        None => guard = self.cvar.wait(guard).unwrap(),
                        Some(at) => {
                            let Some(rem) = at.checked_duration_since(Instant::now()) else {
                                break;
                            };
                            let (next, res) = self.cvar.wait_timeout(guard, rem).unwrap();
                            guard = next;
                            if res.timed_out() {
                                break;
                            }
                        }
                    }
                }
                (!guard.1).then_some(guard.0)
            }
            fn notify_change(&self) {
                let mut guard = self.state.lock().unwrap();
                guard.0 += 1;
                self.cvar.notify_all();
            }
            fn shutdown(&self) {
                let mut guard = self.state.lock().unwrap();
                guard.1 = true;
                self.cvar.notify_all();
            }
        }

        let notifier = Arc::new(FakeNotifier::new());
        let worker_notifier = Arc::clone(&notifier);
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker_ticks = Arc::clone(&ticks);
        let handle = std::thread::spawn(move || {
            let mut classifier = RoleClassifier::default();
            let mut last_fake_seq = 0u64;
            run_worker_loop(
                &mut classifier,
                0,
                None,
                &|| true,
                &|_| true,
                |_seq, timeout| {
                    assert_eq!(timeout, None, "idle classifier must park with timeout=None");
                    match worker_notifier.wait(last_fake_seq, timeout) {
                        Some(next_seq) => {
                            last_fake_seq = next_seq;
                            worker_ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            true
                        }
                        None => false,
                    }
                },
            );
        });

        // Wait until worker enters its first park, then verify zero wakeups across 120 ms idle.
        let enter_deadline = Instant::now() + Duration::from_secs(1);
        while notifier.state.lock().unwrap().2 == 0 && Instant::now() < enter_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(notifier.state.lock().unwrap().2, 1);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            ticks.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "idle worker must not wake while no inventory event occurs"
        );

        // Trigger an inventory change: worker wakes promptly and runs one pass.
        notifier.notify_change();
        let wake_deadline = Instant::now() + Duration::from_secs(1);
        while ticks.load(std::sync::atomic::Ordering::SeqCst) == 0 && Instant::now() < wake_deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(ticks.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Shutdown wakes the parked worker and joins promptly.
        let stop_start = Instant::now();
        notifier.shutdown();
        handle.join().expect("role classifier thread joins cleanly");
        assert!(stop_start.elapsed() < Duration::from_secs(1));
    }
}
