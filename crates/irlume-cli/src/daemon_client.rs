// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Daemon socket request helpers, capability queries, and process-identity utilities.

use crate::*;

pub(crate) const CAPTURE_BLOCKED: &str =
    "Camera stop unconfirmed. Disconnect the camera and restart irlumed.";

pub(crate) const CAPTURE_BLOCKED_PRECAUTION: &str =
    "Camera stop unconfirmed. Disconnect the camera if possible. Keep this session open and use \
     your password. Check that no sign-in is underway. For an integrated camera, see \
     docs/user/DEBUGGING.md. Have an administrator restart irlumed when safe, then refresh status.";

/// Typed failure from a single daemon socket round-trip, preserving the raw
/// `std::io::Error` so machine-API callers can distinguish permission denial,
/// timeouts, malformed replies, and absent sockets without parsing strings.
#[derive(Debug)]
pub(crate) enum DaemonRequestFailure {
    Io(std::io::Error),
    Client(String),
}

impl DaemonRequestFailure {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Io(e) => {
                // The connect-failure message already names irlumed and the exact
                // fix (client.rs); only append the hint where it adds information.
                let m = e.to_string();
                if m.contains("irlumed") {
                    m
                } else {
                    format!("{m} (is irlumed running?)")
                }
            }
            Self::Client(msg) => msg,
        }
    }
}

/// Round-trip one request to `irlumed` over the Unix socket and return its
/// reply while preserving the typed transport error kind.
pub(crate) fn daemon_request_io(
    req: &irlume_common::Request,
) -> Result<irlume_common::Response, DaemonRequestFailure> {
    use irlume_common::{Request, Response};
    let guarded;
    let req = if let Some(user) = req
        .legacy_profile_mutation_user()
        .filter(|_| !chooses_no_profile(req))
    {
        // An untouched host can use the legacy protocol. A configured host
        // must obtain an explicit generation from an authoritative listing.
        if !profile_backend_record_absent() {
            let selected = irlume_common::backend::read_selection(std::path::Path::new(
                irlume_common::backend::SELECTION_PATH,
            ))
            .map_err(|error| DaemonRequestFailure::Client(error.to_string()))?;
            let listing = daemon_request_io(&Request::ListProfiles {
                user: user.into(),
                structured_errors: false,
                handles: false,
                report_backend_generation: true,
            })?;
            let Response::Enrollment {
                backend_generation: Some(generation),
                ..
            } = listing
            else {
                return Err(DaemonRequestFailure::Client(
                    "cannot establish the active face store; refresh profiles after restarting irlumed"
                        .into(),
                ));
            };
            if generation == [0; 16] || generation != selected.generation {
                return Err(DaemonRequestFailure::Client(
                    "the configured backend is not the one that listed these profiles; restart irlumed and refresh profiles"
                        .into(),
                ));
            }
            guarded = req.clone().bind_profile_generation(generation);
            &guarded
        } else {
            req
        }
    } else {
        req
    };
    daemon_request_observed_io(req)
}

/// Round-trip one request to `irlumed` over the Unix socket and return its reply.
pub(crate) fn daemon_request(
    req: &irlume_common::Request,
) -> Result<irlume_common::Response, String> {
    daemon_request_io(req).map_err(DaemonRequestFailure::into_message)
}

/// A recovery restore or forget chooses no profile, so a configured host need
/// not list the store for it: the store it repairs is one that cannot be listed.
pub(crate) fn chooses_no_profile(req: &irlume_common::Request) -> bool {
    matches!(
        req,
        irlume_common::Request::RecoveryRestore { .. }
            | irlume_common::Request::RecoveryForget { .. }
    )
}

/// The generation a recovery operation binds on a configured host: that of the
/// configured selection, once the daemon confirms it serves exactly it. The
/// daemon compares the generation on the mutation itself, so a stale one is
/// still refused there.
pub(crate) fn recovery_generation(
    configured: Result<irlume_common::backend::Selection, irlume_common::backend::SelectionError>,
    reply: std::io::Result<(u32, irlume_common::backend_status::BackendStatus)>,
) -> Result<[u8; 16], String> {
    let selected = configured.map_err(|error| error.to_string())?;
    let (_, reply) =
        reply.map_err(|error| format!("cannot confirm the active face store: {error}"))?;
    if !reply.confirmed(selected) {
        return Err(
            "irlumed does not report the configured face store as active; run `irlume auth backend status` and restart irlumed if it is not ready".into(),
        );
    }
    Ok(selected.generation)
}

pub(crate) fn profile_backend_record_absent() -> bool {
    profile_backend_record_absent_at(
        std::path::Path::new(irlume_common::backend::SELECTION_PATH),
        irlume_common::backend_receipt::Receipt::present(),
    )
}

pub(crate) fn profile_backend_record_absent_at(
    path: &std::path::Path,
    receipt_installed: std::io::Result<bool>,
) -> bool {
    match receipt_installed {
        // Without a receipt the daemon cannot honor a selector. Match its
        // entry lookup without following a final symlink or masking EACCES.
        Ok(false) => matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ),
        Ok(true) => irlume_common::backend::read_selection(path)
            .is_ok_and(|selection| selection.generation == [0; 16]),
        Err(_) => false,
    }
}

/// A request that already consumed its choice's listing must not look up a
/// fresh token. An old daemon may only serve a legacy request on the default.
pub(crate) fn daemon_request_observed(
    req: &irlume_common::Request,
) -> Result<irlume_common::Response, String> {
    daemon_request_observed_io(req).map_err(DaemonRequestFailure::into_message)
}

/// Typed-error core of [`daemon_request_observed`].
pub(crate) fn daemon_request_observed_io(
    req: &irlume_common::Request,
) -> Result<irlume_common::Response, DaemonRequestFailure> {
    use irlume_common::{Request, Response};
    let bound;
    let req = if (req.is_legacy_profile_mutation()
        || matches!(req, Request::BackendProfileMutation { generation, .. } if *generation == [0; 16]))
        && !profile_backend_record_absent()
    {
        // A recovery restore or forget chooses no profile, and the store it
        // repairs is one that cannot be listed: its seal no longer opens. Those
        // two bind the generation the daemon confirms it serves.
        if chooses_no_profile(req) {
            let generation = recovery_generation(
                irlume_common::backend::read_selection(std::path::Path::new(
                    irlume_common::backend::SELECTION_PATH,
                )),
                irlume_common::backend_status::query(
                    std::time::Instant::now() + std::time::Duration::from_millis(500),
                ),
            )
            .map_err(DaemonRequestFailure::Client)?;
            bound = req.clone().bind_profile_generation(generation);
            &bound
        } else {
            return Err(DaemonRequestFailure::Client(
                "this face store needs a current profile listing; refresh and confirm again".into(),
            ));
        }
    } else {
        req
    };
    // Trust changes allow OS approval, queue admission and the worker budget.
    // Parameterized camera diagnostics (especially multi-format comparison)
    // run under a 240 s daemon budget and need headroom above the 120 s default.
    // Other operations keep their existing timeout, including authentication.
    let seconds = request_timeout_secs(req);
    irlume_common::client::request_with_timeout(req, std::time::Duration::from_secs(seconds))
        .map(|reply| match reply {
            Response::Error(message)
                if message == "bad request"
                    && matches!(req, Request::BackendProfileMutation { .. } | Request::RefreshScan { .. }) =>
            {
                Response::Error(
                    "this operation needs a newer irlumed; restart it after the upgrade and list profiles again"
                        .into(),
                )
            }
            Response::Error(message)
                if message == "bad request"
                    && matches!(
                        req,
                        Request::CameraDiagnosticsWithOptions(opts)
                            if opts.concurrent
                                || opts.rgb_format.is_some()
                                || opts.compare_formats
                    ) =>
            {
                Response::Error(
                    "running irlumed does not support --concurrent / --rgb-format / --compare-formats yet; restart or upgrade irlumed"
                        .into(),
                )
            }
            reply => reply,
        })
        .map_err(DaemonRequestFailure::Io)
}

pub(crate) fn request_timeout_secs(req: &irlume_common::Request) -> u64 {
    if matches!(
        req,
        irlume_common::Request::Enroll { .. }
            | irlume_common::Request::EnrollOn { .. }
            | irlume_common::Request::EnrollSplitOn { .. }
            | irlume_common::Request::AddScan { .. }
            | irlume_common::Request::RefreshScan { .. }
            | irlume_common::Request::AddCameraGroup { .. }
            | irlume_common::Request::AddCameraGroupOn { .. }
            | irlume_common::Request::AddSplitCameraGroupOn { .. }
            | irlume_common::Request::RemoveCameraGroup { .. }
            | irlume_common::Request::RecoverySetup { .. }
            | irlume_common::Request::RecoveryForget { .. }
            | irlume_common::Request::DeleteProfile { .. }
            | irlume_common::Request::DeleteAllFaceData { .. }
            | irlume_common::Request::BackendProfileMutation { .. }
            | irlume_common::Request::ForgetRecognizer { .. }
            | irlume_common::Request::CameraDiagnosticsWithOptions(_)
    ) {
        380
    } else {
        120
    }
}

/// A short-budget status poll (TUI periodic refresh): a busy/wedged daemon fails
/// fast instead of stalling the UI for the full connect/read budget.
pub(crate) fn daemon_poll(req: &irlume_common::Request) -> Result<irlume_common::Response, String> {
    irlume_common::client::request_poll(req).map_err(|e| e.to_string())
}

/// Budget for one framing-guide sample (a single RGB capture + detect). Long
/// enough for a slow first capture, far below `daemon_request`'s 120s capture
/// budget: against a wedged daemon the guide must FAIL and say so, not sit
/// for minutes rendering a stale cue as if it were current (#309).
pub(crate) fn daemon_sample(
    req: &irlume_common::Request,
) -> Result<irlume_common::Response, String> {
    irlume_common::client::request_with_timeout(req, std::time::Duration::from_secs(10))
        .map_err(|e| e.to_string())
}

/// The `on`/`off` word for `profiles eyes-open`, read as the argument AFTER the
/// subcommand rather than found anywhere in argv.
///
/// Scanning the whole command line meant a flag VALUE could be mistaken for the
/// setting: `irlume profiles eyes-open --user on` turned the feature on for an
/// account named `on`, and `--user off` turned it off for one named `off`. The
/// value is positional, so it is read positionally.
pub(crate) fn toggle_value(args: &[String], sub: &str) -> Option<bool> {
    let idx = args.iter().position(|a| a == sub)?;
    let value = match args.get(idx + 1).map(String::as_str) {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    };
    // A contradictory second word stays a usage error rather than first-wins.
    // The previous whole-argv scan caught `eyes-open on off` that way, and
    // reading positionally has to keep it while no longer mistaking a
    // `--user on` VALUE for the setting.
    let contradicted = matches!(args.get(idx + 2).map(String::as_str), Some("on" | "off"));
    match value {
        Some(v) if !contradicted => Some(v),
        _ => {
            eprintln!("usage: irlume profiles {sub} off [--user U] (one-release migration only)");
            None
        }
    }
}

pub(crate) fn user_arg(args: &[String]) -> String {
    // A `--user` with nothing after it is a usage error, never a request to
    // operate on whoever is invoking.
    //
    // `flag` answers None both for "absent" and for "present with no value", so
    // a trailing `--user` fell through to the SUDO_USER default and silently
    // retargeted the command at the person typing it. On the destructive verbs
    // that is total, unconfirmed data loss: `sudo irlume enroll --reset --user`
    // put `{"Enroll":{"user":"<you>","reset":true}}` on the wire, and the
    // daemon's reset then deleted the enrollment, the template key, and the recovery
    // envelope together. `recovery forget --user` and `keyring forget --user`
    // did the same.
    //
    // The guard existed, but only inside `profiles`, so it covered one of the
    // four. It belongs here, where all 24 callers share it: this is a resolver,
    // and the one thing a resolver must not do is quietly resolve to the wrong
    // subject. Exiting rather than returning an error keeps every caller's
    // signature, and there is no sensible way to continue.
    if flag_present(args, "--user") && flag(args, "--user").is_none() {
        // A DANGLING flag only. An empty value (`--user ""`, and now `--user=`)
        // keeps its documented meaning, which
        // `user_arg_falls_back_to_env_user_when_flag_is_empty_or_absent` pins:
        // it falls back like an absent flag. The subcommands that must not
        // tolerate that, `profiles` above all, carry their own stricter guard.
        eprintln!("irlume: --user requires a username");
        std::process::exit(2);
    }
    flag(args, "--user")
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            // Under `sudo irlume …` (which status/diag themselves recommend
            // for envelope detail) $USER is root, but the person almost
            // always means their own profile: prefer the invoking user.
            std::env::var("SUDO_USER")
                .ok()
                // SAFETY: geteuid takes no arguments, reads only this process's own
                // effective uid, and is specified as always succeeding.
                .filter(|s| !s.is_empty() && unsafe { libc::geteuid() } == 0)
                .or_else(|| std::env::var("USER").ok())
                .unwrap_or_else(|| "user".into())
        })
}

/// Effective UID 0: the command can write /etc and manage the daemon.
/// This process's view of the camera hardware, asked of the DAEMON first and
/// cached for the process.
///
/// Every caller used to call `irlume_camera::capabilities()`, which
/// classifies each `/dev/video*` node by OPENING it. Reached from the TUI's
/// refresh paths (through `pamwire::wants`, among others) that ran hundreds
/// of times per session, each one a second opener racing whatever the daemon
/// was streaming: EBUSY on strict UVC modules, which is #187. The daemon
/// already knows what its cameras are and answers from memory, so ask it.
///
/// The local probe survives only as the daemon-silent fallback, and the
/// `OnceLock` bounds it to a single probe per process instead of one per
/// call. Long-running surfaces that must notice a camera being plugged in
/// (the TUI) refresh from Health on their own poll rather than from here.
pub(crate) fn caps() -> irlume_camera::Caps {
    caps_reading().caps
}

/// Whether [`caps`] is an OBSERVATION or a fallback guess.
///
/// The two are not interchangeable and one caller must not confuse them:
/// `pamwire` UNWIRES a surface whose capability reads false, so a guessed
/// `false` removes face authentication from every greeter. See
/// [`CapsReading`].
pub(crate) fn caps_established() -> bool {
    caps_reading().established
}

/// A capability answer and whether anything actually established it.
///
/// The third state is the one that matters. A daemon that ANSWERS gives an
/// observation; a daemon PROVEN absent licenses the one permitted probe,
/// which also observes. Everything else (a timeout, EACCES, a daemon busy
/// mid-capture) establishes nothing, and on a packaged install that is the
/// ORDINARY shape of a dead daemon rather than an exotic one: socket
/// activation keeps `/run/irlume.sock` present from sockets.target onward,
/// so a failed daemon answers with a timeout and never ECONNREFUSED.
///
/// Collapsing that into `{ir_pair: false, rgb: false}` made "could not ask"
/// indistinguishable from "this machine has no camera", which is the same
/// absence-versus-failure-to-observe collapse `control_read_failure_means_
/// absent` and `NodeScan::listing_error` exist to prevent elsewhere.
#[derive(Clone, Copy)]
pub(crate) struct CapsReading {
    pub(crate) caps: irlume_camera::Caps,
    /// False when the fields above are a fallback guess. A caller that acts
    /// DESTRUCTIVELY on a false capability must refuse instead.
    pub(crate) established: bool,
}

pub(crate) fn caps_reading() -> CapsReading {
    static CAPS: std::sync::OnceLock<CapsReading> = std::sync::OnceLock::new();
    *CAPS.get_or_init(|| {
        match irlume_common::client::request_poll(&irlume_common::Request::Health) {
            Ok(irlume_common::Response::Health { tier, rgb_dev, .. }) => CapsReading {
                caps: irlume_camera::Caps {
                    ir_pair: tier == "secure",
                    rgb: rgb_dev.is_some() || tier == "secure",
                },
                established: true,
            },
            // Enumerating opens every node, so it needs POSITIVE evidence that no
            // daemon holds them. Only a failure that proves nobody is listening is
            // that evidence; a timeout is what a daemon busy mid-capture looks
            // like, which is the worst moment to probe.
            Err(e) if daemon_proven_absent(&e) => CapsReading {
                caps: irlume_camera::capabilities(), // the one permitted probe
                established: true,
            },
            // Ambiguous: answer from the configured pair's mere existence,
            // which never opens anything. The rule is ASYMMETRIC on purpose:
            // existence of both paths may establish a POSITIVE reading (a
            // positive only ever WIRES, and wiring is non-destructive since
            // the password stays the fallback even if a path turned into the
            // wrong node), but a missing path must not establish a NEGATIVE
            // one. Path-absence during a timeout is what a suspended,
            // renumbered, or unplugged camera looks like on a machine that
            // HAS one, and an established-false reading is precisely what
            // authorizes the unwire this type exists to prevent. The first
            // cut set established=true here unconditionally, which covered
            // the no-config machine and left the configured one, the common
            // upgrade case, unprotected (found in the PR review).
            _ => match irlume_camera::configured_pair_no_probe() {
                Some((rgb, ir)) => {
                    let caps = irlume_camera::Caps {
                        ir_pair: std::path::Path::new(&ir).exists(),
                        rgb: std::path::Path::new(&rgb).exists(),
                    };
                    CapsReading {
                        established: caps.ir_pair && caps.rgb,
                        caps,
                    }
                }
                None => CapsReading {
                    caps: irlume_camera::Caps {
                        ir_pair: false,
                        rgb: false,
                    },
                    established: false,
                },
            },
        }
    })
}

/// These two accessors call `request_poll` directly rather than `daemon_poll`,
/// because `daemon_poll` flattens `io::Error` into a String for its callers'
/// messages and the error KIND is exactly what decides whether probing the
/// cameras is safe here.
pub(crate) fn daemon_proven_absent(e: &std::io::Error) -> bool {
    irlume_common::client::proves_daemon_absent(e)
}

/// The RGB and IR node paths in use, asked of the DAEMON first and cached for
/// the process.
///
/// The sibling of [`caps`], and for the same reason: `select_pair` classifies
/// nodes by OPENING them, so calling it while the daemon streams is a second
/// opener racing it, which is EBUSY on strict UVC modules (#187). #300 fixed
/// the TUI; `status`, `status --json`, and `setup` were still enumerating,
/// measured with strace as four opens of /dev/video0..3 each with the daemon
/// running. `setup` was the worst: it probed in preflight and enrolled seconds
/// later on the nodes it had just touched.
///
/// The local probe survives only as the daemon-silent fallback, where nothing
/// else holds the cameras and it is the only source of an answer.
pub(crate) fn camera_pair_status() -> ((String, String), Option<bool>) {
    static PAIR: std::sync::OnceLock<((String, String), Option<bool>)> = std::sync::OnceLock::new();
    PAIR.get_or_init(|| {
        match irlume_common::client::request_poll(&irlume_common::Request::Health) {
            Ok(irlume_common::Response::Health {
                rgb_dev,
                ir_dev,
                capture_blocked,
                ..
            }) => (
                (
                    rgb_dev.unwrap_or_else(|| "none".into()),
                    ir_dev.unwrap_or_else(|| "none".into()),
                ),
                capture_blocked,
            ),
            // Same rule as `caps`: probe only on proven absence. `None` means
            // no discoverable pair, reported as "none" rather than a guess.
            Err(e) if daemon_proven_absent(&e) => {
                // the one permitted probe
                (
                    irlume_camera::select_pair().unwrap_or_else(|| ("none".into(), "none".into())),
                    None,
                )
            }
            _ => (
                irlume_camera::configured_pair_no_probe()
                    .unwrap_or_else(|| ("unknown".into(), "unknown".into())),
                None,
            ),
        }
    })
    .clone()
}

pub(crate) fn is_root() -> bool {
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::geteuid() == 0
    }
}
