// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use crate::Progress;
use irlume_common::{Error, Result};
use std::sync::Arc;

/// Default first-frame startup watchdog budget for authentication captures.
///
/// Streams that deliver zero frames within this window fail promptly with
/// [`Error::StartupTimedOut`] instead of spending the full multi-window
/// warm-up retry budget.
pub const FIRST_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Watchdog reporting and cooperative cancellation for one camera request.
///
/// Cancellation is checked at returned driver-call boundaries. It never kills
/// a thread or skips the stream/control owners' ordinary cleanup.
#[derive(Clone)]
pub struct CaptureControl {
    pub(crate) progress: Progress,
    cancelled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    deadline: Option<std::time::Instant>,
    first_frame_timeout: Option<std::time::Duration>,
    #[cfg(feature = "capture-timing")]
    pub(crate) timings: Option<crate::CaptureTimings>,
}

impl CaptureControl {
    /// Keep the existing watchdog behavior with cancellation disabled.
    pub fn with_progress(progress: Progress) -> Self {
        Self {
            progress,
            cancelled: None,
            deadline: None,
            first_frame_timeout: None,
            #[cfg(feature = "capture-timing")]
            timings: None,
        }
    }

    /// Observe cancellation of this request, separately from scheduler yield.
    pub fn new(progress: Progress, cancelled: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        Self {
            progress,
            cancelled: Some(cancelled),
            deadline: None,
            first_frame_timeout: None,
            #[cfg(feature = "capture-timing")]
            timings: None,
        }
    }

    /// Attach request-local developer timing storage. Does not change control.
    #[cfg(feature = "capture-timing")]
    pub fn with_capture_timings(mut self, timings: Option<crate::CaptureTimings>) -> Self {
        self.timings = timings;
        self
    }

    /// Clone the optional developer timing handle for a bounded child operation.
    #[cfg(feature = "capture-timing")]
    pub fn capture_timings(&self) -> Option<crate::CaptureTimings> {
        self.timings.clone()
    }

    /// Apply the authentication window to this capture.
    pub fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    /// Bound how long a stream may wait before delivering its first frame.
    ///
    /// `None` or [`std::time::Duration::ZERO`] disables the first-frame
    /// watchdog and preserves the ordinary multi-window warm-up retry budget.
    pub fn with_first_frame_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.first_frame_timeout = timeout.filter(|limit| !limit.is_zero());
        self
    }

    /// Configured first-frame startup watchdog budget, if active.
    pub fn first_frame_timeout(&self) -> Option<std::time::Duration> {
        self.first_frame_timeout
    }

    pub(crate) fn deadline(&self) -> Option<std::time::Instant> {
        self.deadline
    }

    /// Check whether the request still wants camera work.
    ///
    /// # Errors
    /// Returns [`Error::Preempted`] on cancellation or [`Error::DeadlineExpired`]
    /// when the authentication window has ended. Returns [`Error::Hardware`] if
    /// an unconfirmed stream shutdown has disabled further capture in this process.
    pub fn check(&self) -> Result<()> {
        self.check_io().map_err(|error| {
            if is_expired(&error) {
                Error::DeadlineExpired
            } else if is_cancelled(&error) {
                Error::Preempted("camera capture cancelled".into())
            } else {
                Error::Hardware(error.to_string())
            }
        })
    }

    pub(crate) fn check_io(&self) -> std::io::Result<()> {
        if self.cancelled.as_ref().is_some_and(|signal| signal()) {
            Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                CaptureCancelled,
            ))
        } else if self
            .deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            Err(expired_io())
        } else {
            crate::capture_shutdown::check_capture()
        }
    }
}

#[derive(Debug)]
struct CaptureCancelled;

impl std::fmt::Display for CaptureCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("camera capture cancelled")
    }
}

impl std::error::Error for CaptureCancelled {}

pub(crate) fn is_cancelled(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<CaptureCancelled>())
}

#[derive(Debug)]
struct CaptureExpired;

impl std::fmt::Display for CaptureExpired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("authentication window expired")
    }
}

impl std::error::Error for CaptureExpired {}

pub(crate) fn expired_io() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, CaptureExpired)
}

pub(crate) fn is_expired(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<CaptureExpired>())
}

#[derive(Debug)]
struct FirstFrameTimedOut;

impl std::fmt::Display for FirstFrameTimedOut {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("no frame arrived before first-frame startup timeout")
    }
}

impl std::error::Error for FirstFrameTimedOut {}

pub(crate) fn first_frame_timed_out_io() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, FirstFrameTimedOut)
}

pub(crate) fn is_first_frame_timed_out(error: &std::io::Error) -> bool {
    let check = |err: &std::io::Error| {
        err.get_ref()
            .is_some_and(|inner| inner.is::<FirstFrameTimedOut>())
    };
    let source = crate::mmap_capture::source_io(error);
    check(error) || (!std::ptr::eq(source, error) && check(source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn first_frame_timeout_defaults_to_none_and_zero_disables() {
        let base = CaptureControl::with_progress(crate::no_progress());
        assert_eq!(base.first_frame_timeout(), None);
        assert_eq!(base.deadline(), None);

        let with_new = CaptureControl::new(crate::no_progress(), Arc::new(|| false));
        assert_eq!(with_new.first_frame_timeout(), None);

        let armed = base
            .clone()
            .with_first_frame_timeout(Some(FIRST_FRAME_TIMEOUT));
        assert_eq!(armed.first_frame_timeout(), Some(Duration::from_secs(5)));

        let zero_disabled = armed.clone().with_first_frame_timeout(Some(Duration::ZERO));
        assert_eq!(zero_disabled.first_frame_timeout(), None);

        let explicitly_disabled = armed.with_first_frame_timeout(None);
        assert_eq!(explicitly_disabled.first_frame_timeout(), None);

        let deadline = Instant::now() + Duration::from_secs(10);
        let bounded = base.with_deadline(Some(deadline));
        assert_eq!(bounded.deadline(), Some(deadline));
    }

    #[test]
    fn first_frame_timed_out_marker_matches_direct_and_wrapped_io_errors() {
        let direct = first_frame_timed_out_io();
        assert_eq!(direct.kind(), std::io::ErrorKind::TimedOut);
        assert!(is_first_frame_timed_out(&direct));
        assert!(!is_expired(&direct));
        assert!(!is_cancelled(&direct));
        assert_eq!(
            direct.to_string(),
            "no frame arrived before first-frame startup timeout"
        );

        let wrapped =
            crate::mmap_capture::start_operation_error_for_test(first_frame_timed_out_io());
        assert_eq!(wrapped.kind(), std::io::ErrorKind::TimedOut);
        assert!(is_first_frame_timed_out(&wrapped));

        let plain_timeout = std::io::Error::new(std::io::ErrorKind::TimedOut, "VIDIOC_DQBUF");
        assert!(!is_first_frame_timed_out(&plain_timeout));
        assert!(!is_first_frame_timed_out(&expired_io()));
    }
}
