// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Backend activation ordering, independent of the installed service manager
//! (ADR-0042 §6 and §7).

use crate::{
    backend::{Backend, Selection, SelectionError},
    AtomicWrite,
};
use std::io;

/// Operations at the local administrator boundary.
///
/// A service integration must stop both admissions and the old engine, and
/// use the same lifetime fence as every daemon admitted to read the selector.
/// This trait does not establish trust in a platform or executable.
pub trait ActivationOps {
    /// Exclusive administrator transaction guard, released on drop.
    type Writer;
    /// Exclusive engine lifetime guard, released on drop.
    type Fence;

    /// Verify the caller's effective privilege, independently of arguments.
    fn authorized(&self) -> bool;
    /// Admit only an install whose executable and effective unit policy are known.
    ///
    /// # Errors
    /// Refuses an unsupported layout, an identity that could not be verified
    /// and a manager that another transaction holds.
    fn supported_platform(&mut self) -> Result<(), PlatformReason>;
    /// Serialize writers through restart and readiness confirmation.
    ///
    /// # Errors
    /// Refuses if the trusted writer lock cannot be acquired.
    fn lock_writer(&mut self) -> Result<Self::Writer, SelectionError>;
    /// Observe the trusted selector, or the default if absent.
    ///
    /// # Errors
    /// Distinguishes invalid contents from an unsafe path or failed I/O.
    fn read_selection(&mut self) -> Result<Selection, SelectionError>;
    /// Draw a new generation from OS randomness.
    ///
    /// # Errors
    /// Refuses if the entropy source cannot produce a generation.
    fn new_generation(&mut self) -> io::Result<[u8; 16]>;
    /// Coordinate with the package manager and revalidate the installation.
    /// For activation, called under the writer only if a transaction is
    /// needed. A standalone preflight can prepare without writing.
    ///
    /// # Errors
    /// Refuses a busy or untrusted package database or a changed installation.
    fn prepare(&mut self) -> Result<(), PlatformReason>;
    /// Run the camera-free check on the admitted binary and service configuration.
    ///
    /// # Errors
    /// Names the check that refused.
    fn check_litert_payload(&mut self) -> Result<(), PreflightReason>;
    /// Stop and verify both the socket and service are quiescent.
    ///
    /// # Errors
    /// Names what could not be stopped or proven.
    fn quiesce(&mut self) -> Result<(), QuiesceReason>;
    /// Acquire the exclusive engine lease before any write. Never wait
    /// indefinitely for a racing or lingering daemon.
    ///
    /// # Errors
    /// Refuses on contention or inability to establish the trusted fence.
    fn fence_engines(&mut self) -> Result<Self::Fence, SelectionError>;
    /// Prove the admitted unit and binary identity still holds, with the
    /// fence taken and before anything is published.
    ///
    /// # Errors
    /// Names what changed.
    fn recheck_before_commit(&mut self) -> Result<(), RecheckReason>;
    /// Publish once with both guards held: the selection, or `None` to
    /// remove the record, which makes the host a default host.
    ///
    /// # Errors
    /// An error means this call did not publish. A rename followed by a
    /// failed sync instead returns [`AtomicWrite::VisibleNotDurable`].
    fn commit(
        &mut self,
        writer: &Self::Writer,
        fence: &Self::Fence,
        selection: Option<Selection>,
    ) -> Result<AtomicWrite, SelectionError>;
    /// Prove the identity again after publication, before the service starts.
    ///
    /// # Errors
    /// Names what changed.
    fn recheck_before_start(&mut self) -> Result<(), RecheckReason>;
    /// Start the supported units and observe readiness within a fixed budget.
    /// Return a selection only if a trusted daemon actually reports it ready.
    ///
    /// # Errors
    /// Returns a restart or readiness failure without changing the selection.
    fn restart_and_observe(
        &mut self,
        requested: Selection,
    ) -> Result<Option<Selection>, PendingReason>;
    /// Start the units a stop took down, for the selection that is still
    /// published. Called with the fence released and the writer held.
    ///
    /// # Errors
    /// Names why the prior state could not be restored.
    fn resume(&mut self) -> Result<(), ResumeReason>;
    /// Settle both units again after a failed resume. A successful earlier
    /// stop does not prove either unit is still stopped after a start request.
    fn units_after_failed_resume(&mut self) -> UnitsAfterFailedResume;
}

/// Why an install was not admitted for a backend change.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PlatformReason {
    /// Not the supported platform and stock service layout.
    #[error("not the supported inference backend platform and service layout")]
    Unsupported,
    /// The receipt, the daemon image or a unit file could not be verified.
    #[error("the inference backend package could not be verified")]
    Unverified,
    /// A package transaction, a pending reload or a job holds the manager.
    #[error("the service manager or package database is busy")]
    Busy,
}

/// Why the camera-free LiteRT check refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PreflightReason {
    /// This build or host cannot offer the LiteRT backend.
    #[error("the LiteRT backend is unavailable here")]
    Unavailable,
    /// The runtime or a model is missing or does not match its pin.
    #[error("the LiteRT payload is missing or does not match its pin")]
    InvalidPayload,
    /// The host's configuration conflicts with the payload contract.
    #[error("the host configuration conflicts with the LiteRT payload contract")]
    Incompatible,
    /// The models did not load or failed the smoke check.
    #[error("the LiteRT models did not load")]
    Failed,
}

/// Why the socket and service could not be proven quiescent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum QuiesceReason {
    /// The units were no longer in an admitted state before a stop was sent.
    #[error("the units changed state before the stop")]
    StateChanged,
    /// The stop request itself failed.
    #[error("the stop request failed")]
    StopFailed,
    /// Something is still running or pending after the stop.
    #[error("a unit is still running or has a pending job")]
    StillRunning,
    /// The state of the units could not be observed.
    #[error("the unit state could not be observed")]
    Unverifiable,
}

/// Why the admitted identity no longer holds at a recheck.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RecheckReason {
    /// A loaded unit or drop-in differs from the admitted ones.
    #[error("the loaded units changed")]
    UnitsChanged,
    /// The effective unit layout could not be admitted.
    #[error("the loaded units could not be verified for restart")]
    LayoutUnverified,
    /// The installed daemon image differs from the admitted one.
    #[error("the installed daemon changed")]
    BinaryChanged,
    /// The receipt or executable identity could not be established.
    #[error("the installed daemon could not be verified")]
    IdentityUnverified,
    /// A package transaction, a pending reload or a job appeared.
    #[error("the service manager or package database became busy")]
    ManagerBusy,
}

/// Why the units a stop took down could not be started again.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ResumeReason {
    /// A bounded recheck could not establish that a restart was safe.
    #[error("restart prerequisites could not be verified: {0}")]
    Recheck(RecheckReason),
    /// The start request failed.
    #[error("the start request failed")]
    StartFailed,
    /// The start was accepted, but the service did not come up.
    #[error("the service did not come up")]
    NotRunning,
}

/// What a failed resume leaves behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum UnitsAfterFailedResume {
    /// Both units are still proven stopped after the failed resume.
    #[error("are stopped")]
    Stopped,
    /// At least one unit may still be running after the failed resume.
    #[error("may be stopped or still running")]
    Unproven,
}

/// Why a published selection has not been confirmed active.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PendingReason {
    /// The selected daemon failed to start.
    #[error("daemon startup failed")]
    StartupFailed,
    /// There was no ready reply matching both the backend and the generation.
    #[error("selected generation is not confirmed ready")]
    NotConfirmed,
    /// The prerequisites for starting the saved selection were not verified.
    #[error("restart was not attempted: {0}")]
    InstallChanged(RecheckReason),
}

/// Refusal, or a published configuration that was not confirmed ready.
#[derive(Debug, thiserror::Error)]
pub enum ActivationError {
    /// The operation requires effective UID zero.
    #[error("changing the inference backend requires root")]
    Unauthorized,
    /// The administrator did not confirm recovery access.
    #[error("confirm password sign-in and administrator recovery with --yes")]
    AcknowledgementRequired,
    /// The install or effective service configuration was not admitted.
    #[error("inference backend change is not admitted: {0}")]
    UnsupportedPlatform(PlatformReason),
    /// The writer lock could not be acquired.
    #[error("cannot serialize the inference backend change: {0}")]
    Writer(#[source] SelectionError),
    /// The selector was unreadable, untrusted, or invalid for this operation.
    #[error("cannot read the current inference backend selection: {0}")]
    ReadSelection(#[source] SelectionError),
    /// Fresh generation creation failed, or the generation was empty or one
    /// the host already uses.
    #[error("cannot choose a fresh inference backend generation: {0}")]
    Generation(#[source] io::Error),
    /// Package coordination or the admission under its locks refused.
    #[error("cannot prepare the inference backend change: {0}")]
    Preparation(PlatformReason),
    /// LiteRT did not pass the camera-free check.
    #[error("LiteRT payload preflight failed: {0}")]
    Preflight(PreflightReason),
    /// The socket and service could not both be stopped and verified.
    #[error("could not verify that the inference socket and daemon stopped: {0}")]
    Quiescence(QuiesceReason),
    /// A competing daemon holds the lease, or the lease cannot be secured.
    #[error("cannot fence the running inference engine: {0}")]
    EngineFence(#[source] SelectionError),
    /// The admitted prerequisites did not hold before publication.
    #[error("the inference backend recheck failed: {0}")]
    Recheck(RecheckReason),
    /// Publication failed before the selector was rewritten.
    #[error("inference backend selection was not published: {0}")]
    Publish(#[source] SelectionError),
    /// The rename succeeded but the directory sync did not.
    #[error("inference backend selection was published but durability is unconfirmed: {sync}")]
    VisibleNotDurable {
        /// The failed directory sync.
        #[source]
        sync: io::Error,
        /// Readback performed under both guards. Never infer the value on error.
        observed: Result<Selection, SelectionError>,
    },
    /// The selector is durable, but starting it or confirming readiness failed.
    #[error("inference backend selection is saved but not confirmed active: {reason}")]
    Pending {
        /// Saved backend and generation, not a claim about the daemon.
        selection: Selection,
        /// Why the active generation could not be confirmed.
        reason: PendingReason,
    },
    /// The switch was refused after the stop began, and the prior selection
    /// could not be restarted. `units` says what the resume left.
    #[error("the inference backend change was refused ({refused}) and the prior selection could not be restarted ({reason}); the inference socket and daemon {units}, and password sign-in still works")]
    ResumeFailed {
        /// The refusal that ended the switch.
        refused: Box<ActivationError>,
        /// Why the units did not come back.
        reason: ResumeReason,
        /// What could be established after the failed resume.
        units: UnitsAfterFailedResume,
    },
}

/// Stop, publish, start, and confirm a machine-wide backend change.
///
/// There is no automatic retry or rollback. Hybrid is the absence of a
/// record: restoring it removes the record, needs no LiteRT payload, no valid
/// old record and no responsive old daemon, and is a no-op on a host that is
/// already default. A refusal after the stop began resumes the prior
/// selection; after publication nothing is resumed or rolled back.
///
/// # Errors
/// Returns the refused stage; a failed resume, which says whether the units
/// were proven stopped after the resume attempt; or the
/// saved or read-back selection when a publication or
/// readiness result is uncertain.
pub fn activate(
    ops: &mut impl ActivationOps,
    target: Backend,
    acknowledged: bool,
) -> Result<Selection, ActivationError> {
    if !ops.authorized() {
        return Err(ActivationError::Unauthorized);
    }
    if !acknowledged {
        return Err(ActivationError::AcknowledgementRequired);
    }
    ops.supported_platform()
        .map_err(ActivationError::UnsupportedPlatform)?;
    let writer = ops.lock_writer().map_err(ActivationError::Writer)?;
    let previous = match ops.read_selection() {
        Ok(selection) => Some(selection),
        Err(SelectionError::Invalid) if target == Backend::Hybrid => None,
        Err(error) => return Err(ActivationError::ReadSelection(error)),
    };
    // The default backend is the absence of a record. A host that is already
    // default has nothing to change, and no unit is touched.
    if target == Backend::Hybrid && previous == Some(Selection::default()) {
        return Ok(Selection::default());
    }
    let selection = if target == Backend::Hybrid {
        // No generation is drawn for a removal, and nothing is reused.
        Selection::default()
    } else {
        let generation = ops.new_generation().map_err(ActivationError::Generation)?;
        if generation == [0; 16] || previous.is_some_and(|old| generation == old.generation) {
            return Err(ActivationError::Generation(io::Error::other(
                "empty or reused generation",
            )));
        }
        Selection {
            backend: target,
            generation,
        }
    };
    ops.prepare().map_err(ActivationError::Preparation)?;
    if target == Backend::LiteRt {
        ops.check_litert_payload()
            .map_err(ActivationError::Preflight)?;
    }
    // From here on a stop was asked for: every refusal below resumes.
    if let Err(reason) = ops.quiesce() {
        return Err(stopped(ops, ActivationError::Quiescence(reason)));
    }
    let fence = match ops.fence_engines() {
        Ok(fence) => fence,
        Err(error) => return Err(stopped(ops, ActivationError::EngineFence(error))),
    };
    let published = match ops.recheck_before_commit() {
        Err(reason) => {
            // A daemon needs its shared lease to come back.
            drop(fence);
            return Err(stopped(ops, ActivationError::Recheck(reason)));
        }
        Ok(()) => ops.commit(
            &writer,
            &fence,
            (target == Backend::LiteRt).then_some(selection),
        ),
    };
    let published = match published {
        Ok(published) => published,
        Err(error) => {
            // Nothing was published by this call, and a resume needs the
            // shared lease the fence excludes.
            drop(fence);
            return Err(stopped(ops, ActivationError::Publish(error)));
        }
    };
    match published {
        AtomicWrite::Durable => {}
        // Published, but not known durable: read back under both guards and
        // report. Nothing is resumed, retried or rolled back afterwards.
        AtomicWrite::VisibleNotDurable(sync) => {
            let observed = ops.read_selection();
            return Err(ActivationError::VisibleNotDurable { sync, observed });
        }
    }
    // The daemon needs its shared engine lease to start. The separate writer
    // lock still excludes another admin through readiness confirmation.
    drop(fence);
    if let Err(reason) = ops.recheck_before_start() {
        return Err(ActivationError::Pending {
            selection,
            reason: PendingReason::InstallChanged(reason),
        });
    }
    match ops.restart_and_observe(selection) {
        Ok(Some(active)) if active == selection => Ok(selection),
        Ok(_) => Err(ActivationError::Pending {
            selection,
            reason: PendingReason::NotConfirmed,
        }),
        Err(reason) => Err(ActivationError::Pending { selection, reason }),
    }
}

/// A refusal after a stop began returns the host to its prior selection
/// through an ordered resume. A failed resume is its own outcome and says
/// what the resume attempt left, rather than inferring it from the old stop.
fn stopped<O: ActivationOps>(ops: &mut O, refused: ActivationError) -> ActivationError {
    match ops.resume() {
        Ok(()) => refused,
        Err(reason) => ActivationError::ResumeFailed {
            units: ops.units_after_failed_resume(),
            refused: Box::new(refused),
            reason,
        },
    }
}
