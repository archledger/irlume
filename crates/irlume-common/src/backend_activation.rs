// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Backend activation ordering, independent of the installed service manager.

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
    fn supported_platform(&mut self) -> bool;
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
    /// Run the camera-free check on the admitted binary and service configuration.
    fn check_litert_payload(&mut self) -> bool;
    /// Stop and verify both the socket and service are quiescent.
    fn quiesce(&mut self) -> bool;
    /// Acquire the exclusive engine lease before any write. Never wait
    /// indefinitely for a racing or lingering daemon.
    ///
    /// # Errors
    /// Refuses on contention or inability to establish the trusted fence.
    fn fence_engines(&mut self) -> Result<Self::Fence, SelectionError>;
    /// Publish once with both guards held.
    ///
    /// # Errors
    /// An error means this call did not publish. A rename followed by a
    /// failed sync instead returns [`AtomicWrite::VisibleNotDurable`].
    fn commit(
        &mut self,
        writer: &Self::Writer,
        fence: &Self::Fence,
        selection: Selection,
    ) -> Result<AtomicWrite, SelectionError>;
    /// Start the supported units and observe readiness within a fixed budget.
    /// Return a selection only if a trusted daemon actually reports it ready.
    ///
    /// # Errors
    /// Returns a restart or readiness failure without changing the selection.
    fn restart_and_observe(
        &mut self,
        requested: Selection,
    ) -> Result<Option<Selection>, PendingReason>;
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
    #[error("unsupported inference backend service layout")]
    UnsupportedPlatform,
    /// The writer lock could not be acquired.
    #[error("cannot serialize the inference backend change: {0}")]
    Writer(#[source] SelectionError),
    /// The selector was unreadable, untrusted, or invalid for this operation.
    #[error("cannot read the current inference backend selection: {0}")]
    ReadSelection(#[source] SelectionError),
    /// Fresh generation creation failed.
    #[error("cannot choose a fresh inference backend generation: {0}")]
    Generation(#[source] io::Error),
    /// LiteRT did not pass the camera-free check.
    #[error("LiteRT payload preflight failed")]
    Preflight,
    /// The socket and service could not both be stopped and verified.
    #[error("could not verify that the inference socket and daemon stopped")]
    Quiescence,
    /// A competing daemon holds the lease, or the lease cannot be secured.
    #[error("cannot fence the running inference engine: {0}")]
    EngineFence(#[source] SelectionError),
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
}

/// Stop, publish, start, and confirm a machine-wide backend change.
///
/// There is no automatic retry or rollback. Hybrid recovery does not require
/// a working LiteRT payload, a valid old record, or a responsive old daemon.
///
/// # Errors
/// Returns the refused stage or the saved/read-back selection when a
/// publication or readiness result is uncertain.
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
    if !ops.supported_platform() {
        return Err(ActivationError::UnsupportedPlatform);
    }
    let writer = ops.lock_writer().map_err(ActivationError::Writer)?;
    let previous = match ops.read_selection() {
        Ok(selection) => Some(selection),
        Err(SelectionError::Invalid) if target == Backend::Hybrid => None,
        Err(error) => return Err(ActivationError::ReadSelection(error)),
    };
    let generation = ops.new_generation().map_err(ActivationError::Generation)?;
    if generation == [0; 16] || previous.is_some_and(|old| generation == old.generation) {
        return Err(ActivationError::Generation(io::Error::other(
            "empty or reused generation",
        )));
    }
    let selection = Selection {
        backend: target,
        generation,
    };
    if target == Backend::LiteRt && !ops.check_litert_payload() {
        return Err(ActivationError::Preflight);
    }
    if !ops.quiesce() {
        return Err(ActivationError::Quiescence);
    }
    let fence = ops.fence_engines().map_err(ActivationError::EngineFence)?;
    match ops
        .commit(&writer, &fence, selection)
        .map_err(ActivationError::Publish)?
    {
        AtomicWrite::Durable => {}
        AtomicWrite::VisibleNotDurable(sync) => {
            let observed = ops.read_selection();
            return Err(ActivationError::VisibleNotDurable { sync, observed });
        }
    }
    // The daemon needs a shared engine lease to start. The separate writer
    // lock still excludes another admin through readiness confirmation.
    drop(fence);
    match ops.restart_and_observe(selection) {
        Ok(Some(active)) if active == selection => Ok(selection),
        Ok(_) => Err(ActivationError::Pending {
            selection,
            reason: PendingReason::NotConfirmed,
        }),
        Err(reason) => Err(ActivationError::Pending { selection, reason }),
    }
}
