// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Transaction-local credentials and the one-shot session-delivery guard.
//!
//! Safety obligations for `pamlume` module data (`STASH_KEY`):
//! - Keep `PAM_SERVICE` fixed from handle creation through `pam_end` by default
//!   and never reload handlers.
//! - Control every reader and writer of `STASH_KEY` on the handle; only
//!   `slot()` populates it with this exact build's `Box<Slot>`, ABI and
//!   allocator. Audit any transport intermediary for opaque forwarding of the
//!   exact pointer, status, ownership and exactly-once cleanup semantics.
//! - Keep this module, allocator, matching cleanup and all dependencies
//!   continuously resident from before the first typed access (including a
//!   miss) until final cleanup returns (`DF_1_NODELETE` alone is insufficient).
//! - Keep the static key and callback arguments independent of replaced
//!   storage; exclude concurrent or recursive handle access (including from
//!   destructors and panic hooks), invalid thread transfer and pre-exec
//!   fork-child use (including `pam_end`). `Slot` drops quietly without calling
//!   PAM or relying on other keys.
//! - Sole terminal-assignment exception: one of the qualified x86-64 glibc
//!   Linux-PAM 1.7.x runtime builds (Arch `1.7.3-1` / glibc
//!   `2.44+r95+ga19add984c22-1`, Fedora 44 `1.7.2-2.fc44` / glibc
//!   `2.43-9.fc44.x86_64`, Debian testing `1.7.0-8` / glibc `2.43-7`, or
//!   Ubuntu 26.10 `1.7.0-5ubuntu4` / glibc `2.44-1ubuntu2.1`), verified loaded
//!   module identity, `DF_1_NODELETE` plus continuous independent residency,
//!   one owning thread from creation through `pam_end`, earlier helpers
//!   finished before the first registration attempt, no child access ever and
//!   no fork/spawn from that attempt through `pam_end`. Allow at most one
//!   service assignment attempt per handle after successful registration inside
//!   the already selected final dispatch before callback entry, with no
//!   overlapping borrow or context. After any attempt (even unchanged or
//!   refused), permit only inspection, consumption for discard and quiet
//!   cleanup (no registration, replacement, conversation or effect) and go
//!   directly to `pam_end` on every outcome.

use super::{Pam, PamError};
use irlume_common::{KeyringSecretKind, SecretBytes};
use std::ffi::CStr;
use std::sync::{Arc, Mutex};

const STASH_KEY: &CStr = c"pam_irlume_session_v2";

#[derive(PartialEq, Eq)]
struct Binding {
    user: String,
    service: String,
}

impl Binding {
    fn read(pamh: &Pam, user: &str) -> Result<Self, PamError> {
        let service = pamh.service()?;
        if user.is_empty() || service.is_empty() {
            return Err(PamError::SYSTEM_ERR);
        }
        Ok(Self {
            user: user.to_owned(),
            service,
        })
    }
}

#[derive(Default)]
pub(super) struct Secrets {
    pub(super) released: Option<(SecretBytes, KeyringSecretKind)>,
    pub(super) password: Option<SecretBytes>,
}

#[derive(Default)]
struct State {
    binding: Option<Binding>,
    secrets: Secrets,
    consumed: bool,
}

// Only the Arc is cloned. State owns the zeroizing buffers and marking them
// consumed needs no further registration.
#[derive(Clone, Default)]
struct Slot(Arc<Mutex<State>>);

fn existing(pamh: &Pam) -> Result<Option<Slot>, PamError> {
    // SAFETY: Under the module-level ownership, residency and transport
    // obligations above, every present entry is the exact live, aligned
    // Box<Slot> from slot(). No mutation, replacement, cleanup or re-entry
    // overlaps Slot::clone, and no borrowed reference escapes the closure.
    unsafe { pamh.ctx.borrow_mut().with_data(STASH_KEY, Slot::clone) }
        .map_err(|_| PamError::SYSTEM_ERR)
}

fn slot(pamh: &Pam) -> Result<Slot, PamError> {
    if let Some(slot) = existing(pamh)? {
        return Ok(slot);
    }
    let slot = Slot::default();
    // SAFETY: Sole registration path after confirmed absence under the
    // module-level obligations above (unreachable after a terminal service
    // assignment attempt because prior successful registration and exclusive
    // control are required). Linux-PAM preserves the exact pointer and cleans
    // it once on success without retaining or cleaning a rejected candidate;
    // Slot drops quietly without PAM calls or other keys.
    unsafe { pamh.ctx.borrow_mut().set_data(STASH_KEY, slot.clone()) }
        .map_err(|_| PamError::SYSTEM_ERR)?;
    Ok(slot)
}

/// Discard credentials from the previous primary authentication attempt.
pub(super) fn reset(pamh: &Pam) -> Result<(), PamError> {
    if let Some(slot) = existing(pamh)? {
        *slot.0.lock().map_err(|_| PamError::SYSTEM_ERR)? = State::default();
    }
    Ok(())
}

pub(super) fn clear_password(pamh: &Pam) -> Result<(), PamError> {
    if let Some(slot) = existing(pamh)? {
        slot.0
            .lock()
            .map_err(|_| PamError::SYSTEM_ERR)?
            .secrets
            .password = None;
    }
    Ok(())
}

fn store(
    pamh: &Pam,
    user: &str,
    secret: SecretBytes,
    kind: Option<KeyringSecretKind>,
) -> Result<(), PamError> {
    let binding = Binding::read(pamh, user)?;
    let slot = slot(pamh)?;
    let mut state = slot.0.lock().map_err(|_| PamError::SYSTEM_ERR)?;
    if state.consumed || state.binding.as_ref().is_some_and(|old| old != &binding) {
        *state = State {
            consumed: true,
            ..State::default()
        };
        return Err(PamError::SYSTEM_ERR);
    }
    state.binding = Some(binding);
    match kind {
        Some(kind) => state.secrets.released = Some((secret, kind)),
        None => state.secrets.password = Some(secret),
    }
    Ok(())
}

pub(super) fn store_released(
    pamh: &Pam,
    user: &str,
    secret: &SecretBytes,
    kind: KeyringSecretKind,
) -> bool {
    store(pamh, user, secret.clone(), Some(kind)).is_ok()
}

pub(super) fn store_password(pamh: &Pam, user: &str, password: SecretBytes) {
    let _ = store(pamh, user, password, None);
}

/// Mark this session consumed before any reseal, request or delivery.
pub(super) fn take(pamh: &Pam, user: &str) -> Result<Option<Secrets>, PamError> {
    let slot = slot(pamh)?;
    let mut state = slot.0.lock().map_err(|_| PamError::SYSTEM_ERR)?;
    let previous = std::mem::replace(
        &mut *state,
        State {
            consumed: true,
            ..State::default()
        },
    );
    drop(state);
    let binding = Binding::read(pamh, user)?;
    if previous.consumed || previous.binding.is_some_and(|old| old != binding) {
        return Ok(None);
    }
    Ok(Some(previous.secrets))
}

pub(super) fn close(pamh: &Pam) {
    if let Ok(Some(slot)) = existing(pamh) {
        if let Ok(mut state) = slot.0.lock() {
            *state = State {
                consumed: true,
                ..State::default()
            };
        }
    }
}
