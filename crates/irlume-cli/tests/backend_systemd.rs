// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The systemd 252 manager adapter against the published Bookworm capture.
//! Nothing here runs a real `busctl`, `systemctl` or `dpkg`: the scripted
//! manager answers every call from `fixtures/backend-bookworm-252.json`.

#[path = "backend_systemd/admission.rs"]
mod admission;
#[path = "../src/backend_systemd.rs"]
#[allow(
    dead_code,
    reason = "the replay uses Host, not the installed manager or runner"
)]
mod backend_systemd;
#[path = "backend_systemd/plumbing.rs"]
mod plumbing;
#[path = "backend_systemd/scripted.rs"]
mod scripted;
#[path = "backend_systemd/transaction.rs"]
mod transaction;
