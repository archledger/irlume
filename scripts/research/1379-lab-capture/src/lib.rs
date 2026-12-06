// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

pub mod channel;
pub mod dev;
pub mod helper;
pub mod ip3y;
pub mod ir;
pub mod journal;
pub mod operation;
pub mod receipts;
pub mod reservation;
pub mod rgb_phase;
pub mod sha256;
pub mod topology;
pub mod uapi;
pub mod worker;

#[cfg(test)]
#[expect(
    clippy::duplicated_attributes,
    reason = "testing.rs repeats cfg(test) so the environment guard skips it"
)]
mod testing;
