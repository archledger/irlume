// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The lab guest's full-operation worker, staged as `/lab/capture-worker`.

use std::process::ExitCode;

use irlume_book2_lab_capture::worker::run_guest;

fn main() -> ExitCode {
    ExitCode::from(run_guest())
}
