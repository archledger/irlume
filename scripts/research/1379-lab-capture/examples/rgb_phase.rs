// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The lab guest's RGB phase launcher, staged as `/lab/rgb-phase`. The
//! supervisor starts it with the parameter line on descriptor 3; it runs the
//! helper once and writes one result line to descriptor 1, the helper's
//! stderr to descriptor 2, and exits as `rgb_phase` decides.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::FromRawFd;
use std::process::ExitCode;

use irlume_book2_lab_capture::rgb_phase::{
    lab_launch, parse_params, read_param_line, refused, run_rgb_phase, Refusal, EXIT_OTHER,
};

/// The descriptor the parameter line arrives on.
const PARAMS_FD: i32 = 3;

fn main() -> ExitCode {
    // SAFETY: F_GETFD takes no pointer; it only asks whether the descriptor is open.
    let open = unsafe { libc::fcntl(PARAMS_FD, libc::F_GETFD) } >= 0;
    let result = if open {
        // SAFETY: descriptor 3 is open (checked above) and is the supervisor's
        // parameter pipe; nothing else in this process uses or closes it.
        let mut params = unsafe { File::from_raw_fd(PARAMS_FD) };
        let read = read_param_line(&mut params).and_then(|line| parse_params(&line));
        drop(params);
        match read {
            Ok(params) => run_rgb_phase(&params, &lab_launch()),
            Err(refusal) => refused(0, &refusal),
        }
    } else {
        refused(0, &Refusal::Params("descriptor"))
    };
    // Best effort: the supervisor judges the records, not this text.
    let _ = io::stderr().write_all(&result.stderr);
    let mut out = io::stdout().lock();
    if writeln!(out, "{}", result.line)
        .and_then(|()| out.flush())
        .is_err()
    {
        return ExitCode::from(EXIT_OTHER);
    }
    ExitCode::from(result.status)
}
