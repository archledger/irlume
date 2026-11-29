// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! One receipt per phase, `receipt.<ordinal>`: the phase's outcome, its
//! counts and one line per frame with the frame's digest, never its pixels.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::operation::PhaseKind;
use crate::sha256::hex;

/// One frame of a receipt: metadata and the SHA-256 of its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptFrame {
    /// The driver's or the helper's sequence number.
    pub sequence: u32,
    /// `CLOCK_MONOTONIC` nanoseconds at completion.
    pub timestamp: u64,
    /// SHA-256 of the frame bytes.
    pub digest: [u8; 32],
}

/// The counts only an IR phase has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrCounts {
    /// Frames requeued while an armed burst waited for clearance.
    pub pre_arm: u32,
    /// Frames dequeued first after the strobe write of 1.
    pub partial: u32,
    /// Sequence numbers skipped in the stream.
    pub gaps: u32,
    /// Chunks whose padding bits are not zero.
    pub padding_chunks: u32,
    /// This burst issued the strobe write of 1, whether it then completed
    /// or refused; never set only because the schedule asked for an arm.
    pub armed: bool,
    /// The ordinal has `fmt` states. The receipt is written before they are
    /// compared, after `phase-confirmed`; a mismatch then holds, so
    /// `formats checked` says the phase has fmt states, not that they
    /// matched.
    pub formats_checked: bool,
}

/// What one phase leaves on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// 1 to 3.
    pub ordinal: u8,
    pub kind: PhaseKind,
    /// `done` or `refused-at-<step>`.
    pub outcome: String,
    /// The frames, in order.
    pub frames: Vec<ReceiptFrame>,
    /// The IR counts; `None` for an RGB phase.
    pub ir: Option<IrCounts>,
}

impl Receipt {
    /// The receipt's lines, each without its newline.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let kind = match self.kind {
            PhaseKind::Rgb => "rgb",
            PhaseKind::Ir => "ir",
        };
        let mut lines = vec![
            "receipt v1".to_owned(),
            format!("phase {} {kind}", self.ordinal),
            format!("outcome {}", self.outcome),
            format!("frames {}", self.frames.len()),
        ];
        if let Some(ir) = &self.ir {
            lines.push(format!("pre-arm {}", ir.pre_arm));
            lines.push(format!("partial {}", ir.partial));
            lines.push(format!("gaps {}", ir.gaps));
            lines.push(format!("padding-chunks {}", ir.padding_chunks));
            lines.push(format!("armed {}", u8::from(ir.armed)));
            let formats = if ir.formats_checked {
                "checked"
            } else {
                "unchecked"
            };
            lines.push(format!("formats {formats}"));
        }
        for frame in &self.frames {
            lines.push(format!(
                "frame {} {} {}",
                frame.sequence,
                frame.timestamp,
                hex(&frame.digest)
            ));
        }
        lines
    }
}

/// Whether `line` matches `^[a-z0-9 .:_=-]+$`.
fn receipt_line(line: &str) -> bool {
    !line.is_empty()
        && line
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b" .:_=-".contains(&b))
}

/// Writes `receipt` to `dir/receipt.<ordinal>` with `create_new` and mode
/// `0600`, then syncs the file.
///
/// # Errors
///
/// `InvalidInput` when a line would not match `^[a-z0-9 .:_=-]+$`;
/// `AlreadyExists` when the receipt is there; the write or sync error.
pub fn write_receipt(dir: &Path, ordinal: u8, receipt: &Receipt) -> io::Result<()> {
    let lines = receipt.lines();
    if !lines.iter().all(|line| receipt_line(line)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a receipt line is outside its character set",
        ));
    }
    let mut body = lines.join("\n");
    body.push('\n');
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(format!("receipt.{ordinal}")))?;
    // The umask can only narrow the creation mode; make it exact.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(body.as_bytes())?;
    file.sync_all()
}
