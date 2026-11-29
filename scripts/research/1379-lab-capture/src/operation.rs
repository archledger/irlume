// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The supervisor's operation line: `operation v1`, then one `key=value`
//! token per field, in [`FIELDS`] order.
//!
//! [`Operation`] keeps the line it was parsed from, so [`Operation::digest`]
//! is the SHA-256 of exactly the bytes passed to [`parse_operation`].

use std::fmt;
use std::path::PathBuf;

use crate::sha256;

/// The whole line's cap, checked before any field.
pub const MAX_LINE: usize = 512;

/// The fields of the operation line, in their required order.
pub const FIELDS: [&str; 19] = [
    "route",
    "nonce",
    "reservation",
    "journal",
    "helper",
    "armed",
    "rgb-mode",
    "rgb-frames",
    "rgb-deadline-ms",
    "ir-frames",
    "ir-exposure",
    "ir-gain",
    "ir-first-frame-ms",
    "ir-frame-ms",
    "clearance-ms",
    "phase-confirm-ms",
    "ports-ms",
    "control-ms",
    "helper-uid",
];

/// The phase order: `rgb-ir-rgb` or `ir-rgb-ir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    RgbIrRgb,
    IrRgbIr,
}

/// The RGB helper's capture mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbMode {
    Sim1280x960,
    Unit1280x960,
    Unit640x480,
}

/// What a phase captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseKind {
    Rgb,
    Ir,
}

/// One phase of an operation: its ordinal (1 to 3), kind, and whether its
/// IR burst arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Phase {
    pub ordinal: u8,
    pub kind: PhaseKind,
    pub armed: bool,
}

/// A parsed operation line. Each field holds the value of the line's field
/// of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub route: Route,
    pub nonce: String,
    pub reservation: PathBuf,
    pub journal: PathBuf,
    pub helper: PathBuf,
    /// The armed IR ordinals, ascending; empty for `none`.
    pub armed: Vec<u8>,
    pub rgb_mode: RgbMode,
    pub rgb_frames: u32,
    pub rgb_deadline_ms: u32,
    pub ir_frames: u32,
    pub ir_exposure: i32,
    pub ir_gain: i32,
    pub ir_first_frame_ms: u32,
    pub ir_frame_ms: u32,
    pub clearance_ms: u32,
    pub phase_confirm_ms: u32,
    pub ports_ms: u32,
    pub control_ms: u32,
    pub helper_uid: u32,
    /// The line as received, the input of [`Operation::digest`].
    line: String,
}

impl Operation {
    /// The SHA-256 of the line this operation was parsed from.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256::digest(self.line.as_bytes())
    }

    /// The three phases in order, with their kinds and armed flags.
    #[must_use]
    pub fn phases(&self) -> [Phase; 3] {
        let [first, second, third] = self.route.kinds();
        [(1, first), (2, second), (3, third)].map(|(ordinal, kind)| Phase {
            ordinal,
            kind,
            armed: self.armed.contains(&ordinal),
        })
    }
}

impl Route {
    const fn kinds(self) -> [PhaseKind; 3] {
        match self {
            Self::RgbIrRgb => [PhaseKind::Rgb, PhaseKind::Ir, PhaseKind::Rgb],
            Self::IrRgbIr => [PhaseKind::Ir, PhaseKind::Rgb, PhaseKind::Ir],
        }
    }
}

/// Why an operation line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationError {
    /// More than [`MAX_LINE`] bytes.
    TooLong,
    /// A byte outside printable ASCII.
    NotPrintable,
    /// The line does not start with `operation v1`.
    Header,
    /// A token without `=`, or an empty token from a doubled, leading or
    /// trailing space.
    Malformed,
    /// A key not in [`FIELDS`].
    UnknownField,
    /// A field given twice.
    Repeated(&'static str),
    /// A field absent; the first in [`FIELDS`] order.
    Missing(&'static str),
    /// The first position whose field is not the one [`FIELDS`] puts there.
    Misordered(&'static str),
    /// A value outside its field's spelling or range.
    Invalid(&'static str),
}

impl OperationError {
    /// The refusal as an `operation-refused` reason, matching
    /// `[a-z0-9-]{1,64}`.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::TooLong => "too-long".into(),
            Self::NotPrintable => "not-printable".into(),
            Self::Header => "bad-header".into(),
            Self::Malformed => "malformed-field".into(),
            Self::UnknownField => "unknown-field".into(),
            Self::Repeated(field) => format!("repeated-{field}"),
            Self::Missing(field) => format!("missing-{field}"),
            Self::Misordered(field) => format!("misordered-{field}"),
            Self::Invalid(field) => format!("invalid-{field}"),
        }
    }
}

impl fmt::Display for OperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason())
    }
}

impl std::error::Error for OperationError {}

/// Parses the operation line, without its newline.
///
/// # Errors
///
/// Returns the first refusal: the line cap and printable check, then the
/// header and the field names, order and presence, then each value in
/// field order.
pub fn parse_operation(line: &str) -> Result<Operation, OperationError> {
    if line.len() > MAX_LINE {
        return Err(OperationError::TooLong);
    }
    if !line.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(OperationError::NotPrintable);
    }
    let mut tokens = line.split(' ');
    if tokens.next() != Some("operation") || tokens.next() != Some("v1") {
        return Err(OperationError::Header);
    }
    let mut fields: Vec<(usize, &str)> = Vec::with_capacity(FIELDS.len());
    for token in tokens {
        let (key, value) = token.split_once('=').ok_or(OperationError::Malformed)?;
        let index = FIELDS
            .iter()
            .position(|field| *field == key)
            .ok_or(OperationError::UnknownField)?;
        if fields.iter().any(|&(seen, _)| seen == index) {
            return Err(OperationError::Repeated(FIELDS[index]));
        }
        fields.push((index, value));
    }
    for (index, field) in FIELDS.iter().enumerate() {
        if !fields.iter().any(|&(seen, _)| seen == index) {
            return Err(OperationError::Missing(field));
        }
    }
    // Every field is present exactly once, so the first position that holds
    // another field is out of order.
    for (position, &(index, _)) in fields.iter().enumerate() {
        if index != position {
            return Err(OperationError::Misordered(FIELDS[position]));
        }
    }
    // Every field is now present once, so the lookup always finds it.
    let value = |field: &str| {
        fields
            .iter()
            .find(|&&(index, _)| FIELDS[index] == field)
            .map_or("", |&(_, value)| value)
    };
    let route = match value("route") {
        "rgb-ir-rgb" => Route::RgbIrRgb,
        "ir-rgb-ir" => Route::IrRgbIr,
        _ => return Err(OperationError::Invalid("route")),
    };
    let nonce = value("nonce");
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(OperationError::Invalid("nonce"));
    }
    let num = |field, min, max| number(field, value(field), min, max);
    let ms = |field| num(field, 1, 600_000);
    let exposure = |field| {
        num(field, 1, 100_000)
            .and_then(|v| i32::try_from(v).map_err(|_| OperationError::Invalid(field)))
    };
    let path = |field| absolute_path(field, value(field));
    Ok(Operation {
        route,
        nonce: nonce.to_owned(),
        reservation: path("reservation")?,
        journal: path("journal")?,
        helper: path("helper")?,
        armed: armed_ordinals(value("armed"), route)?,
        rgb_mode: match value("rgb-mode") {
            "sim-1280x960" => RgbMode::Sim1280x960,
            "unit-1280x960" => RgbMode::Unit1280x960,
            "unit-640x480" => RgbMode::Unit640x480,
            _ => return Err(OperationError::Invalid("rgb-mode")),
        },
        rgb_frames: num("rgb-frames", 1, 64)?,
        rgb_deadline_ms: ms("rgb-deadline-ms")?,
        ir_frames: num("ir-frames", 1, 64)?,
        ir_exposure: exposure("ir-exposure")?,
        ir_gain: exposure("ir-gain")?,
        ir_first_frame_ms: ms("ir-first-frame-ms")?,
        ir_frame_ms: ms("ir-frame-ms")?,
        clearance_ms: ms("clearance-ms")?,
        phase_confirm_ms: ms("phase-confirm-ms")?,
        ports_ms: ms("ports-ms")?,
        control_ms: ms("control-ms")?,
        // u32::MAX is (uid_t)-1, which names no user.
        helper_uid: num("helper-uid", 0, u32::MAX - 1)?,
        line: line.to_owned(),
    })
}

/// A decimal in `min..=max`, spelled without sign or leading zero.
fn number(field: &'static str, value: &str, min: u32, max: u32) -> Result<u32, OperationError> {
    let canonical = !value.is_empty()
        && value.bytes().all(|c| c.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    canonical
        .then(|| value.parse::<u32>().ok())
        .flatten()
        .filter(|v| (min..=max).contains(v))
        .ok_or(OperationError::Invalid(field))
}

/// An absolute path of at most 100 bytes from `[A-Za-z0-9._/-]`.
fn absolute_path(field: &'static str, value: &str) -> Result<PathBuf, OperationError> {
    let ok = value.starts_with('/')
        && value.len() <= 100
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'));
    if ok {
        Ok(PathBuf::from(value))
    } else {
        Err(OperationError::Invalid(field))
    }
}

/// `none`, or IR ordinals of `route`, comma separated and strictly ascending.
fn armed_ordinals(value: &str, route: Route) -> Result<Vec<u8>, OperationError> {
    if value == "none" {
        return Ok(Vec::new());
    }
    let kinds = route.kinds();
    let mut out: Vec<u8> = Vec::new();
    for item in value.split(',') {
        let ordinal = match item {
            "1" => 1u8,
            "2" => 2,
            "3" => 3,
            _ => return Err(OperationError::Invalid("armed")),
        };
        let ir = kinds.get(usize::from(ordinal - 1)) == Some(&PhaseKind::Ir);
        if !ir || out.last().is_some_and(|&last| last >= ordinal) {
            return Err(OperationError::Invalid("armed"));
        }
        out.push(ordinal);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{parse_operation, Operation, OperationError, RgbMode, Route, MAX_LINE};
    use crate::sha256;

    const LAB_LINE: &str = "operation v1 route=ir-rgb-ir nonce=0123456789abcdef0123456789abcdef \
        reservation=/run/book2-lab/reservation journal=/run/book2-lab/attempt \
        helper=/lab/rgb-helper armed=1,3 rgb-mode=sim-1280x960 rgb-frames=16 \
        rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 ir-first-frame-ms=500 \
        ir-frame-ms=200 clearance-ms=1000 phase-confirm-ms=5000 ports-ms=2000 \
        control-ms=5000 helper-uid=0";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn operation_line_round_trips() {
        assert_eq!(LAB_LINE.len(), 387);
        let op = parse_operation(LAB_LINE).expect("the lab line parses");
        assert_eq!(
            op,
            Operation {
                route: Route::IrRgbIr,
                nonce: "0123456789abcdef0123456789abcdef".into(),
                reservation: "/run/book2-lab/reservation".into(),
                journal: "/run/book2-lab/attempt".into(),
                helper: "/lab/rgb-helper".into(),
                armed: vec![1, 3],
                rgb_mode: RgbMode::Sim1280x960,
                rgb_frames: 16,
                rgb_deadline_ms: 10_000,
                ir_frames: 8,
                ir_exposure: 32,
                ir_gain: 16,
                ir_first_frame_ms: 500,
                ir_frame_ms: 200,
                clearance_ms: 1000,
                phase_confirm_ms: 5000,
                ports_ms: 2000,
                control_ms: 5000,
                helper_uid: 0,
                line: LAB_LINE.into(),
            }
        );
        assert_eq!(
            hex(&op.digest()),
            "d813cb9ce4fde94d99d2f2699da5fefa80b22f4d3bfb860a0d64d6c27f09e593"
        );
        assert_eq!(op.digest(), sha256::digest(LAB_LINE.as_bytes()));

        let other = LAB_LINE
            .replace("route=ir-rgb-ir", "route=rgb-ir-rgb")
            .replace("armed=1,3", "armed=none")
            .replace("rgb-mode=sim-1280x960", "rgb-mode=unit-640x480")
            .replace("helper-uid=0", "helper-uid=4294967294");
        let op = parse_operation(&other).expect("the variant parses");
        assert_eq!(op.route, Route::RgbIrRgb);
        assert!(op.armed.is_empty());
        assert_eq!(op.rgb_mode, RgbMode::Unit640x480);
        assert_eq!(op.helper_uid, 4_294_967_294);
        assert_eq!(op.digest(), sha256::digest(other.as_bytes()));
    }

    #[test]
    fn operation_refuses_missing_unknown_misordered_and_out_of_range_fields() {
        let long_path = format!("/{}", "a".repeat(100));
        let too_long = format!("{LAB_LINE} {}", "x".repeat(MAX_LINE - LAB_LINE.len()));
        let cases: Vec<(String, OperationError)> = vec![
            (
                LAB_LINE.replace(" helper-uid=0", ""),
                OperationError::Missing("helper-uid"),
            ),
            (
                LAB_LINE.replace("ir-gain=16", "ir-gian=16"),
                OperationError::UnknownField,
            ),
            (
                LAB_LINE.replace("ir-exposure=32 ir-gain=16", "ir-gain=16 ir-exposure=32"),
                OperationError::Misordered("ir-exposure"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=65"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=2"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=1,1"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=4"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=3,1"),
                OperationError::Invalid("armed"),
            ),
            (
                format!("{LAB_LINE} helper-uid=0"),
                OperationError::Repeated("helper-uid"),
            ),
            (LAB_LINE.replace("v1", "v2"), OperationError::Header),
            (
                LAB_LINE.replace(" nonce", "  nonce"),
                OperationError::Malformed,
            ),
            (format!("{LAB_LINE}\n"), OperationError::NotPrintable),
            (too_long, OperationError::TooLong),
            (
                LAB_LINE.replace("ir-exposure=32", "ir-exposure=0"),
                OperationError::Invalid("ir-exposure"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=016"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("control-ms=5000", "control-ms=600001"),
                OperationError::Invalid("control-ms"),
            ),
            (
                LAB_LINE.replace("nonce=0123456789abcdef", "nonce=0123456789ABCDEF"),
                OperationError::Invalid("nonce"),
            ),
            (
                LAB_LINE.replace("helper=/lab/rgb-helper", "helper=lab/rgb-helper"),
                OperationError::Invalid("helper"),
            ),
            (
                LAB_LINE.replace("helper=/lab/rgb-helper", &format!("helper={long_path}")),
                OperationError::Invalid("helper"),
            ),
            (
                LAB_LINE.replace("rgb-mode=sim-1280x960", "rgb-mode=sim-640x480"),
                OperationError::Invalid("rgb-mode"),
            ),
            (
                LAB_LINE.replace("helper-uid=0", "helper-uid=4294967295"),
                OperationError::Invalid("helper-uid"),
            ),
        ];
        for (line, want) in cases {
            assert_eq!(parse_operation(&line), Err(want.clone()), "{line}");
            let reason = want.reason();
            assert!(
                (1..=64).contains(&reason.len())
                    && reason
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{reason}"
            );
        }
        // The cap binds at exactly MAX_LINE bytes.
        let at_cap = format!("{LAB_LINE} {}", "x".repeat(MAX_LINE - LAB_LINE.len() - 1));
        assert_eq!(at_cap.len(), MAX_LINE);
        assert_eq!(parse_operation(&at_cap), Err(OperationError::Malformed));
    }
}
