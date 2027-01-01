// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Active-IR emitter activation for Windows-Hello-class UVC cameras.
//!
//! Hello camera modules pair a greyscale NIR sensor with an 850nm illuminator
//! that `uvcvideo` does not drive, so IR frames come back black until something
//! puts the camera into its face-authentication mode. On Windows the vendor
//! driver does that through a UVC Extension Unit control.
//!
//! irlume used to find that control by writing guessed payloads to every unit
//! 0..=31 and selector 0..=15 until the picture brightened. That destroyed a
//! reporter's camera (#159). Nothing here guesses any more:
//!
//! - [`enable`] applies a control that is already known, and for anything
//!   applied automatically it first checks the USB descriptor says the camera
//!   implements it.
//! - [`discover`] finds a control by reading the descriptor, trying Microsoft's
//!   documented camera-control extension unit first and falling back only to
//!   two explicitly allowlisted, isolated vendor IR LED controls (SunplusIT
//!   `{52182091-...}` selector `0x02` and Realtek ISP Extended `{26B8105A-...}`
//!   selector `0x0E`), using device-derived `GET_DEF`/`GET_MAX` values or the
//!   vendor-documented fixed toggle byte `0x65` (SunplusIT) rather than guessed
//!   payloads.
//!
//! Precedence for [`enable`]: `IRLUME_IR_EMITTER=off` disables; an explicit
//! `IRLUME_IR_EMITTER=unit:sel:b,b,...` supplies the bytes and may name a
//! vendor's unit rather than Microsoft's, because a person reading vendor
//! documentation is the case it exists for; otherwise the persisted config or
//! the built-in table.
//!
//! **Every one of those passes the descriptor check.** The override used to
//! skip it: it was written before identity was even read, so arbitrary bytes
//! went to an arbitrary unit on whichever device was open, and because
//! [`enable`] then ran on every eighth frame of every capture (the pre-#168
//! cadence; today it runs once per stream open), one variable in the daemon's
//! environment repeated that write for the life of the process. Naming a control
//! is consent to write it; it is not consent to write to a control the camera
//! has never said it has, and it is not consent to keep writing it forever. See
//! `apply_override`.
//!
//! Approach credit: EmixamPP/linux-enable-ir-emitter (MIT) for the idea of
//! driving the emitter from userspace. The search it uses is exactly what is no
//! longer done here; upstream gates that behind an interactive warning about
//! firmware corruption, which irlume did not.

use std::os::raw::c_int;
use std::path::PathBuf;

const UVC_SET_CUR: u8 = 0x01;
const UVC_GET_CUR: u8 = 0x81;
const UVC_GET_LEN: u8 = 0x85;
const UVC_GET_MIN: u8 = 0x82;
const UVC_GET_RES: u8 = 0x84;
const UVC_GET_MAX: u8 = 0x83;
const UVC_GET_INFO: u8 = 0x86;
const UVC_GET_DEF: u8 = 0x87;

/// `struct uvc_xu_control_query` from `linux/uvcvideo.h`.
#[repr(C)]
struct UvcXuControlQuery {
    unit: u8,
    selector: u8,
    query: u8,
    size: u16,
    data: *mut u8,
}

/// `UVCIOC_CTRL_QUERY` = `_IOWR('u', 0x21, struct uvc_xu_control_query)`.
const fn uvcioc_ctrl_query() -> libc::c_ulong {
    const DIR_RW: libc::c_ulong = 3;
    let size = core::mem::size_of::<UvcXuControlQuery>() as libc::c_ulong;
    (DIR_RW << 30) | (size << 16) | ((b'u' as libc::c_ulong) << 8) | 0x21
}

#[derive(Clone, Debug, PartialEq)]
pub struct EmitterControl {
    pub unit: u8,
    pub selector: u8,
    pub payload: Vec<u8>,
}

impl EmitterControl {
    /// Serialize as `unit:selector:b,b,...` (the `IRLUME_IR_EMITTER` syntax).
    pub fn encode(&self) -> String {
        let p: Vec<String> = self.payload.iter().map(|b| b.to_string()).collect();
        format!("{}:{}:{}", self.unit, self.selector, p.join(","))
    }
}

/// 8-bit greyscale mean above which an IR capture counts as usable for
/// authentication. Emitter-only illumination measures ~40-140 on validated
/// hardware (Zenbook, N930W); an unlit sensor sits below ~35 even in a bright
/// room.
///
/// This answers "is this frame good enough to authenticate against". It is
/// deliberately NOT what decides whether an emitter control works: that is a
/// question about whether writing the control changed anything, and it is
/// answered by a lift over the emitter-off baseline. The same camera here has
/// measured anywhere from 38 to 168 depending only on what was in front of it.
///
/// Public for the enrollment preflight's subject-region measure (#613): the
/// bar is shared, what it is measured against is the detected face's region.
pub const IR_LIT_MEAN: f32 = 40.0;
/// Minimum mean lift over the emitter-off baseline before [`discover`]
/// calls a control a success; filters ambient flicker and exposure drift.
const AUTOCONF_MIN_LIFT: f32 = 20.0;
/// A baseline/restored burst is affirmative D1-off evidence only when the two
/// raw-sequence phases differ by no more than one decoded 8-bit mean point.
/// Anything above that noise-sized band is ambiguous rather than the negation
/// of the much stronger D1 proof threshold.
const AUTOCONF_MAX_OFF_PHASE_DELTA: f32 = 1.0;
/// One lost image or illumination record does not erase a burst, but a burst
/// cannot bridge arbitrary capture discontinuities and remain one observation.
const MAX_D1_MISSING_SEQUENCE_FRAMES: u32 = 1;

/// Phase-locked optical evidence from one D1 setup burst.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct D1OpticalEvidence {
    even_frames: usize,
    odd_frames: usize,
    /// Whether even raw sequences hold the brighter median phase.
    bright_even: bool,
    phase_delta: f32,
    bright_phase_support: usize,
    dark_phase_support: usize,
    consistent_pairs: usize,
    conflicting_pairs: usize,
    invalid_sequence_steps: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpticalD1Verdict {
    Proven,
    Refuted,
    Inconclusive,
}

impl D1OpticalEvidence {
    pub(crate) fn from_sequence_means(observations: &[(u32, f32)]) -> Self {
        let valid = observations
            .iter()
            .all(|(_, mean)| mean.is_finite() && *mean >= 0.0);
        let mut even: Vec<f32> = observations
            .iter()
            .filter_map(|(sequence, mean)| (sequence % 2 == 0).then_some(*mean))
            .collect();
        let mut odd: Vec<f32> = observations
            .iter()
            .filter_map(|(sequence, mean)| (sequence % 2 == 1).then_some(*mean))
            .collect();
        even.sort_by(f32::total_cmp);
        odd.sort_by(f32::total_cmp);
        let median = |values: &[f32]| -> Option<f32> {
            let middle = values.len() / 2;
            match values.len() {
                0 => None,
                len if len % 2 == 0 => Some((values[middle - 1] + values[middle]) / 2.0),
                _ => Some(values[middle]),
            }
        };
        let even_median = median(&even).unwrap_or(0.0);
        let odd_median = median(&odd).unwrap_or(0.0);
        let bright_even = even_median > odd_median;
        let (bright_phase, bright_median, dark_phase, dark_median) = if bright_even {
            (&even, even_median, &odd, odd_median)
        } else {
            (&odd, odd_median, &even, even_median)
        };
        let bright_phase_support = bright_phase
            .iter()
            .filter(|mean| **mean >= dark_median + AUTOCONF_MIN_LIFT)
            .count();
        let dark_phase_support = dark_phase
            .iter()
            .filter(|mean| **mean <= bright_median - AUTOCONF_MIN_LIFT)
            .count();
        let mut consistent_pairs = 0;
        let mut conflicting_pairs = 0;
        let mut invalid_sequence_steps = usize::from(!valid);
        let mut missing_sequence_frames = 0u32;
        for pair in observations.windows(2) {
            let [(first_sequence, first_mean), (second_sequence, second_mean)] = pair else {
                unreachable!("windows(2) always has two entries")
            };
            let gap = second_sequence.wrapping_sub(*first_sequence);
            if gap == 0 || gap > i32::MAX as u32 {
                invalid_sequence_steps += 1;
                continue;
            }
            missing_sequence_frames = match missing_sequence_frames.checked_add(gap - 1) {
                Some(missing) if missing <= MAX_D1_MISSING_SEQUENCE_FRAMES => missing,
                _ => {
                    invalid_sequence_steps += 1;
                    continue;
                }
            };
            if gap != 1 {
                continue;
            }
            let (bright, dark) = if (*first_sequence % 2 == 0) == bright_even {
                (*first_mean, *second_mean)
            } else {
                (*second_mean, *first_mean)
            };
            let difference = bright - dark;
            if difference >= AUTOCONF_MIN_LIFT {
                consistent_pairs += 1;
            } else if difference <= -AUTOCONF_MIN_LIFT {
                conflicting_pairs += 1;
            }
        }
        Self {
            even_frames: even.len(),
            odd_frames: odd.len(),
            bright_even,
            phase_delta: (even_median - odd_median).abs(),
            bright_phase_support,
            dark_phase_support,
            consistent_pairs,
            conflicting_pairs,
            invalid_sequence_steps,
        }
    }

    const fn verdict(self) -> OpticalD1Verdict {
        if !self.valid_for_causality() {
            return OpticalD1Verdict::Inconclusive;
        }
        if self.phase_delta >= AUTOCONF_MIN_LIFT
            && self.bright_phase_support >= 3
            && self.dark_phase_support >= 3
            && self.consistent_pairs >= 3
            && self.conflicting_pairs == 0
        {
            return OpticalD1Verdict::Proven;
        }
        if self.phase_delta <= AUTOCONF_MAX_OFF_PHASE_DELTA
            && self.bright_phase_support == 0
            && self.dark_phase_support == 0
            && self.consistent_pairs == 0
            && self.conflicting_pairs == 0
        {
            return OpticalD1Verdict::Refuted;
        }
        OpticalD1Verdict::Inconclusive
    }

    /// Whether the burst proves frame-locked D1 alternation. Also the YUYV
    /// clipping ceiling's emitter condition (ADR-0031 §4, Amendment
    /// 2026-10-13), on raw luma means of the burst being judged.
    pub(crate) const fn proves_d1(self) -> bool {
        matches!(self.verdict(), OpticalD1Verdict::Proven)
    }

    /// Whether even raw sequences are the bright, emitter-lit phase. Only
    /// meaningful when [`Self::proves_d1`] holds.
    pub(crate) const fn bright_on_even(self) -> bool {
        self.bright_even
    }

    const fn valid_for_causality(self) -> bool {
        self.even_frames >= 3 && self.odd_frames >= 3 && self.invalid_sequence_steps == 0
    }

    const fn refutes_d1(self) -> bool {
        matches!(self.verdict(), OpticalD1Verdict::Refuted)
    }
}

impl std::fmt::Display for D1OpticalEvidence {
    /// Every number the verdict is read from, and the verdict, for the
    /// `IRLUME_DEBUG_IR_FRAMES` instrument that already prints the burst's
    /// per-frame means. The phase delta is a difference of luma means, so
    /// this never goes to the debug journal, which names reasons only
    /// (ADR-0031 §4).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let verdict = match self.verdict() {
            OpticalD1Verdict::Proven => "proven",
            OpticalD1Verdict::Refuted => "refuted",
            OpticalD1Verdict::Inconclusive => "inconclusive",
        };
        write!(
            f,
            "{} even and {} odd frames, bright phase {}, phase delta {:.1} (proof needs >= \
             {AUTOCONF_MIN_LIFT:.1}), bright support {} and dark support {} (needs >= 3 each), \
             consistent pairs {} (needs >= 3), conflicting pairs {} (needs 0), invalid \
             sequence steps {} (needs 0): D1 {verdict}",
            self.even_frames,
            self.odd_frames,
            if self.bright_even { "even" } else { "odd" },
            self.phase_delta,
            self.bright_phase_support,
            self.dark_phase_support,
            self.consistent_pairs,
            self.conflicting_pairs,
            self.invalid_sequence_steps,
        )
    }
}

/// Camera-reported illumination observations from one setup burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct D1MetadataEvidence {
    total: usize,
    lit: usize,
    dark: usize,
    parity_consistent_pairs: usize,
    parity_conflicts: usize,
    invalid_sequence_steps: usize,
}

impl D1MetadataEvidence {
    #[cfg(test)]
    pub(crate) fn from_lit_flags(flags: &[Option<bool>]) -> Self {
        let observations: Vec<(u32, Option<bool>)> = flags
            .iter()
            .copied()
            .enumerate()
            .map(|(sequence, lit)| (sequence as u32, lit))
            .collect();
        Self::from_sequence_flags(&observations)
    }

    pub(crate) fn from_sequence_flags(observations: &[(u32, Option<bool>)]) -> Self {
        let mut previous = None;
        let mut parity_consistent_pairs = 0;
        let mut parity_conflicts = 0;
        let mut invalid_sequence_steps = 0;
        let mut missing_sequence_frames = 0u32;
        for (sequence, flag) in observations.iter().copied() {
            let Some(lit) = flag else {
                continue;
            };
            if let Some((previous_sequence, previous_lit)) = previous {
                let gap = sequence.wrapping_sub(previous_sequence);
                // A zero or reverse/ambiguous delta cannot establish parity.
                // Natural u32 wrap remains a small positive delta.
                if gap == 0 || gap > i32::MAX as u32 {
                    invalid_sequence_steps += 1;
                } else {
                    missing_sequence_frames = match missing_sequence_frames.checked_add(gap - 1) {
                        Some(missing) if missing <= MAX_D1_MISSING_SEQUENCE_FRAMES => missing,
                        _ => {
                            invalid_sequence_steps += 1;
                            previous = Some((sequence, lit));
                            continue;
                        }
                    };
                    if (lit == previous_lit) == (gap % 2 == 0) {
                        parity_consistent_pairs += 1;
                    } else {
                        parity_conflicts += 1;
                    }
                }
            }
            previous = Some((sequence, lit));
        }
        Self {
            total: observations.len(),
            lit: observations
                .iter()
                .filter(|(_, flag)| *flag == Some(true))
                .count(),
            dark: observations
                .iter()
                .filter(|(_, flag)| *flag == Some(false))
                .count(),
            parity_consistent_pairs,
            parity_conflicts,
            invalid_sequence_steps,
        }
    }

    const fn classified(self) -> usize {
        self.lit + self.dark
    }

    const fn missing(self) -> usize {
        self.total - self.classified()
    }

    const fn proves_d1(self) -> bool {
        self.invalid_sequence_steps == 0
            && self.classified() >= 4
            && self.lit >= 2
            && self.dark >= 2
            && self.parity_consistent_pairs >= 3
            && self.parity_conflicts == 0
    }

    /// Whether classified records break D1 parity. Also vetoes the YUYV
    /// clipping ceiling's optical proof (ADR-0031 §4, Amendment 2026-10-13).
    pub(crate) const fn contradicts_d1(self) -> bool {
        self.invalid_sequence_steps == 0 && self.classified() >= 4 && self.parity_conflicts > 0
    }
}

/// One setup burst, keeping optical and camera-reported evidence separate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SetupMeasurement {
    brightness: f32,
    d1_optical: Option<D1OpticalEvidence>,
    d1_metadata: Option<D1MetadataEvidence>,
}

impl SetupMeasurement {
    pub(crate) const fn optical(brightness: f32) -> Self {
        Self {
            brightness,
            d1_optical: None,
            d1_metadata: None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn with_d1_metadata(brightness: f32, evidence: D1MetadataEvidence) -> Self {
        Self {
            brightness,
            d1_optical: None,
            d1_metadata: Some(evidence),
        }
    }

    pub(crate) const fn with_d1_evidence(
        brightness: f32,
        optical: D1OpticalEvidence,
        metadata: Option<D1MetadataEvidence>,
    ) -> Self {
        Self {
            brightness,
            d1_optical: Some(optical),
            d1_metadata: metadata,
        }
    }

    #[cfg(test)]
    pub(crate) const fn brightness(self) -> f32 {
        self.brightness
    }

    #[cfg(test)]
    pub(crate) const fn metadata_proves_d1(self) -> bool {
        match self.d1_metadata {
            Some(evidence) => evidence.proves_d1(),
            None => false,
        }
    }

    #[cfg(test)]
    pub(crate) const fn optical_proves_d1(self) -> bool {
        match self.d1_optical {
            Some(evidence) => evidence.proves_d1(),
            None => false,
        }
    }
}

impl From<f32> for SetupMeasurement {
    fn from(brightness: f32) -> Self {
        Self::optical(brightness)
    }
}

/// Built-in table, keyed on USB `idVendor:idProduct`. Verified on-hardware.
///
/// This used to match a substring of the V4L card name, so every camera whose
/// name happened to contain "ASUS" received nine bytes at unit 14 selector 6.
/// A name is not an identity, and the entry is only meaningful for the exact
/// module it was validated against. The unit number is still checked against the
/// descriptor before anything is written; see [`control_is_documented`].
///
/// All entries address Microsoft's Face Authentication control (0x06). Each
/// payload was validated on that hardware and is kept verbatim for that USB
/// identity only; none is extrapolated to another camera.
fn known_control(vid: u16, pid: u16) -> Option<EmitterControl> {
    const HELLO_FACE_AUTH: [u8; 9] = [1, 3, 2, 0, 0, 0, 0, 0, 0];
    const T480_FACE_AUTH: [u8; 9] = [1, 1, 2, 0, 0, 0, 0, 0, 0];
    match (vid, pid) {
        // Shinetech "ASUS FHD webcam" in the Zenbook S 14; MS-XU is unit 14.
        (0x3277, 0x0059) => Some(EmitterControl {
            unit: 14,
            selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
            payload: HELLO_FACE_AUTH.to_vec(),
        }),
        // NexiGo HelloCam N930W; MS-XU is unit 4.
        (0x3443, 0xc803) => Some(EmitterControl {
            unit: 4,
            selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
            payload: HELLO_FACE_AUTH.to_vec(),
        }),
        // NexiGo HelloCam N930W 60fps; MS-XU is unit 4.
        //
        // The product name does not identify one design (docs/user/PLATFORMS.md),
        // and an earlier survey listed this ID as RGB-only. On record is one
        // unit at bcdDevice 0.06: its descriptor
        // (tests/fixtures/nexigo-3443-930d.descriptors) and the output of
        // `irlume ir-setup` 0.15.0. Its success line means that setup built
        // this payload from the camera's GET_DEF and GET_MAX, wrote it and
        // read it back, wrote the original back and read that back, saw the
        // alternating illumination begin and end with that change (in the
        // frames or in the camera's per-frame records; the output does not
        // say which) and applied the payload again:
        // https://github.com/archledger/irlume/pull/1311#issuecomment-6788607935
        // The contributor's own tool read D0 before that run and D1 after
        // it. The output names no USB ID; the line that run saved, posted
        // afterwards, reads `3443:930d 4:6`. #449 holds a second unit's
        // dry run with the same two units. The built-in entry itself has
        // not been run on this hardware.
        (0x3443, 0x930d) => Some(EmitterControl {
            unit: 4,
            selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
            payload: HELLO_FACE_AUTH.to_vec(),
        }),
        // Bison Integrated IR Camera in the ThinkPad T480; MS-XU is unit 8.
        // Interface 1 D1 write/read-back, optical proof and restore recorded:
        // https://github.com/archledger/irlume/issues/887#issuecomment-6283434388
        (0x5986, 0x1141) => Some(EmitterControl {
            unit: 8,
            selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
            payload: T480_FACE_AUTH.to_vec(),
        }),
        // Anything else runs `irlume ir-setup`, or sets IRLUME_IR_EMITTER if the
        // vendor documents a control.
        _ => None,
    }
}

/// Documented IR emitter control classes that irlume may discover and
/// re-apply automatically when advertised by the camera's active USB
/// descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocumentedEmitterKind {
    /// Microsoft Camera Control XU (`{0F3F95DC-...}`) selector `0x0A` (IR Torch).
    MsIrTorch,
    /// Microsoft Camera Control XU (`{0F3F95DC-...}`) selector `0x06` (Face Authentication).
    MsFaceAuth,
    /// SunplusIT isolated IR LED XU (`{52182091-...}`) selector `0x02` (1-byte control).
    SunplusIrLed,
    /// Realtek ISP Extended XU (`{26B8105A-...}`) selector `0x0E` (2-byte Mirametrix IR LED).
    RealtekMirametrixIrLed,
}

impl DocumentedEmitterKind {
    const fn expected_vendor_len(self) -> Option<usize> {
        match self {
            Self::MsIrTorch | Self::MsFaceAuth => None,
            Self::SunplusIrLed => Some(crate::uvc_descriptor::SUNPLUS_IR_LED_LEN),
            Self::RealtekMirametrixIrLed => {
                Some(crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_LEN)
            }
        }
    }

    const fn is_vendor_fallback(self) -> bool {
        matches!(self, Self::SunplusIrLed | Self::RealtekMirametrixIrLed)
    }
}

const fn allowlisted_vendor_emitter_kind(
    guid: &[u8; 16],
    selector: u8,
) -> Option<DocumentedEmitterKind> {
    if guid_eq_bytes(guid, &crate::uvc_descriptor::SUNPLUS_IR_LED_XU)
        && selector == crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR
    {
        return Some(DocumentedEmitterKind::SunplusIrLed);
    }
    if guid_eq_bytes(guid, &crate::uvc_descriptor::REALTEK_ISP_EXT_XU)
        && selector == crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR
    {
        return Some(DocumentedEmitterKind::RealtekMirametrixIrLed);
    }
    None
}

const fn guid_eq_bytes(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < 16 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Resolves a `(unit, selector)` coordinate on `id`'s active VideoControl
/// interface to one of the four documented emitter controls irlume supports
/// automatically (Microsoft IR Torch / Face Authentication, or the two
/// allowlisted isolated vendor IR LED controls).
///
/// Fails closed if `xu_safety` refuses the target, if `unit` is duplicated on
/// the active VideoControl interface, if the unit's GUID is duplicated across
/// distinct `bUnitID`s on that interface, or if the unit does not advertise
/// `selector`.
pub(crate) fn documented_emitter_kind(
    id: &crate::uvc_descriptor::CameraIdentity,
    unit: u8,
    selector: u8,
) -> Option<DocumentedEmitterKind> {
    if crate::xu_safety::check_identity_write_allowed(id, unit, selector).is_err() {
        return None;
    }
    let units = id.extension_units();
    let mut matched: Option<&crate::uvc_descriptor::ExtensionUnit> = None;
    for candidate in &units {
        if candidate.unit_id == unit {
            if matched.is_some() {
                // Duplicate bUnitID on the same VideoControl interface:
                // refuse rather than guess which extension unit answers.
                return None;
            }
            matched = Some(candidate);
        }
    }
    let u = matched?;
    // Enforce GUID uniqueness across the active VideoControl interface: two
    // distinct bUnitIDs sharing MS_CAMERA_CONTROL_XU, SUNPLUS_IR_LED_XU, or
    // REALTEK_ISP_EXT_XU are ambiguous and fail closed.
    if units
        .iter()
        .filter(|candidate| candidate.guid == u.guid)
        .count()
        != 1
    {
        return None;
    }
    if !u.advertises(selector) {
        return None;
    }
    if u.is_microsoft_xu() {
        return match selector {
            crate::uvc_descriptor::MSXU_IR_TORCH => Some(DocumentedEmitterKind::MsIrTorch),
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION => {
                Some(DocumentedEmitterKind::MsFaceAuth)
            }
            _ => None,
        };
    }
    allowlisted_vendor_emitter_kind(&u.guid, selector)
}

/// Resolves a `(unit, selector)` target for `apply_device_default_guarded`.
///
/// Production callers already gate on `control_is_documented` (which enforces
/// `u.advertises(selector)` for both Microsoft XU and the two allowlisted
/// vendor fallbacks). Keeping a fallback for Microsoft's own unit here lets
/// unit tests exercise `apply_device_default` against real descriptor fixtures
/// without relaxing `bmControls` or GUID-uniqueness enforcement.
fn emitter_kind_for_apply(
    id: &crate::uvc_descriptor::CameraIdentity,
    unit: u8,
    selector: u8,
) -> Option<DocumentedEmitterKind> {
    if let Some(kind) = documented_emitter_kind(id, unit, selector) {
        return Some(kind);
    }
    if crate::xu_safety::check_identity_write_allowed(id, unit, selector).is_err() {
        return None;
    }
    let units = id.extension_units();
    if units
        .iter()
        .filter(|candidate| candidate.unit_id == unit)
        .count()
        != 1
    {
        return None;
    }
    let ms = id.microsoft_xu()?;
    if ms.unit_id != unit {
        return None;
    }
    match selector {
        crate::uvc_descriptor::MSXU_IR_TORCH => Some(DocumentedEmitterKind::MsIrTorch),
        crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION => Some(DocumentedEmitterKind::MsFaceAuth),
        _ => None,
    }
}

/// Whether a control may be written to the camera behind `id` without anyone
/// asking at this moment: it must sit on either that camera's Microsoft
/// camera-control unit (advertising `ctrl.selector`) or one of the two
/// explicitly allowlisted, isolated vendor IR LED controls
/// (`SUNPLUS_IR_LED_XU` selector `0x02`, or `REALTEK_ISP_EXT_XU` selector
/// `0x0E`), and pass the `#159` safety denylist.
///
/// Everything applied automatically goes through this, and the identity comes
/// from the file descriptor that will receive the write, so the descriptor that
/// authorises a write always describes the device that gets it.
///
/// Deliberately not memoised. A cache keyed on a device-node name would survive
/// a replug and authorise a different camera that inherited `/dev/video2`, and a
/// cached refusal would outlive a transient sysfs failure. Reading roughly a
/// kilobyte from sysfs costs far less than writing to the wrong camera.
pub(crate) fn control_is_documented(
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> bool {
    documented_emitter_kind(id, ctrl.unit, ctrl.selector).is_some()
}

/// Persisted config path (written by `ir-setup`, read by [`enable`]).
fn conf_path() -> PathBuf {
    // Through `state_dir()`, like `emitter_journal::store_dir` and
    // `stream_record`, not the literal. This file decides whether the IR
    // emitter lights at login, and a sandboxed `ir-setup` set up exactly as
    // docs/reference/INTEGRATION.md documents (SOCKET, STATE, KEYRING, RECOVERY,
    // TEMPLATE_KEY) would have written straight through to the live one. Same
    // split-resolution shape that emptied a real machine's template keys.
    std::env::var("IRLUME_IR_EMITTER_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|_| irlume_common::state_dir().join("ir_emitter.conf"))
}

/// Which control `ir-setup` found, if it was recorded for the camera now
/// attached. Coordinates only:
///
/// ```text
/// 3277:0059 14:6
/// ```
///
/// **No payload is stored.** A stored payload is an unauthenticated value that
/// gets replayed into the camera on every capture forever, and nothing about a
/// file proves the bytes in it were ever the device's own. Recording only which
/// control worked means the value written is re-read from the camera through
/// `GET_DEF` at the moment it is used, and passes the same checks a fresh
/// discovery run applies.
///
/// The camera is recorded because unit and selector numbers are per-camera: a
/// file written for one module would otherwise be replayed into another that
/// happens to expose something at the same coordinates.
///
/// Files written before 0.7.1 have a payload and no camera, and are refused.
/// They came from a search that wrote invented payloads until the picture
/// brightened, there is no record of which camera they belong to, and the
/// control they name cannot be assumed harmless because the current camera has
/// something at the same numbers. Anyone affected re-runs `irlume ir-setup`, or
/// is covered by the built-in table.
fn load_conf(id: &crate::uvc_descriptor::CameraIdentity) -> Option<(u8, u8)> {
    let raw = std::fs::read_to_string(conf_path()).ok()?;
    let line = raw.lines().next()?.trim();
    let (recorded, coords) = line.split_once(' ')?;
    if !recorded.eq_ignore_ascii_case(&id.usb_id()) {
        return None;
    }
    let (unit, selector) = coords.trim().split_once(':')?;
    // A third field means this is an old file carrying a payload, or a
    // malformed one. Either way it is not a record this version wrote.
    if selector.contains(':') {
        return None;
    }
    let (unit, selector) = (parse_u8(unit)?, parse_u8(selector)?);
    // Only controls discovery can ever record: Microsoft Face Authentication
    // (0x06) or IR Torch (0x0A) on MS-XU, or the two allowlisted isolated
    // vendor IR LED pairs (SunplusIT {52182091} sel 0x02, Realtek {26B8105A}
    // sel 0x0E) when the attached camera's active descriptor uniquely maps
    // `unit` to that vendor GUID. Without this, a file reading
    // "3277:0059 14:1" or "3277:0059 14:2" would put query and write traffic
    // onto Microsoft's Focus or Exposure control on every capture.
    let units = id.extension_units();
    let matching_units: Vec<&crate::uvc_descriptor::ExtensionUnit> =
        units.iter().filter(|u| u.unit_id == unit).collect();
    if matching_units.len() == 1
        && (matching_units[0].is_sunplus_ir_led_xu() || matching_units[0].is_realtek_isp_ext_xu())
    {
        if units
            .iter()
            .filter(|u| u.guid == matching_units[0].guid)
            .count()
            != 1
        {
            return None;
        }
        allowlisted_vendor_emitter_kind(&matching_units[0].guid, selector)?;
        return Some((unit, selector));
    }
    if selector != crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION
        && selector != crate::uvc_descriptor::MSXU_IR_TORCH
    {
        return None;
    }
    Some((unit, selector))
}

/// Record which control worked, stamped with the camera it was found on.
///
/// Versions before 0.7.1 stored the payload too, and a second "brightness boost"
/// line found by writing 0xFF across a control of unknown meaning. Neither is
/// written or read any more.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn save_conf(
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> std::io::Result<()> {
    let path = conf_path();
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    // Atomic and fsynced, because the undo record is dropped on the strength of
    // this call returning. `std::fs::write` closes the file without syncing
    // anything, so a successful return only meant the bytes were in the page
    // cache: a power loss immediately afterwards left the record durably GONE
    // and the configuration naming the control that is now lit possibly absent.
    // `commit` says it is called once the configuration is durable, and that was
    // not true of what it was called after.
    //
    // A requested 0644, which the process umask then narrows: under the shipped
    // `UMask=0027` the file lands at 0640, exactly as `std::fs::write` left it
    // before this became atomic. The mode is unchanged by this commit, and the
    // earlier comment here claiming a plain 0644 was simply wrong about the
    // machine it runs on.
    irlume_common::write_atomic_mode(
        &path,
        format!("{} {}:{}", id.usb_id(), ctrl.unit, ctrl.selector).as_bytes(),
        0o644,
    )?;
    irlume_common::fsync_ancestors(dir).map_err(std::io::Error::other)
}

/// Parse `unit:selector:b,b,b,...` (decimal or `0x` hex bytes).
fn parse_control(raw: &str) -> Option<EmitterControl> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let mut parts = raw.split(':');
    let unit = parse_u8(parts.next()?)?;
    let selector = parse_u8(parts.next()?)?;
    // Every byte must parse. `filter_map` silently dropped invalid fields, so
    // "14:6:1,bad,3" became the two-byte payload [1, 3]: a typo or a corrupted
    // file quietly became a different write.
    let payload: Option<Vec<u8>> = parts.next()?.split(',').map(parse_u8).collect();
    let payload = payload?;
    if payload.is_empty() {
        return None;
    }
    // A trailing field means the value is not what its author thought it was.
    if parts.next().is_some() {
        return None;
    }
    Some(EmitterControl {
        unit,
        selector,
        payload,
    })
}

/// What `IRLUME_IR_EMITTER` says, with "not set" kept distinct from "set to
/// something unusable".
///
/// Those were one case. `std::env::var(..).ok()` and a failed parse both became
/// `None`, and `None` meant "no override, carry on to the persisted config or
/// the built-in table". So a typo in a value written to REPLACE the built-in
/// payload caused irlume to write the built-in payload, repeatedly, and said
/// nothing.
#[derive(Debug, PartialEq)]
enum OverrideSetting {
    /// Not set. The persisted config and the built-in table still apply.
    Absent,
    /// `off` or `none`: drive nothing at all.
    Disabled,
    /// A control to apply, subject to every check in `apply_override`.
    Control(EmitterControl),
    /// Set to something that is not a control. Carries why, for the message.
    Malformed(String),
}

/// Whether `IRLUME_IR_EMITTER` is set to `off`/`none`: the user's explicit
/// "drive nothing". The dark-frame diagnosis silences itself on this (#185);
/// the old hint printed anyway, naming the very variable that was already set.
pub(crate) fn emitter_explicitly_disabled() -> bool {
    matches!(
        override_setting(std::env::var("IRLUME_IR_EMITTER")),
        OverrideSetting::Disabled
    )
}

fn override_setting(raw: std::result::Result<String, std::env::VarError>) -> OverrideSetting {
    let raw = match raw {
        Err(std::env::VarError::NotPresent) => return OverrideSetting::Absent,
        // Set, and not readable as text. Refusing is the only honest answer:
        // irlume cannot tell what was asked for.
        Err(std::env::VarError::NotUnicode(_)) => {
            return OverrideSetting::Malformed("is not valid text".into())
        }
        Ok(raw) => raw,
    };
    match raw.trim() {
        "off" | "none" => OverrideSetting::Disabled,
        // An empty value is someone clearing the variable, not a typo.
        "" => OverrideSetting::Absent,
        trimmed => match parse_control(trimmed) {
            Some(ctrl) => OverrideSetting::Control(ctrl),
            None => OverrideSetting::Malformed(format!(
                "is set to {trimmed:?}, which is not unit:selector:bytes, so nothing was driven; \
                 unset it to use the camera's own control"
            )),
        },
    }
}

fn parse_u8(s: &str) -> Option<u8> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u8::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

// --- low-level UVC extension-unit I/O ------------------------------------------

/// Why an extension-unit request failed.
///
/// The old code reduced every failure to `false`. A camera that had stopped
/// answering was therefore indistinguishable from one politely reporting that it
/// does not implement a control, which is how the sweep in #159 kept writing to
/// a device that had already stopped responding: seven `SET_CUR` timeouts on one
/// selector, then on to the next two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XuError {
    /// The request was refused without reaching the device, or the device
    /// answered with a stall, which is how a camera says "I do not implement
    /// that". Expected while checking what exists, and safe to continue past.
    Unsupported,
    /// The device did not answer, or the bus reported an error. The hardware is
    /// in an unknown state and nothing further may be sent to it.
    Unresponsive(i32),
}

impl XuError {
    fn from_errno(errno: i32) -> Self {
        match errno {
            // Rejected by the kernel before any USB traffic, or a device stall.
            // Neither indicates the device is in trouble.
            libc::EINVAL | libc::ENOENT | libc::EPIPE | libc::EACCES | libc::EPERM => {
                Self::Unsupported
            }
            // ETIMEDOUT, EPROTO, EILSEQ, ENODEV, EIO and anything unrecognised.
            // Unknown errnos are treated as dangerous on purpose: the failure
            // mode of guessing wrong here is a destroyed camera.
            other => Self::Unresponsive(other),
        }
    }
}

impl std::fmt::Display for XuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => write!(f, "control not supported"),
            Self::Unresponsive(e) => write!(
                f,
                "camera did not answer ({})",
                std::io::Error::from_raw_os_error(*e)
            ),
        }
    }
}

type XuResult<T> = std::result::Result<T, XuError>;

fn validate_query_configuration(fd: c_int) -> XuResult<()> {
    #[cfg(test)]
    if let Some(result) = fake_camera::check_configuration() {
        return result;
    }
    crate::uvc_descriptor::validate_fd_configuration(fd)
        .map_err(|_| XuError::Unresponsive(libc::ESTALE))
}

fn xu_query(fd: c_int, unit: u8, selector: u8, query: u8, data: &mut [u8]) -> XuResult<()> {
    // A unit/interface number is meaningful only in the fd's active USB
    // configuration. Recheck before every ioctl, including restoration reads
    // and writes, so a configuration transition cannot reuse earlier evidence.
    validate_query_configuration(fd)?;
    // Every read is traced HERE, not in `get_of`, because `get_len` and
    // `get_info` have fixed widths and call this directly. The trace used to sit
    // in `get_of` under a comment calling it "the single choke point for every
    // READ", which was simply untrue: the two queries the ordering claim is
    // ABOUT were the two it could not see. A hardware run produced a transcript
    // with no GET_LEN in it at all, which is what caught it. The unit tests
    // could not: the stand-in camera intercepts at this level and sees
    // everything either way.
    //
    // `SET_CUR` is left to `set_cur`, which prints the payload bytes, so each
    // ioctl appears exactly once and the order can be read straight off.
    //
    // A read is printed once the camera has answered, with the bytes it
    // returned or the error, and a write gets a second line saying whether the
    // camera took it. A trace of requests alone could not show that a write
    // read back or that a restore landed (#887): the ADR-0031 §4 evidence for
    // a built-in table entry is the write, its read-back and the restore, all
    // from the camera.
    let result = xu_query_device(fd, unit, selector, query, data);
    if query != UVC_SET_CUR && std::env::var_os("IRLUME_LOG_EMITTER_WRITES").is_some() {
        emit_trace(&read_trace(
            query,
            unit,
            selector,
            data,
            &result,
            &trace_node(fd),
        ));
    }
    result
}

/// Print one emitter trace line, ignoring a failed write. `eprintln!` panics
/// when stderr cannot be written, and these lines sit between a write and the
/// bookkeeping that arms its restore: a panic there leaves the camera changed
/// with no guard to put it back.
fn emit_trace(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// The node an emitter trace line names: the open descriptor's own device,
/// so a run on a machine with two cameras that publish the same unit and
/// selector shows which one each request reached.
fn trace_node(fd: c_int) -> String {
    match std::fs::read_link(format!("/proc/self/fd/{fd}")) {
        Ok(path) => crate::camera_text(&path.to_string_lossy()),
        Err(_) => format!("fd {fd}"),
    }
}

/// The `IRLUME_LOG_EMITTER_WRITES` line for one read: the request, the node,
/// and the bytes the camera returned or why it returned none.
fn read_trace(
    query: u8,
    unit: u8,
    selector: u8,
    data: &[u8],
    result: &XuResult<()>,
    node: &str,
) -> String {
    let name = match query {
        UVC_GET_CUR => "GET_CUR",
        UVC_GET_LEN => "GET_LEN",
        UVC_GET_INFO => "GET_INFO",
        UVC_GET_DEF => "GET_DEF",
        UVC_GET_MIN => "GET_MIN",
        UVC_GET_MAX => "GET_MAX",
        UVC_GET_RES => "GET_RES",
        other => &format!("GET_{other:#04x}"),
    };
    let size = data.len();
    match result {
        Ok(()) => {
            format!("irlume: {name} unit{unit}/sel{selector} size={size} on {node}: {data:02x?}")
        }
        Err(error) => {
            format!("irlume: {name} unit{unit}/sel{selector} size={size} on {node} failed: {error}")
        }
    }
}

/// The `IRLUME_LOG_EMITTER_WRITES` line for one write, printed before it is
/// sent, so a write that never returns is still on record. The node follows
/// the payload: the hardware harnesses match the text up to it.
fn write_trace(unit: u8, selector: u8, payload: &[u8], node: &str) -> String {
    format!("irlume: SET_CUR unit{unit}/sel{selector}: {payload:02x?} on {node}")
}

/// The line after a write: whether the camera took it. Worded without
/// `SET_CUR`, which the harnesses count as one line per write.
fn write_outcome_trace(unit: u8, selector: u8, node: &str, result: &XuResult<()>) -> String {
    match result {
        Ok(()) => format!("irlume: write to unit{unit}/sel{selector} on {node} accepted"),
        Err(error) => {
            format!("irlume: write to unit{unit}/sel{selector} on {node} failed: {error}")
        }
    }
}

/// The one ioctl, or the test's stand-in camera.
fn xu_query_device(fd: c_int, unit: u8, selector: u8, query: u8, data: &mut [u8]) -> XuResult<()> {
    // A test may stand in for the camera here. Every read and every write in
    // this module funnels through this one call, so a fake installed here can
    // drive the whole discovery sequence, record the exact order of requests,
    // and make a chosen one fail.
    //
    // That matters more than usual. The guards on this path are ORDERINGS
    // between ioctls — the record durable before the first write, no second
    // write after the camera refuses one, the attempt counted before the retry —
    // and an ordering leaves nothing behind for a test to inspect afterwards.
    // Four mutants that each reintroduced a hardware-destructive defect survived
    // the entire suite before this existed, because nothing without a camera
    // could reach the code at all.
    let size = u16::try_from(data.len())
        .ok()
        .filter(|&len| len > 0)
        .ok_or(XuError::Unsupported)?;
    #[cfg(test)]
    if let Some(result) = fake_camera::intercept(unit, selector, query, data) {
        return result;
    }
    let mut q = UvcXuControlQuery {
        unit,
        selector,
        query,
        size,
        data: data.as_mut_ptr(),
    };
    // SAFETY: fd is a valid open UVC fd owned by the caller; data outlives the call.
    let rc = unsafe { libc::ioctl(fd, uvcioc_ctrl_query(), &mut q as *mut UvcXuControlQuery) };
    if rc >= 0 {
        return Ok(());
    }
    Err(XuError::from_errno(
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    ))
}

/// A stand-in camera for tests, installed in front of [`xu_query`].
///
/// Thread-local, so tests that use it need no lock and cannot disturb each
/// other. Absent by default, in which case every query goes to the real ioctl
/// exactly as before.
#[cfg(test)]
pub(crate) mod fake_camera {
    use super::{XuError, XuResult, UVC_GET_CUR, UVC_GET_INFO, UVC_GET_LEN, UVC_SET_CUR};
    use std::cell::RefCell;

    /// One request the code under test made, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Request {
        Get {
            query: u8,
            size: usize,
        },
        Set(Vec<u8>),
        /// A check installed as `at_first_write` failed. Recorded rather than
        /// panicked so the assertion belongs to the test, not to the fake.
        FailedPrecondition(String),
    }

    /// Per-`(unit, selector)` control state for multi-unit discovery tests.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct ControlState {
        pub(crate) current: Vec<u8>,
        pub(crate) len: usize,
        pub(crate) info: u8,
        pub(crate) def: Vec<u8>,
        pub(crate) max: Vec<u8>,
        pub(crate) min: Vec<u8>,
        pub(crate) res: Vec<u8>,
    }

    // `at_first_write` is a boxed closure, so this cannot derive Debug. Nothing
    // needs it to.
    #[derive(Default)]
    pub(crate) struct Camera {
        /// Keep real lease admission when testing an operation-bound restore.
        pub(crate) enforce_lease: bool,
        /// A fake sysfs observation at the same pre-ioctl boundary as production.
        /// None preserves the ordinary valid-configuration fixture.
        pub(crate) configuration_check: Option<Box<dyn FnMut() -> XuResult<()>>>,
        /// What `GET_CUR` answers. Updated by an accepted `SET_CUR`, like a real
        /// control, so a read-back reflects what was written.
        pub(crate) current: Vec<u8>,
        pub(crate) len: usize,
        /// `GET_INFO`: D0 get, D1 set.
        pub(crate) info: u8,
        /// `GET_DEF`, `GET_MAX`, `GET_MIN`, `GET_RES`. Separate from `current`
        /// because the payload discovery intends is DERIVED from them: a fake
        /// that answered every query with the same bytes would make
        /// `intended_value` equal the current value and the run would stop
        /// before writing anything, which is a pass for the wrong reason.
        pub(crate) def: Vec<u8>,
        pub(crate) max: Vec<u8>,
        pub(crate) min: Vec<u8>,
        pub(crate) res: Vec<u8>,
        /// Optional per-`(unit, selector)` control table for tests exercising
        /// precedence across multiple units or selectors. When empty, every
        /// query uses the top-level fields above.
        pub(crate) controls: std::collections::BTreeMap<(u8, u8), ControlState>,
        /// Fail the Nth `SET_CUR` (1-based) with this errno, and every one after
        /// it. Models a camera that stops answering, which is the state this
        /// module must send nothing further to.
        pub(crate) fail_set_from: Option<(usize, i32)>,
        /// Fail every `GET_CUR` from now on. A camera can stop answering a READ
        /// too, and what the code must do about it differs: an ioctl error means
        /// send nothing further, while a value that merely disagrees means the
        /// control still needs putting back.
        pub(crate) fail_get_cur: Option<i32>,
        /// After this many `GET_CUR`s, the control quietly becomes this value.
        ///
        /// Models something OTHER than irlume writing the control mid-sequence,
        /// which is the only way to exercise the gap between an authorising read
        /// and the write it authorises.
        pub(crate) change_after_gets: Option<(usize, Vec<u8>)>,
        /// `GET_CUR`s seen so far.
        pub(crate) gets_seen: usize,
        /// `SET_CUR`s seen so far, so `fail_set_from` can count.
        pub(crate) sets_seen: usize,
        /// Accept this numbered `SET_CUR` without changing `current`.
        ///
        /// Some firmware acknowledges a request but clamps or ignores its
        /// payload. Discovery must prove the exploratory value with GET_CUR
        /// before interpreting any subsequent frames as D1 evidence.
        pub(crate) ignore_set_at: Option<usize>,
        /// Run at the instant the first `SET_CUR` is intercepted, before it is
        /// recorded or applied.
        ///
        /// The only way to observe "the record was on disk BEFORE the camera was
        /// written to". Checking after the run cannot tell that apart from a
        /// record written afterwards, and a test that cannot tell them apart is
        /// not a test of the ordering: review pointed out that the first version
        /// of this assertion would have passed with `open` moved below the write,
        /// which is the crash window the whole module exists to close.
        #[allow(clippy::type_complexity)]
        pub(crate) at_first_write: Option<Box<dyn FnMut() -> Result<(), String>>>,
        /// Every request, in order.
        pub(crate) log: Vec<Request>,
        /// Every `(unit, selector, query)` intercepted, in order.
        pub(crate) targets: Vec<(u8, u8, u8)>,
    }

    thread_local! {
        static CAMERA: RefCell<Option<Camera>> = const { RefCell::new(None) };
    }

    pub(crate) fn installed() -> bool {
        CAMERA.with(|camera| camera.borrow().is_some())
    }

    pub(crate) fn enforce_lease() -> bool {
        CAMERA.with(|camera| {
            camera
                .borrow()
                .as_ref()
                .is_some_and(|camera| camera.enforce_lease)
        })
    }

    pub(crate) fn check_configuration() -> Option<XuResult<()>> {
        CAMERA.with(|camera| {
            let mut camera = camera.borrow_mut();
            let camera = camera.as_mut()?;
            Some(
                camera
                    .configuration_check
                    .as_mut()
                    .map_or(Ok(()), |check| check()),
            )
        })
    }

    /// Install a fake for the rest of this test, and take it back at the end.
    pub(crate) struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            CAMERA.with(|c| *c.borrow_mut() = None);
        }
    }

    pub(crate) fn install(camera: Camera) -> Installed {
        CAMERA.with(|c| *c.borrow_mut() = Some(camera));
        Installed
    }

    /// Everything the fake was asked, in order.
    pub(crate) fn log() -> Vec<Request> {
        CAMERA.with(|c| {
            c.borrow()
                .as_ref()
                .map(|cam| cam.log.clone())
                .unwrap_or_default()
        })
    }

    /// Make every later `GET_CUR` fail.
    pub(crate) fn fail_reads(errno: i32) {
        CAMERA.with(|c| {
            if let Some(cam) = c.borrow_mut().as_mut() {
                cam.fail_get_cur = Some(errno);
            }
        });
    }

    /// Force what the control reports, without a write.
    ///
    /// Models a camera that accepted a `SET_CUR` and is nonetheless holding
    /// something else: a clamp, a partial apply, or a mode it resolved
    /// differently. The fake normally follows an accepted write, which is right
    /// for every other test and useless for this one.
    pub(crate) fn set_current(value: Vec<u8>) {
        CAMERA.with(|c| {
            if let Some(cam) = c.borrow_mut().as_mut() {
                cam.current = value;
            }
        });
    }

    /// What the control holds now.
    pub(crate) fn current() -> Vec<u8> {
        CAMERA.with(|c| {
            c.borrow()
                .as_ref()
                .map(|cam| cam.current.clone())
                .unwrap_or_default()
        })
    }

    /// Every `(unit, selector, query)` intercepted, in order.
    pub(crate) fn targets() -> Vec<(u8, u8, u8)> {
        CAMERA.with(|c| {
            c.borrow()
                .as_ref()
                .map(|cam| cam.targets.clone())
                .unwrap_or_default()
        })
    }

    /// Current value of a specific `(unit, selector)` when `controls` is in use.
    pub(crate) fn current_for(unit: u8, selector: u8) -> Vec<u8> {
        CAMERA.with(|c| {
            c.borrow()
                .as_ref()
                .and_then(|cam| cam.controls.get(&(unit, selector)))
                .map(|ctrl| ctrl.current.clone())
                .unwrap_or_default()
        })
    }

    /// `None` when no fake is installed, so the real ioctl runs.
    pub(crate) fn intercept(
        unit: u8,
        selector: u8,
        query: u8,
        data: &mut [u8],
    ) -> Option<XuResult<()>> {
        CAMERA.with(|cell| {
            let mut borrowed = cell.borrow_mut();
            let cam = borrowed.as_mut()?;
            cam.targets.push((unit, selector, query));
            if !cam.controls.is_empty() {
                let key = (unit, selector);
                if !cam.controls.contains_key(&key) {
                    cam.log.push(match query {
                        UVC_SET_CUR => Request::Set(data.to_vec()),
                        _ => Request::Get {
                            query,
                            size: data.len(),
                        },
                    });
                    return Some(Err(XuError::Unsupported));
                }
                return Some(match query {
                    UVC_SET_CUR => {
                        cam.sets_seen += 1;
                        if cam.sets_seen == 1 {
                            if let Some(check) = cam.at_first_write.as_mut() {
                                if let Err(why) = check() {
                                    cam.log.push(Request::FailedPrecondition(why));
                                    return Some(Err(XuError::from_errno(libc::EIO)));
                                }
                            }
                        }
                        cam.log.push(Request::Set(data.to_vec()));
                        match cam.fail_set_from {
                            Some((from, errno)) if cam.sets_seen >= from => {
                                Err(XuError::from_errno(errno))
                            }
                            _ if cam.ignore_set_at == Some(cam.sets_seen) => Ok(()),
                            _ => {
                                if let Some(ctrl) = cam.controls.get_mut(&key) {
                                    ctrl.current = data.to_vec();
                                }
                                Ok(())
                            }
                        }
                    }
                    UVC_GET_LEN => {
                        cam.log.push(Request::Get {
                            query,
                            size: data.len(),
                        });
                        let len = cam.controls[&key].len;
                        data[0] = (len & 0xff) as u8;
                        if data.len() > 1 {
                            data[1] = ((len >> 8) & 0xff) as u8;
                        }
                        Ok(())
                    }
                    UVC_GET_INFO => {
                        cam.log.push(Request::Get {
                            query,
                            size: data.len(),
                        });
                        data[0] = cam.controls[&key].info;
                        Ok(())
                    }
                    UVC_GET_CUR => {
                        cam.gets_seen += 1;
                        cam.log.push(Request::Get {
                            query,
                            size: data.len(),
                        });
                        if let Some(errno) = cam.fail_get_cur {
                            return Some(Err(XuError::from_errno(errno)));
                        }
                        for (slot, byte) in data.iter_mut().zip(cam.controls[&key].current.iter()) {
                            *slot = *byte;
                        }
                        Ok(())
                    }
                    other => {
                        cam.log.push(Request::Get {
                            query: other,
                            size: data.len(),
                        });
                        let ctrl = &cam.controls[&key];
                        let source = match other {
                            super::UVC_GET_DEF => &ctrl.def,
                            super::UVC_GET_MAX => &ctrl.max,
                            super::UVC_GET_MIN => &ctrl.min,
                            super::UVC_GET_RES => &ctrl.res,
                            _ => &ctrl.current,
                        };
                        for (slot, byte) in data.iter_mut().zip(source.iter()) {
                            *slot = *byte;
                        }
                        Ok(())
                    }
                });
            }
            Some(match query {
                UVC_SET_CUR => {
                    cam.sets_seen += 1;
                    if cam.sets_seen == 1 {
                        if let Some(check) = cam.at_first_write.as_mut() {
                            if let Err(why) = check() {
                                cam.log.push(Request::FailedPrecondition(why));
                                return Some(Err(XuError::from_errno(libc::EIO)));
                            }
                        }
                    }
                    cam.log.push(Request::Set(data.to_vec()));
                    match cam.fail_set_from {
                        Some((from, errno)) if cam.sets_seen >= from => {
                            Err(XuError::from_errno(errno))
                        }
                        _ if cam.ignore_set_at == Some(cam.sets_seen) => Ok(()),
                        _ => {
                            // An accepted write changes what the control holds,
                            // so a read-back sees it. A fake whose GET_CUR never
                            // moved would make the read-back check pass for the
                            // wrong reason.
                            cam.current = data.to_vec();
                            Ok(())
                        }
                    }
                }
                UVC_GET_LEN => {
                    cam.log.push(Request::Get {
                        query,
                        size: data.len(),
                    });
                    // Little-endian u16, as the UVC specification defines it.
                    data[0] = (cam.len & 0xff) as u8;
                    if data.len() > 1 {
                        data[1] = ((cam.len >> 8) & 0xff) as u8;
                    }
                    Ok(())
                }
                UVC_GET_INFO => {
                    cam.log.push(Request::Get {
                        query,
                        size: data.len(),
                    });
                    data[0] = cam.info;
                    Ok(())
                }
                UVC_GET_CUR => {
                    cam.gets_seen += 1;
                    cam.log.push(Request::Get {
                        query,
                        size: data.len(),
                    });
                    if let Some(errno) = cam.fail_get_cur {
                        return Some(Err(XuError::from_errno(errno)));
                    }
                    // Answer THIS read first, then change, so the read that
                    // triggers the change still sees the old value.
                    let pending = cam
                        .change_after_gets
                        .as_ref()
                        .filter(|(after, _)| cam.gets_seen >= *after)
                        .map(|(_, v)| v.clone());
                    for (slot, byte) in data.iter_mut().zip(cam.current.iter()) {
                        *slot = *byte;
                    }
                    if let Some(v) = pending {
                        cam.current = v;
                        cam.change_after_gets = None;
                    }
                    Ok(())
                }
                other => {
                    cam.log.push(Request::Get {
                        query: other,
                        size: data.len(),
                    });
                    let source = match other {
                        super::UVC_GET_DEF => &cam.def,
                        super::UVC_GET_MAX => &cam.max,
                        super::UVC_GET_MIN => &cam.min,
                        super::UVC_GET_RES => &cam.res,
                        _ => &cam.current,
                    };
                    for (slot, byte) in data.iter_mut().zip(source.iter()) {
                        *slot = *byte;
                    }
                    Ok(())
                }
            })
        })
    }
}

/// Maximum payload length accepted for emitter XU control reads and writes.
const MAX_XU_LEN: usize = 64;

/// GET_LEN bounds check: a plausible XU control reports 1..=64 payload bytes;
/// anything else (0 from a phantom control, or an absurd length) is rejected.
fn valid_ctrl_len(len: usize) -> Option<usize> {
    (1..=MAX_XU_LEN).contains(&len).then_some(len)
}

/// GET_LEN bounds check for read-only [`microsoft_xu_report`], allowing
/// larger read-only payloads (such as extrinsics/intrinsics tables) up to
/// [`MAX_MSXU_REPORT_BYTES`] (256 bytes).
pub(crate) fn valid_report_len(len: usize) -> Option<usize> {
    (1..=MAX_MSXU_REPORT_BYTES).contains(&len).then_some(len)
}

/// Raw `GET_LEN` query returning the 16-bit payload length reported by
/// firmware without clamping to the 64-byte emitter write ceiling.
fn get_len_raw(fd: c_int, unit: u8, selector: u8) -> XuResult<usize> {
    let mut buf = [0u8; 2];
    xu_query(fd, unit, selector, UVC_GET_LEN, &mut buf)?;
    Ok(usize::from(u16::from_le_bytes(buf)))
}

/// Payload length of XU control (unit, selector), via `GET_LEN`. Read-only.
fn get_len(fd: c_int, unit: u8, selector: u8) -> XuResult<usize> {
    valid_ctrl_len(get_len_raw(fd, unit, selector)?).ok_or(XuError::Unsupported)
}

/// `GET_INFO` capability byte (UVC 1.5 table 4-3).
fn get_info(fd: c_int, unit: u8, selector: u8) -> XuResult<u8> {
    let mut buf = [0u8; 1];
    xu_query(fd, unit, selector, UVC_GET_INFO, &mut buf)?;
    Ok(buf[0])
}

/// Read `size` bytes from a control. Sized reads only; `get_len` and `get_info`
/// have fixed widths and go straight to [`xu_query`], which is where the tracing
/// lives precisely because of that.
fn get_of(fd: c_int, unit: u8, selector: u8, query: u8, size: usize) -> XuResult<Vec<u8>> {
    let mut buf = vec![0u8; size];
    xu_query(fd, unit, selector, query, &mut buf)?;
    Ok(buf)
}

fn get_cur(fd: c_int, unit: u8, selector: u8, size: usize) -> XuResult<Vec<u8>> {
    get_of(fd, unit, selector, UVC_GET_CUR, size)
}

/// The only place anything is written to a camera. Every caller goes through
/// here, so `IRLUME_LOG_EMITTER_WRITES=1` shows every emitter write irlume makes,
/// including restores. That claim was made once while the logging sat on a
/// single path and missed the one actually in use, which is exactly the sort of
/// thing this project can no longer afford to be casual about.
fn validate_write_lease(fd: c_int) -> XuResult<()> {
    #[cfg(test)]
    if fake_camera::installed() && !fake_camera::enforce_lease() {
        return Ok(());
    }
    let endpoint = std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .map_err(|_| XuError::Unresponsive(libc::ESTALE))?;
    let endpoint = endpoint
        .to_str()
        .ok_or(XuError::Unresponsive(libc::ESTALE))?;
    match crate::lease::active_permit(endpoint) {
        Ok(Some(_)) => Ok(()),
        Ok(None) | Err(_) => Err(XuError::Unresponsive(libc::ESTALE)),
    }
}

fn validate_write_safety(fd: c_int, unit: u8, selector: u8) -> Result<(), (XuError, String)> {
    #[cfg(test)]
    if fake_camera::installed() && fd < 0 {
        return Ok(());
    }
    let id = crate::uvc_descriptor::identity_from_fd(fd).map_err(|err| {
        (
            XuError::Unresponsive(libc::ESTALE),
            format!(
                "refusing XU write to unit{unit}/sel{selector}: could not read the open \
                 camera's USB descriptors ({err})"
            ),
        )
    })?;
    crate::xu_safety::check_identity_write_allowed(&id, unit, selector).map_err(|reason| {
        (
            XuError::Unsupported,
            format!("refusing unsafe XU write: {reason}"),
        )
    })
}

fn validate_read_dfu_safety(fd: c_int) -> Result<(), String> {
    #[cfg(test)]
    if fake_camera::installed() && fd < 0 {
        return Ok(());
    }
    let id = crate::uvc_descriptor::identity_from_fd(fd).map_err(|err| {
        format!("refusing XU read: could not read the open camera's USB descriptors ({err})")
    })?;
    crate::xu_safety::check_dfu_device(id.vid, id.pid)
        .map_err(|reason| format!("refusing XU read on DFU bootloader: {reason}"))
}

fn set_cur(fd: c_int, unit: u8, selector: u8, payload: &[u8]) -> XuResult<()> {
    validate_write_lease(fd)?;
    set_cur_admitted(fd, unit, selector, payload)
}

// One shared write implementation. Forward writes require whole-operation
// admission; an owned restore checks its surviving original fd separately.
fn set_cur_admitted(fd: c_int, unit: u8, selector: u8, payload: &[u8]) -> XuResult<()> {
    set_cur_admitted_checked(fd, unit, selector, payload).map_err(|(err, _)| err)
}

fn set_cur_admitted_checked(
    fd: c_int,
    unit: u8,
    selector: u8,
    payload: &[u8],
) -> Result<(), (XuError, String)> {
    validate_query_configuration(fd).map_err(|err| (err, err.to_string()))?;
    if let Err((err, why)) = validate_write_safety(fd, unit, selector) {
        irlume_common::dlog!("[ir_emitter] {why}");
        return Err((err, why));
    }
    let traced = std::env::var_os("IRLUME_LOG_EMITTER_WRITES")
        .is_some()
        .then(|| trace_node(fd));
    if let Some(node) = &traced {
        emit_trace(&write_trace(unit, selector, payload, node));
    }
    #[cfg(test)]
    writes_attempted().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut data = payload.to_vec();
    let result = xu_query(fd, unit, selector, UVC_SET_CUR, &mut data);
    if let Some(node) = &traced {
        emit_trace(&write_outcome_trace(unit, selector, node, &result));
    }
    result.map_err(|err| (err, err.to_string()))
}

/// Counts every write this module attempts, so a test can assert that a path
/// sent NOTHING to the camera.
///
/// A returned `false` cannot make that claim: a refused write and a write the
/// device rejected are both `false`, and the whole of #179 was a path that
/// looked like the second while being the first. Counting at the single choke
/// point makes "no ioctl reached the device" an assertion rather than a reading
/// of the control flow.
#[cfg(test)]
fn writes_attempted() -> &'static std::sync::atomic::AtomicUsize {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    &N
}

/// `GET_INFO` says the control accepts `GET_*` value requests (UVC 1.5
/// Table 4-3, D0 = Supports GET value requests).
pub(crate) fn info_allows_get(info: u8) -> bool {
    const GET_SUPPORTED: u8 = 1 << 0;
    info & GET_SUPPORTED != 0
}

/// `GET_INFO` says the control accepts `SET_CUR` and is not currently disabled.
///
/// D1 is "supports SET value requests". D2 and D5 mean the control is disabled
/// by an automatic mode or by the current Commit state, in which case a write is
/// not merely useless, it is a write the device has said it is not ready for.
pub(crate) fn info_allows_set(info: u8) -> bool {
    const SET_SUPPORTED: u8 = 1 << 1;
    const DISABLED_BY_AUTOMATIC: u8 = 1 << 2;
    const DISABLED_BY_COMMIT_STATE: u8 = 1 << 5;
    info & SET_SUPPORTED != 0
        && info & DISABLED_BY_AUTOMATIC == 0
        && info & DISABLED_BY_COMMIT_STATE == 0
}

/// Raw extension-unit access, for TEST TOOLING ONLY.
///
/// Payload and restoration policy are the caller's responsibility. The fd must
/// still name an interface in the active USB configuration, and writes require
/// the existing camera-operation lease.
///
/// Hidden from the documented API on purpose. Everything else in this module
/// wraps a write in evidence and an undo path; these wrappers exist so
/// `examples/xu_set.rs` and the hardware harnesses can put a control INTO a
/// state — parking it at its device default before a discovery run, or
/// planting another writer's value for the #188 leftover tests. Killing a
/// daemon mid-capture cannot do either: apply and restore are microseconds
/// apart, and a shell cannot interpose (measured on the NexiGo, pt192).
///
/// The bytes are the caller's. Nothing here validates a payload, and #159 is
/// what an invented one can cost; the only safe values are ones the device
/// itself reported (`GET_DEF`, `GET_CUR`).
#[doc(hidden)]
pub mod raw {
    use super::c_int;
    use crate::lease::CameraOperationSession;

    /// `GET_LEN` for a control, as the device reports it.
    ///
    /// # Errors
    /// Returns an error if the open device's USB descriptors cannot be read,
    /// if the device is a denylisted USB DFU bootloader, or if the UVC query fails.
    pub fn get_len(fd: c_int, unit: u8, selector: u8) -> Result<usize, String> {
        super::validate_read_dfu_safety(fd)?;
        super::get_len(fd, unit, selector).map_err(|e| e.to_string())
    }

    fn validate_raw_len(len: usize) -> Result<(), String> {
        super::valid_ctrl_len(len).map(|_| ()).ok_or_else(|| {
            format!(
                "XU payload length {len} outside supported 1..={} range",
                super::MAX_XU_LEN
            )
        })
    }

    /// One sized read of `GET_CUR`.
    ///
    /// # Errors
    /// Returns an error if `len` is outside `1..=64`, if the open device's USB
    /// descriptors cannot be read, if the device is a denylisted USB DFU
    /// bootloader, or if the UVC query fails.
    pub fn get_cur(fd: c_int, unit: u8, selector: u8, len: usize) -> Result<Vec<u8>, String> {
        validate_raw_len(len)?;
        super::validate_read_dfu_safety(fd)?;
        super::get_cur(fd, unit, selector, len).map_err(|e| e.to_string())
    }

    /// One sized read of `GET_DEF`: the device's own parking value.
    ///
    /// # Errors
    /// Returns an error if `len` is outside `1..=64`, if the open device's USB
    /// descriptors cannot be read, if the device is a denylisted USB DFU
    /// bootloader, or if the UVC query fails.
    pub fn get_def(fd: c_int, unit: u8, selector: u8, len: usize) -> Result<Vec<u8>, String> {
        validate_raw_len(len)?;
        super::validate_read_dfu_safety(fd)?;
        super::get_of(fd, unit, selector, super::UVC_GET_DEF, len).map_err(|e| e.to_string())
    }

    /// ONE `SET_CUR` under a current camera operation, owned by no restore
    /// guard and recorded in no journal.
    ///
    /// # Errors
    ///
    /// Returns an error when the operation is stale or does not cover the open
    /// endpoint, when `payload.len()` is outside `1..=64`, when the open
    /// descriptor's USB identity cannot be read, when the open device or target
    /// extension unit is blocked by the `#159` safety denylist
    /// (`crate::xu_safety`), or when the camera refuses or does not answer the
    /// write.
    pub fn set_cur(
        operation: &CameraOperationSession,
        fd: c_int,
        unit: u8,
        selector: u8,
        payload: &[u8],
    ) -> Result<(), String> {
        operation.lease().run_active(|| {
            validate_raw_len(payload.len())?;
            super::validate_write_lease(fd).map_err(|error| error.to_string())?;
            super::set_cur_admitted_checked(fd, unit, selector, payload).map_err(|(_, why)| why)
        })
    }
}

/// What a capture write did, and what its one read answered.
///
/// When `outcome` is `Wrote`, `current` is what the write DISPLACED, read on
/// the same pass that decided to write, and it is the only value a stream
/// guard may put back.
#[derive(Debug)]
struct CaptureWrite {
    outcome: Applied,
    /// What `GET_CUR` answered immediately before the write decision.
    current: Vec<u8>,
    /// The leftover record covering the write (#188), on disk from just
    /// before the `SET_CUR` and confirmed after it. Present only when the
    /// outcome is `Wrote` and the store took both steps; carried to the
    /// stream guard, which resolves it when the change is no longer
    /// outstanding.
    record: Option<crate::stream_record::StreamRecord>,
    /// The per-camera stream lock, still held, in two cases: `AlreadyHeld`,
    /// where the caller needs it to CLAIM a crash leftover; and a `Wrote`
    /// whose record could not be saved, where the lock must outlive the
    /// bookkeeping trouble or a second irlume takes the camera mid-stream
    /// (review round 5). A recorded write's lock lives inside its record.
    lock: Option<crate::stream_record::StreamLock>,
}

impl CaptureWrite {
    /// Nothing was read and nothing was sent: a check refused before the
    /// control was consulted at all.
    fn refused() -> Self {
        CaptureWrite {
            outcome: Applied::Nothing,
            current: Vec::new(),
            record: None,
            lock: None,
        }
    }
}

/// The one tail every capture write goes through: read what the control holds,
/// and write only when it differs.
///
/// The read and the write decision are ONE pass, which is the point. `enable`
/// used to read `GET_CUR` itself, record that as the guard's restore value, and
/// then let the apply path read `GET_CUR` a second time to decide whether to
/// write. Another client landing between the two reads got the FIRST, stale
/// value restored over its own when the stream ended (#190). Here the value the
/// guard records is the value the write displaced, because they are the same
/// read.
///
/// The restore value used to be `GET_DEF`, on the reading that Microsoft's
/// sequence ends by "unsetting" the control. That destroys a non-default mode
/// another program deliberately established; putting back what was displaced
/// restores a control found at its default to its default, and a control found
/// anywhere else to where its owner left it.
///
/// A `SET_CUR` the camera rejects is `Nothing`, not an error: the callers that
/// used to propagate it discarded the detail, and the override memo records it
/// as a refusal either way. A `GET_CUR` that cannot be read IS an error — with
/// no answer there is no restore value, so nothing may be written.
///
/// Around the write sits the leftover record (#188), in two phases. The
/// PREPARED record goes on disk before the `SET_CUR`, because recording after
/// the write leaves a crash window with an unrecorded write in it; it is
/// rewritten as APPLIED once the camera accepts, because a record published
/// before a write that never happened must not authorise a claim — the value
/// it matches could be another program's later, deliberate choice. Both steps
/// happen under the per-camera stream lock, taken here BEFORE the read so the
/// value recorded as displaced is the one read under the same exclusion that
/// covers the write.
///
/// `current` is the last value THIS PROCESS observed before its `SET_CUR`.
/// UVC exposes GET_CUR and SET_CUR as separate requests with no
/// compare-and-swap, so the lock serialises irlume's own writers only; a
/// non-cooperating client can still move the control inside the window, and
/// its value would be overwritten and not restored. That window cannot be
/// closed from software on this interface.
///
/// Recording is BEST-EFFORT, in the opposite direction from the #183 journal,
/// and deliberately: a discovery write is exploratory bytes nobody can
/// re-derive, so an unwritable journal refuses the write; this record is
/// crash bookkeeping for a documented mode derived from the camera itself,
/// and refusing here would turn a full store, a read-only state directory or
/// a busy lock into IR authentication going dark. The cost of proceeding
/// unrecorded is that a kill mid-stream leaves a leftover no later session
/// can claim, which is exactly the pre-#188 status quo.
#[derive(Debug, PartialEq)]
enum CaptureWriteError {
    Hardware(XuError),
    Guard(String),
}

#[derive(Debug)]
enum GuardedApplyError<E> {
    Apply(E),
    Guard(String),
}

impl From<XuError> for CaptureWriteError {
    fn from(error: XuError) -> Self {
        Self::Hardware(error)
    }
}

fn write_if_different_guarded(
    fd: c_int,
    unit: u8,
    selector: u8,
    len: usize,
    wanted: &[u8],
    id: &crate::uvc_descriptor::CameraIdentity,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<CaptureWrite, CaptureWriteError> {
    write_if_different_inner(fd, unit, selector, len, wanted, id, before_forward_write)
}

fn write_if_different_inner(
    fd: c_int,
    unit: u8,
    selector: u8,
    len: usize,
    wanted: &[u8],
    id: &crate::uvc_descriptor::CameraIdentity,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<CaptureWrite, CaptureWriteError> {
    if let Err(reason) = crate::xu_safety::check_identity_write_allowed(id, unit, selector) {
        irlume_common::dlog!("[ir_emitter] refusing write to unit{unit}/sel{selector}: {reason}");
        eprintln!("irlume: not driving unit{unit}/sel{selector}: {reason}");
        return Ok(CaptureWrite::refused());
    }
    let lock = match crate::stream_record::acquire(id) {
        Ok(lock) => Some(lock),
        // A LIVE irlume guard owns this camera. Writing anyway — even
        // unrecorded — is what review round 4 caught: the owner's restore
        // would read the newcomer's bytes as "somebody else's", discard the
        // only record, and the newcomer's own restore would then put the
        // OWNER'S value back instead of the original. Nothing is sent at
        // all; the control keeps whatever the live owner is doing with it.
        Err(crate::stream_record::AcquireError::Busy) => {
            eprintln!(
                "irlume: not driving unit{unit}/sel{selector}: another live irlume stream \
                 owns this camera's emitter"
            );
            return Ok(CaptureWrite::refused());
        }
        Err(crate::stream_record::AcquireError::Protected(why)) => {
            eprintln!("irlume: not driving unit{unit}/sel{selector}: {why}");
            return Ok(CaptureWrite::refused());
        }
        // Machine trouble, nobody contesting: proceed without bookkeeping,
        // the same degradation as an unwritable record.
        Err(crate::stream_record::AcquireError::Unavailable(why)) => {
            eprintln!(
                "irlume: cannot lock unit{unit}/sel{selector}'s emitter bookkeeping ({why}); \
                 driving the emitter without crash recovery"
            );
            None
        }
    };
    let current = get_cur(fd, unit, selector, len)?;
    if current == *wanted {
        // Said distinctly from `Wrote` because the two diverge at stream end:
        // these bytes are another writer's state, and a guard armed here would
        // end the stream by writing over them. The lock rides along so the
        // caller can ask whether a stream record marks them as irlume's own.
        return Ok(CaptureWrite {
            outcome: Applied::AlreadyHeld,
            current,
            record: None,
            lock,
        });
    }
    let (record, bare_lock) = match lock {
        Some(lock) => {
            match crate::stream_record::save(lock, id, unit, selector, wanted, &current) {
                Ok(record) => (Some(record), None),
                // An applied record for a change that may still be live sits
                // at this camera's path. Writing would either destroy its
                // only recovery data (rename over it) or make an unrecorded
                // change on top of an unresolved one. Neither; nothing is
                // sent (review round 5).
                Err(crate::stream_record::SaveError::Outstanding {
                    unit: old_unit,
                    selector: old_selector,
                }) => {
                    eprintln!(
                        "irlume: not driving unit{unit}/sel{selector}: an unresolved record \
                         for unit{old_unit}/sel{old_selector} is outstanding on this camera \
                         and would be destroyed; a capture on that control resolves an \
                         applied record automatically, an unconfirmed one needs a look at \
                         the ir-emitter-stream store"
                    );
                    return Ok(CaptureWrite::refused());
                }
                // A record this build must not reason its way past: refuse
                // the write rather than either destroying it or stacking an
                // unrecorded change on top of it (review round 7).
                Err(crate::stream_record::SaveError::Protected { why }) => {
                    eprintln!("irlume: not driving unit{unit}/sel{selector}: {why}");
                    return Ok(CaptureWrite::refused());
                }
                // Machine trouble, nobody contesting. Proceed unrecorded, and
                // KEEP the lock: dropping it here handed the camera to a
                // second irlume mid-stream (review round 5).
                Err(crate::stream_record::SaveError::Unavailable { lock, why }) => {
                    eprintln!(
                        "irlume: cannot record this stream's write to unit{unit}/sel{selector} \
                         ({why}); driving the emitter anyway — a crash before the restore would \
                         leave the mode set with nothing marking it as irlume's"
                    );
                    (None, Some(lock))
                }
            }
        }
        // The lock itself is unavailable (reported at acquire); nobody
        // demonstrably contests the camera, so the write proceeds without
        // bookkeeping or exclusion — there is nothing left to hold.
        None => (None, None),
    };
    if let Err(why) = before_forward_write() {
        if let Some(record) = record {
            if let Err(error) = record.resolve() {
                eprintln!("irlume: {error}");
            }
        }
        return Err(CaptureWriteError::Guard(why));
    }
    if set_cur(fd, unit, selector, wanted).is_ok() {
        // Confirm only after the camera accepted. A failure here leaves the
        // record PREPARED on disk — the write happened, but a crash from this
        // state leaves a leftover no claim will touch, which is reported and
        // is the safe direction — and the HANDLE is kept: it holds the stream
        // lock, which must live as long as the change does.
        let record = record.map(|r| match r.mark_applied() {
            Ok(r) => r,
            Err(e) => {
                let (r, why) = *e;
                eprintln!(
                    "irlume: the emitter write to unit{unit}/sel{selector} succeeded but its \
                     record could not be confirmed ({why}); a crash before the restore would \
                     leave a leftover no later session will claim"
                );
                r
            }
        });
        return Ok(CaptureWrite {
            outcome: Applied::Wrote,
            current,
            record,
            lock: bare_lock,
        });
    }
    // The write never landed, so the record describes a change that does not
    // exist; a leftover of it would refuse to claim anyway (prepared records
    // never authorise), but there is no reason to leave it lying around. A
    // failed removal is inert litter for the same reason, and no hardware
    // change exists for the lock to protect.
    if let Some(record) = record {
        if let Err(why) = record.resolve() {
            eprintln!("irlume: {why}");
        }
    }
    Ok(CaptureWrite {
        outcome: Applied::Nothing,
        current,
        record: None,
        lock: None,
    })
}

/// What one pass over a proc tree could establish about other holders of a
/// device node. `consumers` is only what the scan positively SAW; a blind spot
/// is a separate fact, never an empty list.
#[derive(Debug, Default, PartialEq)]
struct ConsumerScan {
    /// PIDs, with names as `holder_name` shows them ("?" when the name
    /// cannot be read or nothing of it is left), of OTHER processes seen
    /// holding the node.
    consumers: Vec<(u32, String)>,
    /// At least one process refused inspection. Reading another process's
    /// `/proc/<pid>/fd` is gated by PTRACE_MODE_READ_FSCREDS, not by file
    /// permissions (proc_pid_fd(5), ptrace(2)); the packaged daemon keeps only
    /// CAP_DAC_OVERRIDE and CAP_FOWNER, and root without CAP_SYS_PTRACE does
    /// not pass that gate. Every cross-uid consumer in a desktop session
    /// therefore lands HERE, not in `consumers`. Collapsing this bit into "no
    /// consumer" is exactly how the scan failed open in production; closing
    /// the blind spot itself is #207.
    permission_denied: bool,
}

impl ConsumerScan {
    /// Only a consumer the scan actually saw stands the emitter down. A blind
    /// spot must not: under the packaged capability set the scan is blind to
    /// every cross-uid process, so treating `permission_denied` as a consumer
    /// would make every packaged capture inert and the emitter permanently
    /// dark. The caller reports the blind spot instead (#207 owns removing it).
    fn stands_down(&self) -> bool {
        !self.consumers.is_empty()
    }
}

/// Scan `proc_root` (`/proc` in production; a constructed tree in tests) for
/// other processes holding `dev` open.
///
/// The check is definitionally racy (a consumer can arrive one instant after
/// the scan), and that is acceptable for what it guards: honouring the sharing
/// contract for consumers that exist at decision time, not a mutual-exclusion
/// primitive (the kernel lock does that for irlume's own processes). Only a
/// PERMISSION denial marks the scan incomplete: a pid dir that vanished
/// mid-scan, an fd-less kernel thread, or a missing root are the ordinary
/// churn of /proc, and counting them as blind spots would put the degradation
/// warning on every scan on every machine.
fn foreign_consumers(proc_root: &std::path::Path, dev: &str, self_pid: u32) -> ConsumerScan {
    if dev.is_empty() {
        return ConsumerScan::default();
    }
    foreign_consumers_on_nodes(proc_root, &[dev.to_owned()], self_pid)
}

fn foreign_consumers_on_nodes(
    proc_root: &std::path::Path,
    devs: &[String],
    self_pid: u32,
) -> ConsumerScan {
    let mut scan = ConsumerScan::default();
    if devs.is_empty() || devs.iter().all(String::is_empty) {
        return scan;
    }
    let entries = match std::fs::read_dir(proc_root) {
        Ok(entries) => entries,
        Err(err) => {
            scan.permission_denied = err.kind() == std::io::ErrorKind::PermissionDenied;
            return scan;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let fds = match std::fs::read_dir(entry.path().join("fd")) {
            Ok(fds) => fds,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    scan.permission_denied = true;
                }
                continue;
            }
        };
        let mut holds = false;
        for fd in fds {
            let Ok(fd) = fd else { continue };
            match std::fs::read_link(fd.path()) {
                Ok(target)
                    if devs.iter().any(|dev| {
                        !dev.is_empty() && target.as_os_str() == std::ffi::OsStr::new(dev)
                    }) =>
                {
                    holds = true;
                    break;
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    scan.permission_denied = true;
                }
                Err(_) => {}
            }
        }
        if holds {
            let comm = std::fs::read(entry.path().join("comm"))
                .ok()
                .and_then(|comm| crate::holder_name(&comm))
                .unwrap_or_else(|| "?".into());
            scan.consumers.push((pid, comm));
        }
    }
    scan
}

/// Collect `/dev/<node>` paths for all video4linux nodes sharing `device`'s
/// VideoControl USB interface so a VideoControl-scoped write (such as MSXU
/// `0x09` Metadata) stands down when another process holds any sibling node
/// (e.g. the RGB node on the same VideoControl interface).
///
/// Returns `Err(())` when sysfs cannot be inspected (fail closed).
fn same_videocontrol_nodes(
    device: &str,
    video_class_root: &std::path::Path,
) -> Result<Vec<String>, ()> {
    let mut nodes = Vec::new();
    let push_unique = |list: &mut Vec<String>, path: String| {
        if !path.is_empty() && !list.iter().any(|existing| existing == &path) {
            list.push(path);
        }
    };
    push_unique(&mut nodes, device.to_owned());
    let canonical = std::fs::canonicalize(device).ok();
    if let Some(ref resolved) = canonical {
        if let Some(s) = resolved.to_str() {
            push_unique(&mut nodes, s.to_owned());
        }
    }
    let node_name = canonical
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new(device))
        .file_name()
        .and_then(|n| n.to_str());
    let Some(node_name) = node_name else {
        return Ok(nodes);
    };
    let dev_link = video_class_root.join(node_name).join("device");
    let target_iface = match std::fs::canonicalize(&dev_link) {
        Ok(iface) => iface,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Err(()),
        Err(_) => return Ok(nodes),
    };
    let entries = std::fs::read_dir(video_class_root).map_err(|_| ())?;
    for entry in entries {
        let entry = entry.map_err(|_| ())?;
        match std::fs::canonicalize(entry.path().join("device")) {
            Ok(iface) if iface == target_iface => {
                if let Some(name) = entry.file_name().to_str() {
                    push_unique(&mut nodes, format!("/dev/{name}"));
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Err(()),
            Err(_) => {}
        }
    }
    Ok(nodes)
}

fn apply_capture_action_guarded(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    action: CaptureAction,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(Option<CaptureWrite>, Vec<u8>), String> {
    match action {
        CaptureAction::Nothing => Ok((None, Vec::new())),
        CaptureAction::Override(ctrl) => {
            let payload = ctrl.payload.clone();
            apply_override_guarded(fd, id, &ctrl, before_forward_write)
                .map(|write| (Some(write), payload))
        }
        CaptureAction::DeviceDefault { unit, selector } => {
            match apply_device_default_guarded(fd, id, unit, selector, before_forward_write) {
                Ok((write, sent)) => Ok((Some(write), sent)),
                Err(GuardedApplyError::Apply(_)) => Ok((None, Vec::new())),
                Err(GuardedApplyError::Guard(why)) => Err(why),
            }
        }
        CaptureAction::KnownPayload(ctrl) => {
            match apply_known_payload_guarded(fd, id, &ctrl, before_forward_write) {
                Ok(write) => Ok((Some(write), ctrl.payload)),
                Err(GuardedApplyError::Apply(_)) => Ok((None, Vec::new())),
                Err(GuardedApplyError::Guard(why)) => Err(why),
            }
        }
    }
}

/// Light the emitter on the open `fd` for `device`, if a control is configured.
/// Returns whether a `SET_CUR` succeeded. Best-effort.
///
/// Three kinds of control reach here and they are not trusted equally:
///
/// - `IRLUME_IR_EMITTER` is a person typing a control they got from vendor
///   documentation. Naming a control is consent to write it, so the unit may be
///   a vendor's rather than Microsoft's; it is not consent to write to a control
///   the camera has never said it has. It goes through `apply_override`, which
///   requires the same evidence from the descriptor and the device that every
///   other write here requires, and is attempted at most once per camera per
///   process.
/// - A control `ir-setup` recorded is applied by re-reading the camera's own
///   default for it. The file stores coordinates, never a payload, so the bytes
///   written are the device's and are checked the same way discovery checks
///   them.
/// - The built-in table carries a payload, because it is a compiled-in constant
///   validated against that exact USB product rather than a value read from a
///   file that anything could have written.
///
/// All three must name a control the attached camera's descriptor says it
/// implements.
///
/// At most one write is attempted. Selection falls through only when a candidate
/// fails validation, which happens before any ioctl. Once a `SET_CUR` has been
/// sent, its result is the answer: sending a second payload to a camera that just
/// failed to accept the first is how the search in #159 kept going.
///
/// Takes the `Arc<Handle>` from `v4l::Device::handle()` rather than the raw fd
/// it wraps. The guard writes to this descriptor when the stream ends, and a
/// bare integer permitted the device to be dropped first, the number recycled
/// by the next `open`, and the restore delivered to whatever now holds it —
/// hardware-target substitution through the API of the type that exists to
/// prevent it (#189). Holding the `Arc` makes the descriptor outlive the guard
/// by construction.
pub fn enable(handle: std::sync::Arc<v4l::device::Handle>, card: &str, device: &str) -> StreamMode {
    enable_guarded(handle, card, device, false, &mut || Ok(()))
        .unwrap_or_else(|_| unreachable!("the unguarded path cannot refuse"))
}

/// READ-ONLY report of every extension unit a device advertises, plus the
/// Microsoft camera-control XU's published contract (capabilities, length,
/// defaults, current values, and bounds) for all six tracked selectors:
/// exposure (`0x02`), face authentication (`0x06`), camera extrinsics
/// (`0x07`), camera intrinsics (`0x08`), metadata (`0x09`), and IR torch
/// (`0x0A`).
///
/// Performs zero writes: only the read-only query requests (`GET_INFO`,
/// `GET_LEN`, `GET_DEF`, `GET_CUR`, `GET_MIN`, and `GET_MAX`) that the kernel
/// documents for enumeration, strictly gated on descriptor `bmControls`
/// advertisement, `GET_INFO` D0, and `1..=MAX_MSXU_REPORT_BYTES` (256 bytes).
/// The camera-control safety dossier
/// (`docs/research/2026-08-22-camera-control-safety-dossier.md`) classes
/// control reads as safe: no documented incident has arisen from a read, and
/// nothing is restored because nothing is displaced. Its purpose is to answer,
/// per fleet camera, which Windows Hello MSXU controls are exposed (including
/// firmware strobe modes, metadata, and optical geometry tables) as documented
/// in `docs/research/2026-08-22-windows-hello-camera-control-dossier.md`.
///
/// # Errors
/// `Io` or `Hardware` when the device cannot be opened, its USB identity cannot
/// be resolved from sysfs, or the USB device is a denylisted DFU bootloader
/// (`#159`). Individual control queries that the camera refuses are recorded in
/// the report, not errors: a control that will not answer a read would
/// certainly not survive a write.
pub fn microsoft_xu_report(device: &str) -> irlume_common::Result<String> {
    let dev = crate::hostfs::open_video(device).map_err(|e| crate::map_io(device, e))?;
    let fd = dev.handle().fd();
    let id = crate::uvc_descriptor::identity_from_fd(fd)
        .map_err(|e| crate::Error::Hardware(format!("{device}: identity: {e}")))?;
    if let Err(reason) = crate::xu_safety::check_dfu_device(id.vid, id.pid) {
        return Err(crate::Error::Hardware(format!("{device}: {reason}")));
    }
    let mut out = format!(
        "{device}: vid {:04x} pid {:04x}, configuration {}, interface {}\n",
        id.vid,
        id.pid,
        id.configuration_value()
            .map_or_else(|| "unknown".into(), |value| value.to_string()),
        id.interface_number
    );
    let units = id.extension_units();
    if units.is_empty() {
        out.push_str("  no extension units advertised\n");
        return Ok(out);
    }
    append_extension_unit_inventory(&mut out, &units);
    let Some(ms) = id.microsoft_xu() else {
        out.push_str("  no single Microsoft XU (none, or ambiguous)\n");
        return Ok(out);
    };
    struct FdXuReportIo(c_int);
    impl XuReportIo for FdXuReportIo {
        fn get_info(&mut self, unit: u8, selector: u8) -> XuResult<u8> {
            get_info(self.0, unit, selector)
        }
        fn get_len(&mut self, unit: u8, selector: u8) -> XuResult<usize> {
            get_len_raw(self.0, unit, selector)
        }
        fn get_def(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
            get_of(self.0, unit, selector, UVC_GET_DEF, len)
        }
        fn get_cur(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
            get_cur(self.0, unit, selector, len)
        }
        fn get_min(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
            get_of(self.0, unit, selector, UVC_GET_MIN, len)
        }
        fn get_max(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
            get_of(self.0, unit, selector, UVC_GET_MAX, len)
        }
    }
    append_microsoft_xu_selector_report(&mut out, &ms, &mut FdXuReportIo(fd));
    Ok(out)
}

fn append_extension_unit_inventory(
    out: &mut String,
    units: &[crate::uvc_descriptor::ExtensionUnit],
) {
    for xu in units {
        let max_selector = xu
            .bm_controls
            .len()
            .saturating_mul(8)
            .min(usize::from(u8::MAX));
        let selectors: Vec<String> = (1..=max_selector)
            .filter(|&bit| {
                let byte = (bit - 1) / 8;
                let mask = 1u8 << ((bit - 1) % 8);
                xu.bm_controls.get(byte).is_some_and(|b| (b & mask) != 0)
            })
            .map(|bit| format!("{bit:02x}"))
            .collect();
        let kind = if xu.is_microsoft_xu() {
            "MICROSOFT MS_CAMERA_CONTROL_XU".to_string()
        } else if let Some(label) = extension_unit_family_label(xu) {
            format!("vendor ({label})")
        } else {
            "vendor".to_string()
        };
        out.push_str(&format!(
            "  XU unit {} {}: {} selector(s): {}\n",
            xu.unit_id,
            kind,
            selectors.len(),
            selectors.join(",")
        ));
    }
}

/// Hard upper bound on a single read-only MSXU control payload read by
/// [`microsoft_xu_report`]. Rejects zero-length and oversized controls before
/// issuing any `GET_DEF`/`GET_CUR`/`GET_MIN`/`GET_MAX` ioctl.
pub(crate) const MAX_MSXU_REPORT_BYTES: usize = 256;

/// Decoded `KSCAMERA_EXTENDEDPROP_VIDEOPROCSETTING` tail when an extended
/// property payload carries `Size >= 64` bytes (32-byte header + 32-byte
/// setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExtendedPropVideoProc {
    pub(crate) mode: u32,
    pub(crate) min: i32,
    pub(crate) max: i32,
    pub(crate) step: i32,
    pub(crate) current: i64,
}

/// Decoded `KSCAMERA_EXTENDEDPROP_HEADER` (`ksmedia.h`, 32 bytes: `Version` at
/// +0, `PinId` at +4, `Size` at +8, `Result` at +12, `Flags` at +16,
/// `Capability` at +24) plus optional trailing `KSCAMERA_EXTENDEDPROP_VALUE`
/// (8 bytes, total >= 40) or `KSCAMERA_EXTENDEDPROP_VIDEOPROCSETTING` (32
/// bytes, total >= 64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExtendedPropHeaderSummary {
    pub(crate) version: u32,
    pub(crate) pin_id: u32,
    pub(crate) size: u32,
    pub(crate) result: u32,
    pub(crate) flags: u64,
    pub(crate) capability: u64,
    pub(crate) value: Option<u64>,
    pub(crate) video_proc: Option<ExtendedPropVideoProc>,
}

/// Decoded 15-byte Microsoft UVC 1.5 `MSXU_CONTROL_EXPOSURE` (`0x02`) wire
/// payload: 7-byte little-endian `bmControlFlags` followed by 8-byte
/// little-endian `qwValue` (100 ns units).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExposureWireValue {
    pub(crate) control_flags: u64,
    pub(crate) value_100ns: u64,
}

/// Decoded 8-byte Microsoft UVC 1.5 `MSXU_CONTROL_IR_TORCH` (`0x0A`) wire
/// payload: 4-byte little-endian `dwMode` followed by 4-byte little-endian
/// `dwValue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IrTorchWireValue {
    pub(crate) mode: u32,
    pub(crate) value: u32,
}

/// `bCaptureType` inside a Microsoft UVC 1.5 §2.2.2.7 (`0x07` Extrinsics) or
/// §2.2.2.8 (`0x08` Intrinsics) endpoint entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UvcCaptureType {
    Video,
    Still,
    Reserved(u8),
}

impl UvcCaptureType {
    fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Video,
            1 => Self::Still,
            other => Self::Reserved(other),
        }
    }

    fn label(self) -> String {
        match self {
            Self::Video => "video".to_string(),
            Self::Still => "still".to_string(),
            Self::Reserved(code) => format!("reserved({code:#04x})"),
        }
    }
}

/// One endpoint entry inside a Microsoft UVC 1.5 `MSXU_CONTROL_CAMERA_EXTRINSICS`
/// (`0x07`) or `MSXU_CONTROL_CAMERA_INTRINSICS` (`0x08`) wire container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UvcGeometryEntry {
    pub(crate) interface_number: u8,
    pub(crate) capture_type: UvcCaptureType,
    pub(crate) data_size: u16,
    /// Leading little-endian `u32` of `bData` when `data_size >= 4`:
    /// `MFCameraExtrinsics.TransformCount` (`0x07`) or
    /// `MFPinholeCameraIntrinsics.IntrinsicModelCount` (`0x08`).
    pub(crate) header_count: Option<u32>,
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn le_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    let slice: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(slice))
}

fn le_u56(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(7)?)?;
    let mut padded = [0u8; 8];
    padded[..7].copy_from_slice(slice);
    Some(u64::from_le_bytes(padded))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn le_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    let slice: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(i64::from_le_bytes(slice))
}

/// Decode a `KSCAMERA_EXTENDEDPROP_HEADER` payload in pure Rust with strict
/// bounds checks (little-endian, zero `unsafe`).
///
/// Field layout per `ksmedia.h` (`tagKSCAMERA_EXTENDEDPROP_HEADER`):
/// `Version` (`+0`, `u32`), `PinId` (`+4`, `u32`), `Size` (`+8`, `u32`),
/// `Result` (`+12`, `u32`), `Flags` (`+16`, `u64`), `Capability` (`+24`, `u64`).
pub(crate) fn parse_extended_prop_header(bytes: &[u8]) -> Option<ExtendedPropHeaderSummary> {
    const HEADER_BYTES: usize = 32;
    const VALUE_TOTAL_BYTES: usize = 40;
    const VIDEOPROC_TOTAL_BYTES: usize = 64;

    if bytes.len() < HEADER_BYTES {
        return None;
    }
    let version = le_u32(bytes, 0)?;
    let pin_id = le_u32(bytes, 4)?;
    let size = le_u32(bytes, 8)?;
    let result = le_u32(bytes, 12)?;
    let flags = le_u64(bytes, 16)?;
    let capability = le_u64(bytes, 24)?;

    let declared_size = usize::try_from(size).ok()?;
    if version == 0 || declared_size < HEADER_BYTES || declared_size > bytes.len() {
        return None;
    }

    let (value, video_proc) = if declared_size >= VIDEOPROC_TOTAL_BYTES {
        let mode = le_u32(bytes, 32)?;
        let min = le_i32(bytes, 36)?;
        let max = le_i32(bytes, 40)?;
        let step = le_i32(bytes, 44)?;
        let current_u64 = le_u64(bytes, 48)?;
        let current = le_i64(bytes, 48)?;
        (
            Some(current_u64),
            Some(ExtendedPropVideoProc {
                mode,
                min,
                max,
                step,
                current,
            }),
        )
    } else if declared_size >= VALUE_TOTAL_BYTES {
        (Some(le_u64(bytes, 32)?), None)
    } else {
        (None, None)
    };

    Some(ExtendedPropHeaderSummary {
        version,
        pin_id,
        size,
        result,
        flags,
        capability,
        value,
        video_proc,
    })
}

/// Decode a Microsoft UVC 1.5 `MSXU_CONTROL_EXPOSURE` (`0x02`) 15-byte wire
/// payload (`bmControlFlags: 7 bytes LE` + `qwValue: 8 bytes LE`).
pub(crate) fn parse_exposure_wire(bytes: &[u8]) -> Option<ExposureWireValue> {
    if bytes.len() != 15 {
        return None;
    }
    Some(ExposureWireValue {
        control_flags: le_u56(bytes, 0)?,
        value_100ns: le_u64(bytes, 7)?,
    })
}

/// Decode a Microsoft UVC 1.5 `MSXU_CONTROL_IR_TORCH` (`0x0A`) 8-byte wire
/// payload (`dwMode: u32 LE` + `dwValue: u32 LE`).
pub(crate) fn parse_ir_torch_wire(bytes: &[u8]) -> Option<IrTorchWireValue> {
    if bytes.len() != 8 {
        return None;
    }
    Some(IrTorchWireValue {
        mode: le_u32(bytes, 0)?,
        value: le_u32(bytes, 4)?,
    })
}

/// Decode a Microsoft UVC 1.5 §2.2.2.7 (`0x07` Extrinsics) or §2.2.2.8
/// (`0x08` Intrinsics) wire container: `bNumEntries` (`u8`) followed by
/// `bNumEntries` entries of `(bInterfaceNumber: u8, bCaptureType: u8,
/// wSize: u16 LE, bData[wSize])` and optional zero trailing padding.
pub(crate) fn parse_uvc_geometry_entries(bytes: &[u8]) -> Option<Vec<UvcGeometryEntry>> {
    let count = usize::from(*bytes.first()?);
    let mut cursor = 1usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let hdr_end = cursor.checked_add(4)?;
        let hdr = bytes.get(cursor..hdr_end)?;
        let interface_number = hdr[0];
        let capture_type = UvcCaptureType::from_byte(hdr[1]);
        let data_size = u16::from_le_bytes([hdr[2], hdr[3]]);
        let data_end = hdr_end.checked_add(usize::from(data_size))?;
        let data = bytes.get(hdr_end..data_end)?;
        let header_count = if data.len() >= 4 {
            le_u32(data, 0)
        } else {
            None
        };
        out.push(UvcGeometryEntry {
            interface_number,
            capture_type,
            data_size,
            header_count,
        });
        cursor = data_end;
    }
    if bytes[cursor..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(out)
}

fn format_extended_prop_summary(summary: &ExtendedPropHeaderSummary) -> String {
    let mut out = format!(
        "version={} size={} flags={:#x} cap={:#x}",
        summary.version, summary.size, summary.flags, summary.capability
    );
    if let Some(vp) = summary.video_proc {
        out.push_str(&format!(
            " mode={} min={} max={} step={} cur={}",
            vp.mode, vp.min, vp.max, vp.step, vp.current
        ));
    } else if let Some(value) = summary.value {
        out.push_str(&format!(" value={value}"));
    }
    out
}

/// Minimum UVC 1.5 `MFCameraExtrinsic_CalibratedTransform` record size in
/// bytes: 16-byte GUID + 3*f32 position + 4*f32 rotation quaternion = 44 bytes.
const MSXU_EXTRINSICS_TRANSFORM_BYTES: usize = 44;
/// Minimum UVC 1.5 `MFCameraIntrinsic_PinholeCameraModel` record size in bytes:
/// 2*u32 resolution + 2*f32 focal length + 2*f32 principal point = 24 bytes.
const MSXU_INTRINSICS_MIN_MODEL_BYTES: usize = 24;

fn format_geometry_payload(bytes: &[u8], count_label: &str, min_record_bytes: usize) -> String {
    match parse_uvc_geometry_entries(bytes) {
        Some(entries) if entries.is_empty() => "entries(0)".to_string(),
        Some(entries) => {
            let formatted: Vec<String> = entries
                .iter()
                .map(|entry| {
                    let mut item = format!(
                        "iface={:#04x} {} size={}",
                        entry.interface_number,
                        entry.capture_type.label(),
                        entry.data_size
                    );
                    if let Some(n) = entry.header_count {
                        let payload_after_count = usize::from(entry.data_size).saturating_sub(4);
                        let complete = usize::try_from(n)
                            .ok()
                            .and_then(|c| c.checked_mul(min_record_bytes))
                            .is_some_and(|need| payload_after_count >= need);
                        if complete {
                            item.push_str(&format!(" {count_label}={n}"));
                        } else {
                            item.push_str(&format!(" declared_{count_label}={n} (incomplete)"));
                        }
                    }
                    item
                })
                .collect();
            format!("entries({}: {})", entries.len(), formatted.join(", "))
        }
        None => format!("unparsed ({} bytes)", bytes.len()),
    }
}

fn format_control_payload(selector: u8, bytes: &[u8]) -> String {
    if selector == crate::uvc_descriptor::MSXU_EXPOSURE {
        if let Some(exp) = parse_exposure_wire(bytes) {
            return format!("(flags={:#x} value={})", exp.control_flags, exp.value_100ns);
        }
    } else if selector == crate::uvc_descriptor::MSXU_IR_TORCH {
        if let Some(torch) = parse_ir_torch_wire(bytes) {
            return format!("(mode={:#x} value={})", torch.mode, torch.value);
        }
    } else if let Some(hdr) = parse_extended_prop_header(bytes) {
        return format!("({})", format_extended_prop_summary(&hdr));
    }
    format!("unparsed ({} bytes)", bytes.len())
}

fn format_control_slot(label: &str, selector: u8, result: &XuResult<Vec<u8>>) -> String {
    match result {
        Ok(bytes) => format!("{label}={}", format_control_payload(selector, bytes)),
        Err(err) => format!("{label}=refused ({err})"),
    }
}

trait XuReportIo {
    fn get_info(&mut self, unit: u8, selector: u8) -> XuResult<u8>;
    fn get_len(&mut self, unit: u8, selector: u8) -> XuResult<usize>;
    fn get_def(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>>;
    fn get_cur(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>>;
    fn get_min(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>>;
    fn get_max(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>>;
}

fn append_microsoft_xu_selector_report(
    out: &mut String,
    ms: &crate::uvc_descriptor::ExtensionUnit,
    io: &mut impl XuReportIo,
) {
    use crate::uvc_descriptor::{
        MSXU_CAMERA_EXTRINSICS, MSXU_CAMERA_INTRINSICS, MSXU_EXPOSURE, MSXU_FACE_AUTHENTICATION,
        MSXU_IR_TORCH, MSXU_METADATA,
    };

    let mut unresponsive: Option<XuError> = None;
    for (name, selector) in [
        ("exposure", MSXU_EXPOSURE),
        ("face-auth", MSXU_FACE_AUTHENTICATION),
        ("extrinsics", MSXU_CAMERA_EXTRINSICS),
        ("intrinsics", MSXU_CAMERA_INTRINSICS),
        ("metadata", MSXU_METADATA),
        ("ir-torch", MSXU_IR_TORCH),
    ] {
        if !ms.advertises(selector) {
            out.push_str(&format!("  {name} (sel {selector:02x}): not advertised\n"));
            continue;
        }
        if let Some(err) = unresponsive {
            out.push_str(&format!("  {name} (sel {selector:02x}): skipped ({err})\n"));
            continue;
        }
        let unit = ms.unit_id;
        let info_res = io.get_info(unit, selector);
        if let Err(err @ XuError::Unresponsive(_)) = info_res {
            unresponsive = Some(err);
        }
        let info = info_res
            .map(|b| format!("{b:#04x}"))
            .unwrap_or_else(|e| format!("refused ({e})"));

        let len_res = match unresponsive {
            Some(err) => Err(err),
            None => {
                let res = io.get_len(unit, selector);
                if let Err(err @ XuError::Unresponsive(_)) = res {
                    unresponsive = Some(err);
                }
                res
            }
        };
        let len = len_res
            .map(|n| n.to_string())
            .unwrap_or_else(|e| format!("refused ({e})"));

        let read_gate = match (unresponsive, info_res, len_res) {
            (Some(err), _, _) => Err(format!("refused ({err})")),
            (None, Ok(info_byte), _) if !info_allows_get(info_byte) => {
                Err("skipped (GET unsupported)".to_string())
            }
            (None, Err(err), _) => Err(format!("skipped (GET_INFO {err})")),
            (None, Ok(_), Err(err)) => Err(format!("refused ({err})")),
            (None, Ok(_), Ok(n)) if valid_report_len(n).is_none() => {
                Err("skipped (len out of bounds)".to_string())
            }
            (None, Ok(_), Ok(n)) => Ok(n),
        };

        let is_legacy_hex_selector =
            selector == MSXU_FACE_AUTHENTICATION || selector == MSXU_METADATA;
        if is_legacy_hex_selector {
            let Ok(n) = read_gate else {
                let reason = read_gate.unwrap_err();
                out.push_str(&format!(
                    "  {name} (sel {selector:02x}): info={info} len={len} def={reason} cur={reason} max={reason}\n"
                ));
                continue;
            };
            let def_res = match unresponsive {
                Some(err) => Err(err),
                None => {
                    let res = io.get_def(unit, selector, n);
                    if let Err(err @ XuError::Unresponsive(_)) = res {
                        unresponsive = Some(err);
                    }
                    res
                }
            };
            let def = def_res
                .map(|v| format!("{v:02x?}"))
                .unwrap_or_else(|e| format!("refused ({e})"));

            let cur_res = match unresponsive {
                Some(err) => Err(err),
                None => {
                    let res = io.get_cur(unit, selector, n);
                    if let Err(err @ XuError::Unresponsive(_)) = res {
                        unresponsive = Some(err);
                    }
                    res
                }
            };
            let cur = cur_res
                .map(|v| format!("{v:02x?}"))
                .unwrap_or_else(|e| format!("refused ({e})"));

            let max_res = match unresponsive {
                Some(err) => Err(err),
                None => {
                    let res = io.get_max(unit, selector, n);
                    if let Err(err @ XuError::Unresponsive(_)) = res {
                        unresponsive = Some(err);
                    }
                    res
                }
            };
            let extra = match max_res {
                Ok(max_bytes) => {
                    let mut suffix = format!(" max={max_bytes:02x?}");
                    if selector == MSXU_FACE_AUTHENTICATION {
                        if let Some(ifaces) = parse_face_auth_get_max_interfaces(&max_bytes) {
                            let formatted: Vec<String> = ifaces
                                .into_iter()
                                .map(|(iface, mode_bits)| {
                                    format!(
                                        "iface 0x{iface:02x} ({})",
                                        format_face_auth_mode_bits(mode_bits)
                                    )
                                })
                                .collect();
                            if formatted.is_empty() {
                                suffix.push_str(" ir_interfaces=[none]");
                            } else {
                                suffix.push_str(&format!(
                                    " ir_interfaces=[{}]",
                                    formatted.join(", ")
                                ));
                            }
                        }
                    }
                    suffix
                }
                Err(e) => format!(" max=refused ({e})"),
            };
            out.push_str(&format!(
                "  {name} (sel {selector:02x}): info={info} len={len} def={def} cur={cur}{extra}\n"
            ));
            continue;
        }

        // Structured, share-safe read-only reporting (no raw byte dumps) for
        // 0x02 (exposure), 0x07 (extrinsics), 0x08 (intrinsics), and 0x0A
        // (ir-torch).
        let Ok(n) = read_gate else {
            let reason = read_gate.unwrap_err();
            out.push_str(&format!(
                "  {name} (sel {selector:02x}): info={info} len={len} {reason}\n"
            ));
            continue;
        };

        let def_res = match unresponsive {
            Some(err) => Err(err),
            None => {
                let res = io.get_def(unit, selector, n);
                if let Err(err @ XuError::Unresponsive(_)) = res {
                    unresponsive = Some(err);
                }
                res
            }
        };
        let cur_res = match unresponsive {
            Some(err) => Err(err),
            None => {
                let res = io.get_cur(unit, selector, n);
                if let Err(err @ XuError::Unresponsive(_)) = res {
                    unresponsive = Some(err);
                }
                res
            }
        };

        let summary = match selector {
            MSXU_CAMERA_EXTRINSICS | MSXU_CAMERA_INTRINSICS => {
                let (count_label, min_record_bytes) = if selector == MSXU_CAMERA_EXTRINSICS {
                    ("transform_count", MSXU_EXTRINSICS_TRANSFORM_BYTES)
                } else {
                    ("intrinsic_model_count", MSXU_INTRINSICS_MIN_MODEL_BYTES)
                };
                // Per UVC 1.5 §2.2.2.7 / §2.2.2.8, GET_DEF carries all endpoint
                // entries while GET_CUR reports bNumEntries=0. Decode GET_DEF
                // first and report GET_CUR beside it without masking GET_DEF.
                let def_part = match &def_res {
                    Ok(def) => format!(
                        "def={}",
                        format_geometry_payload(def, count_label, min_record_bytes)
                    ),
                    Err(err) => format!("def=refused ({err})"),
                };
                let cur_part = match &cur_res {
                    Ok(cur) => format!(
                        "cur={}",
                        format_geometry_payload(cur, count_label, min_record_bytes)
                    ),
                    Err(err) => format!("cur=refused ({err})"),
                };
                format!("{def_part} {cur_part}")
            }
            MSXU_EXPOSURE | MSXU_IR_TORCH => {
                let min_res = match unresponsive {
                    Some(err) => Err(err),
                    None => {
                        let res = io.get_min(unit, selector, n);
                        if let Err(err @ XuError::Unresponsive(_)) = res {
                            unresponsive = Some(err);
                        }
                        res
                    }
                };
                let max_res = match unresponsive {
                    Some(err) => Err(err),
                    None => {
                        let res = io.get_max(unit, selector, n);
                        if let Err(err @ XuError::Unresponsive(_)) = res {
                            unresponsive = Some(err);
                        }
                        res
                    }
                };
                format!(
                    "{} {} {} {}",
                    format_control_slot("def", selector, &def_res),
                    format_control_slot("cur", selector, &cur_res),
                    format_control_slot("min", selector, &min_res),
                    format_control_slot("max", selector, &max_res),
                )
            }
            _ => String::new(),
        };

        out.push_str(&format!(
            "  {name} (sel {selector:02x}): info={info} len={len} {summary}\n"
        ));
    }
}

fn enable_guarded(
    handle: std::sync::Arc<v4l::device::Handle>,
    card: &str,
    device: &str,
    prove_device_default: bool,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<StreamMode, String> {
    let _ = card;
    let fd = handle.fd();
    let setting = override_setting(std::env::var("IRLUME_IR_EMITTER"));
    let wanted = match setting {
        OverrideSetting::Disabled => return Ok(StreamMode::inert()),
        // A value that is set but cannot be read as a control is NOT the same as
        // no value. Treating it as absent fell through to the built-in table, so
        // one mistyped byte in an override meant to replace that payload made
        // irlume write the payload instead, every eighth frame. Setting the
        // variable is consent to the control named in it and to nothing else.
        OverrideSetting::Malformed(why) => {
            eprintln!("irlume: refusing to drive the IR emitter: IRLUME_IR_EMITTER {why}");
            return Ok(StreamMode::inert());
        }
        OverrideSetting::Absent => None,
        OverrideSetting::Control(ctrl) => Some(ctrl),
    };

    // The Windows contract these modules are certified against permits many
    // frame consumers but exactly ONE controlling instance; sharing consumers
    // "cannot change KSPROPERTYSETID_ExtendedCameraControl controls", the
    // class the Hello extension unit belongs to, and inherit the controlling
    // application's media type (MediaCaptureSharingMode / MF FrameServer share
    // modes). irlume used to write the control regardless, relying on its
    // capture failing EBUSY later anyway. Honour the model instead of relying
    // on that (#169): when another PROCESS is seen holding this node, stand
    // down from the write and stream-or-fail with whatever state the
    // controlling application chose. Inert is the fail-safe direction: an
    // unlit emitter degrades this one capture toward the password, while a
    // write under a foreign owner mutates a stream that application is
    // mid-way through using. irlume-vs-irlume exclusion is handled separately
    // by the kernel lock; this covers everyone else.
    let scan = foreign_consumers(std::path::Path::new("/proc"), device, std::process::id());
    if scan.stands_down() {
        let who: Vec<String> = scan
            .consumers
            .iter()
            .take(3)
            .map(|(pid, comm)| format!("{comm}({pid})"))
            .collect();
        eprintln!(
            "irlume: not driving the IR emitter on {device}: another application holds this \
             camera ({}); its configuration is left untouched",
            who.join(", ")
        );
        return Ok(StreamMode::inert());
    }
    if scan.permission_denied {
        // Once per process, not per capture: under the packaged capability
        // set this is true on essentially every scan, and repeating it would
        // bury the journal while saying nothing new.
        static SCAN_DEGRADED: std::sync::Once = std::sync::Once::new();
        SCAN_DEGRADED.call_once(|| {
            eprintln!(
                "irlume: the camera-consumer scan could not inspect every process \
                 (permission denied), so a holder of {device} it cannot see goes \
                 undetected and the emitter write proceeds; see issue #207"
            );
        });
    }

    // Identity comes from the descriptor that will receive the write, not from a
    // path that could point somewhere else by the time the ioctl runs.
    //
    // The override used to be applied before this point, so a camera whose
    // descriptors could not be read was still written to. It is now the first
    // thing every path needs, including the override: without the descriptor
    // there is no evidence about anything, and #159 is what writing without
    // evidence costs.
    let id = match crate::uvc_descriptor::identity_from_fd(fd) {
        Ok(id) => id,
        Err(err) => {
            // Someone who set the variable is owed the reason. Failing silently
            // here reads as "applied, and the camera is dark", which is the
            // reading every other refusal in this file exists to prevent. The
            // automatic paths stay quiet: no one asked for them, and a camera
            // with no readable descriptor is the ordinary case for a device
            // irlume does not drive.
            if let Some(ctrl) = &wanted {
                eprintln!(
                    "irlume: refusing IRLUME_IR_EMITTER={}: could not read the open camera's USB \
                     descriptors ({err}), so unit {} selector {} cannot be checked against them",
                    ctrl.encode(),
                    ctrl.unit,
                    ctrl.selector
                );
            }
            return Ok(StreamMode::inert());
        }
    };

    if let Err(reason) = crate::xu_safety::check_dfu_device(id.vid, id.pid) {
        irlume_common::dlog!(
            "[ir_emitter] {}: refusing emitter operation: {reason}",
            crate::camera_text(device)
        );
        eprintln!(
            "irlume: refusing to drive the IR emitter on {}: {reason}",
            crate::camera_text(device)
        );
        return Ok(StreamMode::inert());
    }

    // Before anything is applied. A control an interrupted setup left changed is
    // not where its owner left it, and the value applied below would be layered
    // on top of it.
    //
    // This is a write to camera firmware on a path nobody explicitly asked for,
    // which everything else in this file is written to avoid. It is allowed here
    // because it is not a new class of write: the bytes are the camera's own,
    // read from this control moments before an earlier run changed it, the
    // control is one this camera publishes, and this path is already about to
    // write to that same control. It is the difference between putting something
    // back and trying something out.
    //
    // The `off` and malformed branches returned above and are not reached, so
    // `IRLUME_IR_EMITTER=off` still means irlume sends the camera nothing. A
    // record pending on a machine set that way surfaces through `irlume doctor`
    // instead.
    let recovery = recover_pending_write(fd, &id);
    let action = planned_action(&recovery, wanted, &id);
    let can_prove_default = default_proof_allowed(&recovery, &action);
    report_recovery(&id, recovery);

    // Which control the write is going to. Needed here only to give the guard
    // its coordinates; every read of the control itself happens inside the
    // apply path, on the same pass that decides whether to write.
    let Some((unit, selector)) = action.coordinates() else {
        // A configured/known write, explicit off, foreign owner or unchecked
        // recovery can never fall back to this proof. Outside tracing it runs
        // only for an attested YUYV IR session that asks (ADR-0031 §4,
        // Amendment 2026-10-14), so every other camera behaves as before.
        let tracing = std::env::var_os("IRLUME_LOG_EMITTER_WRITES").is_some();
        if can_prove_default && (tracing || prove_device_default) {
            if let Ok(lock) = crate::stream_record::acquire(&id) {
                if let Ok(Some(control)) = read_capture_default(fd, &id) {
                    if tracing {
                        eprintln!("irlume: capture emitter device default verified");
                    }
                    // The D1 entry must name the stream being opened: the one
                    // streaming interface the node's descriptor attests, on
                    // the attested Microsoft unit.
                    let bound = id.ir_function_evidence().is_ok_and(|evidence| {
                        evidence.msxu_unit == control.unit
                            && payload_selects_d1_for(
                                &control.payload,
                                evidence.streaming_interface,
                            )
                    });
                    let mode = UvcMode {
                        handle: Some(EmitterHandle {
                            handle,
                            lease: None,
                        }),
                        unit: control.unit,
                        selector: control.selector,
                        restore: Vec::new(),
                        applied: Vec::new(),
                        armed: false,
                        active: false, // observational proof, not an enable operation
                        record: None,
                        _lock: Some(lock),
                    };
                    if prove_device_default && bound {
                        irlume_common::dlog!(
                            "[ir_emitter] {}: face authentication holds its device-default D1 value (read only)",
                            crate::camera_text(device)
                        );
                        return Ok(StreamMode::new(Box::new(VerifiedDefaultMode {
                            mode,
                            payload: control.payload,
                        })));
                    }
                    return Ok(StreamMode::new(Box::new(mode)));
                }
            }
        }
        return Ok(StreamMode::inert());
    };

    // Armed only when irlume actually CHANGED the control, and the guard's
    // restore value is what that change DISPLACED — the answer of the one
    // `GET_CUR` in the apply path, not a separate earlier read. Recording an
    // earlier read left a window: another client writing between the two reads
    // got the stale value restored over its own (#190). Same rule as the #183
    // undo journal either way: irlume does not undo a change it did not make.
    // A refused write is a change that never happened, and an already-held
    // value is another writer's state. `Wrote` needs no "did it differ" check:
    // the tail only writes when the displaced value differs from the payload.
    //
    // Two answers, deliberately not one. The restore decides whether the guard
    // has something to put back; `active` decides what the caller tells the
    // user about their infrared. A control that already held the wanted value
    // is active and not irlume's to undo, and collapsing the pair reported it
    // dark.
    let (write, applied) = apply_capture_action_guarded(fd, &id, action, before_forward_write)?;
    let active = write
        .as_ref()
        .is_some_and(|w| w.outcome != Applied::Nothing);
    // A POSITIVE statement of what the emitter path did, for a caller that
    // needs to verify it rather than infer it.
    //
    // The nightly hardware suite used to assert this by the ABSENCE of one
    // refusal message, which only covers the lock branch. `enable` returns
    // inert from several others: an unreadable USB identity, a recovery that
    // reports Busy or OwnerStillRunning (both deliberately silent), no
    // applicable control, and a failed `apply_device_default` or
    // `apply_known_payload`. Every one of those produces a capture that looks
    // exactly like a successful one from outside, and the comment beside
    // `applied_known_payload` already warns that a bool cannot tell "no ioctl
    // reached the device" from "the device rejected it" (#384 review).
    //
    // Off unless asked for: this is per-capture and would otherwise be noise on
    // the authentication path.
    if std::env::var_os("IRLUME_LOG_EMITTER_WRITES").is_some() {
        eprintln!(
            "irlume: capture emitter {}",
            match write.as_ref().map(|w| w.outcome) {
                Some(Applied::Wrote) => "write completed",
                Some(Applied::AlreadyHeld) => "already held the requested value",
                Some(Applied::Nothing) | None => "was not activated",
            }
        );
    }
    // What the guard owns: a write of its own, with the value it displaced —
    // or a crash leftover claimed through the stream record (#188). A control
    // already holding the wanted bytes is another writer's state EXCEPT when a
    // record for this camera, this control and these bytes marks it as
    // irlume's own unrestored change; then the guard arms with the recorded
    // displaced value and finishes what the killed stream could not. The claim
    // refuses while the record's writer is alive, which is also what keeps a
    // frozen-stream restart's fresh guard from taking the restore out from
    // under the old one in this same process.
    let (restore, record, lock) = match write {
        Some(w) => match w.outcome {
            Applied::Wrote => (Some(w.current), w.record, w.lock),
            Applied::AlreadyHeld => match w
                .lock
                .and_then(|lock| crate::stream_record::claim(lock, &id, unit, selector, &w.current))
            {
                Some((displaced, record)) => (Some(displaced), Some(record), None),
                None => (None, None, None),
            },
            Applied::Nothing => (None, None, None),
        },
        None => (None, None, None),
    };
    Ok(StreamMode::new(Box::new(UvcMode {
        handle: Some(EmitterHandle {
            handle,
            lease: None,
        }),
        unit,
        selector,
        armed: restore.is_some(),
        restore: restore.unwrap_or_default(),
        active,
        applied,
        record,
        _lock: lock,
    })))
}

pub(crate) fn enable_with_lease_guarded(
    handle: std::sync::Arc<v4l::device::Handle>,
    card: &str,
    device: &str,
    lease: crate::lease::CameraLease,
    prove_device_default: bool,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<StreamMode, String> {
    let mut mode = lease.run_active(|| {
        enable_guarded(
            handle,
            card,
            device,
            prove_device_default,
            before_forward_write,
        )
    })?;
    mode.attach_lease(lease);
    Ok(mode)
}

/// The face-auth mode held for the lifetime of ONE stream, put back when the
/// stream ends.
///
/// Microsoft's published sequence is set the property, start streaming, stop
/// streaming, unset it; the camera driver bring up guide lists the last two as
/// steps 4 and 5, and the HLK suite tests them. irlume used to do the first
/// three and simply leave the control set. On the ASUS module the control was
/// observed back at its default once streaming stopped, so that camera undoes it
/// unasked, but the NexiGo was observed still at the applied value outside a
/// capture. Relying on a camera to undo something irlume did is not a design.
///
/// What gets written back is the value the control HELD, read before anything is
/// applied, rather than a constructed "off" value or the camera's default. A
/// control sitting at its default is therefore restored to its default, which is
/// what "unset" means and is every case measured here; a control another program
/// deliberately left elsewhere is put back where they left it, rather than being
/// defaulted out from under them. Either way it is the camera's answer, not
/// irlume's guess.
///
/// `Drop` does the restoring, because the paths that need it most are the ones
/// no statement covers: an error taken by `?`, a panic in the decoder, a
/// cancelled request. Same reason the undo record in #183 restores from `Drop`.
struct EmitterHandle {
    handle: std::sync::Arc<v4l::device::Handle>,
    lease: Option<crate::lease::CameraLease>,
}

/// The UVC extension-unit backend behind [`StreamMode`]. Holds the V4L2 handle,
/// the unit/selector, and the crash-safe restore state for the ONE emitter
/// mechanism irlume drives today. A second backend (LED-class sysfs, V4L2
/// control, flash class) would be another implementation of [`EmitterBackend`],
/// so `StreamMode` never grows a second set of restore semantics.
struct UvcMode {
    /// The open camera the mode was applied through, kept alive for as long as
    /// this guard can write to it. `None` only for a guard over nothing, which
    /// never writes. A raw `c_int` here let a caller drop the `v4l::Device`
    /// first and have the restore land on whatever `open` handed the recycled
    /// number to next (#189); the `Arc` removes that state from the API.
    handle: Option<EmitterHandle>,
    unit: u8,
    selector: u8,
    /// What the control HELD before irlume touched it, captured before the first
    /// write. Not the camera's default: those coincide in the ordinary case and
    /// differ exactly when another program has set something, which is when
    /// putting the default back would destroy their state.
    restore: Vec<u8>,
    /// What this guard actually wrote, so the restore can check the control
    /// still holds it rather than trusting that nothing else moved.
    applied: Vec<u8>,
    /// True only while irlume's own change is outstanding; cleared once the
    /// control is back, so `Drop` never writes twice.
    armed: bool,
    /// Whether the control is ACTIVE for this stream, which is a different
    /// question from whether irlume changed it. A control that already held the
    /// wanted value is active and not irlume's to undo, so it is `active`
    /// without being `armed`. Collapsing the two made `lit()` report false there,
    /// and the caller prints "IR is dark with no active emitter" on that, which
    /// would have been a false statement about the camera.
    active: bool,
    /// The on-disk leftover record for the outstanding change (#188), locked
    /// for as long as this guard lives. Resolved (removed) when the guard
    /// concludes there is nothing left to undo; left behind, unlocked, when
    /// the restore write fails, so the next session can claim it.
    record: Option<crate::stream_record::StreamRecord>,
    /// The bare stream lock, held (never read) when this guard's write could
    /// not be RECORDED: the exclusion must still outlive the change, or a
    /// second irlume takes the camera mid-stream (review round 5). `None`
    /// whenever a record exists — the lock lives inside it then.
    _lock: Option<crate::stream_record::StreamLock>,
}

/// Why a restore did not put the control back.
///
/// Two causes, and a caller must be able to tell them apart: a camera that
/// refused or vanished is hardware trouble, while bookkeeping that could not
/// be written means the restore was deliberately NOT ATTEMPTED and the mode is
/// still applied (review round 3 — returning `Ok` there made a skipped
/// restore read as a completed one).
#[derive(Debug)]
pub enum RestoreError {
    /// The camera did not take the read or the write.
    Camera(XuError),
    /// The record could not be retired first, so no camera request was made:
    /// the mode stays applied and the record stays claimable.
    Bookkeeping(String),
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Camera(e) => write!(f, "{e}"),
            Self::Bookkeeping(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RestoreError {}

impl UvcMode {
    /// The descriptor the restore goes to, or -1 for a guard holding no camera.
    ///
    /// -1 is unreachable from an armed guard: `enable` is the only place that
    /// arms one, and it always installs the handle it wrote through.
    fn fd(&self) -> c_int {
        self.handle.as_ref().map_or(-1, |h| h.handle.fd())
    }

    /// Whether the emitter control is active for this stream, whoever set it.
    ///
    /// NOT the same as whether irlume changed it, which is what governs the
    /// restore. A control already holding the wanted value is active, and
    /// reporting it dark would put "IR is dark with no active emitter" in front
    /// of a user whose emitter is on.
    pub fn lit(&self) -> bool {
        self.active
    }

    // There used to be a public `disarm()` here, for the frozen-stream
    // restart's ownership handover. The restart restores before reopening
    // since review round 4, which removed the method's one production caller
    // — and a disarmed guard holding an APPLIED record would abandon it,
    // unlocked and still authoritative, for a later stream to claim against
    // a value whose owner meant to keep it (review round 8). Ownership moves
    // by moving the whole guard, or not at all.

    /// Whether this guard owns an outstanding change that still has to be put
    /// back.
    ///
    /// NOT `lit`. That reports whether the control is ACTIVE, whoever set it,
    /// and the two diverge exactly where it matters: a control found already
    /// holding the wanted value is active and owns nothing. A caller deciding
    /// which of two guards keeps the restore has to ask this one, and the
    /// restart sites asked `lit` instead, so a replacement that wrote nothing
    /// took ownership from the guard that had.
    pub fn owns_restore(&self) -> bool {
        self.armed
    }

    /// Put the control back now, rather than waiting for the drop.
    ///
    /// Used by the frozen-stream restart paths, which must restore the old
    /// stream's change (and surface a failure) before opening and arming the
    /// replacement; `Drop` remains the ordinary end-of-session path, and can
    /// only print. `Err(Bookkeeping)` means no camera request was made at
    /// all — the mode is still applied, on purpose.
    pub fn restore(&mut self) -> std::result::Result<(), RestoreError> {
        let lease = self.handle.as_ref().and_then(|handle| handle.lease.clone());
        if let Some(lease) = lease {
            return lease.run_active(|| self.restore_inner());
        }
        self.restore_inner()
    }

    fn restore_inner(&mut self) -> std::result::Result<(), RestoreError> {
        if !self.armed {
            return Ok(());
        }
        // Disarmed first either way. If this succeeds there is nothing left for
        // `Drop` to do; if it fails, `Drop` repeating a write the camera has
        // just refused is how #159 territory is entered.
        //
        // The bare lock (an unrecorded write's exclusion) is held THROUGH the
        // restore below and released when this attempt finishes, success or
        // not: an explicitly restored guard no longer owns a live change, and
        // the frozen-stream restart calls restore() and then runs a fresh
        // enable while this guard still exists — a retained lock made that
        // enable refuse against its own predecessor and the reopened stream
        // ran dark (review round 9). A RECORDED write's lock lives in the
        // record and is released by resolve() on the same schedule.
        let _bare_lock = self._lock.take();

        // The early return above is DEFENCE IN DEPTH and a mutant deleting it
        // survives the suite. That is not a missing test: the read-back below
        // subsumes it. On a second call the control already holds `restore`,
        // which is not `applied`, so the "somebody else moved it" arm leaves it
        // alone and no write goes out either way. Kept rather than removed
        // because it states the intent at the top of the function, where the next
        // reader looks, and because a later change to the read-back would
        // otherwise silently take the only thing stopping a double write. The
        // mutant is recorded as unkillable by construction rather than dropped.
        self.armed = false;

        // Read it back before putting anything back. This guard knows what it
        // wrote, which is not the same as knowing what the control holds now: a
        // vendor tool or another client can move it while the stream runs, and
        // restoring on historical ownership alone would drop the default over
        // somebody else's newer value. The recovery path in #183 re-reads for
        // exactly this reason and refuses when the bytes have moved on; the
        // guard is the same decision at a shorter range.
        //
        // A control that no longer holds this guard's value is left alone. The
        // change irlume made is already gone, so there is nothing of its to undo.
        // Read the current control value BEFORE retiring the record so a failed
        // teardown GET_CUR does not spend a claimed record's `restore_attempts`
        // budget when no restoring write was ever attempted.
        match get_cur(self.fd(), self.unit, self.selector, self.applied.len()) {
            // An unreadable control authorises NOTHING: writing blind here
            // could put the restore value over bytes some other client set
            // mid-stream. Drop the record handle without retiring so the
            // Applied record stays claimable with its restore_attempts intact.
            Err(e) => {
                let _ = self.record.take();
                return Err(RestoreError::Camera(e));
            }
            Ok(now) if now != self.applied => {
                eprintln!(
                    "irlume: leaving unit{}/sel{} at {:02x?}: it no longer holds what irlume \
                     applied ({:02x?}), so the change to undo is not there",
                    self.unit, self.selector, now, self.applied
                );
                if let Some(record) = self.record.take() {
                    match record.retire() {
                        Ok(record) => {
                            if let Err(why) = record.resolve() {
                                eprintln!("irlume: {why}");
                            }
                        }
                        Err(e) => {
                            let (record, why) = *e;
                            drop(record);
                            return Err(RestoreError::Bookkeeping(format!(
                                "unit{}/sel{} no longer holds what irlume applied, but its \
                                 stream record cannot be retired ({why}); the record stays \
                                 claimable for the next session",
                                self.unit, self.selector
                            )));
                        }
                    }
                }
                return Ok(());
            }
            Ok(_) => {}
        }

        // Control still holds `self.applied`: make the record incapable of
        // authorising another restore BEFORE anything writes to the camera.
        // The unlink at the end can fail, and an `applied` record outliving
        // its own resolution would later authorise a firmware write over
        // whatever unrelated value happened to match it (review round 2). If
        // even the demotion cannot be written, nothing is restored at all:
        // the mode stays applied and the record stays claimable, and the next
        // session finishes the job when the store recovers.
        let record = match self.record.take() {
            Some(record) => match record.retire() {
                Ok(record) => Some(record),
                Err(e) => {
                    let (record, why) = *e;
                    // The handle drops HERE, on purpose: this guard will never
                    // write again, so releasing the lock is what lets the next
                    // session claim the still-applied record and finish the
                    // restore this one could not start.
                    drop(record);
                    return Err(RestoreError::Bookkeeping(format!(
                        "not restoring unit{}/sel{}: its stream record cannot be retired \
                         ({why}); the mode stays applied and the record stays claimable \
                         for the next session",
                        self.unit, self.selector
                    )));
                }
            },
            None => None,
        };
        // Recheck the control AFTER retiring the record so a value set by
        // another camera client during filesystem retirement is never
        // overwritten by `SET_CUR`.
        let post_retire_changed = if record.is_some() {
            match get_cur(self.fd(), self.unit, self.selector, self.applied.len()) {
                Ok(now) if now != self.applied => {
                    eprintln!(
                        "irlume: leaving unit{}/sel{} at {:02x?}: it no longer holds what irlume \
                         applied ({:02x?}), so the change to undo is not there",
                        self.unit, self.selector, now, self.applied
                    );
                    Ok(true)
                }
                Ok(_) => Ok(false),
                Err(e) => Err(e),
            }
        } else {
            Ok(false)
        };
        let outcome = post_retire_changed.and_then(|changed| {
            if changed {
                return Ok(());
            }
            let written = if let Some(lease) = self
                .handle
                .as_ref()
                .and_then(|handle| handle.lease.as_ref())
            {
                if lease.is_split_pair() {
                    let endpoint = std::fs::read_link(format!("/proc/self/fd/{}", self.fd()))
                        .map_err(|_| XuError::Unresponsive(libc::ESTALE));
                    match endpoint {
                        Ok(endpoint) => match endpoint.to_str() {
                            Some(endpoint) => lease
                                .require_restore_fd(endpoint, self.fd())
                                .map_err(|_| XuError::Unresponsive(libc::ESTALE))
                                .and_then(|()| {
                                    set_cur_admitted(
                                        self.fd(),
                                        self.unit,
                                        self.selector,
                                        &self.restore,
                                    )
                                }),
                            None => Err(XuError::Unresponsive(libc::ESTALE)),
                        },
                        Err(error) => Err(error),
                    }
                } else {
                    set_cur(self.fd(), self.unit, self.selector, &self.restore)
                }
            } else {
                set_cur(self.fd(), self.unit, self.selector, &self.restore)
            };
            // An acknowledged SET_CUR can be ignored or clamped. Only a matching
            // readback allows the restoration record to resolve.
            written.and_then(|()| {
                let restored = get_cur(self.fd(), self.unit, self.selector, self.restore.len())?;
                if restored == self.restore {
                    Ok(())
                } else {
                    Err(XuError::Unresponsive(libc::EIO))
                }
            })
        });
        match outcome {
            // Nothing is outstanding any more: the control is back, or the
            // change irlume made is already gone. Either way the record must
            // not outlive the fact it records (#188). A failed unlink costs
            // litter, not authority: the record was retired above.
            Ok(()) => {
                if let Some(record) = record {
                    if let Err(why) = record.resolve() {
                        eprintln!("irlume: {why}");
                    }
                }
                Ok(())
            }
            // The restore write failed, so the leftover is REAL again and the
            // record must go back into force for the next session to claim.
            // If the re-promotion fails too, that is reported and the
            // leftover goes unclaimed — the safe direction, twice over.
            Err(e) => {
                if let Some(record) = record {
                    match record.mark_applied() {
                        Ok(_kept) => {}
                        Err(e) => {
                            let why = e.1;
                            eprintln!(
                                "irlume: the failed restore's record could not be put back \
                                 into force ({why}); the leftover will not be claimed \
                                 automatically"
                            );
                        }
                    }
                }
                Err(RestoreError::Camera(e))
            }
        }
    }
}

impl Drop for UvcMode {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(e) = self.restore() {
            // Not fatal, and not silent. The camera keeps a mode irlume chose,
            // which is exactly the state this type exists to prevent, so it is
            // worth a line even though nothing here can react to it.
            eprintln!(
                "irlume: could not put unit{}/sel{} back to the value irlume displaced: {e}",
                self.unit, self.selector
            );
        }
    }
}

/// Outcome of a once-per-stream-epoch Realtek `640x360 @ <=15 fps` first-frame
/// `MSXU_FACE_AUTHENTICATION` D1 re-arm attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FaceAuthRearmOutcome {
    /// Stream mode did not apply a Face Authentication D1 control, or already
    /// executed its once-per-epoch re-arm.
    NotApplicable,
    /// Re-issued the active `MSXU_FACE_AUTHENTICATION` D1 payload after the
    /// first frame without altering the guard's original restore value.
    Rearmed,
    /// Another client moved the control to an unexpected value; left untouched.
    Displaced,
    /// Pre-write guard (privacy shutter, lease, or cancellation) refused the
    /// write; nothing was sent.
    Refused(String),
    /// Non-fatal UVC/descriptor error while verifying or re-sending the
    /// control.
    Failed(String),
}

/// A backend that can drive and restore an IR emitter. The UVC extension-unit
/// path is the first implementation; an LED-class (sysfs) or V4L2-control/flash
/// emitter is another backend behind the same [`StreamMode`] guard, so the
/// guard never grows a second set of restore semantics.
trait EmitterBackend {
    /// Whether the emitter is active (lit) for this stream, whoever set it.
    fn lit(&self) -> bool;
    /// Whether this guard owns an outstanding change that must be put back.
    fn owns_restore(&self) -> bool;
    /// Put the change back now; `Drop` is the ordinary path.
    fn restore(&mut self) -> std::result::Result<(), RestoreError>;
    /// Attach the camera-operation lease so `restore` runs under it. No-op for
    /// a backend that does not go through the V4L2 capture node (an LED-class
    /// emitter is a sysfs path with no lease).
    fn attach_lease(&mut self, lease: crate::lease::CameraLease);
    /// Whether the camera's emitter control still holds the value this
    /// guard established, read from the camera now: the payload an active
    /// guard applied or found held, or the device-default D1 value a
    /// verified default read. The judgment of an attested YUYV burst asks
    /// before and after each burst (ADR-0031 §4, Amendment 2026-10-14).
    fn still_active(&self) -> bool {
        false
    }
    /// Whether this backend owns an active `MSXU_FACE_AUTHENTICATION` D1 write
    /// eligible for the Realtek `640x360 @ <=15 fps` first-frame re-arm.
    fn can_rearm_face_auth_d1(&self) -> bool {
        false
    }
    /// Re-issue the active `MSXU_FACE_AUTHENTICATION` D1 payload after the
    /// first dequeued frame without modifying the saved restore bytes.
    fn rearm_face_auth_d1(
        &mut self,
        _before_forward_write: &mut dyn FnMut() -> Result<(), String>,
    ) -> FaceAuthRearmOutcome {
        FaceAuthRearmOutcome::NotApplicable
    }
}

/// A read-only guard over a Face Authentication control that held its own
/// device-default D1 value for the open node's attested streaming interface
/// when the stream opened (`read_capture_default`). It writes and restores
/// nothing, holds the stream lock like the diagnostic proof it extends, and
/// is not `lit`: irlume enabled nothing (ADR-0031 §4, Amendment 2026-10-14).
struct VerifiedDefaultMode {
    mode: UvcMode,
    /// The device-default D1 value verified at open.
    payload: Vec<u8>,
}

impl EmitterBackend for VerifiedDefaultMode {
    fn lit(&self) -> bool {
        EmitterBackend::lit(&self.mode)
    }
    fn owns_restore(&self) -> bool {
        EmitterBackend::owns_restore(&self.mode)
    }
    fn restore(&mut self) -> std::result::Result<(), RestoreError> {
        EmitterBackend::restore(&mut self.mode)
    }
    fn attach_lease(&mut self, lease: crate::lease::CameraLease) {
        EmitterBackend::attach_lease(&mut self.mode, lease);
    }
    fn still_active(&self) -> bool {
        let read = || {
            get_cur(
                self.mode.fd(),
                self.mode.unit,
                self.mode.selector,
                self.payload.len(),
            )
        };
        read().is_ok_and(|current| current == self.payload)
            && read().is_ok_and(|current| current == self.payload)
    }
}

/// The bmControlFlags bit of a Face Authentication entry that selects D1,
/// alternating frame illumination (UVC 1.5 extensions, section 2.2.2.6).
const FACE_AUTH_D1: u8 = 1 << 1;

/// Whether a Face Authentication payload selects D1, and only D1, for
/// `interface`: one count byte, then eight-byte entries of an interface
/// number and seven bytes of control flags.
fn payload_selects_d1_for(payload: &[u8], interface: u8) -> bool {
    let entries = usize::from(payload.first().copied().unwrap_or(0));
    (0..entries).any(|i| {
        let at = 1 + i * 8;
        payload.get(at..at + 8).is_some_and(|entry| {
            entry[0] == interface && entry[1] == FACE_AUTH_D1 && entry[2..].iter().all(|&b| b == 0)
        })
    })
}

/// Whether a Face Authentication payload selects D1 (`ALTERNATIVE_FRAME_ILLUMINATION`)
/// for at least one advertised streaming interface, with all reserved/padding
/// bytes zeroed.
pub(crate) fn payload_selects_any_d1(payload: &[u8]) -> bool {
    let Some(&count) = payload.first() else {
        return false;
    };
    let entries = usize::from(count);
    if entries == 0 {
        return false;
    }
    let Some(body_end) = entries.checked_mul(8).and_then(|n| n.checked_add(1)) else {
        return false;
    };
    if payload.len() < body_end || payload[body_end..].iter().any(|&b| b != 0) {
        return false;
    }
    (0..entries).any(|i| {
        let at = 1 + i * 8;
        payload[at + 1] == FACE_AUTH_D1 && payload[at + 2..at + 8].iter().all(|&b| b == 0)
    })
}

impl UvcMode {
    fn rearm_face_auth_d1_inner(
        &mut self,
        before_forward_write: &mut dyn FnMut() -> Result<(), String>,
    ) -> FaceAuthRearmOutcome {
        if !EmitterBackend::can_rearm_face_auth_d1(self) {
            return FaceAuthRearmOutcome::NotApplicable;
        }
        let fd = self.fd();
        if let Err(why) = before_forward_write() {
            return FaceAuthRearmOutcome::Refused(why);
        }
        #[cfg(test)]
        let skip_fd_identity = fake_camera::installed() && fd < 0;
        #[cfg(not(test))]
        let skip_fd_identity = false;
        if !skip_fd_identity {
            let id = match crate::uvc_descriptor::identity_from_fd(fd) {
                Ok(id) => id,
                Err(err) => {
                    return FaceAuthRearmOutcome::Failed(format!(
                        "could not read USB descriptors: {err}"
                    ));
                }
            };
            if let Err(reason) =
                crate::xu_safety::check_identity_write_allowed(&id, self.unit, self.selector)
            {
                return FaceAuthRearmOutcome::Refused(reason.to_string());
            }
            if documented_emitter_kind(&id, self.unit, self.selector)
                != Some(DocumentedEmitterKind::MsFaceAuth)
            {
                return FaceAuthRearmOutcome::NotApplicable;
            }
        }
        let current = match get_cur(fd, self.unit, self.selector, self.applied.len()) {
            Ok(bytes) => bytes,
            Err(err) => return FaceAuthRearmOutcome::Failed(err.to_string()),
        };
        if current != self.applied && current != self.restore {
            return FaceAuthRearmOutcome::Displaced;
        }
        // Re-check privacy shutter, lease, and cancellation immediately before
        // SET_CUR so a transition during identity_from_fd or get_cur cannot
        // slip a write past the boundary.
        if let Err(why) = before_forward_write() {
            return FaceAuthRearmOutcome::Refused(why);
        }
        match set_cur(fd, self.unit, self.selector, &self.applied) {
            Ok(()) => FaceAuthRearmOutcome::Rearmed,
            Err(err) => FaceAuthRearmOutcome::Failed(err.to_string()),
        }
    }
}

impl EmitterBackend for UvcMode {
    fn lit(&self) -> bool {
        UvcMode::lit(self)
    }
    fn still_active(&self) -> bool {
        self.active
            && !self.applied.is_empty()
            && get_cur(self.fd(), self.unit, self.selector, self.applied.len())
                .is_ok_and(|current| current == self.applied)
    }
    fn owns_restore(&self) -> bool {
        UvcMode::owns_restore(self)
    }
    fn restore(&mut self) -> std::result::Result<(), RestoreError> {
        UvcMode::restore(self)
    }
    fn attach_lease(&mut self, lease: crate::lease::CameraLease) {
        if let Some(handle) = self.handle.as_mut() {
            handle.lease = Some(lease);
        }
    }
    fn can_rearm_face_auth_d1(&self) -> bool {
        self.armed
            && self.active
            && self.selector == crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION
            && payload_selects_any_d1(&self.applied)
    }
    fn rearm_face_auth_d1(
        &mut self,
        before_forward_write: &mut dyn FnMut() -> Result<(), String>,
    ) -> FaceAuthRearmOutcome {
        let lease = self.handle.as_ref().and_then(|handle| handle.lease.clone());
        if let Some(lease) = lease {
            return lease.run_active(|| self.rearm_face_auth_d1_inner(before_forward_write));
        }
        self.rearm_face_auth_d1_inner(before_forward_write)
    }
}

/// A backend that does nothing: the guard over hardware irlume does not drive.
struct InertBackend;

impl EmitterBackend for InertBackend {
    fn lit(&self) -> bool {
        false
    }
    fn owns_restore(&self) -> bool {
        false
    }
    fn restore(&mut self) -> std::result::Result<(), RestoreError> {
        Ok(())
    }
    fn attach_lease(&mut self, _lease: crate::lease::CameraLease) {}
}

#[cfg(test)]
struct SentinelBackend {
    events: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    lit: bool,
    owns_restore: bool,
    restore_failure: Option<String>,
}

#[cfg(test)]
impl EmitterBackend for SentinelBackend {
    fn lit(&self) -> bool {
        self.lit
    }

    fn owns_restore(&self) -> bool {
        self.owns_restore
    }

    fn restore(&mut self) -> std::result::Result<(), RestoreError> {
        if self.owns_restore {
            self.events
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push("emitter-restore");
            self.owns_restore = false;
            self.lit = false;
            if let Some(why) = self.restore_failure.take() {
                return Err(RestoreError::Bookkeeping(why));
            }
        }
        Ok(())
    }

    fn attach_lease(&mut self, _lease: crate::lease::CameraLease) {}
}

/// The face-auth emitter guard, held for the lifetime of ONE stream and put
/// back when the stream ends. Backend-agnostic: it wraps an `EmitterBackend`,
/// so the UVC extension-unit write and a future LED-class or V4L2-control
/// emitter share one restore contract.
///
/// `Drop` does the restoring, because the paths that need it most are the ones
/// no statement covers: an error taken by `?`, a panic in the decoder, a
/// cancelled request. When bound internally to an image producer, restoration
/// waits for acknowledged shutdown. An unconfirmed stop retains the complete
/// backend for the process lifetime and withholds restoration.
#[must_use = "hold this guard for the stream lifetime to preserve emitter ownership"]
pub struct StreamMode {
    backend: Box<dyn EmitterBackend + Send>,
    timing: crate::capture_timing::Recorder,
    producer: Option<crate::capture_shutdown::Producer>,
    first_frame_rearmed: bool,
}

impl StreamMode {
    pub(crate) fn with_producer(mut self, producer: crate::capture_shutdown::Producer) -> Self {
        self.producer = Some(producer);
        self
    }
    pub(crate) fn with_timing(mut self, timing: crate::capture_timing::Recorder) -> Self {
        self.timing = timing;
        self
    }

    fn new(backend: Box<dyn EmitterBackend + Send>) -> Self {
        StreamMode {
            backend,
            timing: crate::capture_timing::Recorder::default(),
            producer: None,
            first_frame_rearmed: false,
        }
    }

    /// Whether this stream guard owns an active `MSXU_FACE_AUTHENTICATION` D1
    /// write eligible for the once-per-epoch `640x360 @ <=15 fps` first-frame
    /// re-arm workaround.
    pub(crate) fn can_rearm_face_auth_d1(&self) -> bool {
        !self.first_frame_rearmed && self.backend.can_rearm_face_auth_d1()
    }

    /// Re-issues the active `MSXU_FACE_AUTHENTICATION` D1 payload strictly once
    /// for this stream guard after the first frame arrives, preserving the
    /// original displaced bytes for `restore()` / `Drop`.
    pub(crate) fn rearm_face_auth_d1_once(
        &mut self,
        before_forward_write: &mut dyn FnMut() -> Result<(), String>,
    ) -> FaceAuthRearmOutcome {
        if !self.can_rearm_face_auth_d1() {
            return FaceAuthRearmOutcome::NotApplicable;
        }
        self.first_frame_rearmed = true;
        self.backend.rearm_face_auth_d1(before_forward_write)
    }

    /// A guard over nothing: no control was applied, so `Drop` writes nothing.
    pub(crate) fn inert() -> Self {
        StreamMode::new(Box::new(InertBackend))
    }

    #[cfg(test)]
    pub(crate) fn test_sentinel(
        events: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> Self {
        StreamMode::new(Box::new(SentinelBackend {
            events,
            lit: true,
            owns_restore: true,
            restore_failure: None,
        }))
    }

    #[cfg(test)]
    pub(crate) fn test_failing_sentinel(
        events: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> Self {
        StreamMode::new(Box::new(SentinelBackend {
            events,
            lit: true,
            owns_restore: true,
            restore_failure: Some("sentinel restore failure".into()),
        }))
    }

    /// Whether the emitter control is active for this stream, whoever set it.
    pub fn lit(&self) -> bool {
        self.backend.lit()
    }

    /// See [`EmitterBackend::still_active`]. Only the judgment of an attested
    /// YUYV IR burst asks.
    pub(crate) fn still_active(&self) -> bool {
        self.backend.still_active()
    }

    /// Whether this guard owns an outstanding change that still has to be put
    /// back.
    pub fn owns_restore(&self) -> bool {
        self.backend.owns_restore()
    }

    /// Put the control back now, rather than waiting for the drop.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn restore(&mut self) -> std::result::Result<(), RestoreError> {
        if self.producer.as_ref().is_some_and(|p| !p.is_quiescent()) {
            return Err(RestoreError::Bookkeeping(
                "emitter restoration withheld: capture producer is not quiescent".into(),
            ));
        }
        let _timing = self
            .timing
            .stage(crate::capture_timing::Stage::EmitterRestore);
        self.backend.restore()
    }

    fn attach_lease(&mut self, lease: crate::lease::CameraLease) {
        self.backend.attach_lease(lease);
    }
}

impl Drop for StreamMode {
    fn drop(&mut self) {
        if let Some(producer) = self.producer.take() {
            if !producer.is_quiescent() {
                let owner = Self {
                    backend: std::mem::replace(&mut self.backend, Box::new(InertBackend)),
                    timing: std::mem::take(&mut self.timing),
                    producer: None,
                    first_frame_rearmed: true,
                };
                // Retain the entire backend: fd, original/applied values,
                // persistent restore record and live exclusion lock.
                producer.after_stop(owner);
                return;
            }
        }
        let _timing = self
            .timing
            .stage(crate::capture_timing::Stage::EmitterRestore);
        if let Err(e) = self.backend.restore() {
            // Not fatal, and not silent. The camera keeps a mode irlume chose,
            // which is exactly the state this type exists to prevent.
            eprintln!(
                "irlume: could not put the IR emitter back to the value irlume displaced: {e}"
            );
        }
    }
}

/// Low-level UVC XU I/O seam for best-effort `MSXU_CONTROL_METADATA` (`0x09`)
/// opt-in, so unit tests can exercise every stand-down, write, crash-claim,
/// and restore path without hardware.
trait MetadataXuIo: Send + Sync {
    fn get_info(&self, unit: u8, selector: u8) -> XuResult<u8>;
    fn get_len(&self, unit: u8, selector: u8) -> XuResult<usize>;
    fn get_max(&self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>>;
    fn get_cur(&self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>>;
    fn set_cur(&self, unit: u8, selector: u8, data: &[u8]) -> XuResult<()>;
    fn set_cur_restore(&self, unit: u8, selector: u8, data: &[u8]) -> XuResult<()> {
        self.set_cur(unit, selector, data)
    }
}

struct V4lMetadataXuIo {
    handle: std::sync::Arc<v4l::device::Handle>,
    lease: Option<crate::lease::CameraLease>,
}

impl V4lMetadataXuIo {
    fn with_lease<T>(&self, f: impl FnOnce() -> XuResult<T>) -> XuResult<T> {
        if let Some(lease) = &self.lease {
            lease.run_active(f)
        } else {
            f()
        }
    }
}

impl MetadataXuIo for V4lMetadataXuIo {
    fn get_info(&self, unit: u8, selector: u8) -> XuResult<u8> {
        self.with_lease(|| get_info(self.handle.fd(), unit, selector))
    }
    fn get_len(&self, unit: u8, selector: u8) -> XuResult<usize> {
        self.with_lease(|| get_len(self.handle.fd(), unit, selector))
    }
    fn get_max(&self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
        self.with_lease(|| get_of(self.handle.fd(), unit, selector, UVC_GET_MAX, len))
    }
    fn get_cur(&self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
        self.with_lease(|| get_cur(self.handle.fd(), unit, selector, len))
    }
    fn set_cur(&self, unit: u8, selector: u8, data: &[u8]) -> XuResult<()> {
        self.with_lease(|| set_cur(self.handle.fd(), unit, selector, data))
    }
    fn set_cur_restore(&self, unit: u8, selector: u8, data: &[u8]) -> XuResult<()> {
        self.with_lease(|| {
            let fd = self.handle.fd();
            if let Some(lease) = self.lease.as_ref().filter(|l| l.is_split_pair()) {
                let endpoint = std::fs::read_link(format!("/proc/self/fd/{fd}"))
                    .map_err(|_| XuError::Unresponsive(libc::ESTALE))?;
                let endpoint = endpoint
                    .to_str()
                    .ok_or(XuError::Unresponsive(libc::ESTALE))?;
                lease
                    .require_restore_fd(endpoint, fd)
                    .map_err(|_| XuError::Unresponsive(libc::ESTALE))?;
                set_cur_admitted(fd, unit, selector, data)
            } else {
                set_cur(fd, unit, selector, data)
            }
        })
    }
}

/// Best-effort RAII guard holding an opt-in `MSXU_CONTROL_METADATA` (`0x09`)
/// enable for one IR session and restoring the displaced value (`0`) after
/// stream shutdown.
///
/// Completely isolated from [`StreamMode`] (`0x06`/`0x0A`): uses its own
/// `{filing_key}-msxu09` record and lock so a failure or leftover here never
/// collides with or blocks emitter activation or authentication.
pub(crate) struct MetadataOptInGuard {
    io: std::sync::Arc<dyn MetadataXuIo>,
    unit: u8,
    applied: Vec<u8>,
    restore: Vec<u8>,
    armed: bool,
    record: Option<crate::stream_record::StreamRecord>,
    producer: Option<crate::capture_shutdown::Producer>,
}

impl MetadataOptInGuard {
    fn armed(
        io: std::sync::Arc<dyn MetadataXuIo>,
        unit: u8,
        applied: Vec<u8>,
        restore: Vec<u8>,
        record: crate::stream_record::StreamRecord,
    ) -> Self {
        Self {
            io,
            unit,
            applied,
            restore,
            armed: true,
            record: Some(record),
            producer: None,
        }
    }

    pub(crate) fn with_producer(mut self, producer: crate::capture_shutdown::Producer) -> Self {
        self.producer = Some(producer);
        self
    }

    fn restore_best_effort(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let selector = crate::uvc_descriptor::MSXU_METADATA;
        // Read current control value BEFORE retiring the record so a failed
        // teardown GET_CUR does not spend a claimed record's restore_attempts
        // budget when no restoring write was ever attempted.
        match self.io.get_cur(self.unit, selector, self.applied.len()) {
            Err(err) => {
                irlume_common::dlog!(
                    "[ir_metadata] MSXU 0x09 restore read on unit{} failed: {err}",
                    self.unit
                );
                // Drop handle without retiring so the Applied record stays
                // claimable with its restore_attempts budget intact.
                let _ = self.record.take();
                return;
            }
            Ok(now) if now != self.applied => {
                irlume_common::dlog!(
                    "[ir_metadata] leaving unit{}/sel{selector} at {:02x?}: value changed externally",
                    self.unit,
                    now
                );
                if let Some(record) = self.record.take() {
                    match record.retire() {
                        Ok(record) => {
                            if let Err(why) = record.resolve() {
                                irlume_common::dlog!(
                                    "[ir_metadata] MSXU 0x09 record cleanup failed: {why}"
                                );
                            }
                        }
                        Err(boxed) => {
                            let (record, why) = *boxed;
                            drop(record);
                            irlume_common::dlog!(
                                "[ir_metadata] MSXU 0x09 external-change retire failed: {why}"
                            );
                        }
                    }
                }
                return;
            }
            Ok(_) => {}
        }

        // Control still holds self.applied: retire the record (persisting
        // Prepared and counting the claimed attempt) BEFORE issuing the
        // restoring SET_CUR so a crash during the write cannot bypass the cap.
        let record = match self.record.take() {
            Some(record) => match record.retire() {
                Ok(record) => Some(record),
                Err(boxed) => {
                    let (record, why) = *boxed;
                    drop(record);
                    irlume_common::dlog!(
                        "[ir_metadata] MSXU 0x09 restore skipped: cannot retire record ({why})"
                    );
                    return;
                }
            },
            None => None,
        };
        let outcome = self
            .io
            .set_cur_restore(self.unit, selector, &self.restore)
            .and_then(|()| {
                let restored = self.io.get_cur(self.unit, selector, self.restore.len())?;
                if restored == self.restore {
                    Ok(())
                } else {
                    Err(XuError::Unresponsive(libc::EIO))
                }
            });
        match outcome {
            Ok(()) => {
                if let Some(record) = record {
                    if let Err(why) = record.resolve() {
                        irlume_common::dlog!(
                            "[ir_metadata] MSXU 0x09 record cleanup failed: {why}"
                        );
                    }
                }
            }
            Err(err) => {
                irlume_common::dlog!(
                    "[ir_metadata] MSXU 0x09 restore on unit{} failed: {err}",
                    self.unit
                );
                if let Some(record) = record {
                    if let Err(boxed) = record.mark_applied() {
                        let why = boxed.1;
                        irlume_common::dlog!(
                            "[ir_metadata] MSXU 0x09 record re-promotion failed: {why}"
                        );
                    }
                }
            }
        }
    }
}

impl Drop for MetadataOptInGuard {
    fn drop(&mut self) {
        if let Some(producer) = self.producer.take() {
            if !producer.is_quiescent() {
                let owner = Self {
                    io: std::sync::Arc::clone(&self.io),
                    unit: self.unit,
                    applied: std::mem::take(&mut self.applied),
                    restore: std::mem::take(&mut self.restore),
                    armed: self.armed,
                    record: self.record.take(),
                    producer: None,
                };
                self.armed = false;
                producer.after_stop(owner);
                return;
            }
        }
        self.restore_best_effort();
    }
}

/// Best-effort opt-in for `MSXU_CONTROL_METADATA` (`0x09`) on an already-leased
/// IR file descriptor before `STREAMON`.
///
/// Strictly gated by USB descriptor advertisement (`MSXU_METADATA`), read-write
/// `GET_INFO` (`GET | SET`), `GET_LEN == 4`, `GET_MAX > 0`, `GET_CUR == 0`,
/// `IRLUME_IR_EMITTER != off/none` (and not overriding the same unit/selector),
/// `IRLUME_NO_ILLUM_META != 1`, and zero foreign consumers on any video node
/// sharing the same VideoControl interface. Any failure is logged via `dlog!`
/// and returns `None` without ever blocking camera open or emitter control.
pub(crate) fn enable_metadata_opt_in(
    handle: std::sync::Arc<v4l::device::Handle>,
    device: &str,
    lease: Option<crate::lease::CameraLease>,
    control: &crate::CaptureControl,
) -> Option<MetadataOptInGuard> {
    if control.check().is_err()
        || emitter_explicitly_disabled()
        || std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1")
    {
        return None;
    }
    let id = match crate::uvc_descriptor::identity_from_fd(handle.fd()) {
        Ok(id) => id,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 opt-in (identity unreadable: {err})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    let io = std::sync::Arc::new(V4lMetadataXuIo { handle, lease });
    let video_class_root = crate::hostfs::video_class_root();
    enable_metadata_opt_in_controlled(
        io,
        device,
        &id,
        std::path::Path::new("/proc"),
        &video_class_root,
        Some(control),
    )
}

#[cfg(test)]
fn enable_metadata_opt_in_with_io(
    io: std::sync::Arc<dyn MetadataXuIo>,
    device: &str,
    id: &crate::uvc_descriptor::CameraIdentity,
    proc_root: &std::path::Path,
    video_class_root: &std::path::Path,
) -> Option<MetadataOptInGuard> {
    enable_metadata_opt_in_controlled(io, device, id, proc_root, video_class_root, None)
}

fn enable_metadata_opt_in_controlled(
    io: std::sync::Arc<dyn MetadataXuIo>,
    device: &str,
    id: &crate::uvc_descriptor::CameraIdentity,
    proc_root: &std::path::Path,
    video_class_root: &std::path::Path,
    control: Option<&crate::CaptureControl>,
) -> Option<MetadataOptInGuard> {
    const UVC_INFO_GET_SUPPORTED: u8 = 1 << 0;
    const METADATA_CTRL_LEN: usize = 4;
    let selector = crate::uvc_descriptor::MSXU_METADATA;

    if std::env::var_os("IRLUME_NO_ILLUM_META").is_some_and(|v| v == "1") {
        return None;
    }
    let ms = id.microsoft_xu()?;
    if !ms.advertises(selector) {
        return None;
    }
    let unit = ms.unit_id;
    if let Err(reason) = crate::xu_safety::check_identity_write_allowed(id, unit, selector) {
        irlume_common::dlog!(
            "[ir_metadata] {}: skipping MSXU 0x09 opt-in ({reason})",
            crate::camera_text(device)
        );
        return None;
    }
    match override_setting(std::env::var("IRLUME_IR_EMITTER")) {
        OverrideSetting::Disabled => return None,
        OverrideSetting::Control(ctrl) if ctrl.unit == unit && ctrl.selector == selector => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 opt-in (explicit IRLUME_IR_EMITTER override targets unit{unit}/sel{selector})",
                crate::camera_text(device)
            );
            return None;
        }
        OverrideSetting::Absent | OverrideSetting::Malformed(_) | OverrideSetting::Control(_) => {}
    }
    let vc_nodes = match same_videocontrol_nodes(device, video_class_root) {
        Ok(nodes) => nodes,
        Err(()) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 opt-in (VideoControl sibling nodes unreadable)",
                crate::camera_text(device)
            );
            return None;
        }
    };
    if foreign_consumers_on_nodes(proc_root, &vc_nodes, std::process::id()).stands_down() {
        irlume_common::dlog!(
            "[ir_metadata] {}: skipping MSXU 0x09 opt-in (foreign consumer holds VideoControl node)",
            crate::camera_text(device)
        );
        return None;
    }
    let info = match io.get_info(unit, selector) {
        Ok(info) => info,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 GET_INFO refused ({err})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    if info & UVC_INFO_GET_SUPPORTED == 0 || !info_allows_set(info) {
        return None;
    }
    let len = match io.get_len(unit, selector) {
        Ok(len) => len,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 GET_LEN refused ({err})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    if len != METADATA_CTRL_LEN {
        return None;
    }
    let max_bytes = match io.get_max(unit, selector, METADATA_CTRL_LEN) {
        Ok(bytes) if bytes.len() == METADATA_CTRL_LEN => bytes,
        Ok(_) => return None,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 GET_MAX refused ({err})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    let max_val = u32::from_le_bytes(max_bytes.as_slice().try_into().ok()?);
    if max_val == 0 {
        return None;
    }
    let lock = match crate::stream_record::acquire_for_selector(id, selector) {
        Ok(lock) => lock,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 opt-in (lock unavailable: {err:?})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    let cur_bytes = match io.get_cur(unit, selector, METADATA_CTRL_LEN) {
        Ok(bytes) if bytes.len() == METADATA_CTRL_LEN => bytes,
        Ok(_) => return None,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 GET_CUR refused ({err})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    let cur_val = u32::from_le_bytes(cur_bytes.as_slice().try_into().ok()?);
    if cur_val > 0 {
        // Metadata is already enabled: never issue a forward SET_CUR. Only
        // claim if a confirmed irlume crash record matches these exact bytes.
        return crate::stream_record::claim_for_selector(lock, id, unit, selector, &cur_bytes).map(
            |(displaced, record)| MetadataOptInGuard::armed(io, unit, cur_bytes, displaced, record),
        );
    }
    let record = match crate::stream_record::save_for_selector(
        lock, id, unit, selector, &max_bytes, &cur_bytes,
    ) {
        Ok(record) => record,
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 opt-in (cannot record write: {err:?})",
                crate::camera_text(device)
            );
            return None;
        }
    };
    // Recheck GET_CUR after saving the Prepared record so another client
    // enabling metadata during record publication is never adopted and undone.
    match io.get_cur(unit, selector, METADATA_CTRL_LEN) {
        Ok(recheck) if recheck == cur_bytes => {}
        Ok(recheck) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 SET_CUR (value changed to {recheck:02x?} before write)",
                crate::camera_text(device)
            );
            if let Err(why) = record.resolve() {
                irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
            }
            return None;
        }
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: skipping MSXU 0x09 SET_CUR (pre-write recheck failed: {err})",
                crate::camera_text(device)
            );
            if let Err(why) = record.resolve() {
                irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
            }
            return None;
        }
    }
    if control.is_some_and(|c| c.check().is_err()) {
        if let Err(why) = record.resolve() {
            irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
        }
        return None;
    }
    if let Err(err) = io.set_cur(unit, selector, &max_bytes) {
        irlume_common::dlog!(
            "[ir_metadata] {}: MSXU 0x09 SET_CUR({max_val}) failed ({err})",
            crate::camera_text(device)
        );
        if let Err(why) = record.resolve() {
            irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
        }
        return None;
    }
    // Read back the actual control value so clamped writes are stored and
    // matched accurately at teardown, and no-op / failed readbacks never
    // publish an inaccurate Applied record.
    let applied_bytes = match io.get_cur(unit, selector, METADATA_CTRL_LEN) {
        Ok(actual) if actual == cur_bytes => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 SET_CUR({max_val}) read back displaced value; not arming",
                crate::camera_text(device)
            );
            if let Err(why) = record.resolve() {
                irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
            }
            return None;
        }
        Ok(actual) if actual.len() == METADATA_CTRL_LEN => actual,
        Ok(actual) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 post-write readback returned unexpected len {}",
                crate::camera_text(device),
                actual.len()
            );
            if let Err(why) = record.resolve() {
                irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
            }
            return None;
        }
        Err(err) => {
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 post-write readback failed ({err}); not publishing applied record",
                crate::camera_text(device)
            );
            if let Err(why) = record.resolve() {
                irlume_common::dlog!("[ir_metadata] MSXU 0x09 prepared cleanup failed: {why}");
            }
            return None;
        }
    };
    let applied_val = u32::from_le_bytes(applied_bytes.as_slice().try_into().ok()?);
    let record = match record.mark_applied_with_value(&applied_bytes) {
        Ok(record) => record,
        Err(boxed) => {
            let (record, why) = *boxed;
            irlume_common::dlog!(
                "[ir_metadata] {}: MSXU 0x09 enabled ({applied_val} B) but confirmation failed ({why})",
                crate::camera_text(device)
            );
            record
        }
    };
    irlume_common::dlog!(
        "[ir_metadata] {}: enabled MSXU 0x09 metadata (dwValue={applied_val})",
        crate::camera_text(device)
    );
    Some(MetadataOptInGuard::armed(
        io,
        unit,
        applied_bytes,
        cur_bytes,
        record,
    ))
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[test]
    fn restore_cannot_write_until_the_bound_producer_is_quiescent() {
        let producer = crate::capture_shutdown::Producer::for_test();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        producer.begin().unwrap();
        let mut mode = StreamMode::test_sentinel(events.clone()).with_producer(producer.clone());
        assert!(mode.restore().is_err());
        assert!(events.lock().unwrap().is_empty());
        drop(mode);
        assert!(events.lock().unwrap().is_empty());
        producer.stopped();
        assert_eq!(*events.lock().unwrap(), ["emitter-restore"]);
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn split_peer_loss_restores_the_original_ir_control_after_confirmed_stop() {
        let _env = crate::testenv::env_lock();
        use crate::{lease::*, test_support::*, Role, SplitSideExpectation};
        use std::time::Duration;
        let _roots = crate::hostfs::test::fixture_with(|_, sys| {
            use std::os::unix::fs::symlink;
            let hub = sys.join("devices/pci0000:00/0000:00:14.0/usb2");
            let usb = hub.join("2-2");
            let iface = usb.join("2-2:1.0");
            std::fs::create_dir_all(&iface).unwrap();
            std::fs::create_dir_all(sys.join("dev/char")).unwrap();
            symlink(&iface, sys.join("dev/char/1:3")).unwrap();
            std::fs::write(hub.join("idProduct"), "0002\n").unwrap();
            std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
            std::fs::write(usb.join("idProduct"), "0002\n").unwrap();
            std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
            std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
            let mut descriptors = vec![
                18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 2, 0, 0, 1, 0, 0, 0, 1, 9, 2, 45, 0, 1, 1, 0,
                0x80, 50, 9, 4, 0, 0, 0, 14, 1, 0, 0, 27, 0x24, 6, 14,
            ];
            descriptors.extend_from_slice(&crate::uvc_descriptor::MS_CAMERA_CONTROL_XU);
            descriptors.extend_from_slice(&[1, 1, 1, 2, 0x20, 0x00, 0]);
            std::fs::write(usb.join("descriptors"), descriptors).unwrap();
        });
        let camera = |port, path: &str, format| Camera {
            topology: format!("/devices/pci0000:00/0000:00:14.0/usb2/2-{port}"),
            identity: format!("1234:000{port}"),
            fixed: true,
            controller: "0000:00:14.0".into(),
            domain: irlume_common::split_key::SplitDomain::Usb2,
            ports: vec![port],
            endpoints: vec![Endpoint {
                path: path.into(),
                formats: vec![format],
            }],
        };
        let guard = Guard::install(&[
            camera(1, "/dev/restore-peer-rgb", *b"YUYV"),
            camera(2, "/dev/null", *b"GREY"),
        ])
        .unwrap();
        let (snapshot, sides) = crate::camera_inventory_publication();
        let side = |role| {
            let e = sides.iter().find(|e| e.role == role).unwrap();
            SplitSideExpectation {
                instance_id: e.instance_id.clone(),
                generation: e.generation,
                endpoint: e.endpoint.clone(),
                identity: e.identity.clone(),
                controller: e.controller.clone(),
                domain: e.domain.clone(),
                ports: e.ports.clone(),
            }
        };
        let expected = SplitLeaseRequest {
            supervisor_id: snapshot.supervisor_id.unwrap(),
            revision: snapshot.revision,
            rgb: side(Role::Rgb),
            ir: side(Role::Ir),
        };
        let operation = acquire_split_camera_operation(
            &expected,
            CameraOperationKind::Diagnostics,
            Duration::ZERO,
        )
        .unwrap();
        let device = v4l::Device::with_path("/dev/null").unwrap();
        assert_eq!(
            crate::uvc_descriptor::identity_from_fd(device.handle().fd())
                .unwrap()
                .usb_devpath,
            "/devices/pci0000:00/0000:00:14.0/usb2/2-2"
        );
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![2],
            len: 1,
            info: 3,
            enforce_lease: true,
            ..Default::default()
        });
        let producer = crate::capture_shutdown::Producer::for_test();
        producer.begin().unwrap();
        let mut mode = StreamMode::new(Box::new(UvcMode {
            handle: Some(EmitterHandle {
                handle: device.handle(),
                lease: Some(operation.lease().clone()),
            }),
            unit: 14,
            selector: 6,
            restore: vec![1],
            applied: vec![2],
            armed: true,
            active: true,
            record: None,
            _lock: None,
        }))
        .with_producer(producer.clone());
        guard.endpoint_invalidation_observer("/dev/restore-peer-rgb")();
        assert!(operation.lease().validate().is_err());
        assert!(
            mode.restore().is_err(),
            "unconfirmed producer still blocks every restore"
        );
        assert_eq!(fake_camera::current(), vec![2]);
        producer.stopped();
        let result = mode.restore();
        assert!(
            result.is_ok(),
            "healthy original IR fd must restore after its RGB peer leaves: {result:?}"
        );
        assert_eq!(fake_camera::current(), vec![1]);
    }
}

/// Which control, if any, a capture should apply to this camera.
///
/// Extracted so the decision is a VALUE. Every input is either pure or a file
/// read a test can point somewhere else, which `enable` itself is not: it needs
/// an open camera to reach any of this, so nothing below could be tested at all
/// while it lived inline. The gap was not theoretical. `enable` used to run the
/// recovery pass, log that a camera must not be written to, and then apply the
/// configured control to the very unit and selector the unresolved record named,
/// at every stream open (the per-frame re-apply is gone; see the removal
/// notes in `lib.rs`).
fn planned_action(
    recovery: &RecoveryOutcome,
    wanted: Option<EmitterControl>,
    id: &crate::uvc_descriptor::CameraIdentity,
) -> CaptureAction {
    // First, before any of the three sources are consulted: all three write to
    // the same extension unit an unresolved record is about.
    //
    // The cost of refusing is the emitter, so IR authentication does not light
    // and the user falls back to a password until a human resolves it. #159 is
    // a camera that never enumerated again after unverified extension-unit
    // writes, and a control that has already failed to read back what was
    // written to it is the clearest available sign of that territory.
    if crate::xu_safety::check_dfu_device(id.vid, id.pid).is_err() {
        return CaptureAction::Nothing;
    }
    if !recovery.permits_capture_write() {
        return CaptureAction::Nothing;
    }

    if let Some(ctrl) = wanted {
        return CaptureAction::Override(ctrl);
    }

    if let Some((unit, selector)) = load_conf(id) {
        let recorded = EmitterControl {
            unit,
            selector,
            payload: Vec::new(),
        };
        if control_is_documented(id, &recorded) {
            return CaptureAction::DeviceDefault { unit, selector };
        }
    }

    // The literal recipes carry no configuration selector. Disambiguating a
    // multi-configuration descriptor must not silently extend their scope.
    // Its current device-default path can be discovered
    // and validated instead; no compiled payload is extrapolated to it.
    match known_control(id.vid, id.pid)
        .filter(|c| id.descriptors.get(17) == Some(&1) && control_is_documented(id, c))
    {
        Some(ctrl) => CaptureAction::KnownPayload(ctrl),
        None => CaptureAction::Nothing,
    }
}

/// What `enable` decided to send the camera. `Nothing` means no ioctl at all.
#[derive(Debug, Clone, PartialEq)]
enum CaptureAction {
    Nothing,
    Override(EmitterControl),
    DeviceDefault { unit: u8, selector: u8 },
    KnownPayload(EmitterControl),
}

impl CaptureAction {
    /// Which control this action will write to, or `None` when it writes
    /// nothing. Needed before the write, so the control's default can be read
    /// while it is still untouched.
    fn coordinates(&self) -> Option<(u8, u8)> {
        match self {
            CaptureAction::Nothing => None,
            CaptureAction::Override(c) | CaptureAction::KnownPayload(c) => {
                Some((c.unit, c.selector))
            }
            CaptureAction::DeviceDefault { unit, selector } => Some((*unit, *selector)),
        }
    }
}

/// Why an `IRLUME_IR_EMITTER` override was not written to the camera.
///
/// Each variant names something the camera itself failed to say, so the message
/// can tell the person who set the variable which claim was not backed up rather
/// than leaving them to conclude the value was wrong and try another one.
/// Crate-private: `ir_emitter` is a `pub mod`, so a `pub` type in it becomes
/// part of `irlume-camera`'s public API, and this one is only ever produced and
/// consumed inside this file.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum OverrideRefusal {
    /// The USB descriptor has no extension unit with that id.
    NoSuchUnit { unit: u8, seen: Vec<u8> },
    /// The USB descriptor publishes duplicate extension units sharing the same
    /// `bUnitID`, so the override target is ambiguous.
    AmbiguousUnit { unit: u8, count: usize },
    /// The unit exists but its `bmControls` does not advertise that selector.
    NotAdvertised { unit: u8, selector: u8 },
    /// `GET_INFO` says the control does not accept a write right now.
    WriteNotAccepted { unit: u8, selector: u8, info: u8 },
    /// `GET_LEN` disagrees with how many bytes the override supplies.
    WrongLength {
        unit: u8,
        selector: u8,
        wants: usize,
        given: usize,
    },
    /// A request the descriptor says the control answers went unanswered, so the
    /// control is not demonstrably the one the documentation described.
    Unreadable {
        unit: u8,
        selector: u8,
        err: XuError,
    },
    /// The target device or vendor extension unit selector is blocked by the
    /// `#159` hardware safety denylist.
    UnsafeTarget {
        unit: u8,
        selector: u8,
        reason: crate::xu_safety::UnsafeXuTarget,
    },
}

impl OverrideRefusal {
    /// Whether this refusal is a permanent descriptor, capability, or safety
    /// policy rejection that should be memoized for this run. Transient I/O
    /// failures (`Unreadable`) and dynamic `GET_INFO` state bits (`D2` disabled
    /// due to automatic mode, `D5` asynchronous update in flight) stay uncached
    /// so a camera whose mode settles is retried.
    fn is_permanent(&self) -> bool {
        match self {
            Self::NoSuchUnit { .. }
            | Self::AmbiguousUnit { .. }
            | Self::NotAdvertised { .. }
            | Self::WrongLength { .. }
            | Self::UnsafeTarget { .. } => true,
            // Only cache WriteNotAccepted when the control permanently lacks
            // UVC GET_INFO bit D1 (SET_SUPPORTED); dynamic D2/D5 refusals can
            // clear once camera state changes.
            Self::WriteNotAccepted { info, .. } => *info & (1 << 1) == 0,
            Self::Unreadable { .. } => false,
        }
    }
}

impl std::fmt::Display for OverrideRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchUnit { unit, seen } => write!(
                f,
                "this camera publishes no extension unit {unit} (it has units {seen:?})"
            ),
            Self::AmbiguousUnit { unit, count } => write!(
                f,
                "this camera publishes {count} duplicate extension units with id {unit}; \
                 refusing ambiguous override"
            ),
            Self::NotAdvertised { unit, selector } => write!(
                f,
                "unit {unit} does not advertise selector {selector} in its descriptor"
            ),
            Self::WriteNotAccepted {
                unit,
                selector,
                info,
            } => write!(
                f,
                "unit {unit} selector {selector} reports capabilities {info:#04x}, \
                 which does not accept a write right now"
            ),
            Self::WrongLength {
                unit,
                selector,
                wants,
                given,
            } => write!(
                f,
                "unit {unit} selector {selector} takes {wants} bytes, not the {given} given"
            ),
            Self::Unreadable {
                unit,
                selector,
                err,
            } => write!(
                f,
                "unit {unit} selector {selector} did not answer a request its own descriptor \
                 says it implements ({err})"
            ),
            Self::UnsafeTarget {
                unit,
                selector,
                reason,
            } => write!(f, "unit {unit} selector {selector} is blocked: {reason}"),
        }
    }
}

/// The descriptor and safety-denylist half of the override's gate: the open
/// camera must not be a USB DFU bootloader, the named unit must exist on this
/// camera and advertise the named selector, and the resolved unit and selector
/// must not appear on the `#159` safety denylist (`crate::xu_safety`).
///
/// This is what separates a safe vendor-documented control from a guessed
/// coordinate or a dangerous vendor command/flash/ASIC tunnel. It deliberately
/// does NOT require Microsoft's camera-control GUID, which
/// [`control_is_documented`] does: the override exists for cameras whose
/// emitter lives on a non-denylisted vendor unit, so requiring MS-XU would
/// leave it reachable only where discovery already works.
///
/// Pure, given an identity, so every refusal is tested without a camera.
pub(crate) fn override_is_published(
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> std::result::Result<(), OverrideRefusal> {
    if let Err(reason) =
        crate::xu_safety::check_unit_id_write_allowed(id.vid, id.pid, ctrl.unit, ctrl.selector)
    {
        return Err(OverrideRefusal::UnsafeTarget {
            unit: ctrl.unit,
            selector: ctrl.selector,
            reason,
        });
    }
    let units = id.extension_units();
    let matching: Vec<_> = units.iter().filter(|u| u.unit_id == ctrl.unit).collect();
    if matching.is_empty() {
        return Err(OverrideRefusal::NoSuchUnit {
            unit: ctrl.unit,
            seen: units.iter().map(|u| u.unit_id).collect(),
        });
    }
    if matching.len() > 1 {
        if let Err(reason) =
            crate::xu_safety::check_identity_write_allowed(id, ctrl.unit, ctrl.selector)
        {
            return Err(OverrideRefusal::UnsafeTarget {
                unit: ctrl.unit,
                selector: ctrl.selector,
                reason,
            });
        }
        return Err(OverrideRefusal::AmbiguousUnit {
            unit: ctrl.unit,
            count: matching.len(),
        });
    }
    let unit = matching[0];
    if !unit.advertises(ctrl.selector) {
        return Err(OverrideRefusal::NotAdvertised {
            unit: ctrl.unit,
            selector: ctrl.selector,
        });
    }
    if let Err(reason) =
        crate::xu_safety::check_identity_write_allowed(id, ctrl.unit, ctrl.selector)
    {
        return Err(OverrideRefusal::UnsafeTarget {
            unit: ctrl.unit,
            selector: ctrl.selector,
            reason,
        });
    }
    Ok(())
}

/// Which control on which open device a decision was about.
///
/// Every field comes from the descriptor that will receive the ioctl. An earlier
/// version keyed partly on the caller's `device` string, which meant the check
/// and the record identified different objects: `enable` takes the fd and the
/// path separately, so two calls on ONE open camera with two spellings of its
/// path were two records and two permitted writes, and one spelling shared
/// between two matching cameras aliased them into one.
///
/// `st_rdev` is the kernel's identifier for the character device behind the fd,
/// so it cannot be spelled two ways. The USB identity and interface number come
/// with it because a node number is reused after a replug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OverrideKey {
    rdev: libc::dev_t,
    configuration: u8,
    interface_number: u8,
    vid: u16,
    pid: u16,
    unit: u8,
    selector: u8,
}

/// What was decided, and for which bytes.
///
/// The payload is kept because the decision was about it. Without it, changing
/// `IRLUME_IR_EMITTER` to a different payload at the same unit and selector
/// returned the cached `true`: the caller was told the value it asked for was
/// active when the camera held different bytes, and the new payload was never
/// length-checked or written.
struct OverrideDecision {
    payload: Vec<u8>,
    applied: bool,
}

type OverrideMemo = std::sync::Mutex<std::collections::HashMap<OverrideKey, OverrideDecision>>;

/// Whether the override has already been decided for one control on one open
/// camera in this process, and what was decided.
///
/// The override used to be re-sent on every [`enable`], which was every
/// eighth frame of every capture at the time (the pre-#168 cadence; today
/// [`enable`] runs once per stream open): one variable in `irlumed`'s
/// environment became an
/// unbounded stream of firmware writes lasting as long as the daemon. Repeated
/// writes are what #159 ended in, so the answer is computed once and reused,
/// including when it was a refusal or a failed write. A control that self-clears
/// will therefore go dark rather than be re-driven; for bytes irlume cannot
/// check, not writing again is the safer of the two failures.
///
/// What the key cannot distinguish is the same model replugged onto the same
/// node mid-process, since the kernel may hand back the same `st_rdev`. That
/// keeps the earlier answer, which errs towards not writing.
/// What an existing record means for the value now being asked for.
#[derive(Debug, PartialEq)]
enum Reuse {
    /// The same bytes were already decided; that answer stands.
    Answer(bool),
    /// The same control, different bytes. Neither answering from the record nor
    /// writing again is right, so refuse.
    RefuseChanged,
    /// Nothing decided yet.
    Decide,
}

/// Separated from the plumbing because it is the policy, and because the
/// alternative is untestable: with no camera attached every path through
/// `apply_override` returns false, so a test there cannot tell a stale answer
/// from a correct refusal. Here it can.
fn reuse(existing: Option<&OverrideDecision>, wanted: &[u8]) -> Reuse {
    match existing {
        None => Reuse::Decide,
        Some(d) if d.payload == wanted => Reuse::Answer(d.applied),
        Some(_) => Reuse::RefuseChanged,
    }
}

/// Identify the control and the open device a decision is about.
///
/// `fstat` on the fd rather than the path the caller passed, so the record names
/// the same object the ioctl will reach.
fn override_key(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> std::io::Result<OverrideKey> {
    // SAFETY: fstat writes into `st` and borrows `fd` for the call only.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(OverrideKey {
        rdev: st.st_rdev,
        configuration: id.configuration_value().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unscoped USB configuration",
            )
        })?,
        interface_number: id.interface_number,
        vid: id.vid,
        pid: id.pid,
        unit: ctrl.unit,
        selector: ctrl.selector,
    })
}

fn override_memo() -> &'static OverrideMemo {
    static MEMO: std::sync::OnceLock<OverrideMemo> = std::sync::OnceLock::new();
    MEMO.get_or_init(Default::default)
}

/// Clear remembered successful `IRLUME_IR_EMITTER` override decisions after a
/// suspend-resume gap so post-resume USB re-enumeration re-validates emitter
/// state cleanly. Preserves permanent descriptor/policy refusal
/// (`applied == false`) entries so suspend never weakens the per-device write
/// limiter, and leaves a poisoned mutex untouched (fail-closed write-limiter
/// invariant).
pub(crate) fn clear_override_memo() {
    if let Ok(mut memo) = override_memo().lock() {
        memo.retain(|_, decision| !decision.applied);
    }
}

#[cfg(test)]
fn suspend_test_override_key(applied: bool) -> OverrideKey {
    OverrideKey {
        rdev: 0xfeed_cafe,
        configuration: 1,
        interface_number: 0,
        vid: 0x3277,
        pid: 0x0059,
        unit: 99,
        selector: if applied { 1 } else { 2 },
    }
}

#[cfg(test)]
pub(crate) fn seed_override_memo_for_test(applied: bool) {
    if let Ok(mut memo) = override_memo().lock() {
        memo.insert(
            suspend_test_override_key(applied),
            OverrideDecision {
                payload: vec![1, 3, 2],
                applied,
            },
        );
    }
}

#[cfg(test)]
pub(crate) fn override_memo_contains_for_test(applied: bool) -> bool {
    override_memo()
        .lock()
        .is_ok_and(|memo| memo.contains_key(&suspend_test_override_key(applied)))
}

#[cfg(test)]
pub(crate) fn remove_suspend_test_override_keys_for_test() {
    if let Ok(mut memo) = override_memo().lock() {
        memo.remove(&suspend_test_override_key(true));
        memo.remove(&suspend_test_override_key(false));
    }
}

/// What an apply path DID to the control, which is not the same question as
/// whether the payload was accepted.
///
/// A bare bool answered only the second question, and `enable` armed the
/// stream guard on it. That collapsed "a write went out" into "the control
/// holds these bytes": the guard armed on both, so ending a stream could set
/// `GET_DEF` over a value some other process had established, which is undoing
/// a change irlume never made. The rule is the #183 journal's: irlume restores
/// only what irlume changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// A `SET_CUR` went out and the camera took it.
    Wrote,
    /// The control already held the payload, so nothing was sent. The value is
    /// active, but it is not irlume's write, and it is not irlume's to undo.
    AlreadyHeld,
    /// Nothing reached the control: a check refused, the one-write record said
    /// no, or the camera rejected the write.
    Nothing,
}

/// Apply an `IRLUME_IR_EMITTER` override, writing at most once per control per
/// camera per process, and only with the evidence every other write here
/// requires.
///
/// The record bounds the CHECKS, not the writes. A remembered success means this
/// payload was already validated against this camera's descriptors, so the
/// checks and the refusal message do not run again; the value is still applied
/// for each new stream, because the mode is restored when the previous one
/// ended and the control is sitting at the camera's default.
///
/// It used to answer from a `GET_CUR` read-back instead, which was right while
/// irlume left the mode set for the life of the process. Under a per-stream
/// lifecycle that reported every stream after the first as dark.
///
/// The override is still an escape hatch: the unit may be a vendor's, and the
/// bytes are the person's rather than the camera's own `GET_DEF`. What it no
/// longer is, is exempt. Before anything is sent, the descriptor has to publish
/// the unit and the selector, `GET_INFO` has to say a write is accepted now, the
/// payload has to be the length `GET_LEN` states, and `GET_CUR` has to answer.
///
/// The current value is read for two reasons and neither is a restore: this
/// function's purpose is to leave the emitter lit, so it deliberately does not
/// put the control back. It is read because a control that cannot be read is not
/// demonstrably the control the documentation described, and because a control
/// already holding the payload needs no write at all.
#[cfg(test)]
fn apply_override(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> CaptureWrite {
    apply_override_guarded(fd, id, ctrl, &mut || Ok(()))
        .unwrap_or_else(|_| unreachable!("the unguarded path cannot refuse"))
}

fn apply_override_guarded(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<CaptureWrite, String> {
    let key = match override_key(fd, id, ctrl) {
        Ok(key) => key,
        Err(err) => {
            eprintln!(
                "irlume: refusing IRLUME_IR_EMITTER={}: cannot identify the open device ({err}), \
                 so irlume cannot tell whether this was already applied",
                ctrl.encode()
            );
            return Ok(CaptureWrite::refused());
        }
    };

    // ONE guard spans the lookup, the device access and the record. Taking the
    // lock twice around an unlocked middle would have made "at most once" a
    // description of the happy path: two callers can both miss, both write, and
    // then both record the same answer. The window is the whole point of the
    // limiter, so it is closed rather than commented.
    //
    // Holding a lock across ioctls is deliberate. It serialises the first
    // override decision across cameras too, which costs one `GET_INFO`/`GET_LEN`/
    // `GET_CUR` round trip of waiting, once per camera per process, and is not
    // reachable from a capture loop after that.
    let mut memo = match override_memo().lock() {
        Ok(memo) => memo,
        // A poisoned lock means a thread panicked mid-decision. Ignoring it
        // would make every later call a miss, which turns the write limiter off
        // exactly when the process has already shown it is not well.
        Err(_) => {
            eprintln!(
                "irlume: refusing IRLUME_IR_EMITTER={}: the one-write record is unavailable \
                 after a panic, so irlume cannot tell whether this was already applied",
                ctrl.encode()
            );
            return Ok(CaptureWrite::refused());
        }
    };
    match reuse(memo.get(&key), &ctrl.payload) {
        // A remembered refusal stands: re-running the checks every capture is
        // the traffic the record exists to stop, and the answer is "no" either
        // way.
        Reuse::Answer(false) => return Ok(CaptureWrite::refused()),
        // A remembered SUCCESS says this payload was checked against this
        // camera's descriptors and accepted. It does NOT say the control still
        // holds it, and since the mode is now restored when each stream ends it
        // usually does not: the next stream finds the camera's default there.
        //
        // Reading it back and reporting the difference as "the emitter is not
        // on" was right while irlume left the control set for the life of the
        // process. With a per-stream lifecycle it means the first stream in a
        // daemon lights and every later one runs dark, which on a machine that
        // authenticates in the dark is a lockout.
        //
        // So the memo is used for what it is good for, which is not re-running
        // the descriptor checks and the refusal message, and the value is
        // applied again for this stream. That is one write per stream, which is
        // the documented sequence, not the repeated writing this change removes.
        Reuse::Answer(true) => {
            // Drop the process-global memo lock before issuing USB ioctls on
            // already-validated overrides so unrelated cameras are not blocked.
            drop(memo);
            return match check_and_apply_override_guarded(fd, id, ctrl, before_forward_write) {
                Ok(write) => Ok(write),
                Err(GuardedApplyError::Apply(why)) => {
                    eprintln!(
                        "irlume: refusing IRLUME_IR_EMITTER={}: {why}",
                        ctrl.encode()
                    );
                    Ok(CaptureWrite::refused())
                }
                Err(GuardedApplyError::Guard(why)) => Err(why),
            };
        }
        Reuse::RefuseChanged => {
            eprintln!(
                "irlume: refusing IRLUME_IR_EMITTER={}: unit {} selector {} was already decided \
                 this run for different bytes, and a second value is not written to a control in \
                 one run; restart to apply it",
                ctrl.encode(),
                ctrl.unit,
                ctrl.selector
            );
            return Ok(CaptureWrite::refused());
        }
        Reuse::Decide => {}
    }
    match check_and_apply_override_guarded(fd, id, ctrl, before_forward_write) {
        Ok(write) => {
            // Only cache a validated acceptance (`Wrote` or `AlreadyHeld`).
            // `Applied::Nothing` from transient lock contention (`Busy`), an
            // outstanding record, or a transient `SET_CUR` failure must stay
            // uncached so the next capture can retry once the camera clears.
            if write.outcome != Applied::Nothing {
                memo.insert(
                    key,
                    OverrideDecision {
                        payload: ctrl.payload.clone(),
                        applied: true,
                    },
                );
            }
            Ok(write)
        }
        Err(GuardedApplyError::Apply(why)) => {
            // Silence here would read as "the value was applied and the camera
            // is simply dark", which is the reading that sends someone back to
            // try another unit and selector.
            eprintln!(
                "irlume: refusing IRLUME_IR_EMITTER={}: {why}",
                ctrl.encode()
            );
            // Memoize `applied: false` only for permanent descriptor,
            // capability, or safety-policy refusals, never for transient I/O
            // errors (`OverrideRefusal::Unreadable`).
            if why.is_permanent() {
                memo.insert(
                    key,
                    OverrideDecision {
                        payload: ctrl.payload.clone(),
                        applied: false,
                    },
                );
            }
            Ok(CaptureWrite::refused())
        }
        Err(GuardedApplyError::Guard(why)) => Err(why),
    }
}

/// Test-only: hold a caller inside the gate so another thread can observe what
/// is true while the device is being talked to.
///
/// The property under test is "the memo lock is held across the device access",
/// and it cannot be observed from outside without stopping time in the middle.
/// Two racing threads would not do: whether the second one gets in is a question
/// of scheduling, so it could pass while the window was wide open.
/// Parks ONLY the thread that armed it. `cargo test` runs tests in parallel in
/// one process, so a flag saying merely "someone is armed" would park whichever
/// unrelated test reached this line first; that thread holds no memo lock, so
/// the observer would see the lock free and report a race that is not there.
#[cfg(test)]
fn park_inside_for_test() {
    use std::sync::atomic::Ordering::SeqCst;
    let armed = test_park().armed.lock().unwrap_or_else(|e| e.into_inner());
    if *armed != Some(std::thread::current().id()) {
        return;
    }
    drop(armed);
    test_park().reached.store(true, SeqCst);
    while !test_park().release.load(SeqCst) {
        std::thread::yield_now();
    }
}

#[cfg(test)]
#[derive(Default)]
struct TestPark {
    armed: std::sync::Mutex<Option<std::thread::ThreadId>>,
    reached: std::sync::atomic::AtomicBool,
    release: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
fn test_park() -> &'static TestPark {
    static P: std::sync::OnceLock<TestPark> = std::sync::OnceLock::new();
    P.get_or_init(Default::default)
}

/// The gate itself, separated from the memo and the message so a test can assert
/// on the reason rather than on a bare `false`.
#[cfg(test)]
fn check_and_apply_override(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> std::result::Result<CaptureWrite, OverrideRefusal> {
    match check_and_apply_override_guarded(fd, id, ctrl, &mut || Ok(())) {
        Ok(write) => Ok(write),
        Err(GuardedApplyError::Apply(error)) => Err(error),
        Err(GuardedApplyError::Guard(_)) => unreachable!("the unguarded path cannot refuse"),
    }
}

fn check_and_apply_override_guarded(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> std::result::Result<CaptureWrite, GuardedApplyError<OverrideRefusal>> {
    #[cfg(test)]
    park_inside_for_test();

    // First, and before the fd is touched at all: DFU bootloaders, unpublished
    // controls, and targets on the #159 safety denylist are refused without a
    // single ioctl reaching the device.
    if let Err(refusal) = override_is_published(id, ctrl) {
        if let OverrideRefusal::UnsafeTarget {
            unit,
            selector,
            reason,
        } = &refusal
        {
            irlume_common::dlog!(
                "[ir_emitter] refusing override unit{unit}/sel{selector}: {reason}"
            );
        }
        return Err(GuardedApplyError::Apply(refusal));
    }

    let (unit, selector) = (ctrl.unit, ctrl.selector);
    // Every query failure below is reported the same way for the reason
    // `DiscoveryError::Unresponsive` collapses its two cases: the selector was
    // just confirmed as advertised, so a failure is the camera contradicting its
    // own descriptor, and uvcvideo's errnos cannot separate a healthy refusal
    // from a device in trouble. Either way nothing further is sent.
    let info = get_info(fd, unit, selector).map_err(|err| {
        GuardedApplyError::Apply(OverrideRefusal::Unreadable {
            unit,
            selector,
            err,
        })
    })?;
    if !info_allows_set(info) {
        return Err(GuardedApplyError::Apply(
            OverrideRefusal::WriteNotAccepted {
                unit,
                selector,
                info,
            },
        ));
    }
    let len = get_len(fd, unit, selector).map_err(|err| {
        GuardedApplyError::Apply(OverrideRefusal::Unreadable {
            unit,
            selector,
            err,
        })
    })?;
    if len != ctrl.payload.len() {
        return Err(GuardedApplyError::Apply(OverrideRefusal::WrongLength {
            unit,
            selector,
            wants: len,
            given: ctrl.payload.len(),
        }));
    }
    write_if_different_guarded(
        fd,
        unit,
        selector,
        len,
        &ctrl.payload,
        id,
        before_forward_write,
    )
    .map_err(|error| match error {
        CaptureWriteError::Hardware(err) => GuardedApplyError::Apply(OverrideRefusal::Unreadable {
            unit,
            selector,
            err,
        }),
        CaptureWriteError::Guard(why) => GuardedApplyError::Guard(why),
    })
}

/// Apply a validated built-in payload, with the same gate every other automatic
/// write passes.
///
/// A table entry is a constant rather than something read from the camera, so it
/// cannot be re-derived; but the camera still has to say it accepts a write of
/// that size right now. Writing a nine-byte payload to a control the camera has
/// just reported as disabled, or as a different length, is not something a
/// validated VID:PID should buy.
#[cfg(test)]
fn apply_known_payload(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
) -> XuResult<CaptureWrite> {
    match apply_known_payload_guarded(fd, id, ctrl, &mut || Ok(())) {
        Ok(write) => Ok(write),
        Err(GuardedApplyError::Apply(error)) => Err(error),
        Err(GuardedApplyError::Guard(_)) => unreachable!("the unguarded path cannot refuse"),
    }
}

fn apply_known_payload_guarded(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    ctrl: &EmitterControl,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<CaptureWrite, GuardedApplyError<XuError>> {
    if let Err(reason) =
        crate::xu_safety::check_identity_write_allowed(id, ctrl.unit, ctrl.selector)
    {
        irlume_common::dlog!(
            "[ir_emitter] refusing built-in control unit{}/sel{}: {reason}",
            ctrl.unit,
            ctrl.selector
        );
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    }
    if !info_allows_set(get_info(fd, ctrl.unit, ctrl.selector).map_err(GuardedApplyError::Apply)?) {
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    }
    let len = get_len(fd, ctrl.unit, ctrl.selector).map_err(GuardedApplyError::Apply)?;
    if len != ctrl.payload.len() {
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    }
    write_if_different_guarded(
        fd,
        ctrl.unit,
        ctrl.selector,
        len,
        &ctrl.payload,
        id,
        before_forward_write,
    )
    .map_err(|error| match error {
        CaptureWriteError::Hardware(error) => GuardedApplyError::Apply(error),
        CaptureWriteError::Guard(why) => GuardedApplyError::Guard(why),
    })
}

/// The bytes to write for one documented control, or why the camera has not
/// clearly said what it accepts.
///
/// Discovery and every later capture both go through this, so a control that
/// `ir-setup` recorded is re-derived exactly as it was found. Persisting only
/// coordinates is coherent because of that: the camera is the authority at both
/// moments, and nothing is replayed out of a file.
struct IntendedValue {
    payload: Vec<u8>,
    /// The value is not merely supported: it is also what `GET_DEF` says this
    /// camera chooses without a host write.
    is_device_default: bool,
}

/// A default observation cannot replace an attempted write or unresolved state.
fn default_proof_allowed(recovery: &RecoveryOutcome, action: &CaptureAction) -> bool {
    matches!(action, CaptureAction::Nothing)
        && matches!(
            recovery,
            RecoveryOutcome::NothingPending
                | RecoveryOutcome::ForAnotherCamera
                | RecoveryOutcome::AlreadyRestored
        )
}

/// Read-only Face Authentication D1 proof, using discovery's value validator.
/// The descriptor and queries belong to the capture's open device. A current
/// non-default value (including AlreadyHeld), changed value or query failure
/// proves nothing. No measurement, SET_CUR, config or undo record is produced.
fn read_capture_default(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
) -> XuResult<Option<EmitterControl>> {
    let selector = crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION;
    let Some(ms) = id.microsoft_xu().filter(|ms| ms.advertises(selector)) else {
        return Ok(None);
    };
    // Synchronous GET/SET support, with no disabled/automatic/async flags.
    if get_info(fd, ms.unit_id, selector)? != 3 {
        return Ok(None);
    }
    let len = get_len(fd, ms.unit_id, selector)?;
    let original = get_cur(fd, ms.unit_id, selector, len)?;
    let Ok(intended) = intended_value(fd, ms.unit_id, selector, len)? else {
        return Ok(None);
    };
    if !intended.is_device_default || original != intended.payload {
        return Ok(None);
    }
    if get_cur(fd, ms.unit_id, selector, len)? != original {
        return Ok(None);
    }
    Ok(Some(EmitterControl {
        unit: ms.unit_id,
        selector,
        payload: original,
    }))
}

/// Builds the 2-byte Realtek Mirametrix IR LED (`{26B8105A-...}` selector
/// `0x0E`) ON payload from the camera's own `GET_DEF` and `GET_MAX` replies.
///
/// Per `RsDMFTIR64.dll` (`MirametrixLEDControlHandler`, `0x18000eed4` /
/// `0x18000f0ce`), byte 0 holds `KSCAMERA_EXTENDEDPROP_VIDEOTORCH` flags
/// masked to `0x03` (`0x01` OFF, `0x02` ON) with `GET_MAX[0] & 0x02`
/// advertising ON capability, and byte 1 holds the `u8` LED intensity level.
/// When `GET_DEF[1]` is `0` while `GET_MAX[1] > 0`, falls back to `GET_MAX[1]`
/// so a default-off control does not write zero brightness; when `GET_MAX[1]`
/// is also `0` (binary on/off firmware without variable intensity), `[0x02, 0]`
/// is preserved.
pub(crate) fn realtek_mirametrix_ir_led_payload(
    def: &[u8],
    max: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    if def.len() != crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_LEN
        || max.len() != crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_LEN
    {
        return Err(format!(
            "expected {}-byte GET_DEF and GET_MAX payloads for Realtek Mirametrix IR LED, \
             got {} and {} bytes",
            crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_LEN,
            def.len(),
            max.len()
        ));
    }
    if max[0] & crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_ON == 0 {
        return Err(format!(
            "GET_MAX flags {:#04x} do not advertise Mirametrix IR LED ON capability (bit 1)",
            max[0]
        ));
    }
    if def[1] > max[1] {
        return Err(format!(
            "GET_DEF level {} exceeds GET_MAX level {}",
            def[1], max[1]
        ));
    }
    let level = if def[1] > 0 { def[1] } else { max[1] };
    Ok(vec![
        crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_ON,
        level,
    ])
}

fn intended_value_for_kind(
    fd: c_int,
    unit: u8,
    selector: u8,
    len: usize,
    kind: DocumentedEmitterKind,
) -> XuResult<std::result::Result<IntendedValue, String>> {
    match kind {
        DocumentedEmitterKind::MsIrTorch | DocumentedEmitterKind::MsFaceAuth => {
            intended_value(fd, unit, selector, len)
        }
        DocumentedEmitterKind::SunplusIrLed => {
            if len != crate::uvc_descriptor::SUNPLUS_IR_LED_LEN {
                return Ok(Err(format!(
                    "SunplusIT IR LED control requires GET_LEN == {}, camera reported {len}",
                    crate::uvc_descriptor::SUNPLUS_IR_LED_LEN
                )));
            }
            // SpITIRDmft64 (0x180011ca7) uses fixed 0x65 for firmware auto-ON
            // (0x00 = OFF, 0x01..=0x64 = manual intensity) rather than GET_DEF
            // (typically 0x00 OFF) or GET_MAX (which may cap manual intensity
            // at 0x64).
            Ok(Ok(IntendedValue {
                payload: vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON],
                is_device_default: false,
            }))
        }
        DocumentedEmitterKind::RealtekMirametrixIrLed => {
            if len != crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_LEN {
                return Ok(Err(format!(
                    "Realtek Mirametrix IR LED control requires GET_LEN == {}, camera reported {len}",
                    crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_LEN
                )));
            }
            let def = get_of(fd, unit, selector, UVC_GET_DEF, len)?;
            let max = get_of(fd, unit, selector, UVC_GET_MAX, len)?;
            Ok(
                realtek_mirametrix_ir_led_payload(&def, &max).map(|payload| IntendedValue {
                    payload,
                    is_device_default: false,
                }),
            )
        }
    }
}

fn intended_value(
    fd: c_int,
    unit: u8,
    selector: u8,
    len: usize,
) -> XuResult<std::result::Result<IntendedValue, String>> {
    let def = get_of(fd, unit, selector, UVC_GET_DEF, len)?;
    if selector == crate::uvc_descriptor::MSXU_IR_TORCH {
        // Microsoft specifies IR Torch's GET_INFO as exactly 3: a synchronous
        // control supporting GET_CUR and SET_CUR and nothing else. A different
        // answer means this is not the control the specification describes, and
        // the checks below would be validating against the wrong contract.
        const IR_TORCH_INFO: u8 = 3;
        let info = get_info(fd, unit, selector)?;
        if info != IR_TORCH_INFO {
            return Ok(Err(format!(
                "its capabilities are {info:#04x}; the specification requires exactly 0x03 for IR Torch"
            )));
        }
        // Microsoft specifies IR Torch's default as an active mode, so it is
        // used directly, after checking it against the specification.
        let min = get_of(fd, unit, selector, UVC_GET_MIN, len)?;
        let max = get_of(fd, unit, selector, UVC_GET_MAX, len)?;
        let res = get_of(fd, unit, selector, UVC_GET_RES, len)?;
        return Ok(
            ir_torch_default_is_usable(&def, &min, &max, &res).map(|()| IntendedValue {
                payload: def,
                is_device_default: true,
            }),
        );
    }
    // Face Authentication's default is general-purpose mode on a dual-purpose
    // interface, so it is derived from the camera's advertised capabilities.
    let max = get_of(fd, unit, selector, UVC_GET_MAX, len)?;
    Ok(face_auth_payload(&def, &max).map(|payload| IntendedValue {
        is_device_default: payload == def,
        payload,
    }))
}

/// Apply a control's own default, with the checks discovery makes.
///
/// This is how a control recorded by `ir-setup` is re-applied. Nothing is
/// replayed from the file: the value is read out of the camera immediately
/// before it is written back.
///
/// Returns the bytes that went out alongside the write's outcome, because only
/// this function derives them and the caller needs them: `enable` records what
/// the guard APPLIED, which for IR Torch is the camera's own default rather
/// than anything the caller named.
#[cfg(test)]
fn apply_device_default(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    unit: u8,
    selector: u8,
) -> XuResult<(CaptureWrite, Vec<u8>)> {
    match apply_device_default_guarded(fd, id, unit, selector, &mut || Ok(())) {
        Ok(write) => Ok(write),
        Err(GuardedApplyError::Apply(error)) => Err(error),
        Err(GuardedApplyError::Guard(_)) => unreachable!("the unguarded path cannot refuse"),
    }
}

fn apply_device_default_guarded(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    unit: u8,
    selector: u8,
    before_forward_write: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(CaptureWrite, Vec<u8>), GuardedApplyError<XuError>> {
    if let Err(reason) = crate::xu_safety::check_identity_write_allowed(id, unit, selector) {
        irlume_common::dlog!(
            "[ir_emitter] refusing configured control unit{unit}/sel{selector}: {reason}"
        );
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    }
    let Some(kind) = emitter_kind_for_apply(id, unit, selector) else {
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    };
    let info = get_info(fd, unit, selector).map_err(GuardedApplyError::Apply)?;
    if !info_allows_set(info) || (kind.is_vendor_fallback() && !info_allows_get(info)) {
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    }
    let len = get_len(fd, unit, selector).map_err(GuardedApplyError::Apply)?;
    if let Some(expected_len) = kind.expected_vendor_len() {
        if len != expected_len {
            return Err(GuardedApplyError::Apply(XuError::Unsupported));
        }
    }
    let Ok(intended) =
        intended_value_for_kind(fd, unit, selector, len, kind).map_err(GuardedApplyError::Apply)?
    else {
        return Err(GuardedApplyError::Apply(XuError::Unsupported));
    };
    let wanted = intended.payload;
    let write =
        write_if_different_guarded(fd, unit, selector, len, &wanted, id, before_forward_write)
            .map_err(|error| match error {
                CaptureWriteError::Hardware(error) => GuardedApplyError::Apply(error),
                CaptureWriteError::Guard(why) => GuardedApplyError::Guard(why),
            })?;
    Ok((write, wanted))
}

/// Why discovery could not produce a control.
#[derive(Debug, Clone, PartialEq)]
pub enum DiscoveryError {
    /// The USB descriptors could not be read. Never a reason to start guessing.
    Descriptors(String),
    /// The camera has no Microsoft-XU, so irlume has no documented control to
    /// address on it.
    NoMicrosoftXu { seen: Vec<u8> },
    /// The Microsoft-XU is present but advertises no control whose documented
    /// capability and value contract irlume can safely use.
    NoUsableControl { unit: u8, tried: Vec<String> },
    /// A documented control was accepted, read back, and exactly restored, but
    /// the available frame evidence could not prove that it affected the IR
    /// stream. This is an observation gap, not an unsupported control.
    Inconclusive { unit: u8, tried: Vec<String> },
    /// The camera stopped answering. Discovery is abandoned immediately.
    Unresponsive {
        unit: u8,
        selector: u8,
        err: XuError,
    },
    /// The camera stopped delivering frames, so nothing can be concluded and
    /// nothing further may be sent.
    MeasurementFailed,
    /// Another irlume process is already working on this camera.
    CameraBusy,
    /// A control was changed and could not be put back.
    RestoreFailed {
        unit: u8,
        selector: u8,
        err: XuError,
    },
    /// An earlier run left a control changed and this one could not undo it.
    ///
    /// Discovery's first act is to read a control and treat the answer as the
    /// value to go back to. Run against a control still holding a previous run's
    /// exploratory value, it would record that as the original and the real one
    /// would be gone for good.
    UnresolvedChange,
    /// The undo record could not be written, so nothing was sent to the camera.
    JournalUnwritable(String),
    /// The caller's pre-write guard refused the next exploratory write, e.g.
    /// the privacy shutter engaged after setup began. Anything already changed
    /// was restored before this was returned.
    WriteRefused(String),
    /// The device or candidate extension-unit control is blocked by the `#159`
    /// hardware safety denylist, so nothing was sent to the camera.
    UnsafeTarget(crate::xu_safety::UnsafeXuTarget),
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Descriptors(e) => write!(f, "could not read the camera's USB descriptors: {e}"),
            // This names the escape hatch, so it also has to say what setting it
            // does. "set IRLUME_IR_EMITTER=unit:selector:bytes" reads like a
            // configuration key, and it prints when IR is dark, which is exactly
            // when someone is willing to try numbers. The bytes go to firmware.
            Self::NoMicrosoftXu { seen } => write!(
                f,
                "this camera has no Microsoft camera-control extension unit or allowlisted \
                 vendor IR LED extension unit (found units {seen:?}), so irlume has no documented \
                 way to drive its emitter. If the vendor documents a control for it, \
                 IRLUME_IR_EMITTER=unit:selector:bytes sends those bytes to the camera's \
                 firmware; irlume checks the camera publishes that control before writing, but \
                 the bytes themselves are yours. Do not try numbers to see what happens: that is \
                 what left one reporter's camera unable to enumerate at all (#159)"
            ),
            Self::NoUsableControl { unit, tried } => write!(
                f,
                "unit {unit} advertises no usable emitter control ({})",
                tried.join("; ")
            ),
            Self::Inconclusive { unit, tried } => write!(
                f,
                "IR emitter setup was inconclusive at unit {unit} ({}). This does not show that \
                 the control is unsupported or unusable. Put a nearby subject in the IR camera's \
                 view, keep the scene still, make sure the privacy shutter is open, and retry \
                 `sudo irlume ir-setup`",
                tried.join("; ")
            ),
            // Two different situations reach here, and calling a refusal
            // "stopped responding" would be untrue. Both still end the run:
            // only selectors the descriptor advertises are reached, so either
            // way the camera is contradicting what it published, and uvcvideo's
            // errnos cannot reliably separate a healthy refusal from a device in
            // trouble (it maps "wrong state" to EACCES and "invalid unit,
            // control or request, or a hardware error" to EIO).
            Self::Unresponsive {
                unit,
                selector,
                err: XuError::Unsupported,
            } => write!(
                f,
                "unit {unit} selector {selector} refused a request its own descriptor says it \
                 implements, so setup stopped rather than push a camera that is contradicting itself"
            ),
            Self::Unresponsive { unit, selector, err } => write!(
                f,
                "camera stopped responding at unit {unit} selector {selector} ({err}); \
                 stopped without sending anything further. Unplug and reconnect it before retrying"
            ),
            Self::MeasurementFailed => write!(
                f,
                "the camera stopped delivering frames during setup, so nothing further was sent. \
                 Check the camera is not in use by another program and try again"
            ),
            Self::RestoreFailed { unit, selector, err } => write!(
                f,
                "unit {unit} selector {selector} was changed and could not be restored ({err}); \
                 power the camera down fully before using it again"
            ),
            Self::CameraBusy => write!(
                f,
                "another irlume process is already working on this camera's emitter; \
                 nothing was sent to it. Wait for that to finish and try again"
            ),
            Self::UnresolvedChange => write!(
                f,
                "an earlier setup run left a control on this camera changed and it could not be \
                 put back, so this run stopped before reading anything: it would have recorded \
                 the changed value as the one to go back to. The original bytes are in {}. \
                 Unplug and reconnect the camera, or power it down fully, and try again",
                crate::emitter_journal::store_dir().display()
            ),
            Self::JournalUnwritable(why) => write!(
                f,
                "nothing was sent to the camera because the record of how to undo it could not \
                 be written ({why}). Setup writes that record first on purpose, so that a crash \
                 or a power loss part-way through still leaves something that can put the \
                 control back"
            ),
            Self::WriteRefused(why) => write!(
                f,
                "{why}; setup stopped without sending anything further, and anything it had \
                 already changed was put back"
            ),
            Self::UnsafeTarget(reason) => {
                write!(f, "setup refused before writing to the camera: {reason}")
            }
        }
    }
}

/// Which signal asked the current run to stop, or 0.
static ABORT_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// The whole signal handler. Storing to a lock-free atomic is one of the very
/// few things a handler may do; putting the camera back is not, so that happens
/// on the normal return path where syscalls, locks and allocation are allowed.
extern "C" fn note_abort_signal(signum: c_int) {
    ABORT_SIGNAL.store(signum, std::sync::atomic::Ordering::SeqCst);
}

/// Whether a fatal signal arrived during this discovery run.
///
/// Polled by the measurement closure, which is the only part of discovery that
/// blocks for any length of time. Returning `None` from it aborts the run
/// through the ordinary restore path.
pub fn abort_requested() -> bool {
    ABORT_SIGNAL.load(std::sync::atomic::Ordering::SeqCst) != 0
}

/// Turns a fatal signal arriving mid-discovery into an orderly abort, then lets
/// it kill the process as it was going to.
///
/// Without this, a `systemd` stop or a watchdog SIGTERM during `ir-setup`
/// terminates the daemon on the default disposition: no unwinding, so no `Drop`
/// runs, so the control stays changed. The undo record still covers that case,
/// but it covers it at the NEXT capture, which is minutes or a reboot away. This
/// closes it now for every signal that can actually be caught.
///
/// Installed without `SA_RESTART`, which HELPS but cannot be relied on. A
/// process-directed signal is delivered to an arbitrary thread that has it
/// unblocked, and only that thread's syscall is interrupted (signal(7)); the
/// daemon runs a watchdog, a listener and a connection thread besides the camera
/// worker, so the frame wait may never see `EINTR` at all. An earlier version of
/// this comment claimed the abort was therefore noticed in milliseconds, which
/// was not true for any delivery that landed on another thread.
///
/// What makes the abort effective is that [`abort_requested`] is polled between
/// frames and again immediately before each write to the camera, so the delay is
/// bounded by one frame timeout rather than by which thread the kernel chose.
///
/// `SIGKILL` and a power loss are exactly the cases a handler cannot reach. They
/// are the record's job.
pub struct AbortOnSignal {
    saved: Vec<(c_int, libc::sigaction)>,
}

impl AbortOnSignal {
    /// Catch the fatal signals for the caller's scope.
    ///
    /// Best-effort: a signal whose disposition cannot be changed is skipped
    /// rather than failing the run, because the record covers it and refusing to
    /// set up a camera over a `sigaction` failure helps nobody.
    pub fn install() -> Self {
        ABORT_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut saved = Vec::new();
        for signum in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: `action` is fully initialised below before use, and
            // `note_abort_signal` touches nothing but one lock-free atomic.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = note_abort_signal as *const () as usize;
                libc::sigemptyset(&mut action.sa_mask);
                action.sa_flags = 0; // no SA_RESTART: let the frame dequeue fail with EINTR
                let mut previous: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(signum, &action, &mut previous) == 0 {
                    saved.push((signum, previous));
                }
            }
        }
        Self { saved }
    }
}

impl Drop for AbortOnSignal {
    fn drop(&mut self) {
        for (signum, previous) in &self.saved {
            // SAFETY: `previous` is what sigaction handed back for this signal.
            unsafe {
                libc::sigaction(*signum, previous, std::ptr::null_mut());
            }
        }
        // The signal was caught to get the camera put back, not to ignore it.
        // The original disposition is restored above, so re-raising now does
        // whatever would have happened had this guard never existed.
        let pending = ABORT_SIGNAL.swap(0, std::sync::atomic::Ordering::SeqCst);
        if pending != 0 {
            // SAFETY: raising a signal at its restored disposition.
            unsafe {
                libc::raise(pending);
            }
        }
    }
}

/// Holds the undo data for an exploratory write for as long as the control is
/// not known to be back where it was found.
///
/// The record reaches disk before the first `SET_CUR` and is removed only after
/// the control has been read back holding the original again. In between, the
/// guard's `Drop` puts the control back on any path that leaves the function
/// early — a panic in the frame decoder, a `?` on an ioctl — which the explicit
/// restores in `try_documented_control` cannot cover because they are statements
/// that only run when control reaches them.
///
/// `Drop` is best-effort by nature: it cannot report a failure and it does not
/// run for `SIGKILL` or a power loss. The record is what covers those, and it is
/// deliberately left in place when the restore cannot be confirmed.
#[derive(Debug)]
struct ExploratoryWrite {
    fd: c_int,
    unit: u8,
    selector: u8,
    original: Vec<u8>,
    /// The value this run applies. Kept so `commit` can confirm the camera is
    /// actually holding it before the undo data is thrown away.
    attempted: Vec<u8>,
    /// The PATH `save` wrote the record to.
    ///
    /// The removal uses this rather than a path derived from the record's
    /// contents, so it cannot target a different file than the save did. The
    /// record itself was kept here for that purpose and is no longer needed:
    /// deriving the name looked equivalent to remembering it and is not.
    record_path: std::path::PathBuf,
    /// Set once the control is confirmed back at `original`, or once the applied
    /// value is durably recorded in the configuration. Until then the record
    /// stays on disk and `Drop` still tries.
    resolved: bool,
    /// Whether the exploratory value is KNOWN to be on the camera and the camera
    /// is still answering.
    ///
    /// `Drop` writes only when this is true. Without it, an explicit restore that
    /// failed was immediately retried by `Drop` on the way out: an ioctl error
    /// from this unit is how this crate decides a camera has stopped answering,
    /// and its own rule is that nothing further may be sent to it. Sending the
    /// same request again to hardware just classified as unresponsive is the
    /// #159 hazard, and it bypassed the attempt budget entirely, which only
    /// governs later recovery passes.
    ///
    /// Every ioctl that returns an error clears it, because an error leaves the
    /// state uncertain. The record stays open in that case, so the next capture
    /// resolves it through recovery, where each attempt is counted and durable.
    exploratory_value_is_live: bool,
}

impl ExploratoryWrite {
    /// Record the undo data durably. Call BEFORE the first `SET_CUR`.
    ///
    /// A failure here is a refusal to write to the camera at all. Discovery
    /// without a durable record of the original is the behaviour this exists to
    /// end, so "the journal could not be written" cannot degrade into "write
    /// anyway and hope".
    fn open(
        fd: c_int,
        id: &crate::uvc_descriptor::CameraIdentity,
        unit: u8,
        selector: u8,
        len: usize,
        original: &[u8],
        attempted: &[u8],
    ) -> Result<Self, String> {
        let descriptor_sha256 = crate::emitter_journal::fingerprint(id);
        let record = crate::emitter_journal::PendingWrite {
            schema_version: crate::emitter_journal::SCHEMA_VERSION,
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            descriptor_sha256: descriptor_sha256.clone(),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            unit,
            selector,
            len,
            original: crate::emitter_journal::to_hex(original),
            attempted: crate::emitter_journal::to_hex(attempted),
            restore_attempts: 0,
            // Deliberately NOT recorded any more. The per-camera `flock` is what
            // excludes a concurrent run, held across the whole of discovery, and
            // a capture beside it gets `Busy` before it reads anything.
            //
            // A pid was worse than redundant. `save` publishes by rename and
            // fsyncs afterwards, so a failure in those durability steps returns
            // an error while leaving the record visible — carrying the pid of a
            // daemon that lives for days. Every later recovery would then see
            // the owner still running and refuse, turning IR authentication off
            // until the machine was restarted, over a record whose camera was
            // never written to. Old records carrying the pair are still read and
            // still honoured.
            boot_id: None,
            pid: None,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
        };
        let record_path = crate::emitter_journal::save(&record)?;
        Ok(Self {
            fd,
            unit,
            selector,
            original: original.to_vec(),
            attempted: attempted.to_vec(),
            record_path,
            resolved: false,
            // Nothing has been written yet.
            exploratory_value_is_live: false,
        })
    }

    /// Put the exploratory value on the camera, arming the guard only if the
    /// camera accepted it.
    ///
    /// Disarmed BEFORE the ioctl, armed after. An error in between leaves the
    /// state uncertain, and the safe reading of uncertain is "do not send this
    /// camera anything else".
    fn apply_exploratory(&mut self, value: &[u8]) -> XuResult<()> {
        self.exploratory_value_is_live = false;
        set_cur(self.fd, self.unit, self.selector, value)?;
        self.exploratory_value_is_live = true;
        Ok(())
    }

    /// Drop the record without touching the camera.
    ///
    /// For the one case where the record turns out to describe a state irlume
    /// never got to act on: nothing has been written, so there is nothing to
    /// undo, and leaving the record behind would make the next run refuse this
    /// camera over a change that never happened.
    fn abandon_before_write(&mut self) -> Result<(), String> {
        debug_assert!(
            !self.exploratory_value_is_live,
            "abandoning after the exploratory write would strand the control"
        );
        crate::emitter_journal::clear(&self.record_path)?;
        self.resolved = true;
        Ok(())
    }

    /// Put the original back, once.
    ///
    /// Disarms first either way: if this succeeds there is nothing left for
    /// `Drop` to do, and if it fails `Drop` must not repeat it. The record stays
    /// open until `confirm_restored` proves the control holds the original.
    fn restore_once(&mut self) -> XuResult<()> {
        self.exploratory_value_is_live = false;
        set_cur(self.fd, self.unit, self.selector, &self.original)
    }

    /// Read the control back and drop the record only if it holds the original.
    ///
    /// The caller has already issued the restoring `SET_CUR`. That call
    /// returning success says the ioctl was accepted, not that the control now
    /// holds those bytes, and assuming the two are the same thing is what left
    /// the camera changed in the first place.
    fn verify_restored(&mut self) -> Result<(), String> {
        let now = get_cur(self.fd, self.unit, self.selector, self.original.len())
            .map_err(|e| format!("read the control back: {e}"))?;
        crate::emitter_journal::trace(&format!("read back {now:02x?}"));
        if now != self.original {
            return Err(format!(
                "the control reads {:02x?} after being restored to {:02x?}",
                now, self.original
            ));
        }
        Ok(())
    }

    fn confirm_restored(&mut self) -> Result<(), String> {
        self.verify_restored()?;
        crate::emitter_journal::clear(&self.record_path)?;
        self.resolved = true;
        Ok(())
    }

    /// The control is deliberately left at the applied value, and the
    /// configuration naming it is durable. Confirm it, then drop the record.
    ///
    /// Ordering matters: called only AFTER `save_conf`. A crash between a
    /// successful discovery and that write leaves the camera lit with nothing on
    /// disk saying which control did it, which is the same unrecorded change
    /// this module exists to prevent, so until the configuration lands the
    /// record stays open and the guard would put the control back.
    ///
    fn commit(&mut self) -> Result<(), String> {
        crate::emitter_journal::clear(&self.record_path)?;
        self.resolved = true;
        Ok(())
    }

    /// Confirm the camera is holding the value this run applied.
    ///
    /// Called BEFORE the configuration is written, not after. A `SET_CUR`
    /// returning success says the ioctl was accepted, not that the control holds
    /// those bytes, and this is the last chance to find out before anything
    /// durable is published about it. Ordering the other way round installed the
    /// configuration first, so a failed verification still left a file naming
    /// this control for every later capture to apply automatically — which is
    /// the write the verification exists to prevent.
    ///
    /// An ioctl error disarms the guard: the camera has just failed to answer,
    /// and this module's rule is that nothing further is sent to a camera in
    /// that state. A value mismatch does NOT disarm it, because there the camera
    /// is answering fine and the control genuinely needs putting back.
    fn read_applied(&mut self) -> XuResult<Vec<u8>> {
        let now = match get_cur(self.fd, self.unit, self.selector, self.attempted.len()) {
            Ok(now) => now,
            Err(e) => {
                self.exploratory_value_is_live = false;
                return Err(e);
            }
        };
        crate::emitter_journal::trace(&format!("read back applied {now:02x?}"));
        Ok(now)
    }

    fn confirm_applied(&mut self) -> Result<(), String> {
        let now = self
            .read_applied()
            .map_err(|e| format!("read the applied control back: {e}"))?;
        if now != self.attempted {
            return Err(format!(
                "the control reads {now:02x?} after being set to {:02x?}",
                self.attempted
            ));
        }
        Ok(())
    }
}

impl Drop for ExploratoryWrite {
    fn drop(&mut self) {
        // `exploratory_value_is_live` is the whole difference between putting
        // back a change this run is known to have made and poking a camera that
        // has already failed to answer. Only the first is worth a write.
        if self.resolved || !self.exploratory_value_is_live {
            return;
        }
        self.exploratory_value_is_live = false;
        // Best effort, and deliberately quiet about its own failure: the record
        // is still on disk, so a failure here is recovered at the next capture
        // rather than lost — and there, unlike here, every attempt is counted
        // and made durable before it is made. What must not happen is leaving
        // the control changed AND clearing the record, so the clear only runs
        // behind a confirmed read-back.
        if set_cur(self.fd, self.unit, self.selector, &self.original).is_ok() {
            let _ = self.confirm_restored();
        }
    }
}

/// Put back anything an interrupted run left changed on this camera.
///
/// Runs before discovery and before any capture applies a control, because both
/// of those would otherwise build on a control that is not where its owner left
/// it — discovery worst of all, since its first act is to read the current value
/// and call it the original.
///
/// Returns what happened, for the caller to log. Every decision it makes is in
/// [`crate::emitter_journal::record_applies`] and
/// [`crate::emitter_journal::restore_decision`], which are pure and tested; this
/// function is the ioctls and the bookkeeping around them.
pub(crate) fn recover_pending_write(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
) -> RecoveryOutcome {
    // The lock covers the WHOLE pass, from the read to the removal. Without it
    // the record read at the start was removed at the end without being looked
    // at again, so a second process that resolved it and saved a new one in
    // between had its live record deleted.
    match crate::emitter_journal::lock_camera(lock_device_fd(fd), id) {
        Ok(Some(lock)) => {
            let outcome = recover_pending_write_locked(fd, id);
            drop(lock);
            outcome
        }
        Ok(None) => RecoveryOutcome::Busy,
        Err(why) => RecoveryOutcome::Unchecked(format!("lock the camera: {why}")),
    }
}

/// The recovery pass proper. The caller holds this camera's lock.
/// Whether a counted attempt may be followed by a firmware write.
///
/// Separated from the write that produces it so the decision can be exercised.
/// Nothing here can make a directory `fsync` fail, so a test going through
/// `save_at` cannot reach the middle arm and a mutant deleting it survives; the
/// outcome is a value, and the decision made about that value is testable even
/// when the condition producing it is not reachable.
fn counted_attempt_authorizes_write(
    saved: Result<(std::path::PathBuf, irlume_common::AtomicWrite), String>,
) -> Result<(), String> {
    match saved {
        Ok((_, irlume_common::AtomicWrite::Durable)) => Ok(()),
        // The attempt limit exists to bound firmware writes ACROSS CRASHES, so a
        // count a power loss can revert bounds nothing: the old record comes
        // back with the lower number and the same restore runs again, past the
        // limit. The increment IS visible, so refusing may cost an attempt with
        // no write ever made — at most MAX_RESTORE_ATTEMPTS refusals, against
        // unbounded writes to somebody's camera.
        Ok((_, irlume_common::AtomicWrite::VisibleNotDurable(e))) => Err(format!(
            "count the attempt: the updated record is visible but not durable ({e}); \
             refusing the write"
        )),
        // Nothing became visible, so nothing was spent and nothing may be
        // written: an uncounted write is the loop the counter exists to stop.
        Err(why) => Err(format!("count the attempt: {why}")),
    }
}

fn recover_pending_write_locked(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
) -> RecoveryOutcome {
    use crate::emitter_journal as journal;

    if let Err(reason) = crate::xu_safety::check_dfu_device(id.vid, id.pid) {
        return RecoveryOutcome::Unresolved(reason.to_string());
    }

    let (record_path, record) = match journal::load(id) {
        Ok(journal::Situation::Nothing) => return RecoveryOutcome::NothingPending,
        Ok(journal::Situation::Mine { path, record }) => (path, *record),
        // A record about a camera of the same model at a different port, or one
        // written before records carried a port at all. Its bytes were read from
        // a control this run cannot confirm is the same one, so writing them
        // here would be guessing, and clearing it afterwards would destroy the
        // only description of a change still outstanding somewhere else.
        //
        // Loud rather than silent, and it stops this camera's emitter, because
        // the alternative reading is that this IS the camera and it is still
        // holding an exploratory value.
        Ok(journal::Situation::SameModelElsewhere(record)) => {
            return RecoveryOutcome::Unconfirmed {
                unit: record.unit,
                selector: record.selector,
                original: record.original.clone(),
                recorded_at: if record.usb_devpath.is_empty() {
                    "a build that did not record which port it was on".into()
                } else {
                    record.usb_devpath.clone()
                },
            }
        }
        // A store that cannot be read may be hiding a change to THIS camera, so
        // it is unresolved rather than "nothing pending" — UNLESS the store
        // simply could not be examined (permission, IO), which must refuse
        // with the honest "could not check" wording instead of asserting a
        // recorded change that may not exist. Same refusal either way
        // (#210 contract; the unprivileged read side of it surfaced during
        // the #542 fleet validation).
        Err(why) => {
            return if why.starts_with(journal::STORE_UNEXAMINABLE) {
                RecoveryOutcome::Unchecked(why)
            } else {
                RecoveryOutcome::Unresolved(why)
            }
        }
    };
    if let Err(mismatch) = journal::record_applies(&record, id) {
        use journal::Mismatch;
        return match mismatch {
            // Not about this camera. Everything else is.
            Mismatch::DifferentCamera => RecoveryOutcome::ForAnotherCamera,
            Mismatch::OwnerStillRunning { pid } => RecoveryOutcome::OwnerStillRunning { pid },
            Mismatch::OutOfAttempts { attempts } => {
                if let Err(reason) =
                    crate::xu_safety::check_identity_write_allowed(id, record.unit, record.selector)
                {
                    return RecoveryOutcome::Unresolved(reason.to_string());
                }
                return spent_record_recovery(fd, &record, &record_path, attempts);
            }
            Mismatch::UnsupportedSchema { found, supported } => RecoveryOutcome::Unresolved(
                format!("the record is schema {found} and this build implements {supported}"),
            ),
            Mismatch::Malformed(why) => RecoveryOutcome::Unresolved(format!("malformed: {why}")),
            Mismatch::ControlNotPublished => {
                if let Err(reason) =
                    crate::xu_safety::check_identity_write_allowed(id, record.unit, record.selector)
                {
                    return RecoveryOutcome::Unresolved(reason.to_string());
                }
                RecoveryOutcome::Unresolved(
                    "the record names a control this camera does not publish".into(),
                )
            }
        };
    }
    if let Err(reason) =
        crate::xu_safety::check_identity_write_allowed(id, record.unit, record.selector)
    {
        return RecoveryOutcome::Unresolved(reason.to_string());
    }

    // Read the control before deciding anything. A restore that is not needed is
    // still a write to firmware.
    let now = match control_now(fd, &record) {
        Ok(now) => now,
        Err(why) => return RecoveryOutcome::Unresolved(why),
    };

    match journal::restore_decision(&record, &now) {
        journal::Restore::AlreadyRestored => match journal::clear(&record_path) {
            Ok(()) => RecoveryOutcome::AlreadyRestored,
            // The control holds its original. Only the store is unhappy, and the
            // store does not decide what the camera holds.
            Err(why) => RecoveryOutcome::RestoredRecordKept(why),
        },
        journal::Restore::Refuse(why) => RecoveryOutcome::Unresolved(why),
        journal::Restore::Write(original) => {
            // Count the attempt BEFORE the write and make it durable. Counting
            // after would leave a kill during the restore uncounted, and a
            // control that never reads back as restored would then be written to
            // at every capture forever.
            let mut spent = record.clone();
            spent.restore_attempts += 1;
            // Drop the owner rather than claiming it. The recorded owner is
            // already known dead, and writing THIS process in would be worse:
            // recovery usually runs inside the long-lived daemon, so a refusal
            // would leave a record owned by a process that stays alive for days
            // and every later pass would skip it as somebody else's business.
            // The attempt counter is what limits repeats.
            spent.boot_id = None;
            spent.pid = None;
            // To the path the record was FOUND at, not the one its contents
            // derive: a scanned record need not be filed under its own name, and
            // deriving here wrote the incremented record to a second file.
            if let Err(why) =
                counted_attempt_authorizes_write(journal::save_at(&record_path, &spent))
            {
                return RecoveryOutcome::Unresolved(why);
            }

            // Read the control AGAIN, immediately before writing it.
            //
            // The authorisation above was made before `journal::save`, which is
            // a whole durable transaction: create, write, fsync, rename, fsync
            // the directory, fsync its ancestors. A check made on one side of
            // that and acted on from the other is a check-then-act with a
            // filesystem's worth of time in the middle, and the camera lock
            // excludes other irlume processes, not a vendor tool or another UVC
            // client. Without this, the refusal to undo somebody else's change
            // only covered changes made before the first GET_CUR.
            //
            // A syscall-sized window remains and cannot be closed here: UVC
            // offers no compare-and-set. What is claimed is narrowed to match.
            // A pass that decides NOT to write must not spend an attempt. The
            // counter means "times the original was written back", and three
            // refusals that touched nothing would otherwise exhaust the budget
            // and leave the emitter off for good over writes that never
            // happened. The count is put back before returning.
            //
            // Rolling back can itself fail, and then the count stays high. That
            // direction is the safe one: too few retries leaves a reported,
            // recoverable record, while too many is what the budget exists to
            // prevent.
            let give_back = |outcome: RecoveryOutcome| -> RecoveryOutcome {
                match journal::save_at(&record_path, &record) {
                    Ok(_) => outcome,
                    Err(why) => RecoveryOutcome::Unresolved(format!(
                        "{}; and the unused attempt could not be given back ({why})",
                        match &outcome {
                            RecoveryOutcome::Unresolved(w) => w.clone(),
                            other => format!("{other:?}"),
                        }
                    )),
                }
            };
            let attempted = match journal::from_hex(&record.attempted) {
                Ok(bytes) => bytes,
                Err(why) => {
                    return give_back(RecoveryOutcome::Unresolved(format!("attempted: {why}")))
                }
            };
            match get_cur(fd, record.unit, record.selector, original.len()) {
                Ok(now) if now == attempted => {}
                Ok(now) => {
                    return give_back(RecoveryOutcome::Unresolved(format!(
                        "the control changed while the attempt was being recorded: it holds \
                         {now:02x?}, not this run's value {attempted:02x?}; nothing was written"
                    )))
                }
                Err(e) => {
                    return give_back(RecoveryOutcome::Unresolved(format!(
                        "recheck the control before restoring it: {e}"
                    )))
                }
            }

            if let Err(e) = set_cur(fd, record.unit, record.selector, &original) {
                return RecoveryOutcome::Unresolved(format!("restore: {e}"));
            }
            match get_cur(fd, record.unit, record.selector, original.len()) {
                Ok(back) if back == original => match journal::clear(&record_path) {
                    Ok(()) => RecoveryOutcome::Restored {
                        unit: record.unit,
                        selector: record.selector,
                    },
                    Err(why) => RecoveryOutcome::RestoredRecordKept(why),
                },
                Ok(back) => RecoveryOutcome::Unresolved(format!(
                    "the control reads {back:02x?} after being restored to {original:02x?}"
                )),
                Err(e) => RecoveryOutcome::Unresolved(format!("read the control back: {e}")),
            }
        }
    }
}

/// What the record's control reports right now: `GET_LEN`, `GET_INFO`,
/// `GET_CUR`, reads only, or the reason one of them could not be taken.
///
/// Sequenced, not gathered into a tuple. A tuple evaluates every operand
/// before the match runs, so an earlier version issued `GET_CUR` sized by the
/// RECORD while `GET_LEN` was being fetched in the same expression: a record
/// saying 64 against a camera reporting 3 sent a 64-byte control request to
/// firmware, and only then was the mismatch noticed. The camera's own answer
/// has to come first and gate the rest.
fn control_now(
    fd: c_int,
    record: &crate::emitter_journal::PendingWrite,
) -> Result<crate::emitter_journal::ControlNow, String> {
    use crate::emitter_journal as journal;
    let len = get_len(fd, record.unit, record.selector)
        .map_err(|e| format!("query the control length: {e}"))?;
    if len != record.len {
        return Err(format!(
            "the control is {len} bytes and the record was written when it was {}, \
             so the recorded bytes are not this control's value",
            record.len
        ));
    }
    let info = get_info(fd, record.unit, record.selector)
        .map_err(|e| format!("query the control: {e}"))?;
    // Sized by what the camera just reported, which the check above has proved
    // equal to the record's.
    let current = get_cur(fd, record.unit, record.selector, len)
        .map_err(|e| format!("read the control: {e}"))?;
    Ok(journal::ControlNow {
        len,
        writable: info_allows_set(info),
        current,
    })
}

/// A record out of restore attempts authorises no further write, but a read
/// is not a write (#429). The recommended recovery for a stuck control is a
/// full power-off (measured on the modules to hand: a replugged camera reads
/// back at its `GET_DEF`; see the pt190 note in `stream_record.rs`), and
/// before this pass a control that CAME BACK at its recorded original after
/// one stayed blocked forever, because the out-of-attempts refusal ran ahead
/// of every read. So the spent arm runs the same read-only half as an
/// ordinary pass and acts on exactly one answer: `AlreadyRestored` retires
/// the record. `Write` authorises nothing here, the budget being the whole
/// point, and every other answer keeps the standing refusal plus the advice.
fn spent_record_recovery(
    fd: c_int,
    record: &crate::emitter_journal::PendingWrite,
    record_path: &std::path::Path,
    attempts: u32,
) -> RecoveryOutcome {
    use crate::emitter_journal as journal;
    let advice = |state: &str| -> RecoveryOutcome {
        RecoveryOutcome::Unresolved(format!(
            "{attempts} attempts to put it back did not take, so no more will be made \
             ({state}). Shut the machine down fully and boot again; a reboot does not \
             cut the camera's power, and a full power-off is what clears a stuck \
             control on the hardware measured so far (an external camera can be \
             unplugged instead). If the control comes back at its recorded original, \
             this record retires on its own at the next authentication"
        ))
    };
    let now = match control_now(fd, record) {
        Ok(now) => now,
        Err(why) => return advice(&why),
    };
    match journal::restore_decision(record, &now) {
        journal::Restore::AlreadyRestored => match journal::clear(record_path) {
            Ok(()) => RecoveryOutcome::AlreadyRestored,
            // The control holds its original. Only the store is unhappy, and
            // the store does not decide what the camera holds.
            Err(why) => RecoveryOutcome::RestoredRecordKept(why),
        },
        journal::Restore::Refuse(why) => advice(&why),
        journal::Restore::Write(_) => advice("the control still holds the interrupted value"),
    }
}

/// Log a recovery outcome once per camera per process.
///
/// `enable` runs at every stream open (the per-frame re-apply is gone; see
/// the removal notes in `lib.rs`), so an outcome that repeats — a record that
/// cannot be acted on stays on disk and is re-read every time — would
/// otherwise put the same line into the journal at every authentication.
/// Keyed by the camera and the kind of outcome, so a later change of outcome
/// on the same camera still prints.
fn report_recovery(id: &crate::uvc_descriptor::CameraIdentity, outcome: RecoveryOutcome) {
    let Some(line) = outcome.message() else {
        return;
    };
    static REPORTED: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
        std::sync::Mutex::new(None);
    let key = format!(
        "{}:{}",
        crate::emitter_journal::fingerprint(id),
        outcome.kind()
    );
    // A poisoned lock means another thread panicked while holding it. Recovering
    // the set is right here: the worst case of a wrong answer is a duplicated or
    // a dropped log line, and taking the panic instead would turn a logging
    // detail into a failed capture.
    let mut guard = REPORTED.lock().unwrap_or_else(|e| e.into_inner());
    if guard.get_or_insert_with(Default::default).insert(key) {
        eprintln!("{line}");
    }
}

/// What a recovery pass did.
///
/// The variants are split by what the CALLER must do next, not by what went
/// wrong. Three call sites ask this type two questions — may I write to this
/// camera, and may discovery start — and both answers live here rather than
/// being re-derived from a reason string at each site.
///
/// "Could not read" used to be one variant covering the store, the control, and
/// the removal of a record after a confirmed restore. Those call for opposite
/// actions: a control that will not answer means stop, while a record that will
/// not delete after the control is provably back means the camera is fine and
/// the store is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecoveryOutcome {
    NothingPending,
    /// The journal STATE COULD NOT BE EXAMINED (the per-camera lock was
    /// unavailable, e.g. an unprivileged process cannot create it under
    /// /run/lock). Not the same fact as [`Self::Unresolved`]: nothing was
    /// observed about any record, so the message must not claim one exists.
    /// The write refusal is identical, because a process that cannot check
    /// cannot know the camera is safe to write to (#210).
    Unchecked(String),
    /// A record exists for a DIFFERENT camera. Ordinary on a machine with two of
    /// them, and none of this camera's business: it must not stop the emitter
    /// here, which is the whole reason this is not folded in with the refusals.
    ForAnotherCamera,
    /// The control already held the original and the record was dropped.
    AlreadyRestored,
    Restored {
        unit: u8,
        selector: u8,
    },
    /// The control is confirmed back at its original, but the record could not be
    /// removed. The camera is in the right state, so capture may proceed; the
    /// store is not, so discovery may not, because it could not record its own
    /// next write either.
    RestoredRecordKept(String),
    /// A run that opened a record on this camera is still going. Silent, and it
    /// stops both a capture write and a second discovery: the control is
    /// SUPPOSED to be changed right now.
    OwnerStillRunning {
        pid: u32,
    },
    /// Another irlume process holds this camera's lock. Kernel-enforced, unlike
    /// the pid in a record, and non-blocking so a capture never waits behind a
    /// setup run. Silent and treated exactly like `OwnerStillRunning`: somebody
    /// else is already looking after this camera.
    Busy,
    /// An outstanding change on THIS camera that could not be resolved. Nothing
    /// further may be written to it by any path.
    Unresolved(String),
    /// A record for a camera of the SAME MODEL that this run cannot confirm is
    /// the camera in front of it: a different port, or a record from a build
    /// that did not store one.
    ///
    /// Two units of one model publish byte-identical descriptors, so the model
    /// digest alone cannot tell them apart. Acting on the record would write one
    /// camera's bytes into another and then delete the record on a successful
    /// read-back, leaving the camera that was actually changed with no undo data
    /// at all. Reported, never acted on, and it stops writes here because the
    /// other reading is that this IS that camera, still holding an exploratory
    /// value.
    Unconfirmed {
        unit: u8,
        selector: u8,
        original: String,
        recorded_at: String,
    },
}

impl RecoveryOutcome {
    /// One line for the log, or nothing when there was nothing to do.
    ///
    /// A different camera and a live setup run are silent: both are ordinary and
    /// both would otherwise print at every capture. Everything else is loud. A
    /// pending firmware change that cannot be undone is the operator's problem,
    /// not a debug detail, and each of those messages now also says that the
    /// emitter is off as a result, because a user whose face login stopped
    /// working is owed the reason in the same line.
    pub(crate) fn message(&self) -> Option<String> {
        let store = crate::emitter_journal::store_dir();
        match self {
            Self::NothingPending | Self::ForAnotherCamera => None,
            Self::OwnerStillRunning { .. } | Self::Busy => None,
            Self::AlreadyRestored => Some(
                "irlume: an interrupted emitter setup was already undone; \
                 dropped its undo record"
                    .into(),
            ),
            Self::Restored { unit, selector } => Some(format!(
                "irlume: an interrupted emitter setup had left unit {unit} selector {selector} \
                 changed; put it back to the value the camera reported before that run"
            )),
            Self::RestoredRecordKept(why) => Some(format!(
                "irlume: an emitter control was put back and confirmed, but its undo record in \
                 {} could not be removed ({why}). The camera is in the right state; \
                 `irlume ir-setup` will refuse until the record can be written",
                store.display()
            )),
            Self::Unchecked(why) => Some(format!(
                "irlume: could not check whether an interrupted emitter setup left this \
                 camera changed ({why}). irlume will not write to this camera's emitter \
                 from this process until the lock error is resolved and the journal can \
                 be checked, so IR face authentication will not light here."
            )),
            Self::Unresolved(why) => Some(format!(
                "irlume: an emitter control on this camera was left changed by an interrupted \
                 setup and has not been put back ({why}). irlume will not write to this \
                 camera's emitter until it is resolved, so IR face authentication will not \
                 light. The recorded original is in {}",
                store.display()
            )),
            Self::Unconfirmed {
                unit,
                selector,
                original,
                recorded_at,
            } => Some(format!(
                "irlume: a camera of this model was left with unit {unit} selector {selector} \
                 changed by an interrupted setup, recorded at {recorded_at}, and this camera is \
                 not at that address. Two units of one model are indistinguishable from their \
                 USB descriptors, so irlume will not write those bytes into this one and will \
                 not write to its emitter at all until the record is resolved: IR face \
                 authentication will not light. Reconnect the camera to the port it was set up \
                 on and it will be put back automatically. The original value is {original}, \
                 recorded in {}",
                store.display()
            )),
        }
    }

    /// A stable tag for the kind of outcome, for de-duplicating log lines.
    fn kind(&self) -> &'static str {
        match self {
            Self::NothingPending => "nothing",
            Self::ForAnotherCamera => "another-camera",
            Self::AlreadyRestored => "already-restored",
            Self::Restored { .. } => "restored",
            Self::RestoredRecordKept(_) => "restored-record-kept",
            Self::OwnerStillRunning { .. } => "owner-running",
            Self::Busy => "busy",
            Self::Unchecked(_) => "unchecked",
            Self::Unresolved(_) => "unresolved",
            Self::Unconfirmed { .. } => "unconfirmed",
        }
    }

    /// Whether a capture may go on to apply an emitter control to this camera.
    ///
    /// Reporting that a camera must not be written to and then writing to it is
    /// worse than never having checked. `enable` used to do exactly that: it
    /// logged "nothing further will be written to it" and then applied the
    /// configured control to that same unit and selector on the next line, at
    /// every stream open (and, before #168, every eighth frame of a burst).
    ///
    /// Refusing costs the IR emitter, so face authentication does not light and
    /// the user falls back to a password until a human resolves it. That is the
    /// cheaper side of the trade: #159 is a camera that never enumerated again
    /// after unverified extension-unit writes, and a control that has already
    /// failed to read back what was written to it is the clearest sign available
    /// that this camera is in that territory.
    ///
    /// A record for ANOTHER camera permits the write. It has nothing to say about
    /// this one, and treating it as a refusal would put a machine with a detached
    /// second camera into password-only login for no reason.
    pub(crate) fn permits_capture_write(&self) -> bool {
        match self {
            Self::NothingPending
            | Self::ForAnotherCamera
            | Self::AlreadyRestored
            | Self::Restored { .. }
            // The control is confirmed back at its original. Only the store is
            // unhappy, and the store does not decide what the camera holds.
            | Self::RestoredRecordKept(_) => true,
            Self::OwnerStillRunning { .. }
            | Self::Busy
            | Self::Unchecked(_)
            | Self::Unresolved(_)
            | Self::Unconfirmed { .. } => false,
        }
    }

    /// Whether discovery may start.
    ///
    /// Stricter than [`Self::permits_capture_write`] in one place: a record that
    /// could not be removed also stops discovery, because discovery's first act
    /// is to write a record of its own, and a store that cannot be written to
    /// cannot hold one.
    ///
    /// Discovery's second act is to read the control and call the answer the
    /// original, so running it against a control still holding a previous run's
    /// exploratory value would record the wrong bytes as the thing to go back to
    /// and destroy the real ones.
    pub(crate) fn blocks_discovery(&self) -> bool {
        match self {
            Self::NothingPending
            | Self::ForAnotherCamera
            | Self::AlreadyRestored
            | Self::Restored { .. } => false,
            Self::RestoredRecordKept(_)
            | Self::OwnerStillRunning { .. }
            | Self::Busy
            | Self::Unchecked(_)
            | Self::Unresolved(_)
            | Self::Unconfirmed { .. } => true,
        }
    }
}

/// Find and apply the camera's IR emitter control, using only what the hardware
/// itself documents.
///
/// This replaces a search that wrote guessed payloads to units 0..=31 and
/// selectors 0..=15 until the picture got brighter. That search destroyed a
/// reporter's camera (#159). The replacement never guesses:
///
/// 1. The USB descriptor says which extension units exist and what each one is.
///    Microsoft's documented camera-control extension unit always runs first;
///    only when it is absent or yields no working control does discovery check
///    two explicitly allowlisted, isolated vendor IR LED controls (SunplusIT
///    `{52182091-...}` selector `0x02` and Realtek ISP Extended
///    `{26B8105A-...}` selector `0x0E`). Unknown vendor units are never
///    addressed at all.
/// 2. `bmControls` says which selectors that unit implements. Only advertised
///    selectors on uniquely identified units (unique `bUnitID` and unique GUID)
///    are touched.
/// 3. `GET_INFO` says whether the control accepts a write right now.
/// 4. **No guessed payloads.** Microsoft XU and Realtek Mirametrix IR LED
///    payloads are built strictly from the camera's own `GET_DEF`/`GET_MAX`
///    replies; SunplusIT IR LED selector `0x02` uses its vendor-documented
///    auto-ON toggle byte (`0x65`) after verifying `GET_LEN == 1`.
/// 5. Any sign that the camera has stopped answering aborts everything
///    immediately. Nothing is retried and no other control is tried afterwards.
///
/// Preference order is IR Torch first (its whole purpose is the lamp), then Face
/// Authentication (which drives the illuminator as a side effect of putting a
/// streaming interface into face-auth mode).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn discover<F: FnMut() -> Option<f32>, G: FnMut() -> Result<(), String>>(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    measure: &mut F,
    // Consulted immediately before each FORWARD write (never before a
    // restore); an `Err` refuses the write and ends the run with its reason.
    // The caller supplies the privacy-shutter re-check through this, so the
    // check-to-write window is one syscall, not the whole discovery pipeline.
    before_forward_write: &mut G,
) -> std::result::Result<DiscoveryOutcome, DiscoveryError> {
    let mut measure_with_evidence = || measure().map(SetupMeasurement::optical);
    discover_with_measurements(fd, id, &mut measure_with_evidence, before_forward_write)
}

pub(crate) fn discover_with_measurements<
    F: FnMut() -> Option<SetupMeasurement>,
    G: FnMut() -> Result<(), String>,
>(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    measure: &mut F,
    before_forward_write: &mut G,
) -> std::result::Result<DiscoveryOutcome, DiscoveryError> {
    discover_with_measurements_and_abort(
        fd,
        id,
        measure,
        before_forward_write,
        &mut abort_requested,
    )
}

pub(crate) fn discover_with_measurements_and_abort<
    F: FnMut() -> Option<SetupMeasurement>,
    G: FnMut() -> Result<(), String>,
    A: FnMut() -> bool,
>(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    measure: &mut F,
    before_forward_write: &mut G,
    should_abort: &mut A,
) -> std::result::Result<DiscoveryOutcome, DiscoveryError> {
    crate::xu_safety::check_dfu_device(id.vid, id.pid).map_err(DiscoveryError::UnsafeTarget)?;

    let ms = id.microsoft_xu();
    let units = id.extension_units();
    let mut vendor_candidates: Vec<(u8, u8, DocumentedEmitterKind)> = Vec::new();
    let mut vendor_unsafe_target: Option<crate::xu_safety::UnsafeXuTarget> = None;
    for (guid, selector, kind) in [
        (
            crate::uvc_descriptor::SUNPLUS_IR_LED_XU,
            crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
            DocumentedEmitterKind::SunplusIrLed,
        ),
        (
            crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
            crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR,
            DocumentedEmitterKind::RealtekMirametrixIrLed,
        ),
    ] {
        let matching_guid: Vec<&crate::uvc_descriptor::ExtensionUnit> =
            units.iter().filter(|u| u.guid == guid).collect();
        // Two distinct bUnitIDs sharing the same vendor GUID are ambiguous and
        // fail closed instead of guessing which extension unit answers.
        if matching_guid.len() != 1 {
            continue;
        }
        let unit = matching_guid[0];
        if !unit.advertises(selector) {
            continue;
        }
        // Record any #159 safety refusal (such as duplicate bUnitID shadowing
        // a denylisted vendor unit) without preempting a valid MS-XU control.
        match crate::xu_safety::check_identity_write_allowed(id, unit.unit_id, selector) {
            Ok(()) => {
                if documented_emitter_kind(id, unit.unit_id, selector) == Some(kind)
                    && !vendor_candidates
                        .iter()
                        .any(|&(u, s, _)| u == unit.unit_id && s == selector)
                {
                    vendor_candidates.push((unit.unit_id, selector, kind));
                }
            }
            Err(reason) => {
                if vendor_unsafe_target.is_none() {
                    vendor_unsafe_target = Some(reason);
                }
            }
        }
    }

    if ms.is_none() && vendor_candidates.is_empty() {
        if let Some(reason) = vendor_unsafe_target {
            return Err(DiscoveryError::UnsafeTarget(reason));
        }
        return Err(DiscoveryError::NoMicrosoftXu {
            seen: units.iter().map(|u| u.unit_id).collect(),
        });
    }

    // ONE lock for the whole run: the recovery pass, every exploratory write,
    // and the record that describes them. Taking it separately for recovery and
    // then again for the writes would leave a gap in which another process could
    // resolve this camera and start its own setup, and the record this run then
    // wrote would be filed over the top of that one.
    let lock = match crate::emitter_journal::lock_camera(lock_device_fd(fd), id) {
        Ok(Some(lock)) => lock,
        Ok(None) => return Err(DiscoveryError::CameraBusy),
        Err(why) => return Err(DiscoveryError::JournalUnwritable(why)),
    };
    // Also acquire the per-camera stream lock so discovery cannot race with a
    // live stream's `UvcMode` teardown restore after `SafeStream` releases the
    // V4L2 queue.
    let stream_lock = match crate::stream_record::acquire(id) {
        Ok(stream_lock) => Some(stream_lock),
        Err(crate::stream_record::AcquireError::Busy) => {
            return Err(DiscoveryError::CameraBusy);
        }
        Err(crate::stream_record::AcquireError::Protected(why))
        | Err(crate::stream_record::AcquireError::Unavailable(why)) => {
            return Err(DiscoveryError::JournalUnwritable(why));
        }
    };

    // Before the first GET_CUR, not after. Discovery reads the control and calls
    // the answer the original; against a control still holding an earlier run's
    // exploratory value that reading is wrong, and recording it would overwrite
    // the only copy of the real one.
    let recovery = recover_pending_write_locked(fd, id);
    if let Some(line) = recovery.message() {
        eprintln!("{line}");
    }
    if recovery.blocks_discovery() {
        return Err(DiscoveryError::UnresolvedChange);
    }

    let mut tried = Vec::new();
    let mut saw_inconclusive = false;

    // Standard Microsoft MS_CAMERA_CONTROL_XU always runs FIRST.
    if let Some(ms_unit) = ms.as_ref() {
        for (selector, kind) in [
            (
                crate::uvc_descriptor::MSXU_IR_TORCH,
                DocumentedEmitterKind::MsIrTorch,
            ),
            (
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                DocumentedEmitterKind::MsFaceAuth,
            ),
        ] {
            if !ms_unit.advertises(selector) {
                tried.push(format!("selector {selector:#04x} not advertised"));
                continue;
            }
            crate::xu_safety::check_identity_write_allowed(id, ms_unit.unit_id, selector)
                .map_err(DiscoveryError::UnsafeTarget)?;
            match try_documented_control_with_abort(
                fd,
                id,
                ms_unit.unit_id,
                selector,
                kind,
                measure,
                before_forward_write,
                should_abort,
            ) {
                // The lock travels with the open record: the camera stays held until
                // the configuration naming the applied control is durable, so nothing
                // else can file a record over this one in between.
                Ok(Attempt::Lit(control, pending)) => {
                    return Ok(DiscoveryOutcome::Applied(Discovered {
                        control,
                        kind,
                        pending,
                        _lock: lock,
                        _stream_lock: stream_lock,
                    }))
                }
                Ok(Attempt::ActiveByDeviceDefault(control)) => {
                    return Ok(DiscoveryOutcome::ActiveByDeviceDefault(control))
                }
                Ok(Attempt::AlreadyApplied) => tried.push(format!(
                    "selector {selector:#04x} is already set to the value setup would apply"
                )),
                Ok(Attempt::Inconclusive(why)) => {
                    saw_inconclusive = true;
                    tried.push(format!("selector {selector:#04x}: {why}"));
                }
                Ok(Attempt::NotUsable(why)) => {
                    tried.push(format!("selector {selector:#04x}: {why}"))
                }
                Err(TryFailure::Measurement) => return Err(DiscoveryError::MeasurementFailed),
                Err(TryFailure::Restore(err)) => {
                    return Err(DiscoveryError::RestoreFailed {
                        unit: ms_unit.unit_id,
                        selector,
                        err,
                    })
                }
                Err(TryFailure::Journal(why)) => {
                    return Err(DiscoveryError::JournalUnwritable(why))
                }
                Err(TryFailure::Guard(why)) => return Err(DiscoveryError::WriteRefused(why)),
                Err(TryFailure::UnsafeTarget(reason)) => {
                    return Err(DiscoveryError::UnsafeTarget(reason))
                }
                // Any error at all stops everything. Only selectors the descriptor
                // advertises are reached, so a failure here is the camera
                // contradicting its own descriptor, and the errno cannot be relied
                // on to say how badly: uvcvideo maps "wrong state" to EACCES and
                // "invalid unit/control/request, or a hardware error" to EIO, so a
                // healthy refusal and a device in trouble are not cleanly separable
                // from userspace. Continuing past one is what the old search did.
                Err(TryFailure::Query(err)) => {
                    return Err(DiscoveryError::Unresponsive {
                        unit: ms_unit.unit_id,
                        selector,
                        err,
                    })
                }
            }
        }
    }

    // Only when MS_CAMERA_CONTROL_XU is absent or produced no working control,
    // check the two explicitly allowlisted, isolated vendor IR LED controls.
    if vendor_candidates.is_empty() {
        if let Some(reason) = vendor_unsafe_target {
            return Err(DiscoveryError::UnsafeTarget(reason));
        }
    }
    for (unit_id, selector, kind) in &vendor_candidates {
        crate::xu_safety::check_identity_write_allowed(id, *unit_id, *selector)
            .map_err(DiscoveryError::UnsafeTarget)?;
        match try_documented_control_with_abort(
            fd,
            id,
            *unit_id,
            *selector,
            *kind,
            measure,
            before_forward_write,
            should_abort,
        ) {
            Ok(Attempt::Lit(control, pending)) => {
                return Ok(DiscoveryOutcome::Applied(Discovered {
                    control,
                    kind: *kind,
                    pending,
                    _lock: lock,
                    _stream_lock: stream_lock,
                }))
            }
            Ok(Attempt::ActiveByDeviceDefault(control)) => {
                return Ok(DiscoveryOutcome::ActiveByDeviceDefault(control))
            }
            Ok(Attempt::AlreadyApplied) => tried.push(format!(
                "unit {unit_id} selector {selector:#04x} is already set to the value setup would apply"
            )),
            Ok(Attempt::Inconclusive(why)) => {
                saw_inconclusive = true;
                tried.push(format!("unit {unit_id} selector {selector:#04x}: {why}"));
            }
            Ok(Attempt::NotUsable(why)) => {
                tried.push(format!("unit {unit_id} selector {selector:#04x}: {why}"))
            }
            Err(TryFailure::Measurement) => return Err(DiscoveryError::MeasurementFailed),
            Err(TryFailure::Restore(err)) => {
                return Err(DiscoveryError::RestoreFailed {
                    unit: *unit_id,
                    selector: *selector,
                    err,
                })
            }
            Err(TryFailure::Journal(why)) => return Err(DiscoveryError::JournalUnwritable(why)),
            Err(TryFailure::Guard(why)) => return Err(DiscoveryError::WriteRefused(why)),
            Err(TryFailure::UnsafeTarget(reason)) => {
                return Err(DiscoveryError::UnsafeTarget(reason))
            }
            Err(TryFailure::Query(err)) => {
                return Err(DiscoveryError::Unresponsive {
                    unit: *unit_id,
                    selector: *selector,
                    err,
                })
            }
        }
    }

    let report_unit = ms
        .map(|u| u.unit_id)
        .or_else(|| vendor_candidates.first().map(|&(u, _, _)| u))
        .unwrap_or(0);
    Err(exhausted_discovery(report_unit, tried, saw_inconclusive))
}

fn exhausted_discovery(unit: u8, tried: Vec<String>, saw_inconclusive: bool) -> DiscoveryError {
    if saw_inconclusive {
        DiscoveryError::Inconclusive { unit, tried }
    } else {
        DiscoveryError::NoUsableControl { unit, tried }
    }
}

/// Production always mirrors the real device descriptor. Unit tests that stop
/// before any ioctl traditionally use `-1`; let those exercise the surrounding
/// journal state machine without pretending that sentinel is a camera.
fn lock_device_fd(fd: c_int) -> Option<c_int> {
    #[cfg(test)]
    if fd < 0 {
        return None;
    }
    Some(fd)
}

/// What standards-based emitter discovery established.
///
/// `Applied` owns a camera change until its configuration is committed.
/// `ActiveByDeviceDefault` is a read-only result: the camera reports the same
/// validated active value in both `GET_CUR` and `GET_DEF`, so no write or
/// persistence is needed to reproduce its declared power-on behaviour.
#[derive(Debug)]
pub enum DiscoveryOutcome {
    Applied(Discovered),
    ActiveByDeviceDefault(EmitterControl),
}

/// A discovery run that has left the camera lit, and the undo record that stays
/// open until the configuration naming that control is on disk.
///
/// The record is deliberately not resolved by a successful discovery. Between
/// `discover` returning and `save_conf` landing, the camera is changed and
/// nothing on disk says which control did it; dropping this value without
/// calling [`Discovered::committed`] puts the control back, which is the right
/// outcome when the configuration could not be written.
#[derive(Debug)]
pub struct Discovered {
    control: EmitterControl,
    kind: DocumentedEmitterKind,
    pending: ExploratoryWrite,
    /// Held alongside `_lock` until discovery commits or drops so stream capture
    /// cannot concurrently mutate the camera's emitter control. Declared before
    /// `_lock` so drop releases the stream lock before the emitter lock (LIFO).
    _stream_lock: Option<crate::stream_record::StreamLock>,
    /// Held until this value is dropped or committed, so no other process files
    /// a record for this camera while its record is still open.
    _lock: crate::emitter_journal::CameraLock,
}

impl Discovered {
    pub fn control(&self) -> &EmitterControl {
        &self.control
    }

    pub(crate) fn kind(&self) -> DocumentedEmitterKind {
        self.kind
    }

    /// Confirm the camera is holding what this run applied.
    ///
    /// Call BEFORE writing the configuration. Failing here drops `self`, which
    /// puts the control back, and nothing durable has been published about it.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn confirm_applied(&mut self) -> std::result::Result<(), String> {
        self.pending.confirm_applied()
    }

    /// Release the undo record. Call only once the configuration naming this
    /// control is durable.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn committed(mut self) -> std::result::Result<(), String> {
        self.pending.commit()
    }

    /// Confirm, publish, release — in that order, as one step.
    ///
    /// The order is the whole point and it lived in the caller, where nothing
    /// without a real camera could reach it: a mutant deleting the confirmation
    /// survived the entire suite because the test that covers this reproduced
    /// the sequence itself instead of running the one that ships. As a method it
    /// is reachable with a stand-in camera, so the ordering is asserted on the
    /// code the daemon actually executes.
    ///
    /// Confirmation first, because publishing a configuration for a control the
    /// camera did not take leaves a file every later capture applies. The record
    /// last, because until the configuration is durable the camera is changed
    /// with nothing saying which control did it, and dropping `self` unresolved
    /// puts it back.
    #[expect(clippy::missing_errors_doc, reason = "doc backlog")]
    pub fn finish(
        mut self,
        id: &crate::uvc_descriptor::CameraIdentity,
    ) -> std::result::Result<(), String> {
        self.pending.confirm_applied()?;
        if let Err(e) = save_conf(id, &self.control) {
            // "It returned an error" is not "nothing became visible". The
            // configuration is published by a rename, which is atomic and
            // immediate, and the fsyncs that make it DURABLE come afterwards. A
            // failure in those leaves the file in place, and every later capture
            // reads it and applies that control automatically.
            //
            // So when the configuration is visible, the camera is not put back
            // and the record is not cleared: the undo data must outlive a
            // half-published configuration, or a crash that loses the file would
            // leave a lit emitter with nothing describing it. The next capture
            // recovers from the record first and then applies the configuration
            // through the ordinary guarded path.
            if load_conf(id) == Some((self.control.unit, self.control.selector)) {
                self.pending.exploratory_value_is_live = false;
            }
            return Err(format!("save the emitter config: {e}"));
        }
        self.pending.commit()
    }
}

/// What one advertised control turned out to be.
///
/// `Lit` is the large variant because it carries the open undo record, which now
/// holds the whole `PendingWrite` so the removal cannot target a different file
/// than the save did. Boxing it would move an allocation onto the success path of
/// an operation that already spends seconds on camera I/O, and discovery returns
/// exactly one of these per run.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Attempt {
    /// Lit, and still holding the applied value, with its undo record open.
    Lit(EmitterControl, ExploratoryWrite),
    /// The validated active value is both current and the device's own default.
    /// Nothing was written, measured, journalled, or claimed by irlume.
    ActiveByDeviceDefault(EmitterControl),
    /// The control is already set to the value setup would apply, so writing it
    /// again could not demonstrate anything, but it is not the device default
    /// and may be transient state owned by another client.
    AlreadyApplied,
    /// The documented control transaction was safe, but the available frame
    /// evidence could not establish a functional effect.
    Inconclusive(String),
    /// The control's documented capability or value contract failed validation.
    /// The control was left as it was found.
    NotUsable(String),
}

#[derive(Debug)]
enum TryFailure {
    Query(XuError),
    Restore(XuError),
    /// The undo record could not be written, or could not be confirmed dropped.
    /// A refusal to touch the camera rather than a reason to write anyway.
    Journal(String),
    /// The camera stopped delivering frames. The streaming side going quiet is
    /// as much a sign of trouble as a control request going unanswered, and the
    /// old code turned it into "the picture is dark" and carried on.
    Measurement,
    /// The caller's pre-write guard (the privacy-shutter re-check) refused the
    /// next forward write. Nothing was sent; carries the guard's own reason.
    Guard(String),
    /// The target device or extension-unit control is blocked by the `#159`
    /// hardware safety denylist.
    UnsafeTarget(crate::xu_safety::UnsafeXuTarget),
}

impl From<XuError> for TryFailure {
    fn from(e: XuError) -> Self {
        Self::Query(e)
    }
}

/// Try one advertised, documented control, leaving it as it was found unless it
/// worked.
#[cfg(test)]
fn try_documented_control<
    F: FnMut() -> Option<SetupMeasurement>,
    G: FnMut() -> Result<(), String>,
>(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    unit: u8,
    selector: u8,
    kind: DocumentedEmitterKind,
    measure: &mut F,
    before_forward_write: &mut G,
) -> std::result::Result<Attempt, TryFailure> {
    try_documented_control_with_abort(
        fd,
        id,
        unit,
        selector,
        kind,
        measure,
        before_forward_write,
        &mut abort_requested,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_documented_control_with_abort<
    F: FnMut() -> Option<SetupMeasurement>,
    G: FnMut() -> Result<(), String>,
    A: FnMut() -> bool,
>(
    fd: c_int,
    id: &crate::uvc_descriptor::CameraIdentity,
    unit: u8,
    selector: u8,
    kind: DocumentedEmitterKind,
    measure: &mut F,
    before_forward_write: &mut G,
    should_abort: &mut A,
) -> std::result::Result<Attempt, TryFailure> {
    crate::xu_safety::check_identity_write_allowed(id, unit, selector)
        .map_err(TryFailure::UnsafeTarget)?;
    let info = get_info(fd, unit, selector)?;
    if !info_allows_set(info) {
        return Ok(Attempt::NotUsable(
            "the camera reports it does not accept a write to this control right now".into(),
        ));
    }
    if kind.is_vendor_fallback() && !info_allows_get(info) {
        return Ok(Attempt::NotUsable(
            "the camera reports this vendor IR LED control cannot be read back before writing"
                .into(),
        ));
    }
    let len = get_len(fd, unit, selector)?;
    if let Some(expected_len) = kind.expected_vendor_len() {
        if len != expected_len {
            return Ok(Attempt::NotUsable(format!(
                "expected exact GET_LEN == {expected_len} for vendor IR LED control, camera \
                 reported {len}"
            )));
        }
    }

    // Nothing is written that cannot be put back. A set-only control would have
    // to be left in whatever state the attempt produced, and "we changed
    // something on your camera and cannot undo it" is not an acceptable outcome
    // of a discovery run.
    let original = get_cur(fd, unit, selector, len)?;

    // The same derivation every later capture will use, so what is recorded is
    // reproducible rather than a value that only existed during setup.
    let intended = match intended_value_for_kind(fd, unit, selector, len, kind)? {
        Ok(v) => v,
        Err(why) => return Ok(Attempt::NotUsable(why)),
    };
    let wanted = intended.payload;

    // Nothing here assumes what "off" looks like.
    //
    // An earlier version wrote the control's own default to establish an unlit
    // baseline. That is wrong for IR Torch, whose default the specification
    // requires to be an ACTIVE mode, and which this file enforces a few
    // functions away: setup would have switched the lamp on, called the result
    // the off state, and then written the identical value again expecting a
    // change. IR Torch discovery could never have succeeded.
    //
    // Instead the control is compared against whatever state it is already in.
    // If it is already set to the value setup would apply, there is nothing to
    // learn from writing it again, and saying so is more honest than measuring
    // a difference that cannot exist.
    if original == wanted {
        // The validation queries above are several USB round trips. Re-read at
        // the decision point so a client that moved the control during them is
        // not reported as a ready camera. UVC has no compare-and-get, so this
        // narrows the unavoidable observation window to one request.
        let now = get_cur(fd, unit, selector, len)?;
        if now != original {
            return Ok(Attempt::NotUsable(format!(
                "the control changed while setup was validating it: it held {original:02x?} \
                 when discovery began and {now:02x?} before the ready-state decision; \
                 nothing was sent"
            )));
        }
        if intended.is_device_default {
            return Ok(Attempt::ActiveByDeviceDefault(EmitterControl {
                unit,
                selector,
                payload: wanted,
            }));
        }
        return Ok(Attempt::AlreadyApplied);
    }

    let Some(before) = measure() else {
        return Err(TryFailure::Measurement);
    };

    // Durable before the write, not after. Everything from here to the last
    // restore is the window a kill used to make unrecoverable: the original
    // existed only in this stack frame, and two camera measurements sit inside
    // it. `pending` also restores the control from `Drop`, which covers the
    // paths no statement below can — a panic in the decoder, or an ioctl error
    // taken by `?`.
    // Re-checked here, not only inside `measure`. A process-directed signal is
    // delivered to an ARBITRARY thread that has it unblocked, and the daemon has
    // several; the camera worker's frame wait may never see EINTR at all. So the
    // abort is polled again at each point that is about to change the camera,
    // rather than relied on to interrupt a syscall.
    if should_abort() {
        return Err(TryFailure::Measurement);
    }

    let mut pending = ExploratoryWrite::open(fd, id, unit, selector, len, &original, &wanted)
        .map_err(TryFailure::Journal)?;

    // Read the control AGAIN, immediately before changing it.
    //
    // `original` was read before `intended_value`, before a whole baseline frame
    // measurement, and before the record's create/write/fsync/rename/fsync. The
    // per-camera flock excludes other irlume processes and nothing else: a
    // vendor tool or any other UVC client can move this control inside that
    // window. Recording a value that is no longer there means the restore later
    // writes bytes irlume never found, which is precisely the "we do not undo
    // somebody else's change" promise the rest of this file keeps. Recovery
    // already re-reads for the same reason; discovery did not.
    //
    // The residual race is one syscall wide and cannot be closed here: the UVC
    // interface offers GET_CUR and SET_CUR and no compare-and-set.
    let now = match get_cur(fd, unit, selector, len) {
        Ok(now) => now,
        Err(err) => {
            let _ = pending.abandon_before_write();
            return Err(err.into());
        }
    };
    if now != original {
        // Nothing has been written, so the record describes a change that never
        // happened; drop it rather than leave the camera refused by the next run.
        pending
            .abandon_before_write()
            .map_err(TryFailure::Journal)?;
        return Ok(Attempt::NotUsable(format!(
            "the control changed while setup was measuring: it held {original:02x?} \
             when discovery began and {now:02x?} immediately before the write, so \
             something else is driving it; nothing was sent"
        )));
    }

    if should_abort() {
        pending
            .abandon_before_write()
            .map_err(TryFailure::Journal)?;
        return Err(TryFailure::Measurement);
    }
    // The guard runs immediately before EACH forward write, not only at the
    // top of setup: the early sample there left format negotiation, the
    // settling frames, the journal fsyncs and the baseline burst as a window
    // in which the operator can engage the shutter, and this write would then
    // be spent measuring a blanked frame (#193 review). Restores are
    // deliberately not guarded: refusing to put a control back would leave it
    // changed, which is the worse outcome by this file's own rules.
    if let Err(why) = before_forward_write() {
        // Nothing has been written, so the record describes a change that
        // never happened; drop it, as the moved-control refusal above does.
        pending
            .abandon_before_write()
            .map_err(TryFailure::Journal)?;
        return Err(TryFailure::Guard(why));
    }
    pending.apply_exploratory(&wanted)?;
    let applied = pending.read_applied()?;
    if applied != wanted {
        pending.restore_once().map_err(TryFailure::Restore)?;
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::NotUsable(format!(
            "the camera accepted the device-derived value {wanted:02x?} but immediately read back \
             {applied:02x?}; the exact original value was restored and verified"
        )));
    }
    let Some(lit) = measure() else {
        // The stream died after the control was changed. Aborting without
        // putting it back would leave the camera altered by a run that
        // concluded nothing.
        pending.restore_once().map_err(TryFailure::Restore)?;
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Err(TryFailure::Measurement);
    };

    // The question is whether writing this control changed the image, not
    // whether the resulting image is bright enough to authenticate against.
    // Those are different questions; conflating them made success depend on room
    // lighting, and the same camera here has measured 38 to 168 depending only
    // on what was in front of it.
    let face_auth = kind == DocumentedEmitterKind::MsFaceAuth;
    let contradictory_metadata = if face_auth {
        lit.d1_metadata.filter(|evidence| evidence.contradicts_d1())
    } else {
        None
    };
    if let Some(evidence) = contradictory_metadata {
        pending.restore_once().map_err(TryFailure::Restore)?;
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::Inconclusive(format!(
            "the camera supplied {} classified illumination records ({} lit, {} dark, {} missing), \
             but their frame parity contradicted D1 alternation; the exact original value was \
             restored and verified, and no configuration was saved",
            evidence.classified(),
            evidence.lit,
            evidence.dark,
            evidence.missing()
        )));
    }
    // A single before-and-after pair is not evidence. Someone moving, a cloud,
    // or an exposure transition produces the same twenty points as a working
    // illuminator. Put the control back and require the brightness to fall with
    // it: a change that does not follow the control is not caused by it.
    pending.restore_once().map_err(TryFailure::Restore)?;
    // Prove the restore before treating the next frames as the restored phase.
    // Keep the record open because a successful run still has one final,
    // guarded application to make after the evidence decision.
    pending.verify_restored().map_err(TryFailure::Journal)?;
    let Some(after_restore) = measure() else {
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Err(TryFailure::Measurement);
    };

    let metadata_proves_d1 = face_auth
        && lit.d1_metadata.is_some_and(D1MetadataEvidence::proves_d1)
        && before
            .d1_metadata
            .is_some_and(D1MetadataEvidence::contradicts_d1)
        && after_restore
            .d1_metadata
            .is_some_and(D1MetadataEvidence::contradicts_d1);
    let optical_proves_d1 = face_auth
        && lit.d1_optical.is_some_and(D1OpticalEvidence::proves_d1)
        && before.d1_optical.is_some_and(D1OpticalEvidence::refutes_d1)
        && after_restore
            .d1_optical
            .is_some_and(D1OpticalEvidence::refutes_d1);
    if face_auth
        && lit.d1_metadata.is_some_and(D1MetadataEvidence::proves_d1)
        && (before
            .d1_metadata
            .is_some_and(D1MetadataEvidence::proves_d1)
            || after_restore
                .d1_metadata
                .is_some_and(D1MetadataEvidence::proves_d1))
    {
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::Inconclusive(
            "D1 illumination metadata was present after the write but did not begin and end with \
             the control transition; the exact original value was restored and verified, and no \
             configuration was saved"
                .into(),
        ));
    }

    let d1_proven = metadata_proves_d1 || optical_proves_d1;
    if !d1_proven && lit.brightness < before.brightness + AUTOCONF_MIN_LIFT {
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::Inconclusive(format!(
            "the camera accepted and read back the device-derived value, but the optical change \
             was too weak to classify (before {:.0}, after {:.0}, needs \
             +{AUTOCONF_MIN_LIFT:.0}); the exact original value was restored and verified, and \
             no configuration was saved",
            before.brightness, lit.brightness
        )));
    }
    if !d1_proven && after_restore.brightness >= lit.brightness - AUTOCONF_MIN_LIFT {
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::Inconclusive(format!(
            "the image brightened but stayed bright when the control was put back \
             ({:.0} before, {:.0} with it set, {:.0} after undoing it), \
             so the change could not be assigned to this control; the exact original value \
             was restored and verified, and no configuration was saved",
            before.brightness, lit.brightness, after_restore.brightness
        )));
    }
    if face_auth && !d1_proven {
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::Inconclusive(
            "the reversible brightness change did not contain control-correlated alternating-frame \
             D1 evidence; the exact original value was restored and verified, and no configuration \
             was saved"
                .into(),
        ));
    }

    // It followed the control both ways. Apply it and report it.
    //
    // The record stays OPEN. The camera is deliberately changed from here on,
    // and until `save_conf` records which control did it there is still nothing
    // on disk that could put it back. `Discovered::committed` closes it.
    if should_abort() {
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Err(TryFailure::Measurement);
    }
    if let Err(why) = before_forward_write() {
        // The restore above already put the control back and this branch
        // writes nothing further, so the record resolves the same way the
        // stayed-bright refusal does.
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Err(TryFailure::Guard(why));
    }
    pending.apply_exploratory(&wanted)?;
    let reapplied = pending.read_applied()?;
    if reapplied != wanted {
        pending.restore_once().map_err(TryFailure::Restore)?;
        pending.confirm_restored().map_err(TryFailure::Journal)?;
        return Ok(Attempt::NotUsable(format!(
            "the camera accepted the final re-apply of {wanted:02x?} but immediately read back \
             {reapplied:02x?}; the exact original value was restored and verified"
        )));
    }
    Ok(Attempt::Lit(
        EmitterControl {
            unit,
            selector,
            payload: wanted,
        },
        pending,
    ))
}

/// Build a Face Authentication `SET_CUR` payload from what the camera says it
/// supports.
///
/// Every byte comes from the device. `GET_MAX` is defined to list all and only
/// the streaming interfaces capable of a face-authentication mode, and to say
/// which of the two each one supports. This selects, for each interface the
/// camera advertised, exactly the mode the camera advertised for it.
///
/// It exists because `GET_DEF` cannot be used here. Microsoft specifies that an
/// interface which is also usable for general-purpose capture defaults to D0,
/// and both cameras this was validated against do exactly that: they report
/// `GET_MAX 01 03 03` and `GET_DEF 01 03 01`, so writing the default back leaves
/// the interface in general-purpose mode and the illuminator dark.
///
/// On both of those cameras this produces `01 03 02`, byte for byte the payload
/// separately validated on each of them.
///
/// The [Microsoft payload table] defines `bNumEntries`, then eight bytes per
/// entry: one `bInterfaceNumber` and seven `bmControlFlags` bytes. D3 through
/// D55 are reserved zero. Both measured cameras use one complete nine-byte
/// payload; the three-byte prefixes above omit the six reserved bytes.
/// Vendor-specific `GET_LEN` padding beyond the entries must also be zero.
///
/// [Microsoft payload table]: https://learn.microsoft.com/en-us/windows-hardware/drivers/stream/images/uvc-1-15-07.png
///
/// Every structural contradiction is a refusal rather than a repair. The point
/// is not to get a payload out of the camera; it is to write nothing when the
/// camera has not clearly said what it accepts.
pub(crate) fn face_auth_payload(def: &[u8], max: &[u8]) -> std::result::Result<Vec<u8>, String> {
    // Microsoft's three modes for a streaming interface:
    //   D0 general purpose
    //   D1 alternative frame illumination: the camera strobes the illuminator
    //      on and off across successive frames and marks each one
    //   D2 background subtraction: the camera returns ambient-subtracted images
    //
    // These are not two flavours of the same thing. irlume's capture path pairs
    // a lit frame with an adjacent dark one, which is D1's behaviour; a D2
    // stream would hand it already-subtracted images and everything downstream
    // would be measuring something else. Only D1 is selected here.
    const D0_GENERAL: u8 = 1 << 0;
    const D1_ALTERNATIVE_ILLUMINATION: u8 = 1 << 1;
    const D2_BACKGROUND_SUBTRACTION: u8 = 1 << 2;
    const DEFINED: u8 = D0_GENERAL | D1_ALTERNATIVE_ILLUMINATION | D2_BACKGROUND_SUBTRACTION;

    let len = max.len();
    if len != def.len() {
        return Err(format!(
            "its maximum is {len} bytes and its default is {}; they describe the same control and must match",
            def.len()
        ));
    }
    // One count byte, then complete eight-byte entries. wLength is
    // vendor-specific: any remaining zero bytes are padding, not entries.
    if len < 9 {
        return Err(format!("a {len}-byte payload cannot hold whole entries"));
    }

    let entries = usize::from(max[0]);
    let capacity = (len - 1) / 8;
    if entries == 0 {
        return Err("it advertises no interface capable of face authentication".into());
    }
    if entries > capacity {
        return Err(format!(
            "it claims {entries} entries, which does not fit in {len} bytes"
        ));
    }
    if usize::from(def[0]) > capacity {
        return Err("its default claims more entries than it can hold".into());
    }
    // GET_DEF describes the same interfaces GET_MAX listed. A control whose two
    // answers disagree is not describing one coherent thing, and the value about
    // to be written is built from only one of them.
    if def[0] != max[0] {
        return Err(format!(
            "it lists {} interfaces at maximum but {} by default",
            max[0], def[0]
        ));
    }

    let mut out = vec![0u8; len];
    out[0] = max[0];
    let mut seen: Vec<u8> = Vec::with_capacity(entries);

    for i in 0..entries {
        let at = 1 + i * 8;
        let interface = max[at];
        let flags = max[at + 1];

        if flags & !DEFINED != 0 {
            return Err(format!(
                "interface {interface} advertises flags {flags:#04x}, which sets bits the specification does not define"
            ));
        }
        if max[at + 2..at + 8].iter().any(|&b| b != 0)
            || def[at + 2..at + 8].iter().any(|&b| b != 0)
        {
            return Err(format!(
                "interface {interface} sets reserved bits in its seven-byte control flags"
            ));
        }
        // GET_MAX lists only interfaces capable of D1 or D2, and no interface
        // may be capable of both. Anything else is the camera contradicting the
        // list it just produced.
        let mode = flags & (D1_ALTERNATIVE_ILLUMINATION | D2_BACKGROUND_SUBTRACTION);
        if mode != D1_ALTERNATIVE_ILLUMINATION && mode != D2_BACKGROUND_SUBTRACTION {
            return Err(format!(
                "interface {interface} advertises {flags:#04x}, which is not exactly one face-authentication mode"
            ));
        }
        // A background-subtraction interface is refused rather than driven.
        // Selecting it would produce a stream this code does not know how to
        // read, and quietly getting different pixels than expected is how the
        // brightness heuristics elsewhere would start lying.
        if mode == D2_BACKGROUND_SUBTRACTION {
            return Err(format!(
                "interface {interface} offers only background subtraction (D2); irlume reads the \
                 alternating-illumination stream (D1) and will not select a mode it cannot interpret"
            ));
        }
        if seen.contains(&interface) {
            return Err(format!("interface {interface} is listed more than once"));
        }
        seen.push(interface);

        // The default must name the same interface, with a mode that is also one
        // of the three defined ones. Otherwise the two answers describe
        // different controls.
        if def[at] != interface {
            return Err(format!(
                "its default names interface {} where its maximum names {interface}",
                def[at]
            ));
        }
        let def_flags = def[at + 1];
        if def_flags & !DEFINED != 0 || def_flags.count_ones() != 1 {
            return Err(format!(
                "interface {interface} has a default mode of {def_flags:#04x}, which is not one \
                 defined mode"
            ));
        }

        out[at] = interface;
        // Exactly one bit, and one the camera named for this interface.
        out[at + 1] = mode;
    }

    // Bytes past the entries are not described by anything and must be zero in
    // both answers; a control putting data there is not the layout being parsed.
    let tail = 1 + entries * 8;
    if max[tail..].iter().any(|&b| b != 0) || def[tail..].iter().any(|&b| b != 0) {
        return Err("it reports data past the interfaces it listed".into());
    }

    Ok(out)
}

/// Decode a read-only `MSXU_CONTROL_FACE_AUTHENTICATION` (`0x06`) `GET_MAX`
/// payload into `(bInterfaceNumber, mode_bits)` pairs (Microsoft Extensions to
/// UVC 1.5 section 2.2.2.6).
///
/// Layout: 1-byte `bNumEntries`, followed by `bNumEntries` 8-byte entries
/// (`bInterfaceNumber` + 7-byte little-endian `bmControlFlags` where only
/// `D0..D2` are defined and `D3..D55` are reserved zero), followed by optional
/// zero-valued vendor padding. Returns `None` on empty, truncated, duplicate-
/// interface, nonzero-reserved, or nonzero-padding payloads.
pub(crate) fn parse_face_auth_get_max_interfaces(payload: &[u8]) -> Option<Vec<(u8, u8)>> {
    const DEFINED_MODES: u8 = 0x07;
    const FACE_AUTH_MODES: u8 = (1 << 1) | (1 << 2);
    let entries = usize::from(*payload.first()?);
    let tail = 1usize.checked_add(entries.checked_mul(8)?)?;
    if payload.len() < tail {
        return None;
    }
    if payload[tail..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut out = Vec::with_capacity(entries);
    for i in 0..entries {
        let at = 1 + i * 8;
        let interface = payload[at];
        if out.iter().any(|&(seen, _)| seen == interface) {
            return None;
        }
        let flags = payload[at + 1];
        if flags & !DEFINED_MODES != 0 {
            return None;
        }
        // UVC 1.5 section 2.2.2.6: each entry must advertise exactly one of
        // D1 (alternative illumination) or D2 (background subtraction); D0 is optional.
        if (flags & FACE_AUTH_MODES).count_ones() != 1 {
            return None;
        }
        if payload[at + 2..at + 8].iter().any(|&b| b != 0) {
            return None;
        }
        out.push((interface, flags & DEFINED_MODES));
    }
    Some(out)
}

fn format_face_auth_mode_bits(mode_bits: u8) -> String {
    let mut labels = Vec::with_capacity(3);
    if mode_bits & (1 << 0) != 0 {
        labels.push("D0");
    }
    if mode_bits & (1 << 1) != 0 {
        labels.push("D1");
    }
    if mode_bits & (1 << 2) != 0 {
        labels.push("D2");
    }
    if labels.is_empty() {
        "none".into()
    } else {
        labels.join("|")
    }
}

/// Read a Face Authentication `SET_CUR` payload back as promotion evidence.
///
/// The `ir-setup` transcript is the evidence chain for adding a USB ID to the
/// built-in table: descriptor, on-device write, read-back, optical output,
/// restoration. The raw bytes leave the reader to decode the accepted mode by
/// hand; this names each streaming interface and the mode it was set to, in the
/// specification's own vocabulary, so a transcript can be filed as-is.
///
/// It interprets, never guesses. Every shape rule the builder enforces is a
/// `None` here rather than a best effort, because evidence that might be wrong
/// is worse than evidence that admits it read nothing.
pub(crate) fn face_auth_mode_evidence(payload: &[u8]) -> Option<String> {
    const D0_GENERAL: u8 = 1 << 0;
    const D1_ALTERNATIVE_ILLUMINATION: u8 = 1 << 1;
    const D2_BACKGROUND_SUBTRACTION: u8 = 1 << 2;
    const DEFINED: u8 = D0_GENERAL | D1_ALTERNATIVE_ILLUMINATION | D2_BACKGROUND_SUBTRACTION;

    let len = payload.len();
    if len < 9 {
        return None;
    }
    let entries = usize::from(payload[0]);
    let capacity = (len - 1) / 8;
    if entries == 0 || entries > capacity {
        return None;
    }
    let tail = 1 + entries * 8;
    if payload[tail..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut parts = Vec::with_capacity(entries);
    let mut seen = Vec::with_capacity(entries);
    for i in 0..entries {
        let at = 1 + i * 8;
        let interface = payload[at];
        if seen.contains(&interface) {
            return None;
        }
        seen.push(interface);
        let flags = payload[at + 1];
        if flags & !DEFINED != 0 || flags.count_ones() != 1 {
            return None;
        }
        if payload[at + 2..at + 8].iter().any(|&b| b != 0) {
            return None;
        }
        let mode = match flags {
            D0_GENERAL => "D0 (general purpose)",
            D1_ALTERNATIVE_ILLUMINATION => "D1 (alternative illumination)",
            D2_BACKGROUND_SUBTRACTION => "D2 (background subtraction)",
            _ => return None,
        };
        parts.push(format!("interface 0x{interface:02x} set to {mode}"));
    }
    Some(parts.join(", "))
}

/// Whether an IR Torch `GET_DEF` value is one the specification says may be
/// written back.
///
/// Microsoft pins this control down completely, so the value can be checked
/// rather than trusted. The payload is `dwMode` then `dwValue`, both 32-bit
/// little-endian, and:
///
/// - `GET_LEN` is 8, so anything else is not this control.
/// - `GET_DEF`'s mode is the mode to be in before streaming begins, and must be
///   2 (ON) or 4 (ALTERNATING). A default of 0 (OFF) or some other bit pattern
///   would not turn the lamp on, and writing it back would be pointless.
/// - `GET_MAX`'s mode is a capability bitmap. D0 (OFF) is always supported, and
///   at least one active mode must be. The default's mode has to be one the
///   camera actually claims.
/// - `dwValue` is a power level, and must sit between the reported minimum and
///   maximum.
///
/// Reading a value from firmware is not evidence that writing it is safe, and
/// these are the invariants the published specification lets irlume insist on.
pub(crate) fn ir_torch_default_is_usable(
    def: &[u8],
    min: &[u8],
    max: &[u8],
    res: &[u8],
) -> std::result::Result<(), String> {
    const MODE_ON: u32 = 2;
    const MODE_ALTERNATING: u32 = 4;
    const MODE_OFF_BIT: u32 = 1;

    let dword = |b: &[u8], at: usize| -> Option<u32> {
        b.get(at..at + 4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
    };
    for (name, buf) in [
        ("default", def),
        ("minimum", min),
        ("maximum", max),
        ("resolution", res),
    ] {
        if buf.len() != 8 {
            return Err(format!(
                "the camera reported an {name} of {} bytes; IR Torch is defined as 8",
                buf.len()
            ));
        }
    }
    let (Some(def_mode), Some(def_value)) = (dword(def, 0), dword(def, 4)) else {
        return Err("could not read the default".into());
    };
    let (Some(max_mode), Some(max_value)) = (dword(max, 0), dword(max, 4)) else {
        return Err("could not read the maximum".into());
    };
    let (Some(min_mode), Some(min_value)) = (dword(min, 0), dword(min, 4)) else {
        return Err("could not read the minimum".into());
    };

    if def_mode != MODE_ON && def_mode != MODE_ALTERNATING {
        return Err(format!(
            "its default mode is {def_mode}, and the specification requires 2 (on) or 4 (alternating)"
        ));
    }
    if max_mode & MODE_OFF_BIT == 0 {
        return Err(
            "the camera does not report the off mode, so its capabilities are malformed".into(),
        );
    }
    // The capability bitmap is defined over D0 to D2 only. A value carrying
    // anything above that is not describing this control.
    const DEFINED_MODES: u32 = MODE_OFF_BIT | MODE_ON | MODE_ALTERNATING;
    if max_mode & !DEFINED_MODES != 0 {
        return Err(format!(
            "its capability bitmap {max_mode:#x} sets bits the specification does not define"
        ));
    }
    // The minimum's mode field is specified as zero.
    if min_mode != 0 {
        return Err(format!(
            "its reported minimum mode is {min_mode}, and the specification requires 0"
        ));
    }
    if max_mode & def_mode == 0 {
        return Err(format!(
            "its default mode {def_mode} is not among the modes it says it supports ({max_mode:#x})"
        ));
    }
    if min_value > max_value {
        return Err(format!(
            "its reported power range is inverted ({min_value} to {max_value})"
        ));
    }
    if def_value < min_value || def_value > max_value {
        return Err(format!(
            "its default power {def_value} is outside the range it reports ({min_value} to {max_value})"
        ));
    }

    // GET_RES is mandatory and constrains the range: its mode field is zero, its
    // step is non-zero, the span divides evenly by it, and a real setting sits on
    // the grid. A control failing these is contradicting its own definition.
    let (Some(res_mode), Some(step)) = (dword(res, 0), dword(res, 4)) else {
        return Err("could not read the resolution".into());
    };
    if res_mode != 0 {
        return Err(format!(
            "its reported resolution mode is {res_mode}, and the specification requires 0"
        ));
    }
    if step == 0 {
        return Err("it reports a power step of zero, which the specification forbids".into());
    }
    let span = max_value - min_value;
    if !span.is_multiple_of(step) {
        return Err(format!(
            "its power range {min_value} to {max_value} does not divide evenly by its step {step}"
        ));
    }
    if !(def_value - min_value).is_multiple_of(step) {
        return Err(format!(
            "its default power {def_value} does not sit on its own step grid of {step}"
        ));
    }
    Ok(())
}

fn extension_unit_family_label(
    unit: &crate::uvc_descriptor::ExtensionUnit,
) -> Option<&'static str> {
    if unit.is_microsoft_xu() {
        Some("Microsoft camera control")
    } else if unit.is_sunplus_ir_led_xu() {
        Some("SunplusIT IR LED")
    } else if unit.is_realtek_isp_ext_xu() {
        Some("Realtek ISP Extended")
    } else {
        None
    }
}

/// What a camera's extension units are, read from its USB descriptors.
///
/// This is what `ir-setup --dry-run` reports. It sends nothing to the device at
/// all: the previous version issued `GET_LEN` to all 512 unit and selector
/// combinations, which is traffic to controls the camera never claimed to have.
fn describe_extension_units(units: &[crate::uvc_descriptor::ExtensionUnit]) -> Vec<String> {
    units
        .iter()
        .map(|u| {
            let kind = match extension_unit_family_label(u) {
                Some(label) => format!(" ({label})"),
                None => " (vendor-defined; irlume will not write to it)".to_string(),
            };
            let max_selector = u8::try_from(
                u.bm_controls
                    .len()
                    .saturating_mul(8)
                    .min(usize::from(u8::MAX)),
            )
            .unwrap_or(u8::MAX);
            let selectors: Vec<String> = (1u8..=max_selector)
                .filter(|s| u.advertises(*s))
                .map(|s| format!("{s:#04x}"))
                .collect();
            format!(
                "unit {}{}: advertises [{}]",
                u.unit_id,
                kind,
                selectors.join(", ")
            )
        })
        .collect()
}

#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn describe_units(device: &str) -> std::io::Result<Vec<String>> {
    let (desc, interface) = crate::uvc_descriptor::usb_context(device)?;
    Ok(describe_extension_units(
        &crate::uvc_descriptor::extension_units_for_interface(&desc, interface),
    ))
}

#[cfg(test)]
mod tests {
    include!("restore_confirmation_tests.rs");
    fn legacy_configuration_record(
        id: &crate::uvc_descriptor::CameraIdentity,
    ) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1, "engine_version": "pre-configuration-binding",
            "descriptor_sha256": irlume_common::sha256_hex(&id.descriptors),
            "usb_id": id.usb_id(), "interface_number": id.interface_number,
            "unit": 14, "selector": 6, "len": 9,
            "original": "010001000000000000", "attempted": "010002000000000000",
            "state": "applied", "displaced": "010001000000000000",
            "applied": "010002000000000000", "restore_attempts": 0,
            "serial": id.serial, "usb_devpath": id.usb_devpath,
        })
    }

    fn multi_configuration_identity() -> crate::uvc_descriptor::CameraIdentity {
        let mut id = identity(0x3277, 0x0059);
        let mut second = id.descriptors[18..].to_vec();
        second[5] = 2;
        id.descriptors[17] = 2;
        id.descriptors.extend(second);
        assert!(id.microsoft_xu().is_some());
        id
    }

    #[test]
    fn legacy_configuration_journal_blocks_recovery_and_new_capture_plans() {
        use crate::emitter_journal as journal;
        let _lock = crate::testenv::env_lock();
        let fixture = ConfigurationFixture::new("legacy-journal");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);
        let mut id = multi_configuration_identity();
        let legacy: journal::PendingWrite =
            serde_json::from_value(legacy_configuration_record(&id)).unwrap();
        let path = journal::save(&legacy).unwrap();
        let body = std::fs::read(&path).unwrap();
        let _fake = fake_camera::install(a_working_camera());
        for coexist in [false, true] {
            if coexist {
                let mut scoped = legacy.clone();
                scoped.descriptor_sha256 = id.descriptor_fingerprint();
                journal::save(&scoped).unwrap();
                // The scan must still find the legacy record after a serial
                // observation changes, even with a current-key record present.
                id.serial = None;
                scoped.serial = None;
                journal::save(&scoped).unwrap();
            }
            let outcome = recover_pending_write(-1, &id);
            assert!(
                matches!(&outcome, RecoveryOutcome::Unresolved(why) if why.contains("legacy")),
                "{outcome:?}"
            );
            assert!(outcome.blocks_discovery());
            assert!(!outcome.permits_capture_write());
            assert_eq!(
                planned_action(&outcome, Some(ctrl(14, 6, vec![1; 9])), &id),
                CaptureAction::Nothing
            );
            assert_eq!(planned_action(&outcome, None, &id), CaptureAction::Nothing);
            assert!(fake_camera::log().is_empty(), "no recovery query or write");
            assert_eq!(std::fs::read(&path).unwrap(), body);
        }
    }

    #[test]
    fn legacy_configuration_stream_blocks_forward_writes_without_claiming() {
        use crate::emitter_journal as journal;
        let _lock = crate::testenv::env_lock();
        let fixture = ConfigurationFixture::new("legacy-stream");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let mut id = multi_configuration_identity();
        let mut legacy = legacy_configuration_record(&id);
        let pending: journal::PendingWrite = serde_json::from_value(legacy.clone()).unwrap();
        let dir = fixture.root.join("ir-emitter-stream");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{}.json", pending.filing_key()));
        let wanted = [1, 0, 2, 0, 0, 0, 0, 0, 0];
        for state in ["prepared", "applied"] {
            legacy["state"] = state.into();
            let body = serde_json::to_vec(&legacy).unwrap();
            std::fs::write(&path, &body).unwrap();
            for current in [vec![1, 0, 1, 0, 0, 0, 0, 0, 0], wanted.to_vec()] {
                let _fake = fake_camera::install(fake_camera::Camera {
                    len: 9,
                    info: 3,
                    current,
                    ..Default::default()
                });
                let write =
                    write_if_different_guarded(-1, 14, 6, 9, &wanted, &id, &mut || Ok(())).unwrap();
                assert_eq!(write.outcome, Applied::Nothing);
                assert!(
                    fake_camera::log().is_empty(),
                    "no claim, query or forward write"
                );
                assert_eq!(std::fs::read(&path).unwrap(), body);
            }
            id.serial = None;
        }
    }

    #[test]
    fn legacy_configuration_stream_protects_coexisting_scoped_save_and_claim() {
        use crate::{emitter_journal as journal, stream_record as stream};
        let _lock = crate::testenv::env_lock();
        let fixture = ConfigurationFixture::new("legacy-coexisting");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let id = multi_configuration_identity();
        let applied = [1, 0, 2, 0, 0, 0, 0, 0, 0];
        let displaced = [1, 0, 1, 0, 0, 0, 0, 0, 0];
        let scoped_path = plant_record(&fixture.root, &id, 14, 6, &applied, &displaced, true);
        let scoped_body = std::fs::read(&scoped_path).unwrap();
        let legacy = legacy_configuration_record(&id);
        let pending: journal::PendingWrite = serde_json::from_value(legacy.clone()).unwrap();
        let path = fixture
            .root
            .join("ir-emitter-stream")
            .join(format!("{}.json", pending.filing_key()));
        let body = serde_json::to_vec(&legacy).unwrap();
        for claim in [false, true] {
            // Exercise each store entry point even if a caller already holds
            // the lock when a legacy record is put back on disk.
            let lock = stream::acquire(&id).unwrap();
            std::fs::write(&path, &body).unwrap();
            if claim {
                assert!(stream::claim(lock, &id, 14, 6, &applied).is_none());
            } else {
                assert!(matches!(
                    stream::save(lock, &id, 14, 6, &applied, &displaced),
                    Err(stream::SaveError::Protected { .. })
                ));
            }
            assert_eq!(std::fs::read(&path).unwrap(), body);
            assert_eq!(std::fs::read(&scoped_path).unwrap(), scoped_body);
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn legacy_configuration_damaged_records_never_allow_unrecorded_writes() {
        use crate::emitter_journal as journal;
        let _lock = crate::testenv::env_lock();
        let fixture = ConfigurationFixture::new("legacy-damaged");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let id = multi_configuration_identity();
        let pending: journal::PendingWrite =
            serde_json::from_value(legacy_configuration_record(&id)).unwrap();
        let dir = fixture.root.join("ir-emitter-stream");
        std::fs::create_dir_all(&dir).unwrap();
        let exact = dir.join(format!("{}.json", pending.filing_key()));
        let misfiled = dir.join("misfiled.json");
        for (path, unreadable) in [(&exact, false), (&misfiled, false), (&misfiled, true)] {
            if unreadable {
                std::fs::create_dir(path).unwrap();
            } else {
                std::fs::write(path, b"{").unwrap();
            }
            let _fake = fake_camera::install(a_working_camera());
            let result =
                write_if_different_guarded(-1, 14, 6, 3, &[1, 3, 2], &id, &mut || Ok(())).unwrap();
            assert_eq!(result.outcome, Applied::Nothing);
            assert!(fake_camera::log().is_empty());
            if unreadable {
                assert!(path.is_dir());
                std::fs::remove_dir(path).unwrap();
            } else {
                assert_eq!(std::fs::read(path).unwrap(), b"{");
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[test]
    fn legacy_configuration_other_cameras_stream_records_do_not_block() {
        use crate::emitter_journal as journal;
        let _lock = crate::testenv::env_lock();
        for different_port in [false, true] {
            let fixture = ConfigurationFixture::new(if different_port {
                "legacy-other-port"
            } else {
                "legacy-other-model"
            });
            let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
            let id = multi_configuration_identity();
            let mut other = multi_configuration_identity();
            if different_port {
                other.usb_devpath.push_str("-other");
            } else {
                other.descriptors[12] ^= 1;
            }
            let legacy = legacy_configuration_record(&other);
            let pending: journal::PendingWrite = serde_json::from_value(legacy.clone()).unwrap();
            let dir = fixture.root.join("ir-emitter-stream");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("{}.json", pending.filing_key()));
            let body = serde_json::to_vec(&legacy).unwrap();
            std::fs::write(&path, &body).unwrap();
            let _fake = fake_camera::install(a_working_camera());
            let result =
                write_if_different_guarded(-1, 14, 6, 3, &[1, 3, 2], &id, &mut || Ok(())).unwrap();
            assert_eq!(result.outcome, Applied::Wrote);
            assert_eq!(std::fs::read(&path).unwrap(), body);
        }
    }

    #[test]
    fn legacy_configuration_live_locks_still_exclude_new_writers() {
        use crate::emitter_journal as journal;
        use std::os::fd::AsRawFd as _;
        let _lock = crate::testenv::env_lock();
        let fixture = ConfigurationFixture::new("legacy-locks");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);
        let mut id = multi_configuration_identity();
        let legacy: journal::PendingWrite =
            serde_json::from_value(legacy_configuration_record(&id)).unwrap();
        let sync_key = irlume_common::sha256_hex(
            format!(
                "descriptors:{}|devpath:{}:{}",
                legacy.descriptor_sha256,
                id.usb_devpath.len(),
                id.usb_devpath
            )
            .as_bytes(),
        );
        let journal_lock = fixture.root.join(format!("irlume-emitter-{sync_key}.lock"));
        let stream_dir = fixture.root.join("ir-emitter-stream");
        std::fs::create_dir_all(&stream_dir).unwrap();
        let stream_lock = stream_dir.join(format!("{}.lock", legacy.filing_key()));
        let files = [journal_lock, stream_lock].map(|path| {
            use std::os::unix::fs::OpenOptionsExt as _;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .unwrap();
            assert_eq!(
                // SAFETY: the file owns the descriptor and is kept alive below.
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            file
        });
        for active in [1, 2] {
            id.active_configuration = active;
            assert!(journal::lock_camera(None, &id).unwrap().is_none());
            assert!(matches!(
                crate::stream_record::acquire(&id),
                Err(crate::stream_record::AcquireError::Busy)
            ));
        }
        drop(files);
        assert!(journal::lock_camera(None, &id).unwrap().is_some());
        assert!(crate::stream_record::acquire(&id).is_ok());
    }

    struct ConfigurationFixture {
        root: std::path::PathBuf,
        device: std::path::PathBuf,
        interface: std::path::PathBuf,
    }

    impl ConfigurationFixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "irlume-xu-configuration-{label}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let device = root.join("3-5");
            let interface = device.join("3-5:1.0");
            std::fs::create_dir_all(&interface).unwrap();
            crate::emitter_journal::create_safe_lock_dir(&root);
            std::fs::write(device.join("bConfigurationValue"), "1\n").unwrap();
            std::fs::write(interface.join("bInterfaceNumber"), "00\n").unwrap();
            Self {
                root,
                device,
                interface,
            }
        }

        fn probe(&self) -> Box<dyn FnMut() -> XuResult<()>> {
            let device = self.device.clone();
            let interface = self.interface.clone();
            Box::new(move || {
                crate::uvc_descriptor::configuration_from_dirs(&interface, &device)
                    .map(|_| ())
                    .map_err(|_| XuError::Unresponsive(libc::ESTALE))
            })
        }
    }

    impl Drop for ConfigurationFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn configuration_change_refuses_reads_forward_writes_and_restore_io() {
        let fixture = ConfigurationFixture::new("transition");
        let original = vec![1, 0, 1, 0, 0, 0, 0, 0, 0];
        let applied = vec![1, 0, 2, 0, 0, 0, 0, 0, 0];
        let _camera = fake_camera::install(fake_camera::Camera {
            configuration_check: Some(fixture.probe()),
            current: original.clone(),
            len: 9,
            info: 3,
            ..Default::default()
        });
        assert_eq!(get_cur(-1, 14, 6, 9).unwrap(), original);
        let before = fake_camera::log();
        std::fs::write(fixture.device.join("bConfigurationValue"), "2\n").unwrap();
        assert!(get_cur(-1, 14, 6, 9).is_err());
        assert!(set_cur(-1, 14, 6, &applied).is_err());
        let mut mode = UvcMode {
            handle: None,
            unit: 14,
            selector: 6,
            restore: original,
            applied,
            armed: true,
            active: true,
            record: None,
            _lock: None,
        };
        assert!(mode.restore().is_err());
        assert_eq!(
            fake_camera::log(),
            before,
            "stale configuration must reach no ioctl"
        );
    }

    #[test]
    fn configuration_is_rechecked_at_the_final_ioctl_boundary() {
        let fixture = ConfigurationFixture::new("last-boundary");
        let device = fixture.device.clone();
        let mut probe = fixture.probe();
        let mut first = true;
        let _camera = fake_camera::install(fake_camera::Camera {
            configuration_check: Some(Box::new(move || {
                let result = probe();
                if first {
                    first = false;
                    std::fs::write(device.join("bConfigurationValue"), "2\n").unwrap();
                }
                result
            })),
            current: vec![1, 0, 1, 0, 0, 0, 0, 0, 0],
            len: 9,
            info: 3,
            ..Default::default()
        });
        assert!(set_cur(-1, 14, 6, &[1, 0, 2, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(
            fake_camera::log().is_empty(),
            "configuration moved after preflight; no SET_CUR may reach transport"
        );
    }

    #[test]
    fn configuration_scopes_the_override_memo() {
        use std::os::fd::AsRawFd;
        let (fd, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut first = identity(0x3277, 0x0059);
        let mut other_configuration = first.descriptors[18..].to_vec();
        other_configuration[5] = 2;
        first.descriptors[17] = 2;
        first.descriptors.extend(other_configuration);
        let mut second = identity(0x3277, 0x0059);
        second.descriptors = first.descriptors.clone();
        second.active_configuration = 2;
        let control = ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]);
        assert_ne!(
            override_key(fd.as_raw_fd(), &first, &control).unwrap(),
            override_key(fd.as_raw_fd(), &second, &control).unwrap()
        );
    }

    #[test]
    fn configuration_disambiguation_does_not_expand_literal_payload_qualification() {
        let _lock = crate::testenv::env_lock();
        let _env = EnvGuard::set(
            "IRLUME_IR_EMITTER_CONF",
            "/definitely/missing/ms02-emitter.conf",
        );
        let mut id = identity(0x3277, 0x0059);
        assert!(matches!(
            planned_action(&RecoveryOutcome::NothingPending, None, &id),
            CaptureAction::KnownPayload(_)
        ));
        // Both configurations publish the same MS unit. Selecting one must
        // not extend a literal recipe that has no configuration selector.
        let mut other_configuration = id.descriptors[18..].to_vec();
        other_configuration[5] = 2;
        id.descriptors[17] = 2;
        id.descriptors.extend(other_configuration);
        assert!(control_is_documented(
            &id,
            &known_control(id.vid, id.pid).unwrap()
        ));
        assert_eq!(
            planned_action(&RecoveryOutcome::NothingPending, None, &id),
            CaptureAction::Nothing
        );
    }

    #[cfg(feature = "capture-timing")]
    #[test]
    fn teardown_timing_records_failed_restore_without_error_payload() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let timings = crate::CaptureTimings::default();
        let control = crate::CaptureControl::with_progress(crate::no_progress())
            .with_capture_timings(Some(timings.clone()));
        let mut mode = super::StreamMode::test_failing_sentinel(events.clone())
            .with_timing(crate::capture_timing::Recorder::from_control(&control));
        assert!(mode.restore().is_err());
        assert!(timings.snapshot()["emitter_restore"].is_some());
        drop(mode);
        assert_eq!(*events.lock().unwrap(), ["emitter-restore"]);
        let output = serde_json::to_string(&timings.snapshot()).unwrap();
        assert!(!output.contains("sentinel"));
        assert!(!output.contains("failure"));
    }
    #[test]
    fn set_cur_refuses_without_a_current_descriptor_bound_lease() {
        use std::os::fd::AsRawFd;

        let file = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(
            super::set_cur(file.as_raw_fd(), 1, 1, &[0]),
            Err(super::XuError::Unresponsive(libc::ESTALE))
        );
    }

    /// The nightly hardware suite greps for this line EXACTLY
    /// (`grep -Fxq` in .github/workflows/hardware-suite.yml), so a reword here
    /// silently turns that gate into one that can never pass, and the camera
    /// stage would fail every night for a reason nobody would look for in this
    /// file.
    ///
    /// That is not hypothetical: #383 is the same drift one layer over, where
    /// doctor's node line gained a suffix and the workflow's anchored match
    /// stopped firing for eight nights. Change the string here and change it
    /// there in the same commit (#384).
    #[test]
    fn the_emitter_write_marker_matches_what_ci_greps_for() {
        let workflow = include_str!("../../../.github/workflows/hardware-suite.yml");
        assert!(
            workflow.contains("irlume: capture emitter write completed"),
            "the workflow no longer greps for the marker this file emits"
        );
        // ...and the source really does emit that exact text, so the assertion
        // above cannot pass against a workflow string with no producer.
        //
        // The needles are assembled with `concat!` because `include_str!` pulls
        // in THIS module: spelled inline, they match their own assertion and the
        // check stays green with the marker reworded. Caught by mutation, which
        // is the only reason this comment exists (defect pattern 70, hit for the
        // third time in one session).
        let src = include_str!("ir_emitter.rs");
        let produced = concat!("\"write ", "completed\"");
        let format = concat!("irlume: capture ", "emitter {}");
        assert!(
            src.contains(produced) && src.contains(format),
            "the marker is no longer produced here; the workflow gate has no source"
        );
    }

    /// A read is traced once the camera answers, with its bytes or the error,
    /// so a run shows what the control held and not only that it was asked
    /// (#887). A write is traced before it is sent, with the payload.
    #[test]
    fn the_emitter_trace_prints_what_the_camera_returned() {
        let d1 = [1, 1, 2, 0, 0, 0, 0, 0, 0];
        let node = "/dev/video0";
        assert_eq!(
            write_trace(8, 6, &d1, node),
            "irlume: SET_CUR unit8/sel6: [01, 01, 02, 00, 00, 00, 00, 00, 00] on /dev/video0"
        );
        assert_eq!(
            write_outcome_trace(8, 6, node, &Ok(())),
            "irlume: write to unit8/sel6 on /dev/video0 accepted"
        );
        assert!(
            !write_outcome_trace(8, 6, node, &Err(XuError::Unsupported)).contains("SET_CUR"),
            "the harnesses count SET_CUR lines as writes"
        );
        assert_eq!(
            write_outcome_trace(8, 6, node, &Err(XuError::Unsupported)),
            "irlume: write to unit8/sel6 on /dev/video0 failed: control not supported"
        );
        assert_eq!(
            read_trace(UVC_GET_CUR, 8, 6, &d1, &Ok(()), node),
            "irlume: GET_CUR unit8/sel6 size=9 on /dev/video0: [01, 01, 02, 00, 00, 00, 00, 00, 00]"
        );
        assert_eq!(
            read_trace(
                UVC_GET_LEN,
                8,
                6,
                &[0, 0],
                &Err(XuError::Unresponsive(libc::EPIPE)),
                node
            ),
            format!(
                "irlume: GET_LEN unit8/sel6 size=2 on /dev/video0 failed: camera did not answer ({})",
                std::io::Error::from_raw_os_error(libc::EPIPE)
            )
        );
        assert_eq!(
            read_trace(0x99, 8, 6, &[3], &Ok(()), node),
            "irlume: GET_0x99 unit8/sel6 size=1 on /dev/video0: [03]"
        );
        // A descriptor with no /proc link still names itself.
        assert_eq!(trace_node(-1), "fd -1");
    }

    /// The capture-evidence harness matches these lines exactly, so a reworded
    /// trace would turn its checks into ones that can never pass. Its expected
    /// lines are built here from the code that prints them, from the T480's D0
    /// and D1 values and its unit, with the harness's node placeholder, and
    /// the burst markers it counts are checked against their producers.
    #[test]
    fn the_capture_evidence_harness_expects_what_irlumed_prints() {
        let script = include_str!("../../../scripts/hardware/emitter-capture-evidence-test.sh");
        let d0 = [1, 1, 1, 0, 0, 0, 0, 0, 0];
        let d1 = [1, 1, 2, 0, 0, 0, 0, 0, 0];
        let node = "@NODE@";
        for (name, line) in [
            ("expected_write", write_trace(8, 6, &d1, node)),
            (
                "expected_accepted",
                write_outcome_trace(8, 6, node, &Ok(())),
            ),
            (
                "expected_readback",
                read_trace(UVC_GET_CUR, 8, 6, &d1, &Ok(()), node),
            ),
            ("expected_restore", write_trace(8, 6, &d0, node)),
        ] {
            assert!(
                script.contains(&format!("{name}=\"{line}\"")),
                "the harness no longer expects {line:?} as {name}"
            );
        }
        assert!(script.contains("model_override=8:6:1,1,2,0,0,0,0,0,0"));
        assert!(script.contains("model_d0=010101000000000000"));
        assert!(script.contains("model_d1=010102000000000000"));
        // The harness finds a write's outcome by the accepted line's prefix.
        assert!(write_outcome_trace(8, 6, node, &Err(XuError::Unsupported))
            .starts_with(&format!("irlume: write to unit8/sel6 on {node} ")));

        let proven = D1OpticalEvidence::from_sequence_means(&[
            (10, 10.0),
            (11, 41.0),
            (12, 11.0),
            (13, 40.0),
            (14, 9.0),
            (15, 42.0),
            (16, 10.0),
            (17, 41.0),
        ]);
        assert!(proven.to_string().ends_with(": D1 proven"));
        assert!(script.contains("d1_proven_suffix=\": D1 proven\""));
        assert!(script.contains("d1_line_prefix=\"[ir_d1] \""));
        let lib = include_str!("lib.rs");
        assert!(lib.contains(concat!("\"[ir_d1] ", "{}: {}\",")));
        assert!(lib.contains(concat!(
            "\"[ir] {}: YUYV clipping ceiling ",
            "{} for this burst\","
        )));
        assert!(script.contains("ceiling_line_prefix=\"[ir] \""));
        assert!(script.contains(&format!(
            "ceiling_suffix=\": YUYV clipping ceiling {} for this burst\"",
            crate::yuyv_exposure::YUYV_LIMITED_WHITE_LEVEL
        )));
        let src = include_str!("ir_emitter.rs");
        assert!(src.contains(concat!("\"write ", "completed\"")));
        assert!(script.contains("\"irlume: capture emitter write completed\""));
    }

    /// Keep the privileged invocation and its operator guidance in agreement.
    /// Raw capture can succeed even when emitter setup refuses an unreadable
    /// recovery journal. Video-group membership cannot read that root-private
    /// state, so the nightly must not advertise it as an alternative to sudo.
    #[test]
    fn the_emitter_gate_names_the_required_privilege() {
        let workflow = include_str!("../../../.github/workflows/hardware-suite.yml");
        assert!(
            workflow.contains("sudo -n env IRLUME_LOG_EMITTER_WRITES=1"),
            "the emitter invocation must carry its trace flag through noninteractive sudo"
        );
        assert!(
            workflow.contains("needs noninteractive sudo for burst_dump"),
            "the gate message must name the privilege used by the capture invocation"
        );
        assert!(
            !workflow.contains("Two remedies"),
            "video-group access alone cannot authorize recovery-journal inspection"
        );
    }

    use super::*;

    /// Build a fake /proc tree: `pids` maps a pid to (comm, fd-targets).
    fn fake_proc(tag: &str, pids: &[(u32, &str, &[&str])]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("irlume-fproc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (pid, comm, targets) in pids {
            let fd = root.join(pid.to_string()).join("fd");
            std::fs::create_dir_all(&fd).unwrap();
            std::fs::write(root.join(pid.to_string()).join("comm"), format!("{comm}\n")).unwrap();
            for (i, t) in targets.iter().enumerate() {
                std::os::unix::fs::symlink(t, fd.join(i.to_string())).unwrap();
            }
        }
        // Non-pid entries the scanner must skip, as the real /proc has.
        std::fs::create_dir_all(root.join("sys")).unwrap();
        root
    }

    /// A fake /proc tree, removed when the test ends whether it passed or
    /// not. `restore` names a subdirectory the test stripped the listing
    /// permission from: it goes back to 0o755 first, because a directory
    /// this uid cannot read cannot be traversed for removal either.
    struct Tree {
        root: std::path::PathBuf,
        restore: Option<std::path::PathBuf>,
    }

    impl Tree {
        fn new(root: std::path::PathBuf) -> Self {
            Self {
                root,
                restore: None,
            }
        }

        /// A tree whose `denied` subdirectory the test chmod'ed; the drop
        /// restores its listing permission before removing the tree.
        fn denied(root: std::path::PathBuf, denied: std::path::PathBuf) -> Self {
            Self {
                root,
                restore: Some(denied),
            }
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            if let Some(denied) = &self.restore {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(denied, std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn foreign_consumers_finds_other_processes_holding_the_node() {
        let tree = Tree::new(fake_proc(
            "basic",
            &[
                (1234, "chrome", &["/dev/video2", "/home/user/x.log"]),
                (5678, "bash", &["/dev/pts/0"]),
                (9999, "irlumed", &["/dev/video2"]), // self: must be excluded
            ],
        ));
        let root = &tree.root;
        let got = foreign_consumers(root, "/dev/video2", 9999);
        assert_eq!(got.consumers, vec![(1234, "chrome".to_string())]);
        // Everything in this tree was readable, so nothing was a blind spot.
        assert!(!got.permission_denied);
        // A different node has no foreign consumers here.
        assert!(foreign_consumers(root, "/dev/video0", 9999)
            .consumers
            .is_empty());
        // The self pid holding it is not "foreign".
        assert!(foreign_consumers(root, "/dev/video2", 1234).consumers.len() == 1);
    }

    /// Each consumer is named the way device text is shown (`holder_name`),
    /// and "?" stands for a name that is blank or cannot be read.
    #[test]
    fn foreign_consumers_name_each_consumer_as_device_text() {
        let tree = Tree::new(fake_proc(
            "names",
            &[
                (1234, "x", &["/dev/video2"]),
                (1235, "x", &["/dev/video2"]),
                (1236, "x", &["/dev/video2"]),
                (1237, "chrome", &["/dev/video2"]),
            ],
        ));
        let root = &tree.root;
        std::fs::write(root.join("1234").join("comm"), b"cam\x1b[31m<b>\x07\x9bx\n").unwrap();
        std::fs::write(root.join("1235").join("comm"), b"\x1b\x07\n").unwrap();
        std::fs::remove_file(root.join("1236").join("comm")).unwrap();
        let mut consumers = foreign_consumers(root, "/dev/video2", 9999).consumers;
        consumers.sort();
        assert_eq!(
            consumers,
            vec![
                (1234, "cam [31m<b> \u{FFFD}x".to_string()),
                (1235, "?".to_string()),
                (1236, "?".to_string()),
                (1237, "chrome".to_string()),
            ]
        );
    }

    #[test]
    fn foreign_consumers_fails_open_on_missing_or_odd_trees() {
        // A missing proc root, an empty dev, and a pid dir without fd/ must all
        // degrade to "no foreign consumers": the guard stands the emitter down
        // only on positive evidence, never on scan failure. None of these is a
        // permission DENIAL, so none may mark the scan incomplete either; that
        // bit carries "a process refused inspection", not "the tree was odd".
        let missing =
            foreign_consumers(std::path::Path::new("/nonexistent-proc"), "/dev/video2", 1);
        assert!(missing.consumers.is_empty());
        assert!(!missing.permission_denied);
        let tree = Tree::new(fake_proc("odd", &[(4321, "sleep", &[])]));
        let root = &tree.root;
        std::fs::remove_dir_all(root.join("4321").join("fd")).unwrap();
        let fdless = foreign_consumers(root, "/dev/video2", 1);
        assert!(fdless.consumers.is_empty());
        assert!(!fdless.permission_denied);
        assert_eq!(foreign_consumers(root, "", 1), ConsumerScan::default());
    }

    #[test]
    fn an_unlistable_fd_dir_marks_the_scan_incomplete_not_empty() {
        use std::os::unix::fs::PermissionsExt;
        // One process holds the node but its fd dir cannot be listed: the
        // shape a ptrace-gated /proc presents to the packaged daemon (#207).
        // The observation and its failure must stay distinct: consumers empty
        // AND permission_denied set, never a bare empty list.
        let root = fake_proc("denied-list", &[(4321, "chrome", &["/dev/video2"])]);
        let fd_dir = root.join("4321").join("fd");
        std::fs::set_permissions(&fd_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let tree = Tree::denied(root, fd_dir.clone());
        if std::fs::read_dir(&fd_dir).is_ok() {
            // A privileged run bypasses the denial this test constructs, so it
            // would prove nothing; say so instead of passing vacuously.
            eprintln!("not exercised: this uid bypasses directory permissions");
        } else {
            let scan = foreign_consumers(&tree.root, "/dev/video2", 1);
            assert!(scan.consumers.is_empty());
            assert!(
                scan.permission_denied,
                "a denied fd listing must mark the scan incomplete"
            );
        }
    }

    #[test]
    fn a_denied_readlink_marks_the_scan_incomplete() {
        use std::os::unix::fs::PermissionsExt;
        // r without x on the fd dir: the entry names list, their targets do
        // not resolve. Exercises the read_link arm, distinct from the
        // unlistable-dir arm above.
        let root = fake_proc("denied-link", &[(4321, "chrome", &["/dev/video2"])]);
        let fd_dir = root.join("4321").join("fd");
        std::fs::set_permissions(&fd_dir, std::fs::Permissions::from_mode(0o444)).unwrap();
        let tree = Tree::denied(root, fd_dir.clone());
        match std::fs::read_link(fd_dir.join("0")) {
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                let scan = foreign_consumers(&tree.root, "/dev/video2", 1);
                assert!(scan.consumers.is_empty());
                assert!(
                    scan.permission_denied,
                    "a denied readlink must mark the scan incomplete"
                );
            }
            _ => eprintln!("not exercised: this uid bypasses directory permissions"),
        }
    }

    #[test]
    fn a_blind_spot_alone_does_not_stand_the_emitter_down() {
        // The packaged daemon sees permission_denied on essentially every
        // scan; standing down on it would keep the emitter permanently dark.
        // Only a consumer the scan SAW stands the write down.
        let blind = ConsumerScan {
            consumers: vec![],
            permission_denied: true,
        };
        assert!(!blind.stands_down());
        let seen = ConsumerScan {
            consumers: vec![(1234, "chrome".to_string())],
            permission_denied: true,
        };
        assert!(seen.stands_down());
    }

    /// A caught signal must set the flag the measurement loop polls, and the
    /// guard must hand the signal back to whatever disposition it displaced.
    ///
    /// SIGINT is set to SIG_IGN around the whole test, so the re-raise on drop
    /// is a no-op instead of killing the test binary. That also makes the
    /// restore assertion real: SIG_IGN is what must come back.
    #[test]
    fn a_caught_signal_is_noted_and_then_handed_back() {
        // Signal dispositions are process-global, like the environment, so this
        // contends on the same lock rather than racing the tests that flip env
        // vars while this one is swapping handlers.
        let _lock = crate::testenv::env_lock();

        // SAFETY: every sigaction below is fully initialised before use.
        unsafe {
            let mut ignore: libc::sigaction = std::mem::zeroed();
            ignore.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut ignore.sa_mask);
            let mut before: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(libc::SIGINT, &ignore, &mut before), 0);

            {
                let _guard = AbortOnSignal::install();
                assert!(!abort_requested(), "nothing raised yet");
                assert_eq!(libc::raise(libc::SIGINT), 0);
                assert!(
                    abort_requested(),
                    "the handler must record the signal for the measurement loop to see"
                );
            } // drop restores SIG_IGN, then re-raises into it

            let mut after: libc::sigaction = std::mem::zeroed();
            assert_eq!(
                libc::sigaction(libc::SIGINT, std::ptr::null(), &mut after),
                0
            );
            assert_eq!(
                after.sa_sigaction,
                libc::SIG_IGN,
                "the guard must put the previous disposition back"
            );
            assert!(
                !abort_requested(),
                "the flag must not leak into the next run"
            );

            libc::sigaction(libc::SIGINT, &before, std::ptr::null_mut());
        }
    }

    /// Every outcome, and what each one lets the two callers do.
    ///
    /// Written as one exhaustive table rather than a test per variant because
    /// the defect was not a wrong answer for one case: `enable` did not ask the
    /// question at all, logged "nothing further will be written to it", and then
    /// wrote to that same unit and selector on the next line. A table makes
    /// adding a variant without deciding its policy impossible to miss.
    #[test]
    fn each_recovery_outcome_decides_what_the_callers_may_do() {
        // (outcome, may capture write, blocks discovery, is logged)
        let table = [
            (RecoveryOutcome::NothingPending, true, false, false),
            (RecoveryOutcome::ForAnotherCamera, true, false, false),
            (RecoveryOutcome::AlreadyRestored, true, false, true),
            (
                RecoveryOutcome::Restored {
                    unit: 14,
                    selector: 6,
                },
                true,
                false,
                true,
            ),
            // The camera is provably right and only the store is wrong, so a
            // capture proceeds; discovery cannot, because its first act is to
            // write a record into that same store.
            (
                RecoveryOutcome::RestoredRecordKept("read-only fs".into()),
                true,
                true,
                true,
            ),
            // Silent: a setup run in flight is ordinary, and it is about to
            // resolve its own record. It still stops both writers.
            (
                RecoveryOutcome::OwnerStillRunning { pid: 1234 },
                false,
                true,
                false,
            ),
            (
                RecoveryOutcome::Unresolved("3 attempts did not take".into()),
                false,
                true,
                true,
            ),
            // The journal state was never examined (lock unavailable). Loud,
            // and it stops both writers: a process that cannot check cannot
            // know the camera is safe to write to. Distinct from Unresolved
            // because its message asserts nothing about records (#210).
            (
                RecoveryOutcome::Unchecked("lock the camera: permission denied".into()),
                false,
                true,
                true,
            ),
            // Another irlume process holds this camera. Silent, and it stops
            // both writers: it is being looked after already.
            (RecoveryOutcome::Busy, false, true, false),
            // A same-model record this run cannot confirm belongs here.
            (
                RecoveryOutcome::Unconfirmed {
                    unit: 14,
                    selector: 6,
                    original: "010301".into(),
                    recorded_at: "/devices/pci0000:00/0000:00:14.0/usb3/3-5".into(),
                },
                false,
                true,
                true,
            ),
        ];

        // The comment above this test used to claim a table made "adding a
        // variant without deciding its policy impossible to miss", and then two
        // variants were added and missed exactly that way. A comment cannot
        // enforce anything. This match can: it is exhaustive, so a new variant
        // stops the crate compiling until somebody writes down what it means.
        fn stated_policy(outcome: &RecoveryOutcome) -> (bool, bool) {
            match outcome {
                RecoveryOutcome::NothingPending => (true, false),
                RecoveryOutcome::ForAnotherCamera => (true, false),
                RecoveryOutcome::AlreadyRestored => (true, false),
                RecoveryOutcome::Restored { .. } => (true, false),
                RecoveryOutcome::RestoredRecordKept(_) => (true, true),
                RecoveryOutcome::OwnerStillRunning { .. } => (false, true),
                RecoveryOutcome::Busy => (false, true),
                RecoveryOutcome::Unchecked(_) => (false, true),
                RecoveryOutcome::Unresolved(_) => (false, true),
                RecoveryOutcome::Unconfirmed { .. } => (false, true),
            }
        }
        for (outcome, may_write, blocks, _) in &table {
            assert_eq!(
                stated_policy(outcome),
                (*may_write, *blocks),
                "the table and the exhaustive statement disagree for {outcome:?}"
            );
        }
        for (outcome, may_write, blocks, logged) in table {
            assert_eq!(
                outcome.permits_capture_write(),
                may_write,
                "capture policy for {outcome:?}"
            );
            assert_eq!(
                outcome.blocks_discovery(),
                blocks,
                "discovery policy for {outcome:?}"
            );
            assert_eq!(
                outcome.message().is_some(),
                logged,
                "logging for {outcome:?}"
            );
        }
    }

    /// Drive one whole `try_documented_control` run against a stand-in camera.
    ///
    /// Returns the ordered request log and the value the control ends up
    /// holding. `IRLUME_STATE_DIR` points at a scratch directory so the undo
    /// record is real.
    fn run_discovery<M: Into<SetupMeasurement>>(
        camera: fake_camera::Camera,
        tag: &str,
        measure: impl FnMut() -> Option<M>,
    ) -> (
        std::result::Result<Attempt, TryFailure>,
        Vec<fake_camera::Request>,
        Vec<u8>,
        std::path::PathBuf,
    ) {
        run_discovery_guarded(camera, tag, measure, || Ok(()))
    }

    fn run_discovery_guarded<M: Into<SetupMeasurement>>(
        camera: fake_camera::Camera,
        tag: &str,
        mut measure: impl FnMut() -> Option<M>,
        mut guard: impl FnMut() -> Result<(), String>,
    ) -> (
        std::result::Result<Attempt, TryFailure>,
        Vec<fake_camera::Request>,
        Vec<u8>,
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!("irlume-discovery-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _fake = fake_camera::install(camera);
        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");
        // fd is never reached: the fake intercepts before the ioctl.
        let kind = if selector == crate::uvc_descriptor::MSXU_IR_TORCH {
            DocumentedEmitterKind::MsIrTorch
        } else {
            DocumentedEmitterKind::MsFaceAuth
        };
        let mut measure_with_evidence = || measure().map(Into::into);
        let outcome = try_documented_control(
            -1,
            &id,
            ms.unit_id,
            selector,
            kind,
            &mut measure_with_evidence,
            &mut guard,
        );
        (outcome, fake_camera::log(), fake_camera::current(), dir)
    }

    /// An opaque three-byte control for the raw write/journal tests. It is not
    /// a complete Face Authentication control; protocol tests use the fixture below.
    fn a_working_camera() -> fake_camera::Camera {
        fake_camera::Camera {
            current: vec![1, 3, 1],
            len: 3,
            // D0 get + D1 set, and none of the disabled bits.
            info: 0b0000_0011,
            def: vec![1, 3, 1],
            max: vec![1, 3, 3],
            min: vec![0, 0, 0],
            res: vec![1, 1, 1],
            ..Default::default()
        }
    }

    /// The full nine-byte Face Authentication control measured on both built-in
    /// table cameras: one interface and seven flag bytes, not a compact prefix.
    fn a_face_auth_camera() -> fake_camera::Camera {
        fake_camera::Camera {
            current: vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            len: 9,
            def: vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            max: vec![1, 3, 3, 0, 0, 0, 0, 0, 0],
            min: vec![0; 9],
            res: vec![0; 9],
            ..a_working_camera()
        }
    }

    fn optical_burst(means: &[f32]) -> SetupMeasurement {
        let observations: Vec<(u32, f32)> = (10u32..).zip(means.iter().copied()).collect();
        SetupMeasurement::with_d1_evidence(
            means.iter().copied().reduce(f32::max).expect("non-empty"),
            D1OpticalEvidence::from_sequence_means(&observations),
            None,
        )
    }

    fn optically_proven_d1_triplet() -> [SetupMeasurement; 3] {
        [
            optical_burst(&[10.0; 8]),
            optical_burst(&[10.0, 40.0, 11.0, 41.0, 9.0, 39.0, 10.0, 40.0]),
            optical_burst(&[10.0; 8]),
        ]
    }

    /// A weak scene is an observation gap, not evidence that a documented D1
    /// control is unusable. This reproduces the ASUS setup result from #492:
    /// the device-derived value is accepted, read back, and exactly restored,
    /// but the short optical window moves only four brightness points.
    #[test]
    fn weak_reflection_is_inconclusive_not_no_usable_control() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-discovery-weak-reflection-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let _fake = fake_camera::install(a_face_auth_camera());
        let id = identity(0x3277, 0x0059);
        let mut readings = [48.0, 52.0, 48.0].into_iter();
        let mut permit = || Ok(());

        let error = discover(-1, &id, &mut || readings.next(), &mut permit)
            .expect_err("weak optical evidence must not publish a configuration");

        assert!(
            !matches!(error, DiscoveryError::NoUsableControl { .. }),
            "a scene-dependent miss must not classify the advertised control as unusable: {error}"
        );
        let message = error.to_string();
        assert!(message.contains("inconclusive"), "{message}");
        assert!(!message.contains("no usable emitter control"), "{message}");
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the exact original value must be restored"
        );
        let sets = fake_camera::log()
            .iter()
            .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(
            sets, 2,
            "only exploratory apply and exact restore may be sent"
        );
        let records = std::fs::read_dir(dir.join("ir-emitter-journal"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);
        assert_eq!(records, 0, "a confirmed restore must clear the journal");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An accepted SET_CUR is not proof that D1 became current. No frame
    /// captured after a write the camera ignored may be interpreted as D1
    /// evidence, and the exact pre-test value still has to be verified before
    /// the undo record is cleared.
    #[test]
    fn exploratory_d1_is_read_back_before_any_d1_measurement() {
        let _lock = crate::testenv::env_lock();
        let mut camera = a_face_auth_camera();
        camera.ignore_set_at = Some(1);
        let mut measurements: usize = 0;

        let (outcome, log, current, dir) = run_discovery(camera, "exploratory-readback", || {
            measurements += 1;
            Some([10.0, 40.0, 10.0][measurements.saturating_sub(1).min(2)])
        });

        assert!(matches!(outcome, Ok(Attempt::NotUsable(_))), "{outcome:?}");
        assert_eq!(
            measurements, 1,
            "only the pre-write baseline may be measured when D1 was not retained"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the exact original remains active"
        );
        assert!(
            log.windows(2).any(|requests| matches!(
                requests,
                [
                    fake_camera::Request::Set(value),
                    fake_camera::Request::Get { query: UVC_GET_CUR, .. }
                ] if value == &[1, 3, 2, 0, 0, 0, 0, 0, 0]
            )),
            "the exploratory write must be read back immediately: {log:?}"
        );
        let records = std::fs::read_dir(dir.join("ir-emitter-journal"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);
        assert_eq!(records, 0, "the unchanged original resolves the journal");
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Brightening that does not reverse with the control is compatible with
    /// ambient or exposure drift. It must neither prove D1 nor condemn a
    /// documented control that was safely restored.
    #[test]
    fn independent_brightness_drift_is_inconclusive_not_unusable() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-discovery-independent-drift-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let _fake = fake_camera::install(a_face_auth_camera());
        let id = identity(0x3277, 0x0059);
        let mut readings = [10.0, 40.0, 35.0].into_iter();
        let mut permit = || Ok(());

        let error = discover(-1, &id, &mut || readings.next(), &mut permit)
            .expect_err("a change independent of the control must not be published");

        assert!(
            matches!(error, DiscoveryError::Inconclusive { .. }),
            "ambient or exposure drift is an evidence gap, not an unusable control: {error}"
        );
        let message = error.to_string();
        assert!(message.contains("stayed bright"), "{message}");
        assert_eq!(fake_camera::current(), vec![1, 3, 1, 0, 0, 0, 0, 0, 0]);
        let sets = fake_camera::log()
            .iter()
            .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(sets, 2, "drift permits only exploratory apply and restore");
        let records = std::fs::read_dir(dir.join("ir-emitter-journal"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);
        assert_eq!(records, 0, "a confirmed restore clears the journal");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Even a reversible max-brightness triplet can be an exposure transient.
    /// Face Authentication D1 has a stronger optical signature available:
    /// alternative-frame periodicity. Without that within-burst evidence the
    /// safe result is inconclusive, not a persisted control.
    #[test]
    fn one_reversible_brightness_triplet_does_not_prove_d1() {
        let _lock = crate::testenv::env_lock();
        let mut brightness = [10.0f32, 40.0, 10.0].into_iter();

        let (outcome, log, current, dir) =
            run_discovery(a_face_auth_camera(), "one-triplet", || brightness.next());

        assert!(
            matches!(outcome, Ok(Attempt::Inconclusive(_))),
            "a triplet without alternating-frame evidence must not prove D1: {outcome:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the exact original is restored"
        );
        assert_eq!(
            log.iter()
                .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
                .count(),
            2,
            "an inconclusive run does not perform the final application"
        );
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A weak change in the burst maximum can still contain strong, stable D1
    /// phase contrast. This is the metadata-absent success path requested by
    /// #492: the phase appears only while the read-back-confirmed D1 value is
    /// active and disappears after the exact original is restored.
    #[test]
    fn control_correlated_optical_periodicity_proves_d1_without_metadata() {
        let _lock = crate::testenv::env_lock();
        let mut measurements = [
            optical_burst(&[48.0; 8]),
            optical_burst(&[30.0, 55.0, 29.0, 54.0, 31.0, 56.0, 30.0, 55.0]),
            optical_burst(&[48.0; 8]),
        ]
        .into_iter();

        let (outcome, log, current, dir) =
            run_discovery(a_face_auth_camera(), "optical-periodicity", || {
                measurements.next()
            });

        assert!(matches!(outcome, Ok(Attempt::Lit(..))), "{outcome:?}");
        assert_eq!(
            current,
            vec![1, 3, 2, 0, 0, 0, 0, 0, 0],
            "proven D1 remains applied"
        );
        assert_eq!(
            log.iter()
                .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
                .count(),
            3,
            "proof still uses exploratory apply, exact restore, and final apply"
        );
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "Did not prove D1" includes malformed observations and therefore cannot
    /// stand in for positive evidence that D1 was absent. Both sides of the
    /// transition must be continuous before an applied burst can be called
    /// control-correlated.
    #[test]
    fn discontinuous_optical_baseline_cannot_prove_control_correlation() {
        let _lock = crate::testenv::env_lock();
        let invalid_baseline = SetupMeasurement::with_d1_evidence(
            10.0,
            D1OpticalEvidence::from_sequence_means(&[
                (10, 10.0),
                (11, 10.0),
                (12, 10.0),
                (13, 10.0),
                (10_014, 10.0),
                (10_015, 10.0),
                (10_016, 10.0),
                (10_017, 10.0),
            ]),
            None,
        );
        let mut measurements = [
            invalid_baseline,
            optical_burst(&[10.0, 40.0, 11.0, 41.0, 9.0, 39.0, 10.0, 40.0]),
            optical_burst(&[10.0; 8]),
        ]
        .into_iter();

        let (outcome, _log, current, dir) =
            run_discovery(a_face_auth_camera(), "optical-invalid-baseline", || {
                measurements.next()
            });

        assert!(
            matches!(outcome, Ok(Attempt::Inconclusive(_))),
            "{outcome:?}"
        );
        assert_eq!(current, vec![1, 3, 1, 0, 0, 0, 0, 0, 0]);
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subthreshold_periodicity_is_ambiguous_not_affirmative_d1_off() {
        let _lock = crate::testenv::env_lock();
        let weak_periodic = optical_burst(&[10.0, 29.0, 10.0, 29.0, 10.0, 29.0, 10.0, 29.0]);
        let mut measurements = [
            weak_periodic,
            optical_burst(&[10.0, 40.0, 10.0, 40.0, 10.0, 40.0, 10.0, 40.0]),
            weak_periodic,
        ]
        .into_iter();

        let (outcome, _log, current, dir) =
            run_discovery(a_face_auth_camera(), "optical-ambiguous-baseline", || {
                measurements.next()
            });

        assert!(
            matches!(outcome, Ok(Attempt::Inconclusive(_))),
            "{outcome:?}"
        );
        assert_eq!(current, vec![1, 3, 1, 0, 0, 0, 0, 0, 0]);
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discontinuous_metadata_baseline_cannot_prove_control_correlation() {
        let _lock = crate::testenv::env_lock();
        let invalid_d0 = D1MetadataEvidence::from_sequence_flags(&[
            (10, Some(false)),
            (11, Some(false)),
            (12, Some(false)),
            (13, Some(false)),
            (10_014, Some(false)),
            (10_015, Some(false)),
        ]);
        let d1 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(true),
            Some(false),
            Some(true),
            Some(false),
            Some(true),
        ]);
        let d0 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        ]);
        let mut measurements = [
            SetupMeasurement::with_d1_metadata(10.0, invalid_d0),
            SetupMeasurement::with_d1_metadata(40.0, d1),
            SetupMeasurement::with_d1_metadata(10.0, d0),
        ]
        .into_iter();

        let (outcome, _log, current, dir) =
            run_discovery(a_face_auth_camera(), "metadata-invalid-baseline", || {
                measurements.next()
            });

        assert!(
            matches!(outcome, Ok(Attempt::Inconclusive(_))),
            "{outcome:?}"
        );
        assert_eq!(current, vec![1, 3, 1, 0, 0, 0, 0, 0, 0]);
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Microsoft D1 metadata can prove the alternating mode even when the
    /// scene is too weak for the optical heuristic. The proof remains labelled
    /// as metadata evidence; it does not claim to have measured photons.
    #[test]
    fn d1_metadata_proves_setup_when_optical_lift_is_weak() {
        let _lock = crate::testenv::env_lock();
        let d1 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(true),
            None,
            Some(true),
            Some(false),
            Some(true),
        ]);
        let d0 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        ]);
        let mut measurements = [
            SetupMeasurement::with_d1_metadata(48.0, d0),
            SetupMeasurement::with_d1_metadata(52.0, d1),
            SetupMeasurement::with_d1_metadata(48.0, d0),
        ]
        .into_iter();

        let (outcome, log, current, dir) =
            run_discovery(a_face_auth_camera(), "metadata-proves-weak-optical", || {
                measurements.next()
            });

        assert!(matches!(outcome, Ok(Attempt::Lit(..))), "{outcome:?}");
        assert_eq!(
            measurements.len(),
            0,
            "metadata success must observe baseline, applied D1, and exact restore"
        );
        assert_eq!(
            current,
            vec![1, 3, 2, 0, 0, 0, 0, 0, 0],
            "proven D1 is left applied"
        );
        let sets = log
            .iter()
            .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(
            sets, 3,
            "metadata proof still performs exploratory apply, exact restore, and final apply"
        );
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An alternating metadata stream that predates the exploratory write is
    /// not evidence that this selector caused D1. This can happen when another
    /// interface or firmware-owned mode is already producing illumination
    /// records while the queried control reports a different value.
    #[test]
    fn metadata_alternation_must_begin_with_the_control_transition() {
        let _lock = crate::testenv::env_lock();
        let d1 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(true),
            Some(false),
            Some(true),
            Some(false),
            Some(true),
        ]);
        let d0 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        ]);
        let mut measurements = [
            SetupMeasurement::with_d1_metadata(48.0, d1),
            SetupMeasurement::with_d1_metadata(52.0, d1),
            SetupMeasurement::with_d1_metadata(48.0, d0),
        ]
        .into_iter();

        let (outcome, log, current, dir) =
            run_discovery(a_face_auth_camera(), "metadata-predates-control", || {
                measurements.next()
            });

        assert!(
            matches!(outcome, Ok(Attempt::Inconclusive(_))),
            "pre-existing alternation cannot prove this selector: {outcome:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the exact original is restored"
        );
        let sets = log
            .iter()
            .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(sets, 2, "inconclusive metadata may only apply and restore");
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Once the camera supplies enough metadata to contradict D1, a reversible
    /// brightness swing cannot erase that contradiction. The result needs a
    /// better observation, not a persisted mode with dishonest provenance.
    #[test]
    fn contradictory_d1_metadata_cannot_be_overridden_by_optical_lift() {
        let _lock = crate::testenv::env_lock();
        let contradictory = D1MetadataEvidence::from_lit_flags(&[
            Some(true),
            Some(true),
            Some(true),
            Some(true),
            Some(true),
            Some(true),
        ]);
        let mut measurements = [
            SetupMeasurement::optical(10.0),
            SetupMeasurement::with_d1_metadata(40.0, contradictory),
            SetupMeasurement::optical(10.0),
        ]
        .into_iter();

        let (outcome, log, current, dir) =
            run_discovery(a_face_auth_camera(), "metadata-contradicts-optical", || {
                measurements.next()
            });

        assert!(
            matches!(outcome, Ok(Attempt::Inconclusive(_))),
            "{outcome:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the exact original is restored"
        );
        let sets = log
            .iter()
            .filter(|request| matches!(request, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(sets, 2, "a contradiction may only apply and restore");
        let records = std::fs::read_dir(dir.join("ir-emitter-journal"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);
        assert_eq!(records, 0, "the confirmed restore clears the journal");
        drop(outcome);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_default_proof_reads_validated_current_default_without_writes() {
        let _lock = crate::testenv::env_lock();
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 2, 2, 0, 0, 0, 0, 0, 0],
            def: vec![1, 2, 2, 0, 0, 0, 0, 0, 0],
            max: vec![1, 2, 3, 0, 0, 0, 0, 0, 0],
            len: 9,
            info: 3,
            ..Default::default()
        });
        let control = read_capture_default(-1, &identity(0x046d, 0x085e))
            .unwrap()
            .unwrap();
        assert_eq!(control.payload, vec![1, 2, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(fake_camera::current(), vec![1, 2, 2, 0, 0, 0, 0, 0, 0]);
        let log = fake_camera::log();
        assert_eq!(
            log.iter()
                .filter(|r| matches!(
                    r,
                    fake_camera::Request::Get {
                        query: UVC_GET_CUR,
                        ..
                    }
                ))
                .count(),
            2
        );
        assert!(log
            .iter()
            .all(|r| matches!(r, fake_camera::Request::Get { .. })));
    }

    /// ADR-0031 §4, Amendment 2026-10-14: a verified device default is not
    /// lit, owns and restores nothing, and stays active only while the camera
    /// still reads back the verified D1 value; every other backend reports
    /// nothing.
    #[test]
    fn a_verified_device_default_holds_only_while_the_control_reads_it_back() {
        let _lock = crate::testenv::env_lock();
        let held = vec![1, 2, 2, 0, 0, 0, 0, 0, 0];
        let verified = |payload: Vec<u8>| {
            StreamMode::new(Box::new(VerifiedDefaultMode {
                mode: UvcMode {
                    handle: None,
                    unit: 8,
                    selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                    restore: Vec::new(),
                    applied: Vec::new(),
                    armed: false,
                    active: false,
                    record: None,
                    _lock: None,
                },
                payload,
            }))
        };
        let _fake = fake_camera::install(fake_camera::Camera {
            current: held.clone(),
            len: 9,
            info: 3,
            ..Default::default()
        });
        let mut mode = verified(held.clone());
        assert!(mode.still_active());
        assert!(!mode.lit());
        assert!(!mode.owns_restore());
        assert!(mode.restore().is_ok());
        fake_camera::set_current(vec![1, 2, 1, 0, 0, 0, 0, 0, 0]);
        assert!(
            !mode.still_active(),
            "a control moved to D0 is no longer verified"
        );
        assert!(!StreamMode::inert().still_active());
    }

    /// The D1 entry must name the attested streaming interface, select D1
    /// alone and carry no reserved bits.
    #[test]
    fn the_d1_entry_must_name_the_attested_streaming_interface() {
        let payload = [2, 1, 2, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0, 0, 0, 0];
        assert!(payload_selects_d1_for(&payload, 1));
        assert!(!payload_selects_d1_for(&payload, 3), "interface 3 is in D0");
        assert!(
            !payload_selects_d1_for(&payload, 2),
            "interface 2 is not listed"
        );
        assert!(
            !payload_selects_d1_for(&[1, 1, 3, 0, 0, 0, 0, 0, 0], 1),
            "D0 and D1 together"
        );
        assert!(
            !payload_selects_d1_for(&[1, 1, 4, 0, 0, 0, 0, 0, 0], 1),
            "D2 is not D1"
        );
        assert!(
            !payload_selects_d1_for(&[1, 1, 2, 0, 0, 0, 0, 0, 1], 1),
            "reserved bits set"
        );
        assert!(
            !payload_selects_d1_for(&[2, 1, 0, 0, 0, 0, 0, 0, 0], 1),
            "a truncated list"
        );
        assert!(!payload_selects_d1_for(&[], 1));
    }

    /// The proof runs in normal operation only when the session asks for it,
    /// and still never after a configured or known control, an explicit off,
    /// a foreign owner or an unchecked recovery; only an attested YUYV IR
    /// session asks, at open and at recovery, and only its burst
    /// qualification reads the answer.
    #[test]
    fn only_attested_yuyv_sessions_ask_for_the_device_default_proof() {
        let emitter = include_str!("ir_emitter.rs");
        assert!(emitter.contains("if can_prove_default && (tracing || prove_device_default) {"));
        let lib = include_str!("lib.rs");
        let production = &lib[..lib.find("\nmod tests {").expect("tests module")];
        assert_eq!(
            production.matches("format_evidence.is_some(),\n").count(),
            2,
            "the session open and its recovery ask"
        );
        assert_eq!(
            production
                .matches("enable_ir_emitter_privacy_bounded(")
                .count(),
            5,
            "the helper and its four callers"
        );
        assert!(production.contains(
            "let emitter_before = self.cam.format_evidence.is_some() && self._mode.still_active();"
        ));
        assert!(production
            .contains("let emitter_active = emitter_before && self._mode.still_active();"));
        assert!(emitter.contains("if prove_device_default && bound {"));
    }

    #[test]
    fn capture_default_proof_requires_an_advertised_microsoft_control() {
        let _lock = crate::testenv::env_lock();
        let _fake = fake_camera::install(fake_camera::Camera::default());
        let mut id = identity(0x046d, 0x085e);
        id.descriptors.clear();
        assert!(read_capture_default(-1, &id).unwrap().is_none());
        assert!(fake_camera::log().is_empty());
    }

    #[test]
    fn capture_default_proof_marker_has_both_consumers() {
        let marker = concat!("irlume: capture emitter ", "device default verified");
        for consumer in [
            include_str!("../../../.github/workflows/hardware-suite.yml"),
            include_str!("../../../scripts/ci/irlume-ci-capture.py"),
        ] {
            assert!(consumer.contains(marker));
        }
        let producer = concat!(
            "eprintln!(\"irlume: capture emitter ",
            "device default verified\")"
        );
        assert!(include_str!("ir_emitter.rs").contains(producer));
    }

    #[test]
    fn capture_default_proof_refuses_unverified_or_changing_state() {
        let _lock = crate::testenv::env_lock();
        for case in 0..6 {
            let mut camera = fake_camera::Camera {
                current: vec![1, 2, 2, 0, 0, 0, 0, 0, 0],
                def: vec![1, 2, 2, 0, 0, 0, 0, 0, 0],
                max: vec![1, 2, 3, 0, 0, 0, 0, 0, 0],
                len: 9,
                info: 3,
                ..Default::default()
            };
            match case {
                0 => camera.def[2] = 1, // active, but not the default
                1 => camera.current[2] = 1,
                2 => camera.max[2] = 5,  // D2 is not D1
                3 => camera.info = 0x23, // disabled by commit state
                4 => camera.change_after_gets = Some((1, vec![1, 2, 1, 0, 0, 0, 0, 0, 0])),
                _ => camera.fail_get_cur = Some(libc::EIO),
            }
            let _fake = fake_camera::install(camera);
            assert!(
                read_capture_default(-1, &identity(0x046d, 0x085e))
                    .ok()
                    .flatten()
                    .is_none(),
                "case {case}"
            );
            assert!(fake_camera::log()
                .iter()
                .all(|r| matches!(r, fake_camera::Request::Get { .. })));
        }
    }

    #[test]
    fn capture_default_proof_is_never_a_fallback_for_a_write_or_recovery_failure() {
        let control = EmitterControl {
            unit: 14,
            selector: 6,
            payload: vec![1, 2, 2],
        };
        for action in [
            CaptureAction::KnownPayload(control.clone()),
            CaptureAction::Override(control),
            CaptureAction::DeviceDefault {
                unit: 14,
                selector: 6,
            },
        ] {
            assert!(!default_proof_allowed(
                &RecoveryOutcome::NothingPending,
                &action
            ));
        }
        for recovery in [
            RecoveryOutcome::Busy,
            RecoveryOutcome::Unchecked("fixture".into()),
            RecoveryOutcome::Unresolved("fixture".into()),
            RecoveryOutcome::OwnerStillRunning { pid: 1 },
            RecoveryOutcome::Restored {
                unit: 14,
                selector: 6,
            },
        ] {
            assert!(!default_proof_allowed(&recovery, &CaptureAction::Nothing));
        }
        assert!(default_proof_allowed(
            &RecoveryOutcome::NothingPending,
            &CaptureAction::Nothing
        ));
    }

    /// Microsoft's Face Authentication control permits a dedicated IR
    /// interface to declare D1 as its default. The BRIO 046d:085e does exactly
    /// that after a USB reset: interface 2 is already in alternative-frame
    /// illumination mode before the host sends anything.
    ///
    /// Setup must recognise that documented ready state without manufacturing
    /// evidence by rewriting the same bytes. In particular, measurement,
    /// `SET_CUR`, and the undo journal all belong only to an exploratory change.
    #[test]
    fn a_face_auth_d1_device_default_is_already_active_without_a_write() {
        let _lock = crate::testenv::env_lock();
        let camera = fake_camera::Camera {
            current: vec![1, 2, 0b010, 0, 0, 0, 0, 0, 0],
            len: 9,
            info: 0b0000_0011,
            def: vec![1, 2, 0b010, 0, 0, 0, 0, 0, 0],
            max: vec![1, 2, 0b011, 0, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        let mut measurements = 0;
        let (outcome, log, current, dir) = run_discovery(camera, "d1-default", || {
            measurements += 1;
            Some(50.0)
        });

        assert!(matches!(
            outcome,
            Ok(Attempt::ActiveByDeviceDefault(EmitterControl {
                unit: 14,
                selector: 6,
                payload,
            })) if payload == vec![1, 2, 0b010, 0, 0, 0, 0, 0, 0]
        ));
        assert_eq!(
            measurements, 0,
            "an unchanged device default needs no optical experiment"
        );
        assert_eq!(current, vec![1, 2, 0b010, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            log,
            vec![
                fake_camera::Request::Get {
                    query: UVC_GET_INFO,
                    size: 1,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_LEN,
                    size: 2,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_CUR,
                    size: 9,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_DEF,
                    size: 9,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_MAX,
                    size: 9,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_CUR,
                    size: 9,
                },
            ],
            "the ready path must contain reads only"
        );
        assert!(
            !dir.exists(),
            "a path that changed nothing must not create an undo journal"
        );
    }

    /// A dual-purpose interface defaults to D0. If its current value is D1,
    /// another client may own that transient state; matching the value setup
    /// would choose does not make it irlume's device-default success.
    #[test]
    fn a_transient_face_auth_d1_is_not_promoted_to_device_default_success() {
        let _lock = crate::testenv::env_lock();
        let camera = fake_camera::Camera {
            current: vec![1, 3, 0b010, 0, 0, 0, 0, 0, 0],
            len: 9,
            info: 0b0000_0011,
            def: vec![1, 3, 0b001, 0, 0, 0, 0, 0, 0],
            max: vec![1, 3, 0b011, 0, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        let mut measurements = 0;
        let (outcome, log, current, dir) = run_discovery(camera, "transient-d1", || {
            measurements += 1;
            Some(50.0)
        });

        assert!(matches!(outcome, Ok(Attempt::AlreadyApplied)));
        assert_eq!(measurements, 0);
        assert_eq!(current, vec![1, 3, 0b010, 0, 0, 0, 0, 0, 0]);
        assert!(
            log.iter()
                .all(|request| !matches!(request, fake_camera::Request::Set(_))),
            "another client's matching value must not be rewritten"
        );
        assert!(!dir.exists());
    }

    /// The undo record is on disk, complete and correct, AT THE MOMENT the first
    /// byte reaches the camera.
    ///
    /// Asserted from inside the interception of that write, because no check
    /// made afterwards can tell "saved before the write" from "saved after it".
    /// The first version of this test looked at the store when the run was over
    /// and would have passed with `ExploratoryWrite::open` moved below
    /// `apply_exploratory`, which is precisely the crash window this module
    /// exists to close. Review caught that; the mutant is in the harness now.
    #[test]
    fn the_undo_record_is_on_disk_before_the_first_write() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-discovery-record-first");
        let _ = std::fs::remove_dir_all(&dir);

        let expected = {
            // Same env the run will use, so the path resolves identically.
            let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
            let id = identity(0x3277, 0x0059);
            crate::emitter_journal::record_path(&crate::emitter_journal::filing_key(&id))
        };

        let mut camera = a_face_auth_camera();
        camera.at_first_write = Some(Box::new(move || {
            let body = std::fs::read_to_string(&expected)
                .map_err(|e| format!("no record at {} yet: {e}", expected.display()))?;
            let record: crate::emitter_journal::PendingWrite = serde_json::from_str(&body)
                .map_err(|e| format!("the record is not complete json: {e}"))?;
            // The bytes that make it an undo record, not just a file.
            if record.original != "010301000000000000" {
                return Err(format!("original is {}", record.original));
            }
            Ok(())
        }));

        let mut brightness = optically_proven_d1_triplet().into_iter();
        let (outcome, log, _current, dir) =
            run_discovery(camera, "record-first", move || brightness.next());

        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::FailedPrecondition(_))),
            "the record must already be on disk when the camera is first written to: {log:?}"
        );
        assert!(
            log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "a run that never wrote proves nothing about ordering: {log:?}"
        );
        assert!(
            matches!(outcome, Ok(Attempt::Lit(..))),
            "the fixture must reach a successful discovery: {outcome:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock the process cannot take means the journal state was never
    /// examined; the outcome must SAY that, not fabricate a pending record.
    /// Every unprivileged dev-tool capture used to print "an emitter control
    /// ... was left changed by an interrupted setup" on machines whose
    /// journal directory did not even exist (#210).
    ///
    /// The blocking fixture is a regular FILE where the lock directory
    /// belongs: ENOTDIR stops root and CAP_DAC_OVERRIDE exactly like an
    /// unprivileged uid (the container suite uses the same trick), so this
    /// test has no privileged skip arm to pass vacuously through.
    #[test]
    fn an_untakeable_lock_reports_unchecked_never_a_phantom_record() {
        let _lock = crate::testenv::env_lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-unchecked-lockdir-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::write(&dir, b"not a directory").expect("blocking file");
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let id = identity(0x3277, 0x0059);
        let fd = non_uvc_fd();
        use std::os::unix::io::AsRawFd as _;
        let outcome = recover_pending_write(fd.as_raw_fd(), &id);
        assert!(
            matches!(outcome, RecoveryOutcome::Unchecked(_)),
            "a lock setup failure is a failure to OBSERVE, got {outcome:?}"
        );
        let msg = outcome.message().expect("unchecked is loud");
        assert!(msg.contains("could not check"), "{msg}");
        assert!(
            !msg.contains("was left changed"),
            "the message must not claim a record was observed: {msg}"
        );
        assert!(
            !msg.contains("recorded original"),
            "the message must not claim a record exists: {msg}"
        );
        // The daemon knows nothing was checked, so it must not claim the
        // process itself will sort it out; that wording predates the shared
        // lock and reads as "ignore this" today.
        assert!(!msg.contains("checks and recovers on its own"), "{msg}");
        assert!(!msg.contains("expected and harmless"), "{msg}");
        assert!(
            !outcome.permits_capture_write(),
            "refusing is the safe half"
        );
        assert!(outcome.blocks_discovery());
        std::fs::remove_file(&dir).expect("remove blocking file");
    }

    /// The read-side twin of the test above: a store that cannot be examined
    /// (an unprivileged tool hitting the 0700 root journal directory, made
    /// reachable once #542 let such tools past the lock) must report
    /// "could not check", never fabricate a recorded change. The blocking
    /// fixture is a regular FILE where the journal directory belongs: ENOTDIR
    /// stops root and CAP_DAC_OVERRIDE exactly like an unprivileged uid, so
    /// this test has no privileged skip arm.
    #[test]
    fn an_unexaminable_store_reports_unchecked_never_a_phantom_record() {
        let _lock = crate::testenv::env_lock();
        let state =
            std::env::temp_dir().join(format!("irlume-unreadable-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).expect("scratch state dir");
        std::fs::write(state.join("ir-emitter-journal"), b"not a directory")
            .expect("blocking file where the journal dir belongs");
        let _statedir = EnvGuard::set("IRLUME_STATE_DIR", &state);
        let lockdir = std::env::temp_dir().join(format!(
            "irlume-unreadable-store-locks-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&lockdir);
        crate::emitter_journal::create_safe_lock_dir(&lockdir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &lockdir);
        let id = identity(0x3277, 0x0059);
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::io::AsRawFd as _;
        let device = std::env::temp_dir().join(format!(
            "irlume-unreadable-store-device-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&device);
        let device_file = std::fs::File::create(&device).expect("device stand-in");
        device_file
            .set_permissions(std::fs::Permissions::from_mode(0o660))
            .expect("device mode");
        let fd = device_file.as_raw_fd();
        let outcome = recover_pending_write(fd, &id);
        assert!(
            matches!(outcome, RecoveryOutcome::Unchecked(_)),
            "an unreadable store is a failure to OBSERVE, got {outcome:?}"
        );
        let msg = outcome.message().expect("unchecked is loud");
        assert!(msg.contains("could not check"), "{msg}");
        assert!(msg.contains("cannot examine the store"), "{msg}");
        assert!(
            !msg.contains("was left changed"),
            "the message must not claim a record was observed: {msg}"
        );
        assert!(
            !outcome.permits_capture_write(),
            "refusing is the safe half"
        );
        assert!(outcome.blocks_discovery());
        let _ = std::fs::remove_dir_all(&state);
        let _ = std::fs::remove_dir_all(&lockdir);
    }

    /// A camera that says "yes" to the final write but holds something else
    /// must not have its undo data deleted.
    ///
    /// `commit` used to clear on the strength of the `SET_CUR` returning
    /// success, which is precisely the assumption the rest of this module
    /// refuses to make. `ir_emitter.conf` stores coordinates and no payload, so
    /// once the record is gone nothing holds the original bytes at all.
    #[test]
    fn a_final_write_the_camera_did_not_take_keeps_the_undo_record() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-commit-readback");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let _fake = fake_camera::install(a_working_camera());
        let mut pending =
            ExploratoryWrite::open(-1, &id, ms.unit_id, selector, 3, &[1, 3, 1], &[1, 3, 2])
                .expect("open the record");
        pending
            .apply_exploratory(&[1, 3, 2])
            .expect("the fake accepts the write");

        // The camera quietly holds something else. The fake's GET_CUR follows an
        // accepted SET_CUR, so this is forced directly.
        fake_camera::set_current(vec![1, 3, 3]);

        let err = pending
            .confirm_applied()
            .expect_err("an unconfirmed control must not be accepted");
        assert!(err.contains("[01, 03, 03]"), "{err}");
        assert!(
            !pending.resolved,
            "an unconfirmed control leaves the guard armed so Drop restores it"
        );
        assert!(
            pending.exploratory_value_is_live,
            "the camera is answering, so the control still needs putting back"
        );

        let store = dir.join("ir-emitter-journal");
        assert_eq!(
            std::fs::read_dir(&store).map(|d| d.count()).unwrap_or(0),
            1,
            "the undo record must survive: nothing else holds the original bytes"
        );
        drop(pending);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed verification leaves NO configuration behind.
    ///
    /// Drives `Discovered::finish`, the sequence the daemon actually runs, not a
    /// copy of it: an earlier version of this test reproduced the ordering
    /// itself, so a mutant deleting the confirmation from the shipped path
    /// survived the whole suite. `save_conf` used to run first, and a camera that
    /// did not take the final write still ended up named in a file every later
    /// capture applies, which is the write the verification exists to prevent.
    #[test]
    fn a_failed_verification_publishes_no_configuration() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-verify-order");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let conf = dir.join("ir_emitter.conf");
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let _confenv = EnvGuard::set("IRLUME_IR_EMITTER_CONF", &conf);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let _fake = fake_camera::install(a_working_camera());
        let mut pending =
            ExploratoryWrite::open(-1, &id, ms.unit_id, selector, 3, &[1, 3, 1], &[1, 3, 2])
                .expect("open the record");
        pending
            .apply_exploratory(&[1, 3, 2])
            .expect("write accepted");

        let found = Discovered {
            control: EmitterControl {
                unit: ms.unit_id,
                selector,
                payload: vec![1, 3, 2],
            },
            kind: DocumentedEmitterKind::MsFaceAuth,
            pending,
            _lock: crate::emitter_journal::lock_camera(None, &id)
                .expect("lock")
                .expect("not busy"),
            _stream_lock: None,
        };

        // The camera quietly holds something else.
        fake_camera::set_current(vec![1, 3, 3]);
        let err = found.finish(&id).expect_err("finish must refuse");

        assert!(err.contains("[01, 03, 03]"), "{err}");
        assert!(
            !conf.exists(),
            "a control the camera did not take must not be named in a config \
             that every later capture applies"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same sequence, succeeding: the config lands and the record goes.
    ///
    /// Without this the assertion above would pass on a `finish` that never
    /// wrote a config at all.
    #[test]
    fn a_confirmed_application_publishes_the_config_and_drops_the_record() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-verify-order-ok");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let conf = dir.join("ir_emitter.conf");
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let _confenv = EnvGuard::set("IRLUME_IR_EMITTER_CONF", &conf);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let _fake = fake_camera::install(a_working_camera());
        let mut pending =
            ExploratoryWrite::open(-1, &id, ms.unit_id, selector, 3, &[1, 3, 1], &[1, 3, 2])
                .expect("open the record");
        pending
            .apply_exploratory(&[1, 3, 2])
            .expect("write accepted");

        let found = Discovered {
            control: EmitterControl {
                unit: ms.unit_id,
                selector,
                payload: vec![1, 3, 2],
            },
            kind: DocumentedEmitterKind::MsFaceAuth,
            pending,
            _lock: crate::emitter_journal::lock_camera(None, &id)
                .expect("lock")
                .expect("not busy"),
            _stream_lock: None,
        };
        found.finish(&id).expect("the camera took the write");

        assert_eq!(
            std::fs::read_to_string(&conf).expect("the config must be written"),
            format!("{} {}:{selector}", id.usb_id(), ms.unit_id)
        );
        assert_eq!(
            std::fs::read_dir(dir.join("ir-emitter-journal"))
                .map(|d| d
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                    .count())
                .unwrap_or(0),
            0,
            "the record is released once the config is durable"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record this build writes carries no owner, so a leftover one is always
    /// recoverable.
    ///
    /// `save` publishes by rename and fsyncs afterwards. A failure in those
    /// durability steps returns an error while leaving the record visible, and a
    /// record carrying the pid of the long-lived daemon would then be refused by
    /// every later recovery as "somebody else's" until the machine restarted —
    /// over a record whose camera was never written to. The per-camera lock is
    /// what excludes a concurrent run.
    #[test]
    fn a_new_record_records_no_owning_process() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-record-no-owner");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let _fake = fake_camera::install(a_working_camera());
        let pending =
            ExploratoryWrite::open(-1, &id, ms.unit_id, selector, 3, &[1, 3, 1], &[1, 3, 2])
                .expect("open the record");
        // Dropped normally, not forgotten. `open` leaves the guard disarmed —
        // nothing has been written to the camera yet — so `Drop` returns without
        // touching the control or the record, which is exactly the state this
        // test wants and is worth exercising rather than stepping around.
        // `mem::forget` leaked everything the guard owned, which LeakSanitizer
        // caught in CI and no ordinary test run would have.
        drop(pending);

        // Which also proves the disarmed drop left the record alone.
        let record = match crate::emitter_journal::load(&id).expect("load") {
            crate::emitter_journal::Situation::Mine { record, .. } => *record,
            other => panic!("expected this camera's own record: {other:?}"),
        };
        assert_eq!(record.pid, None, "a live pid would strand this record");
        assert_eq!(record.boot_id, None);
        // And it is recoverable rather than somebody else's business.
        assert_eq!(
            crate::emitter_journal::record_applies(&record, &id),
            Ok(()),
            "a leftover record must be actionable once the lock is released"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A camera that stops answering a READ during verification is not written
    /// to again either.
    ///
    /// An ioctl error is how this module decides a camera has stopped answering,
    /// and its rule is that nothing further is sent to one in that state. The
    /// verification's failure path has to disarm the guard for the same reason
    /// the write paths do, or `Drop` sends a restore to hardware that has just
    /// failed to respond.
    ///
    /// A mismatched VALUE is the opposite case and must keep the guard armed:
    /// there the camera is answering and the control genuinely needs putting
    /// back. Both are asserted here so neither can be traded for the other.
    #[test]
    fn a_camera_that_stops_answering_during_verification_is_left_alone() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-verify-read-fails");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let _fake = fake_camera::install(a_working_camera());
        let mut pending =
            ExploratoryWrite::open(-1, &id, ms.unit_id, selector, 3, &[1, 3, 1], &[1, 3, 2])
                .expect("open the record");
        pending
            .apply_exploratory(&[1, 3, 2])
            .expect("write accepted");
        let writes_before = fake_camera::log()
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set(_)))
            .count();

        fake_camera::fail_reads(libc::EIO);
        pending
            .confirm_applied()
            .expect_err("a camera that will not answer cannot confirm anything");
        assert!(
            !pending.exploratory_value_is_live,
            "an ioctl error must disarm the guard"
        );

        drop(pending);
        let writes_after = fake_camera::log()
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set(_)))
            .count();
        assert_eq!(
            writes_after, writes_before,
            "nothing further may be sent to a camera that stopped answering"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A configuration that IS visible after a failed save keeps its undo record
    /// and leaves the camera alone.
    ///
    /// The config is published by a rename and made durable afterwards, so a
    /// failure in the durability half returns an error while the file stays in
    /// place, and every later capture reads it and applies that control. Putting
    /// the camera back and clearing the record there would leave a machine that
    /// re-lights the emitter from a config with no undo data behind it.
    #[test]
    fn a_visible_config_after_a_failed_save_keeps_the_record() {
        use std::os::fd::AsRawFd as _;
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-conf-half-published");
        let _ = std::fs::remove_dir_all(&dir);
        let confdir = dir.join("etc");
        std::fs::create_dir_all(&confdir).expect("scratch dirs");
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let conf = confdir.join("ir_emitter.conf");
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        // The state the finding describes: the configuration naming this control
        // is READABLE, and the save nevertheless reports failure. A procfs fd
        // path reads the published file but cannot accept an atomic replacement,
        // including when the suite runs as root in the Arch install container.
        // chmod alone cannot provoke this failure under CAP_DAC_OVERRIDE.
        std::fs::write(&conf, format!("{} {}:{selector}", id.usb_id(), ms.unit_id))
            .expect("publish a config");
        let published = std::fs::File::open(&conf).expect("hold the visible config");
        let visible = PathBuf::from(format!("/proc/self/fd/{}", published.as_raw_fd()));
        let _confenv = EnvGuard::set("IRLUME_IR_EMITTER_CONF", &visible);
        assert_eq!(load_conf(&id), Some((ms.unit_id, selector)));

        let _fake = fake_camera::install(a_working_camera());
        let mut pending =
            ExploratoryWrite::open(-1, &id, ms.unit_id, selector, 3, &[1, 3, 1], &[1, 3, 2])
                .expect("open the record");
        pending
            .apply_exploratory(&[1, 3, 2])
            .expect("write accepted");
        let writes_before = fake_camera::log()
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set(_)))
            .count();

        let found = Discovered {
            control: EmitterControl {
                unit: ms.unit_id,
                selector,
                payload: vec![1, 3, 2],
            },
            kind: DocumentedEmitterKind::MsFaceAuth,
            pending,
            _lock: crate::emitter_journal::lock_camera(None, &id)
                .expect("lock")
                .expect("not busy"),
            _stream_lock: None,
        };
        let err = found.finish(&id).expect_err("the save must fail");
        assert!(err.contains("save the emitter config"), "{err}");

        assert!(conf.exists(), "the premise: the config is still visible");
        assert_eq!(load_conf(&id), Some((ms.unit_id, selector)));
        assert_eq!(
            std::fs::read_dir(dir.join("ir-emitter-journal"))
                .map(|d| d.filter_map(|e| e.ok()).count())
                .unwrap_or(0),
            1,
            "the undo record must outlive a half-published configuration"
        );
        assert_eq!(
            fake_camera::log()
                .iter()
                .filter(|r| matches!(r, fake_camera::Request::Set(_)))
                .count(),
            writes_before,
            "and the camera must not be put back behind a config that will re-apply it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A camera that refuses the restoring write must not be written to again.
    ///
    /// The guard's `Drop` used to repeat the identical `SET_CUR` on the way out,
    /// against hardware this crate had just classified as unresponsive, and
    /// outside the attempt budget entirely. That is the #159 hazard: the rule
    /// here is that after an error nothing further is sent.
    #[test]
    fn a_camera_that_refuses_a_restore_is_not_written_to_again() {
        let _lock = crate::testenv::env_lock();
        // Accept the exploratory write, then fail every write after it.
        let camera = fake_camera::Camera {
            fail_set_from: Some((2, libc::EIO)),
            ..a_face_auth_camera()
        };
        // Bright, then the stream dies, which is the path that restores.
        let mut brightness = [10.0f32].into_iter();
        let (outcome, log, _current, dir) =
            run_discovery(camera, "restore-refused", move || brightness.next());

        assert!(
            matches!(outcome, Err(TryFailure::Restore(_))),
            "the refused restore is what the run reports"
        );
        let writes = log
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set(_)))
            .count();
        assert_eq!(
            writes, 2,
            "one exploratory write and one restore attempt, and nothing after the refusal: {log:?}"
        );
        // The record stays, so the next capture resolves it through recovery,
        // where every attempt is counted and durable before it is made.
        let store = dir.join("ir-emitter-journal");
        let remaining = std::fs::read_dir(&store)
            .map(|d| d.count())
            .unwrap_or_default();
        assert_eq!(remaining, 1, "the undo record is left for recovery");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A camera that refuses the FIRST write has not been changed, so there is
    /// nothing for `Drop` to put back and it must send nothing.
    #[test]
    fn a_refused_first_write_produces_no_second_one() {
        let _lock = crate::testenv::env_lock();
        let camera = fake_camera::Camera {
            fail_set_from: Some((1, libc::EIO)),
            ..a_face_auth_camera()
        };
        let mut brightness = [10.0f32].into_iter();
        let (outcome, log, current, dir) =
            run_discovery(camera, "first-write-refused", move || brightness.next());

        assert!(matches!(outcome, Err(TryFailure::Query(_))), "{outcome:?}");
        let writes = log
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set(_)))
            .count();
        assert_eq!(
            writes, 1,
            "exactly one write, which the camera refused: {log:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the control was never changed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run that stops early because the signal flag is set must not have
    /// written to the camera at all.
    ///
    /// The flag is polled directly before each write rather than relied on to
    /// interrupt a frame wait: a process-directed signal goes to an arbitrary
    /// thread, so the camera worker may never see EINTR.
    #[test]
    fn an_abort_before_the_first_write_sends_the_camera_nothing() {
        let _lock = crate::testenv::env_lock();
        // Measurement succeeds; the abort is what stops the run.
        let guard = AbortOnSignal::install();
        ABORT_SIGNAL.store(libc::SIGTERM, std::sync::atomic::Ordering::SeqCst);
        assert!(
            abort_requested(),
            "the flag must be set for this to mean anything"
        );

        let (outcome, log, current, dir) =
            run_discovery(a_face_auth_camera(), "abort-first", || Some(10.0));

        // Take the flag back before the guard drops, so nothing is re-raised at
        // the test binary.
        ABORT_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        drop(guard);

        assert!(
            matches!(outcome, Err(TryFailure::Measurement)),
            "{outcome:?}"
        );
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may reach a camera after a stop signal: {log:?}"
        );
        assert_eq!(current, vec![1, 3, 1, 0, 0, 0, 0, 0, 0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_documented_control_clears_pending_journal_on_prewrite_error_and_aborts() {
        use std::sync::atomic::Ordering::SeqCst;

        let _lock = crate::testenv::env_lock();

        // Path A: pre-write GET_CUR error after ExploratoryWrite::open must
        // abandon the pending journal record rather than stranding it on disk.
        {
            let dir = std::env::temp_dir().join(format!(
                "irlume-discovery-prewrite-getcur-err-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
            let _fake = fake_camera::install(a_face_auth_camera());
            let id = identity(0x3277, 0x0059);
            let ms = id.microsoft_xu().expect("ms xu");
            let mut measure = || {
                fake_camera::fail_reads(libc::EIO);
                Some(optical_burst(&[10.0; 8]))
            };
            let outcome = try_documented_control(
                -1,
                &id,
                ms.unit_id,
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                DocumentedEmitterKind::MsFaceAuth,
                &mut measure,
                &mut || Ok(()),
            );
            assert!(
                matches!(outcome, Err(TryFailure::Query(_))),
                "expected pre-write GET_CUR query error, got {outcome:?}"
            );
            assert!(
                !fake_camera::log()
                    .iter()
                    .any(|r| matches!(r, fake_camera::Request::Set(_))),
                "no SET_CUR may be sent when pre-write GET_CUR fails"
            );
            assert_eq!(
                crate::emitter_journal::pending_summary(),
                crate::emitter_journal::PendingSummary::None,
                "pre-write GET_CUR error must not strand PendingWrite journal on disk"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Path B: pre-write abort_requested() after ExploratoryWrite::open and
        // pre-write GET_CUR must abandon the pending journal record.
        {
            let dir = std::env::temp_dir().join(format!(
                "irlume-discovery-prewrite-abort-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
            let guard = AbortOnSignal::install();
            let mut cam = a_face_auth_camera();
            cam.configuration_check = Some(Box::new(|| {
                // Once ExploratoryWrite::open has saved the record, the very
                // next xu_query is the pre-write GET_CUR right before the
                // pre-write abort_requested() check.
                if matches!(
                    crate::emitter_journal::pending_summary(),
                    crate::emitter_journal::PendingSummary::Pending(_)
                ) {
                    ABORT_SIGNAL.store(libc::SIGTERM, SeqCst);
                }
                Ok(())
            }));
            let _fake = fake_camera::install(cam);
            let id = identity(0x3277, 0x0059);
            let ms = id.microsoft_xu().expect("ms xu");
            let mut measure = || Some(optical_burst(&[10.0; 8]));
            let outcome = try_documented_control(
                -1,
                &id,
                ms.unit_id,
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                DocumentedEmitterKind::MsFaceAuth,
                &mut measure,
                &mut || Ok(()),
            );
            ABORT_SIGNAL.store(0, SeqCst);
            drop(guard);
            assert!(
                matches!(outcome, Err(TryFailure::Measurement)),
                "expected pre-write abort Measurement error, got {outcome:?}"
            );
            assert!(
                !fake_camera::log()
                    .iter()
                    .any(|r| matches!(r, fake_camera::Request::Set(_))),
                "no SET_CUR may be sent after pre-write abort"
            );
            assert_eq!(
                crate::emitter_journal::pending_summary(),
                crate::emitter_journal::PendingSummary::None,
                "pre-write abort_requested() must not strand PendingWrite journal on disk"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Path C: post-restore / pre-final-write abort_requested() must confirm
        // restore and remove the pending journal record.
        {
            let dir = std::env::temp_dir().join(format!(
                "irlume-discovery-postrestore-abort-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
            let guard = AbortOnSignal::install();
            let _fake = fake_camera::install(a_face_auth_camera());
            let id = identity(0x3277, 0x0059);
            let ms = id.microsoft_xu().expect("ms xu");
            let mut readings = optically_proven_d1_triplet().into_iter();
            let mut call = 0usize;
            let mut measure = || {
                call += 1;
                let reading = readings.next();
                if call == 3 {
                    // Control was already restored and verified before the 3rd
                    // measurement; raise abort so the post-restore
                    // abort_requested() check fires before the final forward
                    // write.
                    ABORT_SIGNAL.store(libc::SIGTERM, SeqCst);
                }
                reading
            };
            let outcome = try_documented_control(
                -1,
                &id,
                ms.unit_id,
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                DocumentedEmitterKind::MsFaceAuth,
                &mut measure,
                &mut || Ok(()),
            );
            ABORT_SIGNAL.store(0, SeqCst);
            drop(guard);
            assert!(
                matches!(outcome, Err(TryFailure::Measurement)),
                "expected post-restore abort Measurement error, got {outcome:?}"
            );
            assert_eq!(
                fake_camera::current(),
                vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
                "control must remain at original value when aborted before final write"
            );
            assert_eq!(
                crate::emitter_journal::pending_summary(),
                crate::emitter_journal::PendingSummary::None,
                "post-restore abort_requested() must confirm_restored and clear PendingWrite journal"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Recovery sizes its `GET_CUR` from the length the CAMERA reports, never
    /// from the record.
    ///
    /// The three queries used to sit in one tuple, and a tuple evaluates every
    /// operand before the match runs: a record claiming 64 bytes against a
    /// camera reporting 3 sent a 64-byte control request to firmware, and only
    /// afterwards was the mismatch noticed. This is an ordering between two
    /// ioctls, so the request log is the only thing that can show it.
    #[test]
    fn recovery_asks_the_camera_its_length_before_reading_the_control() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-recovery-length");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        // Recovery takes the camera lock before any ioctl, so a test that cannot
        // create it never reaches the code under test — and would still see an
        // `Unresolved` outcome, for entirely the wrong reason. The GET_LEN
        // assertion below is what caught that.
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        // A record that claims a 64-byte control, against a camera that says 3.
        let record = crate::emitter_journal::PendingWrite {
            schema_version: crate::emitter_journal::SCHEMA_VERSION,
            engine_version: "test".into(),
            descriptor_sha256: crate::emitter_journal::fingerprint(&id),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            unit: ms.unit_id,
            selector,
            len: 64,
            original: crate::emitter_journal::to_hex(&[0u8; 64]),
            attempted: crate::emitter_journal::to_hex(&[1u8; 64]),
            restore_attempts: 0,
            boot_id: None,
            pid: None,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
        };
        crate::emitter_journal::save(&record).expect("plant the record");

        let _fake = fake_camera::install(a_working_camera());
        let outcome = recover_pending_write(-1, &id);
        let log = fake_camera::log();

        assert!(
            matches!(outcome, RecoveryOutcome::Unresolved(_)),
            "a length the camera contradicts is unresolved: {outcome:?}"
        );
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "nothing is written: {log:?}"
        );
        assert!(
            !log.iter().any(|r| matches!(
                r,
                fake_camera::Request::Get {
                    query: UVC_GET_CUR,
                    ..
                }
            )),
            "the control is never read once its length is contradicted: {log:?}"
        );
        // And the guard has to be reachable: the camera really was asked.
        assert!(
            log.iter().any(|r| matches!(
                r,
                fake_camera::Request::Get {
                    query: UVC_GET_LEN,
                    ..
                }
            )),
            "GET_LEN must have been issued, or this proves nothing: {log:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record for one camera, `restore_attempts` already spent, planted the
    /// way production writes it. Shared by the two spent-record tests below.
    fn plant_spent_record(
        id: &crate::uvc_descriptor::CameraIdentity,
        original: &[u8],
        attempted: &[u8],
    ) {
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");
        let record = crate::emitter_journal::PendingWrite {
            schema_version: crate::emitter_journal::SCHEMA_VERSION,
            engine_version: "test".into(),
            descriptor_sha256: crate::emitter_journal::fingerprint(id),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            unit: ms.unit_id,
            selector,
            len: original.len(),
            original: crate::emitter_journal::to_hex(original),
            attempted: crate::emitter_journal::to_hex(attempted),
            restore_attempts: crate::emitter_journal::MAX_RESTORE_ATTEMPTS,
            boot_id: None,
            pid: None,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
        };
        crate::emitter_journal::save(&record).expect("plant the record");
    }

    /// A record out of restore attempts used to be refused BEFORE any read, so
    /// a control that a power cycle had already returned to its recorded
    /// original stayed blocked forever: the one recovery the advice can
    /// recommend led to an emitter that never lit again (#429). The spent arm
    /// now runs the read-only half and retires the record it finds healed,
    /// writing nothing.
    #[test]
    fn a_spent_record_whose_control_healed_retires_without_a_write() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-recovery-spent-healed");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        // The camera answers [1,3,1]: exactly the recorded original, the state
        // a full power-off returns (pt190 measurement).
        plant_spent_record(&id, &[1, 3, 1], &[9, 9, 9]);

        let _fake = fake_camera::install(a_working_camera());
        let outcome = recover_pending_write(-1, &id);
        let log = fake_camera::log();

        assert!(
            matches!(outcome, RecoveryOutcome::AlreadyRestored),
            "a healed control retires its spent record: {outcome:?}"
        );
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "a spent record authorises no write, healed or not: {log:?}"
        );
        // Retired means GONE: the next pass starts from nothing, so the
        // emitter is irlume's to drive again.
        let second = recover_pending_write(-1, &id);
        assert!(
            matches!(second, RecoveryOutcome::NothingPending),
            "the record must not survive its own retirement: {second:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other half of the spent arm: a control still holding the
    /// interrupted value gets the standing refusal plus the power-off advice,
    /// and the budget stays spent, so nothing is written now or later.
    #[test]
    fn a_spent_record_still_changed_keeps_refusing_and_advises_a_power_off() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-recovery-spent-changed");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        // The camera still answers the interrupted run's value.
        let mut cam = a_working_camera();
        cam.current = vec![9, 9, 9];
        plant_spent_record(&id, &[1, 3, 1], &[9, 9, 9]);

        let _fake = fake_camera::install(cam);
        let outcome = recover_pending_write(-1, &id);
        let log = fake_camera::log();

        match &outcome {
            RecoveryOutcome::Unresolved(why) => assert!(
                why.contains("Shut the machine down fully"),
                "the refusal must carry the recovery a user can act on: {why}"
            ),
            other => panic!("a still-changed spent record stays unresolved: {other:?}"),
        }
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "out of attempts means out of writes, whatever the control holds: {log:?}"
        );
        assert!(
            !outcome.permits_capture_write(),
            "the standing refusal must keep gating every capture write"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A camera another process holds is not touched at all.
    ///
    /// Driven against a real second process holding the lock, because `flock` is
    /// per open file description: taking it twice inside this process would
    /// succeed no matter what the code did.
    #[test]
    fn a_locked_camera_is_not_queried_or_written() {
        use std::os::unix::process::CommandExt;

        // The scratch directory, removed when the test ends, whether it
        // passed or not. Declared before the holder so the holder is dead
        // and its lock released first: the lock file must not be unlinked
        // while a holder still has it open, or a later run could lock a
        // fresh inode beside the still-live one.
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        // The `flock` holder and every process it started, killed as one
        // process group when the test ends, whether it passed or not.
        // SIGKILL to the `flock` process alone leaves the `sh`/`sleep` it
        // runs alive with the lock fd inherited, so the lock would stay
        // taken (and the child alive) for the whole `sleep 30`.
        struct GroupHolder {
            child: std::process::Child,
            lock_path: std::path::PathBuf,
        }

        // A lock we can take ourselves; a path we cannot open counts as
        // free, since nothing can be holding a lock through it.
        fn lock_is_free(path: &std::path::Path) -> bool {
            use std::os::unix::io::AsRawFd;
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
            {
                Ok(file) => {
                    // SAFETY: flock(2) only examines this live fd we own.
                    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
                }
                Err(_) => true,
            }
        }

        impl Drop for GroupHolder {
            fn drop(&mut self) {
                // Group kill: the shell and `sleep` inherit both the lock fd
                // and the process group.
                // SAFETY: kill(2) on this test's own child process group.
                let _ = unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
                let _ = self.child.kill();
                let _ = self.child.wait();
                // kill(2) is asynchronous, so confirm the lock fd is really
                // gone before the Scratch guard unlinks the file.
                for _ in 0..200 {
                    if lock_is_free(&self.lock_path) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }

        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-recovery-locked");
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _scratch = Scratch(dir.clone());
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        // Create the store and the lock path the same way production does.
        let held = crate::emitter_journal::lock_camera(None, &id)
            .expect("take the lock")
            .expect("not busy");
        // Asked for by the same code the daemon uses, not rebuilt from the
        // filing key: the lock is deliberately keyed on something narrower, and
        // a test that constructs the name itself stops holding the lock the
        // moment that changes. It did, and this caught it.
        let path = crate::emitter_journal::lock_path_for_test(&id);
        drop(held);

        // The child signals readiness by creating a marker AFTER `flock` has
        // granted it the lock. Inferring readiness by racing it for the lock
        // instead made this test timing-dependent: on a loaded machine the
        // child had not started yet, our own attempt succeeded, and the test
        // failed with nothing wrong in the code.
        let ready = dir.join("holder-has-the-lock");
        let holder = std::process::Command::new("flock")
            .args([
                path.to_str().expect("path"),
                "-c",
                &format!("touch {}; sleep 30", ready.display()),
            ])
            // Its own process group, so the drop guard can kill the shell
            // and `sleep` the holder spawns along with it.
            .process_group(0)
            .spawn()
            .expect("spawn the lock holder");
        let _holder = GroupHolder {
            child: holder,
            lock_path: path,
        };

        let mut taken = false;
        for _ in 0..600 {
            if ready.exists() {
                taken = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        let (outcome, log) = if taken {
            let _fake = fake_camera::install(a_working_camera());
            let outcome = recover_pending_write(-1, &id);
            (outcome, fake_camera::log())
        } else {
            (RecoveryOutcome::NothingPending, Vec::new())
        };

        assert!(taken, "the second process never took the lock");
        assert_eq!(
            outcome,
            RecoveryOutcome::Busy,
            "a camera somebody else holds is busy, not free"
        );
        assert!(
            log.is_empty(),
            "a busy camera must be sent nothing at all, not even a read: {log:?}"
        );
    }

    /// The emitter config is REPLACED, not truncated in place.
    ///
    /// The undo record is dropped on the strength of this call returning, so a
    /// return that only means "the bytes are in the page cache" breaks the
    /// ordering `commit` documents. An fsync leaves no trace, but the inode does:
    /// truncate-in-place keeps it and passes through an empty moment, a rename
    /// gives a new one. A test on the final CONTENT passes either way, which is
    /// why it is asserted on the inode.
    #[test]
    fn the_emitter_config_is_replaced_rather_than_truncated() {
        use std::os::unix::fs::MetadataExt as _;
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-save-conf-atomic");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let conf = dir.join("ir_emitter.conf");
        let _env = EnvGuard::set("IRLUME_IR_EMITTER_CONF", &conf);

        let id = identity(0x3277, 0x0059);
        save_conf(
            &id,
            &EmitterControl {
                unit: 14,
                selector: 6,
                payload: vec![],
            },
        )
        .expect("first write");
        let first = std::fs::metadata(&conf).expect("stat").ino();

        save_conf(
            &id,
            &EmitterControl {
                unit: 14,
                selector: 10,
                payload: vec![],
            },
        )
        .expect("second write");
        let second = std::fs::metadata(&conf).expect("stat").ino();

        assert_ne!(
            first, second,
            "a rewrite must land on a fresh inode, not truncate the live file"
        );
        assert_eq!(
            std::fs::read_to_string(&conf).expect("read"),
            format!("{} 14:10", id.usb_id())
        );
        // The requested mode NARROWED BY THE PROCESS UMASK, which is what
        // actually happens. A bare 0644 assertion passed only because the test
        // binary's umask is 0022; the daemon ships `UMask=0027`, so the real
        // file is 0640 and this was green here while false on the machine that
        // matters.
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: umask is process-global, and the env lock held by this test
        // serialises it against every other test that touches process state.
        let previous = unsafe { libc::umask(0o027) };
        let masked = dir.join("masked.conf");
        irlume_common::write_atomic_mode(&masked, b"x", 0o644).expect("write");
        let masked_mode = std::fs::metadata(&masked)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::umask(previous)
        };
        assert_eq!(
            masked_mode, 0o640,
            "a requested 0644 under UMask=0027 is 0640, which is what the shipped \
             daemon has always produced"
        );
        assert_eq!(
            std::fs::metadata(&conf).expect("stat").permissions().mode() & 0o777,
            0o644 & !previous,
            "and the config written above follows the same rule"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A control changed AFTER recovery authorised the restore is not
    /// overwritten.
    ///
    /// The authorisation read happens, then the attempt counter is written and
    /// fsynced — a create, a write, a rename and several directory syncs — and
    /// only then the restore. Acting on the earlier read across all of that is a
    /// check-then-act with a filesystem's worth of time in it, and the camera
    /// lock excludes other irlume processes, not a vendor tool. So the control
    /// is read again immediately before the write.
    #[test]
    fn a_control_changed_while_the_attempt_was_recorded_is_not_overwritten() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-recheck-before-restore");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        crate::emitter_journal::save(&crate::emitter_journal::PendingWrite {
            schema_version: crate::emitter_journal::SCHEMA_VERSION,
            engine_version: "test".into(),
            descriptor_sha256: crate::emitter_journal::fingerprint(&id),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            unit: ms.unit_id,
            selector,
            len: 3,
            original: crate::emitter_journal::to_hex(&[1, 3, 1]),
            attempted: crate::emitter_journal::to_hex(&[1, 3, 2]),
            restore_attempts: 0,
            boot_id: None,
            pid: None,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
        })
        .expect("plant the record");

        // Holding this run's exploratory value at the authorising read, and
        // something else's by the time the write would happen.
        let camera = fake_camera::Camera {
            current: vec![1, 3, 2],
            change_after_gets: Some((1, vec![1, 3, 3])),
            ..a_working_camera()
        };
        let _fake = fake_camera::install(camera);

        let outcome = recover_pending_write(-1, &id);
        let log = fake_camera::log();

        assert!(
            matches!(outcome, RecoveryOutcome::Unresolved(ref why) if why.contains("[01, 03, 03]")),
            "the second read must be what decides: {outcome:?}"
        );
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "nothing may be written over a value irlume did not put there: {log:?}"
        );
        // And the read really did happen twice, or the guard was never reached.
        assert!(
            log.iter()
                .filter(|r| matches!(
                    r,
                    fake_camera::Request::Get {
                        query: UVC_GET_CUR,
                        ..
                    }
                ))
                .count()
                >= 2,
            "the control must be re-read immediately before the write: {log:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A restoring write needs an attempt counted DURABLY, not merely visibly.
    ///
    /// The limit exists to bound firmware writes across crashes. A count that a
    /// power loss reverts bounds nothing: the old record returns with the lower
    /// number and the same restore runs again, past the limit. This reverses an
    /// earlier fix of mine that read "visible" as good enough here — it is good
    /// enough to say an attempt was SPENT, and not good enough to authorize the
    /// write that spends it.
    #[test]
    fn a_restore_needs_the_attempt_counted_durably_not_just_visibly() {
        let path = std::path::PathBuf::from("/var/lib/irlume/ir-emitter-journal/x.json");
        assert_eq!(
            counted_attempt_authorizes_write(Ok((
                path.clone(),
                irlume_common::AtomicWrite::Durable
            ))),
            Ok(()),
            "the ordinary durable path must still authorize the write"
        );

        let why = counted_attempt_authorizes_write(Ok((
            path,
            irlume_common::AtomicWrite::VisibleNotDurable(std::io::Error::other("no space")),
        )))
        .expect_err("a count a power loss can revert must NOT authorize a firmware write");
        assert!(
            why.contains("visible but not durable") && why.contains("refusing"),
            "the refusal must say why, got: {why}"
        );
        assert!(
            why.contains("no space"),
            "the underlying error must survive into the message, got: {why}"
        );

        // And nothing published at all is also a refusal, but for the other
        // reason: no attempt was spent, so a write here would be uncounted.
        let why = counted_attempt_authorizes_write(Err("disk full".into()))
            .expect_err("an unwritten record must not authorize a write either");
        assert!(why.contains("disk full"), "got: {why}");
    }

    /// The control goes back to the value irlume displaced when the stream
    /// ends — its own default here, because the fixture starts there.
    ///
    /// Microsoft's sequence ends by unsetting the property, and the HLK suite
    /// tests that it happened. irlume set the mode and left it. The ASUS module
    /// was observed back at its default once streaming stopped, so it undoes
    /// this unasked, but the NexiGo was observed still at the applied value
    /// outside a capture; leaning on a camera to undo irlume's change is not a
    /// design.
    #[test]
    fn a_stream_mode_puts_the_control_back_when_it_ends() {
        let _lock = crate::testenv::env_lock();
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2], // the applied face-auth value
            len: 3,
            def: vec![1, 3, 1], // what "unset" restores to
            ..a_working_camera()
        });
        {
            let _mode = UvcMode {
                handle: None,
                record: None,
                _lock: None,
                unit: 14,
                selector: 6,
                restore: vec![1, 3, 1],
                applied: vec![1, 3, 2],
                armed: true,
                active: true,
            };
            assert_eq!(
                fake_camera::current(),
                vec![1, 3, 2],
                "nothing may be written while the stream is still running"
            );
        }
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 1],
            "the control must be back at the camera's default once the guard drops"
        );
    }

    /// A guard that never applied anything writes nothing when it ends.
    ///
    /// The ordinary case on hardware irlume does not drive. Restoring here would
    /// be a write to a camera that was never touched, which is the class of
    /// write this whole module exists to stop, and it would land on a camera
    /// that had just REFUSED a write.
    #[test]
    fn a_stream_mode_that_applied_nothing_writes_nothing() {
        let _lock = crate::testenv::env_lock();
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![9, 9, 9],
            len: 3,
            ..a_working_camera()
        });
        drop(StreamMode::inert());
        drop(UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: false,
            active: true,
        });
        assert_eq!(
            fake_camera::current(),
            vec![9, 9, 9],
            "an unarmed guard must not touch the control"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set { .. })),
            "no write may be issued at all: {:?}",
            fake_camera::log()
        );
    }

    /// Ownership of the restore does not pass to a guard that owns nothing.
    ///
    /// The frozen-stream restart replaces the guard after reopening. The control
    /// survives a stream close on both cameras here, so the replacement usually
    /// finds the value already in place and comes back ACTIVE while owning
    /// nothing. Deciding on `lit` handed ownership to it and disarmed the guard
    /// that actually held the change, and the capture then ended without putting
    /// the control back at all: the exact leak the restart logic exists to stop.
    #[test]
    fn ownership_of_the_restore_does_not_pass_to_a_guard_that_owns_nothing() {
        let held = UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        // What `enable` returns on a reopen when the control survived: active,
        // because the mode IS applied, and owning nothing, because it wrote
        // nothing.
        let already = UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: false,
            active: true,
        };
        assert!(already.lit(), "the mode is active on the reopened stream");
        assert!(
            !already.owns_restore(),
            "but it wrote nothing, so it owes no restore"
        );
        assert!(
            held.owns_restore(),
            "the original guard is the one holding the change"
        );
        // Deciding on `lit` would swap them, which is the defect.
        assert_ne!(
            already.lit(),
            already.owns_restore(),
            "lit and owns_restore must not be read as the same question"
        );
    }

    /// A non-default mode another program established is put back, not replaced
    /// by the camera's default.
    ///
    /// The guard used to record `GET_DEF`, reading Microsoft's "unset the
    /// control" as "write the default". That is identical to putting back what
    /// was displaced whenever the control sits at its default, which is the
    /// ordinary case, and wrong the moment it does not: a camera another program
    /// deliberately left in a non-default mode came back at the DEFAULT once
    /// irlume finished, destroying that program's state while this file promises
    /// the opposite.
    #[test]
    fn a_non_default_mode_is_put_back_rather_than_defaulted() {
        let _lock = crate::testenv::env_lock();
        let default = vec![1, 3, 1];
        let theirs = vec![1, 3, 4]; // somebody else's non-default mode
        let ours = vec![1, 3, 2];
        let _fake = fake_camera::install(fake_camera::Camera {
            current: theirs.clone(),
            len: 3,
            def: default.clone(),
            ..a_working_camera()
        });
        // The guard as `enable` now builds it: restore is what the control HELD,
        // not what the camera calls its default.
        let mut mode = UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: theirs.clone(),
            applied: ours.clone(),
            armed: true,
            active: true,
        };
        fake_camera::set_current(ours.clone());
        mode.restore().expect("restore");
        assert_eq!(
            fake_camera::current(),
            theirs,
            "the mode that was there must come back, not the camera's default"
        );
        assert_ne!(
            fake_camera::current(),
            default,
            "restoring the default here would destroy another program's state"
        );
    }
    /// A control somebody else moved during the stream is left where they put
    /// it.
    ///
    /// The guard knows what it wrote; that is not the same as knowing what the
    /// control holds when the stream ends. A vendor tool or another client can
    /// move it in between, and restoring on historical ownership alone would put
    /// the camera's default over their newer value. #183's recovery re-reads for
    /// exactly this reason; this is the same decision at a shorter range.
    #[test]
    fn a_control_moved_by_someone_else_is_not_restored_over() {
        let _lock = crate::testenv::env_lock();
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            len: 3,
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        // Another writer moves it while the stream is running.
        fake_camera::set_current(vec![1, 3, 3]);
        mode.restore()
            .expect("a refusal to overwrite is not an error");
        drop(mode);
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 3],
            "the other writer's value must be left exactly where they put it"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no SET_CUR may be issued at all: {:?}",
            fake_camera::log()
        );
    }
    /// Restoring twice writes once.    /// Restoring twice writes once.
    ///
    /// The ordinary path calls `restore` explicitly, so it can report a failure
    /// that `Drop` would have to swallow, and then the guard drops as well. The
    /// second visit must send nothing: a control already back where it started
    /// does not need writing again, and the camera has no way to tell a
    /// redundant write from a meaningful one.
    ///
    /// Found by a surviving mutant. `Drop` checks `armed` before it calls
    /// `restore`, so the identical check inside `restore` is unreachable through
    /// a drop and nothing exercised it.
    #[test]
    fn restoring_twice_writes_once() {
        let _lock = crate::testenv::env_lock();
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            len: 3,
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        mode.restore().expect("the first restore writes");
        let after_first = fake_camera::log()
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(after_first, 1, "the first restore must write exactly once");

        mode.restore().expect("the second restore is a no-op");
        drop(mode);
        let total = fake_camera::log()
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set { .. }))
            .count();
        assert_eq!(
            total, 1,
            "restoring again, and then dropping, must send nothing further"
        );
        assert_eq!(fake_camera::current(), vec![1, 3, 1]);
    }

    /// An override the control already holds is not written, and not undone.
    ///
    /// `check_and_apply_override` answers success for a control found already
    /// at the requested payload, without sending anything. The guard used to
    /// arm on that success, so the end of the stream set the default over
    /// bytes irlume never wrote: state established by another process or a
    /// vendor tool. `enable` now arms only on `Applied::Wrote`, so the report
    /// has to say which kind of success this was.
    #[test]
    fn an_override_the_control_already_holds_is_not_written_or_undone() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-already-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _fake = fake_camera::install(fake_camera::Camera {
            // Some other tool already put the exact payload the override names
            // into the control.
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        let asus = identity(0x3277, 0x0059);

        let outcome = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]));
        let held = outcome
            .as_ref()
            .expect("a value found in place is a success");
        assert_eq!(
            held.outcome,
            Applied::AlreadyHeld,
            "a value found in place is a success, but not irlume's write"
        );
        assert_eq!(held.current, vec![1, 3, 2]);
        assert!(
            held.record.is_none(),
            "no write went out, so there is no leftover to record"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "a control already holding the payload needs no write: {:?}",
            fake_camera::log()
        );

        // The guard, armed the way `enable` arms it: only for `Wrote`. Its end
        // must leave the other writer's bytes exactly where they were.
        drop(UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: matches!(&outcome, Ok(w) if w.outcome == Applied::Wrote),
            // Active either way: the control holds the payload, whoever set it.
            active: matches!(&outcome, Ok(w) if w.outcome != Applied::Nothing),
        });
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 2],
            "the stream end must not put the default over a value irlume never set"
        );

        // The AlreadyHeld result above still holds the per-camera stream
        // lock; while it lives, a second apply on this camera runs unrecorded
        // by design. Release it before staging the write below.
        drop(outcome);

        // The distinction cuts the other way too: a control holding something
        // else IS written, and that write is irlume's to undo.
        fake_camera::set_current(vec![1, 3, 1]);
        let written = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("a control holding something else is written");
        assert_eq!(written.outcome, Applied::Wrote);
        assert_eq!(
            written.current,
            vec![1, 3, 1],
            "a write reports the value it displaced, read on the same pass"
        );
        assert!(
            written.record.is_some(),
            "a write that went out is covered by a leftover record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A built-in payload the control already holds is not written or claimed.
    ///
    /// The override path refuses to claim a value it did not set, and the
    /// built-in table path did not: it wrote unconditionally and armed, so a
    /// value another process left there was rewritten, claimed, and cleared at
    /// the end of the stream. Same rule, applied in one place and not the other.
    #[test]
    fn a_known_payload_the_control_already_holds_is_not_rewritten() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-known-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let payload = vec![1, 3, 2];
        let _fake = fake_camera::install(fake_camera::Camera {
            current: payload.clone(),
            len: 3,
            info: 0b0000_0011,
            ..a_working_camera()
        });
        let ctrl = EmitterControl {
            unit: 14,
            selector: 6,
            payload: payload.clone(),
        };
        assert_eq!(
            apply_known_payload(-1, &asus, &ctrl)
                .expect("a control that already agrees is not an error")
                .outcome,
            Applied::AlreadyHeld,
            "the value is there; irlume did not put it there"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may be sent at all: {:?}",
            fake_camera::log()
        );
        // And a control holding something else is still written, or the guard
        // above would have turned the whole path off.
        fake_camera::set_current(vec![9, 9, 9]);
        let written =
            apply_known_payload(-1, &asus, &ctrl).expect("a control that disagrees is written");
        assert_eq!(written.outcome, Applied::Wrote);
        assert_eq!(
            written.current,
            vec![9, 9, 9],
            "the write reports the value it displaced"
        );
        assert_eq!(fake_camera::current(), payload);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The apply path reads the control ONCE, and the value it reports as
    /// displaced is that read's answer.
    ///
    /// Two reads was the defect (#190): `enable` recorded an early `GET_CUR` as
    /// the guard's restore value while the apply path decided on a later one,
    /// so a writer landing between them had its value overwritten by the stale
    /// record when the stream ended. The FULL request order is asserted, so a
    /// second `GET_CUR` reappearing anywhere in the path fails here rather than
    /// reopening the window quietly.
    #[test]
    fn one_read_decides_and_its_answer_is_what_the_write_displaced() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-one-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![7, 7, 7],
            len: 3,
            info: 0b0000_0011,
            ..a_working_camera()
        });
        let asus = identity(0x3277, 0x0059);
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("a published control with a valid payload is applied");
        assert_eq!(write.outcome, Applied::Wrote);
        assert_eq!(
            write.current,
            vec![7, 7, 7],
            "the displaced value is the one read's answer"
        );
        assert_eq!(
            fake_camera::log(),
            vec![
                fake_camera::Request::Get {
                    query: UVC_GET_INFO,
                    size: 1,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_LEN,
                    size: 2,
                },
                fake_camera::Request::Get {
                    query: UVC_GET_CUR,
                    size: 3,
                },
                fake_camera::Request::Set(vec![1, 3, 2]),
            ],
            "exactly one GET_CUR, immediately before the write it authorises"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Records left in the stream store, as (filename count, parsed records).
    fn stream_store_state(
        dir: &std::path::Path,
    ) -> (usize, Vec<crate::stream_record::StreamWrite>) {
        let store = dir.join("ir-emitter-stream");
        let Ok(entries) = std::fs::read_dir(&store) else {
            return (0, Vec::new());
        };
        let mut names = 0;
        let mut records = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            names += 1;
            if let Ok(body) = std::fs::read_to_string(&path) {
                if let Ok(record) = serde_json::from_str(&body) {
                    records.push(record);
                }
            }
        }
        (names, records)
    }

    /// The leftover record is on disk BEFORE the `SET_CUR` and gone once the
    /// guard resolves (#188).
    ///
    /// The before half is observed at the instant of the write, the only place
    /// that distinguishes record-then-write from write-then-record — checking
    /// afterwards cannot tell them apart, and the gap between them is the
    /// crash window the record exists to cover. Same construction as the #183
    /// journal's ordering test, for the same reason.
    #[test]
    fn the_record_is_on_disk_before_the_write_and_gone_after_the_restore() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let probe = dir.clone();
        let _fake = fake_camera::install(fake_camera::Camera {
            at_first_write: Some(Box::new(move || {
                let (names, records) = stream_store_state(&probe);
                if names != 1 {
                    return Err(format!(
                        "{names} records on disk at the first SET_CUR, want 1"
                    ));
                }
                let [record] = records.as_slice() else {
                    return Err("the record on disk does not parse".to_string());
                };
                if record.applied != "010302" || record.displaced != "010301" {
                    return Err(format!(
                        "the record says applied={} displaced={}, want 010302/010301",
                        record.applied, record.displaced
                    ));
                }
                if record.state != crate::stream_record::WriteState::Prepared {
                    return Err(format!(
                        "the record is {:?} at the instant of the write; nothing has \
                         confirmed yet, so it must be Prepared",
                        record.state
                    ));
                }
                Ok(())
            })),
            ..a_working_camera()
        });
        let asus = identity(0x3277, 0x0059);
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("a published control with a valid payload is applied");
        assert_eq!(write.outcome, Applied::Wrote);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::FailedPrecondition(_))),
            "the record was not on disk when the write went out: {:?}",
            fake_camera::log()
        );
        let (_, records) = stream_store_state(&dir);
        assert_eq!(
            records[0].state,
            crate::stream_record::WriteState::Applied,
            "once the camera accepted, the record must be confirmed"
        );
        // The guard, wired the way `enable` wires it, resolves the record when
        // it puts the control back.
        drop(UvcMode {
            handle: None,
            record: write.record,
            _lock: None,
            unit: 14,
            selector: 6,
            restore: write.current,
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        });
        assert_eq!(fake_camera::current(), vec![1, 3, 1], "the control is back");
        assert_eq!(
            stream_store_state(&dir).0,
            0,
            "a record must not outlive a cleanly ended stream"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A killed stream's leftover is claimed by the next session and restored,
    /// and a claim while the writer still lives is refused (#188).
    ///
    /// The crash is simulated by dropping the record handle without resolving
    /// it, which is byte-for-byte what `SIGKILL` leaves: the file on disk, the
    /// lock released. Before that drop, the claim must refuse — the lock is
    /// the liveness signal, and this is the same-process shape the frozen
    /// stream restart depends on.
    #[test]
    fn a_crash_leftover_is_claimed_and_the_next_session_restores_it() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _fake = fake_camera::install(a_working_camera());
        let asus = identity(0x3277, 0x0059);

        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("the mode is applied");
        assert_eq!(write.outcome, Applied::Wrote);
        let record = write.record.expect("the write is covered by a record");

        // While the writer lives, the stream lock cannot be taken, so no
        // claim can even begin: the control's value is a RUNNING stream's
        // business. `flock` excludes per open file description, so this holds
        // within one process too, which is what the frozen-stream restart
        // leans on.
        assert!(
            matches!(
                crate::stream_record::acquire(&asus),
                Err(crate::stream_record::AcquireError::Busy)
            ),
            "the stream lock must be refused as BUSY while its owner lives"
        );

        // The crash: lock released, file kept, control still holding the mode.
        drop(record);
        assert_eq!(fake_camera::current(), vec![1, 3, 2]);

        // The next session finds the value already in place and the record
        // marks it as irlume's own.
        let next = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("the next session reads the control");
        assert_eq!(next.outcome, Applied::AlreadyHeld);
        let lock = next
            .lock
            .expect("the dead stream's lock is free for the next session");
        let (restore, claimed) = crate::stream_record::claim(lock, &asus, 14, 6, &next.current)
            .expect("the leftover is irlume's and must be claimed");
        assert_eq!(
            restore,
            vec![1, 3, 1],
            "the claim hands back what the killed stream displaced"
        );
        drop(UvcMode {
            handle: None,
            record: Some(claimed),
            _lock: None,
            unit: 14,
            selector: 6,
            restore,
            applied: next.current,
            armed: true,
            active: true,
        });
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 1],
            "the next session finishes the restore the killed one could not"
        );
        assert_eq!(stream_store_state(&dir).0, 0, "the claim is resolved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A kill BETWEEN the record and the write forges no ownership (#188,
    /// review round 1). The prepared record's bytes can match a value another
    /// program deliberately sets LATER; restoring over that would be a
    /// firmware write on the strength of a write that never happened.
    #[test]
    fn a_record_without_a_confirmed_write_is_not_claimed() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-prepared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        // The kill: a prepared record hits the disk and its process dies
        // before the SET_CUR. No hardware effect exists.
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        drop(
            crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
                .expect("the prepared record is on disk"),
        );
        // Later, another program deliberately sets the exact same bytes.
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("the control reads");
        assert_eq!(write.outcome, Applied::AlreadyHeld);
        let lock = write.lock.expect("the dead process's lock is free");
        assert!(
            crate::stream_record::claim(lock, &asus, 14, 6, &write.current).is_none(),
            "a prepared record matches these bytes and must still authorise nothing"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record is demoted BEFORE the restoring write, so a failed unlink
    /// afterwards leaves litter, never authority (#188, review round 2).
    #[test]
    fn the_record_is_demoted_before_the_restoring_write() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-demote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        let record = crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("the record is on disk")
            .mark_applied()
            .expect("the write is confirmed");
        let probe = dir.clone();
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            // The restore is the only SET this test issues; at its instant
            // the record must already be non-authoritative.
            at_first_write: Some(Box::new(move || {
                let (_, records) = stream_store_state(&probe);
                match records.as_slice() {
                    [r] if r.state == crate::stream_record::WriteState::Prepared => Ok(()),
                    [r] => Err(format!(
                        "the record is {:?} at the restoring write",
                        r.state
                    )),
                    other => Err(format!("{} records on disk", other.len())),
                }
            })),
            ..a_working_camera()
        });
        drop(UvcMode {
            handle: None,
            record: Some(record),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        });
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::FailedPrecondition(_))),
            "the record still authorised a restore at the instant of the write: {:?}",
            fake_camera::log()
        );
        assert_eq!(fake_camera::current(), vec![1, 3, 1], "the control is back");
        assert_eq!(
            stream_store_state(&dir).0,
            0,
            "the record is gone afterwards"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record that cannot be demoted blocks the restore entirely: restoring
    /// under an `applied` record reopens the round-2 hole, since a store that
    /// cannot take a rename will not take the unlink either (#188).
    #[test]
    fn a_record_that_cannot_be_retired_blocks_the_restore() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-block-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        let record = crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("the record is on disk")
            .mark_applied()
            .expect("the write is confirmed");
        // Break the store: the retire's temp file has nowhere to go.
        std::fs::remove_dir_all(&dir).expect("clear the store");
        std::fs::write(&dir, b"not a directory").expect("plant a file at the store root");
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: Some(record),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        let result = mode.restore();
        assert!(
            matches!(result, Err(RestoreError::Bookkeeping(_))),
            "a restore that sends no camera request must not report success: {result:?}"
        );
        assert!(
            !mode.owns_restore(),
            "the failed attempt must not be repeated by Drop"
        );
        drop(mode);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "nothing may be restored under a record that cannot be demoted: {:?}",
            fake_camera::log()
        );
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 2],
            "the mode stays applied, for the next session to claim"
        );
        let _ = std::fs::remove_file(&dir);
    }

    /// A record whose confirmation failed must not BLOCK the restore when the
    /// store stays broken (#188, review round 10): it is already `prepared`
    /// on disk and in memory, authorises nothing, and retiring it needs no
    /// rewrite. The hardware cleanup proceeds.
    #[test]
    fn a_failed_confirmation_does_not_block_the_restore() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-noblock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        let record = crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("the prepared record is on disk");
        // The store breaks between the write and its confirmation, and STAYS
        // broken through the stream's end.
        std::fs::remove_dir_all(&dir).expect("clear the store");
        std::fs::write(&dir, b"not a directory").expect("plant a file at the store root");
        let record = match record.mark_applied() {
            Ok(_) => panic!("the confirmation must fail on the broken store"),
            Err(e) => e.0,
        };
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: Some(record),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        mode.restore()
            .expect("an unconfirmed record must not block the hardware cleanup");
        assert_eq!(
            fake_camera::current(),
            vec![1, 3, 1],
            "the control is back despite the broken store"
        );
        let _ = std::fs::remove_file(&dir);
    }

    /// An UNRECORDED guard whose restore write fails surfaces the failure:
    /// the caller (the frozen-stream restart) must know, because nothing on
    /// disk marks the leftover and a swallowed error would strand it
    /// (review round 12).
    #[test]
    fn an_unrecorded_guards_failed_restore_reports_the_camera_error() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-unrec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            fail_set_from: Some((1, libc::EIO)),
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: None,
            _lock: Some(lock),
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        let result = mode.restore();
        assert!(
            matches!(result, Err(RestoreError::Camera(_))),
            "a rejected unrecorded restore must surface, not vanish: {result:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unreadable control at restore time authorises no write: the value
    /// there might be a third party's, set mid-stream, and writing blind
    /// would put the restore bytes over it (review round 13). The record is
    /// re-promoted so the change stays claimable.
    #[test]
    fn an_unreadable_control_is_not_blindly_restored() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-blind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        let record = crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("the record is on disk")
            .mark_applied()
            .expect("the write is confirmed");
        let _fake = fake_camera::install(fake_camera::Camera {
            // A third party moved the control mid-stream...
            current: vec![7, 7, 7],
            ..a_working_camera()
        });
        // ...and the read-back fails transiently.
        fake_camera::fail_reads(libc::EIO);
        let mut mode = UvcMode {
            handle: None,
            record: Some(record),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        let result = mode.restore();
        assert!(
            matches!(result, Err(RestoreError::Camera(_))),
            "an unverifiable restore must surface, not succeed: {result:?}"
        );
        drop(mode);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may go to a control that cannot be read: {:?}",
            fake_camera::log()
        );
        assert_eq!(
            fake_camera::current(),
            vec![7, 7, 7],
            "the third party's value survives"
        );
        let (_, records) = stream_store_state(&dir);
        assert_eq!(
            records[0].state,
            crate::stream_record::WriteState::Applied,
            "the change stays claimable for a session that CAN read the control"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A restore the camera rejects puts the record back into force, so the
    /// still-real leftover stays claimable (#188).
    #[test]
    fn a_failed_restore_repromotes_the_record() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-repromote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        let record = crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("the record is on disk")
            .mark_applied()
            .expect("the write is confirmed");
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            fail_set_from: Some((1, libc::EIO)),
            ..a_working_camera()
        });
        drop(UvcMode {
            handle: None,
            record: Some(record),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        });
        let (names, records) = stream_store_state(&dir);
        assert_eq!(names, 1, "the record survives the failed restore");
        assert_eq!(
            records[0].state,
            crate::stream_record::WriteState::Applied,
            "the leftover is real again, so the record is back in force"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A write contested by a LIVE irlume guard is refused outright, not made
    /// unrecorded (#188, review round 4). An unrecorded second write would
    /// make the owner's restore read the newcomer's bytes as another
    /// program's, discard the only record, and the newcomer would then
    /// restore the OWNER'S value instead of the original: the camera ends at
    /// a value neither stream found, with nothing left to say so.
    #[test]
    fn a_contested_write_is_refused_not_made_unrecorded() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        // The live owner, holding the camera's stream lock.
        let owner = crate::stream_record::acquire(&asus).expect("the lock is free");
        let _fake = fake_camera::install(a_working_camera());
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("a busy refusal is not an ioctl error");
        assert_eq!(write.outcome, Applied::Nothing);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may reach a camera a live guard owns: {:?}",
            fake_camera::log()
        );
        assert!(
            !fake_camera::log().iter().any(|r| matches!(
                r,
                fake_camera::Request::Get {
                    query: UVC_GET_CUR,
                    ..
                }
            )),
            "the control is not even read once the lock reports a live owner: {:?}",
            fake_camera::log()
        );
        drop(owner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A write must not destroy an applied record for a DIFFERENT control
    /// (#188, review round 5): the record path is per camera, and renaming a
    /// new record over a live one erases the only recovery data the old
    /// change has. The write is refused instead.
    #[test]
    fn a_write_never_destroys_a_live_record_for_another_control() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-cross-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        // A crash left an applied record for selector 6.
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        drop(
            crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
                .expect("the record is on disk")
                .mark_applied()
                .expect("the write is confirmed"),
        );
        // Configuration has moved on: the next capture drives selector 9.
        let _fake = fake_camera::install(a_working_camera());
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 9, vec![1, 3, 2]))
            .expect("the refusal is not an ioctl error");
        assert_eq!(write.outcome, Applied::Nothing);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may land while another control's record is outstanding: {:?}",
            fake_camera::log()
        );
        let (names, records) = stream_store_state(&dir);
        assert_eq!(names, 1, "the old record survives untouched");
        assert_eq!(
            (records[0].unit, records[0].selector, records[0].state),
            (14, 6, crate::stream_record::WriteState::Applied),
            "selector 6's recovery data is intact"
        );

        // The same protection for the SAME control while its leftover is
        // live: the control still holds the old applied bytes, and a write
        // of different bytes would orphan them.
        fake_camera::set_current(vec![1, 3, 2]);
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 3]))
            .expect("the refusal is not an ioctl error");
        assert_eq!(write.outcome, Applied::Nothing);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "the live leftover's bytes are still in the control: {:?}",
            fake_camera::log()
        );

        // But a SUPERSEDED record (its bytes no longer in the control) is
        // replaced freely: the leftover it described is already gone.
        fake_camera::set_current(vec![9, 9, 9]);
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 3]))
            .expect("a superseded record does not block");
        assert_eq!(write.outcome, Applied::Wrote);
        let (_, records) = stream_store_state(&dir);
        assert_eq!(
            (records[0].selector, records[0].applied.as_str()),
            (6, "010303"),
            "the superseded record is replaced by the new write's"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Plant a record through `save` and hand back its file path.
    fn plant_record(
        dir: &std::path::Path,
        id: &crate::uvc_descriptor::CameraIdentity,
        unit: u8,
        selector: u8,
        applied: &[u8],
        displaced: &[u8],
        confirmed: bool,
    ) -> std::path::PathBuf {
        let lock = crate::stream_record::acquire(id).expect("the lock is free");
        let record = crate::stream_record::save(lock, id, unit, selector, applied, displaced)
            .expect("plant a record");
        if confirmed {
            drop(record.mark_applied().expect("confirm the planted record"));
        } else {
            drop(record);
        }
        std::fs::read_dir(dir.join("ir-emitter-stream"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "json"))
            .expect("the planted record file")
    }

    /// Bookkeeping failure must not release the stream lock while the write
    /// it covers is live (#188, review round 5): the lock comes back from a
    /// failed save, rides the guard bare, and a failed confirmation keeps
    /// the record handle rather than dropping it.
    #[test]
    fn a_failed_save_keeps_the_lock_held_for_the_streams_lifetime() {
        // Staged via an UNREADABLE record file (EACCES), which is machine
        // trouble rather than a protected record. Meaningless as root, where
        // mode 000 still reads.
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: running as root, mode 000 does not refuse reads");
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-keeplock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let record_file = plant_record(&dir, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1], false);
        std::fs::set_permissions(&record_file, std::fs::Permissions::from_mode(0o000))
            .expect("make the record unreadable");

        let _fake = fake_camera::install(a_working_camera());
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("an unavailable store does not refuse the write");
        assert_eq!(
            write.outcome,
            Applied::Wrote,
            "machine trouble costs bookkeeping, not authentication"
        );
        assert!(write.record.is_none(), "nothing was recorded");
        assert!(
            write.lock.is_some(),
            "the lock must ride the unrecorded write for the stream's lifetime"
        );
        assert!(
            matches!(
                crate::stream_record::acquire(&asus),
                Err(crate::stream_record::AcquireError::Busy)
            ),
            "no second irlume may take the camera while the unrecorded change lives"
        );
        // The lock must also release on an EXPLICIT restore, before the guard
        // itself drops: the frozen-stream restart calls restore() and then
        // runs a fresh enable while the old guard still exists, and a
        // retained bare lock made that enable refuse against its own
        // predecessor (review round 9).
        let mut mode = UvcMode {
            handle: None,
            record: None,
            _lock: write.lock,
            unit: 14,
            selector: 6,
            restore: write.current,
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        mode.restore().expect("the unrecorded change restores");
        assert!(
            crate::stream_record::acquire(&asus).is_ok(),
            "an explicitly restored guard must release its bare lock before \
             the replacement enable runs"
        );
        drop(mode);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `prepared` record whose write may have SUCCEEDED is protected from
    /// replacement (#188, review round 7): a crash between the `SET_CUR` and
    /// the confirmation leaves `prepared` on disk with the applied bytes in
    /// the control, and its displaced value is the only route back.
    /// "Authorises nothing" never meant "may be destroyed".
    #[test]
    fn a_prepared_record_whose_bytes_are_live_is_not_written_over() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-gap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        // The crash-in-the-gap shape: prepared record, applied bytes ON the
        // camera (the SET_CUR landed, the confirmation did not).
        let record_file = plant_record(&dir, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1], false);
        let before = std::fs::read(&record_file).expect("the planted record");
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        // A later configuration wants different bytes on the same control.
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 3]))
            .expect("the refusal is not an ioctl error");
        assert_eq!(write.outcome, Applied::Nothing);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may stack on an unresolved change: {:?}",
            fake_camera::log()
        );
        assert_eq!(
            std::fs::read(&record_file).expect("still there"),
            before,
            "the gap record survives byte-for-byte"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record from a build with another schema is never written over
    /// (#188, review round 7): this build cannot know what it describes, and
    /// the claim path already refuses to act on it for the same reason.
    #[test]
    fn a_foreign_schema_record_is_not_written_over() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-schema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let record_file = plant_record(&dir, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1], true);
        // A newer build's record: same shape, schema 2.
        let body = std::fs::read_to_string(&record_file).unwrap();
        let newer = body.replacen("\"schema_version\":1", "\"schema_version\":2", 1);
        assert_ne!(body, newer, "the schema field must have been rewritten");
        std::fs::write(&record_file, &newer).unwrap();
        let _fake = fake_camera::install(a_working_camera());
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("the refusal is not an ioctl error");
        assert_eq!(write.outcome, Applied::Nothing);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "no write may destroy recovery data this build cannot read: {:?}",
            fake_camera::log()
        );
        assert_eq!(
            std::fs::read_to_string(&record_file).expect("still there"),
            newer,
            "the foreign record survives byte-for-byte"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A value somebody else set is left alone: same bytes, no record, no
    /// claim, no write (#188).
    #[test]
    fn a_value_someone_else_set_is_not_claimed() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-other-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _fake = fake_camera::install(fake_camera::Camera {
            // Another tool already established the exact wanted value.
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        let asus = identity(0x3277, 0x0059);
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("the control reads");
        assert_eq!(write.outcome, Applied::AlreadyHeld);
        let lock = write.lock.expect("no other guard lives, the lock is free");
        assert!(
            crate::stream_record::claim(lock, &asus, 14, 6, &write.current).is_none(),
            "no record exists, so these bytes are another writer's state"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "nothing may be written to a control irlume never changed: {:?}",
            fake_camera::log()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each claim spends one counted attempt, and the fourth is refused (#188).
    ///
    /// Simulates a control that keeps reading back as irlume's leftover no
    /// matter how many restores land — the pathology the counter exists for:
    /// without it, every stream open would send one more firmware write,
    /// forever.
    #[test]
    fn a_leftover_that_never_resolves_stops_being_claimed_after_three_attempts() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);
        let seed_lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        crate::stream_record::save(seed_lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("seed the leftover")
            .mark_applied()
            .expect("the seed write is confirmed")
            // The seeding "stream" dies without resolving: the drop releases
            // the lock and keeps the file.
            ;
        for attempt in 1..=crate::stream_record::MAX_RESTORE_ATTEMPTS {
            let lock = crate::stream_record::acquire(&asus)
                .unwrap_or_else(|_| panic!("the lock is free before claim {attempt}"));
            let (restore, record) = crate::stream_record::claim(lock, &asus, 14, 6, &[1, 3, 2])
                .unwrap_or_else(|| panic!("claim {attempt} is within the limit"));
            // Every restore is ATTEMPTED and rejected by the camera: the
            // attempt is spent in retire()'s pre-write publication, the
            // SET_CUR fails, and the re-promotion puts the record back in
            // force for the next round. A claim abandoned without a restore
            // attempt spends nothing (review round 11).
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![1, 3, 2],
                fail_set_from: Some((1, libc::EIO)),
                ..a_working_camera()
            });
            drop(UvcMode {
                handle: None,
                record: Some(record),
                _lock: None,
                unit: 14,
                selector: 6,
                restore,
                applied: vec![1, 3, 2],
                armed: true,
                active: true,
            });
            let (_, records) = stream_store_state(&dir);
            assert_eq!(
                records[0].restore_attempts, attempt,
                "the attempt is counted on disk in the step before the write"
            );
            assert_eq!(
                records[0].state,
                crate::stream_record::WriteState::Applied,
                "the failed restore re-promotes the record for the next round"
            );
        }
        let lock = crate::stream_record::acquire(&asus).expect("the lock is free");
        assert!(
            crate::stream_record::claim(lock, &asus, 14, 6, &[1, 3, 2]).is_none(),
            "the fourth claim is refused: the control never resolves and \
             writing again is the loop the counter stops"
        );
        assert_eq!(
            stream_store_state(&dir).0,
            1,
            "the spent record stays for a human, like the journal's"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `SET_CUR` the camera rejects leaves no record behind (#188): the
    /// record would describe a change that never happened.
    #[test]
    fn a_rejected_write_leaves_no_record() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!("irlume-rec-reject-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _fake = fake_camera::install(fake_camera::Camera {
            fail_set_from: Some((1, libc::EIO)),
            ..a_working_camera()
        });
        let asus = identity(0x3277, 0x0059);
        let write = check_and_apply_override(-1, &asus, &ctrl(14, 6, vec![1, 3, 2]))
            .expect("the checks pass; only the write is rejected");
        assert_eq!(write.outcome, Applied::Nothing);
        assert!(write.record.is_none());
        assert_eq!(
            stream_store_state(&dir).0,
            0,
            "a record must not describe a write the camera refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_late_capture_guard_refusal_sends_nothing_and_resolves_its_record() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-capture-guard-recorded-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let _fake = fake_camera::install(a_working_camera());
        let id = identity(0x3277, 0x0059);
        let calls = std::cell::Cell::new(0usize);

        let error = write_if_different_guarded(-1, 14, 6, 3, &[1, 3, 2], &id, &mut || {
            calls.set(calls.get() + 1);
            Err("privacy engaged after initial authorization".into())
        })
        .expect_err("the late privacy boundary must refuse the forward write");

        assert!(
            matches!(error, CaptureWriteError::Guard(ref why) if why.contains("privacy engaged")),
            "{error:?}"
        );
        assert_eq!(
            calls.get(),
            1,
            "the guard runs exactly at the write boundary"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|request| matches!(request, fake_camera::Request::Set(_))),
            "no SET_CUR may follow the refusal: {:?}",
            fake_camera::log()
        );
        assert_eq!(
            stream_store_state(&dir).0,
            0,
            "the prepared no-write record must be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_late_capture_guard_also_blocks_an_unrecorded_write() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-capture-guard-unrecorded-{}",
            std::process::id()
        ));
        let lock_path = dir.join("not-a-directory");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        std::fs::write(&lock_path, b"block lock directory creation").expect("blocking file");
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &lock_path);
        let _fake = fake_camera::install(a_working_camera());
        let id = identity(0x3277, 0x0059);
        let calls = std::cell::Cell::new(0usize);

        let error = write_if_different_guarded(-1, 14, 6, 3, &[1, 3, 2], &id, &mut || {
            calls.set(calls.get() + 1);
            Err("privacy became unreadable".into())
        })
        .expect_err("journal degradation must not bypass the privacy boundary");

        assert!(matches!(error, CaptureWriteError::Guard(_)), "{error:?}");
        assert_eq!(calls.get(), 1);
        assert!(
            !fake_camera::log()
                .iter()
                .any(|request| matches!(request, fake_camera::Request::Set(_))),
            "the degraded unrecorded path still sends nothing"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_capture_action_arm_propagates_the_late_guard_refusal() {
        use std::os::fd::AsRawFd as _;

        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-capture-action-guard-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);
        let file = std::fs::File::open("/dev/null").expect("stable fake fd");
        let id = identity(0x3277, 0x0059);
        let control = || ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]);
        let actions = [
            CaptureAction::Override(control()),
            CaptureAction::DeviceDefault {
                unit: 14,
                selector: 6,
            },
            CaptureAction::KnownPayload(control()),
        ];

        for action in actions {
            let _fake = fake_camera::install(a_face_auth_camera());
            let error = apply_capture_action_guarded(file.as_raw_fd(), &id, action, &mut || {
                Err("late privacy refusal".into())
            })
            .expect_err("every forward-write action must propagate the guard");
            assert!(error.contains("privacy refusal"), "{error}");
            assert!(
                !fake_camera::log()
                    .iter()
                    .any(|request| matches!(request, fake_camera::Request::Set(_))),
                "no action arm may degrade the refusal into best-effort apply"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// IR Torch's applied value IS the camera's default, so there is nothing
    /// for the stream end to restore.
    ///
    /// `intended_value` derives the torch payload from `GET_DEF`, which is the
    /// exact value the guard writes back. Arming on it made every stream end
    /// send a `SET_CUR` that changed nothing: one pointless firmware write per
    /// capture. `apply_device_default` reports the bytes it wrote so `enable`
    /// can see they equal the restore and leave the guard unarmed.
    #[test]
    fn applying_the_ir_torch_default_leaves_nothing_to_restore() {
        let _lock = crate::testenv::env_lock();
        let def = torch(2, 120); // ON, at a power inside the reported range
        let _fake = fake_camera::install(fake_camera::Camera {
            current: def.clone(),
            len: 8,
            // Exactly GET_CUR + SET_CUR, as the specification pins IR Torch.
            info: 3,
            def: def.clone(),
            min: torch(0, 10),
            max: torch(0b011, 200),
            res: torch(0, 1),
            ..Default::default()
        });

        let asus = identity(0x3277, 0x0059);
        let (write, sent) =
            apply_device_default(-1, &asus, 14, crate::uvc_descriptor::MSXU_IR_TORCH)
                .expect("a conformant torch takes its own default");
        assert_eq!(sent, def, "the applied bytes are the camera's own GET_DEF");
        // The fixture starts at the default, so there is nothing to write: the
        // torch's own value IS the default, which is the point of the case.
        assert_eq!(
            write.outcome,
            Applied::AlreadyHeld,
            "a control already at the value it wants is not written again"
        );

        // The guard, armed the way `enable` arms it: the write went out, but
        // it carried the restore bytes, so nothing is outstanding.
        drop(UvcMode {
            handle: None,
            record: None,
            _lock: None,
            unit: 14,
            selector: crate::uvc_descriptor::MSXU_IR_TORCH,
            restore: def.clone(),
            applied: vec![1, 3, 2],
            armed: write.outcome == Applied::Wrote,
            // The torch IS on: its default is an active mode. Active without
            // being armed is exactly the pair this field exists to separate.
            active: true,
        });
        let sets = fake_camera::log()
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set(_)))
            .count();
        assert_eq!(
            sets, 0,
            "the torch's own default was already there, so applying it writes \
             nothing and the stream's end has nothing to put back"
        );
    }

    /// Somebody else moves the control while setup is measuring, and setup
    /// notices BEFORE it writes.
    ///
    /// `original` is read, then `intended_value` runs, then a whole baseline
    /// frame measurement, then the record's create/write/fsync/rename/fsync. The
    /// per-camera flock excludes other irlume processes and nothing else, so a
    /// vendor tool can move the control anywhere inside that window. Recording a
    /// value that is no longer there means the eventual restore writes bytes
    /// irlume never found on this camera, which is the one thing the rest of
    /// this file promises not to do. Recovery already re-read for exactly this
    /// reason; discovery did not.
    #[test]
    fn discovery_refuses_when_the_control_moved_while_it_was_measuring() {
        let _lock = crate::testenv::env_lock();
        let camera = fake_camera::Camera {
            // The first GET_CUR answers D0 and THEN the control moves, so
            // the re-read immediately before the write is what sees it.
            change_after_gets: Some((1, vec![1, 3, 3, 0, 0, 0, 0, 0, 0])),
            ..a_face_auth_camera()
        };
        let (outcome, log, current, dir) =
            run_discovery(camera, "moved-while-measuring", || Some(50.0));

        match outcome {
            Ok(Attempt::NotUsable(why)) => {
                assert!(
                    why.contains("changed while setup was measuring"),
                    "the refusal must name what happened, got: {why}"
                );
                assert!(
                    why.contains("nothing was sent"),
                    "and must say the camera was left alone, got: {why}"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        // The whole point: not one byte reached the camera.
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set { .. })),
            "nothing may be written once the control is known to have moved: {log:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 3, 0, 0, 0, 0, 0, 0],
            "the other writer's value must be left exactly as it was found"
        );
        // The re-read has to have actually happened, or this passed for the
        // wrong reason.
        assert!(
            log.iter()
                .filter(|r| matches!(
                    r,
                    fake_camera::Request::Get {
                        query: UVC_GET_CUR,
                        ..
                    }
                ))
                .count()
                >= 2,
            "the control must be re-read immediately before the write: {log:?}"
        );
        // And the record is gone, because nothing was written: leaving it would
        // make the next run refuse this camera over a change never made.
        let store = dir.join("ir-emitter-journal");
        let left: Vec<_> = std::fs::read_dir(&store)
            .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "no camera write happened, so no undo record may survive: {left:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pre-write guard refusing before the FIRST exploratory write ends the
    /// run with the guard's reason and zero bytes sent (#193 review: the early
    /// privacy sample alone left the whole pipeline as a check-to-write window).
    #[test]
    fn a_guard_refusal_before_the_first_write_sends_nothing() {
        let _lock = crate::testenv::env_lock();
        let (outcome, log, current, dir) = run_discovery_guarded(
            a_face_auth_camera(),
            "guard-first",
            || Some(50.0),
            || Err("the hardware privacy shutter is engaged".to_string()),
        );
        assert!(
            matches!(&outcome, Err(TryFailure::Guard(why)) if why.contains("engaged")),
            "the refusal must carry the guard's reason: {outcome:?}"
        );
        assert!(
            !log.iter()
                .any(|r| matches!(r, fake_camera::Request::Set { .. })),
            "a refused run may not write: {log:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the control is untouched"
        );
        let left: Vec<_> = std::fs::read_dir(dir.join("ir-emitter-journal"))
            .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "nothing was written, so no undo record may survive: {left:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The guard is consulted before EACH forward write, not once: a refusal
    /// arriving between the restore and the final re-apply leaves the control
    /// at its original value, with the record resolved and exactly the two
    /// writes of the measurement (apply, restore) on the wire.
    #[test]
    fn a_guard_refusal_before_the_final_write_leaves_the_control_restored() {
        let _lock = crate::testenv::env_lock();
        let mut readings = optically_proven_d1_triplet().into_iter();
        let mut calls = 0;
        let (outcome, log, current, dir) = run_discovery_guarded(
            a_face_auth_camera(),
            "guard-final",
            || readings.next(),
            || {
                calls += 1;
                if calls == 1 {
                    Ok(())
                } else {
                    Err("the hardware privacy shutter is engaged".to_string())
                }
            },
        );
        assert!(
            matches!(&outcome, Err(TryFailure::Guard(why)) if why.contains("engaged")),
            "the second consultation must be able to refuse: {outcome:?}"
        );
        let sets: Vec<_> = log
            .iter()
            .filter(|r| matches!(r, fake_camera::Request::Set { .. }))
            .collect();
        assert_eq!(
            sets.len(),
            2,
            "exactly the measurement's apply and restore, nothing after the refusal: {log:?}"
        );
        assert_eq!(
            current,
            vec![1, 3, 1, 0, 0, 0, 0, 0, 0],
            "the control ends where it began"
        );
        let left: Vec<_> = std::fs::read_dir(dir.join("ir-emitter-journal"))
            .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "the restore was confirmed, so the record must be resolved: {left:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Recovering a MISFILED record leaves exactly one file behind, and then
    /// none.
    ///
    /// The attempt counter is written before the restoring write. Deriving that
    /// path from the record's contents put the incremented copy in a SECOND
    /// file, and the clear afterwards removed only the one that was read — two
    /// records for one operation, the survivor pending forever. The earlier
    /// misfiled test only reached the already-restored branch and never took
    /// this one.
    #[test]
    fn recovering_a_misfiled_record_leaves_no_duplicate() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-misfiled-attempt");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let record = crate::emitter_journal::PendingWrite {
            schema_version: crate::emitter_journal::SCHEMA_VERSION,
            engine_version: "test".into(),
            descriptor_sha256: crate::emitter_journal::fingerprint(&id),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            unit: ms.unit_id,
            selector,
            len: 3,
            original: crate::emitter_journal::to_hex(&[1, 3, 1]),
            attempted: crate::emitter_journal::to_hex(&[1, 3, 2]),
            restore_attempts: 0,
            boot_id: None,
            pid: None,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
        };
        // Deliberately NOT under the name its own fields produce.
        let store = dir.join("ir-emitter-journal");
        std::fs::create_dir_all(&store).expect("store");
        let misfiled =
            store.join("1111111111111111111111111111111111111111111111111111111111111111.json");
        std::fs::write(
            &misfiled,
            serde_json::to_string(&record).expect("serialize"),
        )
        .expect("plant");

        // The control still holds this run's exploratory value, so recovery
        // takes the counting-and-restoring branch rather than already-restored.
        let camera = fake_camera::Camera {
            current: vec![1, 3, 2],
            ..a_working_camera()
        };
        let _fake = fake_camera::install(camera);

        let outcome = recover_pending_write(-1, &id);
        assert!(
            matches!(outcome, RecoveryOutcome::Restored { .. }),
            "the restoring branch must be the one taken: {outcome:?}"
        );
        let left = std::fs::read_dir(&store)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            left, 0,
            "one operation must not leave a second record behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refusal that writes nothing does not spend an attempt.
    ///
    /// The counter is incremented before the write so a kill during the write is
    /// counted. But the re-read that follows can refuse, and then nothing was
    /// written: three such passes would exhaust the budget and leave the emitter
    /// off for good over writes that never happened. The count goes back.
    #[test]
    fn a_refusal_that_writes_nothing_gives_the_attempt_back() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join("irlume-attempt-giveback");
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = [
            crate::uvc_descriptor::MSXU_IR_TORCH,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
        ]
        .into_iter()
        .find(|s| ms.advertises(*s))
        .expect("fixture advertises an emitter selector");

        let record = crate::emitter_journal::PendingWrite {
            schema_version: crate::emitter_journal::SCHEMA_VERSION,
            engine_version: "test".into(),
            descriptor_sha256: crate::emitter_journal::fingerprint(&id),
            usb_id: id.usb_id(),
            interface_number: id.interface_number,
            unit: ms.unit_id,
            selector,
            len: 3,
            original: crate::emitter_journal::to_hex(&[1, 3, 1]),
            attempted: crate::emitter_journal::to_hex(&[1, 3, 2]),
            restore_attempts: 0,
            boot_id: None,
            pid: None,
            serial: id.serial.clone(),
            usb_devpath: id.usb_devpath.clone(),
        };
        let path = crate::emitter_journal::save(&record).expect("plant");

        // Authorises on the first read, then something else moves the control
        // before the re-read.
        let camera = fake_camera::Camera {
            current: vec![1, 3, 2],
            change_after_gets: Some((1, vec![1, 3, 3])),
            ..a_working_camera()
        };
        let _fake = fake_camera::install(camera);

        let outcome = recover_pending_write(-1, &id);
        assert!(
            matches!(outcome, RecoveryOutcome::Unresolved(_)),
            "{outcome:?}"
        );
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "nothing was written, so nothing should have been spent"
        );

        let after: crate::emitter_journal::PendingWrite =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read back"))
                .expect("parse");
        assert_eq!(
            after.restore_attempts, 0,
            "an attempt that wrote nothing must be given back"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unresolved record stops ALL THREE of the sources a capture can apply
    /// from, not just the recovery write.
    ///
    /// This is the finding review caught: the refusal was logged and then the
    /// configured control was applied to the very unit and selector the record
    /// named, on the next line, at every stream open and every eighth frame of a
    /// burst. Each source is checked separately, because a guard placed before
    /// the override alone would leave the other two writing.
    #[test]
    fn an_unresolved_record_stops_every_source_a_capture_could_write_from() {
        let _lock = crate::testenv::env_lock();
        let id = identity(0x3277, 0x0059);
        let blocked = [
            RecoveryOutcome::Unresolved("3 attempts did not take".into()),
            RecoveryOutcome::OwnerStillRunning { pid: 4321 },
        ];

        for recovery in &blocked {
            // Source 1: the env override, the only path the user asked for.
            assert_eq!(
                planned_action(
                    recovery,
                    Some(EmitterControl {
                        unit: 14,
                        selector: 6,
                        payload: vec![1, 3, 2],
                    }),
                    &id
                ),
                CaptureAction::Nothing,
                "override under {recovery:?}"
            );

            // Source 2: the control ir-setup recorded. Pointed at a real conf so
            // the branch is genuinely reachable, otherwise this would pass
            // because there was nothing to apply.
            let dir = std::env::temp_dir().join("irlume-planned-action");
            let _ = std::fs::create_dir_all(&dir);
            let conf = dir.join("ir_emitter.conf");
            let (unit, selector) = {
                let ms = id.microsoft_xu().expect("fixture publishes a Microsoft XU");
                let selector = [
                    crate::uvc_descriptor::MSXU_IR_TORCH,
                    crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                ]
                .into_iter()
                .find(|s| ms.advertises(*s))
                .expect("fixture advertises an emitter selector");
                (ms.unit_id, selector)
            };
            std::fs::write(&conf, format!("{} {unit}:{selector}", id.usb_id()))
                .expect("write conf");
            let _env = EnvGuard::set("IRLUME_IR_EMITTER_CONF", &conf);

            assert_eq!(
                planned_action(&RecoveryOutcome::NothingPending, None, &id),
                CaptureAction::DeviceDefault { unit, selector },
                "the conf branch must be reachable, or the next assertion proves nothing"
            );
            assert_eq!(
                planned_action(recovery, None, &id),
                CaptureAction::Nothing,
                "recorded control under {recovery:?}"
            );
            drop(_env);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A record belonging to a DIFFERENT camera must not turn this camera's
    /// emitter off. A machine with a detached second camera would otherwise drop
    /// to password-only login for no reason.
    #[test]
    fn a_record_for_another_camera_does_not_stop_this_one() {
        let _lock = crate::testenv::env_lock();
        let _env = EnvGuard::unset("IRLUME_IR_EMITTER_CONF");
        let id = identity(0x3277, 0x0059);
        let ctrl = EmitterControl {
            unit: 14,
            selector: 6,
            payload: vec![1, 3, 2],
        };
        assert_eq!(
            planned_action(&RecoveryOutcome::ForAnotherCamera, Some(ctrl.clone()), &id),
            CaptureAction::Override(ctrl),
            "another camera's record is not this camera's business"
        );
    }

    /// The message an operator reads has to say why face authentication stopped,
    /// not only that a record exists. A refusal that does not explain the symptom
    /// sends someone hunting through the wrong subsystem.
    #[test]
    fn a_refusal_says_the_emitter_will_not_light() {
        // The message embeds `store_dir()`, which reads `IRLUME_STATE_DIR`. Read
        // once here and once in the assertion, with other tests flipping that
        // variable in the same process, the two could disagree and this failed
        // for reasons having nothing to do with the message. It showed up as a
        // test that "caught" unrelated mutants.
        let _lock = crate::testenv::env_lock();
        let _env = EnvGuard::set("IRLUME_STATE_DIR", "/var/lib/irlume-message-test");
        let msg = RecoveryOutcome::Unresolved("the control reads [1, 3, 2]".into())
            .message()
            .expect("a refusal is always reported");
        assert!(msg.contains("will not write"), "{msg}");
        assert!(msg.contains("will not light"), "{msg}");
        // And where to find the bytes that would put it back.
        assert!(
            msg.contains(&crate::emitter_journal::store_dir().display().to_string()),
            "{msg}"
        );
    }

    #[test]
    fn encode_parse_roundtrip() {
        let c = EmitterControl {
            unit: 14,
            selector: 6,
            payload: vec![1, 3, 2, 0],
        };
        assert_eq!(parse_control(&c.encode()), Some(c));
    }

    use crate::testenv::EnvGuard;

    /// Serializes access to the process env vars these tests flip
    /// (`IRLUME_IR_EMITTER`, `IRLUME_IR_EMITTER_CONF`).
    ///
    /// `crate::testenv::ENV_LOCK`, not a private one. A module-private mutex
    /// over a process-global serialises the module against itself and nothing
    /// else, so these raced the capture tests in `lib.rs` that flip their own
    /// variables in the same process.
    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        crate::testenv::env_lock()
    }

    /// An fd that is open but is not a UVC device, so every XU ioctl fails
    /// (ENOTTY): exercises the query-failure paths without touching a camera.
    /// A camera identity backed by the real ASUS descriptor bytes, so these
    /// exercise the same parsing path production uses.
    fn identity(vid: u16, pid: u16) -> crate::uvc_descriptor::CameraIdentity {
        crate::uvc_descriptor::CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 2,
            vid,
            pid,
            serial: Some("200901010001".into()),
            usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb3/3-5".into(),
        }
    }

    fn non_uvc_fd() -> std::fs::File {
        std::fs::File::open("/dev/null").expect("open /dev/null")
    }

    /// A real `Arc<Handle>` over a node that is not a UVC camera.
    ///
    /// `Device::with_path` is a plain `open(2)` with no ioctl, so `/dev/null`
    /// serves. The point is the TYPE: `enable` no longer accepts a bare
    /// integer, so a test reaches it the same way production does, through a
    /// handle that keeps the descriptor alive.
    fn non_uvc_handle() -> std::sync::Arc<v4l::device::Handle> {
        v4l::Device::with_path("/dev/null")
            .expect("open /dev/null")
            .handle()
    }

    #[test]
    fn parse_control_accepts_decimal_and_hex() {
        assert_eq!(
            parse_control("14:6:1,3,2"),
            Some(EmitterControl {
                unit: 14,
                selector: 6,
                payload: vec![1, 3, 2],
            })
        );
        assert_eq!(
            parse_control(" 0x0E:0X06:0x01,255 "),
            Some(EmitterControl {
                unit: 14,
                selector: 6,
                payload: vec![1, 255],
            })
        );
    }

    #[test]
    fn parse_control_rejects_garbage() {
        // Empty / non-numeric / missing fields.
        assert_eq!(parse_control(""), None);
        assert_eq!(parse_control("   "), None);
        assert_eq!(parse_control("abc"), None);
        assert_eq!(parse_control("1:2"), None); // no payload section
        assert_eq!(parse_control("1:2:"), None); // empty payload
        assert_eq!(parse_control("x:2:1"), None); // bad unit
        assert_eq!(parse_control("1:y:1"), None); // bad selector
                                                  // Out-of-range unit/selector (u8 overflow) fail the whole parse.
        assert_eq!(parse_control("256:1:1"), None);
        assert_eq!(parse_control("1:300:1"), None);
        assert_eq!(parse_control("1:2:300"), None); // byte out of range

        // Any unparseable byte rejects the whole control. This previously
        // dropped the bad field and kept going, so "1:2:1,300,2" became the
        // two-byte payload [1, 2]: a typo or a corrupted file quietly turned
        // into a different write than the one its author wrote down.
        assert_eq!(parse_control("1:2:1,300,2"), None);
        assert_eq!(parse_control("1:2:1,bad,2"), None);
        assert_eq!(parse_control("1:2:1,,2"), None);
        assert_eq!(parse_control("1:2:1,2,"), None);

        // A trailing field means the value is not what it appears to be.
        assert_eq!(parse_control("1:2:3:4"), None);

        // Hex and decimal still parse, and a valid payload is unchanged.
        assert_eq!(
            parse_control("14:6:1,0x03,2").map(|c| c.payload),
            Some(vec![1, 3, 2])
        );
    }

    #[test]
    fn known_control_table_is_keyed_on_usb_identity_not_a_name() {
        // The modules with the validated interface-3 payload.
        let asus = known_control(0x3277, 0x0059).expect("ASUS entry");
        assert_eq!(asus.unit, 14);
        assert_eq!(
            asus.selector,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION
        );

        let nexigo = known_control(0x3443, 0xc803).expect("N930W entry");
        assert_eq!(nexigo.unit, 4);
        assert_eq!(
            nexigo.selector,
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION
        );

        // The same model name under a second USB identity. One unit's
        // descriptor and `ir-setup` run are on record (#1311): unit 4,
        // selector 0x06 and the interface-3 D1 payload, as for c803.
        assert_eq!(
            known_control(0x3443, 0x930d),
            Some(EmitterControl {
                unit: 4,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                payload: vec![1, 3, 2, 0, 0, 0, 0, 0, 0],
            })
        );
        assert_eq!(known_control(0x3443, 0x930e), None); // same vendor, other product

        // A different camera gets nothing, however it names itself. The old
        // table matched `card.contains("ASUS")`, so any camera with that word
        // in its name received nine bytes at unit 14 selector 6.
        assert_eq!(known_control(0x046d, 0x085e), None); // Logitech Brio
        assert_eq!(known_control(0x3277, 0x0060), None); // same vendor, other product
        assert_eq!(known_control(0x0000, 0x0000), None);
    }

    /// The `3443:930d` identity over the descriptor file its contributor
    /// posted (#1311), as read through the given VideoControl interface.
    fn identity_930d(interface_number: u8) -> crate::uvc_descriptor::CameraIdentity {
        crate::uvc_descriptor::CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/nexigo-3443-930d.descriptors").to_vec(),
            active_configuration: 1,
            interface_number,
            vid: 0x3443,
            pid: 0x930d,
            serial: None,
            usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb1/1-3".into(),
        }
    }

    #[test]
    fn the_930d_entry_applies_on_its_ir_function_and_not_on_its_colour_function() {
        let _lock = crate::testenv::env_lock();
        let _env = EnvGuard::set(
            "IRLUME_IR_EMITTER_CONF",
            "/definitely/missing/930d-emitter.conf",
        );
        let entry = known_control(0x3443, 0x930d).expect("930d entry");

        // The IR function (VideoControl interface 2) carries Microsoft unit 4
        // advertising selector 0x06 in a one-configuration device, so a
        // capture with nothing saved plans the built-in payload.
        let ir = identity_930d(2);
        assert!(control_is_documented(&ir, &entry));
        assert_eq!(
            planned_action(&RecoveryOutcome::NothingPending, None, &ir),
            CaptureAction::KnownPayload(entry.clone())
        );

        // The colour function has the same unit number, advertising nothing.
        let colour = identity_930d(0);
        assert!(!control_is_documented(&colour, &entry));
        assert_eq!(
            planned_action(&RecoveryOutcome::NothingPending, None, &colour),
            CaptureAction::Nothing
        );

        // The payload names the IR function's own streaming interface. It is
        // the value `ir-setup` builds from the GET_DEF and GET_MAX the
        // contributor's tool read from this unit (01 03 01 and 01 03 03),
        // and the mode `ir-setup` printed for it.
        let function = ir.ir_function_evidence().expect("the IR function");
        assert_eq!(entry.payload[1], function.streaming_interface);
        assert_eq!(
            face_auth_payload(&[1, 3, 1, 0, 0, 0, 0, 0, 0], &[1, 3, 3, 0, 0, 0, 0, 0, 0]),
            Ok(entry.payload.clone())
        );
        assert_eq!(
            face_auth_mode_evidence(&entry.payload).as_deref(),
            Some("interface 0x03 set to D1 (alternative illumination)")
        );
    }

    /// A table arm names one product, not a family. The point checks in this
    /// module try one or two neighbours per vendor (3277:0060 and 3443:930e
    /// above, 5986:2113 and 5986:1142 in the T480 test below), so an arm
    /// widened to a range or an alternation around a listed product would
    /// still pass them; this walks every product ID of each vendor in the
    /// table.
    #[test]
    fn known_control_matches_only_the_listed_products_of_each_vendor() {
        for (vid, listed) in [
            (0x3277_u16, &[0x0059_u16][..]),
            (0x3443, &[0x930d, 0xc803][..]),
            (0x5986, &[0x1141][..]),
        ] {
            let matched: Vec<u16> = (0..=u16::MAX)
                .filter(|&pid| known_control(vid, pid).is_some())
                .collect();
            assert_eq!(matched, listed, "vendor {vid:04x}");
        }
    }

    #[test]
    fn known_control_t480_uses_its_validated_interface_one_d1_payload() {
        // #887's capture-path evidence records this exact unit, selector and
        // payload. The ASUS/NexiGo payload addresses interface 3, not 1.
        assert_eq!(
            known_control(0x5986, 0x1141),
            Some(EmitterControl {
                unit: 8,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                payload: vec![1, 1, 2, 0, 0, 0, 0, 0, 0],
            })
        );
        assert_eq!(known_control(0x5986, 0x2113), None); // T480 RGB camera
        assert_eq!(known_control(0x5986, 0x1142), None); // unvalidated sibling
    }

    #[test]
    fn valid_ctrl_len_bounds() {
        // GET_LEN plausibility: 1..=64 accepted, 0 and oversize rejected.
        assert_eq!(valid_ctrl_len(0), None);
        assert_eq!(valid_ctrl_len(1), Some(1));
        assert_eq!(valid_ctrl_len(9), Some(9));
        assert_eq!(valid_ctrl_len(64), Some(64));
        assert_eq!(valid_ctrl_len(65), None);
        assert_eq!(valid_ctrl_len(usize::MAX), None);
    }

    #[test]
    fn a_persisted_control_is_bound_to_the_camera_it_was_found_on() {
        let _g = env_guard();
        let dir = std::env::temp_dir().join(format!("irlume-emitter-conf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("ir_emitter.conf");
        std::env::set_var("IRLUME_IR_EMITTER_CONF", &conf);

        let asus = identity(0x3277, 0x0059);
        let other = identity(0x046d, 0x085e);
        let ctrl = EmitterControl {
            unit: 14,
            selector: 6,
            payload: vec![1, 3, 2],
        };

        save_conf(&asus, &ctrl).unwrap();
        assert_eq!(
            std::fs::read_to_string(&conf).unwrap(),
            "3277:0059 14:6",
            "the file records which camera and which control, and no payload"
        );
        assert_eq!(load_conf(&asus), Some((14, 6)));

        // The reason the identity is recorded: unit and selector numbers mean
        // nothing across cameras, so a file written for one module must not be
        // replayed into another that happens to expose something at the same
        // coordinates.
        assert_eq!(load_conf(&other), None);

        // A file written before 0.7.1 has no identity. It came from a search
        // that wrote invented payloads until the picture brightened, and there
        // is no record of what camera it belongs to, so it is refused outright.
        std::fs::write(&conf, "14:6:1,3,2").unwrap();
        assert_eq!(load_conf(&asus), None);
        // Including one that carries the old second "boost" line.
        std::fs::write(&conf, "4:13:1,3,2,0\n4:9:255,255").unwrap();
        assert_eq!(load_conf(&asus), None);

        // Only the two controls discovery can record are accepted. A file
        // naming any other Microsoft selector would otherwise put query and
        // write traffic onto an unrelated control on every capture.
        std::fs::write(&conf, "3277:0059 14:1").unwrap();
        assert_eq!(load_conf(&asus), None, "Focus is not an emitter control");
        std::fs::write(&conf, "3277:0059 14:9").unwrap();
        assert_eq!(load_conf(&asus), None, "Metadata is not an emitter control");
        std::fs::write(&conf, "3277:0059 14:10").unwrap();
        assert_eq!(load_conf(&asus), Some((14, 10)), "IR Torch is");

        // A stamped file that still carries a payload is refused too. Storing a
        // payload at all is the defect: it is an unauthenticated value that
        // would be replayed into the camera on every capture, and nothing about
        // a file proves those bytes were ever the device's own.
        std::fs::write(&conf, "3277:0059 14:6:1,3,2").unwrap();
        assert_eq!(load_conf(&asus), None);

        std::fs::remove_file(&conf).unwrap();
        assert_eq!(load_conf(&asus), None);

        std::env::remove_var("IRLUME_IR_EMITTER_CONF");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A control is only applied automatically when the attached camera's own
    /// descriptor says that unit is Microsoft's and advertises that selector.
    #[test]
    fn only_a_control_the_camera_documents_is_applied_automatically() {
        let asus = identity(0x3277, 0x0059);

        // Unit 14 selector 6 is the Microsoft Face Authentication control on
        // this camera, confirmed against its real descriptor.
        assert!(control_is_documented(
            &asus,
            &EmitterControl {
                unit: 14,
                selector: 6,
                payload: vec![1, 3, 2]
            }
        ));

        // The shape that killed the reporter's camera: a vendor unit this
        // camera does not present as Microsoft's, at an unadvertised selector.
        assert!(!control_is_documented(
            &asus,
            &EmitterControl {
                unit: 4,
                selector: 13,
                payload: vec![1, 3, 2, 0]
            }
        ));
        // Right unit, selector the descriptor does not advertise.
        assert!(!control_is_documented(
            &asus,
            &EmitterControl {
                unit: 14,
                selector: 10,
                payload: vec![0; 8]
            }
        ));
        // A unit that exists on the OTHER VideoControl function of the same
        // physical camera. Unit numbers are not addresses.
        assert!(!control_is_documented(
            &asus,
            &EmitterControl {
                unit: 7,
                selector: 6,
                payload: vec![1]
            }
        ));
    }

    #[test]
    fn enable_honors_off_env_and_config_precedence() {
        const DEV: &str = "/dev/irlume-test-missing";
        let _g = env_guard();
        let _roots = crate::hostfs::test::empty_fixture();
        let dir = std::env::temp_dir().join(format!("irlume-emitter-en-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Point the conf away from any real /var/lib/irlume install.
        std::env::set_var("IRLUME_IR_EMITTER_CONF", dir.join("none.conf"));
        let h = non_uvc_handle();

        // `off`/`none` disable before any control lookup or ioctl.
        std::env::set_var("IRLUME_IR_EMITTER", "off");
        assert!(!enable(h.clone(), "ASUS", DEV).lit());
        std::env::set_var("IRLUME_IR_EMITTER", "none");
        assert!(!enable(h.clone(), "ASUS", DEV).lit());
        // A valid env control is parsed, but SET_CUR on a non-UVC fd fails.
        std::env::set_var("IRLUME_IR_EMITTER", "14:6:1,3,2");
        assert!(!enable(h.clone(), "whatever", DEV).lit());
        std::env::remove_var("IRLUME_IR_EMITTER");
        // The card string is no longer consulted at all; identity comes from
        // the USB IDs, and DEV does not exist, so nothing is applied.
        assert!(!enable(h.clone(), "Some Unknown Cam", DEV).lit());
        // A table entry now requires the USB identity to match AND the
        // descriptor to confirm the unit, neither of which a fake path offers.
        assert!(!enable(h.clone(), "ASUS", DEV).lit());
        // A persisted control naming an undocumented unit is refused: this is
        // the migration path that stops pre-0.7.1 configs from writing.
        save_conf(
            &identity(0x3277, 0x0059),
            &EmitterControl {
                unit: 1,
                selector: 2,
                payload: vec![7],
            },
        )
        .unwrap();
        assert!(!enable(h.clone(), "Some Unknown Cam", DEV).lit());

        std::env::remove_var("IRLUME_IR_EMITTER_CONF");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- #159 safety properties -------------------------------------------

    /// A camera that has stopped answering must be distinguishable from one that
    /// simply does not implement a control. Collapsing the two is what let the
    /// old sweep keep writing to a dying camera.
    #[test]
    fn a_timeout_is_not_mistaken_for_an_unsupported_control() {
        assert_eq!(XuError::from_errno(libc::EPIPE), XuError::Unsupported);
        assert_eq!(XuError::from_errno(libc::EINVAL), XuError::Unsupported);
        assert_eq!(XuError::from_errno(libc::ENOENT), XuError::Unsupported);

        // ETIMEDOUT is the errno behind the -110 in the #159 report.
        assert_eq!(
            XuError::from_errno(libc::ETIMEDOUT),
            XuError::Unresponsive(libc::ETIMEDOUT)
        );
        for e in [libc::ENODEV, libc::EPROTO, libc::EILSEQ, libc::EIO] {
            assert_eq!(XuError::from_errno(e), XuError::Unresponsive(e));
        }
    }

    /// An errno nobody anticipated must be treated as dangerous, not as a
    /// harmless "unsupported". Getting this default backwards is how a new
    /// failure mode would silently become another sweep.
    #[test]
    fn an_unrecognised_errno_is_treated_as_dangerous() {
        assert_eq!(XuError::from_errno(0), XuError::Unresponsive(0));
        assert_eq!(XuError::from_errno(9999), XuError::Unresponsive(9999));
    }

    #[test]
    fn a_control_is_only_written_when_get_info_permits_it() {
        const GET: u8 = 1 << 0;
        const SET: u8 = 1 << 1;
        const AUTO_DISABLED: u8 = 1 << 2;
        const COMMIT_DISABLED: u8 = 1 << 5;

        assert!(info_allows_set(SET));
        assert!(info_allows_set(GET | SET));
        // Microsoft specifies GET_INFO = 3 for IR Torch.
        assert!(info_allows_set(3));

        assert!(
            !info_allows_set(GET),
            "read-only control must not be written"
        );
        assert!(!info_allows_set(0));
        assert!(!info_allows_set(SET | AUTO_DISABLED));
        assert!(!info_allows_set(SET | COMMIT_DISABLED));
    }

    /// The emitter path must refuse a camera whose descriptors it cannot read,
    /// rather than falling back to probing. This is the exact decision that
    /// separates the new code from the one that destroyed a camera.
    #[test]
    fn discovery_refuses_a_camera_with_no_microsoft_control_unit() {
        let _g = env_guard();
        let f = non_uvc_fd();
        let mut measure = || Some(0.0f32);
        // Interface 0 of the real ASUS camera: two vendor extension units and
        // no Microsoft one. Exactly the case the old code answered by writing
        // guessed payloads to both of them.
        let no_ms = crate::uvc_descriptor::CameraIdentity {
            descriptors: include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").to_vec(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x3277,
            pid: 0x0059,
            serial: Some("200901010001".into()),
            usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb3/3-5".into(),
        };
        let mut permit = || Ok(());
        let err = discover(
            std::os::fd::AsRawFd::as_raw_fd(&f),
            &no_ms,
            &mut measure,
            &mut permit,
        )
        .unwrap_err();
        match err {
            DiscoveryError::NoMicrosoftXu { seen } => assert_eq!(seen, vec![4, 7]),
            other => panic!("expected NoMicrosoftXu, got {other:?}"),
        }
    }

    /// Every failure mode has to say what happened and what to do, because the
    /// user of this path is someone whose camera is not working.
    #[test]
    fn discovery_errors_explain_themselves() {
        let no_xu = DiscoveryError::NoMicrosoftXu { seen: vec![4, 7] };
        let s = no_xu.to_string();
        assert!(s.contains("[4, 7]"), "{s}");
        assert!(s.contains("IRLUME_IR_EMITTER"), "{s}");

        // A refusal is not a dead camera and must not be reported as one.
        let refused = DiscoveryError::Unresponsive {
            unit: 14,
            selector: 6,
            err: XuError::Unsupported,
        };
        let r = refused.to_string();
        assert!(r.contains("refused a request"), "{r}");
        assert!(!r.contains("stopped responding"), "{r}");

        let dead = DiscoveryError::Unresponsive {
            unit: 4,
            selector: 13,
            err: XuError::Unresponsive(libc::ETIMEDOUT),
        };
        let s = dead.to_string();
        assert!(s.contains("unit 4"), "{s}");
        assert!(s.contains("anything further"), "{s}");

        let stuck = DiscoveryError::RestoreFailed {
            unit: 4,
            selector: 13,
            err: XuError::Unsupported,
        };
        assert!(stuck.to_string().contains("could not be restored"));
    }

    #[test]
    fn inconclusive_discovery_keeps_every_selector_diagnostic() {
        let error = exhausted_discovery(
            14,
            vec![
                "selector 0x08: advertised range is malformed".into(),
                "selector 0x06: optical evidence was inconclusive".into(),
            ],
            true,
        );

        let DiscoveryError::Inconclusive { tried, .. } = error else {
            panic!("an evidence gap must dominate the aggregate outcome: {error:?}");
        };
        assert_eq!(tried.len(), 2);
        assert!(tried[0].contains("malformed"), "{tried:?}");
        assert!(tried[1].contains("inconclusive"), "{tried:?}");
    }

    // --- IR Torch value checking ------------------------------------------

    fn torch(mode: u32, value: u32) -> Vec<u8> {
        let mut v = mode.to_le_bytes().to_vec();
        v.extend_from_slice(&value.to_le_bytes());
        v
    }

    /// Microsoft's own example shape: OFF plus ON supported, default ON at a
    /// power inside the reported range.
    #[test]
    fn a_spec_conformant_ir_torch_default_is_accepted() {
        let min = torch(0, 10);
        let max = torch(0b011, 200); // D0 off + D1 on
        assert_eq!(
            ir_torch_default_is_usable(&torch(2, 120), &min, &max, &torch(0, 1)),
            Ok(())
        );

        // ALTERNATING, where the camera says it supports it.
        let max_alt = torch(0b101, 200); // D0 off + D2 alternating
        assert_eq!(
            ir_torch_default_is_usable(&torch(4, 200), &min, &max_alt, &torch(0, 1)),
            Ok(())
        );
    }

    #[test]
    fn an_ir_torch_default_that_would_not_turn_the_lamp_on_is_refused() {
        let min = torch(0, 10);
        let max = torch(0b011, 200);
        // OFF as a default. Writing it back could not light anything.
        assert!(ir_torch_default_is_usable(&torch(0, 100), &min, &max, &torch(0, 1)).is_err());
        // A mode the specification does not define.
        assert!(ir_torch_default_is_usable(&torch(3, 100), &min, &max, &torch(0, 1)).is_err());
        assert!(ir_torch_default_is_usable(&torch(255, 100), &min, &max, &torch(0, 1)).is_err());
    }

    /// The camera contradicting itself is the interesting case: it offers a
    /// default mode it also says it does not support.
    #[test]
    fn a_default_mode_the_camera_does_not_claim_is_refused() {
        let min = torch(0, 10);
        let only_on = torch(0b011, 200); // D0 + D1, no ALTERNATING
        assert!(ir_torch_default_is_usable(&torch(4, 100), &min, &only_on, &torch(0, 1)).is_err());

        // Capabilities without the mandatory OFF bit are malformed.
        let no_off = torch(0b010, 200);
        assert!(ir_torch_default_is_usable(&torch(2, 100), &min, &no_off, &torch(0, 1)).is_err());
    }

    #[test]
    fn an_out_of_range_or_inverted_power_is_refused() {
        let max = torch(0b011, 200);
        assert!(
            ir_torch_default_is_usable(&torch(2, 201), &torch(0, 10), &max, &torch(0, 1)).is_err()
        );
        assert!(
            ir_torch_default_is_usable(&torch(2, 5), &torch(0, 10), &max, &torch(0, 1)).is_err()
        );
        // min above max: the camera is not describing a usable range.
        assert!(
            ir_torch_default_is_usable(&torch(2, 100), &torch(0, 250), &max, &torch(0, 1)).is_err()
        );
    }

    /// GET_LEN for IR Torch is specified as 8. Anything else is not this
    /// control, whatever the descriptor claimed.
    #[test]
    fn an_ir_torch_payload_of_the_wrong_length_is_refused() {
        let min = torch(0, 10);
        let max = torch(0b011, 200);
        assert!(ir_torch_default_is_usable(&[0u8; 4], &min, &max, &torch(0, 1)).is_err());
        assert!(ir_torch_default_is_usable(&[0u8; 9], &min, &max, &torch(0, 1)).is_err());
        assert!(ir_torch_default_is_usable(&torch(2, 100), &[0u8; 2], &max, &torch(0, 1)).is_err());
        assert!(ir_torch_default_is_usable(&torch(2, 100), &min, &[], &torch(0, 1)).is_err());
    }

    /// Face Authentication deliberately gets no structural check: its layout is
    /// published only as figures, and inferring one is the failure mode this
    /// release exists to remove. It is written as the camera reported it, or
    /// not at all.
    #[test]
    fn face_authentication_is_not_subjected_to_ir_torch_rules() {
        assert_ne!(
            crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
            crate::uvc_descriptor::MSXU_IR_TORCH
        );
        // The validated 9-byte Hello payload would fail every IR Torch rule,
        // which is exactly why it is not run through them.
        let nine = vec![1u8, 3, 2, 0, 0, 0, 0, 0, 0];
        assert!(
            ir_torch_default_is_usable(&nine, &torch(0, 0), &torch(3, 9), &torch(0, 1)).is_err()
        );
    }

    /// Round 3 asked for these and the edit silently did not apply, so they get
    /// their own test: reserved capability bits, and a minimum whose mode field
    /// is not the zero the specification requires.
    #[test]
    fn ir_torch_capability_and_minimum_fields_are_checked() {
        let min = torch(0, 10);
        let max = torch(0b011, 200);
        assert_eq!(
            ir_torch_default_is_usable(&torch(2, 100), &min, &max, &torch(0, 1)),
            Ok(())
        );

        // A capability bitmap carrying bits outside D0 to D2.
        assert!(ir_torch_default_is_usable(
            &torch(2, 100),
            &min,
            &torch(0x8000_0003, 200),
            &torch(0, 1)
        )
        .is_err());
        assert!(ir_torch_default_is_usable(
            &torch(2, 100),
            &min,
            &torch(0b1011, 200),
            &torch(0, 1)
        )
        .is_err());

        // GET_MIN's mode field is specified as zero.
        assert!(
            ir_torch_default_is_usable(&torch(2, 100), &torch(2, 10), &max, &torch(0, 1)).is_err()
        );
        assert!(
            ir_torch_default_is_usable(&torch(2, 100), &torch(1, 10), &max, &torch(0, 1)).is_err()
        );
    }

    // --- the IRLUME_IR_EMITTER override's gate (#179) ------------------------

    use OverrideSetting::{Absent, Disabled, Malformed};

    fn ctrl(unit: u8, selector: u8, payload: Vec<u8>) -> EmitterControl {
        EmitterControl {
            unit,
            selector,
            payload,
        }
    }

    /// The override may address a safe, non-denylisted VENDOR unit, which is
    /// the whole reason it exists: the message that advertises it prints when a
    /// camera has no Microsoft unit at all. What it may not address is a unit
    /// or selector the camera never published, or a vendor unit blocked by the
    /// `#159` safety denylist.
    #[test]
    fn the_override_accepts_a_vendor_unit_but_only_one_the_camera_publishes() {
        let asus = identity(0x3277, 0x0059);

        // Unit 6 on the T480 IR camera is Realtek's non-denylisted ISP XU
        // ({26B8105A-...}), which advertises selectors 0x04, 0x05, 0x06, 0x0E,
        // and 0x13. Selector 0x04 is a non-allowlisted vendor control (override
        // only), while selector 0x0E is the explicitly allowlisted Mirametrix
        // IR LED fallback.
        let t480_ir = identity_from_fixture(
            include_bytes!("../tests/fixtures/bison-5986-1141.descriptors"),
            0,
            0x5986,
            0x1141,
            "override-safe-vendor",
        );
        let non_allowlisted_vendor = ctrl(6, 0x04, vec![1]);
        assert_eq!(
            override_is_published(&t480_ir, &non_allowlisted_vendor),
            Ok(())
        );
        // The automatic paths still refuse non-allowlisted vendor controls:
        // they are reachable only when a person names them via IRLUME_IR_EMITTER.
        assert!(
            !control_is_documented(&t480_ir, &non_allowlisted_vendor),
            "a non-allowlisted vendor control must never be written without someone naming it"
        );
        let allowlisted_vendor = ctrl(6, 0x0E, vec![2, 80]);
        assert_eq!(override_is_published(&t480_ir, &allowlisted_vendor), Ok(()));
        assert!(
            control_is_documented(&t480_ir, &allowlisted_vendor),
            "the allowlisted Realtek Mirametrix IR LED control is documented"
        );

        // Unit 10 on the ASUS camera is Realtek's Vendor Command XU
        // ({1229A78C-...}); even though the descriptor advertises selector 11,
        // the #159 safety denylist refuses it.
        let denylisted_vendor = ctrl(10, 11, vec![1]);
        assert_eq!(
            override_is_published(&asus, &denylisted_vendor),
            Err(OverrideRefusal::UnsafeTarget {
                unit: 10,
                selector: 11,
                reason: crate::xu_safety::UnsafeXuTarget::RealtekVendorCommandXu { selector: 11 },
            })
        );
        assert!(
            !control_is_documented(&asus, &denylisted_vendor),
            "a denylisted vendor unit must never be written automatically"
        );

        // Microsoft's own unit is equally acceptable when named.
        assert_eq!(
            override_is_published(&asus, &ctrl(14, 6, vec![1; 9])),
            Ok(())
        );

        // A selector that unit does not advertise. Unit 14 publishes 6 and 9;
        // IR Torch (10) is not implemented on this module.
        assert_eq!(
            override_is_published(&asus, &ctrl(14, 10, vec![0; 4])),
            Err(OverrideRefusal::NotAdvertised {
                unit: 14,
                selector: 10
            })
        );

        // Unit 4 exists on the OTHER VideoControl function of the same physical
        // camera and advertises selector 10 there. Unit numbers are not
        // addresses, so from this interface it does not exist.
        assert_eq!(
            override_is_published(&asus, &ctrl(4, 10, vec![0; 4])),
            Err(OverrideRefusal::NoSuchUnit {
                unit: 4,
                seen: vec![11, 10, 14]
            })
        );

        // The shape someone types when they are guessing.
        assert!(matches!(
            override_is_published(&asus, &ctrl(3, 1, vec![255])),
            Err(OverrideRefusal::NoSuchUnit { .. })
        ));
    }

    /// The descriptor gate runs BEFORE the file descriptor is touched.
    ///
    /// Proved with an fd that cannot serve any ioctl: -1 is never a valid
    /// descriptor, so if `get_info` ran first this would come back `Unreadable`.
    /// Getting `NoSuchUnit` out of it is the ordering, not a restatement of the
    /// previous test. This is the property #179 was about: the write used to
    /// happen with no descriptor read at all.
    #[test]
    fn an_unpublished_unit_is_refused_without_reaching_the_device() {
        let _g = env_guard();
        let asus = identity(0x3277, 0x0059);
        assert_eq!(
            check_and_apply_override(-1, &asus, &ctrl(3, 1, vec![255])).unwrap_err(),
            OverrideRefusal::NoSuchUnit {
                unit: 3,
                seen: vec![11, 10, 14]
            }
        );
        assert_eq!(
            check_and_apply_override(-1, &asus, &ctrl(14, 10, vec![0; 4])).unwrap_err(),
            OverrideRefusal::NotAdvertised {
                unit: 14,
                selector: 10
            }
        );
    }

    /// A published control on a descriptor that answers nothing is refused at
    /// the first query, so no `SET_CUR` is reached.
    ///
    /// `Unreadable` is only constructible before the write: the write is the
    /// last expression in the function and its result is an `Ok`. So this
    /// verdict IS the proof that nothing was sent.
    #[test]
    fn a_camera_that_will_not_answer_is_not_written_to() {
        let _g = env_guard();
        let _roots = crate::hostfs::test::empty_fixture();
        let asus = identity(0x3277, 0x0059);
        let f = non_uvc_fd();
        use std::os::fd::AsRawFd;
        assert!(matches!(
            check_and_apply_override(
                f.as_raw_fd(),
                &asus,
                &ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0])
            ),
            Err(OverrideRefusal::Unreadable {
                unit: 14,
                selector: 6,
                ..
            })
        ));
    }

    /// **The regression test for #179 itself.**
    ///
    /// A set override on a device whose descriptors cannot be read must send
    /// nothing. The old code applied the override at the top of `enable`, before
    /// `identity_from_fd` was ever called, so this same call wrote nine bytes to
    /// unit 14 selector 6 of whatever `/dev/null` happened to be.
    ///
    /// Asserted on the write COUNT, not on the return value: both versions
    /// return false here, one because it refused and one because the device
    /// rejected what it was sent. Reintroducing the early return makes this fail.
    ///
    /// The counter is process-global; `env_guard` serialises this against the
    /// other tests that could reach a write, and the assertion is on the delta.
    #[test]
    fn a_set_override_writes_nothing_when_the_descriptor_cannot_be_read() {
        use std::sync::atomic::Ordering::SeqCst;

        let _g = env_guard();
        let _roots = crate::hostfs::test::empty_fixture();
        let h = non_uvc_handle();
        std::env::set_var("IRLUME_IR_EMITTER", "14:6:1,3,2,0,0,0,0,0,0");
        let before = writes_attempted().load(SeqCst);
        let applied = enable(h, "ASUS FHD webcam", "/dev/irlume-test-missing");
        let sent = writes_attempted().load(SeqCst) - before;
        std::env::remove_var("IRLUME_IR_EMITTER");

        assert!(!applied.lit());
        assert_eq!(
            sent, 0,
            "an override was sent to a device whose descriptors were never read"
        );
    }

    /// A remembered success is not repeated back as an answer about the camera.
    ///
    /// Found in review of this PR. "We wrote this once" and "the control holds
    /// this now" stop being the same statement when a camera resets or
    /// re-enumerates onto the same device number with the same USB id, and
    /// callers use this answer to decide whether to tell the user their
    /// infrared is dark. The record still bounds the writes; it is just not
    /// consulted for present state.
    ///
    /// Asserted by seeding a success and then asking on a device that cannot
    /// answer `GET_CUR`. Returning the cached `true` fails this.
    #[test]
    fn a_remembered_success_is_rechecked_against_the_camera() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;

        let _g = env_guard();
        let f = non_uvc_fd();
        let id = identity(0x3277, 0x0059);
        // Coordinates this test alone uses: the record is process-global.
        let c = ctrl(20, 21, vec![1, 3, 2]);
        let key = override_key(f.as_raw_fd(), &id, &c).unwrap();
        override_memo().lock().unwrap().insert(
            key,
            OverrideDecision {
                payload: c.payload.clone(),
                applied: true,
            },
        );

        let before = writes_attempted().load(SeqCst);
        let answer = apply_override(f.as_raw_fd(), &id, &c);
        assert_eq!(
            writes_attempted().load(SeqCst),
            before,
            "re-checking must not write"
        );
        assert_eq!(
            answer.outcome,
            Applied::Nothing,
            "a camera that cannot answer GET_CUR must not be reported as lit \
             on the strength of an earlier write"
        );
    }

    #[test]
    fn clear_override_memo_removes_cached_decisions() {
        use std::os::fd::AsRawFd;

        let _g = env_guard();
        let f = non_uvc_fd();
        let id = identity(0x3277, 0x0059);
        let c = ctrl(24, 25, vec![1, 3, 2]);
        let key = override_key(f.as_raw_fd(), &id, &c).unwrap();
        override_memo().lock().unwrap().insert(
            key,
            OverrideDecision {
                payload: c.payload.clone(),
                applied: true,
            },
        );
        assert!(override_memo().lock().unwrap().contains_key(&key));
        clear_override_memo();
        assert!(!override_memo().lock().unwrap().contains_key(&key));
    }

    /// A variable that is SET but unusable must not read as "not set".
    ///
    /// Found in review of this PR, and it is defect pattern 3: `.ok()` and a
    /// failed parse both became `None`, and `None` meant "carry on to the
    /// built-in table". So typing one bad byte into an override intended to
    /// REPLACE the built-in payload made irlume write the built-in payload
    /// instead, every eighth frame, silently. Setting the variable is consent to
    /// the control named in it and to nothing else.
    #[test]
    fn a_malformed_override_is_not_the_same_as_no_override() {
        use std::env::VarError;
        let set = |s: &str| override_setting(Ok(s.to_string()));

        assert_eq!(override_setting(Err(VarError::NotPresent)), Absent);
        assert_eq!(set("off"), Disabled);
        assert_eq!(set("  none  "), Disabled);
        assert_eq!(set(""), Absent, "an empty value is someone clearing it");
        assert_eq!(
            set("14:6:1,3,2"),
            OverrideSetting::Control(ctrl(14, 6, vec![1, 3, 2]))
        );

        // The exact shape from the review: one unparseable byte in a payload
        // meant to replace the N930W's built-in nine.
        for bad in [
            "4:6:1,3,bad,0,0,0,0,0,0",
            "4:6:",
            "4:6",
            "garbage",
            "4:6:1:2",
            "999:6:1",
        ] {
            assert!(
                matches!(set(bad), Malformed(_)),
                "{bad:?} must refuse, not fall through to the built-in table"
            );
        }
        // Set, and not text at all.
        assert!(matches!(
            override_setting(Err(VarError::NotUnicode("x".into()))),
            Malformed(_)
        ));
    }

    /// The record has to name the same object the check did, and the bytes it
    /// was about.
    ///
    /// Both found in review of this PR. The key was built from the caller's
    /// `device` string, so two spellings of one open camera were two records and
    /// two permitted writes; and it omitted the payload, so changing
    /// `IRLUME_IR_EMITTER` to different bytes at the same control returned the
    /// cached `true` for a value that was never length-checked or written.
    #[test]
    fn the_record_identifies_the_open_device_and_the_bytes_it_decided() {
        use std::os::fd::AsRawFd;
        let id = identity(0x3277, 0x0059);
        let a = non_uvc_fd();
        let b = non_uvc_fd();

        // Two OPENS of the same device node. The path string is not consulted at
        // all now, and both fds carry the same st_rdev, so they are one record.
        let ka = override_key(a.as_raw_fd(), &id, &ctrl(14, 6, vec![1; 9])).unwrap();
        let kb = override_key(b.as_raw_fd(), &id, &ctrl(14, 6, vec![1; 9])).unwrap();
        assert_eq!(ka, kb, "the same device reached twice must be one record");

        // Two DIFFERENT devices must not share a record, or one camera's
        // decision would suppress the check on another. This is the assertion
        // that fails if the key stops coming from the fd: with the old
        // caller-string key, one path spelling shared between two cameras
        // aliased them, and a constant would alias every camera.
        let other = std::fs::File::open("/dev/zero").expect("open /dev/zero");
        let kz = override_key(other.as_raw_fd(), &id, &ctrl(14, 6, vec![1; 9])).unwrap();
        assert_ne!(
            ka, kz,
            "two different devices were recorded as the same camera"
        );

        // A different control on the same camera is a different record.
        let kc = override_key(a.as_raw_fd(), &id, &ctrl(14, 9, vec![1; 9])).unwrap();
        assert_ne!(ka, kc);

        // The payload is NOT part of the key: the same control decided for
        // different bytes must find the earlier decision, so it can refuse
        // rather than silently report the old answer for new bytes.
        let kd = override_key(a.as_raw_fd(), &id, &ctrl(14, 6, vec![2; 9])).unwrap();
        assert_eq!(ka, kd);

        // A closed fd cannot be identified, and that refuses rather than
        // guessing a key that would let a write through unrecorded.
        assert!(override_key(-1, &id, &ctrl(14, 6, vec![1; 9])).is_err());
    }

    /// Asking for different bytes at a control already decided this run is
    /// refused, not answered from the record.
    ///
    /// The case that matters is a recorded SUCCESS: reusing it would tell the
    /// caller the bytes it just asked for are active on a camera holding
    /// different ones, having never length-checked them. It is asserted here
    /// rather than through `apply_override` because with no camera attached
    /// every path through that function returns false, so the stale answer and
    /// the correct refusal would be indistinguishable.
    #[test]
    fn changing_the_override_does_not_report_the_earlier_answer() {
        let applied = OverrideDecision {
            payload: vec![1, 3, 2],
            applied: true,
        };
        assert_eq!(reuse(Some(&applied), &[1, 3, 2]), Reuse::Answer(true));
        assert_eq!(reuse(Some(&applied), &[1, 3, 1]), Reuse::RefuseChanged);
        // A shorter prefix is not the same bytes either.
        assert_eq!(reuse(Some(&applied), &[1, 3]), Reuse::RefuseChanged);
        assert_eq!(reuse(None, &[1, 3, 2]), Reuse::Decide);

        // A recorded refusal is reused just as firmly: retrying it every capture
        // is what the limiter exists to stop.
        let refused = OverrideDecision {
            payload: vec![1, 3, 2],
            applied: false,
        };
        assert_eq!(reuse(Some(&refused), &[1, 3, 2]), Reuse::Answer(false));
    }

    /// "At most once per camera" has to survive two callers, or it describes
    /// only the happy path.
    ///
    /// The first version of this fix took the memo lock, dropped it, talked to
    /// the camera, then took it again to record the answer. Two threads could
    /// both miss and both write. Found in review of this PR; it is defect
    /// pattern 2, a check and its write being two moments.
    ///
    /// Asserted by stopping a caller INSIDE the gate and testing what is true
    /// while it is there: if the lock is held across the device access, no other
    /// thread can be in the same window. `try_lock` answers that with no
    /// scheduling assumption at all. Racing two real threads would not prove it,
    /// because the second thread losing the race is indistinguishable from the
    /// second thread being blocked.
    #[test]
    fn the_write_record_is_locked_across_the_device_access() {
        use std::sync::atomic::Ordering::SeqCst;
        let _env = crate::testenv::env_lock();

        let f = non_uvc_fd();
        let fd = {
            use std::os::fd::AsRawFd;
            f.as_raw_fd()
        };
        let parked = std::thread::spawn(move || {
            *test_park().armed.lock().unwrap() = Some(std::thread::current().id());
            // Through `apply_override`, because the lock it takes is the thing
            // under test. Unit 30 is not published, so the gate refuses before
            // any ioctl; what matters is only that the caller got INSIDE.
            // These coordinates are this test's alone: the memo is global, and a
            // control another test already decided would return from the record
            // without entering the gate at all.
            apply_override(fd, &identity(0x3277, 0x0059), &ctrl(30, 31, vec![255]))
        });

        // Bounded, because a caller that never arrives is a failure to report
        // rather than a suite that hangs with no output.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !test_park().reached.load(SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "the parked caller never entered the gate"
            );
            std::thread::yield_now();
        }
        // The parked caller is between the lookup and the record. Anyone else
        // reaching `apply_override` right now must NOT be able to take the memo.
        let held = override_memo().try_lock().is_err();

        test_park().release.store(true, SeqCst);
        let _ = parked.join();
        *test_park().armed.lock().unwrap() = None;
        test_park().reached.store(false, SeqCst);
        test_park().release.store(false, SeqCst);

        assert!(
            held,
            "the memo was free while a caller was talking to the camera, \
             so a second caller could reach the same write"
        );
    }

    /// Every refusal has to name the control, or the person who set the variable
    /// cannot tell which of their two numbers the camera disputed.
    #[test]
    fn every_refusal_says_which_control_and_why() {
        for (refusal, must_contain) in [
            (
                OverrideRefusal::NoSuchUnit {
                    unit: 3,
                    seen: vec![11, 10, 14],
                },
                vec!["3", "11, 10, 14"],
            ),
            (
                OverrideRefusal::NotAdvertised {
                    unit: 14,
                    selector: 10,
                },
                vec!["14", "10", "advertise"],
            ),
            (
                OverrideRefusal::WriteNotAccepted {
                    unit: 14,
                    selector: 6,
                    info: 0x01,
                },
                vec!["14", "6", "0x01"],
            ),
            (
                OverrideRefusal::WrongLength {
                    unit: 14,
                    selector: 6,
                    wants: 9,
                    given: 3,
                },
                vec!["14", "6", "9 bytes", "3 given"],
            ),
            (
                OverrideRefusal::Unreadable {
                    unit: 14,
                    selector: 6,
                    err: XuError::Unresponsive(libc::ETIMEDOUT),
                },
                vec!["14", "6", "did not answer"],
            ),
            (
                OverrideRefusal::UnsafeTarget {
                    unit: 10,
                    selector: 11,
                    reason: crate::xu_safety::UnsafeXuTarget::RealtekVendorCommandXu {
                        selector: 11,
                    },
                },
                vec!["10", "11", "blocked", "#159"],
            ),
        ] {
            let msg = refusal.to_string();
            for needle in must_contain {
                assert!(
                    msg.contains(needle),
                    "{refusal:?} message missing {needle:?}: {msg}"
                );
            }
        }
    }

    /// The onboarding hint prints when IR is dark, which is when someone is most
    /// willing to try numbers, so it has to say the bytes reach firmware.
    #[test]
    fn the_hint_that_offers_the_override_says_what_it_writes_to() {
        let msg = DiscoveryError::NoMicrosoftXu { seen: vec![1, 2] }.to_string();
        assert!(msg.contains("IRLUME_IR_EMITTER"), "{msg}");
        assert!(msg.contains("firmware"), "{msg}");
        assert!(msg.contains("#159"), "{msg}");
    }

    // --- Face Authentication derivation ------------------------------------

    /// The measurement this is built on. Both cameras report exactly these
    /// bytes, and both were separately validated to light their emitter with
    /// 01 03 02. The derivation has to reproduce that or it is not usable.
    #[test]
    fn the_derivation_reproduces_the_payload_validated_on_both_cameras() {
        let def = vec![1, 3, 1, 0, 0, 0, 0, 0, 0]; // D0, general purpose
        let max = vec![1, 3, 3, 0, 0, 0, 0, 0, 0]; // D0 | D1 supported
        let validated = vec![1, 3, 2, 0, 0, 0, 0, 0, 0]; // D1, face auth
        assert_eq!(face_auth_payload(&def, &max), Ok(validated.clone()));

        // And it is exactly what the built-in table carries for both.
        assert_eq!(known_control(0x3277, 0x0059).unwrap().payload, validated);
        assert_eq!(known_control(0x3443, 0xc803).unwrap().payload, validated);
    }

    /// D1 and D2 are not two flavours of the same thing. D1 alternates the
    /// illuminator across frames, which is what the capture path reads; D2
    /// returns ambient-subtracted images. An interface offering only D2 is
    /// refused rather than driven into a mode this code cannot interpret.
    #[test]
    fn a_background_subtraction_interface_is_refused_not_selected() {
        let def = vec![1, 3, 1, 0, 0, 0, 0, 0, 0];
        let max_d2_only = [1, 3, 0b101, 0, 0, 0, 0, 0, 0]; // D0 | D2
        let err = face_auth_payload(&def, &max_d2_only).unwrap_err();
        assert!(err.contains("background subtraction"), "{err}");
        assert!(err.contains("D1"), "{err}");
    }

    #[test]
    fn a_d2_only_device_default_is_refused_without_measurement_or_write() {
        let _lock = crate::testenv::env_lock();
        // A dedicated fake interface supports, defaults to and already holds D2.
        let d2 = vec![1, 3, 0b100, 0, 0, 0, 0, 0, 0];
        let camera = fake_camera::Camera {
            current: d2.clone(),
            def: d2.clone(),
            max: d2.clone(),
            len: d2.len(),
            info: 0b11,
            ..Default::default()
        };
        let mut measurements = 0;
        let mut guard_calls = 0;
        let (outcome, log, current, dir) = run_discovery_guarded(
            camera,
            "d2-only-default",
            || {
                measurements += 1;
                Some(50.0)
            },
            || {
                guard_calls += 1;
                Ok(())
            },
        );

        assert!(
            matches!(&outcome, Ok(Attempt::NotUsable(why))
                if why.contains("offers only background subtraction (D2)")
                    && why.contains("alternating-illumination stream (D1)")),
            "{outcome:?}"
        );
        assert_eq!(measurements, 0);
        assert_eq!(guard_calls, 0);
        assert_eq!(current, d2);
        assert!(log.iter().any(|r| matches!(
            r,
            fake_camera::Request::Get {
                query: UVC_GET_MAX,
                ..
            }
        )));
        assert!(
            log.iter()
                .all(|r| matches!(r, fake_camera::Request::Get { .. })),
            "{log:?}"
        );
        assert!(!dir.exists(), "refusal must not create an undo journal");
    }

    #[test]
    fn several_interfaces_advertising_alternating_illumination_are_all_selected() {
        // Microsoft UVC extensions 1.5, Face Authentication payload table:
        // count at 0; interfaces at 1 and 9; seven-byte flags at 2 and 10.
        // Interface 3 supports D0/D1; interface 11 supports only D1, as in
        // the specification's worked example. Expectations are literal wire bytes.
        let def = [2, 3, 1, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        let max = [2, 3, 3, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            face_auth_payload(&def, &max),
            Ok(vec![2, 3, 2, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn face_auth_rejects_the_old_compact_multi_entry_layout() {
        let def = [2, 3, 1, 5, 1, 0, 0, 0, 0];
        let max = [2, 3, 3, 5, 3, 0, 0, 0, 0];
        assert!(face_auth_payload(&def, &max).is_err());
        assert!(face_auth_mode_evidence(&[2, 3, 2, 5, 2, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn truncated_face_auth_discovery_never_measures_or_writes() {
        let _lock = crate::testenv::env_lock();
        let mut measurements = 0;
        let (outcome, log, current, dir) = run_discovery(
            a_working_camera(), // Deliberately truncated three-byte control.
            "truncated-face-auth",
            || {
                measurements += 1;
                Some(50.0)
            },
        );
        assert!(matches!(outcome, Ok(Attempt::NotUsable(_))), "{outcome:?}");
        assert_eq!(measurements, 0);
        assert_eq!(current, vec![1, 3, 1]);
        assert!(log
            .iter()
            .all(|r| matches!(r, fake_camera::Request::Get { .. })));
        assert!(!dir.exists(), "refusal must not create an undo journal");
    }

    #[test]
    fn face_auth_requires_all_eight_bytes_of_every_declared_entry() {
        let def = [2, 3, 1, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        let max = [2, 3, 3, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        for len in 0..17 {
            assert!(
                face_auth_payload(&def[..len], &max[..len]).is_err(),
                "{len}"
            );
            assert!(face_auth_mode_evidence(&def[..len]).is_none(), "{len}");
        }
        let def = [1, 3, 1, 0, 0, 0, 0, 0, 0];
        let max = [1, 3, 3, 0, 0, 0, 0, 0, 0];
        for len in 0..9 {
            assert!(
                face_auth_payload(&def[..len], &max[..len]).is_err(),
                "{len}"
            );
            assert!(face_auth_mode_evidence(&def[..len]).is_none(), "{len}");
        }
    }

    #[test]
    fn face_auth_rejects_every_reserved_flag_bit_in_every_entry() {
        let def = [2, 3, 1, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        let max = [2, 3, 3, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        for flag_start in [2, 10] {
            for bit in 3..56 {
                let mut bad_def = def;
                let mut bad_max = max;
                bad_def[flag_start + bit / 8] |= 1 << (bit % 8);
                bad_max[flag_start + bit / 8] |= 1 << (bit % 8);
                assert!(face_auth_payload(&bad_def, &max).is_err());
                assert!(face_auth_payload(&def, &bad_max).is_err());
                assert!(face_auth_mode_evidence(&bad_def).is_none());
            }
        }
    }

    #[test]
    fn face_auth_preserves_zero_padding_but_refuses_unexplained_tail_data() {
        // wLength is vendor-specific; padding is not another interface entry.
        for len in 17..=26 {
            let mut def = vec![2, 3, 1, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
            let mut max = vec![2, 3, 3, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
            let mut expected = vec![2, 3, 2, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
            def.resize(len, 0);
            max.resize(len, 0);
            expected.resize(len, 0);
            assert_eq!(face_auth_payload(&def, &max), Ok(expected));
            assert!(face_auth_mode_evidence(&def).is_some());
            for tail in 17..len {
                def[tail] = 1;
                assert!(face_auth_payload(&def, &max).is_err());
                assert!(face_auth_mode_evidence(&def).is_none());
                def[tail] = 0;
                max[tail] = 1;
                assert!(face_auth_payload(&def, &max).is_err());
                max[tail] = 0;
            }
        }
    }

    #[test]
    fn face_auth_evidence_refuses_duplicate_interfaces() {
        assert!(
            face_auth_mode_evidence(&[2, 3, 2, 0, 0, 0, 0, 0, 0, 3, 2, 0, 0, 0, 0, 0, 0]).is_none()
        );
    }

    /// Every structural contradiction is a refusal. A camera that has not
    /// clearly said what it accepts gets nothing written to it.
    #[test]
    fn a_camera_contradicting_itself_gets_nothing_written() {
        let def = vec![1, 3, 1, 0, 0, 0, 0, 0, 0];

        // Both face-auth modes at once: the specification forbids it.
        assert!(face_auth_payload(&def, &[1, 3, 0b111, 0, 0, 0, 0, 0, 0]).is_err());
        // Neither face-auth mode, yet listed in GET_MAX.
        assert!(face_auth_payload(&def, &[1, 3, 0b001, 0, 0, 0, 0, 0, 0]).is_err());
        // Undefined bits.
        assert!(face_auth_payload(&def, &[1, 3, 0b1011, 0, 0, 0, 0, 0, 0]).is_err());
        // No interfaces at all.
        assert!(face_auth_payload(&def, &[0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        // More entries than the buffer can hold.
        assert!(face_auth_payload(&def, &[9, 3, 0b011, 0, 0, 0, 0, 0, 0]).is_err());
        // The same interface twice.
        let dup = [2, 3, 3, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0];
        let def_dup = [2, 3, 1, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0, 0, 0, 0];
        assert!(face_auth_payload(&def_dup, &dup)
            .unwrap_err()
            .contains("more than once"));
        // Default and maximum describing different-sized controls.
        assert!(face_auth_payload(&[1, 3, 1], &[1, 3, 3, 0]).is_err());
        // A length that cannot hold whole entries.
        assert!(face_auth_payload(&[1, 3], &[1, 3]).is_err());
    }

    /// The payload validated on both built-in cameras reads back as the
    /// mode and interface the USB-ID promotion evidence chain needs.
    #[test]
    fn evidence_names_the_mode_the_camera_accepted() {
        let evidence = face_auth_mode_evidence(&[1, 3, 2, 0, 0, 0, 0, 0, 0])
            .expect("the validated payload is well-formed");
        assert!(evidence.contains("0x03"), "names the interface: {evidence}");
        assert!(evidence.contains("D1"), "names the mode: {evidence}");
        assert!(
            evidence.contains("alternative illumination"),
            "spells the mode out: {evidence}"
        );
    }

    /// A multi-interface payload names each interface and its own mode.
    #[test]
    fn evidence_names_each_interface_and_mode() {
        let evidence =
            face_auth_mode_evidence(&[2, 3, 2, 0, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0, 0, 0, 0])
                .expect("two whole entries, zero tail");
        assert!(
            evidence.contains("0x03") && evidence.contains("0x05"),
            "{evidence}"
        );
        assert!(
            evidence.contains("D1") && evidence.contains("D2"),
            "{evidence}"
        );
        assert!(evidence.contains("background subtraction"), "{evidence}");
    }

    /// The reader interprets, it never guesses: anything that is not the
    /// layout the builder produces yields no evidence at all.
    #[test]
    fn malformed_payloads_yield_no_evidence() {
        assert!(face_auth_mode_evidence(&[]).is_none());
        assert!(face_auth_mode_evidence(&[1, 3]).is_none());
        assert!(face_auth_mode_evidence(&[2, 3, 2, 5]).is_none());
        assert!(face_auth_mode_evidence(&[1, 3, 2, 9]).is_none());
        assert!(face_auth_mode_evidence(&[0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        // Undefined flag bits are not a mode.
        assert!(face_auth_mode_evidence(&[1, 3, 0b1000, 0, 0, 0, 0, 0, 0]).is_none());
        // More than one mode bit set is not a mode.
        assert!(face_auth_mode_evidence(&[1, 3, 0b011, 0, 0, 0, 0, 0, 0]).is_none());
    }

    /// Nothing is invented: the output names only interfaces the camera listed,
    /// carries only bits the camera advertised, and is zero elsewhere.
    #[test]
    fn the_derivation_never_introduces_an_interface_the_camera_did_not_list() {
        let def = vec![1, 3, 1, 0, 0, 0, 0, 0, 0];
        let max = vec![1, 3, 0b011, 0, 0, 0, 0, 0, 0];
        let out = face_auth_payload(&def, &max).unwrap();
        assert_eq!(out.len(), max.len());
        assert_eq!(out[0], max[0], "entry count comes from the camera");
        assert_eq!(out[1], max[1], "interface number comes from the camera");
        assert_eq!(
            out[2] & !max[2],
            0,
            "no bit is set that the camera did not offer"
        );
        assert!(out[3..].iter().all(|&b| b == 0), "unused bytes are zeroed");
    }

    /// Round 5: GET_DEF was never checked against GET_MAX, so a control whose
    /// two answers described different interfaces still produced a payload.
    #[test]
    fn a_default_that_contradicts_the_maximum_is_refused() {
        let max = [1, 3, 0b011, 0, 0, 0, 0, 0, 0];

        // Default names a different interface than the maximum listed.
        assert!(face_auth_payload(&[1, 99, 1, 0, 0, 0, 0, 0, 0], &max).is_err());
        // Default lists a different number of interfaces.
        assert!(face_auth_payload(&[0, 0, 0, 0, 0, 0, 0, 0, 0], &max).is_err());
        assert!(face_auth_payload(&[2, 3, 1, 5, 1, 0, 0, 0, 0], &max).is_err());
        // Default carries a mode that is not one defined mode.
        assert!(face_auth_payload(&[1, 3, 0b011, 0, 0, 0, 0, 0, 0], &max).is_err());
        assert!(face_auth_payload(&[1, 3, 0b1000, 0, 0, 0, 0, 0, 0], &max).is_err());
        // Data past the interfaces either answer listed.
        assert!(face_auth_payload(&[1, 3, 1, 0, 0, 7, 0, 0, 0], &max).is_err());
        assert!(face_auth_payload(
            &[1, 3, 1, 0, 0, 0, 0, 0, 0],
            &[1, 3, 0b011, 0, 9, 0, 0, 0, 0]
        )
        .is_err());

        // The real pair from both cameras still works.
        assert_eq!(
            face_auth_payload(&[1, 3, 1, 0, 0, 0, 0, 0, 0], &max),
            Ok(vec![1, 3, 2, 0, 0, 0, 0, 0, 0])
        );
    }

    /// Round 5: GET_RES is mandatory and constrains the range. A control whose
    /// step is zero, or whose range or default does not sit on it, is
    /// contradicting its own definition.
    #[test]
    fn ir_torch_resolution_is_validated() {
        let min = torch(0, 10);
        let max = torch(0b011, 210);
        let res = torch(0, 10); // span 200 divides by 10; default 110 is on grid
        assert_eq!(
            ir_torch_default_is_usable(&torch(2, 110), &min, &max, &res),
            Ok(())
        );

        // A zero step is forbidden outright.
        assert!(ir_torch_default_is_usable(&torch(2, 110), &min, &max, &torch(0, 0)).is_err());
        // The resolution's mode field is specified as zero.
        assert!(ir_torch_default_is_usable(&torch(2, 110), &min, &max, &torch(2, 10)).is_err());
        // A span that does not divide evenly by the step.
        assert!(ir_torch_default_is_usable(&torch(2, 110), &min, &max, &torch(0, 30)).is_err());
        // A default that does not sit on the grid.
        assert!(ir_torch_default_is_usable(&torch(2, 115), &min, &max, &res).is_err());
        // A resolution of the wrong length.
        assert!(ir_torch_default_is_usable(&torch(2, 110), &min, &max, &[0u8; 4]).is_err());
    }

    /// Setup used to require the lit frame to clear an absolute brightness
    /// floor, so a working control failed in a dim room. Discovery asks whether
    /// the write changed the image; whether the image is bright enough to
    /// authenticate against is a separate question asked elsewhere.
    #[test]
    fn discovery_measures_change_not_absolute_brightness() {
        // A dim room: emitter off is nearly black, emitter on is well under the
        // authentication floor, but the control plainly did something.
        let baseline = 2.0f32;
        let lit = 25.0f32;
        assert!(lit < IR_LIT_MEAN, "this is the case that used to fail");
        assert!(
            lit >= baseline + AUTOCONF_MIN_LIFT,
            "a clear lift is what discovery is looking for"
        );

        // Ambient infrared with no real change must still be rejected.
        let bright_ambient = 120.0f32;
        assert!(bright_ambient + 5.0 < bright_ambient + AUTOCONF_MIN_LIFT);
    }

    /// One absent metadata record is an observation gap, not a dark frame.
    /// The remaining records still prove D1 when their states agree with frame
    /// parity and include both phases more than once.
    #[test]
    fn d1_metadata_alternation_tolerates_one_missing_record() {
        let evidence = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(true),
            None,
            Some(true),
            Some(false),
            Some(true),
        ]);

        assert!(evidence.proves_d1(), "{evidence:?}");
        assert_eq!(evidence.classified(), 5);
        assert_eq!(evidence.missing(), 1);
    }

    /// Image buffers can be dropped without losing the metadata record's frame
    /// identity. Alternation follows the device's wrapping V4L2 sequence, not
    /// the position at which userspace happened to retain an observation.
    #[test]
    fn d1_metadata_parity_uses_raw_frame_sequence_across_a_drop() {
        let evidence = D1MetadataEvidence::from_sequence_flags(&[
            (10, Some(false)),
            (11, Some(true)),
            // Sequence 12 was dropped. Sequence 13 therefore has the same
            // illumination phase as 11 even though these entries are adjacent.
            (13, Some(true)),
            (14, Some(false)),
            (15, Some(true)),
        ]);

        assert!(evidence.proves_d1(), "{evidence:?}");
        assert_eq!(evidence.parity_conflicts, 0, "{evidence:?}");
    }

    /// Parity survives any even gap mathematically, but evidence continuity
    /// does not. Setup may tolerate one missing frame; it may not join two
    /// unrelated capture epochs across an unbounded driver drop.
    #[test]
    fn d1_evidence_rejects_an_unbounded_forward_sequence_gap() {
        let metadata = D1MetadataEvidence::from_sequence_flags(&[
            (10, Some(false)),
            (11, Some(true)),
            (12, Some(false)),
            (13, Some(true)),
            (10_014, Some(false)),
            (10_015, Some(true)),
            (10_016, Some(false)),
            (10_017, Some(true)),
        ]);
        let optical = D1OpticalEvidence::from_sequence_means(&[
            (10, 10.0),
            (11, 40.0),
            (12, 10.0),
            (13, 40.0),
            (10_014, 10.0),
            (10_015, 40.0),
            (10_016, 10.0),
            (10_017, 40.0),
        ]);

        assert!(!metadata.proves_d1(), "{metadata:?}");
        assert!(!optical.proves_d1(), "{optical:?}");
    }

    /// The metadata-absent fallback looks for the physical signature D1
    /// defines: a stable bright/dark phase keyed to raw frame parity. A smooth
    /// exposure excursion can move the burst maximum just as far, but cannot
    /// supply that phase-locked periodicity.
    #[test]
    fn optical_d1_evidence_separates_periodicity_from_exposure_drift() {
        let periodic = D1OpticalEvidence::from_sequence_means(&[
            (10, 10.0),
            (11, 41.0),
            (12, 11.0),
            (13, 40.0),
            (14, 9.0),
            (15, 42.0),
            (16, 10.0),
            (17, 41.0),
        ]);
        let exposure_drift = D1OpticalEvidence::from_sequence_means(&[
            (10, 10.0),
            (11, 20.0),
            (12, 30.0),
            (13, 40.0),
            (14, 35.0),
            (15, 30.0),
            (16, 20.0),
            (17, 10.0),
        ]);
        let two_spikes = D1OpticalEvidence::from_sequence_means(&[
            (10, 0.0),
            (11, 40.0),
            (12, 0.0),
            (13, 40.0),
            (14, 0.0),
            (15, 0.0),
            (16, 0.0),
            (17, 0.0),
        ]);

        assert!(periodic.proves_d1(), "{periodic:?}");
        assert!(!exposure_drift.proves_d1(), "{exposure_drift:?}");
        assert!(
            !two_spikes.proves_d1(),
            "two transient spikes are not stable phase support: {two_spikes:?}"
        );
    }

    /// The `[ir_d1]` line names every number the verdict is read from and the
    /// verdict itself, so a hardware run records the optical result rather
    /// than only that one was reached (#887). The three bursts are the
    /// periodicity test's: one of each verdict.
    #[test]
    fn the_d1_summary_names_each_proof_number_and_the_verdict() {
        let periodic = D1OpticalEvidence::from_sequence_means(&[
            (10, 10.0),
            (11, 41.0),
            (12, 11.0),
            (13, 40.0),
            (14, 9.0),
            (15, 42.0),
            (16, 10.0),
            (17, 41.0),
        ]);
        assert_eq!(
            periodic.to_string(),
            "4 even and 4 odd frames, bright phase odd, phase delta 31.0 (proof needs >= 20.0), \
             bright support 4 and dark support 4 (needs >= 3 each), consistent pairs 7 (needs \
             >= 3), conflicting pairs 0 (needs 0), invalid sequence steps 0 (needs 0): D1 proven"
        );
        let exposure_drift = D1OpticalEvidence::from_sequence_means(&[
            (10, 10.0),
            (11, 20.0),
            (12, 30.0),
            (13, 40.0),
            (14, 35.0),
            (15, 30.0),
            (16, 20.0),
            (17, 10.0),
        ]);
        assert!(
            exposure_drift.to_string().ends_with(
                "phase delta 0.0 (proof needs >= 20.0), bright support 0 and dark support 0 \
                 (needs >= 3 each), consistent pairs 0 (needs >= 3), conflicting pairs 0 (needs \
                 0), invalid sequence steps 0 (needs 0): D1 refuted"
            ),
            "{exposure_drift}"
        );
        let two_spikes = D1OpticalEvidence::from_sequence_means(&[
            (10, 0.0),
            (11, 40.0),
            (12, 0.0),
            (13, 40.0),
            (14, 0.0),
            (15, 0.0),
            (16, 0.0),
            (17, 0.0),
        ]);
        assert!(
            two_spikes.to_string().ends_with(
                "phase delta 20.0 (proof needs >= 20.0), bright support 2 and dark support 4 \
                 (needs >= 3 each), consistent pairs 4 (needs >= 3), conflicting pairs 0 (needs \
                 0), invalid sequence steps 0 (needs 0): D1 inconclusive"
            ),
            "{two_spikes}"
        );
    }

    // --- round 6 ---------------------------------------------------------

    /// The critical one. IR Torch's default is required by the specification to
    /// be an ACTIVE mode, and this file enforces that. An earlier version wrote
    /// that same default to establish an "off" baseline, so it switched the lamp
    /// on, called the result off, and then wrote the identical value again
    /// expecting a change. Discovery could never have succeeded on IR Torch.
    #[test]
    fn ir_torch_default_is_an_active_mode_so_it_cannot_be_an_off_state() {
        let min = torch(0, 10);
        let max = torch(0b011, 200);
        let res = torch(0, 10);

        // The validator only accepts an active default...
        assert_eq!(
            ir_torch_default_is_usable(&torch(2, 100), &min, &max, &res),
            Ok(())
        );
        // ...and rejects an off one outright.
        assert!(ir_torch_default_is_usable(&torch(0, 100), &min, &max, &res).is_err());
        assert!(ir_torch_default_is_usable(&torch(1, 100), &min, &max, &res).is_err());

        // Which is exactly why nothing may treat GET_DEF as "off": for this
        // control the specification guarantees the opposite.
    }

    /// A control already set to the value setup would apply teaches nothing by
    /// being written again, and the old code read that as "the control does not
    /// work". Observed on hardware as "before 50, after 52".
    #[test]
    fn a_control_already_at_the_target_value_is_reported_not_retried() {
        let already = vec![1u8, 3, 2, 0, 0, 0, 0, 0, 0];
        let wanted = face_auth_payload(
            &[1, 3, 1, 0, 0, 0, 0, 0, 0],
            &[1, 3, 0b011, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
        assert_eq!(
            already, wanted,
            "the state a working camera is already in is what setup would write"
        );
    }

    #[test]
    fn parse_face_auth_get_max_interfaces_decodes_valid_and_rejects_malformed() {
        // Microsoft UVC 1.5 section 2.2.2.6 example: interface 0x03 (D0|D1 = 3),
        // interface 0x0b (D1 = 2), plus D2 (4) and D0|D2 (5).
        let valid = [2, 3, 3, 0, 0, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_face_auth_get_max_interfaces(&valid),
            Some(vec![(3, 3), (11, 2)])
        );
        let valid_d2 = [2, 4, 4, 0, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_face_auth_get_max_interfaces(&valid_d2),
            Some(vec![(4, 4), (5, 5)])
        );
        // Entries advertising neither D1 nor D2 (0x00, 0x01) or both D1 and D2
        // (0x06, 0x07) violate UVC 1.5 section 2.2.2.6 and must be rejected.
        for bad_flags in [0x00_u8, 0x01, 0x06, 0x07] {
            assert_eq!(
                parse_face_auth_get_max_interfaces(&[1, 3, bad_flags, 0, 0, 0, 0, 0, 0]),
                None,
                "flags {bad_flags:#04x} must be rejected"
            );
        }
        // Zero entries (with or without zero trailing padding).
        assert_eq!(parse_face_auth_get_max_interfaces(&[0]), Some(vec![]));
        assert_eq!(
            parse_face_auth_get_max_interfaces(&[0, 0, 0, 0]),
            Some(vec![])
        );
        // Empty, truncated, nonzero reserved bits D3..D55, nonzero trailing
        // padding, and duplicate interface numbers are all rejected.
        assert_eq!(parse_face_auth_get_max_interfaces(&[]), None);
        assert_eq!(
            parse_face_auth_get_max_interfaces(&[1, 3, 2, 0, 0, 0]),
            None
        );
        assert_eq!(
            parse_face_auth_get_max_interfaces(&[1, 3, 0x08, 0, 0, 0, 0, 0, 0]),
            None
        );
        assert_eq!(
            parse_face_auth_get_max_interfaces(&[1, 3, 2, 0, 0, 0, 0, 0, 1]),
            None
        );
        assert_eq!(
            parse_face_auth_get_max_interfaces(&[1, 3, 2, 0, 0, 0, 0, 0, 0, 1]),
            None
        );
        assert_eq!(
            parse_face_auth_get_max_interfaces(&[
                2, 3, 2, 0, 0, 0, 0, 0, 0, 3, 2, 0, 0, 0, 0, 0, 0
            ]),
            None
        );
    }

    #[test]
    fn metadata_opt_in_stands_down_on_env_disable_or_nonzero_cur_or_foreign_consumers() {
        use std::sync::{Arc, Mutex};

        let _env = crate::testenv::env_lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-msxu09-opt-in-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _state = crate::testenv::EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _emitter_unset = crate::testenv::EnvGuard::unset("IRLUME_IR_EMITTER");
        let _meta_unset = crate::testenv::EnvGuard::unset("IRLUME_NO_ILLUM_META");

        // Build a valid single-configuration CameraIdentity advertising MSXU
        // unit 14 with selector 0x06 (D5) and selector 0x09 (D8).
        let mut desc = vec![
            18, 1, 0, 2, 0, 0, 0, 64, 0x77, 0x32, 0x59, 0, 0, 1, 0, 0, 0, 1,
        ];
        desc.extend_from_slice(&[9, 2, 0, 0, 1, 1, 0, 0x80, 50]);
        desc.extend_from_slice(&[9, 4, 2, 0, 0, 0x0e, 1, 0, 0]);
        desc.extend_from_slice(&[27, 0x24, 6, 14]);
        desc.extend_from_slice(&crate::uvc_descriptor::MS_CAMERA_CONTROL_XU);
        // bNumControls = 2, bNrInPins = 1, baSourceID = [1], bControlSize = 2,
        // bmControls = [0x20 (sel 6), 0x01 (sel 9)], iExtension = 0.
        desc.extend_from_slice(&[2, 1, 1, 2, 0x20, 0x01, 0]);
        let id = crate::uvc_descriptor::CameraIdentity {
            descriptors: desc,
            active_configuration: 1,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/synthetic-msxu09".into(),
        };
        let record_path = dir
            .join("ir-emitter-stream")
            .join("selectors")
            .join(format!(
                "{}.json",
                crate::stream_record::filing_key_for_selector(
                    &id,
                    crate::uvc_descriptor::MSXU_METADATA
                )
            ));

        struct MockState {
            info: u8,
            len: usize,
            max: Vec<u8>,
            cur: Vec<u8>,
            fail_set: bool,
            writes: Vec<Vec<u8>>,
            prepared_observed_before_write: bool,
            record_path: std::path::PathBuf,
        }
        struct MockIo(Arc<Mutex<MockState>>);
        impl MetadataXuIo for MockIo {
            fn get_info(&self, _unit: u8, _selector: u8) -> XuResult<u8> {
                Ok(self.0.lock().unwrap().info)
            }
            fn get_len(&self, _unit: u8, _selector: u8) -> XuResult<usize> {
                Ok(self.0.lock().unwrap().len)
            }
            fn get_max(&self, _unit: u8, _selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                Ok(self.0.lock().unwrap().max.clone())
            }
            fn get_cur(&self, _unit: u8, _selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                Ok(self.0.lock().unwrap().cur.clone())
            }
            fn set_cur(&self, _unit: u8, _selector: u8, data: &[u8]) -> XuResult<()> {
                let mut state = self.0.lock().unwrap();
                if let Ok(body) = std::fs::read_to_string(&state.record_path) {
                    if let Ok(rec) =
                        serde_json::from_str::<crate::stream_record::StreamWrite>(&body)
                    {
                        if rec.state == crate::stream_record::WriteState::Prepared {
                            state.prepared_observed_before_write = true;
                        }
                    }
                }
                state.writes.push(data.to_vec());
                if state.fail_set {
                    return Err(XuError::Unsupported);
                }
                state.cur = data.to_vec();
                Ok(())
            }
        }

        let empty_proc = dir.join("proc-empty");
        std::fs::create_dir_all(&empty_proc).unwrap();
        let empty_v4l = dir.join("sys-v4l-empty");
        std::fs::create_dir_all(&empty_v4l).unwrap();
        let foreign_proc = dir.join("proc-foreign");
        std::fs::create_dir_all(foreign_proc.join("4242/fd")).unwrap();
        std::fs::write(foreign_proc.join("4242/comm"), "cheese\n").unwrap();
        std::os::unix::fs::symlink("/dev/video2", foreign_proc.join("4242/fd/3")).unwrap();

        let make_state = |cur: u32, max: u32| {
            Arc::new(Mutex::new(MockState {
                info: 0x03,
                len: 4,
                max: max.to_le_bytes().to_vec(),
                cur: cur.to_le_bytes().to_vec(),
                fail_set: false,
                writes: Vec::new(),
                prepared_observed_before_write: false,
                record_path: record_path.clone(),
            }))
        };

        {
            let state = make_state(0, 4096);
            let prepared = record_path.clone();
            let control = crate::CaptureControl::new(
                crate::no_progress(),
                Arc::new(move || prepared.exists()),
            );
            let guard = enable_metadata_opt_in_controlled(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
                Some(&control),
            );
            assert!(guard.is_none());
            assert!(state.lock().unwrap().writes.is_empty());
            assert!(!record_path.exists());
        }

        // (a1) IRLUME_IR_EMITTER=off performs zero writes.
        {
            let _off = crate::testenv::EnvGuard::set("IRLUME_IR_EMITTER", "off");
            let state = make_state(0, 4096);
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(state.lock().unwrap().writes.is_empty());
        }

        // (a2) IRLUME_NO_ILLUM_META=1 performs zero writes.
        {
            let _no_meta = crate::testenv::EnvGuard::set("IRLUME_NO_ILLUM_META", "1");
            let state = make_state(0, 4096);
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(state.lock().unwrap().writes.is_empty());
        }

        // (a3) Foreign consumer holding /dev/video2 performs zero writes.
        {
            let state = make_state(0, 4096);
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &foreign_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(state.lock().unwrap().writes.is_empty());
        }

        // (b) Non-zero GET_CUR (> 0) with no leftover record performs zero writes.
        {
            let state = make_state(4096, 4096);
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(state.lock().unwrap().writes.is_empty());
        }

        // (b2) Read-only GET_INFO (0x01), SET-only (0x02), D2 disabled by
        // automatic mode (0x07), D5 disabled by commit state (0x23),
        // GET_LEN != 4, or GET_MAX == 0 all perform zero writes.
        for (info, len, max) in [
            (0x01u8, 4usize, 4096u32),
            (0x02, 4, 4096),
            (0x03 | (1 << 2), 4, 4096),
            (0x03 | (1 << 5), 4, 4096),
            (0x03, 8, 4096),
            (0x03, 4, 0),
        ] {
            let state = make_state(0, max);
            {
                let mut s = state.lock().unwrap();
                s.info = info;
                s.len = len;
            }
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(state.lock().unwrap().writes.is_empty());
        }

        // (c) cur == 0 && max > 0 writes Prepared -> SET_CUR(max) -> Applied,
        // then restores 0 and removes record on drop.
        {
            let state = make_state(0, 4096);
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            )
            .expect("opt-in guard must arm when cur == 0 && max > 0");
            assert!(
                state.lock().unwrap().prepared_observed_before_write,
                "Prepared record must be on disk before SET_CUR"
            );
            assert_eq!(
                state.lock().unwrap().writes,
                vec![4096u32.to_le_bytes().to_vec()]
            );
            let stored: crate::stream_record::StreamWrite =
                serde_json::from_str(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
            assert_eq!(stored.state, crate::stream_record::WriteState::Applied);
            assert_eq!(stored.selector, crate::uvc_descriptor::MSXU_METADATA);

            drop(guard);
            assert_eq!(
                state.lock().unwrap().writes,
                vec![4096u32.to_le_bytes().to_vec(), 0u32.to_le_bytes().to_vec()]
            );
            assert_eq!(state.lock().unwrap().cur, 0u32.to_le_bytes().to_vec());
            assert!(!record_path.exists(), "record removed after clean restore");
        }

        // (d) ioctl SET_CUR failure cleans up Prepared record and returns None cleanly.
        {
            let state = make_state(0, 4096);
            state.lock().unwrap().fail_set = true;
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(
                !record_path.exists(),
                "failed SET_CUR removes prepared record"
            );
        }

        // (e) Crash leftover claim: cur == max with Applied record on disk
        // performs zero forward write, arms restore, and restores 0 on drop.
        {
            let lock = crate::stream_record::acquire_for_selector(
                &id,
                crate::uvc_descriptor::MSXU_METADATA,
            )
            .unwrap();
            drop(
                crate::stream_record::save_for_selector(
                    lock,
                    &id,
                    14,
                    crate::uvc_descriptor::MSXU_METADATA,
                    &4096u32.to_le_bytes(),
                    &0u32.to_le_bytes(),
                )
                .unwrap()
                .mark_applied()
                .unwrap(),
            );
            let state = make_state(4096, 4096);
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(MockIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            )
            .expect("applied 0x09 leftover must be claimed");
            assert!(
                state.lock().unwrap().writes.is_empty(),
                "claiming already-applied 0x09 leftover must not issue a forward write"
            );
            drop(guard);
            assert_eq!(
                state.lock().unwrap().writes,
                vec![0u32.to_le_bytes().to_vec()]
            );
            assert!(
                !record_path.exists(),
                "claimed leftover removed after restore"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_opt_in_hardening_override_recheck_readback_and_read_failure_budget() {
        use std::sync::{Arc, Mutex};

        let _env = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-msxu09-hardening-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _state = crate::testenv::EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _emitter_unset = crate::testenv::EnvGuard::unset("IRLUME_IR_EMITTER");
        let _meta_unset = crate::testenv::EnvGuard::unset("IRLUME_NO_ILLUM_META");

        let mut desc = vec![
            18, 1, 0, 2, 0, 0, 0, 64, 0x77, 0x32, 0x59, 0, 0, 1, 0, 0, 0, 1,
        ];
        desc.extend_from_slice(&[9, 2, 0, 0, 1, 1, 0, 0x80, 50]);
        desc.extend_from_slice(&[9, 4, 2, 0, 0, 0x0e, 1, 0, 0]);
        desc.extend_from_slice(&[27, 0x24, 6, 14]);
        desc.extend_from_slice(&crate::uvc_descriptor::MS_CAMERA_CONTROL_XU);
        desc.extend_from_slice(&[2, 1, 1, 2, 0x20, 0x01, 0]);
        let id = crate::uvc_descriptor::CameraIdentity {
            descriptors: desc,
            active_configuration: 1,
            interface_number: 2,
            vid: 0x3277,
            pid: 0x0059,
            serial: None,
            usb_devpath: "/devices/synthetic-msxu09-harden".into(),
        };
        let record_path = dir
            .join("ir-emitter-stream")
            .join("selectors")
            .join(format!(
                "{}.json",
                crate::stream_record::filing_key_for_selector(
                    &id,
                    crate::uvc_descriptor::MSXU_METADATA
                )
            ));
        let empty_proc = dir.join("proc-empty");
        std::fs::create_dir_all(&empty_proc).unwrap();
        let empty_v4l = dir.join("sys-v4l-empty");
        std::fs::create_dir_all(&empty_v4l).unwrap();

        // Build synthetic sysfs VideoControl layout: video0 (RGB) and video2 (IR)
        // share vc_iface_0; video4 belongs to a separate vc_iface_1.
        let vc_iface_0 = dir.join("sys-devices/1-2:1.0");
        let vc_iface_1 = dir.join("sys-devices/1-9:1.0");
        std::fs::create_dir_all(&vc_iface_0).unwrap();
        std::fs::create_dir_all(&vc_iface_1).unwrap();
        let shared_v4l = dir.join("sys-v4l-shared");
        for (node, iface) in [
            ("video0", &vc_iface_0),
            ("video2", &vc_iface_0),
            ("video4", &vc_iface_1),
        ] {
            let entry = shared_v4l.join(node);
            std::fs::create_dir_all(&entry).unwrap();
            std::os::unix::fs::symlink(iface, entry.join("device")).unwrap();
        }
        let rgb_sibling_proc = dir.join("proc-rgb-sibling");
        std::fs::create_dir_all(rgb_sibling_proc.join("5151/fd")).unwrap();
        std::fs::write(rgb_sibling_proc.join("5151/comm"), "firefox\n").unwrap();
        std::os::unix::fs::symlink("/dev/video0", rgb_sibling_proc.join("5151/fd/9")).unwrap();

        let other_cam_proc = dir.join("proc-other-cam");
        std::fs::create_dir_all(other_cam_proc.join("5252/fd")).unwrap();
        std::fs::write(other_cam_proc.join("5252/comm"), "obs\n").unwrap();
        std::os::unix::fs::symlink("/dev/video4", other_cam_proc.join("5252/fd/9")).unwrap();

        #[derive(Default)]
        struct HardeningState {
            cur: Vec<u8>,
            max: Vec<u8>,
            writes: Vec<Vec<u8>>,
            get_cur_calls: usize,
            scripted_get_cur: std::collections::VecDeque<XuResult<Vec<u8>>>,
            clamped_value: Option<Vec<u8>>,
        }
        struct HardeningIo(Arc<Mutex<HardeningState>>);
        impl MetadataXuIo for HardeningIo {
            fn get_info(&self, _unit: u8, _selector: u8) -> XuResult<u8> {
                Ok(0x03)
            }
            fn get_len(&self, _unit: u8, _selector: u8) -> XuResult<usize> {
                Ok(4)
            }
            fn get_max(&self, _unit: u8, _selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                Ok(self.0.lock().unwrap().max.clone())
            }
            fn get_cur(&self, _unit: u8, _selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                let mut s = self.0.lock().unwrap();
                s.get_cur_calls += 1;
                if let Some(res) = s.scripted_get_cur.pop_front() {
                    return res;
                }
                Ok(s.cur.clone())
            }
            fn set_cur(&self, _unit: u8, _selector: u8, data: &[u8]) -> XuResult<()> {
                let mut s = self.0.lock().unwrap();
                s.writes.push(data.to_vec());
                if let Some(clamped) = s.clamped_value.clone() {
                    if data == s.max.as_slice() {
                        s.cur = clamped;
                        return Ok(());
                    }
                }
                s.cur = data.to_vec();
                Ok(())
            }
        }

        // [Finding 5] Foreign consumer holding sibling RGB node (/dev/video0)
        // on the same VideoControl interface must make IR opt-in stand down;
        // foreign consumer on an unrelated VideoControl interface (/dev/video4)
        // must not block opt-in.
        {
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &rgb_sibling_proc,
                &shared_v4l,
            );
            assert!(
                guard.is_none(),
                "foreign holder on sibling RGB node of same VideoControl interface must stand down"
            );
            assert!(state.lock().unwrap().writes.is_empty());
        }
        {
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &other_cam_proc,
                &shared_v4l,
            );
            assert!(
                guard.is_some(),
                "foreign holder on a different VideoControl interface must not block opt-in"
            );
            drop(guard);
        }

        // [Finding 4] Explicit IRLUME_IR_EMITTER targeting unit 14 selector 9
        // suppresses automatic opt-in; an override targeting a different
        // selector (unit 14 selector 6) keeps opt-in active.
        {
            let _ov = crate::testenv::EnvGuard::set("IRLUME_IR_EMITTER", "14:9:0,0,0,0");
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(
                guard.is_none(),
                "explicit override on 14:9 must suppress automatic 0x09 opt-in"
            );
            assert!(state.lock().unwrap().writes.is_empty());
        }
        {
            let _ov = crate::testenv::EnvGuard::set("IRLUME_IR_EMITTER", "14:6:1,2,2,0,0,0,0,0,0");
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(
                guard.is_some(),
                "override on a different selector (14:6) must keep 0x09 opt-in enabled"
            );
            drop(guard);
        }

        // [Finding 6] Client enables metadata after initial GET_CUR==0 and
        // Prepared record save: post-save recheck sees nonzero and aborts
        // without issuing SET_CUR or leaving a Prepared record.
        {
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 4096u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                scripted_get_cur: std::collections::VecDeque::from([
                    Ok(0u32.to_le_bytes().to_vec()),
                    Ok(2048u32.to_le_bytes().to_vec()),
                ]),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none());
            assert!(
                state.lock().unwrap().writes.is_empty(),
                "post-save recheck seeing nonzero must not write SET_CUR"
            );
            assert!(
                !record_path.exists(),
                "aborted Prepared record must be resolved"
            );
        }

        // [Finding 7a] Firmware clamps SET_CUR(4096) to 1024: record and guard
        // must store 1024 so teardown restores 0 instead of misreading external change.
        {
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                clamped_value: Some(1024u32.to_le_bytes().to_vec()),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            )
            .expect("clamped nonzero write must arm guard");
            let stored: crate::stream_record::StreamWrite =
                serde_json::from_str(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
            assert_eq!(stored.state, crate::stream_record::WriteState::Applied);
            assert_eq!(
                stored.applied, "00040000",
                "Applied record must store clamped readback value (1024 LE)"
            );
            drop(guard);
            assert_eq!(
                state.lock().unwrap().writes,
                vec![4096u32.to_le_bytes().to_vec(), 0u32.to_le_bytes().to_vec()],
                "teardown must restore 0 after comparing against clamped 1024"
            );
            assert!(!record_path.exists());
        }

        // [Finding 7b] Firmware acks SET_CUR(4096) but stays at 0: must resolve
        // record, not publish Applied, and return None.
        {
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                clamped_value: Some(0u32.to_le_bytes().to_vec()),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(
                guard.is_none(),
                "no-op SET_CUR keeping 0 must not arm guard"
            );
            assert!(!record_path.exists(), "no-op SET_CUR must remove record");
        }

        // [Finding 7c] Post-SET_CUR readback fails: must not publish Applied
        // record or arm guard.
        {
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 0u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                scripted_get_cur: std::collections::VecDeque::from([
                    Ok(0u32.to_le_bytes().to_vec()),
                    Ok(0u32.to_le_bytes().to_vec()),
                    Err(XuError::Unresponsive(libc::ETIMEDOUT)),
                ]),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none(), "failed post-write readback must not arm");
            assert!(
                !record_path.exists(),
                "failed post-write readback must not leave an Applied record"
            );
        }

        // [Finding 3] Teardown GET_CUR failures on a claimed record must NOT
        // spend restore_attempts: 3 failed reads still allow a 4th claim + restore.
        {
            let lock = crate::stream_record::acquire_for_selector(
                &id,
                crate::uvc_descriptor::MSXU_METADATA,
            )
            .unwrap();
            drop(
                crate::stream_record::save_for_selector(
                    lock,
                    &id,
                    14,
                    crate::uvc_descriptor::MSXU_METADATA,
                    &4096u32.to_le_bytes(),
                    &0u32.to_le_bytes(),
                )
                .unwrap()
                .mark_applied()
                .unwrap(),
            );
            for _ in 0..3 {
                let state = Arc::new(Mutex::new(HardeningState {
                    cur: 4096u32.to_le_bytes().to_vec(),
                    max: 4096u32.to_le_bytes().to_vec(),
                    scripted_get_cur: std::collections::VecDeque::from([
                        Ok(4096u32.to_le_bytes().to_vec()),
                        Err(XuError::Unresponsive(libc::ETIMEDOUT)),
                    ]),
                    ..Default::default()
                }));
                let guard = enable_metadata_opt_in_with_io(
                    Arc::new(HardeningIo(state.clone())),
                    "/dev/video2",
                    &id,
                    &empty_proc,
                    &empty_v4l,
                )
                .expect("claimed 0x09 record must remain claimable across read failures");
                drop(guard);
                assert!(
                    state.lock().unwrap().writes.is_empty(),
                    "failed teardown read must not issue restore write"
                );
                let stored: crate::stream_record::StreamWrite =
                    serde_json::from_str(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
                assert_eq!(
                    stored.restore_attempts, 0,
                    "failed teardown GET_CUR without any write must not spend restore_attempts"
                );
            }
            // 4th attempt succeeds cleanly and restores 0.
            let state = Arc::new(Mutex::new(HardeningState {
                cur: 4096u32.to_le_bytes().to_vec(),
                max: 4096u32.to_le_bytes().to_vec(),
                ..Default::default()
            }));
            let guard = enable_metadata_opt_in_with_io(
                Arc::new(HardeningIo(state.clone())),
                "/dev/video2",
                &id,
                &empty_proc,
                &empty_v4l,
            )
            .expect("4th session must still claim record after 3 failed reads");
            drop(guard);
            assert_eq!(
                state.lock().unwrap().writes,
                vec![0u32.to_le_bytes().to_vec()]
            );
            assert!(!record_path.exists());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn microsoft_xu_report_stops_after_unresponsive_and_continues_after_unsupported() {
        let ms = crate::uvc_descriptor::ExtensionUnit {
            unit_id: 14,
            guid: crate::uvc_descriptor::MS_CAMERA_CONTROL_XU,
            num_controls: 2,
            // Advertise selectors 0x06 (bit 5) and 0x09 (bit 8).
            bm_controls: vec![0x20, 0x01],
        };

        #[derive(Default)]
        struct ScriptedReportIo {
            calls: Vec<(u8, &'static str)>,
            def_err: Option<XuError>,
            cur_err: Option<XuError>,
        }
        impl XuReportIo for ScriptedReportIo {
            fn get_info(&mut self, _unit: u8, selector: u8) -> XuResult<u8> {
                self.calls.push((selector, "GET_INFO"));
                Ok(0x03)
            }
            fn get_len(&mut self, _unit: u8, selector: u8) -> XuResult<usize> {
                self.calls.push((selector, "GET_LEN"));
                Ok(4)
            }
            fn get_def(&mut self, _unit: u8, selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_DEF"));
                if let Some(err) = self.def_err {
                    return Err(err);
                }
                Ok(vec![0, 0, 0, 0])
            }
            fn get_cur(&mut self, _unit: u8, selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_CUR"));
                if let Some(err) = self.cur_err {
                    return Err(err);
                }
                Ok(vec![0, 0, 0, 0])
            }
            fn get_min(&mut self, _unit: u8, selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_MIN"));
                Ok(vec![0, 0, 0, 0])
            }
            fn get_max(&mut self, _unit: u8, selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_MAX"));
                Ok(vec![0, 0, 0, 0])
            }
        }

        // 1. Unresponsive on GET_DEF stops immediately: no GET_CUR, no GET_MAX,
        // and no queries on subsequent selector 0x09.
        let mut io = ScriptedReportIo {
            def_err: Some(XuError::Unresponsive(libc::ETIMEDOUT)),
            ..Default::default()
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut io);
        assert_eq!(
            io.calls,
            vec![(0x06, "GET_INFO"), (0x06, "GET_LEN"), (0x06, "GET_DEF")],
            "must send zero further requests after GET_DEF Unresponsive"
        );
        assert!(out.contains("face-auth (sel 06):"), "{out}");
        assert!(out.contains("metadata (sel 09): skipped"), "{out}");

        // 2. Unresponsive on GET_CUR stops before GET_MAX and before selector 0x09.
        let mut io = ScriptedReportIo {
            cur_err: Some(XuError::Unresponsive(libc::EIO)),
            ..Default::default()
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut io);
        assert_eq!(
            io.calls,
            vec![
                (0x06, "GET_INFO"),
                (0x06, "GET_LEN"),
                (0x06, "GET_DEF"),
                (0x06, "GET_CUR"),
            ],
            "must send zero further requests after GET_CUR Unresponsive"
        );

        // 3. Unsupported on GET_DEF continues to GET_CUR, GET_MAX, and selector 0x09.
        let mut io = ScriptedReportIo {
            def_err: Some(XuError::Unsupported),
            ..Default::default()
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut io);
        assert_eq!(
            io.calls,
            vec![
                (0x06, "GET_INFO"),
                (0x06, "GET_LEN"),
                (0x06, "GET_DEF"),
                (0x06, "GET_CUR"),
                (0x06, "GET_MAX"),
                (0x09, "GET_INFO"),
                (0x09, "GET_LEN"),
                (0x09, "GET_DEF"),
                (0x09, "GET_CUR"),
                (0x09, "GET_MAX"),
            ],
            "Unsupported must continue reporting remaining queries and selectors"
        );
    }

    #[test]
    fn info_allows_get_and_extended_prop_and_geometry_decoders_enforce_bounds() {
        assert!(info_allows_get(0x01));
        assert!(info_allows_get(0x03));
        assert!(info_allows_get(0x13));
        assert!(!info_allows_get(0x00));
        assert!(!info_allows_get(0x02));
        assert!(!info_allows_get(0xfe));
        assert_eq!(MAX_MSXU_REPORT_BYTES, 256);

        // Critical #2: report length bounds accept 1..=256 (including 65..=256)
        // while rejecting 0 and 257+; emitter valid_ctrl_len stays capped at 64.
        assert_eq!(valid_report_len(0), None);
        assert_eq!(valid_report_len(1), Some(1));
        assert_eq!(valid_report_len(64), Some(64));
        assert_eq!(valid_report_len(65), Some(65));
        assert_eq!(valid_report_len(128), Some(128));
        assert_eq!(valid_report_len(256), Some(256));
        assert_eq!(valid_report_len(257), None);
        assert_eq!(valid_ctrl_len(64), Some(64));
        assert_eq!(valid_ctrl_len(65), None);

        // Truncated header (< 32 bytes) or version == 0 or size out of bounds rejected.
        assert_eq!(parse_extended_prop_header(&[0u8; 24]), None);
        assert_eq!(parse_extended_prop_header(&[0u8; 31]), None);
        let mut hdr = vec![0u8; 32];
        // Version = 0 rejected.
        hdr[8..12].copy_from_slice(&32u32.to_le_bytes());
        assert_eq!(parse_extended_prop_header(&hdr), None);
        // Declared size larger than buffer rejected.
        hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
        hdr[8..12].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(parse_extended_prop_header(&hdr), None);
        // Declared size smaller than header (32) rejected.
        hdr[8..12].copy_from_slice(&24u32.to_le_bytes());
        assert_eq!(parse_extended_prop_header(&hdr), None);

        // Critical #1: ksmedia.h tagKSCAMERA_EXTENDEDPROP_HEADER puts Flags at
        // offset +16 and Capability at offset +24.
        hdr[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        hdr[8..12].copy_from_slice(&32u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
        hdr[16..24].copy_from_slice(&0x0004_0000_0000_0004u64.to_le_bytes());
        hdr[24..32].copy_from_slice(&0x0007_0000_0000_0007u64.to_le_bytes());
        assert_eq!(
            parse_extended_prop_header(&hdr),
            Some(ExtendedPropHeaderSummary {
                version: 1,
                pin_id: 0xffff_ffff,
                size: 32,
                result: 0,
                flags: 0x0004_0000_0000_0004,
                capability: 0x0007_0000_0000_0007,
                value: None,
                video_proc: None,
            })
        );

        // Valid 40-byte header + Value (Flags at +16, Capability at +24).
        let mut hdr_val = vec![0u8; 40];
        hdr_val[0..4].copy_from_slice(&1u32.to_le_bytes());
        hdr_val[8..12].copy_from_slice(&40u32.to_le_bytes());
        hdr_val[16..24].copy_from_slice(&0x01u64.to_le_bytes());
        hdr_val[24..32].copy_from_slice(&0x05u64.to_le_bytes());
        hdr_val[32..40].copy_from_slice(&120u64.to_le_bytes());
        let parsed = parse_extended_prop_header(&hdr_val).expect("40-byte payload");
        assert_eq!(parsed.flags, 0x01);
        assert_eq!(parsed.capability, 0x05);
        assert_eq!(parsed.value, Some(120));
        assert_eq!(parsed.video_proc, None);

        // Valid 64-byte header + VideoProcSetting (Mode, Min, Max, Step, Current).
        let mut hdr_vp = vec![0u8; 64];
        hdr_vp[0..4].copy_from_slice(&1u32.to_le_bytes());
        hdr_vp[8..12].copy_from_slice(&64u32.to_le_bytes());
        hdr_vp[16..24].copy_from_slice(&0x04u64.to_le_bytes());
        hdr_vp[24..32].copy_from_slice(&0x07u64.to_le_bytes());
        hdr_vp[32..36].copy_from_slice(&2u32.to_le_bytes());
        hdr_vp[36..40].copy_from_slice(&10i32.to_le_bytes());
        hdr_vp[40..44].copy_from_slice(&200i32.to_le_bytes());
        hdr_vp[44..48].copy_from_slice(&5i32.to_le_bytes());
        hdr_vp[48..56].copy_from_slice(&120i64.to_le_bytes());
        let parsed = parse_extended_prop_header(&hdr_vp).expect("64-byte payload");
        assert_eq!(parsed.flags, 0x04);
        assert_eq!(parsed.capability, 0x07);
        assert_eq!(
            parsed.video_proc,
            Some(ExtendedPropVideoProc {
                mode: 2,
                min: 10,
                max: 200,
                step: 5,
                current: 120,
            })
        );
        assert_eq!(parsed.value, Some(120));

        // Important #4: exact 15-byte MSXU_CONTROL_EXPOSURE (0x02) wire layout
        // (7-byte LE bmControlFlags + 8-byte LE qwValue) and 8-byte IR Torch.
        assert_eq!(parse_exposure_wire(&[0u8; 14]), None);
        assert_eq!(parse_exposure_wire(&[0u8; 16]), None);
        let mut exp_wire = [0u8; 15];
        exp_wire[0..7].copy_from_slice(&[0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        exp_wire[7..15].copy_from_slice(&50_000u64.to_le_bytes());
        assert_eq!(
            parse_exposure_wire(&exp_wire),
            Some(ExposureWireValue {
                control_flags: 0x0001_0000_0000_0007,
                value_100ns: 50_000,
            })
        );
        assert_eq!(parse_ir_torch_wire(&[0u8; 7]), None);
        assert_eq!(parse_ir_torch_wire(&[0u8; 9]), None);
        let mut torch_wire = [0u8; 8];
        torch_wire[0..4].copy_from_slice(&4u32.to_le_bytes());
        torch_wire[4..8].copy_from_slice(&120u32.to_le_bytes());
        assert_eq!(
            parse_ir_torch_wire(&torch_wire),
            Some(IrTorchWireValue {
                mode: 4,
                value: 120,
            })
        );

        // Important #3: exact UVC 1.5 §2.2.2.7 (0x07) & §2.2.2.8 (0x08) wire
        // container: bNumEntries + repeated (bInterfaceNumber, bCaptureType,
        // wSize LE, bData[wSize]).
        assert_eq!(parse_uvc_geometry_entries(&[]), None);
        // Zero entries (exact 1-byte GET_CUR or zero-padded wLength) parses cleanly.
        assert_eq!(parse_uvc_geometry_entries(&[0x00]), Some(vec![]));
        assert_eq!(
            parse_uvc_geometry_entries(&[0x00, 0x00, 0x00, 0x00]),
            Some(vec![])
        );
        // Nonzero trailing garbage after bNumEntries=0 is rejected.
        assert_eq!(parse_uvc_geometry_entries(&[0x00, 0x01]), None);
        // Truncated entry header (< 4 bytes) and wSize overrun/overflow rejected.
        assert_eq!(parse_uvc_geometry_entries(&[0x01, 0x02, 0x00]), None);
        assert_eq!(
            parse_uvc_geometry_entries(&[0x01, 0x02, 0x00, 0x08, 0x00, 1, 0, 0, 0]),
            None
        );
        assert_eq!(
            parse_uvc_geometry_entries(&[0x01, 0x02, 0x00, 0xff, 0xff]),
            None
        );

        // Multi-entry container with video (0), still (1), and reserved (2)
        // plus zero trailing padding.
        let mut geom = vec![0x03];
        // Entry 0: iface 0x00, video, wSize = 4, count = 1
        geom.extend_from_slice(&[0x00, 0x00, 0x04, 0x00]);
        geom.extend_from_slice(&1u32.to_le_bytes());
        // Entry 1: iface 0x02, still, wSize = 8, count = 3 + 4 trailing data bytes
        geom.extend_from_slice(&[0x02, 0x01, 0x08, 0x00]);
        geom.extend_from_slice(&3u32.to_le_bytes());
        geom.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        // Entry 2: iface 0x04, reserved(0x02), wSize = 2 (< 4 -> no u32 count)
        geom.extend_from_slice(&[0x04, 0x02, 0x02, 0x00, 0xaa, 0xbb]);
        // Trailing zero padding (e.g. fixed wLength)
        geom.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            parse_uvc_geometry_entries(&geom),
            Some(vec![
                UvcGeometryEntry {
                    interface_number: 0x00,
                    capture_type: UvcCaptureType::Video,
                    data_size: 4,
                    header_count: Some(1),
                },
                UvcGeometryEntry {
                    interface_number: 0x02,
                    capture_type: UvcCaptureType::Still,
                    data_size: 8,
                    header_count: Some(3),
                },
                UvcGeometryEntry {
                    interface_number: 0x04,
                    capture_type: UvcCaptureType::Reserved(0x02),
                    data_size: 2,
                    header_count: None,
                },
            ])
        );
    }

    #[test]
    fn microsoft_xu_report_gates_new_selectors_and_skips_unreadable_or_oversized_controls() {
        use crate::uvc_descriptor::{
            ExtensionUnit, MSXU_CAMERA_EXTRINSICS, MSXU_CAMERA_INTRINSICS, MSXU_EXPOSURE,
            MSXU_FACE_AUTHENTICATION, MSXU_IR_TORCH, MSXU_METADATA, MS_CAMERA_CONTROL_XU,
        };

        // Advertise 0x02 (bit 1), 0x07 (bit 6), 0x08 (bit 7), 0x0A (bit 9);
        // intentionally omit 0x06 and 0x09 to confirm bmControls gating.
        let ms = ExtensionUnit {
            unit_id: 14,
            guid: MS_CAMERA_CONTROL_XU,
            num_controls: 4,
            bm_controls: vec![(1 << 1) | (1 << 6) | (1 << 7), 1 << 1],
        };
        assert!(ms.advertises(MSXU_EXPOSURE));
        assert!(!ms.advertises(MSXU_FACE_AUTHENTICATION));
        assert!(ms.advertises(MSXU_CAMERA_EXTRINSICS));
        assert!(ms.advertises(MSXU_CAMERA_INTRINSICS));
        assert!(!ms.advertises(MSXU_METADATA));
        assert!(ms.advertises(MSXU_IR_TORCH));

        struct FullMockIo {
            calls: Vec<(u8, &'static str)>,
            info_override: std::collections::HashMap<u8, u8>,
            len_override: std::collections::HashMap<u8, usize>,
        }
        impl XuReportIo for FullMockIo {
            fn get_info(&mut self, _unit: u8, selector: u8) -> XuResult<u8> {
                self.calls.push((selector, "GET_INFO"));
                Ok(*self.info_override.get(&selector).unwrap_or(&0x03))
            }
            fn get_len(&mut self, _unit: u8, selector: u8) -> XuResult<usize> {
                self.calls.push((selector, "GET_LEN"));
                if let Some(&n) = self.len_override.get(&selector) {
                    return Ok(n);
                }
                Ok(match selector {
                    MSXU_EXPOSURE => 15,
                    // Critical #2: > 64 bytes (e.g. 128 bytes) must be accepted
                    // for read-only extrinsics/intrinsics tables up to 256 bytes.
                    MSXU_CAMERA_EXTRINSICS => 128,
                    MSXU_CAMERA_INTRINSICS => 256,
                    MSXU_IR_TORCH => 8,
                    _ => 4,
                })
            }
            fn get_def(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_DEF"));
                let mut buf = vec![0u8; len];
                match selector {
                    MSXU_EXPOSURE if len == 15 => {
                        // UVC 1.5 15-byte Exposure Control: u56 flags + u64 value_100ns.
                        buf[0..7].copy_from_slice(&0x01u64.to_le_bytes()[..7]);
                        buf[7..15].copy_from_slice(&100_000u64.to_le_bytes());
                    }
                    MSXU_CAMERA_EXTRINSICS if len >= 62 => {
                        // bNumEntries = 2:
                        // - iface 0x00 video: complete 48-byte entry (4 + 1*44) -> transform_count=1
                        // - iface 0x02 still: 4-byte header-only entry declaring 2 -> incomplete
                        buf[0] = 2;
                        buf[1..5].copy_from_slice(&[0x00, 0x00, 48, 0x00]);
                        buf[5..9].copy_from_slice(&1u32.to_le_bytes());
                        let second = 5 + 48;
                        buf[second..second + 4].copy_from_slice(&[0x02, 0x01, 0x04, 0x00]);
                        buf[second + 4..second + 8].copy_from_slice(&2u32.to_le_bytes());
                    }
                    MSXU_CAMERA_INTRINSICS if len >= 42 => {
                        // bNumEntries = 2:
                        // - iface 0x00 video: complete 28-byte entry (4 + 1*24) -> intrinsic_model_count=1
                        // - iface 0x02 video: 4-byte header-only entry declaring 3 -> incomplete
                        buf[0] = 2;
                        buf[1..5].copy_from_slice(&[0x00, 0x00, 28, 0x00]);
                        buf[5..9].copy_from_slice(&1u32.to_le_bytes());
                        let second = 5 + 28;
                        buf[second..second + 4].copy_from_slice(&[0x02, 0x00, 0x04, 0x00]);
                        buf[second + 4..second + 8].copy_from_slice(&3u32.to_le_bytes());
                    }
                    MSXU_IR_TORCH if len == 8 => {
                        // UVC 1.5 8-byte IR Torch Control: u32 mode + u32 value.
                        buf[0..4].copy_from_slice(&0x04u32.to_le_bytes());
                        buf[4..8].copy_from_slice(&100u32.to_le_bytes());
                    }
                    _ => {}
                }
                Ok(buf)
            }
            fn get_cur(&mut self, unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                if selector == MSXU_CAMERA_EXTRINSICS || selector == MSXU_CAMERA_INTRINSICS {
                    self.calls.push((selector, "GET_CUR"));
                    // Real UVC 1.5 hardware returns bNumEntries = 0 on GET_CUR.
                    return Ok(vec![0u8; len]);
                }
                let buf = self.get_def(unit, selector, len)?;
                self.calls.pop();
                self.calls.push((selector, "GET_CUR"));
                Ok(buf)
            }
            fn get_min(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_MIN"));
                Ok(vec![0u8; len])
            }
            fn get_max(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_MAX"));
                Ok(vec![0u8; len])
            }
        }

        // 1. Happy path decodes structured summaries for 0x02, 0x07 (128 B),
        //    0x08 (256 B), and 0x0A without querying unadvertised 0x06 or 0x09;
        //    GET_DEF entries are decoded first even when GET_CUR has bNumEntries=0.
        let mut io = FullMockIo {
            calls: Vec::new(),
            info_override: std::collections::HashMap::new(),
            len_override: std::collections::HashMap::new(),
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut io);
        assert!(
            io.calls
                .iter()
                .all(|&(sel, _)| sel != MSXU_FACE_AUTHENTICATION && sel != MSXU_METADATA),
            "unadvertised 0x06/0x09 must never be queried: {:?}",
            io.calls
        );
        assert!(out.contains("face-auth (sel 06): not advertised"), "{out}");
        assert!(out.contains("metadata (sel 09): not advertised"), "{out}");
        assert!(out.contains("exposure (sel 02):"), "{out}");
        assert!(out.contains("def=(flags=0x1 value=100000)"), "{out}");
        assert!(
            out.contains("extrinsics (sel 07): info=0x03 len=128 def=entries(2: iface=0x00 video size=48 transform_count=1, iface=0x02 still size=4 declared_transform_count=2 (incomplete)) cur=entries(0)"),
            "{out}"
        );
        assert!(
            out.contains("intrinsics (sel 08): info=0x03 len=256 def=entries(2: iface=0x00 video size=28 intrinsic_model_count=1, iface=0x02 video size=4 declared_intrinsic_model_count=3 (incomplete)) cur=entries(0)"),
            "{out}"
        );
        assert!(out.contains("ir-torch (sel 0a):"), "{out}");
        assert!(out.contains("def=(mode=0x4 value=100)"), "{out}");
        assert!(
            !out.contains('['),
            "structured summaries must not dump raw byte arrays: {out}"
        );

        // Oversized KSCAMERA_EXTENDEDPROP_HEADER-shaped payloads returned on
        // MSXU_EXPOSURE (0x02) or MSXU_IR_TORCH (0x0A) must NOT be misreported
        // as extended-property headers; other selectors still use the header parser.
        let mut ks_hdr_64 = vec![0u8; 64];
        ks_hdr_64[0..4].copy_from_slice(&1u32.to_le_bytes());
        ks_hdr_64[8..12].copy_from_slice(&64u32.to_le_bytes());
        ks_hdr_64[16..24].copy_from_slice(&0x04u64.to_le_bytes());
        ks_hdr_64[24..32].copy_from_slice(&0x07u64.to_le_bytes());
        ks_hdr_64[32..36].copy_from_slice(&4u32.to_le_bytes());
        ks_hdr_64[36..40].copy_from_slice(&10i32.to_le_bytes());
        ks_hdr_64[40..44].copy_from_slice(&250i32.to_le_bytes());
        ks_hdr_64[44..48].copy_from_slice(&5i32.to_le_bytes());
        ks_hdr_64[48..56].copy_from_slice(&100i64.to_le_bytes());
        assert_eq!(
            format_control_payload(MSXU_EXPOSURE, &ks_hdr_64),
            "unparsed (64 bytes)"
        );
        assert_eq!(
            format_control_payload(MSXU_IR_TORCH, &ks_hdr_64),
            "unparsed (64 bytes)"
        );
        assert!(
            format_control_payload(0x1f, &ks_hdr_64).contains("min=10 max=250 step=5 cur=100"),
            "non-0x02/0x0A selectors still decode extended-property headers"
        );

        // 2. GET bit clear (0x02 = SET-only) skips GET_DEF/GET_CUR/GET_MIN/GET_MAX;
        //    len == 0 or len > MAX_MSXU_REPORT_BYTES (257) skips value reads too.
        let mut io = FullMockIo {
            calls: Vec::new(),
            info_override: [(MSXU_EXPOSURE, 0x02)].into_iter().collect(),
            len_override: [
                (MSXU_CAMERA_EXTRINSICS, 0),
                (MSXU_CAMERA_INTRINSICS, MAX_MSXU_REPORT_BYTES + 1),
            ]
            .into_iter()
            .collect(),
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut io);
        for (sel, label) in [
            (MSXU_EXPOSURE, "GET bit clear"),
            (MSXU_CAMERA_EXTRINSICS, "len == 0"),
            (MSXU_CAMERA_INTRINSICS, "len > 256"),
        ] {
            let value_calls: Vec<_> = io
                .calls
                .iter()
                .filter(|&&(s, op)| s == sel && op != "GET_INFO" && op != "GET_LEN")
                .collect();
            assert!(
                value_calls.is_empty(),
                "{label} must skip all value queries, got {value_calls:?}"
            );
        }
        assert!(out.contains("skipped (GET unsupported)"), "{out}");
        assert!(out.contains("skipped (len out of bounds)"), "{out}");

        // 3. Exact UVC 1.5 wire payloads (15-byte exposure, 8-byte ir-torch)
        //    and cur=Err(Unsupported) with def=Ok(...) keep labels distinct.
        struct WireMockIo {
            calls: Vec<(u8, &'static str)>,
            fail_min_unresponsive: bool,
            fail_cur_unsupported: bool,
        }
        impl XuReportIo for WireMockIo {
            fn get_info(&mut self, _unit: u8, selector: u8) -> XuResult<u8> {
                self.calls.push((selector, "GET_INFO"));
                Ok(0x03)
            }
            fn get_len(&mut self, _unit: u8, selector: u8) -> XuResult<usize> {
                self.calls.push((selector, "GET_LEN"));
                Ok(match selector {
                    MSXU_EXPOSURE => 15,
                    MSXU_IR_TORCH => 8,
                    _ => 1,
                })
            }
            fn get_def(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_DEF"));
                let mut buf = vec![0u8; len];
                if selector == MSXU_EXPOSURE && len == 15 {
                    buf[0] = 0x01;
                } else if selector == MSXU_IR_TORCH && len == 8 {
                    buf[0..4].copy_from_slice(&4u32.to_le_bytes());
                    buf[4..8].copy_from_slice(&120u32.to_le_bytes());
                }
                Ok(buf)
            }
            fn get_cur(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_CUR"));
                if self.fail_cur_unsupported && selector == MSXU_EXPOSURE {
                    return Err(XuError::Unsupported);
                }
                let mut buf = vec![0u8; len];
                if selector == MSXU_EXPOSURE && len == 15 {
                    buf[0] = 0x02;
                    buf[7..15].copy_from_slice(&500u64.to_le_bytes());
                } else if selector == MSXU_IR_TORCH && len == 8 {
                    buf[0..4].copy_from_slice(&4u32.to_le_bytes());
                    buf[4..8].copy_from_slice(&150u32.to_le_bytes());
                }
                Ok(buf)
            }
            fn get_min(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_MIN"));
                if self.fail_min_unresponsive && selector == MSXU_EXPOSURE {
                    return Err(XuError::Unresponsive(libc::ETIMEDOUT));
                }
                let mut buf = vec![0u8; len];
                if selector == MSXU_EXPOSURE && len == 15 {
                    buf[7..15].copy_from_slice(&10u64.to_le_bytes());
                } else if selector == MSXU_IR_TORCH && len == 8 {
                    buf[4..8].copy_from_slice(&20u32.to_le_bytes());
                }
                Ok(buf)
            }
            fn get_max(&mut self, _unit: u8, selector: u8, len: usize) -> XuResult<Vec<u8>> {
                self.calls.push((selector, "GET_MAX"));
                let mut buf = vec![0u8; len];
                if selector == MSXU_EXPOSURE && len == 15 {
                    buf[0] = 0x07;
                    buf[7..15].copy_from_slice(&1000u64.to_le_bytes());
                } else if selector == MSXU_IR_TORCH && len == 8 {
                    buf[0..4].copy_from_slice(&7u32.to_le_bytes());
                    buf[4..8].copy_from_slice(&250u32.to_le_bytes());
                }
                Ok(buf)
            }
        }

        let mut wire_io = WireMockIo {
            calls: Vec::new(),
            fail_min_unresponsive: false,
            fail_cur_unsupported: false,
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut wire_io);
        assert!(
            out.contains(
                "exposure (sel 02): info=0x03 len=15 def=(flags=0x1 value=0) cur=(flags=0x2 value=500) min=(flags=0x0 value=10) max=(flags=0x7 value=1000)"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "ir-torch (sel 0a): info=0x03 len=8 def=(mode=0x4 value=120) cur=(mode=0x4 value=150) min=(mode=0x0 value=20) max=(mode=0x7 value=250)"
            ),
            "{out}"
        );
        assert!(
            !out.contains('['),
            "structured summaries must not dump raw byte arrays: {out}"
        );

        // 4. cur=Err(Unsupported) must report cur=refused while keeping def/min/max distinct.
        let mut cur_err_io = WireMockIo {
            calls: Vec::new(),
            fail_min_unresponsive: false,
            fail_cur_unsupported: true,
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut cur_err_io);
        assert!(
            out.contains(
                "exposure (sel 02): info=0x03 len=15 def=(flags=0x1 value=0) cur=refused (control not supported) min=(flags=0x0 value=10) max=(flags=0x7 value=1000)"
            ),
            "{out}"
        );

        // 5. Unresponsive on 0x02 GET_MIN halts before GET_MAX and skips 0x07/0x08/0x0A.
        let mut stop_io = WireMockIo {
            calls: Vec::new(),
            fail_min_unresponsive: true,
            fail_cur_unsupported: false,
        };
        let mut out = String::new();
        append_microsoft_xu_selector_report(&mut out, &ms, &mut stop_io);
        assert_eq!(
            stop_io.calls,
            vec![
                (MSXU_EXPOSURE, "GET_INFO"),
                (MSXU_EXPOSURE, "GET_LEN"),
                (MSXU_EXPOSURE, "GET_DEF"),
                (MSXU_EXPOSURE, "GET_CUR"),
                (MSXU_EXPOSURE, "GET_MIN"),
            ],
            "Unresponsive on GET_MIN must stop immediately"
        );
        assert!(out.contains("extrinsics (sel 07): skipped"), "{out}");
        assert!(out.contains("intrinsics (sel 08): skipped"), "{out}");
        assert!(out.contains("ir-torch (sel 0a): skipped"), "{out}");
    }

    #[test]
    fn microsoft_xu_report_performs_zero_set_cur_writes() {
        let src = include_str!("ir_emitter.rs");
        let start = src
            .find("pub fn microsoft_xu_report(")
            .expect("microsoft_xu_report");
        let end = src
            .find("fn enable_guarded(")
            .expect("enable_guarded after microsoft_xu_report");
        let region = &src[start..end];
        assert!(
            !region.contains("UVC_SET_CUR") && !region.contains("set_cur("),
            "microsoft_xu_report region must remain strictly read-only (#159)"
        );
        assert!(
            region.contains("get_len_raw(self.0, unit, selector)"),
            "FdXuReportIo::get_len must use get_len_raw so 65..=256 byte payloads reach valid_report_len"
        );
    }

    #[test]
    fn microsoft_xu_report_uses_control_size_not_num_controls_and_enforces_dfu_guards() {
        let src = include_str!("ir_emitter.rs");
        let start = src
            .find("pub fn microsoft_xu_report(")
            .expect("microsoft_xu_report");
        let end = src
            .find("fn enable_guarded(")
            .expect("enable_guarded after microsoft_xu_report");
        let region = &src[start..end];
        assert!(
            !region.contains("xu.num_controls.max(1)"),
            "microsoft_xu_report must iterate bm_controls.len() * 8, not num_controls * 8"
        );
        assert!(
            region.contains("check_dfu_device(id.vid, id.pid)"),
            "microsoft_xu_report must enforce xu_safety::check_dfu_device before UVC reads"
        );

        let raw_start = src.find("pub mod raw {").expect("pub mod raw");
        let raw_end = src[raw_start..]
            .find("struct CaptureWrite")
            .expect("end of pub mod raw");
        let raw_region = &src[raw_start..raw_start + raw_end];
        assert!(
            raw_region.contains("validate_read_dfu_safety("),
            "raw::get_* must enforce DFU safety before UVC reads"
        );

        // Sparse XU with bNumControls = 1, bControlSize = 2, bit 13 (selector 0x0E) set
        // must report selector 0e in microsoft_xu_report's inventory.
        let sparse_xu = crate::uvc_descriptor::ExtensionUnit {
            unit_id: 6,
            guid: crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
            num_controls: 1,
            bm_controls: vec![0x00, 0x20],
        };
        let mut inventory = String::new();
        append_extension_unit_inventory(&mut inventory, &[sparse_xu]);
        assert!(
            inventory.contains("1 selector(s): 0e"),
            "sparse XU selector 0e must be reported: {inventory}"
        );

        // raw::get_* fail closed when USB descriptors cannot be read (zero ioctls).
        assert!(raw::get_len(-1, 14, 6).is_err());
        assert!(raw::get_cur(-1, 14, 6, 4).is_err());
        assert!(raw::get_def(-1, 14, 6, 4).is_err());

        // Sparse XU with selector > 64 (9-byte bm_controls, bit 64 = selector 0x41)
        // must also be reported by describe_extension_units.
        let mut bm = vec![0u8; 9];
        bm[8] = 0x01; // selector 65 (0x41)
        let sparse_hi = crate::uvc_descriptor::ExtensionUnit {
            unit_id: 6,
            guid: crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
            num_controls: 1,
            bm_controls: bm,
        };
        let desc = describe_extension_units(&[sparse_hi]);
        assert!(
            desc[0].contains("0x41"),
            "describe_extension_units must report selector 0x41 beyond 64: {desc:?}"
        );
    }

    #[test]
    fn override_is_published_rejects_duplicate_non_denylisted_unit_ids() {
        let safe_guid_a = [0x11u8; 16];
        let safe_guid_b = [0x22u8; 16];
        let dup_safe_desc =
            synthetic_xu_descriptor(&[(6, safe_guid_a, &[0x02]), (6, safe_guid_b, &[0x02])]);
        let dup_safe_id = crate::uvc_descriptor::CameraIdentity {
            descriptors: dup_safe_desc,
            active_configuration: 1,
            interface_number: 0,
            vid: 0x5986,
            pid: 0x1141,
            serial: Some("dup-safe".into()),
            usb_devpath: "/devices/pci0000:00/usb1/1-2".into(),
        };
        assert_eq!(
            override_is_published(&dup_safe_id, &ctrl(6, 0x02, vec![1])),
            Err(OverrideRefusal::AmbiguousUnit { unit: 6, count: 2 })
        );

        // If any duplicate unit is on the #159 safety denylist, UnsafeTarget still wins.
        let dup_unsafe_desc = synthetic_xu_descriptor(&[
            (6, safe_guid_a, &[0x02]),
            (6, crate::xu_safety::SONIX_VENDOR_XU, &[0x02]),
        ]);
        let dup_unsafe_id = crate::uvc_descriptor::CameraIdentity {
            descriptors: dup_unsafe_desc,
            active_configuration: 1,
            interface_number: 0,
            vid: 0x5986,
            pid: 0x1141,
            serial: Some("dup-unsafe".into()),
            usb_devpath: "/devices/pci0000:00/usb1/1-2".into(),
        };
        assert_eq!(
            override_is_published(&dup_unsafe_id, &ctrl(6, 0x02, vec![1])),
            Err(OverrideRefusal::UnsafeTarget {
                unit: 6,
                selector: 0x02,
                reason: crate::xu_safety::UnsafeXuTarget::SonixVendorXu { selector: 0x02 },
            })
        );
    }

    // --- #159 vendor XU and DFU safety denylist integration tests ----------

    fn synthetic_xu_descriptor(units: &[(u8, [u8; 16], &[u8])]) -> Vec<u8> {
        let mut desc = vec![
            // Device descriptor (18 B), bNumConfigurations = 1
            18, 0x01, 0x00, 0x02, 0xEF, 0x02, 0x01, 64, 0xCF, 0x1B, 0x95, 0x2B, 0x00, 0x01, 0, 0, 0,
            1, // Configuration descriptor (9 B), bConfigurationValue = 1
            9, 0x02, 0, 0, 1, 1, 0, 0x80, 50, // VideoControl Interface 0 descriptor (9 B)
            9, 0x04, 0, 0, 0, 0x0E, 0x01, 0, 0,
        ];
        for &(unit_id, guid, bm_controls) in units {
            let num_controls = bm_controls.iter().map(|b| b.count_ones() as u8).sum::<u8>();
            // UVC 1.5 section 3.7.2.7: bLength = 24 + bNrInPins (1) + bControlSize.
            let b_length = u8::try_from(25 + bm_controls.len()).expect("XU fits in u8");
            desc.push(b_length);
            desc.push(0x24); // CS_INTERFACE
            desc.push(0x06); // VC_EXTENSION_UNIT
            desc.push(unit_id);
            desc.extend_from_slice(&guid);
            desc.push(num_controls);
            desc.push(1); // bNrInPins
            desc.push(1); // baSourceID[0]
            desc.push(u8::try_from(bm_controls.len()).expect("bm_controls fits in u8"));
            desc.extend_from_slice(bm_controls);
            desc.push(0); // iExtension
        }
        desc
    }

    fn identity_from_fixture(
        descriptors: &[u8],
        interface_number: u8,
        vid: u16,
        pid: u16,
        tag: &str,
    ) -> crate::uvc_descriptor::CameraIdentity {
        crate::uvc_descriptor::CameraIdentity {
            descriptors: descriptors.to_vec(),
            active_configuration: 1,
            interface_number,
            vid,
            pid,
            serial: None,
            usb_devpath: format!("/devices/test/xu-safety/{tag}"),
        }
    }

    fn writable_fake_camera(len: usize) -> fake_camera::Camera {
        fake_camera::Camera {
            current: vec![0; len],
            len,
            info: 0b0000_0011,
            def: vec![0; len],
            max: vec![0xFF; len],
            min: vec![0; len],
            res: vec![1; len],
            ..Default::default()
        }
    }

    /// Clears a test's keys from the process-global `override_memo()` on entry
    /// and on drop so tests remain isolated under both parallel and
    /// `--test-threads=1` execution.
    struct OverrideMemoGuard {
        keys: Vec<OverrideKey>,
    }

    impl OverrideMemoGuard {
        fn new(keys: Vec<OverrideKey>) -> Self {
            Self::clear(&keys);
            Self { keys }
        }

        fn clear(keys: &[OverrideKey]) {
            if let Ok(mut memo) = override_memo().lock() {
                for key in keys {
                    memo.remove(key);
                }
            }
        }
    }

    impl Drop for OverrideMemoGuard {
        fn drop(&mut self) {
            Self::clear(&self.keys);
        }
    }

    fn set_cur_count(requests: &[fake_camera::Request]) -> usize {
        requests
            .iter()
            .filter(|req| matches!(req, fake_camera::Request::Set(_)))
            .count()
    }

    #[test]
    fn apply_override_issues_zero_set_cur_for_denylisted_vendor_units_and_dfu() {
        use crate::xu_safety::{
            UnsafeXuTarget, DELL_USB_VID, DELL_WB7022_USB_PID, DELL_WB7022_VENDOR_UNIT_ID,
            HP_USB_VID, SUNPLUS_PRIMARY_XU_1, SUNPLUS_PRIMARY_XU_2, SUNPLUS_PRIMARY_XU_2_SWAPPED,
            SUNPLUS_PRIMARY_XU_3, SUNPLUS_USB_VID,
        };
        use std::os::fd::AsRawFd as _;
        use std::sync::atomic::Ordering::SeqCst;

        let _lock = env_guard();
        let file = non_uvc_fd();
        let fd = file.as_raw_fd();

        // Real committed fixtures for Sonix, Realtek, SunplusIT Primary #1,
        // and Logitech BRIO, plus synthetic SunplusIT Primary #2 / #2-swapped
        // / #3 and SunplusIT/HP DFU bootloader PIDs.
        let nexigo_sonix = identity_from_fixture(
            include_bytes!("../tests/fixtures/nexigo-3443-c803.descriptors"),
            0,
            0x3443,
            0xC803,
            "nexigo-sonix",
        );
        let asus_realtek = identity_from_fixture(
            include_bytes!("../tests/fixtures/asus-3277-0059.descriptors"),
            2,
            0x3277,
            0x0059,
            "asus-realtek",
        );
        let t480_sunplus = identity_from_fixture(
            include_bytes!("../tests/fixtures/bison-5986-2113.descriptors"),
            0,
            0x5986,
            0x2113,
            "t480-sunplus",
        );
        let brio = identity_from_fixture(
            include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors"),
            0,
            0x046D,
            0x085E,
            "logitech-brio",
        );
        let sunplus_chain_desc = synthetic_xu_descriptor(&[
            (4, SUNPLUS_PRIMARY_XU_2, &[0xFF, 0xFF, 0xFF, 0x0F]),
            (5, SUNPLUS_PRIMARY_XU_2_SWAPPED, &[0xFF, 0xFF, 0xFF, 0x0F]),
            (6, SUNPLUS_PRIMARY_XU_3, &[0xFF, 0xFF, 0xFF, 0x0F]),
        ]);
        let sunplus_chain =
            identity_from_fixture(&sunplus_chain_desc, 0, SUNPLUS_USB_VID, 0x2B95, "sp-chain");
        let dfu_sunplus_0b1d = identity(SUNPLUS_USB_VID, 0x0B1D);
        let dfu_sunplus_0b12 = identity(SUNPLUS_USB_VID, 0x0B12);
        let dfu_hp_714b = identity(HP_USB_VID, 0x714B);
        let dfu_hp_0761 = identity(HP_USB_VID, 0x0761);
        let dell_wb7022 = identity(DELL_USB_VID, DELL_WB7022_USB_PID);

        let cases: Vec<(
            &str,
            &crate::uvc_descriptor::CameraIdentity,
            EmitterControl,
            UnsafeXuTarget,
        )> = vec![
            (
                "Sonix sole XU sel 0x01",
                &nexigo_sonix,
                ctrl(3, 0x01, vec![0x01, 0x00, 0x00, 0x00]),
                UnsafeXuTarget::SonixVendorXu { selector: 0x01 },
            ),
            (
                "Sonix sole XU sel 0x02",
                &nexigo_sonix,
                ctrl(3, 0x02, vec![0x01]),
                UnsafeXuTarget::SonixVendorXu { selector: 0x02 },
            ),
            (
                "Realtek vendor command XU sel 0x0A",
                &asus_realtek,
                ctrl(10, 0x0A, vec![0x00, 0x82]),
                UnsafeXuTarget::RealtekVendorCommandXu { selector: 0x0A },
            ),
            (
                "Realtek vendor command XU sel 0x0B",
                &asus_realtek,
                ctrl(10, 0x0B, vec![0x00, 0x8A]),
                UnsafeXuTarget::RealtekVendorCommandXu { selector: 0x0B },
            ),
            (
                "SunplusIT Primary #1 DFU enable sel 0x09",
                &t480_sunplus,
                ctrl(4, 0x09, vec![0x01]),
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x09,
                },
            ),
            (
                "SunplusIT Primary #1 SPI flash sel 0x0E",
                &t480_sunplus,
                ctrl(4, 0x0E, vec![0, 0, 0, 0]),
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x0E,
                },
            ),
            (
                "SunplusIT Primary #1 SPI flash sel 0x0F",
                &t480_sunplus,
                ctrl(4, 0x0F, vec![0xFF; 4]),
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x0F,
                },
            ),
            (
                "SunplusIT Primary #1 SPI flash sel 0x16",
                &t480_sunplus,
                ctrl(4, 0x16, vec![0xFF; 4]),
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x16,
                },
            ),
            (
                "SunplusIT Primary #1 ASIC latch sel 0x02",
                &t480_sunplus,
                ctrl(4, 0x02, vec![0xFE, 0xFF]),
                UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x02,
                },
            ),
            (
                "SunplusIT Primary #1 ASIC data sel 0x03",
                &t480_sunplus,
                ctrl(4, 0x03, vec![0x01]),
                UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                    guid: SUNPLUS_PRIMARY_XU_1,
                    selector: 0x03,
                },
            ),
            (
                "SunplusIT Primary #2 SPI flash sel 0x0E",
                &sunplus_chain,
                ctrl(4, 0x0E, vec![0, 0, 0, 0]),
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_2,
                    selector: 0x0E,
                },
            ),
            (
                "SunplusIT Primary #2 DFU access sel 0x18",
                &sunplus_chain,
                ctrl(4, 0x18, vec![0x01, 0x00]),
                UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid: SUNPLUS_PRIMARY_XU_2,
                    selector: 0x18,
                },
            ),
            (
                "SunplusIT Primary #2-swapped ASIC sel 0x1A",
                &sunplus_chain,
                ctrl(5, 0x1A, vec![0, 0, 0, 0]),
                UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                    guid: SUNPLUS_PRIMARY_XU_2_SWAPPED,
                    selector: 0x1A,
                },
            ),
            (
                "SunplusIT Primary #3 ASIC sel 0x1B",
                &sunplus_chain,
                ctrl(6, 0x1B, vec![0, 0, 0, 0]),
                UnsafeXuTarget::SunplusPrimaryRawAsicSelector {
                    guid: SUNPLUS_PRIMARY_XU_3,
                    selector: 0x1B,
                },
            ),
            (
                "Logitech BRIO AIT DFU/Flash XU sel 0x03",
                &brio,
                ctrl(6, 0x03, vec![0x00; 8]),
                UnsafeXuTarget::AitDfuFlashSelector { selector: 0x03 },
            ),
            (
                "Logitech BRIO AIT DFU/Flash XU sel 0x04",
                &brio,
                ctrl(6, 0x04, vec![0x00; 8]),
                UnsafeXuTarget::AitDfuFlashSelector { selector: 0x04 },
            ),
            (
                "Logitech BRIO Raw EEPROM XU sel 0x03",
                &brio,
                ctrl(9, 0x03, vec![0x00; 4]),
                UnsafeXuTarget::LogitechBrioEepromSelector { selector: 0x03 },
            ),
            (
                "Logitech BRIO Raw EEPROM XU sel 0x04",
                &brio,
                ctrl(9, 0x04, vec![0x00; 4]),
                UnsafeXuTarget::LogitechBrioEepromSelector { selector: 0x04 },
            ),
            (
                "Logitech BRIO Device Reset XU sel 0x11",
                &brio,
                ctrl(11, 0x11, vec![0x01]),
                UnsafeXuTarget::LogitechBrioDeviceResetSelector { selector: 0x11 },
            ),
            (
                "SunplusIT DFU bootloader 1BCF:0B1D",
                &dfu_sunplus_0b1d,
                ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]),
                UnsafeXuTarget::DfuBootloader {
                    vid: SUNPLUS_USB_VID,
                    pid: 0x0B1D,
                },
            ),
            (
                "SunplusIT HP 430/435 DFU bootloader 1BCF:0B12",
                &dfu_sunplus_0b12,
                ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]),
                UnsafeXuTarget::DfuBootloader {
                    vid: SUNPLUS_USB_VID,
                    pid: 0x0B12,
                },
            ),
            (
                "HP 620/625 DFU bootloader 03F0:714B",
                &dfu_hp_714b,
                ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]),
                UnsafeXuTarget::DfuBootloader {
                    vid: HP_USB_VID,
                    pid: 0x714B,
                },
            ),
            (
                "HP 920/925 DFU bootloader 03F0:0761",
                &dfu_hp_0761,
                ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]),
                UnsafeXuTarget::DfuBootloader {
                    vid: HP_USB_VID,
                    pid: 0x0761,
                },
            ),
            (
                "Dell WB7022 Unit 6 resetUVC sel 0x01",
                &dell_wb7022,
                ctrl(
                    DELL_WB7022_VENDOR_UNIT_ID,
                    0x01,
                    vec![0xFE, 0xF6, 0, 0, 0, 0, 0, 0],
                ),
                UnsafeXuTarget::DellWb7022ResetSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector: 0x01,
                },
            ),
            (
                "Dell WB7022 Unit 6 firmware flash sel 0x03",
                &dell_wb7022,
                ctrl(DELL_WB7022_VENDOR_UNIT_ID, 0x03, vec![0x00; 32]),
                UnsafeXuTarget::DellWb7022FlashSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector: 0x03,
                },
            ),
            (
                "Dell WB7022 Unit 6 firmware flash sel 0x04",
                &dell_wb7022,
                ctrl(DELL_WB7022_VENDOR_UNIT_ID, 0x04, vec![0x01, 0x00, 0x03, 0]),
                UnsafeXuTarget::DellWb7022FlashSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector: 0x04,
                },
            ),
            (
                "Dell WB7022 Unit 6 firmware flash sel 0x0D",
                &dell_wb7022,
                ctrl(DELL_WB7022_VENDOR_UNIT_ID, 0x0D, vec![0x00; 64]),
                UnsafeXuTarget::DellWb7022FlashSelector {
                    unit_id: DELL_WB7022_VENDOR_UNIT_ID,
                    selector: 0x0D,
                },
            ),
        ];

        let memo_keys: Vec<OverrideKey> = cases
            .iter()
            .filter_map(|(_, id, control, _)| override_key(fd, id, control).ok())
            .collect();
        let _memo_guard = OverrideMemoGuard::new(memo_keys);

        for (label, id, control, expected_reason) in cases {
            let _fake = fake_camera::install(writable_fake_camera(control.payload.len()));
            let before = writes_attempted().load(SeqCst);

            let err = check_and_apply_override(-1, id, &control)
                .expect_err(&format!("{label}: check_and_apply_override must refuse"));
            assert_eq!(
                err,
                OverrideRefusal::UnsafeTarget {
                    unit: control.unit,
                    selector: control.selector,
                    reason: expected_reason,
                },
                "{label}"
            );
            let msg = err.to_string();
            assert!(msg.contains(&control.unit.to_string()), "{msg}");
            assert!(msg.contains(&control.selector.to_string()), "{msg}");
            assert!(msg.contains("#159"), "{msg}");
            assert!(!msg.contains('\u{2014}'), "no em dash in {msg}");

            let applied = apply_override(fd, id, &control);
            assert_eq!(applied.outcome, Applied::Nothing, "{label}");
            assert_eq!(
                set_cur_count(&fake_camera::log()),
                0,
                "{label}: zero SET_CUR requests permitted"
            );
            assert!(
                fake_camera::log().is_empty(),
                "{label}: zero UVC queries permitted before safety refusal, saw {:?}",
                fake_camera::log()
            );
            assert_eq!(
                writes_attempted().load(SeqCst) - before,
                0,
                "{label}: writes_attempted must remain 0"
            );
        }
    }

    #[test]
    fn apply_override_still_allows_valid_non_denylisted_vendor_emitter_controls() {
        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("xu-safety-allowed-override");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);

        // 1. Realtek ISP XU {26B8105A-...} Sel 0x0E on real T480 IR descriptors.
        let t480_ir = identity_from_fixture(
            include_bytes!("../tests/fixtures/bison-5986-1141.descriptors"),
            0,
            0x5986,
            0x1141,
            "t480-isp-safe",
        );
        {
            let _fake = fake_camera::install(writable_fake_camera(2));
            let write = check_and_apply_override(-1, &t480_ir, &ctrl(6, 0x0E, vec![0x01, 0x50]))
                .expect("Realtek ISP XU {26B8105A} sel 0x0E must remain allowed");
            assert_eq!(write.outcome, Applied::Wrote);
            assert_eq!(set_cur_count(&fake_camera::log()), 1);
        }

        // 2. SunplusIT isolated IR LED XU {52182091-...} Sel 0x02 under VID 1BCF
        // on a non-DFU camera PID.
        let sunplus_led_guid: [u8; 16] = [
            0x91, 0x20, 0x18, 0x52, 0xD0, 0x70, 0xF5, 0x4F, 0xAC, 0xBC, 0x0D, 0x04, 0xCC, 0x5F,
            0x5A, 0x64,
        ];
        let sunplus_led_desc = synthetic_xu_descriptor(&[(5, sunplus_led_guid, &[0x02])]);
        let sunplus_led = identity_from_fixture(
            &sunplus_led_desc,
            0,
            crate::xu_safety::SUNPLUS_USB_VID,
            0x2B95,
            "sunplus-led-safe",
        );
        {
            let _fake = fake_camera::install(writable_fake_camera(1));
            let write = check_and_apply_override(-1, &sunplus_led, &ctrl(5, 0x02, vec![0x65]))
                .expect("SunplusIT isolated IR LED XU {52182091} sel 2 must remain allowed");
            assert_eq!(write.outcome, Applied::Wrote);
            assert_eq!(set_cur_count(&fake_camera::log()), 1);
        }

        // 3. Logitech BRIO non-denylisted controls: MS-XU unit 12 sel 0x06 and
        //    AIT XU unit 6 sel 0x0A remain allowed.
        let brio_msxu = identity_from_fixture(
            include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors"),
            0,
            0x046D,
            0x085E,
            "brio-safe-msxu",
        );
        {
            let _fake = fake_camera::install(writable_fake_camera(9));
            let write = check_and_apply_override(
                -1,
                &brio_msxu,
                &ctrl(12, 0x06, vec![1, 2, 2, 0, 0, 0, 0, 0, 0]),
            )
            .expect("Logitech BRIO MS-XU unit 12 sel 0x06 must remain allowed");
            assert_eq!(write.outcome, Applied::Wrote);
            assert_eq!(set_cur_count(&fake_camera::log()), 1);
        }
        let brio_ait = identity_from_fixture(
            include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors"),
            0,
            0x046D,
            0x085E,
            "brio-safe-ait",
        );
        {
            let _fake = fake_camera::install(writable_fake_camera(4));
            let write = check_and_apply_override(-1, &brio_ait, &ctrl(6, 0x0A, vec![1, 0, 0, 0]))
                .expect("Logitech BRIO AIT XU sel 0x0A must remain allowed");
            assert_eq!(write.outcome, Applied::Wrote);
            assert_eq!(set_cur_count(&fake_camera::log()), 1);
        }
    }

    #[test]
    fn enable_issues_zero_set_cur_for_dfu_bootloader_and_denylisted_overrides() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        use std::sync::atomic::Ordering::SeqCst;

        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("xu-safety-enable");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);

        // Use a 0660 stand-in file (st_rdev = 0:0) instead of world-writable
        // 0666 /dev/null so emitter_journal::lock_camera trusts its permissions
        // and enable reaches planned_action + apply_override_guarded.
        let device_standin = fixture.root.join("fake-video-node");
        {
            let file = std::fs::File::create(&device_standin).unwrap();
            file.set_permissions(std::fs::Permissions::from_mode(0o660))
                .unwrap();
        }
        let open_standin_handle = || {
            v4l::Device::with_path(&device_standin)
                .expect("open 0660 stand-in node")
                .handle()
        };

        let install_sysfs_camera = |vid: &str, pid: &str, iface: u8, desc: &[u8]| {
            crate::hostfs::test::fixture_with(|_, sys| {
                let usb = sys.join("devices/pci0000:00/0000:00:14.0/usb3/3-5");
                let iface_dir = usb.join(format!("3-5:1.{iface}"));
                std::fs::create_dir_all(&iface_dir).unwrap();
                std::fs::create_dir_all(sys.join("dev/char")).unwrap();
                // Regular file stand-in reports st_rdev = 0 -> major 0, minor 0.
                symlink(&iface_dir, sys.join("dev/char/0:0")).unwrap();
                std::fs::write(usb.join("idVendor"), format!("{vid}\n")).unwrap();
                std::fs::write(usb.join("idProduct"), format!("{pid}\n")).unwrap();
                std::fs::write(usb.join("bConfigurationValue"), "1\n").unwrap();
                std::fs::write(iface_dir.join("bInterfaceNumber"), format!("{iface:02x}\n"))
                    .unwrap();
                std::fs::write(usb.join("descriptors"), desc).unwrap();
            })
        };

        // 1. DFU bootloader 1BCF:0B1D with valid MS-XU descriptors + persisted
        //    conf + explicit override: enable must refuse up front with 0 ioctls.
        {
            let _roots = install_sysfs_camera(
                "1bcf",
                "0b1d",
                2,
                include_bytes!("../tests/fixtures/asus-3277-0059.descriptors"),
            );
            let handle = open_standin_handle();
            let id = crate::uvc_descriptor::identity_from_fd(handle.fd())
                .expect("sysfs fixture must resolve DFU identity");
            let _memo_guard = OverrideMemoGuard::new(
                override_key(handle.fd(), &id, &ctrl(14, 6, vec![1; 9]))
                    .into_iter()
                    .collect(),
            );
            let conf = fixture.root.join("ir_emitter.conf");
            std::fs::write(&conf, "1bcf:0b1d 14:6\n").unwrap();
            let _conf_env = EnvGuard::set("IRLUME_IR_EMITTER_CONF", &conf);
            for override_val in ["", "14:6:1,3,2,0,0,0,0,0,0"] {
                let _ov = EnvGuard::set("IRLUME_IR_EMITTER", override_val);
                let _fake = fake_camera::install(a_face_auth_camera());
                let before = writes_attempted().load(SeqCst);
                let mode = enable(open_standin_handle(), "Sunplus DFU", "/dev/irlume-test-dfu");
                assert!(!mode.lit());
                assert!(!mode.owns_restore());
                assert!(fake_camera::log().is_empty());
                assert_eq!(writes_attempted().load(SeqCst) - before, 0);
            }
        }

        // 2. Denylisted vendor XU overrides via IRLUME_IR_EMITTER on real
        //    Sonix, Realtek, and SunplusIT descriptor fixtures: 0 SET_CUR.
        struct OverrideCase<'a> {
            vid: &'a str,
            pid: &'a str,
            iface: u8,
            desc: &'a [u8],
            env_val: &'a str,
            unit: u8,
            selector: u8,
            len: usize,
        }
        let override_cases = [
            OverrideCase {
                vid: "3443",
                pid: "c803",
                iface: 0,
                desc: include_bytes!("../tests/fixtures/nexigo-3443-c803.descriptors"),
                env_val: "3:1:1,0,0,0",
                unit: 3,
                selector: 1,
                len: 4,
            },
            OverrideCase {
                vid: "3277",
                pid: "0059",
                iface: 2,
                desc: include_bytes!("../tests/fixtures/asus-3277-0059.descriptors"),
                env_val: "10:11:0,130",
                unit: 10,
                selector: 11,
                len: 2,
            },
            OverrideCase {
                vid: "5986",
                pid: "2113",
                iface: 0,
                desc: include_bytes!("../tests/fixtures/bison-5986-2113.descriptors"),
                env_val: "4:14:0,0,0,0",
                unit: 4,
                selector: 14,
                len: 4,
            },
            OverrideCase {
                vid: "046d",
                pid: "085e",
                iface: 0,
                desc: include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors"),
                env_val: "6:4:0,0,0,0",
                unit: 6,
                selector: 4,
                len: 4,
            },
            OverrideCase {
                vid: "046d",
                pid: "085e",
                iface: 0,
                desc: include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors"),
                env_val: "11:17:1",
                unit: 11,
                selector: 17,
                len: 1,
            },
        ];
        for case in override_cases {
            let _roots = install_sysfs_camera(case.vid, case.pid, case.iface, case.desc);
            let handle = open_standin_handle();
            let id = crate::uvc_descriptor::identity_from_fd(handle.fd())
                .expect("sysfs fixture must resolve vendor XU identity");
            let _memo_guard = OverrideMemoGuard::new(
                override_key(
                    handle.fd(),
                    &id,
                    &ctrl(case.unit, case.selector, vec![0; case.len]),
                )
                .into_iter()
                .collect(),
            );
            let _ov = EnvGuard::set("IRLUME_IR_EMITTER", case.env_val);
            let _fake = fake_camera::install(writable_fake_camera(case.len));
            let before = writes_attempted().load(SeqCst);
            let mode = enable(handle, "Denylisted XU", "/dev/irlume-test-xu");
            assert!(
                !mode.lit(),
                "override {} on {}:{} must stay inert",
                case.env_val,
                case.vid,
                case.pid
            );
            assert!(!mode.owns_restore());
            assert_eq!(set_cur_count(&fake_camera::log()), 0);
            assert!(
                fake_camera::log().is_empty(),
                "override {} on {}:{} sent unexpected requests: {:?}",
                case.env_val,
                case.vid,
                case.pid,
                fake_camera::log()
            );
            assert_eq!(writes_attempted().load(SeqCst) - before, 0);
        }

        // 3. Positive control: non-denylisted Realtek ISP XU (5986:1141 unit 6
        //    sel 0x0E) genuinely reaches fake_camera through install_sysfs_camera.
        {
            let _roots = install_sysfs_camera(
                "5986",
                "1141",
                0,
                include_bytes!("../tests/fixtures/bison-5986-1141.descriptors"),
            );
            let handle = open_standin_handle();
            let id = crate::uvc_descriptor::identity_from_fd(handle.fd())
                .expect("sysfs fixture must resolve T480 IR identity");
            let _memo_guard = OverrideMemoGuard::new(
                override_key(handle.fd(), &id, &ctrl(6, 0x0E, vec![1, 80]))
                    .into_iter()
                    .collect(),
            );
            let _ov = EnvGuard::set("IRLUME_IR_EMITTER", "6:14:1,80");
            let _fake = fake_camera::install(writable_fake_camera(2));
            let before = writes_attempted().load(SeqCst);
            let mode = enable(handle, "T480 IR ISP", "/dev/irlume-test-t480-isp");
            assert!(
                mode.lit(),
                "safe Realtek ISP override 6:14 must activate through sysfs fixture"
            );
            assert!(mode.owns_restore());
            assert_eq!(set_cur_count(&fake_camera::log()), 1);
            assert_eq!(writes_attempted().load(SeqCst) - before, 1);
            // Drop mode while _fake and _roots are still live so restore runs cleanly.
            drop(mode);
            assert_eq!(fake_camera::current(), vec![0, 0]);
        }

        // 4. Automatic helpers also refuse DFU bootloader identities directly.
        let dfu_id = identity(crate::xu_safety::SUNPLUS_USB_VID, 0x0B1D);
        let control = ctrl(14, 6, vec![1, 3, 2, 0, 0, 0, 0, 0, 0]);
        assert!(!control_is_documented(&dfu_id, &control));
        assert_eq!(
            planned_action(
                &RecoveryOutcome::NothingPending,
                Some(control.clone()),
                &dfu_id
            ),
            CaptureAction::Nothing
        );
        {
            let _fake = fake_camera::install(a_face_auth_camera());
            assert_eq!(
                apply_known_payload(-1, &dfu_id, &control).unwrap_err(),
                XuError::Unsupported
            );
            assert_eq!(
                apply_device_default(-1, &dfu_id, 14, 6).unwrap_err(),
                XuError::Unsupported
            );
            assert!(fake_camera::log().is_empty());
        }
    }

    #[test]
    fn discover_issues_zero_set_cur_for_dfu_bootloader_and_denylisted_units() {
        use crate::xu_safety::{
            UnsafeXuTarget, HP_USB_VID, SONIX_VENDOR_XU, SUNPLUS_PRIMARY_XU_1, SUNPLUS_USB_VID,
        };
        use std::sync::atomic::Ordering::SeqCst;

        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("xu-safety-discover");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);

        // 1. SunplusIT (1BCF:0B1D, 1BCF:0B12) and HP (03F0:714B, 03F0:0761) DFU
        //    bootloaders are refused before lock, journal, or ioctl.
        for (vid, pid, expected_hex) in [
            (SUNPLUS_USB_VID, 0x0B1D, "1bcf:0b1d"),
            (SUNPLUS_USB_VID, 0x0B12, "1bcf:0b12"),
            (HP_USB_VID, 0x714B, "03f0:714b"),
            (HP_USB_VID, 0x0761, "03f0:0761"),
        ] {
            let _fake = fake_camera::install(a_face_auth_camera());
            let dfu = identity(vid, pid);
            let before = writes_attempted().load(SeqCst);
            let mut measured = 0usize;
            let err = discover_with_measurements(
                -1,
                &dfu,
                &mut || {
                    measured += 1;
                    Some(SetupMeasurement::optical(10.0))
                },
                &mut || Ok(()),
            )
            .expect_err("discover must refuse USB DFU bootloader");
            assert_eq!(
                err,
                DiscoveryError::UnsafeTarget(UnsafeXuTarget::DfuBootloader { vid, pid })
            );
            let msg = err.to_string();
            assert!(msg.contains(expected_hex) && msg.contains("#159"), "{msg}");
            assert!(!msg.contains('\u{2014}'), "no em dash in {msg}");
            assert_eq!(measured, 0);
            assert!(fake_camera::log().is_empty());
            assert_eq!(writes_attempted().load(SeqCst) - before, 0);
        }

        // 2. Crafted descriptor with duplicate unit_id 14 (MS-XU + Sonix XU)
        //    refused before any exploratory query or SET_CUR.
        {
            let dup_desc = synthetic_xu_descriptor(&[
                (
                    14,
                    crate::uvc_descriptor::MS_CAMERA_CONTROL_XU,
                    &[0x20, 0x01],
                ),
                (14, SONIX_VENDOR_XU, &[0x20, 0x01]),
            ]);
            let dup_id = identity_from_fixture(&dup_desc, 0, 0x3277, 0x0059, "dup-unit-discover");
            let _fake = fake_camera::install(a_face_auth_camera());
            let before = writes_attempted().load(SeqCst);
            let err = discover_with_measurements(
                -1,
                &dup_id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("duplicate unit colliding with Sonix XU must be refused");
            assert_eq!(
                err,
                DiscoveryError::UnsafeTarget(UnsafeXuTarget::SonixVendorXu {
                    selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                })
            );
            assert_eq!(set_cur_count(&fake_camera::log()), 0);
            assert!(fake_camera::log().is_empty());
            assert_eq!(writes_attempted().load(SeqCst) - before, 0);
        }

        // 3. Direct try_documented_control defense-in-depth rejects Realtek,
        //    Sonix, and SunplusIT Primary flash/ASIC selectors with zero ioctls.
        let t480_sunplus = identity_from_fixture(
            include_bytes!("../tests/fixtures/bison-5986-2113.descriptors"),
            0,
            0x5986,
            0x2113,
            "try-sunplus",
        );
        {
            let _fake = fake_camera::install(writable_fake_camera(4));
            let err = try_documented_control(
                -1,
                &t480_sunplus,
                4,
                0x0E,
                DocumentedEmitterKind::MsFaceAuth,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("SunplusIT SPI flash selector must fail closed");
            assert!(matches!(
                err,
                TryFailure::UnsafeTarget(UnsafeXuTarget::SunplusPrimarySpiFlashSelector {
                    guid,
                    selector: 0x0E,
                }) if guid == SUNPLUS_PRIMARY_XU_1
            ));
            assert!(fake_camera::log().is_empty());
        }
    }

    #[test]
    fn recover_pending_write_refuses_dfu_and_denylisted_records_including_spent() {
        use crate::emitter_journal as journal;
        use crate::xu_safety::{SONIX_VENDOR_XU, SUNPLUS_USB_VID};

        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("xu-safety-recover");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);

        // 1. DFU bootloader PID is refused up front with zero ioctls.
        {
            let dfu = identity(SUNPLUS_USB_VID, 0x0B1D);
            let _fake = fake_camera::install(a_face_auth_camera());
            let outcome = recover_pending_write(-1, &dfu);
            assert!(
                matches!(&outcome, RecoveryOutcome::Unresolved(why) if why.contains("1bcf:0b1d") && why.contains("#159")),
                "{outcome:?}"
            );
            assert!(!outcome.permits_capture_write());
            assert!(outcome.blocks_discovery());
            assert!(fake_camera::log().is_empty());
        }

        // 2. Pending journal record (both active and spent restore_attempts)
        //    targeting a duplicate unit colliding with Sonix XU refuses before
        //    control_now / spent_record_recovery with zero ioctls.
        let dup_desc = synthetic_xu_descriptor(&[
            (
                14,
                crate::uvc_descriptor::MS_CAMERA_CONTROL_XU,
                &[0x20, 0x01],
            ),
            (14, SONIX_VENDOR_XU, &[0x20, 0x01]),
        ]);
        let dup_id = identity_from_fixture(&dup_desc, 0, 0x3277, 0x0059, "recover-dup");
        for attempts in [0, journal::MAX_RESTORE_ATTEMPTS] {
            let record = journal::PendingWrite {
                schema_version: journal::SCHEMA_VERSION,
                engine_version: env!("CARGO_PKG_VERSION").to_string(),
                descriptor_sha256: journal::fingerprint(&dup_id),
                usb_id: dup_id.usb_id(),
                interface_number: dup_id.interface_number,
                unit: 14,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                len: 9,
                original: journal::to_hex(&[1, 3, 1, 0, 0, 0, 0, 0, 0]),
                attempted: journal::to_hex(&[1, 3, 2, 0, 0, 0, 0, 0, 0]),
                restore_attempts: attempts,
                boot_id: None,
                pid: None,
                serial: dup_id.serial.clone(),
                usb_devpath: dup_id.usb_devpath.clone(),
            };
            let path = journal::save(&record).unwrap();
            let _fake = fake_camera::install(a_face_auth_camera());
            let outcome = recover_pending_write_locked(-1, &dup_id);
            assert!(
                matches!(&outcome, RecoveryOutcome::Unresolved(why) if why.contains("28F03370") && why.contains("#159")),
                "attempts={attempts}: expected #159 refusal, got {outcome:?}"
            );
            assert!(
                fake_camera::log().is_empty(),
                "attempts={attempts}: zero recovery ioctls permitted, saw {:?}",
                fake_camera::log()
            );
            journal::clear(&path).unwrap();
        }
    }

    #[test]
    fn metadata_opt_in_refuses_dfu_and_duplicate_unit_colliding_with_denylisted_xu() {
        use crate::xu_safety::{SONIX_VENDOR_XU, SUNPLUS_USB_VID};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("xu-safety-meta-opt-in");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _emitter_unset = EnvGuard::unset("IRLUME_IR_EMITTER");
        let _meta_unset = EnvGuard::unset("IRLUME_NO_ILLUM_META");

        struct CountingIo {
            calls: Arc<AtomicUsize>,
        }
        impl MetadataXuIo for CountingIo {
            fn get_info(&self, _unit: u8, _selector: u8) -> XuResult<u8> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(0x03)
            }
            fn get_len(&self, _unit: u8, _selector: u8) -> XuResult<usize> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(4)
            }
            fn get_max(&self, _unit: u8, _selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(4096u32.to_le_bytes().to_vec())
            }
            fn get_cur(&self, _unit: u8, _selector: u8, _len: usize) -> XuResult<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(0u32.to_le_bytes().to_vec())
            }
            fn set_cur(&self, _unit: u8, _selector: u8, _data: &[u8]) -> XuResult<()> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let empty_proc = fixture.root.join("proc");
        let empty_v4l = fixture.root.join("v4l");
        std::fs::create_dir_all(&empty_proc).unwrap();
        std::fs::create_dir_all(&empty_v4l).unwrap();

        // 1. SunplusIT DFU bootloader with MS-XU advertising selector 0x09.
        let dfu_id = identity(SUNPLUS_USB_VID, 0x0B1D);
        // 2. Duplicate unit_id 14 (MS-XU advertising 0x09 + Sonix XU).
        let dup_desc = synthetic_xu_descriptor(&[
            (
                14,
                crate::uvc_descriptor::MS_CAMERA_CONTROL_XU,
                &[0x20, 0x01],
            ),
            (14, SONIX_VENDOR_XU, &[0x20, 0x01]),
        ]);
        let dup_id = identity_from_fixture(&dup_desc, 0, 0x3277, 0x0059, "meta-dup");

        for (label, id) in [("DFU bootloader", &dfu_id), ("duplicate Sonix XU", &dup_id)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let io: Arc<dyn MetadataXuIo> = Arc::new(CountingIo {
                calls: Arc::clone(&calls),
            });
            let guard = enable_metadata_opt_in_with_io(
                io,
                "/dev/video-test-meta",
                id,
                &empty_proc,
                &empty_v4l,
            );
            assert!(guard.is_none(), "{label}: metadata opt-in must refuse");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "{label}: zero MetadataXuIo queries or writes permitted"
            );
        }
    }

    #[test]
    fn vendor_fallback_sunplus_ir_led_discovers_saves_reapplies_and_restores() {
        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("vendor-fallback-sunplus");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);
        let _conf = EnvGuard::set(
            "IRLUME_IR_EMITTER_CONF",
            fixture.root.join("ir_emitter.conf"),
        );
        let _override_unset = EnvGuard::unset("IRLUME_IR_EMITTER");

        // Camera with NO Microsoft XU, only SunplusIT isolated IR LED XU (sel 0x02).
        let desc = synthetic_xu_descriptor(&[(
            5,
            crate::uvc_descriptor::SUNPLUS_IR_LED_XU,
            &[1 << 1], // selector 2 -> bit 1
        )]);
        let id = identity_from_fixture(&desc, 0, 0x1BCF, 0x28C4, "sunplus-ir-led");

        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![0x00],
            len: crate::uvc_descriptor::SUNPLUS_IR_LED_LEN,
            info: 0x03,
            def: vec![0x00],
            max: vec![0x65],
            min: vec![0x00],
            res: vec![0x01],
            ..Default::default()
        });

        let mut measure = || {
            let bright =
                if fake_camera::current() == vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON] {
                    95.0
                } else {
                    12.0
                };
            Some(SetupMeasurement::optical(bright))
        };
        let outcome = discover_with_measurements(-1, &id, &mut measure, &mut || Ok(()))
            .expect("discovers SunplusIT IR LED");
        let DiscoveryOutcome::Applied(discovered) = outcome else {
            panic!("expected DiscoveryOutcome::Applied, got {outcome:?}");
        };
        assert_eq!(discovered.control().unit, 5);
        assert_eq!(
            discovered.control().selector,
            crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR
        );
        assert_eq!(
            discovered.control().payload,
            vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON]
        );
        assert_eq!(
            fake_camera::current(),
            vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON],
            "discovered control remains applied when setup completes"
        );
        discovered.finish(&id).expect("persist SunplusIT IR LED");

        // Persisted ir_emitter.conf round-trips through control_is_documented and planned_action.
        assert_eq!(
            load_conf(&id),
            Some((5, crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR))
        );
        assert_eq!(
            planned_action(&RecoveryOutcome::NothingPending, None, &id),
            CaptureAction::DeviceDefault {
                unit: 5,
                selector: crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
            }
        );

        // Reset control to OFF, then re-apply via apply_device_default and verify restore on Drop.
        drop(_fake);
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![0x00],
            len: crate::uvc_descriptor::SUNPLUS_IR_LED_LEN,
            info: 0x03,
            def: vec![0x00],
            max: vec![0x65],
            ..Default::default()
        });
        let (write, sent) =
            apply_device_default(-1, &id, 5, crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR)
                .expect("re-applies persisted SunplusIT IR LED");
        assert_eq!(write.outcome, Applied::Wrote);
        assert_eq!(write.current, vec![0x00]);
        assert_eq!(sent, vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON]);
        assert_eq!(
            fake_camera::current(),
            vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON]
        );
        drop(UvcMode {
            handle: None,
            unit: 5,
            selector: crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
            restore: write.current,
            applied: sent,
            armed: true,
            active: true,
            record: write.record,
            _lock: write.lock,
        });
        assert_eq!(
            fake_camera::current(),
            vec![0x00],
            "dropping StreamMode/UvcMode restores original OFF byte"
        );
    }

    #[test]
    fn vendor_fallback_realtek_mirametrix_discovers_validates_and_respects_ms_xu_precedence() {
        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("vendor-fallback-realtek");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);
        let _conf = EnvGuard::set(
            "IRLUME_IR_EMITTER_CONF",
            fixture.root.join("ir_emitter.conf"),
        );
        let _override_unset = EnvGuard::unset("IRLUME_IR_EMITTER");

        // 1. Realtek-only camera (no Microsoft XU), unit 6 sel 0x0E.
        let desc = synthetic_xu_descriptor(&[(
            6,
            crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
            &[0x00, 1 << (0x0E - 9)], // selector 0x0E -> byte 1 bit 5
        )]);
        let id = identity_from_fixture(&desc, 0, 0x0BDA, 0x58F4, "realtek-mirametrix");

        // GET_MAX[0] lacking ON bit (0x02) must fail closed with zero SET_CUR writes.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![0x01, 0x14],
                len: 2,
                info: 0x03,
                def: vec![0x01, 0x14],
                max: vec![0x01, 0x64], // only OFF bit set, no ON bit
                ..Default::default()
            });
            let err = discover_with_measurements(
                -1,
                &id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("Realtek Mirametrix without ON bit in GET_MAX must refuse");
            assert!(
                matches!(err, DiscoveryError::NoUsableControl { unit: 6, .. }),
                "{err:?}"
            );
            assert!(
                !fake_camera::log()
                    .iter()
                    .any(|r| matches!(r, fake_camera::Request::Set(_))),
                "zero writes when GET_MAX refuses ON bit"
            );
        }

        // Valid GET_DEF=[0x01, 0x20], GET_MAX=[0x03, 0x64] -> derives [0x02, 0x20].
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![0x01, 0x20],
                len: 2,
                info: 0x03,
                def: vec![0x01, 0x20],
                max: vec![0x03, 0x64],
                ..Default::default()
            });
            let mut measure = || {
                let bright = if fake_camera::current() == vec![0x02, 0x20] {
                    100.0
                } else {
                    10.0
                };
                Some(SetupMeasurement::optical(bright))
            };
            let outcome = discover_with_measurements(-1, &id, &mut measure, &mut || Ok(()))
                .expect("discovers Realtek Mirametrix IR LED");
            let DiscoveryOutcome::Applied(discovered) = outcome else {
                panic!("expected DiscoveryOutcome::Applied, got {outcome:?}");
            };
            assert_eq!(discovered.control().unit, 6);
            assert_eq!(
                discovered.control().selector,
                crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR
            );
            assert_eq!(discovered.control().payload, vec![0x02, 0x20]);
            discovered
                .finish(&id)
                .expect("persist Realtek Mirametrix IR LED");
            assert_eq!(
                load_conf(&id),
                Some((6, crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR))
            );
        }

        // 2. Camera with BOTH MS-XU (unit 8 sel 6) AND Realtek ISP Ext (unit 6 sel 0x0E)
        //    from the real ThinkPad T480 Bison fixture (5986:1141).
        let t480 = identity_from_fixture(
            include_bytes!("../tests/fixtures/bison-5986-1141.descriptors"),
            0,
            0x5986,
            0x1141,
            "t480-precedence",
        );
        let d0 = vec![1, 1, 1, 0, 0, 0, 0, 0, 0];
        let d1 = vec![1, 1, 2, 0, 0, 0, 0, 0, 0];

        // 2a. When MS-XU succeeds, ZERO queries touch unit 6.
        {
            let mut controls = std::collections::BTreeMap::new();
            controls.insert(
                (8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION),
                fake_camera::ControlState {
                    current: d0.clone(),
                    len: 9,
                    info: 0x03,
                    def: d0.clone(),
                    max: vec![1, 1, 3, 0, 0, 0, 0, 0, 0],
                    min: vec![0; 9],
                    res: vec![0; 9],
                },
            );
            controls.insert(
                (6, crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR),
                fake_camera::ControlState {
                    current: vec![0x01, 0x20],
                    len: 2,
                    info: 0x03,
                    def: vec![0x01, 0x20],
                    max: vec![0x03, 0x64],
                    min: vec![0, 0],
                    res: vec![1, 1],
                },
            );
            let _fake = fake_camera::install(fake_camera::Camera {
                controls,
                ..Default::default()
            });
            let mut measure = || {
                let cur =
                    fake_camera::current_for(8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION);
                if cur == d1 {
                    Some(optical_burst(&[
                        10.0, 40.0, 11.0, 41.0, 9.0, 39.0, 10.0, 40.0,
                    ]))
                } else {
                    Some(optical_burst(&[10.0; 8]))
                }
            };
            let outcome = discover_with_measurements(-1, &t480, &mut measure, &mut || Ok(()))
                .expect("MS-XU takes precedence");
            let DiscoveryOutcome::Applied(discovered) = outcome else {
                panic!("expected DiscoveryOutcome::Applied, got {outcome:?}");
            };
            assert_eq!(discovered.control().unit, 8);
            assert_eq!(
                discovered.control().selector,
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION
            );
            assert!(
                !fake_camera::targets().iter().any(|&(u, _, _)| u == 6),
                "vendor fallback unit 6 must never be queried when MS-XU succeeds: {:?}",
                fake_camera::targets()
            );
            discovered.finish(&t480).expect("commit MS-XU discovery");
        }

        // 2b. When MS-XU is NotUsable (GET_INFO refuses SET), discovery falls back to unit 6 sel 0x0E.
        {
            let mut controls = std::collections::BTreeMap::new();
            controls.insert(
                (8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION),
                fake_camera::ControlState {
                    current: d0.clone(),
                    len: 9,
                    info: 0x01, // GET only -> NotUsable
                    def: d0.clone(),
                    max: vec![1, 1, 3, 0, 0, 0, 0, 0, 0],
                    min: vec![0; 9],
                    res: vec![0; 9],
                },
            );
            controls.insert(
                (6, crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR),
                fake_camera::ControlState {
                    current: vec![0x01, 0x20],
                    len: 2,
                    info: 0x03,
                    def: vec![0x01, 0x20],
                    max: vec![0x03, 0x64],
                    min: vec![0, 0],
                    res: vec![1, 1],
                },
            );
            let _fake = fake_camera::install(fake_camera::Camera {
                controls,
                ..Default::default()
            });
            let mut measure = || {
                let cur = fake_camera::current_for(
                    6,
                    crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR,
                );
                let bright = if cur == vec![0x02, 0x20] { 90.0 } else { 10.0 };
                Some(SetupMeasurement::optical(bright))
            };
            let outcome = discover_with_measurements(-1, &t480, &mut measure, &mut || Ok(()))
                .expect("falls back to Realtek Mirametrix when MS-XU is NotUsable");
            let DiscoveryOutcome::Applied(discovered) = outcome else {
                panic!("expected DiscoveryOutcome::Applied, got {outcome:?}");
            };
            assert_eq!(discovered.control().unit, 6);
            assert_eq!(
                discovered.control().selector,
                crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR
            );
            assert_eq!(discovered.control().payload, vec![0x02, 0x20]);
            discovered
                .finish(&t480)
                .expect("commit Realtek Mirametrix fallback");
        }
    }

    #[test]
    fn vendor_fallback_enforces_exact_len_get_info_allowlist_and_xu_safety() {
        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("vendor-fallback-fail-closed");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);
        let _conf = EnvGuard::set(
            "IRLUME_IR_EMITTER_CONF",
            fixture.root.join("ir_emitter.conf"),
        );

        let sunplus_desc = synthetic_xu_descriptor(&[(
            5,
            crate::uvc_descriptor::SUNPLUS_IR_LED_XU,
            &[0b0000_0111], // selectors 1, 2, 3
        )]);
        let sunplus_id = identity_from_fixture(&sunplus_desc, 0, 0x1BCF, 0x28C4, "sunplus-len");

        // Wrong GET_LEN (2 instead of 1) refuses with zero SET_CUR writes.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![0x00, 0x00],
                len: 2,
                info: 0x03,
                def: vec![0x00, 0x00],
                ..Default::default()
            });
            let err = discover_with_measurements(
                -1,
                &sunplus_id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("SunplusIT GET_LEN != 1 must fail closed");
            assert!(
                matches!(err, DiscoveryError::NoUsableControl { unit: 5, .. }),
                "{err:?}"
            );
            assert!(!fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))));
        }

        // Missing GET capability (info=0x02, SET only) refuses with zero SET_CUR writes.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![0x00],
                len: 1,
                info: 0x02,
                def: vec![0x00],
                ..Default::default()
            });
            let err = discover_with_measurements(
                -1,
                &sunplus_id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("vendor fallback without GET capability must fail closed");
            assert!(
                matches!(err, DiscoveryError::NoUsableControl { unit: 5, .. }),
                "{err:?}"
            );
            assert!(!fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))));
        }

        // control_is_documented allowlist boundary: only selector 0x02 on SunplusIT IR LED XU.
        for (sel, expected) in [(1, false), (2, true), (3, false)] {
            let ctrl = EmitterControl {
                unit: 5,
                selector: sel,
                payload: vec![0x65],
            };
            assert_eq!(
                control_is_documented(&sunplus_id, &ctrl),
                expected,
                "SunplusIT sel {sel} documented={expected}"
            );
        }

        // Realtek ISP Ext XU allowlist boundary: only selector 0x0E (not 0x04 or 0x0D).
        let t480 = identity_from_fixture(
            include_bytes!("../tests/fixtures/bison-5986-1141.descriptors"),
            0,
            0x5986,
            0x1141,
            "t480-allowlist",
        );
        for (unit, sel, expected) in [
            (8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION, true),
            (8, 0x02, false),
            (
                6,
                crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR,
                true,
            ),
            (6, 0x04, false),
            (4, 0x0A, false), // Realtek denylisted command XU
        ] {
            let ctrl = EmitterControl {
                unit,
                selector: sel,
                payload: vec![0x02, 0x20],
            };
            assert_eq!(
                control_is_documented(&t480, &ctrl),
                expected,
                "T480 unit {unit} sel {sel:#x} documented={expected}"
            );
        }

        // Duplicate bUnitID shadowing denylisted Sonix XU fails closed with UnsafeTarget / zero writes.
        let dup_desc = synthetic_xu_descriptor(&[
            (5, crate::uvc_descriptor::SUNPLUS_IR_LED_XU, &[1 << 1]),
            (5, crate::xu_safety::SONIX_VENDOR_XU, &[1 << 1]),
        ]);
        let dup_id = identity_from_fixture(&dup_desc, 0, 0x1BCF, 0x28C4, "sunplus-dup");
        assert!(!control_is_documented(
            &dup_id,
            &EmitterControl {
                unit: 5,
                selector: 2,
                payload: vec![0x65],
            }
        ));
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![0x00],
                len: 1,
                info: 0x03,
                ..Default::default()
            });
            let err = discover_with_measurements(
                -1,
                &dup_id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("duplicate bUnitID shadowing Sonix XU must refuse");
            assert!(matches!(err, DiscoveryError::UnsafeTarget(_)), "{err:?}");
            assert!(fake_camera::log().is_empty());
        }

        // SunplusIT DFU bootloader VID:PID refuses even if descriptor carries SUNPLUS_IR_LED_XU.
        let dfu_id = identity_from_fixture(
            &sunplus_desc,
            0,
            crate::xu_safety::SUNPLUS_USB_VID,
            0x0B1D,
            "sunplus-dfu",
        );
        assert!(!control_is_documented(
            &dfu_id,
            &EmitterControl {
                unit: 5,
                selector: 2,
                payload: vec![0x65],
            }
        ));
    }

    #[test]
    fn describe_extension_units_labels_allowlisted_vendor_ir_led_xus() {
        let desc = synthetic_xu_descriptor(&[
            (14, crate::uvc_descriptor::MS_CAMERA_CONTROL_XU, &[1 << 5]),
            (5, crate::uvc_descriptor::SUNPLUS_IR_LED_XU, &[1 << 1]),
            (
                6,
                crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
                &[0x00, 1 << (0x0E - 9)],
            ),
            (9, [0x11; 16], &[1 << 0]),
        ]);
        let id = identity_from_fixture(&desc, 0, 0x1234, 0x5678, "describe-labels");
        let lines = describe_extension_units(&id.extension_units());
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].contains("unit 14") && lines[0].contains("Microsoft camera control"));
        assert!(lines[1].contains("unit 5") && lines[1].contains("SunplusIT IR LED"));
        assert!(lines[2].contains("unit 6") && lines[2].contains("Realtek ISP Extended"));
        assert!(lines[3].contains("unit 9") && lines[3].contains("vendor-defined"));
    }

    #[test]
    fn stream_mode_face_auth_first_frame_rearm_fires_once_preserves_restore_and_enforces_guards() {
        let _lock = env_guard();
        let d0 = vec![1, 3, 1, 0, 0, 0, 0, 0, 0];
        let d1 = vec![1, 3, 2, 0, 0, 0, 0, 0, 0];

        // 1. Active D1 where firmware dropped GET_CUR back to D0 on STREAMON:
        //    re-arms strictly once, second call is NotApplicable, Drop restores original D0.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: d0.clone(),
                len: 9,
                info: 0x03,
                def: d0.clone(),
                max: vec![1, 3, 3, 0, 0, 0, 0, 0, 0],
                ..Default::default()
            });
            let mut mode = StreamMode::new(Box::new(UvcMode {
                handle: None,
                unit: 14,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                restore: d0.clone(),
                applied: d1.clone(),
                armed: true,
                active: true,
                record: None,
                _lock: None,
            }));
            assert!(mode.can_rearm_face_auth_d1());
            assert_eq!(
                mode.rearm_face_auth_d1_once(&mut || Ok(())),
                FaceAuthRearmOutcome::Rearmed
            );
            assert_eq!(fake_camera::current(), d1);
            assert!(!mode.can_rearm_face_auth_d1());
            let sets_after_first = fake_camera::log()
                .iter()
                .filter(|r| matches!(r, fake_camera::Request::Set(_)))
                .count();
            assert_eq!(sets_after_first, 1);

            // Second call in same epoch is a strict no-op.
            assert_eq!(
                mode.rearm_face_auth_d1_once(&mut || Ok(())),
                FaceAuthRearmOutcome::NotApplicable
            );
            let sets_after_second = fake_camera::log()
                .iter()
                .filter(|r| matches!(r, fake_camera::Request::Set(_)))
                .count();
            assert_eq!(sets_after_second, 1);

            // Restore puts back the ORIGINAL displaced D0 bytes, never D1.
            mode.restore().expect("restore original D0");
            assert_eq!(fake_camera::current(), d0);
        }

        // 2. Displaced by a third writer (e.g. D2): stands down with zero SET_CUR writes.
        {
            let d2 = vec![1, 3, 4, 0, 0, 0, 0, 0, 0];
            let _fake = fake_camera::install(fake_camera::Camera {
                current: d2.clone(),
                len: 9,
                info: 0x03,
                ..Default::default()
            });
            let mut mode = StreamMode::new(Box::new(UvcMode {
                handle: None,
                unit: 14,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                restore: d0.clone(),
                applied: d1.clone(),
                armed: true,
                active: true,
                record: None,
                _lock: None,
            }));
            assert_eq!(
                mode.rearm_face_auth_d1_once(&mut || Ok(())),
                FaceAuthRearmOutcome::Displaced
            );
            assert_eq!(fake_camera::current(), d2);
            assert!(!fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))));
            // Drop/restore must leave the displaced third-writer value untouched
            // and free the guard cleanly (no LeakSanitizer leak).
            mode.restore().expect("displaced restore stands down");
            assert_eq!(fake_camera::current(), d2);
        }

        // 3. Privacy guard refusal blocks write with zero ioctls.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: d0.clone(),
                len: 9,
                info: 0x03,
                ..Default::default()
            });
            let mut mode = StreamMode::new(Box::new(UvcMode {
                handle: None,
                unit: 14,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                restore: d0.clone(),
                applied: d1.clone(),
                armed: true,
                active: true,
                record: None,
                _lock: None,
            }));
            assert_eq!(
                mode.rearm_face_auth_d1_once(&mut || Err("hardware privacy switch is ON".into())),
                FaceAuthRearmOutcome::Refused("hardware privacy switch is ON".into())
            );
            assert!(fake_camera::log().is_empty());
            drop(mode);
        }

        // 4. Non-D1 controls (IR Torch, D0 payload, vendor LED, or unarmed) are NotApplicable.
        for (selector, applied, armed) in [
            (
                crate::uvc_descriptor::MSXU_IR_TORCH,
                vec![2, 0, 0, 0, 100, 0, 0, 0],
                true,
            ),
            (
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                d0.clone(),
                true,
            ),
            (
                crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
                vec![0x65],
                true,
            ),
            (
                crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                d1.clone(),
                false,
            ),
        ] {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: d0.clone(),
                len: applied.len(),
                info: 0x03,
                ..Default::default()
            });
            let mut mode = StreamMode::new(Box::new(UvcMode {
                handle: None,
                unit: 14,
                selector,
                restore: d0.clone(),
                applied,
                armed,
                active: true,
                record: None,
                _lock: None,
            }));
            assert!(!mode.can_rearm_face_auth_d1());
            assert_eq!(
                mode.rearm_face_auth_d1_once(&mut || Ok(())),
                FaceAuthRearmOutcome::NotApplicable
            );
            assert!(fake_camera::log().is_empty());
            drop(mode);
        }

        // 5. Check-to-write race: guard permits early check (before get_cur)
        //    and refuses on the immediate pre-SET_CUR check -> zero SET_CUR writes.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: d0.clone(),
                len: 9,
                info: 0x03,
                ..Default::default()
            });
            let mut mode = StreamMode::new(Box::new(UvcMode {
                handle: None,
                unit: 14,
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
                restore: d0.clone(),
                applied: d1.clone(),
                armed: true,
                active: true,
                record: None,
                _lock: None,
            }));
            let mut guard_calls = 0usize;
            let outcome = mode.rearm_face_auth_d1_once(&mut || {
                guard_calls += 1;
                if guard_calls == 1 {
                    Ok(())
                } else {
                    Err("privacy engaged during get_cur".into())
                }
            });
            assert_eq!(
                outcome,
                FaceAuthRearmOutcome::Refused("privacy engaged during get_cur".into())
            );
            assert_eq!(
                guard_calls, 2,
                "must re-check guard immediately before SET_CUR"
            );
            assert_eq!(fake_camera::current(), d0);
            assert!(
                !fake_camera::log()
                    .iter()
                    .any(|r| matches!(r, fake_camera::Request::Set(_))),
                "zero SET_CUR writes when pre-write guard flips"
            );
            drop(mode);
        }
    }

    #[test]
    fn recover_pending_write_restores_allowlisted_vendor_ir_led_fallbacks() {
        use crate::emitter_journal as journal;

        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("vendor-fallback-crash-recovery");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);

        // 1. SunplusIT isolated IR LED (unit 5 sel 0x02): interrupted at 0x65 -> restores 0x00.
        {
            let desc = synthetic_xu_descriptor(&[(
                5,
                crate::uvc_descriptor::SUNPLUS_IR_LED_XU,
                &[1 << 1],
            )]);
            let id = identity_from_fixture(&desc, 0, 0x1BCF, 0x28C4, "sunplus-crash-rec");
            let record = journal::PendingWrite {
                schema_version: journal::SCHEMA_VERSION,
                engine_version: env!("CARGO_PKG_VERSION").into(),
                descriptor_sha256: journal::fingerprint(&id),
                usb_id: id.usb_id(),
                interface_number: id.interface_number,
                unit: 5,
                selector: crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
                len: 1,
                original: journal::to_hex(&[0x00]),
                attempted: journal::to_hex(&[crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON]),
                restore_attempts: 0,
                boot_id: Some("00000000-0000-0000-0000-000000000000".into()),
                pid: Some(0),
                serial: id.serial.clone(),
                usb_devpath: id.usb_devpath.clone(),
            };
            let path = journal::save(&record).expect("save SunplusIT pending write");
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![crate::uvc_descriptor::SUNPLUS_IR_LED_AUTO_ON],
                len: 1,
                info: 0x03,
                ..Default::default()
            });
            let outcome = recover_pending_write_locked(-1, &id);
            assert_eq!(
                outcome,
                RecoveryOutcome::Restored {
                    unit: 5,
                    selector: crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
                }
            );
            assert_eq!(fake_camera::current(), vec![0x00]);
            assert!(
                !path.exists(),
                "resolved SunplusIT journal record must be removed"
            );
        }

        // 2. Realtek Mirametrix IR LED (unit 6 sel 0x0E): interrupted at [0x02, 0x20] -> restores [0x01, 0x20].
        {
            let desc = synthetic_xu_descriptor(&[(
                6,
                crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
                &[0x00, 1 << (0x0E - 9)],
            )]);
            let id = identity_from_fixture(&desc, 0, 0x0BDA, 0x58F4, "realtek-crash-rec");
            let record = journal::PendingWrite {
                schema_version: journal::SCHEMA_VERSION,
                engine_version: env!("CARGO_PKG_VERSION").into(),
                descriptor_sha256: journal::fingerprint(&id),
                usb_id: id.usb_id(),
                interface_number: id.interface_number,
                unit: 6,
                selector: crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR,
                len: 2,
                original: journal::to_hex(&[0x01, 0x20]),
                attempted: journal::to_hex(&[0x02, 0x20]),
                restore_attempts: 0,
                boot_id: Some("00000000-0000-0000-0000-000000000000".into()),
                pid: Some(0),
                serial: id.serial.clone(),
                usb_devpath: id.usb_devpath.clone(),
            };
            let path = journal::save(&record).expect("save Realtek pending write");
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![0x02, 0x20],
                len: 2,
                info: 0x03,
                ..Default::default()
            });
            let outcome = recover_pending_write_locked(-1, &id);
            assert_eq!(
                outcome,
                RecoveryOutcome::Restored {
                    unit: 6,
                    selector: crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR,
                }
            );
            assert_eq!(fake_camera::current(), vec![0x01, 0x20]);
            assert!(
                !path.exists(),
                "resolved Realtek journal record must be removed"
            );
        }
    }

    #[test]
    fn duplicate_guid_across_distinct_units_fails_closed_everywhere() {
        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("dup-guid-fail-closed");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);

        struct DupGuidCase {
            label: &'static str,
            unit_a: u8,
            unit_b: u8,
            guid: [u8; 16],
            bm: &'static [u8],
            selector: u8,
        }
        let cases = [
            DupGuidCase {
                label: "MS_CAMERA_CONTROL_XU",
                unit_a: 8,
                unit_b: 14,
                guid: crate::uvc_descriptor::MS_CAMERA_CONTROL_XU,
                bm: &[1 << 5],
                selector: crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION,
            },
            DupGuidCase {
                label: "SUNPLUS_IR_LED_XU",
                unit_a: 5,
                unit_b: 9,
                guid: crate::uvc_descriptor::SUNPLUS_IR_LED_XU,
                bm: &[1 << 1],
                selector: crate::uvc_descriptor::SUNPLUS_IR_LED_SELECTOR,
            },
            DupGuidCase {
                label: "REALTEK_ISP_EXT_XU",
                unit_a: 6,
                unit_b: 10,
                guid: crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
                bm: &[0x00, 1 << (0x0E - 9)],
                selector: crate::uvc_descriptor::REALTEK_MIRAMETRIX_IR_LED_SELECTOR,
            },
        ];

        for DupGuidCase {
            label,
            unit_a,
            unit_b,
            guid,
            bm,
            selector,
        } in cases
        {
            let desc = synthetic_xu_descriptor(&[(unit_a, guid, bm), (unit_b, guid, bm)]);
            let id = identity_from_fixture(&desc, 0, 0x1234, 0x5678, label);
            for unit in [unit_a, unit_b] {
                assert_eq!(
                    documented_emitter_kind(&id, unit, selector),
                    None,
                    "{label}: duplicate GUID on unit {unit} must fail closed"
                );
                assert_eq!(
                    emitter_kind_for_apply(&id, unit, selector),
                    None,
                    "{label}: emitter_kind_for_apply on unit {unit} must fail closed"
                );
                assert!(
                    !control_is_documented(
                        &id,
                        &EmitterControl {
                            unit,
                            selector,
                            payload: vec![1],
                        }
                    ),
                    "{label}: control_is_documented on unit {unit} must fail closed"
                );
            }
            let _fake = fake_camera::install(a_face_auth_camera());
            let err = discover_with_measurements(
                -1,
                &id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("duplicate GUID must fail closed in discovery");
            assert!(
                matches!(err, DiscoveryError::NoMicrosoftXu { .. }),
                "{label}: expected NoMicrosoftXu, got {err:?}"
            );
            assert!(
                fake_camera::log().is_empty(),
                "{label}: zero ioctls permitted on duplicate GUID"
            );
        }
    }

    #[test]
    fn ms_xu_precedence_survives_colliding_vendor_unit_unsafe_target() {
        let _lock = env_guard();
        let fixture = ConfigurationFixture::new("ms-xu-over-unsafe-vendor");
        let _state = EnvGuard::set("IRLUME_STATE_DIR", &fixture.root);
        let _locks = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &fixture.root);
        let _conf = EnvGuard::set(
            "IRLUME_IR_EMITTER_CONF",
            fixture.root.join("ir_emitter.conf"),
        );

        // Clean MS-XU on unit 8 sel 0x06 + colliding Realtek ISP Ext and denylisted
        // Sonix XU both on unit 6 sel 0x0E.
        let desc = synthetic_xu_descriptor(&[
            (8, crate::uvc_descriptor::MS_CAMERA_CONTROL_XU, &[1 << 5]),
            (
                6,
                crate::uvc_descriptor::REALTEK_ISP_EXT_XU,
                &[0x00, 1 << (0x0E - 9)],
            ),
            (
                6,
                crate::xu_safety::SONIX_VENDOR_XU,
                &[0x00, 1 << (0x0E - 9)],
            ),
        ]);
        let id = identity_from_fixture(&desc, 0, 0x5986, 0x1141, "ms-over-unsafe-vendor");
        let d0 = vec![1, 1, 1, 0, 0, 0, 0, 0, 0];
        let d1 = vec![1, 1, 2, 0, 0, 0, 0, 0, 0];

        // 1. When MS-XU unit 8 succeeds, colliding unit 6 must NOT block discovery.
        {
            let mut controls = std::collections::BTreeMap::new();
            controls.insert(
                (8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION),
                fake_camera::ControlState {
                    current: d0.clone(),
                    len: 9,
                    info: 0x03,
                    def: d0.clone(),
                    max: vec![1, 1, 3, 0, 0, 0, 0, 0, 0],
                    min: vec![0; 9],
                    res: vec![0; 9],
                },
            );
            let _fake = fake_camera::install(fake_camera::Camera {
                controls,
                ..Default::default()
            });
            let mut measure = || {
                let cur =
                    fake_camera::current_for(8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION);
                if cur == d1 {
                    Some(optical_burst(&[
                        10.0, 40.0, 11.0, 41.0, 9.0, 39.0, 10.0, 40.0,
                    ]))
                } else {
                    Some(optical_burst(&[10.0; 8]))
                }
            };
            let outcome = discover_with_measurements(-1, &id, &mut measure, &mut || Ok(()))
                .expect("valid MS-XU unit 8 must succeed despite colliding vendor unit 6");
            let DiscoveryOutcome::Applied(discovered) = outcome else {
                panic!("expected Applied, got {outcome:?}");
            };
            assert_eq!(discovered.control().unit, 8);
            assert_eq!(discovered.kind(), DocumentedEmitterKind::MsFaceAuth);
            assert!(
                !fake_camera::targets().iter().any(|&(u, _, _)| u == 6),
                "unit 6 must never be touched when MS-XU unit 8 succeeds"
            );
            discovered.finish(&id).expect("commit MS-XU");
        }

        // 2. When MS-XU unit 8 is NotUsable, fallback surfaces UnsafeTarget for unit 6 with zero writes to unit 6.
        {
            let mut controls = std::collections::BTreeMap::new();
            controls.insert(
                (8, crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION),
                fake_camera::ControlState {
                    current: d0.clone(),
                    len: 9,
                    info: 0x01, // GET only -> NotUsable
                    def: d0.clone(),
                    max: vec![1, 1, 3, 0, 0, 0, 0, 0, 0],
                    min: vec![0; 9],
                    res: vec![0; 9],
                },
            );
            let _fake = fake_camera::install(fake_camera::Camera {
                controls,
                ..Default::default()
            });
            let err = discover_with_measurements(
                -1,
                &id,
                &mut || Some(SetupMeasurement::optical(10.0)),
                &mut || Ok(()),
            )
            .expect_err("after MS-XU fails, colliding vendor unit must report UnsafeTarget");
            assert!(
                matches!(
                    err,
                    DiscoveryError::UnsafeTarget(
                        crate::xu_safety::UnsafeXuTarget::SonixVendorXu { .. }
                    )
                ),
                "{err:?}"
            );
            assert!(
                !fake_camera::targets().iter().any(|&(u, _, _)| u == 6),
                "zero ioctls permitted to colliding unit 6"
            );
        }
    }

    #[test]
    fn realtek_mirametrix_payload_handles_binary_and_variable_levels() {
        // Binary on/off firmware (GET_DEF[1] == 0, GET_MAX[1] == 0) preserves level 0.
        assert_eq!(
            realtek_mirametrix_ir_led_payload(&[0x01, 0x00], &[0x03, 0x00]),
            Ok(vec![0x02, 0x00])
        );
        // Variable-intensity firmware whose default is 0 falls back to GET_MAX[1].
        assert_eq!(
            realtek_mirametrix_ir_led_payload(&[0x01, 0x00], &[0x03, 0x64]),
            Ok(vec![0x02, 0x64])
        );
        // Default level above max fails closed.
        assert!(realtek_mirametrix_ir_led_payload(&[0x01, 0x70], &[0x03, 0x64]).is_err());
    }

    #[test]
    fn uvc_mode_failed_teardown_get_cur_does_not_spend_restore_attempts() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-uvcmode-getcur-attempts-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);

        let lock = crate::stream_record::acquire(&asus).expect("lock is free");
        drop(
            crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
                .expect("save stream record")
                .mark_applied()
                .expect("mark applied"),
        );

        // 3 consecutive failed teardown GET_CUR calls on a claimed record must
        // NOT burn restore_attempts; the 4th claim + restore must succeed.
        for _ in 0..3 {
            let lock = crate::stream_record::acquire(&asus).expect("lock is free");
            let (displaced, claimed) = crate::stream_record::claim(lock, &asus, 14, 6, &[1, 3, 2])
                .expect("record must remain claimable across GET_CUR failures");
            assert_eq!(displaced, vec![1, 3, 1]);

            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![1, 3, 2],
                ..a_working_camera()
            });
            fake_camera::fail_reads(libc::ETIMEDOUT);

            let mut mode = UvcMode {
                handle: None,
                record: Some(claimed),
                _lock: None,
                unit: 14,
                selector: 6,
                restore: displaced,
                applied: vec![1, 3, 2],
                armed: true,
                active: true,
            };
            let result = mode.restore();
            assert!(
                matches!(result, Err(RestoreError::Camera(_))),
                "failed GET_CUR must surface camera error: {result:?}"
            );
            assert!(
                !fake_camera::log()
                    .iter()
                    .any(|r| matches!(r, fake_camera::Request::Set(_))),
                "failed GET_CUR must not issue SET_CUR"
            );
            let (count, records) = stream_store_state(&dir);
            assert_eq!(count, 1);
            assert_eq!(records[0].state, crate::stream_record::WriteState::Applied);
            assert_eq!(
                records[0].restore_attempts, 0,
                "failed teardown GET_CUR without any write must not spend restore_attempts"
            );
        }

        // 4th claim succeeds and restores cleanly.
        let lock = crate::stream_record::acquire(&asus).expect("lock is free");
        let (displaced, claimed) = crate::stream_record::claim(lock, &asus, 14, 6, &[1, 3, 2])
            .expect("4th session must still claim record after 3 failed reads");
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: Some(claimed),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: displaced,
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        mode.restore().expect("4th restore succeeds");
        assert_eq!(fake_camera::current(), vec![1, 3, 1]);
        let (count, _) = stream_store_state(&dir);
        assert_eq!(count, 0, "resolved record must be removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uvc_mode_rechecks_control_after_record_retire_before_writing() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-uvcmode-post-retire-recheck-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let asus = identity(0x3277, 0x0059);

        let lock = crate::stream_record::acquire(&asus).expect("lock is free");
        let record = crate::stream_record::save(lock, &asus, 14, 6, &[1, 3, 2], &[1, 3, 1])
            .expect("save stream record")
            .mark_applied()
            .expect("mark applied");

        // Preliminary GET_CUR sees `applied` ([1, 3, 2]), then another client
        // moves the control to [1, 3, 3] while `record.retire()` publishes.
        // The post-retire recheck must detect the change and leave it untouched.
        let _fake = fake_camera::install(fake_camera::Camera {
            current: vec![1, 3, 2],
            change_after_gets: Some((1, vec![1, 3, 3])),
            ..a_working_camera()
        });
        let mut mode = UvcMode {
            handle: None,
            record: Some(record),
            _lock: None,
            unit: 14,
            selector: 6,
            restore: vec![1, 3, 1],
            applied: vec![1, 3, 2],
            armed: true,
            active: true,
        };
        mode.restore()
            .expect("control changed during retire resolves without writing");
        assert!(
            !fake_camera::log()
                .iter()
                .any(|r| matches!(r, fake_camera::Request::Set(_))),
            "post-retire control change must not be overwritten by SET_CUR"
        );
        assert_eq!(fake_camera::current(), vec![1, 3, 3]);
        let (count, _) = stream_store_state(&dir);
        assert_eq!(count, 0, "retired record must be resolved and removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn override_memo_does_not_cache_transient_busy_outstanding_or_io_failures() {
        use std::os::fd::AsRawFd;

        let _lock = crate::testenv::env_lock();
        let _fixture = crate::hostfs::test::empty_fixture();
        let dir =
            std::env::temp_dir().join(format!("irlume-override-transient-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);

        let f = non_uvc_fd();
        let fd = f.as_raw_fd();
        let asus = identity(0x3277, 0x0059);
        let c = ctrl(14, 6, vec![1, 3, 2]);
        let key = override_key(fd, &asus, &c).unwrap();
        let _cleanup = OverrideMemoGuard::new(vec![key]);

        // 1. Transient AcquireError::Busy must NOT be cached as a permanent refusal.
        {
            let _fake = fake_camera::install(a_working_camera());
            let held_lock = crate::stream_record::acquire(&asus).expect("hold stream lock");
            let busy = apply_override(fd, &asus, &c);
            assert_eq!(busy.outcome, Applied::Nothing);
            assert!(
                !override_memo().lock().unwrap().contains_key(&key),
                "transient Busy must not be cached in override_memo"
            );
            drop(held_lock);
        }

        // 2. Transient SaveError::Outstanding must NOT be cached as a permanent refusal.
        {
            let _fake = fake_camera::install(a_working_camera());
            let lock = crate::stream_record::acquire(&asus).expect("acquire lock");
            let outstanding =
                crate::stream_record::save(lock, &asus, 14, 9, &[9, 9, 9], &[1, 1, 1])
                    .expect("save outstanding record")
                    .mark_applied()
                    .expect("mark applied");
            drop(outstanding);

            let blocked = apply_override(fd, &asus, &c);
            assert_eq!(blocked.outcome, Applied::Nothing);
            assert!(
                !override_memo().lock().unwrap().contains_key(&key),
                "transient SaveError::Outstanding must not be cached in override_memo"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 3. Transient hardware I/O error (OverrideRefusal::Unreadable) must NOT be cached.
        {
            let _fake = fake_camera::install(a_working_camera());
            fake_camera::fail_reads(libc::ETIMEDOUT);
            let unreadable = apply_override(fd, &asus, &c);
            assert_eq!(unreadable.outcome, Applied::Nothing);
            assert!(
                !override_memo().lock().unwrap().contains_key(&key),
                "transient Unreadable I/O error must not be cached in override_memo"
            );
        }

        // 4. A failed SET_CUR write (returning Applied::Nothing) must NOT be cached either.
        {
            let _fake = fake_camera::install(a_working_camera());
            let failed_write = apply_override(fd, &asus, &c);
            assert_eq!(failed_write.outcome, Applied::Nothing);
            assert!(
                !override_memo().lock().unwrap().contains_key(&key),
                "transient SET_CUR failure must not be cached in override_memo"
            );
        }

        // 5. Once the camera accepts/holds the payload, apply_override caches applied=true.
        {
            let _fake = fake_camera::install(fake_camera::Camera {
                current: vec![1, 3, 2],
                ..a_working_camera()
            });
            let ok = apply_override(fd, &asus, &c);
            assert_eq!(ok.outcome, Applied::AlreadyHeld);
            assert_eq!(
                override_memo().lock().unwrap().get(&key).map(|d| d.applied),
                Some(true)
            );
        }

        // 6. Permanent descriptor refusal (wrong length) IS cached as applied=false,
        // and WriteNotAccepted is permanent only when SET_SUPPORTED (D1) is clear.
        assert!(OverrideRefusal::WriteNotAccepted {
            unit: 14,
            selector: 6,
            info: 0x01,
        }
        .is_permanent());
        assert!(!OverrideRefusal::WriteNotAccepted {
            unit: 14,
            selector: 6,
            info: 0x07, // SET_SUPPORTED set, D2 disabled-by-auto-mode set
        }
        .is_permanent());
        assert!(!OverrideRefusal::WriteNotAccepted {
            unit: 14,
            selector: 6,
            info: 0x23, // SET_SUPPORTED set, D5 async update in flight
        }
        .is_permanent());
        {
            let wrong_len = ctrl(14, 6, vec![1, 3]);
            let other_id = identity(0x3277, 0x005a);
            let perm_key = override_key(fd, &other_id, &wrong_len).unwrap();
            let _perm_cleanup = OverrideMemoGuard::new(vec![perm_key]);
            let _fake = fake_camera::install(a_working_camera());
            let refused = apply_override(fd, &other_id, &wrong_len);
            assert_eq!(refused.outcome, Applied::Nothing);
            assert_eq!(
                override_memo()
                    .lock()
                    .unwrap()
                    .get(&perm_key)
                    .map(|d| d.applied),
                Some(false),
                "permanent WrongLength refusal must be cached as applied=false"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn override_memo_drops_lock_before_reapplying_cached_success() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;

        let _env = crate::testenv::env_lock();
        let f = non_uvc_fd();
        let fd = f.as_raw_fd();
        let mut id = identity(0x3277, 0x0059);
        id.pid = 0x005b;
        let c = ctrl(14, 6, vec![1, 3, 2]);
        let key = override_key(fd, &id, &c).unwrap();
        let _cleanup = OverrideMemoGuard::new(vec![key]);
        override_memo().lock().unwrap().insert(
            key,
            OverrideDecision {
                payload: c.payload.clone(),
                applied: true,
            },
        );

        let parked = std::thread::spawn(move || {
            let _fixture = crate::hostfs::test::empty_fixture();
            *test_park().armed.lock().unwrap() = Some(std::thread::current().id());
            apply_override(fd, &id, &c)
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !test_park().reached.load(SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "parked caller never entered check_and_apply_override_guarded"
            );
            std::thread::yield_now();
        }
        let free_during_ioctl = override_memo().try_lock().is_ok();

        test_park().release.store(true, SeqCst);
        let _ = parked.join();
        *test_park().armed.lock().unwrap() = None;
        test_park().reached.store(false, SeqCst);
        test_park().release.store(false, SeqCst);

        assert!(
            free_during_ioctl,
            "override_memo lock must be dropped before USB ioctls on Reuse::Answer(true)"
        );
    }

    #[test]
    fn discovery_returns_camera_busy_while_stream_lock_is_held_and_holds_it_in_discovered() {
        use std::sync::atomic::Ordering::SeqCst;

        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-discover-stream-lock-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let _fake = fake_camera::install(a_face_auth_camera());

        // Hold the stream capture lock as `UvcMode` does during capture/teardown.
        let held_stream = crate::stream_record::acquire(&id).expect("acquire stream lock");
        let writes_before = writes_attempted().load(SeqCst);
        let err = discover_with_measurements(
            -1,
            &id,
            &mut || Some(SetupMeasurement::optical(10.0)),
            &mut || Ok(()),
        )
        .expect_err("discovery must return CameraBusy while stream lock is held");
        assert!(
            matches!(err, DiscoveryError::CameraBusy),
            "expected CameraBusy, got {err:?}"
        );
        assert_eq!(
            writes_attempted().load(SeqCst),
            writes_before,
            "busy discovery must issue zero XU writes"
        );
        drop(held_stream);

        let d0 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        ]);
        let d1 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(true),
            Some(false),
            Some(true),
            Some(false),
            Some(true),
        ]);
        let mut measurements = [
            SetupMeasurement::with_d1_metadata(10.0, d0),
            SetupMeasurement::with_d1_metadata(90.0, d1),
            SetupMeasurement::with_d1_metadata(12.0, d0),
        ]
        .into_iter();

        let outcome =
            discover_with_measurements(-1, &id, &mut || measurements.next(), &mut || Ok(()))
                .expect("discovery must succeed once stream lock is released");
        let DiscoveryOutcome::Applied(discovered) = outcome else {
            panic!("expected DiscoveryOutcome::Applied, got {outcome:?}");
        };
        assert!(
            matches!(
                crate::stream_record::acquire(&id),
                Err(crate::stream_record::AcquireError::Busy)
            ),
            "Discovered must keep holding the stream lock until committed or dropped"
        );
        drop(discovered);
        assert!(
            crate::stream_record::acquire(&id).is_ok(),
            "dropping Discovered must release the stream lock"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xu_query_device_and_raw_api_reject_empty_and_oversized_lengths() {
        use std::sync::atomic::Ordering::SeqCst;

        let _g = env_guard();
        let _fake = fake_camera::install(a_working_camera());
        let before = writes_attempted().load(SeqCst);

        // Direct xu_query_device refuses 0 and > u16::MAX without truncating to u16.
        assert_eq!(
            xu_query_device(-1, 14, 6, UVC_GET_CUR, &mut []),
            Err(XuError::Unsupported)
        );
        let mut oversized = vec![0u8; usize::from(u16::MAX) + 1];
        assert_eq!(
            xu_query_device(-1, 14, 6, UVC_GET_CUR, &mut oversized),
            Err(XuError::Unsupported)
        );
        let mut wrapped_one = vec![0u8; usize::from(u16::MAX) + 2];
        assert_eq!(
            xu_query_device(-1, 14, 6, UVC_GET_CUR, &mut wrapped_one),
            Err(XuError::Unsupported)
        );

        // Public raw::get_cur and raw::get_def enforce 1..=MAX_XU_LEN (64).
        for bad_len in [
            0usize,
            MAX_XU_LEN + 1,
            usize::from(u16::MAX) + 1,
            usize::MAX,
        ] {
            assert!(
                raw::get_cur(-1, 14, 6, bad_len)
                    .expect_err("bad get_cur len must fail")
                    .contains("outside supported"),
                "len={bad_len}"
            );
            assert!(
                raw::get_def(-1, 14, 6, bad_len)
                    .expect_err("bad get_def len must fail")
                    .contains("outside supported"),
                "len={bad_len}"
            );
        }

        // Public raw::set_cur rejects empty and > 64-byte payloads inside an active lease.
        let op = crate::lease::CameraOperationSession::new(crate::lease::test_lease_for_endpoint(
            "/dev/video9",
        ));
        assert!(raw::set_cur(&op, -1, 14, 6, &[])
            .expect_err("empty raw::set_cur must fail")
            .contains("outside supported"));
        let too_long = vec![0u8; MAX_XU_LEN + 1];
        assert!(raw::set_cur(&op, -1, 14, 6, &too_long)
            .expect_err("oversized raw::set_cur must fail")
            .contains("outside supported"));
        assert!(
            fake_camera::log().is_empty(),
            "rejected XU length checks must return before reaching the device/ioctl layer"
        );
        assert_eq!(
            writes_attempted().load(SeqCst),
            before,
            "rejected raw::set_cur calls must issue zero XU writes"
        );
    }

    #[test]
    fn try_documented_control_verifies_readback_on_final_reapply_and_restores_on_mismatch() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-final-reapply-readback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::emitter_journal::create_safe_lock_dir(&dir);
        let _env = EnvGuard::set("IRLUME_STATE_DIR", &dir);
        let _lockdir = EnvGuard::set("IRLUME_EMITTER_LOCK_DIR", &dir);

        let id = identity(0x3277, 0x0059);
        let ms = id.microsoft_xu().expect("fixture has a Microsoft XU");
        let selector = crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION;
        assert!(ms.advertises(selector));

        // SET_CUR #1 applies wanted, SET_CUR #2 restores original, SET_CUR #3
        // (final re-apply) is silently ignored by firmware so GET_CUR reads
        // back original instead of wanted.
        let mut cam = a_face_auth_camera();
        cam.ignore_set_at = Some(3);
        let _fake = fake_camera::install(cam);

        let d0 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        ]);
        let d1 = D1MetadataEvidence::from_lit_flags(&[
            Some(false),
            Some(true),
            Some(false),
            Some(true),
            Some(false),
            Some(true),
        ]);
        let mut measurements = [
            SetupMeasurement::with_d1_metadata(10.0, d0),
            SetupMeasurement::with_d1_metadata(90.0, d1),
            SetupMeasurement::with_d1_metadata(12.0, d0),
        ]
        .into_iter();

        let attempt = try_documented_control(
            -1,
            &id,
            ms.unit_id,
            selector,
            DocumentedEmitterKind::MsFaceAuth,
            &mut || measurements.next(),
            &mut || Ok(()),
        )
        .expect("clamped final re-apply returns NotUsable, not TryFailure");

        match attempt {
            Attempt::NotUsable(reason) => {
                assert!(
                    reason.contains("final re-apply"),
                    "unexpected NotUsable reason: {reason}"
                );
            }
            other => {
                panic!("expected Attempt::NotUsable on final re-apply mismatch, got {other:?}")
            }
        }
        let store = dir.join("ir-emitter-journal");
        assert_eq!(
            std::fs::read_dir(&store).map(|d| d.count()).unwrap_or(0),
            0,
            "verified restore after final re-apply mismatch must clear the journal record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
