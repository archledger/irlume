// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Bounded pure-Rust Motion-JPEG (`V4L2_PIX_FMT_MJPEG`) decoding for RGB8 and
//! 8-bit luma IR frames (ADR-0045).
//!
//! Camera payloads arrive from USB devices into the privileged daemon, so every
//! frame passes through explicit byte, marker, dimension, colorspace, sampling,
//! and scan bounds before `zune-jpeg` decodes pixels in safe strict mode.
//! RGB decoding ([`crate::mjpg::mjpg_to_rgb`]) supports baseline/extended
//! sequential DCT (`SOF0`/`SOF1`) single-scan 3-component (`YCbCr`/`RGB`)
//! frames with power-of-two horizontal sampling factors (`1`, `2`, or `4`,
//! covering UVC 4:4:4, 4:2:2, 4:2:0, and 4:1:1). Luma decoding
//! ([`crate::mjpg::mjpg_to_luma`]) accepts single-scan `SOF0`/`SOF1`
//! 1-component `1x1` grayscale (`Luma`) frames and 3-component `YCbCr` frames
//! using verified sampling ratios (`1x1`, `2x1`, `2x2`, or `4x1`), explicitly
//! rejecting `1x2` vertical subsampling, non-1x1 monochrome sampling, and
//! 3-component `RGB` inputs. Unsupported sampling ratios are reported
//! explicitly as [`crate::mjpg::MjpgDecodeError::UnsupportedSampling`]. UVC
//! webcams that omit the standard ITU-T T.81 Annex K Huffman tables (`DHT`)
//! receive them automatically before `SOS`.

use std::borrow::Cow;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

/// Minimum plausible MJPEG frame size: `SOI` (2 bytes) plus at least one marker
/// (2 bytes). Rejects empty or trivial V4L2 payloads at the dequeue boundary.
pub const MIN_MJPG_FRAME_BYTES: usize = 4;

/// Hard upper bound on one dequeued MJPEG payload (16 MiB). Covers up to 4K
/// high-quality webcam MJPEG frames while capping untrusted input allocation.
pub const MAX_MJPG_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted width for a negotiated MJPEG frame (DCI 4K).
pub const MAX_MJPG_WIDTH: u32 = 4096;

/// Maximum accepted height for a negotiated MJPEG frame.
pub const MAX_MJPG_HEIGHT: u32 = 4096;

/// Maximum accepted decoded pixel count for an MJPEG frame (4096 x 2160,
/// about 25.3 MiB of interleaved RGB8 output or 8.4 MiB of 8-bit luma).
pub const MAX_MJPG_PIXELS: u64 = 4096 * 2160;

/// Standard ISO/IEC 10918-1 (ITU-T T.81) Annex K Huffman tables (Tables K.3,
/// K.4, K.5, and K.6) packed into a single `DHT` marker segment (`0xFF 0xC4`,
/// `Lh = 0x01A2 = 418`, 420 bytes total).
///
/// The UVC 1.5 Motion-JPEG payload specification allows cameras to omit `DHT`
/// from each frame and rely on Annex K defaults. Some webcams also omit an
/// `APP0 AVI1\0` marker, so splicing this segment before `SOS` guarantees
/// decoding regardless of `APP0` conventions.
#[rustfmt::skip]
const ANNEX_K_DHT_SEGMENT: [u8; 420] = [
    // DHT marker + segment length (418 bytes including the two length bytes).
    0xFF, 0xC4, 0x01, 0xA2,
    // Table K.3: DC luminance (Tc = 0, Th = 0), 16 bit counts + 12 symbols.
    0x00,
    0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    // Table K.4: DC chrominance (Tc = 0, Th = 1), 16 bit counts + 12 symbols.
    0x01,
    0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    // Table K.5: AC luminance (Tc = 1, Th = 0), 16 bit counts + 162 symbols.
    0x10,
    0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04, 0x03,
    0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D,
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
    0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16,
    0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
    0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
    0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
    0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
    0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
    0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
    // Table K.6: AC chrominance (Tc = 1, Th = 1), 16 bit counts + 162 symbols.
    0x11,
    0x00, 0x02, 0x01, 0x02, 0x04, 0x04, 0x03, 0x04,
    0x07, 0x05, 0x04, 0x04, 0x00, 0x01, 0x02, 0x77,
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21,
    0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91,
    0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
    0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34,
    0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
    0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
    0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4,
    0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
    0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2,
    0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
    0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9,
    0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
];

/// Why a raw V4L2 Motion-JPEG payload was refused instead of producing decoded
/// pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MjpgDecodeError {
    /// Expected geometry is zero or exceeds the bounded MJPEG ceiling.
    InvalidGeometry { width: u32, height: u32 },
    /// Payload is shorter than the minimum MJPEG framing floor.
    PayloadTooShort { len: usize, minimum: usize },
    /// Payload exceeds the 16 MiB MJPEG input bound.
    PayloadTooLarge { len: usize, maximum: usize },
    /// Payload does not begin with a JPEG `SOI` marker (`0xFF 0xD8`).
    MissingSoi,
    /// Payload uses a JPEG coding scheme outside Baseline/Extended Sequential
    /// DCT (`SOF0`/`SOF1`), such as Progressive DCT (`SOF2`).
    UnsupportedSof(u8),
    /// Payload uses a legal JPEG component sampling factor outside bounded
    /// decoder support (such as non-power-of-two horizontal sampling, non-1x1
    /// grayscale sampling, or `1x2` vertical subsampling under luma output).
    UnsupportedSampling { horizontal: u8, vertical: u8 },
    /// Marker framing before `SOS` is truncated, malformed, or violates single-
    /// scan MJPEG invariants.
    MalformedHeader(&'static str),
    /// Frame ended without a `SOS` (`0xFF 0xDA`) scan header.
    MissingSos,
    /// Decoded headers report a component count or input colorspace outside the
    /// requested decoder mode (`YCbCr`/`RGB` for RGB8; 1-component `Luma` or
    /// 3-component `YCbCr` for 8-bit luma).
    UnsupportedColorSpace {
        components: u8,
        colorspace: Option<&'static str>,
    },
    /// Frame dimensions in `SOF` disagree with the V4L2 negotiated geometry.
    DimensionMismatch {
        expected: (u32, u32),
        actual: (u16, u16),
    },
    /// Underlying strict JPEG decoder rejected the bitstream.
    DecodeFailed(String),
    /// Decoded output size did not equal the expected byte count for the
    /// negotiated geometry and output format.
    OutputLengthMismatch { expected: usize, actual: usize },
}

impl std::fmt::Display for MjpgDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidGeometry { width, height } => write!(
                f,
                "invalid MJPEG geometry {width}x{height} (bounds {MAX_MJPG_WIDTH}x{MAX_MJPG_HEIGHT}, max {MAX_MJPG_PIXELS} pixels)"
            ),
            Self::PayloadTooShort { len, minimum } => {
                write!(f, "MJPEG payload too short ({len} bytes < {minimum})")
            }
            Self::PayloadTooLarge { len, maximum } => {
                write!(f, "MJPEG payload exceeds bound ({len} bytes > {maximum})")
            }
            Self::MissingSoi => f.write_str("MJPEG payload missing SOI marker"),
            Self::UnsupportedSof(marker) => write!(
                f,
                "MJPEG payload uses unsupported SOF marker 0xFF{marker:02X} (only baseline/extended sequential DCT allowed)"
            ),
            Self::UnsupportedSampling {
                horizontal,
                vertical,
            } => write!(
                f,
                "unsupported MJPEG sampling factor {horizontal}x{vertical} (outside supported decoder sampling ratios)"
            ),
            Self::MalformedHeader(reason) => write!(f, "malformed MJPEG header: {reason}"),
            Self::MissingSos => f.write_str("MJPEG payload missing SOS marker"),
            Self::UnsupportedColorSpace {
                components,
                colorspace,
            } => write!(
                f,
                "unsupported MJPEG color format (components={components}, colorspace={})",
                colorspace.unwrap_or("unknown")
            ),
            Self::DimensionMismatch { expected, actual } => write!(
                f,
                "MJPEG dimensions {}x{} disagree with negotiated {}x{}",
                actual.0, actual.1, expected.0, expected.1
            ),
            Self::DecodeFailed(msg) => write!(f, "MJPEG bitstream decode failed: {msg}"),
            Self::OutputLengthMismatch { expected, actual } => write!(
                f,
                "MJPEG output size mismatch (expected {expected} bytes, got {actual})"
            ),
        }
    }
}

impl std::error::Error for MjpgDecodeError {}

/// Check whether negotiated `(width, height)` falls inside the bounded RGB
/// MJPEG geometry envelope.
#[must_use]
pub const fn geometry_is_bounded(width: u32, height: u32) -> bool {
    if width == 0 || height == 0 || width > MAX_MJPG_WIDTH || height > MAX_MJPG_HEIGHT {
        return false;
    }
    (width as u64) * (height as u64) <= MAX_MJPG_PIXELS
}

fn colorspace_name(cs: ColorSpace) -> &'static str {
    match cs {
        ColorSpace::RGB => "RGB",
        ColorSpace::RGBA => "RGBA",
        ColorSpace::YCbCr => "YCbCr",
        ColorSpace::Luma => "Luma",
        ColorSpace::LumaA => "LumaA",
        ColorSpace::YCCK => "YCCK",
        ColorSpace::CMYK => "CMYK",
        ColorSpace::BGR => "BGR",
        ColorSpace::BGRA => "BGRA",
        ColorSpace::ARGB => "ARGB",
        ColorSpace::HSL => "HSL",
        ColorSpace::HSV => "HSV",
        _ => "Other",
    }
}

/// Component and sampling policy shared by [`mjpg_to_rgb`] and
/// [`mjpg_to_luma`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MjpgComponentMode {
    /// Strict 3-component (`YCbCr`/`RGB`) decoding into interleaved RGB8.
    Rgb3,
    /// 1-component `1x1` grayscale (`Luma`) or 3-component `YCbCr` decoding
    /// into 8-bit luma (`ColorSpace::Luma`).
    Luma1Or3,
}

/// Validate JPEG marker framing up to `SOS`, reject non-baseline schemes and
/// unsupported component layouts for `mode`, validate `DRI` / `RST0..=RST7`
/// cadence and interval count, strip trailing USB bytes past `EOI`, and splice
/// ISO/IEC 10918-1 Annex K `DHT` tables immediately before `SOS` when the
/// camera omitted `DHT`.
fn prepare_mjpg_frame(
    mjpg: &[u8],
    mode: MjpgComponentMode,
) -> Result<Cow<'_, [u8]>, MjpgDecodeError> {
    if mjpg.len() < MIN_MJPG_FRAME_BYTES {
        return Err(MjpgDecodeError::PayloadTooShort {
            len: mjpg.len(),
            minimum: MIN_MJPG_FRAME_BYTES,
        });
    }
    if mjpg.len() > MAX_MJPG_FRAME_BYTES {
        return Err(MjpgDecodeError::PayloadTooLarge {
            len: mjpg.len(),
            maximum: MAX_MJPG_FRAME_BYTES,
        });
    }
    if mjpg[0] != 0xFF || mjpg[1] != 0xD8 {
        return Err(MjpgDecodeError::MissingSoi);
    }

    let mut pos = 2usize;
    let mut sof_info: Option<(usize, u8)> = None;
    let mut seen_dht = false;
    let mut restart_interval: u16 = 0;

    while pos < mjpg.len() {
        if mjpg[pos] != 0xFF {
            return Err(MjpgDecodeError::MalformedHeader(
                "expected marker prefix 0xFF before SOS",
            ));
        }
        let marker_start = pos;
        while pos < mjpg.len() && mjpg[pos] == 0xFF {
            pos += 1;
        }
        if pos >= mjpg.len() {
            return Err(MjpgDecodeError::MalformedHeader(
                "truncated marker code before SOS",
            ));
        }
        let marker = mjpg[pos];
        pos += 1;

        match marker {
            // Stuffed byte 0x00 cannot appear outside entropy-coded scan data.
            0x00 => {
                return Err(MjpgDecodeError::MalformedHeader(
                    "unexpected byte-stuffed 0xFF00 before SOS",
                ));
            }
            // Standalone markers with no length field.
            0x01 | 0xD0..=0xD7 => continue,
            // Nested SOI or premature EOI before SOS.
            0xD8 => {
                return Err(MjpgDecodeError::MalformedHeader("duplicate SOI before SOS"));
            }
            0xD9 => {
                return Err(MjpgDecodeError::MalformedHeader("premature EOI before SOS"));
            }
            // Unsupported coding schemes (Progressive SOF2, Lossless, Arithmetic,
            // Differential, DAC, DNL). UVC MJPEG streams are baseline DCT.
            0xC2 | 0xC3 | 0xC5..=0xC7 | 0xC9..=0xCF | 0xDC => {
                return Err(MjpgDecodeError::UnsupportedSof(marker));
            }
            // Baseline (SOF0) and Extended Sequential (SOF1) DCT.
            0xC0 | 0xC1 => {
                if sof_info.is_some() {
                    return Err(MjpgDecodeError::MalformedHeader("duplicate SOF before SOS"));
                }
            }
            // Define Huffman Table(s).
            0xC4 => {
                seen_dht = true;
            }
            // Start of Scan: verify framing and single-scan component layout.
            0xDA => {
                let Some((mcus, sof_components)) = sof_info else {
                    return Err(MjpgDecodeError::MalformedHeader("SOS before SOF"));
                };
                if pos + 2 > mjpg.len() {
                    return Err(MjpgDecodeError::MalformedHeader("truncated SOS length"));
                }
                let seg_len = usize::from(u16::from_be_bytes([mjpg[pos], mjpg[pos + 1]]));
                if seg_len < 6 || pos + seg_len > mjpg.len() {
                    return Err(MjpgDecodeError::MalformedHeader("invalid SOS length"));
                }
                // Single-scan MJPEG carries every SOF component in the sole
                // scan (Ls == 6 + 2 * Ns: 8 bytes when Ns == 1, 12 bytes when
                // Ns == 3). Rejecting multi-scan baseline streams also prevents
                // full-image MCU buffering in the decoder.
                let ns = mjpg[pos + 2];
                if ns != sof_components || seg_len != 6 + 2 * usize::from(ns) {
                    let reason = if sof_components == 1 {
                        "SOS must carry the 1 grayscale component"
                    } else {
                        "SOS must carry all 3 interleaved components"
                    };
                    return Err(MjpgDecodeError::MalformedHeader(reason));
                }
                // ITU-T T.81 Table B.3 mandates Ss = 0, Se = 63, Ah = Al = 0
                // for sequential DCT (SOF0/SOF1). Validate the full tuple
                // explicitly because zune-jpeg checks only individual ranges.
                let ss = mjpg[pos + seg_len - 3];
                let se = mjpg[pos + seg_len - 2];
                let ah_al = mjpg[pos + seg_len - 1];
                if ss != 0 || se != 63 || ah_al != 0 {
                    return Err(MjpgDecodeError::MalformedHeader(
                        "SOS sequential scan parameters must be Ss=0, Se=63, Ah=Al=0",
                    ));
                }
                let scan_start = pos + seg_len;
                let bounds = locate_scan_end(mjpg, scan_start, restart_interval, mcus)?;
                if bounds.data_end == scan_start {
                    return Err(MjpgDecodeError::MalformedHeader("empty entropy scan"));
                }
                // Keep EOI (0xFF 0xD9) while stripping any trailing USB payload
                // padding/tail bytes past EOI. zune-jpeg >= 0.5.17 requires EOI
                // to terminate DRI/RST frames cleanly while still failing closed
                // on truncated/premature-EOI bitstreams under strict_mode(true).
                // When a UVC camera omits EOI at EOF, append EOI so complete
                // frames decode cleanly without relaxing strict truncation checks.
                if seen_dht {
                    if let Some(eoi_end) = bounds.eoi_end {
                        return Ok(Cow::Borrowed(&mjpg[..eoi_end]));
                    }
                    let mut out = Vec::with_capacity(bounds.data_end + 2);
                    out.extend_from_slice(&mjpg[..bounds.data_end]);
                    out.extend_from_slice(&[0xFF, 0xD9]);
                    return Ok(Cow::Owned(out));
                }
                let tail_end = bounds.eoi_end.unwrap_or(bounds.data_end);
                let extra_eoi = if bounds.eoi_end.is_some() { 0 } else { 2 };
                let mut out = Vec::with_capacity(tail_end + ANNEX_K_DHT_SEGMENT.len() + extra_eoi);
                out.extend_from_slice(&mjpg[..marker_start]);
                out.extend_from_slice(&ANNEX_K_DHT_SEGMENT);
                out.extend_from_slice(&mjpg[marker_start..tail_end]);
                if extra_eoi > 0 {
                    out.extend_from_slice(&[0xFF, 0xD9]);
                }
                return Ok(Cow::Owned(out));
            }
            // DQT, DRI, COM, APPn, and other length-prefixed segments.
            _ => {}
        }

        if pos + 2 > mjpg.len() {
            return Err(MjpgDecodeError::MalformedHeader("truncated segment length"));
        }
        let seg_len = usize::from(u16::from_be_bytes([mjpg[pos], mjpg[pos + 1]]));
        if seg_len < 2 || pos + seg_len > mjpg.len() {
            return Err(MjpgDecodeError::MalformedHeader(
                "segment length out of bounds",
            ));
        }
        if matches!(marker, 0xC0 | 0xC1) {
            sof_info = Some(parse_sof_mcus(&mjpg[pos + 2..pos + seg_len], mode)?);
        } else if marker == 0xDD {
            if seg_len != 4 {
                return Err(MjpgDecodeError::MalformedHeader("invalid DRI length"));
            }
            restart_interval = u16::from_be_bytes([mjpg[pos + 2], mjpg[pos + 3]]);
        }
        // Guard against truncated APP0 segments where seg_len is 3..=6.
        // Standard JFIF and AVI1 APP0 segments are 16 bytes.
        if marker == 0xE0 && (3..=6).contains(&seg_len) {
            return Err(MjpgDecodeError::MalformedHeader("truncated APP0 segment"));
        }
        pos += seg_len;
    }

    Err(MjpgDecodeError::MissingSos)
}

/// Parse `SOF0`/`SOF1` body (after the 2-byte length) to compute the exact
/// MCU count and component count for `mode`.
fn parse_sof_mcus(body: &[u8], mode: MjpgComponentMode) -> Result<(usize, u8), MjpgDecodeError> {
    if body.len() < 6 {
        return Err(MjpgDecodeError::MalformedHeader("truncated SOF segment"));
    }
    let height = usize::from(u16::from_be_bytes([body[1], body[2]]));
    let width = usize::from(u16::from_be_bytes([body[3], body[4]]));
    let components = body[5];
    if width == 0 || height == 0 {
        return Err(MjpgDecodeError::MalformedHeader("zero SOF dimension"));
    }
    if body.len() != 6 + 3 * usize::from(components) {
        return Err(MjpgDecodeError::MalformedHeader("invalid SOF length"));
    }
    let allowed_components = match mode {
        MjpgComponentMode::Rgb3 => components == 3,
        MjpgComponentMode::Luma1Or3 => matches!(components, 1 | 3),
    };
    if !allowed_components {
        return Err(MjpgDecodeError::UnsupportedColorSpace {
            components,
            colorspace: None,
        });
    }
    let mut max_h = 0usize;
    let mut max_v = 0usize;
    let mut first_sampling: Option<(usize, usize)> = None;
    for (idx, comp) in body[6..].chunks_exact(3).enumerate() {
        let h_u8 = comp[1] >> 4;
        let v_u8 = comp[1] & 0x0F;
        let h_samp = usize::from(h_u8);
        let v_samp = usize::from(v_u8);
        if !(1..=4).contains(&h_samp) || !(1..=4).contains(&v_samp) {
            return Err(MjpgDecodeError::MalformedHeader(
                "invalid SOF sampling factor",
            ));
        }
        if mode == MjpgComponentMode::Luma1Or3 && components == 1 {
            // zune-jpeg 0.5.17 resets 1-component grayscale streams to 1x1 MCUs
            // in reset_params(); rejecting H>1 or V>1 prevents our DRI restart
            // count from disagreeing with the decoder.
            if h_samp != 1 || v_samp != 1 {
                return Err(MjpgDecodeError::UnsupportedSampling {
                    horizontal: h_u8,
                    vertical: v_u8,
                });
            }
        } else if mode == MjpgComponentMode::Luma1Or3
            && components == 3
            && idx > 0
            && (h_samp != 1 || v_samp != 1)
        {
            // Restrict 3-component YCbCr luma decoding to standard 1x1 chroma
            // sampling (h1=v1=h2=v2=1) so asymmetric or oversampled chroma
            // layouts cannot enter zune-jpeg's unverified Luma paths.
            return Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: h_u8,
                vertical: v_u8,
            });
        } else if !h_samp.is_power_of_two() {
            // Horizontal sampling factor 3 is valid ITU-T T.81 JPEG but outside
            // zune-jpeg's power-of-two upsampler support (ADR-0045 Phase 1).
            // Report it distinctly as unsupported sampling rather than malformed.
            return Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: h_u8,
                vertical: v_u8,
            });
        }
        if first_sampling.is_none() {
            first_sampling = Some((h_samp, v_samp));
        }
        max_h = max_h.max(h_samp);
        max_v = max_v.max(v_samp);
    }
    if mode == MjpgComponentMode::Luma1Or3 && components == 3 {
        // Allow only verified 3-component YCbCr sampling ratios for luma output:
        // 4:4:4 (1x1), 4:2:2 (2x1), 4:2:0 (2x2), and 4:1:1 (4x1). Rejects 1x2
        // (SampleRatios::V), where zune-jpeg 0.5.17 miscomputes mcu_height under
        // ColorSpace::Luma output, and rejects any frame whose Y component is
        // subsampled relative to the MCU (since Luma output skips upsampling).
        if !matches!((max_h, max_v), (1, 1) | (2, 1) | (2, 2) | (4, 1)) {
            return Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: u8::try_from(max_h).unwrap_or(0),
                vertical: u8::try_from(max_v).unwrap_or(0),
            });
        }
        if let Some((y_h, y_v)) = first_sampling {
            if y_h != max_h || y_v != max_v {
                return Err(MjpgDecodeError::UnsupportedSampling {
                    horizontal: u8::try_from(y_h).unwrap_or(0),
                    vertical: u8::try_from(y_v).unwrap_or(0),
                });
            }
        }
    }
    let mcu_cols = width.div_ceil(max_h * 8);
    let mcu_rows = height.div_ceil(max_v * 8);
    let total_mcus = mcu_cols
        .checked_mul(mcu_rows)
        .filter(|&mcus| mcus > 0)
        .ok_or(MjpgDecodeError::MalformedHeader("MCU count overflow"))?;
    Ok((total_mcus, components))
}

struct ScanBounds {
    /// Byte offset where entropy-coded data ends (immediately before `EOI` or
    /// trailing `0xFF` fill bytes at EOF).
    data_end: usize,
    /// Byte offset immediately after `EOI` (`0xFF 0xD9`) when present.
    eoi_end: Option<usize>,
}

/// Scan the entropy-coded body of a single baseline scan starting at
/// `scan_start`, validate `RST0..=RST7` ordering and count against `DRI`, and
/// return the scan end and `EOI` offsets. Rejects unexpected markers inside the
/// scan (only `0xFF00` byte-stuffing, `0xFF` fill bytes, spec-ordered
/// `RST0..=RST7` when `DRI > 0`, and `EOI` are legal).
fn locate_scan_end(
    mjpg: &[u8],
    scan_start: usize,
    restart_interval: u16,
    total_mcus: usize,
) -> Result<ScanBounds, MjpgDecodeError> {
    let expected_rst = if restart_interval > 0 {
        (total_mcus.saturating_sub(1)) / usize::from(restart_interval)
    } else {
        0
    };
    let mut rst_count = 0usize;
    let mut i = scan_start;
    while i < mjpg.len() {
        if mjpg[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker_pos = i;
        while i < mjpg.len() && mjpg[i] == 0xFF {
            i += 1;
        }
        if i >= mjpg.len() {
            // Trailing 0xFF fill byte at EOF with omitted EOI; trim the fill.
            if rst_count != expected_rst {
                return Err(MjpgDecodeError::MalformedHeader(
                    "incomplete restart intervals before end of scan",
                ));
            }
            return Ok(ScanBounds {
                data_end: marker_pos,
                eoi_end: None,
            });
        }
        match mjpg[i] {
            // Byte-stuffed literal 0xFF.
            0x00 => {
                i += 1;
            }
            // Restart marker RST0..=RST7: legal only when DRI > 0 and strictly
            // ordered modulo 8.
            m @ 0xD0..=0xD7 => {
                if restart_interval == 0 {
                    return Err(MjpgDecodeError::MalformedHeader(
                        "unexpected RST marker without DRI",
                    ));
                }
                let expected_marker = 0xD0 + u8::try_from(rst_count % 8).unwrap_or(0);
                if m != expected_marker || rst_count >= expected_rst {
                    return Err(MjpgDecodeError::MalformedHeader(
                        "out-of-sequence or unexpected RST marker",
                    ));
                }
                rst_count += 1;
                i += 1;
            }
            // End of Image: require all expected DRI intervals before EOI and
            // record the exact offset right after EOI (stripping trailing USB
            // payload padding/tail bytes).
            0xD9 => {
                if rst_count != expected_rst {
                    return Err(MjpgDecodeError::MalformedHeader(
                        "incomplete restart intervals before EOI",
                    ));
                }
                return Ok(ScanBounds {
                    data_end: marker_pos,
                    eoi_end: Some(i + 1),
                });
            }
            _ => {
                return Err(MjpgDecodeError::MalformedHeader(
                    "unexpected marker inside entropy scan",
                ));
            }
        }
    }
    if rst_count != expected_rst {
        return Err(MjpgDecodeError::MalformedHeader(
            "incomplete restart intervals before end of scan",
        ));
    }
    Ok(ScanBounds {
        data_end: mjpg.len(),
        eoi_end: None,
    })
}

fn decode_mjpg(
    mjpg: &[u8],
    expected_width: u32,
    expected_height: u32,
    mode: MjpgComponentMode,
) -> Result<Vec<u8>, MjpgDecodeError> {
    if !geometry_is_bounded(expected_width, expected_height) {
        return Err(MjpgDecodeError::InvalidGeometry {
            width: expected_width,
            height: expected_height,
        });
    }
    let prepared = prepare_mjpg_frame(mjpg, mode)?;

    let width_usize =
        usize::try_from(expected_width).map_err(|_| MjpgDecodeError::InvalidGeometry {
            width: expected_width,
            height: expected_height,
        })?;
    let height_usize =
        usize::try_from(expected_height).map_err(|_| MjpgDecodeError::InvalidGeometry {
            width: expected_width,
            height: expected_height,
        })?;
    let (channels, out_colorspace) = match mode {
        MjpgComponentMode::Rgb3 => (3usize, ColorSpace::RGB),
        MjpgComponentMode::Luma1Or3 => (1usize, ColorSpace::Luma),
    };
    let expected_len = width_usize
        .checked_mul(height_usize)
        .and_then(|pixels| pixels.checked_mul(channels))
        .ok_or(MjpgDecodeError::InvalidGeometry {
            width: expected_width,
            height: expected_height,
        })?;

    let options = DecoderOptions::new_safe()
        .set_use_unsafe(false)
        .set_strict_mode(true)
        .set_max_width(width_usize)
        .set_max_height(height_usize)
        .jpeg_set_max_scans(1)
        .jpeg_set_out_colorspace(out_colorspace);

    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(prepared.as_ref()), options);
    decoder
        .decode_headers()
        .map_err(|err| MjpgDecodeError::DecodeFailed(err.to_string()))?;

    let info = decoder
        .info()
        .ok_or(MjpgDecodeError::MalformedHeader("decoder returned no info"))?;
    if u32::from(info.width) != expected_width || u32::from(info.height) != expected_height {
        return Err(MjpgDecodeError::DimensionMismatch {
            expected: (expected_width, expected_height),
            actual: (info.width, info.height),
        });
    }
    let input_cs = decoder.input_colorspace();
    let supported_input = match mode {
        MjpgComponentMode::Rgb3 => {
            info.components == 3 && matches!(input_cs, Some(ColorSpace::YCbCr | ColorSpace::RGB))
        }
        MjpgComponentMode::Luma1Or3 => matches!(
            (info.components, input_cs),
            (1, Some(ColorSpace::Luma)) | (3, Some(ColorSpace::YCbCr))
        ),
    };
    if !supported_input {
        return Err(MjpgDecodeError::UnsupportedColorSpace {
            components: info.components,
            colorspace: input_cs.map(colorspace_name),
        });
    }
    let output_len = decoder
        .output_buffer_size()
        .ok_or(MjpgDecodeError::MalformedHeader(
            "decoder returned no output buffer size",
        ))?;
    if output_len != expected_len {
        return Err(MjpgDecodeError::OutputLengthMismatch {
            expected: expected_len,
            actual: output_len,
        });
    }

    let mut out = vec![0u8; expected_len];
    decoder
        .decode_into(&mut out)
        .map_err(|err| MjpgDecodeError::DecodeFailed(err.to_string()))?;
    Ok(out)
}

/// Decode one V4L2 Motion-JPEG (`MJPG`) payload into tightly packed interleaved
/// RGB8 bytes (`expected_width * expected_height * 3`).
///
/// Enforces ADR-0045 bounds: pure-Rust safe decoding (`set_use_unsafe(false)`),
/// strict truncated-frame rejection (`set_strict_mode(true)`), single-scan
/// baseline DCT (`SOF0`/`SOF1`), automatic Annex K `DHT` injection for DHT-less
/// UVC cameras, 3-component `YCbCr`/`RGB` validation, and exact dimension
/// matching against the negotiated V4L2 geometry.
///
/// # Errors
///
/// Returns [`MjpgDecodeError`] if the negotiated geometry exceeds bounds, the
/// payload is truncated, oversized, malformed, progressive, non-3-component,
/// disagrees with `(expected_width, expected_height)`, or fails strict JPEG
/// decoding. Never returns silently zero-filled or grey-filled partial frames.
pub fn mjpg_to_rgb(
    mjpg: &[u8],
    expected_width: u32,
    expected_height: u32,
) -> Result<Vec<u8>, MjpgDecodeError> {
    decode_mjpg(
        mjpg,
        expected_width,
        expected_height,
        MjpgComponentMode::Rgb3,
    )
}

/// Decode one V4L2 Motion-JPEG (`MJPG`) IR payload into tightly packed 8-bit
/// luma bytes (`expected_width * expected_height`).
///
/// Enforces ADR-0045 bounds: pure-Rust safe decoding (`set_use_unsafe(false)`),
/// strict truncated-frame rejection (`set_strict_mode(true)`), single-scan
/// baseline DCT (`SOF0`/`SOF1`), automatic Annex K `DHT` injection for DHT-less
/// UVC cameras, 1-component `1x1` grayscale (`ColorSpace::Luma`) or 3-component
/// `YCbCr` (`4:4:4`, `4:2:2`, `4:2:0`, `4:1:1`) validation, and exact dimension
/// matching against the negotiated V4L2 geometry. Explicitly rejects `1x2`
/// vertical subsampling, non-1x1 monochrome sampling, and 3-component `RGB`.
///
/// # Errors
///
/// Returns [`MjpgDecodeError`] if the negotiated geometry exceeds bounds, the
/// payload is truncated, oversized, malformed, progressive, uses an unsupported
/// sampling ratio or colorspace, disagrees with `(expected_width,
/// expected_height)`, or fails strict JPEG decoding. Never returns silently
/// zero-filled or grey-filled partial frames.
pub fn mjpg_to_luma(
    mjpg: &[u8],
    expected_width: u32,
    expected_height: u32,
) -> Result<Vec<u8>, MjpgDecodeError> {
    decode_mjpg(
        mjpg,
        expected_width,
        expected_height,
        MjpgComponentMode::Luma1Or3,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    struct BitWriter<'a> {
        out: &'a mut Vec<u8>,
        buf: u32,
        len: u8,
    }

    impl<'a> BitWriter<'a> {
        fn new(out: &'a mut Vec<u8>) -> Self {
            Self {
                out,
                buf: 0,
                len: 0,
            }
        }

        fn push(&mut self, val: u32, n: u8) {
            self.buf = (self.buf << n) | (val & ((1u32 << n) - 1));
            self.len += n;
            while self.len >= 8 {
                self.len -= 8;
                let byte = ((self.buf >> self.len) & 0xFF) as u8;
                self.out.push(byte);
                if byte == 0xFF {
                    self.out.push(0x00); // JPEG byte stuffing
                }
            }
        }

        fn flush_ones(mut self) {
            if self.len > 0 {
                let pad = 8 - self.len;
                self.push((1u32 << pad) - 1, pad);
            }
        }
    }

    /// Build a minimal valid baseline 8x8 (single 4:4:4 MCU) YCbCr JPEG with
    /// uniform DC values `(y_dc, cb_dc, cr_dc)` encoded using Annex K Huffman
    /// tables. Setting `include_dht = false` yields a UVC-style DHT-less frame;
    /// `include_avi1 = true` adds an `APP0 AVI1\0` marker; `include_eoi = false`
    /// omits the trailing `0xFF 0xD9`.
    pub(crate) fn build_uniform_8x8_jpeg(
        width: u16,
        height: u16,
        include_dht: bool,
        include_avi1: bool,
        include_eoi: bool,
        sof_marker: u8,
        components: u8,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        // SOI
        out.extend_from_slice(&[0xFF, 0xD8]);
        if include_avi1 {
            // Standard 16-byte APP0 AVI1 segment.
            out.extend_from_slice(&[
                0xFF, 0xE0, 0x00, 0x10, b'A', b'V', b'I', b'1', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ]);
        }
        // DQT: table 0 with all 1s (8-bit precision), 67 bytes.
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        out.extend_from_slice(&[1u8; 64]);

        // SOF (default 0xC0 baseline DCT), 8-bit sample precision, 1x1 sampling.
        let sof_len = 8u16 + 3 * u16::from(components);
        out.extend_from_slice(&[0xFF, sof_marker]);
        out.extend_from_slice(&sof_len.to_be_bytes());
        out.push(8);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.push(components);
        for c in 1..=components {
            out.extend_from_slice(&[c, 0x11, 0x00]);
        }

        if include_dht {
            out.extend_from_slice(&ANNEX_K_DHT_SEGMENT);
        }

        // SOS
        let sos_len = 6u16 + 2 * u16::from(components);
        out.extend_from_slice(&[0xFF, 0xDA]);
        out.extend_from_slice(&sos_len.to_be_bytes());
        out.push(components);
        for c in 1..=components {
            let td_ta = if c == 1 { 0x00 } else { 0x11 };
            out.extend_from_slice(&[c, td_ta]);
        }
        // Ss = 0, Se = 63, Ah/Al = 0
        out.extend_from_slice(&[0x00, 0x3F, 0x00]);

        // Entropy data for 1 MCU (8x8 at 1x1 sampling) per MCU block:
        // Under Annex K tables:
        //   DC Luma (K.3) symbol 0 (diff 0) = `00` (2 bits)
        //   AC Luma (K.5) EOB (0x00)        = `1010` (4 bits)
        //   DC Chroma (K.4) symbol 0        = `00` (2 bits)
        //   AC Chroma (K.6) EOB (0x00)      = `00` (2 bits)
        // So 1 Y block (6 bits: `00_1010`) + 2 chroma blocks (4 bits each: `00_00`, `00_00`)
        // = 14 bits per 8x8 MCU (`0010_1000_0000_00`), padded with 1s to byte boundary.
        let mcus_x = usize::from(width).div_ceil(8);
        let mcus_y = usize::from(height).div_ceil(8);
        let mcu_count = mcus_x * mcus_y;
        let mut bits = BitWriter::new(&mut out);
        for _ in 0..mcu_count {
            // Component 1 (Y): DC=0 (`00`), AC EOB (`1010`).
            bits.push(0b00, 2);
            bits.push(0b1010, 4);
            for _ in 1..components {
                // Chroma: DC=0 (`00`), AC EOB (`00`).
                bits.push(0b00, 2);
                bits.push(0b00, 2);
            }
        }
        bits.flush_ones();

        if include_eoi {
            out.extend_from_slice(&[0xFF, 0xD9]);
        }
        out
    }

    #[test]
    fn annex_k_dht_segment_length_matches_wire_header() {
        assert_eq!(ANNEX_K_DHT_SEGMENT[0], 0xFF);
        assert_eq!(ANNEX_K_DHT_SEGMENT[1], 0xC4);
        let declared = usize::from(u16::from_be_bytes([
            ANNEX_K_DHT_SEGMENT[2],
            ANNEX_K_DHT_SEGMENT[3],
        ]));
        assert_eq!(declared + 2, ANNEX_K_DHT_SEGMENT.len());
    }

    #[test]
    fn baseline_dhtless_missing_eoi_and_zero_padded_uvc_frames_decode_identically() {
        let with_dht = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC0, 3);
        let dhtless_bare = build_uniform_8x8_jpeg(8, 8, false, false, true, 0xC0, 3);
        let dhtless_avi1 = build_uniform_8x8_jpeg(8, 8, false, true, true, 0xC0, 3);
        let missing_eoi = build_uniform_8x8_jpeg(8, 8, false, false, false, 0xC0, 3);
        let mut zero_padded = with_dht.clone();
        zero_padded.extend_from_slice(&[0u8; 64]);

        let expected = mjpg_to_rgb(&with_dht, 8, 8).expect("standard baseline JPEG decodes");
        assert_eq!(expected.len(), 8 * 8 * 3);
        // Zero DC in YCbCr centers at neutral mid-grey (Y=128, Cb=128, Cr=128 -> RGB ~128).
        for px in expected.chunks_exact(3) {
            for &ch in px {
                assert!(
                    (126..=130).contains(&ch),
                    "expected neutral grey near 128, got {px:?}"
                );
            }
        }
        assert_eq!(
            mjpg_to_rgb(&dhtless_bare, 8, 8).expect("bare DHT-less UVC MJPEG decodes"),
            expected
        );
        assert_eq!(
            mjpg_to_rgb(&dhtless_avi1, 8, 8).expect("AVI1 DHT-less UVC MJPEG decodes"),
            expected
        );
        assert_eq!(
            mjpg_to_rgb(&missing_eoi, 8, 8).expect("complete UVC MJPEG without EOI decodes"),
            expected
        );
        assert_eq!(
            mjpg_to_rgb(&zero_padded, 8, 8).expect("EOI + trailing zero USB padding decodes"),
            expected
        );
    }

    #[test]
    fn truncated_and_premature_eoi_bitstreams_fail_closed() {
        // 32x32 (4x4 = 16 MCUs; each MCU row is 7 bytes, well above zune-jpeg's
        // 4-byte lookahead) so complete frames decode cleanly with EOI stripped
        // while truncating mid-scan or inserting a premature EOI fails closed.
        let full = build_uniform_8x8_jpeg(32, 32, true, false, true, 0xC0, 3);
        assert_eq!(
            mjpg_to_rgb(&full, 32, 32)
                .expect("complete 32x32 decodes")
                .len(),
            32 * 32 * 3
        );
        let full_no_eoi = build_uniform_8x8_jpeg(32, 32, false, false, false, 0xC0, 3);
        assert_eq!(
            mjpg_to_rgb(&full_no_eoi, 32, 32)
                .expect("complete 32x32 without EOI or DHT decodes")
                .len(),
            32 * 32 * 3
        );

        // Truncate inside the entropy scan (drop EOI + last two MCU rows).
        let truncated = &full[..full.len() - 16];
        let err = mjpg_to_rgb(truncated, 32, 32).expect_err("truncated bitstream must refuse");
        assert!(matches!(err, MjpgDecodeError::DecodeFailed(_)), "{err}");

        // Premature EOI after half the scan: zune-jpeg >= 0.5.17 fails closed
        // under strict_mode(true) instead of zero-filling remaining MCUs.
        let mut early_eoi = full[..full.len() - 16].to_vec();
        early_eoi.extend_from_slice(&[0xFF, 0xD9]);
        let err = mjpg_to_rgb(&early_eoi, 32, 32).expect_err("premature EOI must refuse");
        assert!(matches!(err, MjpgDecodeError::DecodeFailed(_)), "{err}");

        // Empty entropy scan (`SOS` immediately followed by `EOI`) is refused.
        let sos_pos = full
            .windows(2)
            .position(|w| w == [0xFF, 0xDA])
            .expect("has SOS");
        let mut empty_scan = full[..sos_pos + 14].to_vec();
        empty_scan.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_rgb(&empty_scan, 32, 32),
            Err(MjpgDecodeError::MalformedHeader("empty entropy scan"))
        ));

        // Unexpected marker inside entropy scan (e.g. embedded SOF0) is refused.
        let mut bad_marker = full[..full.len() - 10].to_vec();
        bad_marker.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x02, 0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_rgb(&bad_marker, 32, 32),
            Err(MjpgDecodeError::MalformedHeader(
                "unexpected marker inside entropy scan"
            ))
        ));
    }

    #[test]
    fn rejects_progressive_mismatch_non_rgb_and_out_of_bounds_inputs() {
        let prog = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC2, 3);
        assert_eq!(
            mjpg_to_rgb(&prog, 8, 8),
            Err(MjpgDecodeError::UnsupportedSof(0xC2))
        );

        let valid = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC0, 3);
        assert!(matches!(
            mjpg_to_rgb(&valid, 16, 16),
            Err(MjpgDecodeError::DimensionMismatch {
                expected: (16, 16),
                actual: (8, 8),
            })
        ));
        // Negotiated dimensions smaller than SOF are rejected during header parse.
        assert!(mjpg_to_rgb(&valid, 4, 4).is_err());

        // 1-component grayscale and 4-component CMYK are rejected.
        let mono = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC0, 1);
        assert!(mjpg_to_rgb(&mono, 8, 8).is_err());
        let cmyk = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC0, 4);
        assert!(mjpg_to_rgb(&cmyk, 8, 8).is_err());

        // Framing, geometry, and size bounds.
        assert!(matches!(
            mjpg_to_rgb(&[], 8, 8),
            Err(MjpgDecodeError::PayloadTooShort { .. })
        ));
        assert_eq!(
            mjpg_to_rgb(&[0x00, 0x00, 0x00, 0x00], 8, 8),
            Err(MjpgDecodeError::MissingSoi)
        );
        assert!(matches!(
            mjpg_to_rgb(&valid, 0, 8),
            Err(MjpgDecodeError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            mjpg_to_rgb(&valid, MAX_MJPG_WIDTH + 1, 8),
            Err(MjpgDecodeError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            mjpg_to_rgb(&valid, 4096, 4096),
            Err(MjpgDecodeError::InvalidGeometry { .. })
        ));

        // Guard against truncated APP0 segments (length 3..=6).
        let bad_app0 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x06, 0x41, 0x56, 0x49, 0x31];
        assert!(matches!(
            mjpg_to_rgb(&bad_app0, 8, 8),
            Err(MjpgDecodeError::MalformedHeader(_))
        ));
    }

    #[test]
    fn decoded_output_preserves_rgb_channel_order_not_bgr() {
        // Encode two 8x8 DHT-less baseline YCbCr frames with positive Cr (reddish)
        // vs positive Cb (bluish) DC = +512 (category 10 in Table K.4: 10-bit code
        // 0b1111111110 followed by 10-bit magnitude 0b10_0000_0000 -> +64 sample).
        let build_chroma_biased = |bias_cb: bool, bias_cr: bool| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&[0xFF, 0xD8]);
            out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
            out.extend_from_slice(&[1u8; 64]);
            out.extend_from_slice(&[
                0xFF, 0xC0, 0x00, 0x11, 8, 0x00, 0x08, 0x00, 0x08, 3, 1, 0x11, 0, 2, 0x11, 0, 3,
                0x11, 0,
            ]);
            out.extend_from_slice(&[
                0xFF, 0xDA, 0x00, 0x0C, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0x00, 0x3F, 0x00,
            ]);
            let mut bits = BitWriter::new(&mut out);
            // Y = 128 (DC 0), AC EOB.
            bits.push(0b00, 2);
            bits.push(0b1010, 4);
            for biased in [bias_cb, bias_cr] {
                if biased {
                    bits.push(0b11_1111_1110, 10);
                    bits.push(0b10_0000_0000, 10);
                } else {
                    bits.push(0b00, 2);
                }
                bits.push(0b00, 2);
            }
            bits.flush_ones();
            out.extend_from_slice(&[0xFF, 0xD9]);
            out
        };

        let red = mjpg_to_rgb(&build_chroma_biased(false, true), 8, 8).expect("reddish decodes");
        assert!(
            red[0] > 200 && red[1] < 100 && (118..=138).contains(&red[2]),
            "positive Cr must raise R channel, got {:?}",
            &red[..3]
        );
        let blue = mjpg_to_rgb(&build_chroma_biased(true, false), 8, 8).expect("bluish decodes");
        assert!(
            (118..=138).contains(&blue[0]) && blue[1] < 120 && blue[2] > 220,
            "positive Cb must raise B channel, got {:?}",
            &blue[..3]
        );
    }

    #[test]
    fn dri_restart_interval_frames_decode_and_reject_truncation_or_bad_rst_cadence() {
        // 32x72 (4x9 = 36 MCUs) with DRI=4 (1 restart marker per MCU row,
        // 8 RST markers cycling RST0..RST7 -> total_mcus % DRI == 0, matching
        // Shinetech 3277:0059 cameras that emit DRI = MCU row width).
        let build_dri = |width: u16, height: u16, dri: u16, include_eoi: bool, bad_rst: bool| {
            let mut out = Vec::new();
            out.extend_from_slice(&[0xFF, 0xD8]);
            out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
            out.extend_from_slice(&[1u8; 64]);
            out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 8]);
            out.extend_from_slice(&height.to_be_bytes());
            out.extend_from_slice(&width.to_be_bytes());
            out.extend_from_slice(&[3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0]);
            out.extend_from_slice(&ANNEX_K_DHT_SEGMENT);
            out.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04]);
            out.extend_from_slice(&dri.to_be_bytes());
            out.extend_from_slice(&[
                0xFF, 0xDA, 0x00, 0x0C, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0x00, 0x3F, 0x00,
            ]);
            let mcu_count = usize::from(width).div_ceil(8) * usize::from(height).div_ceil(8);
            let mut rst_idx = 0usize;
            let mut bits = BitWriter::new(&mut out);
            for mcu in 0..mcu_count {
                bits.push(0b00, 2);
                bits.push(0b1010, 4);
                for _ in 1..3 {
                    bits.push(0b00, 2);
                    bits.push(0b00, 2);
                }
                if dri > 0 && (mcu + 1) % usize::from(dri) == 0 && mcu + 1 < mcu_count {
                    bits.flush_ones();
                    let code = if bad_rst && rst_idx == 1 {
                        0xD5
                    } else {
                        0xD0 + u8::try_from(rst_idx % 8).unwrap()
                    };
                    out.extend_from_slice(&[0xFF, code]);
                    rst_idx += 1;
                    bits = BitWriter::new(&mut out);
                }
            }
            bits.flush_ones();
            if include_eoi {
                out.extend_from_slice(&[0xFF, 0xD9]);
            }
            out
        };

        let full = build_dri(32, 72, 4, true, false);
        let expected = mjpg_to_rgb(&full, 32, 72).expect("complete DRI frame with EOI decodes");
        assert_eq!(expected.len(), 32 * 72 * 3);

        let no_eoi = build_dri(32, 72, 4, false, false);
        assert_eq!(
            mjpg_to_rgb(&no_eoi, 32, 72).expect("complete DRI frame omitting EOI decodes"),
            expected
        );

        let mut with_tail = full.clone();
        with_tail.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00]);
        assert_eq!(
            mjpg_to_rgb(&with_tail, 32, 72).expect("DRI frame with post-EOI USB tail decodes"),
            expected
        );

        // Truncated before the final restart interval + premature EOI -> refused.
        let last_rst = full
            .windows(2)
            .rposition(|w| w[0] == 0xFF && (0xD0..=0xD7).contains(&w[1]))
            .expect("has RST");
        let mut cut_at_rst = full[..last_rst].to_vec();
        cut_at_rst.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_rgb(&cut_at_rst, 32, 72),
            Err(MjpgDecodeError::MalformedHeader(
                "incomplete restart intervals before EOI"
            ))
        ));

        // Truncated inside the final row after all RST markers + premature EOI -> refused.
        let mut cut_last_row = full[..last_rst + 3].to_vec();
        cut_last_row.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_rgb(&cut_last_row, 32, 72),
            Err(MjpgDecodeError::DecodeFailed(_))
        ));

        // Out-of-sequence RST marker -> refused.
        let bad_rst = build_dri(32, 72, 4, true, true);
        assert!(matches!(
            mjpg_to_rgb(&bad_rst, 32, 72),
            Err(MjpgDecodeError::MalformedHeader(
                "out-of-sequence or unexpected RST marker"
            ))
        ));

        // Spurious RST marker without DRI -> refused.
        let mut no_dri_with_rst = build_uniform_8x8_jpeg(16, 16, true, false, false, 0xC0, 3);
        let mid = no_dri_with_rst.len() - 4;
        no_dri_with_rst.splice(mid..mid, [0xFF, 0xD0]);
        no_dri_with_rst.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_rgb(&no_dri_with_rst, 16, 16),
            Err(MjpgDecodeError::MalformedHeader(
                "unexpected RST marker without DRI"
            ))
        ));
    }

    #[test]
    fn sos_requires_sequential_scan_parameters_for_sof0_and_sof1() {
        for sof_marker in [0xC0u8, 0xC1u8] {
            let valid = build_uniform_8x8_jpeg(8, 8, true, false, true, sof_marker, 3);
            let baseline = mjpg_to_rgb(&valid, 8, 8).expect("valid sequential SOS decodes");
            assert_eq!(baseline.len(), 8 * 8 * 3);

            // Locate SOS (0xFF 0xDA) and keep the exact same entropy scan bytes
            // while perturbing each of (Ss, Se, Ah|Al) away from (0, 63, 0).
            let sos = valid
                .windows(2)
                .position(|w| w == [0xFF, 0xDA])
                .expect("valid frame has SOS");
            let seg_len = usize::from(u16::from_be_bytes([valid[sos + 2], valid[sos + 3]]));
            let ss_idx = sos + 2 + seg_len - 3;
            let se_idx = sos + 2 + seg_len - 2;
            let ah_al_idx = sos + 2 + seg_len - 1;
            assert_eq!([valid[ss_idx], valid[se_idx], valid[ah_al_idx]], [0, 63, 0]);

            for (label, idx, bad_val) in [
                ("Ss != 0", ss_idx, 1u8),
                ("Se != 63", se_idx, 62u8),
                ("Ah != 0", ah_al_idx, 0x10u8),
                ("Al != 0", ah_al_idx, 0x01u8),
            ] {
                let mut mutated = valid.clone();
                mutated[idx] = bad_val;
                assert_eq!(
                    mjpg_to_rgb(&mutated, 8, 8),
                    Err(MjpgDecodeError::MalformedHeader(
                        "SOS sequential scan parameters must be Ss=0, Se=63, Ah=Al=0"
                    )),
                    "SOF 0x{sof_marker:02X} with {label} must fail closed"
                );
            }
        }
    }

    #[test]
    fn non_power_of_two_horizontal_sampling_reports_unsupported_sampling() {
        let mut frame = build_uniform_8x8_jpeg(24, 8, true, false, true, 0xC0, 3);
        let sof = frame
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("frame has SOF0");
        // Component 1 sampling byte sits at sof + 2 (marker) + 2 (len) + 1 (P) + 2 (H) + 2 (W) + 1 (Nf) + 1 (C1) = sof + 11.
        assert_eq!(frame[sof + 11], 0x11);
        frame[sof + 11] = 0x31; // 3x1 horizontal/vertical sampling (legal JPEG, unsupported by zune-jpeg)

        let err = mjpg_to_rgb(&frame, 24, 8).expect_err("3x1 horizontal sampling must be rejected");
        assert_eq!(
            err,
            MjpgDecodeError::UnsupportedSampling {
                horizontal: 3,
                vertical: 1,
            }
        );
        assert!(
            err.to_string().contains("unsupported MJPEG sampling"),
            "error must report unsupported sampling rather than malformed input: {err}"
        );
    }

    #[test]
    fn prefixed_fuzz_seed_decodes_at_prefixed_non_default_dimensions() {
        let seed = include_bytes!("../../../fuzz/seeds/mjpg_decode/prefixed-16x16.bin");
        let w = u32::from(seed[0]) % 65;
        let h = u32::from(seed[1]) % 65;
        assert_eq!((w, h), (16, 16));
        let first = mjpg_to_rgb(&seed[2..], w, h).expect("prefixed 16x16 seed decodes");
        let second = mjpg_to_rgb(&seed[2..], w, h).expect("prefixed 16x16 seed is deterministic");
        assert_eq!(first, second);
        assert_eq!(first.len(), (w as usize) * (h as usize) * 3);
    }

    struct LumaTestSpec {
        width: u16,
        height: u16,
        components: u8,
        h_y: u8,
        v_y: u8,
        y_bias: i8,
        bias_chroma: bool,
        include_dht: bool,
        include_avi1: bool,
        include_eoi: bool,
        dri: u16,
        rgb_app14: bool,
        rgb_comp_ids: bool,
    }

    impl LumaTestSpec {
        fn mono(width: u16, height: u16) -> Self {
            Self {
                width,
                height,
                components: 1,
                h_y: 1,
                v_y: 1,
                y_bias: 0,
                bias_chroma: false,
                include_dht: true,
                include_avi1: false,
                include_eoi: true,
                dri: 0,
                rgb_app14: false,
                rgb_comp_ids: false,
            }
        }

        fn ycbcr(width: u16, height: u16, h_y: u8, v_y: u8) -> Self {
            Self {
                components: 3,
                h_y,
                v_y,
                ..Self::mono(width, height)
            }
        }

        fn build(&self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&[0xFF, 0xD8]);
            if self.include_avi1 {
                out.extend_from_slice(&[
                    0xFF, 0xE0, 0x00, 0x10, b'A', b'V', b'I', b'1', 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00,
                ]);
            }
            if self.rgb_app14 {
                // Adobe APP14 marker with transform = 0 (RGB for 3 components).
                out.extend_from_slice(&[
                    0xFF, 0xEE, 0x00, 0x0E, b'A', b'd', b'o', b'b', b'e', 0x00, 0x64, 0x00, 0x00,
                    0x00, 0x00, 0x00,
                ]);
            }
            // DQT: table 0 with all 1s.
            out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
            out.extend_from_slice(&[1u8; 64]);

            let comp_ids: [u8; 3] = if self.rgb_comp_ids {
                [b'R', b'G', b'B']
            } else {
                [1, 2, 3]
            };

            // SOF0
            let sof_len = 8u16 + 3 * u16::from(self.components);
            out.extend_from_slice(&[0xFF, 0xC0]);
            out.extend_from_slice(&sof_len.to_be_bytes());
            out.push(8);
            out.extend_from_slice(&self.height.to_be_bytes());
            out.extend_from_slice(&self.width.to_be_bytes());
            out.push(self.components);
            for (c, &comp_id) in comp_ids
                .iter()
                .enumerate()
                .take(usize::from(self.components))
            {
                let samp = if c == 0 {
                    (self.h_y << 4) | self.v_y
                } else {
                    0x11
                };
                out.extend_from_slice(&[comp_id, samp, 0x00]);
            }

            if self.include_dht {
                out.extend_from_slice(&ANNEX_K_DHT_SEGMENT);
            }
            if self.dri > 0 {
                out.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04]);
                out.extend_from_slice(&self.dri.to_be_bytes());
            }

            // SOS
            let sos_len = 6u16 + 2 * u16::from(self.components);
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&sos_len.to_be_bytes());
            out.push(self.components);
            for (c, &comp_id) in comp_ids
                .iter()
                .enumerate()
                .take(usize::from(self.components))
            {
                let td_ta = if c == 0 { 0x00 } else { 0x11 };
                out.extend_from_slice(&[comp_id, td_ta]);
            }
            out.extend_from_slice(&[0x00, 0x3F, 0x00]);

            let mcus_x = usize::from(self.width).div_ceil(usize::from(self.h_y) * 8);
            let mcus_y = usize::from(self.height).div_ceil(usize::from(self.v_y) * 8);
            let mcu_count = mcus_x * mcus_y;
            let y_blocks_per_mcu = usize::from(self.h_y) * usize::from(self.v_y);
            let mut rst_idx = 0usize;
            let mut y_pred_reset = true;
            let mut c_pred_reset = true;
            let mut bits = BitWriter::new(&mut out);

            for mcu in 0..mcu_count {
                for _ in 0..y_blocks_per_mcu {
                    if y_pred_reset && self.y_bias > 0 {
                        // Table K.3 category 10 (`11111110`, 8 bits) + +512 (`10_0000_0000`, 10 bits).
                        bits.push(0b1111_1110, 8);
                        bits.push(0b10_0000_0000, 10);
                    } else if y_pred_reset && self.y_bias < 0 {
                        // Table K.3 category 10 (`11111110`, 8 bits) + -512 (`01_1111_1111`, 10 bits).
                        bits.push(0b1111_1110, 8);
                        bits.push(0b01_1111_1111, 10);
                    } else {
                        bits.push(0b00, 2);
                    }
                    y_pred_reset = false;
                    bits.push(0b1010, 4);
                }
                for _ in 1..self.components {
                    if c_pred_reset && self.bias_chroma {
                        // Table K.4 category 10 (`1111111110`, 10 bits) + +512 (`10_0000_0000`, 10 bits).
                        bits.push(0b11_1111_1110, 10);
                        bits.push(0b10_0000_0000, 10);
                    } else {
                        bits.push(0b00, 2);
                    }
                    bits.push(0b00, 2);
                }
                c_pred_reset = false;
                if self.dri > 0 && (mcu + 1) % usize::from(self.dri) == 0 && mcu + 1 < mcu_count {
                    bits.flush_ones();
                    let code = 0xD0 + u8::try_from(rst_idx % 8).unwrap();
                    out.extend_from_slice(&[0xFF, code]);
                    rst_idx += 1;
                    y_pred_reset = true;
                    c_pred_reset = true;
                    bits = BitWriter::new(&mut out);
                }
            }
            bits.flush_ones();

            if self.include_eoi {
                out.extend_from_slice(&[0xFF, 0xD9]);
            }
            out
        }
    }

    #[test]
    fn luma_1comp_mono_with_dht_dhtless_missing_eoi_and_zero_padded_decode_identically() {
        let with_dht = LumaTestSpec {
            y_bias: 1,
            ..LumaTestSpec::mono(8, 8)
        }
        .build();
        let dhtless_bare = LumaTestSpec {
            y_bias: 1,
            include_dht: false,
            ..LumaTestSpec::mono(8, 8)
        }
        .build();
        let dhtless_avi1 = LumaTestSpec {
            y_bias: 1,
            include_dht: false,
            include_avi1: true,
            ..LumaTestSpec::mono(8, 8)
        }
        .build();
        let missing_eoi = LumaTestSpec {
            y_bias: 1,
            include_dht: false,
            include_eoi: false,
            ..LumaTestSpec::mono(8, 8)
        }
        .build();
        let mut zero_padded = with_dht.clone();
        zero_padded.extend_from_slice(&[0u8; 64]);

        let expected = mjpg_to_luma(&with_dht, 8, 8).expect("1-comp baseline grayscale decodes");
        assert_eq!(expected.len(), 8 * 8);
        for &px in &expected {
            assert!(
                (190..=194).contains(&px),
                "expected +512 DC luma near 192, got {px}"
            );
        }
        assert_eq!(
            mjpg_to_luma(&dhtless_bare, 8, 8).expect("bare DHT-less 1-comp mono decodes"),
            expected
        );
        assert_eq!(
            mjpg_to_luma(&dhtless_avi1, 8, 8).expect("AVI1 DHT-less 1-comp mono decodes"),
            expected
        );
        assert_eq!(
            mjpg_to_luma(&missing_eoi, 8, 8).expect("1-comp mono without EOI decodes"),
            expected
        );
        assert_eq!(
            mjpg_to_luma(&zero_padded, 8, 8)
                .expect("1-comp mono with trailing zero padding decodes"),
            expected
        );

        // mjpg_to_rgb continues rejecting 1-component grayscale frames unchanged.
        assert_eq!(
            mjpg_to_rgb(&with_dht, 8, 8),
            Err(MjpgDecodeError::UnsupportedColorSpace {
                components: 1,
                colorspace: None,
            })
        );
    }

    #[test]
    fn luma_1comp_mono_dri_restart_intervals_decode_and_fail_closed() {
        let full = LumaTestSpec {
            y_bias: -1,
            dri: 4,
            ..LumaTestSpec::mono(32, 72)
        }
        .build();
        let expected = mjpg_to_luma(&full, 32, 72).expect("1-comp DRI frame decodes");
        assert_eq!(expected.len(), 32 * 72);
        for &px in &expected {
            assert!(
                (62..=66).contains(&px),
                "expected -512 DC luma near 64 across all RST rows, got {px}"
            );
        }

        let no_eoi = LumaTestSpec {
            y_bias: -1,
            dri: 4,
            include_dht: false,
            include_eoi: false,
            ..LumaTestSpec::mono(32, 72)
        }
        .build();
        assert_eq!(
            mjpg_to_luma(&no_eoi, 32, 72).expect("1-comp DRI without DHT/EOI decodes"),
            expected
        );

        let mut with_tail = full.clone();
        with_tail.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            mjpg_to_luma(&with_tail, 32, 72).expect("1-comp DRI with post-EOI USB tail decodes"),
            expected
        );

        // Truncated before final RST + premature EOI -> refused.
        let last_rst = full
            .windows(2)
            .rposition(|w| w[0] == 0xFF && (0xD0..=0xD7).contains(&w[1]))
            .expect("has RST");
        let mut cut_at_rst = full[..last_rst].to_vec();
        cut_at_rst.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_luma(&cut_at_rst, 32, 72),
            Err(MjpgDecodeError::MalformedHeader(
                "incomplete restart intervals before EOI"
            ))
        ));

        // Truncated mid-scan inside final row -> DecodeFailed.
        let mut cut_last_row = full[..last_rst + 3].to_vec();
        cut_last_row.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            mjpg_to_luma(&cut_last_row, 32, 72),
            Err(MjpgDecodeError::DecodeFailed(_))
        ));
    }

    #[test]
    fn luma_3comp_ycbcr_verified_sampling_ratios_extract_y_channel() {
        for (label, width, height, h_y, v_y, include_dht) in [
            ("4:4:4 (1x1)", 16u16, 16u16, 1u8, 1u8, true),
            ("4:2:2 (2x1)", 16, 16, 2, 1, false),
            ("4:2:0 (2x2)", 16, 16, 2, 2, false),
            ("4:1:1 (4x1)", 32, 8, 4, 1, true),
        ] {
            // Bias both Cb and Cr heavily while setting Y = +512 (~192); luma
            // extraction must return the Y plane unaffected by chroma.
            let frame = LumaTestSpec {
                y_bias: 1,
                bias_chroma: true,
                include_dht,
                ..LumaTestSpec::ycbcr(width, height, h_y, v_y)
            }
            .build();
            let luma = mjpg_to_luma(&frame, u32::from(width), u32::from(height))
                .unwrap_or_else(|err| panic!("{label} must decode: {err}"));
            assert_eq!(
                luma.len(),
                usize::from(width) * usize::from(height),
                "{label}"
            );
            for &px in &luma {
                assert!(
                    (190..=194).contains(&px),
                    "{label}: expected Y plane near 192 unaffected by chroma, got {px}"
                );
            }

            // Neutral Y (0 => ~128) with heavy chroma bias still yields ~128 luma.
            let neutral = LumaTestSpec {
                y_bias: 0,
                bias_chroma: true,
                include_dht,
                ..LumaTestSpec::ycbcr(width, height, h_y, v_y)
            }
            .build();
            let luma_neutral = mjpg_to_luma(&neutral, u32::from(width), u32::from(height))
                .unwrap_or_else(|err| panic!("{label} neutral must decode: {err}"));
            for &px in &luma_neutral {
                assert!(
                    (126..=130).contains(&px),
                    "{label}: expected neutral Y near 128, got {px}"
                );
            }
        }
    }

    #[test]
    fn luma_rejects_unsupported_sampling_rgb_colorspace_and_malformed_inputs() {
        // 1x2 (SampleRatios::V) 3-component YCbCr is explicitly rejected.
        let sample_v = LumaTestSpec::ycbcr(8, 16, 1, 2).build();
        assert_eq!(
            mjpg_to_luma(&sample_v, 8, 16),
            Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: 1,
                vertical: 2,
            })
        );

        // Other unverified 3-component ratios (4x2 and subsampled Y) fail closed.
        let sample_4x2 = LumaTestSpec::ycbcr(32, 16, 4, 2).build();
        assert_eq!(
            mjpg_to_luma(&sample_4x2, 32, 16),
            Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: 4,
                vertical: 2,
            })
        );

        let mut subsampled_y = LumaTestSpec::ycbcr(16, 8, 1, 1).build();
        let sof = subsampled_y
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("has SOF0");
        // Set component 2 (Cb) to 2x1 while component 1 (Y) stays 1x1.
        assert_eq!(subsampled_y[sof + 14], 0x11);
        subsampled_y[sof + 14] = 0x21;
        assert_eq!(
            mjpg_to_luma(&subsampled_y, 16, 8),
            Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: 2,
                vertical: 1,
            })
        );

        // Non-1x1 chroma sampling: asymmetric (2,1),(2,1),(1,1), asymmetric
        // (2,1),(1,1),(2,1), and symmetric (2,2),(2,2),(2,2) must be rejected.
        let mut asym_cb = LumaTestSpec::ycbcr(16, 8, 2, 1).build();
        let sof = asym_cb
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("has SOF0");
        assert_eq!(asym_cb[sof + 14], 0x11);
        asym_cb[sof + 14] = 0x21; // (2,1),(2,1),(1,1)
        assert_eq!(
            mjpg_to_luma(&asym_cb, 16, 8),
            Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: 2,
                vertical: 1,
            })
        );

        let mut asym_cr = LumaTestSpec::ycbcr(16, 8, 2, 1).build();
        let sof = asym_cr
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("has SOF0");
        assert_eq!(asym_cr[sof + 17], 0x11);
        asym_cr[sof + 17] = 0x21; // (2,1),(1,1),(2,1)
        assert_eq!(
            mjpg_to_luma(&asym_cr, 16, 8),
            Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: 2,
                vertical: 1,
            })
        );

        let mut sym_2x2 = LumaTestSpec::ycbcr(16, 16, 2, 2).build();
        let sof = sym_2x2
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("has SOF0");
        assert_eq!(sym_2x2[sof + 14], 0x11);
        assert_eq!(sym_2x2[sof + 17], 0x11);
        sym_2x2[sof + 14] = 0x22;
        sym_2x2[sof + 17] = 0x22; // (2,2),(2,2),(2,2)
        assert_eq!(
            mjpg_to_luma(&sym_2x2, 16, 16),
            Err(MjpgDecodeError::UnsupportedSampling {
                horizontal: 2,
                vertical: 2,
            })
        );

        // 1-component mono with H>1 or V>1 is explicitly rejected.
        for (h_y, v_y) in [(2u8, 1u8), (1, 2), (2, 2)] {
            let mono_non_1x1 = LumaTestSpec {
                h_y,
                v_y,
                ..LumaTestSpec::mono(16, 16)
            }
            .build();
            assert_eq!(
                mjpg_to_luma(&mono_non_1x1, 16, 16),
                Err(MjpgDecodeError::UnsupportedSampling {
                    horizontal: h_y,
                    vertical: v_y,
                }),
                "1-comp mono {h_y}x{v_y} must be rejected"
            );
        }

        // 3-component RGB (via Adobe APP14 transform=0 or R/G/B component IDs) is rejected.
        let rgb_app14 = LumaTestSpec {
            rgb_app14: true,
            ..LumaTestSpec::ycbcr(8, 8, 1, 1)
        }
        .build();
        assert_eq!(
            mjpg_to_luma(&rgb_app14, 8, 8),
            Err(MjpgDecodeError::UnsupportedColorSpace {
                components: 3,
                colorspace: Some("RGB"),
            })
        );
        let rgb_ids = LumaTestSpec {
            rgb_comp_ids: true,
            ..LumaTestSpec::ycbcr(8, 8, 1, 1)
        }
        .build();
        assert_eq!(
            mjpg_to_luma(&rgb_ids, 8, 8),
            Err(MjpgDecodeError::UnsupportedColorSpace {
                components: 3,
                colorspace: Some("RGB"),
            })
        );

        // 1-component SOS header with mismatched Ns / Ls reports accurate message.
        let mut bad_mono_sos = LumaTestSpec::mono(8, 8).build();
        let sos = bad_mono_sos
            .windows(2)
            .position(|w| w == [0xFF, 0xDA])
            .expect("has SOS");
        bad_mono_sos[sos + 4] = 2; // Ns = 2 on a 1-component SOF
        assert_eq!(
            mjpg_to_luma(&bad_mono_sos, 8, 8),
            Err(MjpgDecodeError::MalformedHeader(
                "SOS must carry the 1 grayscale component"
            ))
        );

        // Progressive SOF2, 4-component CMYK, dimension mismatch, and framing bounds fail closed.
        let prog = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC2, 1);
        assert_eq!(
            mjpg_to_luma(&prog, 8, 8),
            Err(MjpgDecodeError::UnsupportedSof(0xC2))
        );
        let cmyk = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC0, 4);
        assert_eq!(
            mjpg_to_luma(&cmyk, 8, 8),
            Err(MjpgDecodeError::UnsupportedColorSpace {
                components: 4,
                colorspace: None,
            })
        );
        let valid_mono = LumaTestSpec::mono(8, 8).build();
        assert_eq!(
            mjpg_to_luma(&valid_mono, 16, 16),
            Err(MjpgDecodeError::DimensionMismatch {
                expected: (16, 16),
                actual: (8, 8),
            })
        );
        assert!(matches!(
            mjpg_to_luma(&[], 8, 8),
            Err(MjpgDecodeError::PayloadTooShort { .. })
        ));
        assert_eq!(
            mjpg_to_luma(&[0x00, 0x00, 0x00, 0x00], 8, 8),
            Err(MjpgDecodeError::MissingSoi)
        );
        assert!(matches!(
            mjpg_to_luma(&valid_mono, 0, 8),
            Err(MjpgDecodeError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            mjpg_to_luma(&valid_mono, 4096, 4096),
            Err(MjpgDecodeError::InvalidGeometry { .. })
        ));
    }

    #[test]
    fn luma_fuzz_seeds_and_non_multiple_of_8_geometries_decode_deterministically() {
        let mono_8x8 = include_bytes!("../../../fuzz/seeds/mjpg_decode/mono-1x1-8x8.mjpg");
        let first = mjpg_to_luma(mono_8x8, 8, 8).expect("mono 8x8 seed decodes");
        assert_eq!(first, mjpg_to_luma(mono_8x8, 8, 8).unwrap());
        assert_eq!(first.len(), 8 * 8);

        for (label, seed, want_w, want_h) in [
            (
                "prefixed-mono-16x16.bin",
                &include_bytes!("../../../fuzz/seeds/mjpg_decode/prefixed-mono-16x16.bin")[..],
                16u32,
                16u32,
            ),
            (
                "ycbcr-422-16x8.bin",
                &include_bytes!("../../../fuzz/seeds/mjpg_decode/ycbcr-422-16x8.bin")[..],
                16,
                8,
            ),
            (
                "ycbcr-420-16x16.bin",
                &include_bytes!("../../../fuzz/seeds/mjpg_decode/ycbcr-420-16x16.bin")[..],
                16,
                16,
            ),
        ] {
            let w = u32::from(seed[0]) % 65;
            let h = u32::from(seed[1]) % 65;
            assert_eq!((w, h), (want_w, want_h), "{label}");
            let out = mjpg_to_luma(&seed[2..], w, h)
                .unwrap_or_else(|err| panic!("{label} must decode: {err}"));
            assert_eq!(out, mjpg_to_luma(&seed[2..], w, h).unwrap(), "{label}");
            assert_eq!(out.len(), (w as usize) * (h as usize), "{label}");
        }

        // Non-multiple-of-8 dimensions (matching real Windows Hello IR sizes such as 340x340).
        for (label, spec) in [
            ("mono 13x11", LumaTestSpec::mono(13, 11)),
            ("4:2:2 20x12", LumaTestSpec::ycbcr(20, 12, 2, 1)),
            ("4:2:0 20x12", LumaTestSpec::ycbcr(20, 12, 2, 2)),
            ("4:1:1 36x12", LumaTestSpec::ycbcr(36, 12, 4, 1)),
        ] {
            let frame = spec.build();
            let out = mjpg_to_luma(&frame, u32::from(spec.width), u32::from(spec.height))
                .unwrap_or_else(|err| panic!("{label} must decode: {err}"));
            assert_eq!(
                out.len(),
                usize::from(spec.width) * usize::from(spec.height),
                "{label}"
            );
        }

        // Extended sequential DCT (SOF1) is accepted for 1-component mono too.
        let sof1_mono = build_uniform_8x8_jpeg(8, 8, true, false, true, 0xC1, 1);
        assert_eq!(
            mjpg_to_luma(&sof1_mono, 8, 8)
                .expect("SOF1 1-component grayscale decodes")
                .len(),
            8 * 8
        );
    }

    /// Canonical ISO/IEC 10918-1 Table K.3 (DC luminance) codes for categories
    /// 0..=11, matching `ANNEX_K_DHT_SEGMENT`.
    const ANNEX_K_DC_LUMA: [(u32, u8); 12] = [
        (0b00, 2),
        (0b010, 3),
        (0b011, 3),
        (0b100, 3),
        (0b101, 3),
        (0b110, 3),
        (0b1110, 4),
        (0b1_1110, 5),
        (0b11_1110, 6),
        (0b111_1110, 7),
        (0b1111_1110, 8),
        (0b1_1111_1110, 9),
    ];

    /// Canonical ISO/IEC 10918-1 Table K.4 (DC chrominance) codes for
    /// categories 0..=11, matching `ANNEX_K_DHT_SEGMENT`.
    const ANNEX_K_DC_CHROMA: [(u32, u8); 12] = [
        (0b00, 2),
        (0b01, 2),
        (0b10, 2),
        (0b110, 3),
        (0b1110, 4),
        (0b1_1110, 5),
        (0b11_1110, 6),
        (0b111_1110, 7),
        (0b1111_1110, 8),
        (0b1_1111_1110, 9),
        (0b11_1111_1110, 10),
        (0b111_1111_1110, 11),
    ];

    fn push_dc_diff(bits: &mut BitWriter<'_>, table: &[(u32, u8); 12], diff: i32) {
        if diff == 0 {
            let (code, len) = table[0];
            bits.push(code, len);
            return;
        }
        let mag = diff.unsigned_abs();
        let cat = usize::try_from(32 - mag.leading_zeros()).expect("DC category fits usize");
        let (code, len) = table[cat];
        bits.push(code, len);
        let cat_u8 = u8::try_from(cat).expect("DC category <= 11");
        let extra = if diff > 0 {
            mag
        } else {
            ((1u32 << cat_u8) - 1) - mag
        };
        bits.push(extra, cat_u8);
    }

    /// Encode a single uniform-color baseline YCbCr JPEG MCU with arbitrary
    /// full-range BT.601 `(y, cb, cr)` values and all-ones quantization table.
    /// When `y_h_samp == 1`, builds an 8x8 4:4:4 MCU; when `y_h_samp == 2`,
    /// builds a 16x8 4:2:2 MCU (matching YUYV chroma subsampling).
    fn build_uniform_ycbcr_patch_jpeg(
        y: u8,
        cb: u8,
        cr: u8,
        y_h_samp: u8,
        include_dht: bool,
    ) -> Vec<u8> {
        assert!(matches!(y_h_samp, 1 | 2));
        let width: u16 = u16::from(y_h_samp) * 8;
        let height: u16 = 8;
        let mut out = Vec::new();
        out.extend_from_slice(&[0xFF, 0xD8]);
        // DQT table 0 = all 1s so DC coefficient is exact 8 * (sample - 128).
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        out.extend_from_slice(&[1u8; 64]);
        // SOF0, 8-bit, 3 components (Y with y_h_samp x 1, Cb/Cr with 1x1).
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 8]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[3, 1, (y_h_samp << 4) | 1, 0, 2, 0x11, 0, 3, 0x11, 0]);
        if include_dht {
            out.extend_from_slice(&ANNEX_K_DHT_SEGMENT);
        }
        // SOS: 3 interleaved components using Annex K tables.
        out.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x0C, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0x00, 0x3F, 0x00,
        ]);

        let dc_y = 8 * (i32::from(y) - 128);
        let dc_cb = 8 * (i32::from(cb) - 128);
        let dc_cr = 8 * (i32::from(cr) - 128);
        let mut bits = BitWriter::new(&mut out);
        // First Y block carries dc_y; any second Y block in a 4:2:2 MCU has diff 0.
        push_dc_diff(&mut bits, &ANNEX_K_DC_LUMA, dc_y);
        bits.push(0b1010, 4); // AC luma EOB
        for _ in 1..y_h_samp {
            push_dc_diff(&mut bits, &ANNEX_K_DC_LUMA, 0);
            bits.push(0b1010, 4);
        }
        push_dc_diff(&mut bits, &ANNEX_K_DC_CHROMA, dc_cb);
        bits.push(0b00, 2); // AC chroma EOB
        push_dc_diff(&mut bits, &ANNEX_K_DC_CHROMA, dc_cr);
        bits.push(0b00, 2); // AC chroma EOB
        bits.flush_ones();
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    #[test]
    fn yuyv_and_mjpg_decoders_agree_in_rgb_channel_order_and_full_range_bt601_color() {
        // Offline software decoder parity check between `crate::yuyv_to_rgb`
        // and `mjpg::mjpg_to_rgb` across representative full-range BT.601 color
        // patches. This verifies software RGB channel ordering (no R/B swap)
        // and color-space consistency within bounded DCT/rounding tolerance;
        // it is NOT hardware PAD or latency qualification (ADR-0045 §4).
        const MAX_CHANNEL_DIFF: u8 = 4;
        let patches: [(&str, u8, u8, u8); 5] = [
            ("neutral grey", 128, 128, 128),
            ("skin-like tone", 158, 106, 155),
            ("saturated red", 87, 96, 223),
            ("saturated green", 137, 73, 52),
            ("saturated blue", 63, 216, 104),
        ];

        for (y_h_samp, include_dht) in [(1u8, true), (2u8, false)] {
            let width = u32::from(y_h_samp) * 8;
            let height = 8u32;
            let pair_count = (width as usize * height as usize) / 2;

            for (label, y, cb, cr) in patches {
                let mut yuyv = Vec::with_capacity(pair_count * 4);
                for _ in 0..pair_count {
                    yuyv.extend_from_slice(&[y, cb, y, cr]);
                }
                let yuyv_rgb = crate::yuyv_to_rgb(&yuyv, width, height);
                let jpeg = build_uniform_ycbcr_patch_jpeg(y, cb, cr, y_h_samp, include_dht);
                let mjpg_rgb = mjpg_to_rgb(&jpeg, width, height)
                    .unwrap_or_else(|err| panic!("{label} ({y_h_samp}x1) failed: {err}"));
                assert_eq!(yuyv_rgb.len(), mjpg_rgb.len(), "{label}");

                for (px_idx, (a, b)) in yuyv_rgb
                    .chunks_exact(3)
                    .zip(mjpg_rgb.chunks_exact(3))
                    .enumerate()
                {
                    for ch in 0..3 {
                        let diff = a[ch].abs_diff(b[ch]);
                        assert!(
                            diff <= MAX_CHANNEL_DIFF,
                            "{label} ({y_h_samp}x1, dht={include_dht}) px {px_idx} ch {ch}: \
                             yuyv={a:?} vs mjpg={b:?} (diff {diff} > {MAX_CHANNEL_DIFF})"
                        );
                    }
                }

                // Explicit RGB channel-order checks (rules out a matching R/B swap).
                let px = &mjpg_rgb[..3];
                match label {
                    "neutral grey" => {
                        assert!(
                            px[0].abs_diff(128) <= 2
                                && px[1].abs_diff(128) <= 2
                                && px[2].abs_diff(128) <= 2,
                            "{px:?}"
                        );
                    }
                    "skin-like tone" => {
                        assert!(
                            px[0] > px[1] && px[1] > px[2] && px[0].saturating_sub(px[2]) >= 60,
                            "skin tone must stay R > G > B, got {px:?}"
                        );
                    }
                    "saturated red" => {
                        assert!(
                            px[0] > 200 && px[1] < 50 && px[2] < 50,
                            "red must peak in R channel, got {px:?}"
                        );
                    }
                    "saturated green" => {
                        assert!(
                            px[1] > 195 && px[0] < 50 && px[2] < 55,
                            "green must peak in G channel, got {px:?}"
                        );
                    }
                    "saturated blue" => {
                        assert!(
                            px[2] > 200 && px[0] < 50 && px[1] < 65,
                            "blue must peak in B channel, got {px:?}"
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}
