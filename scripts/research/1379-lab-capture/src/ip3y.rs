// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The `ip3y` packed 10-bit luma format (`V4L2_PIX_FMT_IPU3_Y10`).
//!
//! Every 32-byte chunk is one little-endian 256-bit word holding 25 samples
//! of 10 bits, sample `k` of the chunk at bit `10 * k`; the top six bits of
//! the chunk's last byte are padding. A line is `DIV_ROUND_UP(width, 50) *
//! 64` bytes (`ipu3-cio2.c` `cio2_bytesperline`), so a line may end in
//! chunks that hold no sample.

use crate::uapi::videodev2::V4L2_BUF_FLAG_ERROR;

/// The widest frame the pinned CIO2 driver accepts (`CIO2_IMAGE_MAX_WIDTH`).
pub const MAX_WIDTH: u32 = 4224;
/// The tallest frame the pinned CIO2 driver accepts (`CIO2_IMAGE_MAX_HEIGHT`).
pub const MAX_HEIGHT: u32 = 3136;

const CHUNK_BYTES: usize = 32;
const CHUNK_SAMPLES: usize = 25;
const SAMPLE_MASK: u16 = 0x03ff;
const PADDING_MASK: u8 = 0xfc;

/// A frame size the driver can deliver: 1 to 4224 by 1 to 3136.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    width: u32,
    height: u32,
}

impl Geometry {
    /// A geometry of `width` by `height` samples.
    ///
    /// # Errors
    ///
    /// [`Ip3yError::Geometry`] when either side is zero or above the
    /// driver's maximum.
    pub fn new(width: u32, height: u32) -> Result<Self, Ip3yError> {
        if (1..=MAX_WIDTH).contains(&width) && (1..=MAX_HEIGHT).contains(&height) {
            Ok(Self { width, height })
        } else {
            Err(Ip3yError::Geometry)
        }
    }

    /// Samples per row.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Rows per frame.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The driver's line length: 64 bytes for every 50 samples, rounded up.
    pub fn bytes_per_line(&self) -> usize {
        (self.width as usize).div_ceil(50) * 64
    }

    /// The payload size of one frame: the line length times the height.
    pub fn size_image(&self) -> usize {
        self.bytes_per_line() * self.height as usize
    }
}

/// The dequeued plane's metadata, as `VIDIOC_DQBUF` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plane {
    pub flags: u32,
    pub length: usize,
    pub data_offset: usize,
    pub bytes_used: usize,
}

/// Why a plane is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ip3yError {
    /// The geometry is outside the driver's range.
    Geometry,
    /// The driver flagged the buffer with `V4L2_BUF_FLAG_ERROR`.
    Completion,
    /// The plane's extent disagrees with the mapping or the geometry, or a
    /// row or output buffer is out of range.
    Extent,
}

/// One validated `ip3y` payload: exactly `size_image` bytes.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    geom: Geometry,
    data: &'a [u8],
}

/// The geometry and the payload's length only: a frame's bytes never reach
/// a log.
impl std::fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("geom", &self.geom)
            .field("len", &self.data.len())
            .finish()
    }
}

impl<'a> Frame<'a> {
    // Adapted from 1379-stage-a/fixture/src/ip3y.rs:45-71, with its fixed
    // 640x480 reference layout replaced by `Geometry`.

    /// The payload of `plane` within `mapped`, checked against `geom`.
    ///
    /// # Errors
    ///
    /// [`Ip3yError::Completion`] when the plane carries the error flag, and
    /// [`Ip3yError::Extent`] unless `data_offset <= bytes_used <= length <=
    /// mapped.len()` and `bytes_used - data_offset` is the geometry's
    /// `size_image`.
    pub fn from_plane(geom: Geometry, plane: Plane, mapped: &'a [u8]) -> Result<Self, Ip3yError> {
        if plane.flags & V4L2_BUF_FLAG_ERROR != 0 {
            return Err(Ip3yError::Completion);
        }
        if plane.length > mapped.len()
            || plane.bytes_used > plane.length
            || plane.bytes_used.checked_sub(plane.data_offset) != Some(geom.size_image())
        {
            return Err(Ip3yError::Extent);
        }
        Ok(Self {
            geom,
            data: &mapped[plane.data_offset..plane.bytes_used],
        })
    }

    /// The geometry the frame was checked against.
    pub fn geometry(&self) -> Geometry {
        self.geom
    }

    /// The sample at `row`, `column`, or `None` outside the frame.
    pub fn sample(&self, row: usize, column: usize) -> Option<u16> {
        if row >= self.geom.height as usize || column >= self.geom.width as usize {
            return None;
        }
        Some(self.at(row * self.geom.bytes_per_line(), column))
    }

    /// Writes row `row` into `out`, one sample per element.
    ///
    /// # Errors
    ///
    /// [`Ip3yError::Extent`], with `out` untouched, when `row` is not below
    /// the height or `out.len()` is not the width.
    pub fn unpack_row(&self, row: usize, out: &mut [u16]) -> Result<(), Ip3yError> {
        if row >= self.geom.height as usize || out.len() != self.geom.width as usize {
            return Err(Ip3yError::Extent);
        }
        let start = row * self.geom.bytes_per_line();
        for (column, slot) in out.iter_mut().enumerate() {
            *slot = self.at(start, column);
        }
        Ok(())
    }

    /// The number of chunks in the frame whose six padding bits are not all
    /// zero. The padding is counted, never decoded into a sample.
    pub fn padding_chunks(&self) -> u32 {
        let count = self
            .data
            .chunks_exact(CHUNK_BYTES)
            .filter(|chunk| chunk[CHUNK_BYTES - 1] & PADDING_MASK != 0)
            .count();
        // At most 170 chunks per row times 3136 rows, far below u32::MAX.
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// The sample at `column` of the row starting at byte `start`. The
    /// caller has checked both against the geometry.
    fn at(&self, start: usize, column: usize) -> u16 {
        let bit = (column % CHUNK_SAMPLES) * 10;
        let byte = start + (column / CHUNK_SAMPLES) * CHUNK_BYTES + bit / 8;
        let window = u16::from_le_bytes([self.data[byte], self.data[byte + 1]]);
        (window >> (bit % 8)) & SAMPLE_MASK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::SplitMix64;

    const WIDTHS: [u32; 9] = [1, 25, 26, 50, 51, 640, 650, 651, 4224];

    /// Packs `samples[..width]` into one row: sample `i` at bit
    /// `(i / 25) * 256 + (i % 25) * 10` of the row's little-endian bytes,
    /// with each chunk's six padding bits zeroed.
    fn pack_row(width: usize, samples: &[u16], out: &mut [u8]) {
        out.fill(0);
        for (i, &value) in samples[..width].iter().enumerate() {
            let bit = (i / CHUNK_SAMPLES) * 256 + (i % CHUNK_SAMPLES) * 10;
            let shifted = u32::from(value & SAMPLE_MASK) << (bit % 8);
            for (k, byte) in shifted.to_le_bytes()[..2].iter().enumerate() {
                out[bit / 8 + k] |= byte;
            }
        }
        for chunk in out.chunks_exact_mut(CHUNK_BYTES) {
            chunk[CHUNK_BYTES - 1] &= !PADDING_MASK;
        }
    }

    const OFFSET: usize = 8;

    /// A mapping holding `samples` (row-major) after an `OFFSET`-byte lead
    /// of `0xff`, with 16 bytes of `0xff` slack, and its plane.
    fn build(geom: Geometry, samples: &[u16]) -> (Vec<u8>, Plane) {
        let width = geom.width() as usize;
        let bpl = geom.bytes_per_line();
        let mut mapped = vec![0xff; OFFSET + geom.size_image() + 16];
        for (row, line) in samples.chunks_exact(width).enumerate() {
            let start = OFFSET + row * bpl;
            pack_row(width, line, &mut mapped[start..start + bpl]);
        }
        let plane = Plane {
            flags: 0,
            length: mapped.len(),
            data_offset: OFFSET,
            bytes_used: OFFSET + geom.size_image(),
        };
        (mapped, plane)
    }

    fn random_samples(rng: &mut SplitMix64, count: usize) -> Vec<u16> {
        (0..count)
            .map(|_| u16::try_from(rng.next_u64() >> 54).expect("10 bits"))
            .collect()
    }

    /// Every sample decodes to `samples` through `sample` and `unpack_row`.
    fn assert_round_trip(frame: &Frame<'_>, samples: &[u16]) {
        let geom = frame.geometry();
        let width = geom.width() as usize;
        let mut out = vec![0; width];
        for (row, line) in samples.chunks_exact(width).enumerate() {
            for (column, &value) in line.iter().enumerate() {
                assert_eq!(
                    frame.sample(row, column),
                    Some(value),
                    "{geom:?} {row} {column}"
                );
            }
            assert_eq!(frame.sample(row, width), None);
            frame.unpack_row(row, &mut out).expect("row in range");
            assert_eq!(out, line, "{geom:?} row {row}");
        }
        assert_eq!(frame.sample(geom.height() as usize, 0), None);
    }

    #[test]
    fn stage_a_anchored_bytes_decode() {
        // Bytes from 1379-stage-a/fixture/src/ip3y_tests.rs:25-44.
        let mut data = vec![0; 400_000];
        data[..8].fill(0xff);
        data[8..13].copy_from_slice(&[0x01, 0x08, 0x00, 0xe0, 0xff]);
        data[8 + 832] = 7;
        data[8 + 817..8 + 819].copy_from_slice(&[0xf0, 0xc0]);
        let geom = Geometry::new(640, 480).expect("reference geometry");
        let plane = Plane {
            flags: 0,
            length: 399_500,
            data_offset: 8,
            bytes_used: 399_368,
        };
        let frame = Frame::from_plane(geom, plane, &data).expect("complete payload");
        assert_eq!(
            (0..4).map(|i| frame.sample(0, i)).collect::<Vec<_>>(),
            vec![Some(1), Some(2), Some(512), Some(1023)]
        );
        assert_eq!(
            (frame.sample(1, 0), frame.sample(0, 639)),
            (Some(7), Some(15))
        );
        assert_eq!((frame.sample(0, 640), frame.sample(480, 0)), (None, None));
        assert_eq!(
            (frame.sample(usize::MAX, 0), frame.sample(0, usize::MAX)),
            (None, None)
        );
        assert_eq!(
            (
                frame.sample(usize::MAX, usize::MAX),
                frame.unpack_row(usize::MAX, &mut [0; 640])
            ),
            (None, Err(Ip3yError::Extent))
        );
    }

    #[test]
    fn sample_25_starts_the_second_chunk() {
        let width = 640;
        let mut samples = vec![0; width];
        samples[24] = 1023;
        samples[25] = 1;
        samples[49] = 511;
        samples[50] = 512;
        let geom = Geometry::new(640, 1).expect("geometry");
        let (mapped, plane) = build(geom, &samples);
        let row = &mapped[OFFSET..];
        assert_eq!(
            &row[28..38],
            &[0x00, 0x00, 0xff, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(&row[64..67], &[0x00, 0x02, 0x00]);
        let frame = Frame::from_plane(geom, plane, &mapped).expect("complete payload");
        assert_eq!(
            (frame.sample(0, 24), frame.sample(0, 25)),
            (Some(1023), Some(1))
        );
        assert_eq!(
            (frame.sample(0, 49), frame.sample(0, 50)),
            (Some(511), Some(512))
        );
    }

    #[test]
    fn geometry_matches_the_driver_rule() {
        // `(width + 49) / 50 * 64` for each of `WIDTHS`, written out so the
        // check does not reuse the code under test.
        let expected = [64, 64, 64, 64, 128, 832, 832, 896, 5440];
        for (width, bpl) in WIDTHS.into_iter().zip(expected) {
            let geom = Geometry::new(width, 3).expect("geometry");
            assert_eq!(geom.bytes_per_line(), bpl, "width {width}");
            assert_eq!(geom.size_image(), bpl * 3, "width {width}");
            assert_eq!((geom.width(), geom.height()), (width, 3));
        }
        let reference = Geometry::new(640, 480).expect("reference geometry");
        assert_eq!(
            (reference.bytes_per_line(), reference.size_image()),
            (832, 399_360)
        );
    }

    #[test]
    fn edge_widths_round_trip() {
        let mut rng = SplitMix64(0x4544_4745_5749_4454);
        for width in WIDTHS {
            let geom = Geometry::new(width, 3).expect("geometry");
            let samples = random_samples(&mut rng, width as usize * 3);
            let (mapped, plane) = build(geom, &samples);
            let frame = Frame::from_plane(geom, plane, &mapped).expect("complete payload");
            assert_round_trip(&frame, &samples);
            assert_eq!(frame.padding_chunks(), 0, "width {width}");
        }
    }

    #[test]
    fn padding_is_counted_per_frame_not_stored() {
        let mut rng = SplitMix64(0x5041_4444_494E_4721);
        for width in WIDTHS {
            let geom = Geometry::new(width, 3).expect("geometry");
            let samples = random_samples(&mut rng, width as usize * 3);
            let (mut mapped, plane) = build(geom, &samples);
            // The six padding bits of each chunk's last byte, spelled
            // independently of the decoder's mask.
            for chunk in mapped[OFFSET..OFFSET + geom.size_image()].chunks_exact_mut(CHUNK_BYTES) {
                chunk[CHUNK_BYTES - 1] |= 0xfc;
            }
            let frame = Frame::from_plane(geom, plane, &mapped).expect("complete payload");
            let chunks_per_row = geom.bytes_per_line() / CHUNK_BYTES;
            assert_eq!(
                frame.padding_chunks() as usize,
                chunks_per_row * 3,
                "width {width}"
            );
            assert_round_trip(&frame, &samples);

            // Only the lowest padding bit, 0x04, in one chunk.
            let (mut mapped, plane) = build(geom, &samples);
            mapped[OFFSET + CHUNK_BYTES - 1] |= 0x04;
            let frame = Frame::from_plane(geom, plane, &mapped).expect("complete payload");
            assert_eq!(frame.padding_chunks(), 1, "width {width}");
            assert_round_trip(&frame, &samples);
        }
    }

    #[test]
    fn frame_debug_prints_the_geometry_and_length_only() {
        let geom = Geometry::new(25, 1).expect("geometry");
        let samples = vec![0x2ab; 25];
        let (mapped, plane) = build(geom, &samples);
        let frame = Frame::from_plane(geom, plane, &mapped).expect("complete payload");
        let shown = format!("{frame:?}");
        assert!(
            shown.contains("width: 25") && shown.contains("height: 1"),
            "{shown}"
        );
        assert!(
            shown.contains(&format!("len: {}", geom.size_image())),
            "{shown}"
        );
        assert!(!shown.contains('['), "payload bytes printed: {shown}");
    }

    #[test]
    fn extent_and_completion_refuse() {
        // Adapted from 1379-stage-a/fixture/src/ip3y_tests.rs:48-132.
        for (width, height) in [(0, 480), (4225, 480), (640, 0), (640, 3137), (0, 0)] {
            assert_eq!(
                Geometry::new(width, height),
                Err(Ip3yError::Geometry),
                "{width}x{height}"
            );
        }
        assert!(Geometry::new(MAX_WIDTH, MAX_HEIGHT).is_ok());

        let geom = Geometry::new(640, 480).expect("reference geometry");
        let bytes = vec![0; 400_000];
        let good = Plane {
            flags: 0,
            length: 399_500,
            data_offset: 8,
            bytes_used: 399_368,
        };
        assert!(Frame::from_plane(geom, good, &bytes).is_ok());
        let flagged = Plane {
            flags: V4L2_BUF_FLAG_ERROR,
            ..good
        };
        assert_eq!(
            Frame::from_plane(geom, flagged, &bytes).unwrap_err(),
            Ip3yError::Completion
        );
        for plane in [
            Plane {
                data_offset: 399_369,
                ..good
            },
            Plane {
                data_offset: usize::MAX,
                ..good
            },
            Plane {
                length: 400_001,
                ..good
            },
            Plane {
                length: 399_367,
                ..good
            },
            Plane {
                bytes_used: 399_367,
                ..good
            },
            Plane {
                bytes_used: 399_369,
                ..good
            },
            // One byte short and one byte long, with a consistent extent.
            Plane {
                data_offset: 0,
                bytes_used: 399_359,
                ..good
            },
            Plane {
                data_offset: 0,
                bytes_used: 399_361,
                ..good
            },
        ] {
            assert_eq!(
                Frame::from_plane(geom, plane, &bytes).unwrap_err(),
                Ip3yError::Extent,
                "{plane:?}"
            );
        }
        let short = &bytes[..399_367];
        assert_eq!(
            Frame::from_plane(geom, good, short).unwrap_err(),
            Ip3yError::Extent
        );

        let frame = Frame::from_plane(geom, good, &bytes).expect("complete payload");
        let mut out = vec![9; 640];
        assert_eq!(frame.unpack_row(480, &mut out), Err(Ip3yError::Extent));
        assert_eq!(frame.unpack_row(0, &mut out[..639]), Err(Ip3yError::Extent));
        let mut long = vec![9; 641];
        assert_eq!(frame.unpack_row(0, &mut long), Err(Ip3yError::Extent));
        assert_eq!(frame.unpack_row(0, &mut []), Err(Ip3yError::Extent));
        assert!(
            out.iter().chain(&long).all(|&v| v == 9),
            "refused rows write nothing"
        );
    }

    #[test]
    fn property_random_frames_round_trip() {
        let mut rng = SplitMix64(0x4232_4C41_4252_4731);
        for _ in 0..64 {
            let width = u32::try_from(1 + rng.next_u64() % 300).expect("width");
            let height = u32::try_from(1 + rng.next_u64() % 300).expect("height");
            let geom = Geometry::new(width, height).expect("geometry");
            let samples = random_samples(&mut rng, width as usize * height as usize);
            let (mapped, plane) = build(geom, &samples);
            let frame = Frame::from_plane(geom, plane, &mapped).expect("complete payload");
            assert_round_trip(&frame, &samples);
        }
    }
}
