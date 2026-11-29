// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The memfd the RGB helper writes its frames into, descriptor 4, sealed
//! against resizing before the spawn and against writing once the helper
//! has exited, and the parser the worker reads it with after that seal.
//!
//! The layout, little-endian: a 64-byte header (`B2LABRG1`, version 1,
//! header length 64, contract id, frames written, width, height, Y stride,
//! UV stride, bytes per frame, 16 zero bytes), then per frame a 64-byte
//! record (sequence, status, `CLOCK_MONOTONIC` timestamp in nanoseconds, 16
//! zero bytes, SHA-256 of the frame bytes) followed by the NV12 frame. In
//! file order each frame's sequence is greater than the one before it.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::time::Duration;

use crate::operation::RgbMode;
use crate::sha256;

/// The contract id every helper contract carries.
pub const CONTRACT_ID: u64 = 0x4232_4C41_4252_4731;
/// The first eight bytes of the memfd.
pub const MAGIC: [u8; 8] = *b"B2LABRG1";
/// The only layout version this rung knows.
pub const VERSION: u32 = 1;
/// The header's bytes.
pub const HEADER_LEN: usize = 64;
/// The bytes of one frame record, the frame not counted.
pub const RECORD_LEN: usize = 64;
/// The most frames one contract asks for: the operation line's
/// `rgb-frames` maximum.
pub const MAX_FRAMES: u32 = 64;
/// The seals the memfd carries before the spawn: its size is fixed, its
/// contents are the helper's to write, and the set stays open so that the
/// launcher can add [`EXIT_SEALS`] after the exit. The read-back accepts
/// these, or these and `F_SEAL_EXEC` (see `seals_accepted`).
pub const SEALS: i32 = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
/// The seals [`OutputMemfd::parse`] adds before it reads a byte, once the
/// helper has exited: no holder of the file can then write it, map it
/// writable or change its seals.
pub const EXIT_SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
const NAME: &CStr = c"book2-lab-rgb";

/// Whether `F_GET_SEALS` read back the seals the memfd must carry:
/// exactly [`SEALS`], or [`SEALS`] and `F_SEAL_EXEC`. With the sysctl
/// `vm.memfd_noexec` at 1 or more, the kernel adds `MFD_NOEXEC_SEAL` to a
/// memfd created without an exec flag (`check_sysctl_memfd_noexec` in
/// `mm/memfd.c`), and with it `F_SEAL_EXEC`; any other bit, or a failed read
/// (-1), refuses.
pub(crate) fn seals_accepted(seals: i32) -> bool {
    seals == SEALS || seals == SEALS | libc::F_SEAL_EXEC
}

/// Whether `F_GET_SEALS` read back a frozen file after [`EXIT_SEALS`]: all
/// of [`SEALS`] and [`EXIT_SEALS`], and besides them at most `F_SEAL_EXEC`
/// and `F_SEAL_FUTURE_WRITE`, which only forbid more and which the helper
/// may have added itself (adding `F_SEAL_EXEC` to an executable memfd also
/// adds `F_SEAL_FUTURE_WRITE`, `mm/memfd.c:291-292`). A failed read (-1)
/// refuses.
pub(crate) fn frozen_accepted(seals: i32) -> bool {
    let required = SEALS | EXIT_SEALS;
    let allowed = required | libc::F_SEAL_EXEC | libc::F_SEAL_FUTURE_WRITE;
    seals >= 0 && seals & required == required && seals & !allowed == 0
}

/// One frame the helper reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub sequence: u32,
    /// `CLOCK_MONOTONIC` nanoseconds, as the helper reports it. The pinned
    /// driver stamps a buffer when it services the completion's interrupt
    /// (ipu3-cio2.c:558, :586), not when the frame completed. Recorded,
    /// never compared.
    pub timestamp: u64,
    /// SHA-256 of the frame bytes, checked against them.
    pub digest: [u8; 32],
}

/// What one helper run is asked for; its fields become the helper's argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperContract {
    /// Always [`CONTRACT_ID`] in an operation.
    pub id: u64,
    pub mode: RgbMode,
    /// The frame budget, 1 to [`MAX_FRAMES`].
    pub frames: u32,
    pub deadline: Duration,
}

impl HelperContract {
    /// Width, height, Y stride and UV stride of the mode's NV12 frames.
    pub fn dimensions(&self) -> [u32; 4] {
        match self.mode {
            RgbMode::Sim1280x960 | RgbMode::Unit1280x960 => [1280, 960, 1280, 1280],
            RgbMode::Unit640x480 => [640, 480, 640, 640],
        }
    }

    /// The bytes of one NV12 frame: the Y plane, then the half-height UV
    /// plane.
    pub fn bytes_per_frame(&self) -> usize {
        let [_, height, y_stride, uv_stride] = self.dimensions().map(|value| value as usize);
        y_stride * height + uv_stride * height / 2
    }

    /// The offset of frame `index`'s record.
    pub fn record_offset(&self, index: usize) -> usize {
        HEADER_LEN + index * (RECORD_LEN + self.bytes_per_frame())
    }

    /// The memfd's size: the header and the whole frame budget.
    pub fn total_bytes(&self) -> usize {
        self.record_offset(self.frames as usize)
    }
}

/// The helper's output memfd, sized for its contract and sealed.
#[derive(Debug)]
pub struct OutputMemfd {
    file: File,
    size: usize,
}

impl OutputMemfd {
    /// A `book2-lab-rgb` memfd of [`HelperContract::total_bytes`], sealed
    /// with [`SEALS`] and read back. It is not yet sealed against writing:
    /// [`OutputMemfd::parse`] adds that once the helper has exited.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a frame budget outside 1 to [`MAX_FRAMES`]; the
    /// error of `memfd_create`, `ftruncate` or `F_ADD_SEALS`; `Other` when
    /// `F_GET_SEALS` reads back anything but [`SEALS`], alone or with
    /// `F_SEAL_EXEC`.
    pub fn create(contract: &HelperContract) -> io::Result<Self> {
        if !(1..=MAX_FRAMES).contains(&contract.frames) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "helper frame budget {} is not 1 to {MAX_FRAMES}",
                    contract.frames
                ),
            ));
        }
        // SAFETY: NAME is a NUL-terminated string that outlives the call.
        let fd = unsafe {
            libc::memfd_create(NAME.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: memfd_create returned a new descriptor that nothing else
        // owns.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let size = contract.total_bytes();
        file.set_len(size as u64)?;
        // SAFETY: F_ADD_SEALS takes an int seal mask and no pointers.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let memfd = Self { file, size };
        let seals = memfd.seals();
        if !seals_accepted(seals) {
            return Err(io::Error::other(format!(
                "helper memfd seals read back as {seals:#x}, not {SEALS:#x}"
            )));
        }
        Ok(memfd)
    }

    /// The seals `F_GET_SEALS` reads, or -1 when it fails.
    pub fn seals(&self) -> i32 {
        // SAFETY: F_GET_SEALS takes no argument and only reads.
        unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GET_SEALS) }
    }

    /// The size the memfd was created and sealed with.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Adds [`EXIT_SEALS`] and reads the seals back. Run only once the
    /// helper has exited: from then on a write through any descriptor of
    /// the file fails with `EPERM`, as does a new writable shared mapping
    /// (`shmem_write_begin`, `mm/shmem.c:3282-3285`; `check_write_seal`,
    /// `mm/memfd.c:374-394`), and no seal can be added.
    ///
    /// # Errors
    ///
    /// The error of `F_ADD_SEALS`: `EBUSY` while a writable shared mapping
    /// of the file exists or a page stays pinned (`memfd_add_seals`,
    /// `mm/memfd.c:294-303`), `EPERM` when `F_SEAL_SEAL` is already set
    /// (`:283-286`); `Other` when the read-back is not a frozen file.
    fn freeze(&self) -> io::Result<()> {
        // SAFETY: F_ADD_SEALS takes an int seal mask and no pointers.
        if unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_ADD_SEALS, EXIT_SEALS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let seals = self.seals();
        if !frozen_accepted(seals) {
            return Err(io::Error::other(format!(
                "helper memfd seals read back as {seals:#x} after the exit seals"
            )));
        }
        Ok(())
    }

    /// The frames the helper wrote, every field checked against `contract`
    /// and every digest against its frame bytes. Call this only after the
    /// helper has exited, as [`run_helper`](super::spawn::run_helper)'s
    /// outcomes are: before it reads one byte it seals the file against
    /// writing and further sealing, so the bytes it checks are the bytes
    /// that stay, whoever else still holds the file.
    ///
    /// # Errors
    ///
    /// The error of the exit seal (see `freeze`), before anything is read;
    /// `InvalidData` when the size, a header field, the frame count (0 or
    /// above the budget), a record's status or zero bytes, or a digest
    /// differs from what `contract` makes, or when a frame's sequence is
    /// not greater than the one before it in file order (gaps are allowed
    /// and timestamps are not compared); the error of a read.
    pub fn parse(self, contract: &HelperContract) -> io::Result<Vec<Frame>> {
        self.freeze()?;
        if self.size != contract.total_bytes() || self.file.metadata()?.len() != self.size as u64 {
            return Err(invalid("size"));
        }
        let mut header = [0; HEADER_LEN];
        self.file.read_exact_at(&mut header, 0)?;
        if header[..8] != MAGIC {
            return Err(invalid("magic"));
        }
        if u32_at(&header, 8) != VERSION {
            return Err(invalid("version"));
        }
        if u32_at(&header, 12) as usize != HEADER_LEN {
            return Err(invalid("header length"));
        }
        if u64_at(&header, 16) != contract.id {
            return Err(invalid("contract id"));
        }
        let written = u32_at(&header, 24);
        if !(1..=contract.frames).contains(&written) {
            return Err(invalid("frame count"));
        }
        let dimensions = [28, 32, 36, 40].map(|at| u32_at(&header, at));
        if dimensions != contract.dimensions() {
            return Err(invalid("dimensions"));
        }
        let bytes_per_frame = contract.bytes_per_frame();
        if u32_at(&header, 44) as usize != bytes_per_frame {
            return Err(invalid("bytes per frame"));
        }
        if header[48..] != [0; 16] {
            return Err(invalid("header reserved bytes"));
        }
        let mut bytes = vec![0; bytes_per_frame];
        let mut frames: Vec<Frame> = Vec::with_capacity(written as usize);
        for index in 0..written as usize {
            let at = contract.record_offset(index);
            let mut record = [0; RECORD_LEN];
            self.file.read_exact_at(&mut record, at as u64)?;
            if u32_at(&record, 4) != 0 {
                return Err(invalid("frame status"));
            }
            if record[16..32] != [0; 16] {
                return Err(invalid("record reserved bytes"));
            }
            self.file
                .read_exact_at(&mut bytes, (at + RECORD_LEN) as u64)?;
            let digest = sha256::digest(&bytes);
            if record[32..] != digest {
                return Err(invalid("frame digest"));
            }
            let sequence = u32_at(&record, 0);
            if frames.last().is_some_and(|last| sequence <= last.sequence) {
                return Err(invalid("sequence"));
            }
            frames.push(Frame {
                sequence,
                timestamp: u64_at(&record, 8),
                digest,
            });
        }
        Ok(frames)
    }
}

impl AsFd for OutputMemfd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("helper output: {what}"))
}

/// The `u32` at `at`; the callers' offsets lie inside their fixed buffers.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut value = [0; 4];
    value.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(value)
}

/// The `u64` at `at`; the callers' offsets lie inside their fixed buffers.
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(value)
}

#[cfg(test)]
mod tests {
    use super::{HelperContract, OutputMemfd, CONTRACT_ID, HEADER_LEN, RECORD_LEN};
    use crate::helper::tests::write_output;
    use crate::operation::RgbMode;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::FileExt;
    use std::time::Duration;

    #[test]
    fn seal_readback_accepts_the_seals_and_the_kernels_exec_seal_only() {
        use super::seals_accepted;
        let size = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
        assert!(seals_accepted(size));
        assert!(seals_accepted(size | libc::F_SEAL_EXEC));
        // A write seal before the spawn would stop the helper writing, and
        // a seal on sealing would stop the launcher's write seal after it.
        assert!(!seals_accepted(size | libc::F_SEAL_WRITE));
        assert!(!seals_accepted(size | libc::F_SEAL_SEAL));
        assert!(!seals_accepted(libc::F_SEAL_GROW));
        assert!(!seals_accepted(-1));

        use super::frozen_accepted;
        let frozen = size | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
        assert!(frozen_accepted(frozen));
        assert!(frozen_accepted(frozen | libc::F_SEAL_EXEC));
        assert!(frozen_accepted(frozen | libc::F_SEAL_FUTURE_WRITE));
        assert!(!frozen_accepted(frozen & !libc::F_SEAL_WRITE));
        assert!(!frozen_accepted(frozen & !libc::F_SEAL_SEAL));
        assert!(!frozen_accepted(frozen & !libc::F_SEAL_GROW));
        assert!(!frozen_accepted(frozen | 0x100));
        assert!(!frozen_accepted(-1));
    }

    #[test]
    fn creation_seals_only_the_size() {
        let memfd = OutputMemfd::create(&CONTRACT).unwrap();
        let seals = memfd.seals();
        assert_eq!(
            seals & !libc::F_SEAL_EXEC,
            libc::F_SEAL_GROW | libc::F_SEAL_SHRINK,
            "seals {seals:#x}"
        );
    }

    /// A shared mapping of the first page of `file`, `PROT_READ | PROT_WRITE`
    /// when `writable`; the error of `mmap`.
    fn map_shared(file: &File, writable: bool) -> io::Result<*mut libc::c_void> {
        let prot = if writable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        // SAFETY: a new mapping at an address the kernel picks, of a page of
        // an open file; nothing else in the process is touched.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                prot,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(at)
    }

    fn unmap(at: *mut libc::c_void) {
        // SAFETY: `at` is a 4096-byte mapping `map_shared` made, unmapped
        // once, and no reference into it is alive.
        assert_eq!(unsafe { libc::munmap(at, 4096) }, 0);
    }

    #[test]
    fn parse_seals_the_contents_against_every_holder() {
        let memfd = OutputMemfd::create(&CONTRACT).unwrap();
        let other = File::from(memfd.as_fd().try_clone_to_owned().unwrap());
        write_output(&memfd.file, &CONTRACT, 2);
        assert_eq!(memfd.parse(&CONTRACT).unwrap().len(), 2);

        // SAFETY: F_GET_SEALS takes no argument and only reads.
        let seals = unsafe { libc::fcntl(other.as_raw_fd(), libc::F_GET_SEALS) };
        let frozen =
            libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
        assert_eq!(seals & frozen, frozen, "seals {seals:#x}");
        let error = other.write_at(b"x", 0).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
        let error = map_shared(&other, true).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
        unmap(map_shared(&other, false).unwrap());
    }

    #[test]
    fn a_writable_mapping_made_before_the_seal_refuses_the_parse() {
        let memfd = OutputMemfd::create(&CONTRACT).unwrap();
        let other = File::from(memfd.as_fd().try_clone_to_owned().unwrap());
        write_output(&memfd.file, &CONTRACT, 2);
        let mapping = map_shared(&other, true).unwrap();
        let result = memfd.parse(&CONTRACT);
        unmap(mapping);
        let error = result.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBUSY), "{error}");
        // The failed seal added nothing: the file is still writable.
        other.write_at(b"x", 0).unwrap();
    }

    #[test]
    fn a_seal_the_helper_added_on_sealing_refuses_the_parse() {
        let memfd = OutputMemfd::create(&CONTRACT).unwrap();
        write_output(&memfd.file, &CONTRACT, 2);
        // SAFETY: F_ADD_SEALS takes an int seal mask and no pointers.
        let added =
            unsafe { libc::fcntl(memfd.file.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SEAL) };
        assert_eq!(added, 0, "{}", io::Error::last_os_error());
        let error = memfd.parse(&CONTRACT).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
    }

    const CONTRACT: HelperContract = HelperContract {
        id: CONTRACT_ID,
        mode: RgbMode::Unit640x480,
        frames: 2,
        deadline: Duration::from_secs(1),
    };

    /// A well-formed image of `written` frames, changed by `edit`, parsed
    /// against `contract`.
    fn image(
        contract: &HelperContract,
        written: u32,
        edit: impl FnOnce(&File),
    ) -> io::Result<Vec<super::Frame>> {
        let memfd = OutputMemfd::create(&CONTRACT).unwrap();
        write_output(&memfd.file, &CONTRACT, written);
        edit(&memfd.file);
        memfd.parse(contract)
    }

    fn put(file: &File, at: usize, bytes: &[u8]) {
        file.write_all_at(bytes, at as u64).unwrap();
    }

    #[test]
    fn malformed_output_refuses() {
        for written in [1, 2] {
            let frames = image(&CONTRACT, written, |_| {}).unwrap();
            assert_eq!(frames.len(), written as usize);
        }

        let record = CONTRACT.record_offset(1);
        let frame = record + RECORD_LEN;
        let le = |value: u32| value.to_le_bytes().to_vec();
        let cases: [(&str, usize, Vec<u8>); 18] = [
            ("magic", 0, b"B2LABRG2".to_vec()),
            ("version 2", 8, le(2)),
            ("header length 63", 12, le(63)),
            ("header length 128", 12, le(128)),
            ("contract id", 16, (CONTRACT_ID + 1).to_le_bytes().to_vec()),
            ("frames 3", 24, le(3)),
            ("frames 0", 24, le(0)),
            ("width", 28, le(1280)),
            ("height", 32, le(960)),
            ("y stride", 36, le(641)),
            ("uv stride", 40, le(641)),
            ("bytes per frame", 44, le(460_801)),
            ("header reserved first", 48, vec![1]),
            ("header reserved last", HEADER_LEN - 1, vec![1]),
            ("status", record + 4, le(1)),
            ("record reserved", record + 31, vec![1]),
            ("digest", record + 32, vec![1]),
            ("frame byte", frame + 1000, vec![1]),
        ];
        for (name, at, bytes) in cases {
            let error = image(&CONTRACT, 2, |file| put(file, at, &bytes)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}: {error}");
        }

        let other_id = HelperContract {
            id: CONTRACT_ID + 1,
            ..CONTRACT
        };
        let other_mode = HelperContract {
            mode: RgbMode::Unit1280x960,
            ..CONTRACT
        };
        let other_frames = HelperContract {
            frames: 3,
            ..CONTRACT
        };
        for contract in [other_id, other_mode, other_frames] {
            let error = image(&contract, 2, |_| {}).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{contract:?}: {error}"
            );
        }
        let one = HelperContract {
            frames: 1,
            ..CONTRACT
        };
        let error = image(&one, 2, |_| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    #[test]
    fn frame_sequences_must_increase_in_file_order() {
        let le = |value: u32| value.to_le_bytes();
        let first = CONTRACT.record_offset(0);
        let second = CONTRACT.record_offset(1);

        // Equal neighbours and a falling sequence are malformed output.
        for (name, a, b) in [
            ("equal", 5, 5),
            ("falling", 5, 3),
            ("zero after max", u32::MAX, 0),
        ] {
            let error = image(&CONTRACT, 2, |file| {
                put(file, first, &le(a));
                put(file, second, &le(b));
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}: {error}");
            assert!(error.to_string().contains("sequence"), "{name}: {error}");
        }

        // Gaps are allowed, and the first sequence may be any value.
        let frames = image(&CONTRACT, 2, |file| {
            put(file, first, &le(7));
            put(file, second, &le(100));
        })
        .unwrap();
        assert_eq!(
            frames.iter().map(|f| f.sequence).collect::<Vec<_>>(),
            [7, 100]
        );

        // Timestamps are not compared: equal ones are accepted.
        let frames = image(&CONTRACT, 2, |file| {
            put(file, first + 8, &42u64.to_le_bytes());
            put(file, second + 8, &42u64.to_le_bytes());
        })
        .unwrap();
        assert_eq!(
            frames.iter().map(|f| f.timestamp).collect::<Vec<_>>(),
            [42, 42]
        );
    }

    #[test]
    fn contract_sizes_follow_the_mode_table() {
        for (mode, bytes) in [
            (RgbMode::Sim1280x960, 1_843_200),
            (RgbMode::Unit1280x960, 1_843_200),
            (RgbMode::Unit640x480, 460_800),
        ] {
            let contract = HelperContract {
                mode,
                frames: 16,
                ..CONTRACT
            };
            assert_eq!(contract.bytes_per_frame(), bytes);
            assert_eq!(contract.total_bytes(), 64 + 16 * (64 + bytes));
        }
        for frames in [0, 65] {
            let contract = HelperContract { frames, ..CONTRACT };
            let error = OutputMemfd::create(&contract).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
}
