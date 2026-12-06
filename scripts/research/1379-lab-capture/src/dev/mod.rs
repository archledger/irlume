// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Every device access goes through [`NodeIo`]: [`sys::SysNode`] on a real
//! node, and in tests the fake driver of `fake`.
//!
//! The video queue is the multi-planar capture queue with one plane that
//! the pinned `ipu3-cio2` registers (`ipu3-cio2.c:1561` and `:1506`).

use std::fmt;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::reservation::{BindMedia, BindNode};
use crate::uapi::{
    MediaDeviceInfo, MediaLinkDesc, MediaV2Entity, MediaV2Interface, MediaV2Link, MediaV2Pad,
    MediaV2Topology, V4l2Buffer, V4l2Capability, V4l2Control, V4l2Format, V4l2MbusFramefmt,
    V4l2PixFormatMplane, V4l2Plane, V4l2QueryCtrl, V4l2RequestBuffers, V4l2SubdevFormat,
};

#[cfg(test)]
pub(crate) mod fake;
pub mod sys;

/// A UAPI mirror whose all-zero bit pattern is a valid value.
///
/// # Safety
///
/// Implement only for `#[repr(C)]` types made of integers and integer
/// arrays, as every mirror in [`crate::uapi`] is.
pub(crate) unsafe trait Zeroed: Copy {}

// SAFETY: for each impl below, the type is a `crate::uapi` mirror, which
// holds only integers, integer arrays and other such mirrors (the module's
// documented invariant), so all-zero bits are a valid value.
unsafe impl Zeroed for MediaV2Topology {}
// SAFETY: as above.
unsafe impl Zeroed for MediaV2Entity {}
// SAFETY: as above.
unsafe impl Zeroed for MediaV2Interface {}
// SAFETY: as above.
unsafe impl Zeroed for MediaV2Pad {}
// SAFETY: as above.
unsafe impl Zeroed for MediaV2Link {}
// SAFETY: as above.
unsafe impl Zeroed for MediaDeviceInfo {}
// SAFETY: as above.
unsafe impl Zeroed for MediaLinkDesc {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2Capability {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2Format {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2PixFormatMplane {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2RequestBuffers {}
// SAFETY: as above; `timestamp` is a `libc::timeval`, two integers.
unsafe impl Zeroed for V4l2Buffer {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2Plane {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2QueryCtrl {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2Control {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2MbusFramefmt {}
// SAFETY: as above.
unsafe impl Zeroed for V4l2SubdevFormat {}

/// The all-zero value of a UAPI mirror.
pub(crate) fn zeroed<T: Zeroed>() -> T {
    // SAFETY: `Zeroed` is implemented only for types whose all-zero bit
    // pattern is a valid value.
    unsafe { core::mem::zeroed() }
}

/// `ENOTTY`, the answer of a node to an ioctl its kind does not serve.
pub(crate) fn not_served<T>() -> io::Result<T> {
    Err(io::Error::from_raw_os_error(libc::ENOTTY))
}

/// The four arrays of one filling `MEDIA_IOC_G_TOPOLOGY` call.
pub struct TopologyBufs<'a> {
    pub entities: &'a mut [MediaV2Entity],
    pub interfaces: &'a mut [MediaV2Interface],
    pub pads: &'a mut [MediaV2Pad],
    pub links: &'a mut [MediaV2Link],
}

/// The plane of one buffer, as `VIDIOC_QUERYBUF` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneQuery {
    pub length: usize,
    pub mem_offset: u64,
}

/// One dequeued buffer. `plane_count` is the `length` the kernel wrote
/// back; `bytes_used` and `data_offset` are those of the first plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dequeued {
    pub index: u32,
    pub sequence: u32,
    /// `CLOCK_MONOTONIC` nanoseconds.
    pub timestamp: u64,
    pub flags: u32,
    pub plane_count: u32,
    pub bytes_used: usize,
    pub data_offset: usize,
}

/// An opaque, owned mapping of one buffer plane, bound to the node that
/// made it. Dropping it unmaps nothing: the route returns it to
/// [`NodeIo::munmap`] of that node.
#[derive(Debug)]
pub struct Mapping {
    pub(crate) target: MappingTarget,
    pub(crate) length: usize,
    /// The [`node_id`] of the node that made it.
    pub(crate) owner: u64,
}

/// A [`NodeIo::munmap`] that did not unmap: the mapping comes back to the
/// caller with the error, so the caller still holds the only handle to it.
#[derive(Debug)]
pub struct MunmapError {
    /// The mapping that was passed in, unconsumed.
    pub mapping: Mapping,
    /// Why it was not unmapped.
    pub error: io::Error,
}

impl MunmapError {
    pub(crate) fn new(mapping: Mapping, error: io::Error) -> MunmapError {
        MunmapError { mapping, error }
    }
}

/// A process-wide identity for one open node, never reused, so a
/// [`Mapping`] can name the node it belongs to across every node kind and
/// every fake simulation.
pub(crate) fn node_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What a [`Mapping`] refers to.
#[derive(Debug)]
pub(crate) enum MappingTarget {
    /// A live `mmap` of `length` bytes at this address, of buffer `index`
    /// of allocation `generation` when the offset was one `QUERYBUF`
    /// reported for that allocation, as `(index, generation)`.
    Sys {
        addr: usize,
        buffer: Option<(u32, u64)>,
    },
    /// Buffer `index` of the fake queue, from allocation `generation`.
    #[cfg(test)]
    Fake { index: u32, generation: u64 },
}

impl Mapping {
    /// The mapped length in bytes.
    #[must_use]
    pub fn length(&self) -> usize {
        self.length
    }
}

/// One open media, subdevice or video node. A method the node's kind does
/// not serve answers `ENOTTY`, as the kernel does.
pub trait NodeIo: Send {
    /// One `MEDIA_IOC_G_TOPOLOGY` call. `top` is overwritten: with `bufs`
    /// `None` the four pointers are zero and the kernel reports only the
    /// version and the counts; with `bufs` each count is set to its array's
    /// length and the kernel fills the arrays and writes the real counts.
    ///
    /// # Errors
    ///
    /// The ioctl's error; `ENOSPC` when an array is too short.
    fn topology(
        &self,
        top: &mut MediaV2Topology,
        bufs: Option<TopologyBufs<'_>>,
    ) -> io::Result<()> {
        let _ = (top, bufs);
        not_served()
    }

    /// `MEDIA_IOC_DEVICE_INFO`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn device_info(&self, info: &mut MediaDeviceInfo) -> io::Result<()> {
        let _ = info;
        not_served()
    }

    /// `MEDIA_IOC_SETUP_LINK` with `link` as the caller filled it.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn setup_link(&self, link: &mut MediaLinkDesc) -> io::Result<()> {
        let _ = link;
        not_served()
    }

    /// `VIDIOC_SUBDEV_G_FMT` of `pad`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn subdev_g_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()> {
        let _ = (which, pad, fmt);
        not_served()
    }

    /// `VIDIOC_SUBDEV_S_FMT` of `pad`; `fmt` receives the format the
    /// driver chose.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn subdev_s_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()> {
        let _ = (which, pad, fmt);
        not_served()
    }

    /// `VIDIOC_QUERYCTRL` of `q.id`.
    ///
    /// # Errors
    ///
    /// The ioctl's error; `EINVAL` for an unknown control.
    fn queryctrl(&self, q: &mut V4l2QueryCtrl) -> io::Result<()> {
        let _ = q;
        not_served()
    }

    /// `VIDIOC_G_CTRL`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn g_ctrl(&self, id: u32) -> io::Result<i32> {
        let _ = id;
        not_served()
    }

    /// `VIDIOC_S_CTRL`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn s_ctrl(&self, id: u32, value: i32) -> io::Result<()> {
        let _ = (id, value);
        not_served()
    }

    /// `VIDIOC_QUERYCAP`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn querycap(&self, cap: &mut V4l2Capability) -> io::Result<()> {
        let _ = cap;
        not_served()
    }

    /// `VIDIOC_G_FMT` of the capture queue.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn g_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
        let _ = f;
        not_served()
    }

    /// `VIDIOC_S_FMT` of the capture queue; `f` receives the format the
    /// driver chose.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn s_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
        let _ = f;
        not_served()
    }

    /// `VIDIOC_REQBUFS` of `count` MMAP buffers; the granted count.
    ///
    /// # Errors
    ///
    /// The ioctl's error; `EBUSY` while streaming or owned by another file.
    fn reqbufs(&self, count: u32) -> io::Result<u32> {
        let _ = count;
        not_served()
    }

    /// `VIDIOC_QUERYBUF` of buffer `index`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn querybuf(&self, index: u32) -> io::Result<PlaneQuery> {
        let _ = index;
        not_served()
    }

    /// A read-only shared `mmap` of one plane.
    ///
    /// # Errors
    ///
    /// The `mmap` error.
    fn mmap(&self, offset: u64, length: usize) -> io::Result<Mapping> {
        let _ = (offset, length);
        not_served()
    }

    /// A copy of the bytes of `m`, made while `m` is borrowed, in an owned
    /// buffer: no slice of the mapped memory outlives the call, so the
    /// caller may requeue the buffer as soon as this returns. The copy is
    /// refused unless `m`'s buffer is dequeued at that moment, between its
    /// dequeue and its requeue, when the device does not write it. The cost
    /// is one copy of the plane, about 400 KB for a 640x480 `ip3y` frame.
    ///
    /// # Errors
    ///
    /// `EINVAL` when `m` was made by another node; `EBUSY` when its buffer
    /// is not dequeued.
    fn copy_mapping(&self, m: &Mapping) -> io::Result<Vec<u8>> {
        let _ = m;
        not_served()
    }

    /// Unmaps `m`; the handle is consumed only by a successful unmap.
    ///
    /// # Errors
    ///
    /// A [`MunmapError`] that returns `m` with `EINVAL` when `m` was made
    /// by another node, which leaves it mapped, or with the `munmap`
    /// error.
    fn munmap(&self, m: Mapping) -> Result<(), MunmapError> {
        Err(MunmapError::new(
            m,
            io::Error::from_raw_os_error(libc::ENOTTY),
        ))
    }

    /// `VIDIOC_QBUF` of buffer `index`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn qbuf(&self, index: u32) -> io::Result<()> {
        let _ = index;
        not_served()
    }

    /// Waits up to `timeout` for a done buffer; whether one is ready.
    ///
    /// # Errors
    ///
    /// The `poll` error.
    fn poll(&self, timeout: Duration) -> io::Result<bool> {
        let _ = timeout;
        not_served()
    }

    /// `VIDIOC_DQBUF`, never blocking.
    ///
    /// # Errors
    ///
    /// The ioctl's error; `EAGAIN` when no buffer is done.
    fn dqbuf(&self) -> io::Result<Dequeued> {
        not_served()
    }

    /// `VIDIOC_STREAMON`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn streamon(&self) -> io::Result<()> {
        not_served()
    }

    /// `VIDIOC_STREAMOFF`.
    ///
    /// # Errors
    ///
    /// The ioctl's error.
    fn streamoff(&self) -> io::Result<()> {
        not_served()
    }
}

/// Opens the nodes a reservation binds.
pub trait NodeFactory {
    /// The media node bound for `bind.role`.
    ///
    /// # Errors
    ///
    /// The open or identity check error.
    fn open_media(&self, bind: &BindMedia) -> io::Result<Box<dyn NodeIo>>;

    /// The subdevice or video node bound for `bind.entity`.
    ///
    /// # Errors
    ///
    /// The open or identity check error.
    fn open_node(&self, bind: &BindNode) -> io::Result<Box<dyn NodeIo>>;

    /// Whether `path`, not followed if a symlink, names the reserved device
    /// node `(major, minor, inode)` without opening it.
    fn same_node(&self, path: &Path, major: u32, minor: u32, inode: u64) -> bool {
        fs::symlink_metadata(path).is_ok_and(|meta| {
            let rdev = meta.rdev();
            (libc::major(rdev), libc::minor(rdev), meta.ino()) == (major, minor, inode)
        })
    }
}

/// Time on `CLOCK_MONOTONIC`.
pub trait Clock {
    /// The time since the clock's epoch.
    fn now(&self) -> Duration;
}

/// The system's `CLOCK_MONOTONIC`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SysClock;

impl Clock for SysClock {
    fn now(&self) -> Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, writable timespec for the whole call.
        // CLOCK_MONOTONIC is always supported on Linux, so the call cannot
        // fail and `ts` holds the time.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        Duration::new(
            u64::try_from(ts.tv_sec).unwrap_or(0),
            u32::try_from(ts.tv_nsec).unwrap_or(0),
        )
    }
}

#[cfg(test)]
impl Clock for crate::testing::FakeClock {
    fn now(&self) -> Duration {
        crate::testing::FakeClock::now(self)
    }
}

/// Open nodes and process handles held so their descriptors stay open:
/// closing a video node would make the kernel stop its stream, and keeping
/// an unreaped helper's pidfd retains its process handle. Dropping it closes
/// them and issues no ioctl. The buffer mappings of a held burst stay
/// mapped: a [`Mapping`] unmaps nothing when dropped, and a hold never unmaps.
pub struct Parked {
    nodes: Vec<Box<dyn NodeIo>>,
    fds: Vec<OwnedFd>,
}

impl Parked {
    /// Takes ownership of `nodes`.
    #[must_use]
    pub fn new(nodes: Vec<Box<dyn NodeIo>>) -> Self {
        Self {
            nodes,
            fds: Vec::new(),
        }
    }

    /// Retains an extra owned file descriptor (such as an unreaped child's
    /// pidfd) alongside any parked device nodes.
    pub fn park_fd(&mut self, fd: OwnedFd) {
        self.fds.push(fd);
    }

    /// Moves `other`'s nodes and descriptors into `self`, leaving `other`
    /// empty, so that dropping `other` afterwards closes nothing.
    pub fn absorb(&mut self, mut other: Parked) {
        self.nodes.append(&mut other.nodes);
        self.fds.append(&mut other.fds);
    }

    /// How many device nodes are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// How many extra descriptors (such as pidfds) are held.
    #[must_use]
    pub fn fd_len(&self) -> usize {
        self.fds.len()
    }

    /// Whether neither a node nor a descriptor is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.fds.is_empty()
    }
}

impl fmt::Debug for Parked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parked")
            .field("nodes", &self.nodes.len())
            .field("fds", &self.fds.len())
            .finish()
    }
}

impl Drop for Parked {
    fn drop(&mut self) {
        // Each node's own drop closes its descriptor; nothing else runs.
        self.nodes.clear();
    }
}
