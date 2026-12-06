// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! [`SysNode`], a real device node opened by path and bound to the device
//! number and inode the reservation recorded.
//!
//! Every method builds its `#[repr(C)]` argument zeroed, fills the inputs,
//! issues one `ioctl` and maps `-1` to [`io::Error::last_os_error`].

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::{
    node_id, zeroed, Dequeued, Mapping, MappingTarget, MunmapError, NodeFactory, NodeIo,
    PlaneQuery, TopologyBufs,
};
use crate::reservation::{BindMedia, BindNode};
use crate::uapi::{
    MediaDeviceInfo, MediaLinkDesc, MediaV2Topology, V4l2Buffer, V4l2Capability, V4l2Control,
    V4l2Format, V4l2MbusFramefmt, V4l2PixFormatMplane, V4l2Plane, V4l2QueryCtrl,
    V4l2RequestBuffers, V4l2SubdevFormat, MEDIA_IOC_DEVICE_INFO, MEDIA_IOC_G_TOPOLOGY,
    MEDIA_IOC_SETUP_LINK, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_MEMORY_MMAP, VIDIOC_DQBUF,
    VIDIOC_G_CTRL, VIDIOC_G_FMT, VIDIOC_QBUF, VIDIOC_QUERYBUF, VIDIOC_QUERYCAP, VIDIOC_QUERYCTRL,
    VIDIOC_REQBUFS, VIDIOC_STREAMOFF, VIDIOC_STREAMON, VIDIOC_SUBDEV_G_FMT, VIDIOC_SUBDEV_S_FMT,
    VIDIOC_S_CTRL, VIDIOC_S_FMT,
};

/// A character device number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Devnum {
    pub major: u32,
    pub minor: u32,
}

/// An open device node.
#[derive(Debug)]
pub struct SysNode {
    fd: OwnedFd,
    /// This node's [`node_id`], which its mappings carry.
    id: u64,
    /// The buffers of its MMAP queue this process holds dequeued.
    buffers: Mutex<Buffers>,
}

/// Which buffers of a node's MMAP capture queue the process holds, so a
/// mapped plane is copied only while the device cannot write it. Each
/// change is made before its ioctl, under the node's lock, so a copy never
/// overlaps a QBUF of its buffer; a failed QBUF, STREAMOFF or REQBUFS
/// still clears, which only refuses more copies.
#[derive(Debug, Default)]
struct Buffers {
    /// Advanced by every REQBUFS: a mapping of an earlier allocation, whose
    /// memory vb2 freed or orphaned (`vb2_core_reqbufs`), is never copied.
    generation: u64,
    /// The `mem_offset` QUERYBUF reported for each index of this
    /// allocation.
    offsets: Vec<(u64, u32)>,
    /// The indexes a successful DQBUF returned that no QBUF, STREAMOFF or
    /// REQBUFS has given back since.
    dequeued: BTreeSet<u32>,
}

impl Buffers {
    /// REQBUFS, of any count: every buffer of the old allocation is gone.
    fn reallocate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.offsets.clear();
        self.dequeued.clear();
    }

    /// STREAMOFF: no buffer counts as dequeued until the next DQBUF.
    fn stop(&mut self) {
        self.dequeued.clear();
    }

    /// QUERYBUF reported `offset` for `index`.
    fn query(&mut self, index: u32, offset: u64) {
        self.offsets.retain(|&(o, i)| i != index && o != offset);
        self.offsets.push((offset, index));
    }

    /// The `(index, generation)` of the buffer at `offset`, if QUERYBUF
    /// reported it for this allocation.
    fn at(&self, offset: u64) -> Option<(u32, u64)> {
        self.offsets
            .iter()
            .find(|&&(o, _)| o == offset)
            .map(|&(_, index)| (index, self.generation))
    }

    /// QBUF of `index`: the device may write it from now on.
    fn queue(&mut self, index: u32) {
        self.dequeued.remove(&index);
    }

    /// A successful DQBUF returned `index`.
    fn dequeue(&mut self, index: u32) {
        self.dequeued.insert(index);
    }

    /// Whether a mapping of `buffer` may be copied now: it is a buffer of
    /// this allocation, dequeued and not given back.
    fn may_copy(&self, buffer: Option<(u32, u64)>) -> bool {
        buffer.is_some_and(|(index, generation)| {
            generation == self.generation && self.dequeued.contains(&index)
        })
    }
}

/// The sysfs character device directory whose symlink/entry inode identifies
/// each live registered character device across same-devnum re-registrations.
const SYSFS_CHAR_DIR: &str = "/sys/dev/char";

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.to_string())
}

/// Reads the kernfs inode for character device `expected` under `sysfs_char`.
fn kernfs_inode(sysfs_char: &Path, expected: Devnum) -> io::Result<u64> {
    let path = sysfs_char.join(format!("{}:{}", expected.major, expected.minor));
    Ok(fs::metadata(path)?.ino())
}

impl SysNode {
    /// Opens `path` with `O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK` and
    /// keeps it only when `fstat` reports a character device numbered
    /// `expected` whose `/sys/dev/char/<major>:<minor>` kernfs inode equals
    /// `inode` both before and after opening.
    ///
    /// # Errors
    ///
    /// The `open`, `fstat` or sysfs error, or `InvalidInput` when the node
    /// is not the expected one; the descriptor is then closed.
    pub fn open(path: &CStr, expected: Devnum, inode: u64) -> io::Result<SysNode> {
        Self::open_in(path, expected, inode, Path::new(SYSFS_CHAR_DIR))
    }

    /// As [`SysNode::open`], reading the kernfs entry from `sysfs_char`.
    ///
    /// # Errors
    ///
    /// As [`SysNode::open`], mapping a missing or mismatched kernfs entry to
    /// `InvalidInput`.
    pub fn open_in(
        path: &CStr,
        expected: Devnum,
        inode: u64,
        sysfs_char: &Path,
    ) -> io::Result<SysNode> {
        let before = kernfs_inode(sysfs_char, expected)
            .map_err(|_| invalid("kernfs device entry unavailable before open"))?;
        if before != inode {
            return Err(invalid("kernfs inode differs from the reservation"));
        }
        let flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        // SAFETY: `path` is a NUL-terminated string that outlives the call.
        let raw = unsafe { libc::open(path.as_ptr(), flags) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `open` succeeded, so `raw` is an open descriptor that
        // nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `libc::stat` is plain integers, so all-zero is valid.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: `fd` is open for the call and `st` is a writable stat.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFCHR {
            return Err(invalid("not a character device"));
        }
        let devnum = Devnum {
            major: libc::major(st.st_rdev),
            minor: libc::minor(st.st_rdev),
        };
        if devnum != expected {
            return Err(invalid("device number differs from the reservation"));
        }
        let after = kernfs_inode(sysfs_char, expected)
            .map_err(|_| invalid("kernfs device entry unavailable after open"))?;
        if after != inode {
            return Err(invalid("kernfs inode changed during open"));
        }
        Ok(SysNode {
            fd,
            id: node_id(),
            buffers: Mutex::default(),
        })
    }

    fn buffers(&self) -> MutexGuard<'_, Buffers> {
        self.buffers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One `ioctl(fd, request, arg)`.
    fn ioctl<T>(&self, request: u32, arg: &mut T) -> io::Result<()> {
        // SAFETY: `arg` is a live, exclusively borrowed `#[repr(C)]` value
        // of the type whose size `request` encodes (the UAPI mirrors pin
        // each request against its type), so the kernel reads and writes
        // only inside it. Pointers inside `arg` are the caller's to keep
        // valid; the methods below set them to live buffers.
        let rc = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                request as libc::Ioctl,
                core::ptr::from_mut(arg).cast::<libc::c_void>(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// A one-plane MMAP capture buffer argument for `index`; `plane`
    /// receives the plane the kernel writes. `memory` is set for every
    /// call, as the API asks applications to set it in accordance with the
    /// I/O method (`buffer.rst:246-248` at Linux `988117cc`).
    fn buffer(index: u32, plane: &mut V4l2Plane) -> V4l2Buffer {
        let mut buf: V4l2Buffer = zeroed();
        buf.index = index;
        buf.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        buf.memory = V4L2_MEMORY_MMAP;
        buf.length = 1;
        buf.set_planes(plane);
        buf
    }

    fn stream(&self, request: u32) -> io::Result<()> {
        let mut kind = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE as libc::c_int;
        self.ioctl(request, &mut kind)
    }
}

/// A buffer's `timeval` in nanoseconds, saturating; a negative field
/// counts as 0.
fn timestamp_ns(tv: &libc::timeval) -> u64 {
    let secs = u64::try_from(tv.tv_sec).unwrap_or(0);
    let micros = u64::try_from(tv.tv_usec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000)
        .saturating_add(micros.saturating_mul(1_000))
}

fn len_u32(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| invalid("topology array too long"))
}

impl NodeIo for SysNode {
    fn topology(
        &self,
        top: &mut MediaV2Topology,
        bufs: Option<TopologyBufs<'_>>,
    ) -> io::Result<()> {
        *top = zeroed();
        if let Some(bufs) = bufs {
            top.num_entities = len_u32(bufs.entities.len())?;
            top.ptr_entities = bufs.entities.as_mut_ptr() as u64;
            top.num_interfaces = len_u32(bufs.interfaces.len())?;
            top.ptr_interfaces = bufs.interfaces.as_mut_ptr() as u64;
            top.num_pads = len_u32(bufs.pads.len())?;
            top.ptr_pads = bufs.pads.as_mut_ptr() as u64;
            top.num_links = len_u32(bufs.links.len())?;
            top.ptr_links = bufs.links.as_mut_ptr() as u64;
            // The arrays stay borrowed until `bufs` drops at the end of
            // this block, after the call, and each count is its array's
            // length, so the kernel writes only inside them.
            return self.ioctl(MEDIA_IOC_G_TOPOLOGY, top);
        }
        self.ioctl(MEDIA_IOC_G_TOPOLOGY, top)
    }

    fn device_info(&self, info: &mut MediaDeviceInfo) -> io::Result<()> {
        *info = zeroed();
        self.ioctl(MEDIA_IOC_DEVICE_INFO, info)
    }

    fn setup_link(&self, link: &mut MediaLinkDesc) -> io::Result<()> {
        self.ioctl(MEDIA_IOC_SETUP_LINK, link)
    }

    fn subdev_g_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()> {
        let mut arg: V4l2SubdevFormat = zeroed();
        arg.which = which;
        arg.pad = pad;
        self.ioctl(VIDIOC_SUBDEV_G_FMT, &mut arg)?;
        *fmt = arg.format;
        Ok(())
    }

    fn subdev_s_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()> {
        let mut arg: V4l2SubdevFormat = zeroed();
        arg.which = which;
        arg.pad = pad;
        arg.format = *fmt;
        self.ioctl(VIDIOC_SUBDEV_S_FMT, &mut arg)?;
        *fmt = arg.format;
        Ok(())
    }

    fn queryctrl(&self, q: &mut V4l2QueryCtrl) -> io::Result<()> {
        let mut arg: V4l2QueryCtrl = zeroed();
        arg.id = q.id;
        self.ioctl(VIDIOC_QUERYCTRL, &mut arg)?;
        *q = arg;
        Ok(())
    }

    fn g_ctrl(&self, id: u32) -> io::Result<i32> {
        let mut arg: V4l2Control = zeroed();
        arg.id = id;
        self.ioctl(VIDIOC_G_CTRL, &mut arg)?;
        Ok(arg.value)
    }

    fn s_ctrl(&self, id: u32, value: i32) -> io::Result<()> {
        let mut arg = V4l2Control { id, value };
        self.ioctl(VIDIOC_S_CTRL, &mut arg)
    }

    fn querycap(&self, cap: &mut V4l2Capability) -> io::Result<()> {
        *cap = zeroed();
        self.ioctl(VIDIOC_QUERYCAP, cap)
    }

    fn g_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
        let mut arg: V4l2Format = zeroed();
        arg.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        self.ioctl(VIDIOC_G_FMT, &mut arg)?;
        *f = *arg.pix_mp();
        Ok(())
    }

    fn s_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
        let mut arg: V4l2Format = zeroed();
        arg.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        *arg.pix_mp_mut() = *f;
        self.ioctl(VIDIOC_S_FMT, &mut arg)?;
        *f = *arg.pix_mp();
        Ok(())
    }

    fn reqbufs(&self, count: u32) -> io::Result<u32> {
        let mut buffers = self.buffers();
        buffers.reallocate();
        let mut arg: V4l2RequestBuffers = zeroed();
        arg.count = count;
        arg.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        arg.memory = V4L2_MEMORY_MMAP;
        self.ioctl(VIDIOC_REQBUFS, &mut arg)?;
        Ok(arg.count)
    }

    fn querybuf(&self, index: u32) -> io::Result<PlaneQuery> {
        let mut plane: V4l2Plane = zeroed();
        let mut buf = Self::buffer(index, &mut plane);
        let mut buffers = self.buffers();
        self.ioctl(VIDIOC_QUERYBUF, &mut buf)?;
        let mem_offset = u64::from(plane.mem_offset());
        buffers.query(index, mem_offset);
        Ok(PlaneQuery {
            length: plane.length as usize,
            mem_offset,
        })
    }

    fn mmap(&self, offset: u64, length: usize) -> io::Result<Mapping> {
        let buffer = self.buffers().at(offset);
        let offset = libc::off_t::try_from(offset).map_err(|_| invalid("mmap offset"))?;
        // SAFETY: a fresh shared read-only mapping chosen by the kernel
        // (null hint) aliases no Rust object; the fd is open for the call.
        let addr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                length,
                libc::PROT_READ,
                libc::MAP_SHARED,
                self.fd.as_raw_fd(),
                offset,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Mapping {
            target: MappingTarget::Sys {
                addr: addr as usize,
                buffer,
            },
            length,
            owner: self.id,
        })
    }

    fn copy_mapping(&self, m: &Mapping) -> io::Result<Vec<u8>> {
        if m.owner != self.id {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        match m.target {
            MappingTarget::Sys { addr, buffer } => {
                // Held through the copy, so no QBUF of the buffer starts
                // before the copy ends.
                let buffers = self.buffers();
                if !buffers.may_copy(buffer) {
                    return Err(io::Error::from_raw_os_error(libc::EBUSY));
                }
                let mut out = vec![0_u8; m.length];
                // SAFETY: this node's `mmap` made `m` with `m.length`
                // readable bytes at `addr`, and they stay mapped while `m`
                // is borrowed here: only `munmap`, which consumes `m`,
                // unmaps them. The buffer is dequeued, so the device does
                // not write it, and the lock held keeps it so until the
                // copy ends. `out` is a fresh allocation of `m.length`
                // bytes, so the two regions do not overlap. No reference to
                // the mapped bytes is formed, and none outlives the call.
                unsafe {
                    core::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), m.length);
                }
                Ok(out)
            }
            #[cfg(test)]
            MappingTarget::Fake { .. } => Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }

    fn munmap(&self, m: Mapping) -> Result<(), MunmapError> {
        if m.owner != self.id {
            return Err(MunmapError::new(
                m,
                io::Error::from_raw_os_error(libc::EINVAL),
            ));
        }
        match m.target {
            MappingTarget::Sys { addr, .. } => {
                // SAFETY: `addr` and `m.length` are one live mapping made by
                // `mmap` above. On success `m` is dropped here, so no handle
                // or slice of it remains; on failure the range stays mapped
                // and `m` goes back to the caller.
                if unsafe { libc::munmap(addr as *mut libc::c_void, m.length) } != 0 {
                    return Err(MunmapError::new(m, io::Error::last_os_error()));
                }
                Ok(())
            }
            #[cfg(test)]
            MappingTarget::Fake { .. } => Err(MunmapError::new(
                m,
                io::Error::from_raw_os_error(libc::EINVAL),
            )),
        }
    }

    fn qbuf(&self, index: u32) -> io::Result<()> {
        let mut plane: V4l2Plane = zeroed();
        // vb2_queue_or_prepare_buf refuses a memory type other than the
        // queue's (videobuf2-v4l2.c:380); `buffer` sets MMAP.
        let mut buf = Self::buffer(index, &mut plane);
        let mut buffers = self.buffers();
        buffers.queue(index);
        self.ioctl(VIDIOC_QBUF, &mut buf)
    }

    fn poll(&self, timeout: Duration) -> io::Result<bool> {
        let millis = timeout.as_nanos().div_ceil(1_000_000);
        let millis = libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX);
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is one valid pollfd for the whole call, on a
        // descriptor this node owns.
        let rc = unsafe { libc::poll(&mut pfd, 1, millis) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        poll_outcome(rc, pfd.revents)
    }

    fn dqbuf(&self) -> io::Result<Dequeued> {
        let mut plane: V4l2Plane = zeroed();
        let mut buf = Self::buffer(0, &mut plane);
        let mut buffers = self.buffers();
        self.ioctl(VIDIOC_DQBUF, &mut buf)?;
        buffers.dequeue(buf.index);
        Ok(Dequeued {
            index: buf.index,
            sequence: buf.sequence,
            timestamp: timestamp_ns(&buf.timestamp),
            flags: buf.flags,
            plane_count: buf.length,
            bytes_used: plane.bytesused as usize,
            data_offset: plane.data_offset as usize,
        })
    }

    fn streamon(&self) -> io::Result<()> {
        self.stream(VIDIOC_STREAMON)
    }

    fn streamoff(&self) -> io::Result<()> {
        let mut buffers = self.buffers();
        buffers.stop();
        self.stream(VIDIOC_STREAMOFF)
    }
}

/// The result of a successful `poll` of one descriptor: ready only for
/// `POLLIN`. `POLLNVAL` is `EBADF`; `POLLHUP` means the device is gone and
/// is `ENODEV`; `POLLERR`, which `vb2_core_poll` returns when nothing can
/// arrive (videobuf2-core.c:2731-2742), is `EIO`. An error bit wins over
/// `POLLIN`.
fn poll_outcome(rc: libc::c_int, revents: libc::c_short) -> io::Result<bool> {
    if rc == 0 {
        return Ok(false);
    }
    let errno = if revents & libc::POLLNVAL != 0 {
        libc::EBADF
    } else if revents & libc::POLLHUP != 0 {
        libc::ENODEV
    } else if revents & libc::POLLERR != 0 {
        libc::EIO
    } else {
        return Ok(revents & libc::POLLIN != 0);
    };
    Err(io::Error::from_raw_os_error(errno))
}

/// Opens bound nodes as [`SysNode`]s, checking character device numbers and
/// `/sys/dev/char` kernfs inodes.
#[derive(Debug, Clone)]
pub struct SysFactory {
    sysfs_char: PathBuf,
}

impl Default for SysFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl SysFactory {
    /// Opens bound nodes against `/sys/dev/char`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sysfs_char: PathBuf::from(SYSFS_CHAR_DIR),
        }
    }

    /// Opens bound nodes reading kernfs entries from `sysfs_char`.
    #[must_use]
    pub fn with_sysfs_char(sysfs_char: PathBuf) -> Self {
        Self { sysfs_char }
    }
}

fn open_bound(
    path: &str,
    major: u32,
    minor: u32,
    inode: u64,
    sysfs_char: &Path,
) -> io::Result<Box<dyn NodeIo>> {
    let path = CString::new(path).map_err(|_| invalid("path holds a NUL byte"))?;
    let node = SysNode::open_in(&path, Devnum { major, minor }, inode, sysfs_char)?;
    Ok(Box::new(node))
}

impl NodeFactory for SysFactory {
    fn open_media(&self, bind: &BindMedia) -> io::Result<Box<dyn NodeIo>> {
        open_bound(
            &bind.path,
            bind.major,
            bind.minor,
            bind.inode,
            &self.sysfs_char,
        )
    }

    fn open_node(&self, bind: &BindNode) -> io::Result<Box<dyn NodeIo>> {
        open_bound(
            &bind.path,
            bind.major,
            bind.minor,
            bind.inode,
            &self.sysfs_char,
        )
    }

    fn same_node(&self, path: &Path, major: u32, minor: u32, inode: u64) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.file_type().is_char_device() {
            return false;
        }
        let rdev = meta.rdev();
        if (libc::major(rdev), libc::minor(rdev)) != (major, minor) {
            return false;
        }
        kernfs_inode(&self.sysfs_char, Devnum { major, minor }).ok() == Some(inode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::{zeroed, Mapping, MappingTarget, NodeIo};
    use crate::uapi::V4l2Capability;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    #[test]
    fn sys_node_binds_devnum_and_kernfs_inode_on_a_non_camera_device() {
        let dir = crate::testing::CaseDir::new();
        let entry = dir.join("1:3");
        std::fs::write(&entry, b"").expect("create fake sysfs char entry");
        let sysfs_char = entry.parent().expect("parent");
        let dev_ino = std::fs::metadata("/dev/null")
            .expect("stat /dev/null")
            .ino();
        let mut kernfs_ino = std::fs::metadata(&entry).expect("stat 1:3").ino();
        // On a fresh sandbox /tmp tmpfs, the first file created can collide with
        // /dev/null's tmpfs inode (4); allocate another inode and rename over 1:3.
        if kernfs_ino == dev_ino {
            let alt = dir.join("1:3.alt");
            std::fs::write(&alt, b"").expect("create distinct fake sysfs char entry");
            std::fs::rename(&alt, &entry).expect("replace colliding sysfs char entry");
            kernfs_ino = std::fs::metadata(&entry).expect("restat 1:3").ino();
        }
        assert_ne!(kernfs_ino, dev_ino);

        let path = c"/dev/null";
        let null = Devnum { major: 1, minor: 3 };

        // Matches kernfs inode even though /dev/null devtmpfs inode differs.
        let node = SysNode::open_in(path, null, kernfs_ino, sysfs_char).expect("open /dev/null");
        let mut cap: V4l2Capability = zeroed();
        let refused = node.querycap(&mut cap).expect_err("querycap on /dev/null");
        assert_eq!(refused.raw_os_error(), Some(libc::ENOTTY));

        let factory = SysFactory::with_sysfs_char(sysfs_char.to_path_buf());
        assert!(factory.same_node(Path::new("/dev/null"), 1, 3, kernfs_ino));
        assert!(!factory.same_node(Path::new("/dev/null"), 1, 3, dev_ino));
        assert!(!factory.same_node(Path::new("/dev/null"), 1, 5, kernfs_ino));

        for (devnum, ino) in [
            (Devnum { major: 1, minor: 5 }, kernfs_ino),
            (Devnum { major: 2, minor: 3 }, kernfs_ino),
            (null, kernfs_ino.wrapping_add(1)),
            (null, dev_ino),
        ] {
            let wrong = SysNode::open_in(path, devnum, ino, sysfs_char).map(|_| ());
            assert_eq!(
                wrong.map_err(|e| e.kind()),
                Err(io::ErrorKind::InvalidInput),
                "{devnum:?} {ino}"
            );
        }
    }

    fn errno<T>(r: io::Result<T>) -> Option<i32> {
        r.err().and_then(|e| e.raw_os_error())
    }

    fn null_node() -> (crate::testing::CaseDir, SysNode) {
        let dir = crate::testing::CaseDir::new();
        let entry = dir.join("1:3");
        std::fs::write(&entry, b"").expect("fake 1:3");
        let sysfs_char = entry.parent().expect("parent");
        let inode = std::fs::metadata(&entry).expect("stat").ino();
        let node = SysNode::open_in(
            c"/dev/null",
            Devnum { major: 1, minor: 3 },
            inode,
            sysfs_char,
        )
        .expect("/dev/null");
        (dir, node)
    }

    #[test]
    fn buffer_tracking_follows_dequeue_queue_streamoff_and_reqbufs() {
        let mut b = Buffers::default();
        b.reallocate();
        b.query(0, 0);
        b.query(1, 4096);
        let (zero, one) = (b.at(0), b.at(4096));
        assert_eq!((zero, one), (Some((0, 1)), Some((1, 1))));
        assert_eq!(b.at(8192), None);
        assert!(!b.may_copy(None));
        // A fresh allocation: this process has dequeued nothing yet.
        assert!(!b.may_copy(zero));
        // DQBUF sets the buffer it returned, QBUF of it clears it.
        b.dequeue(0);
        assert!(b.may_copy(zero));
        assert!(!b.may_copy(one));
        b.queue(0);
        assert!(!b.may_copy(zero));
        // STREAMOFF clears every buffer.
        b.dequeue(0);
        b.dequeue(1);
        b.stop();
        assert!(!b.may_copy(zero) && !b.may_copy(one));
        // REQBUFS clears every buffer and its offsets, and a mapping of the
        // old allocation stays refused when the new one reuses its index.
        b.dequeue(0);
        b.dequeue(1);
        b.reallocate();
        assert!(!b.may_copy(zero) && !b.may_copy(one));
        assert_eq!(b.at(0), None);
        b.query(0, 0);
        b.dequeue(0);
        assert!(!b.may_copy(zero));
        assert!(b.may_copy(b.at(0)));
    }

    #[test]
    fn a_plane_is_copied_only_while_its_buffer_is_dequeued() {
        let (_dir, node) = null_node();
        let plane: Vec<u8> = (0..64).collect();
        // A mapping of `plane`'s bytes, standing for a mapped buffer:
        // /dev/null refuses every V4L2 ioctl, so no real mapping exists.
        let mapping = |buffer| Mapping {
            target: MappingTarget::Sys {
                addr: plane.as_ptr() as usize,
                buffer,
            },
            length: plane.len(),
            owner: node.id,
        };
        // An offset QUERYBUF never reported names no buffer.
        assert_eq!(errno(node.copy_mapping(&mapping(None))), Some(libc::EBUSY));
        node.buffers().reallocate();
        node.buffers().query(0, 0);
        let m = mapping(node.buffers().at(0));
        // Allocated, never dequeued.
        assert_eq!(errno(node.copy_mapping(&m)), Some(libc::EBUSY));
        node.buffers().dequeue(0);
        assert_eq!(node.copy_mapping(&m).expect("dequeued"), plane);
        // QBUF, STREAMOFF and REQBUFS clear before their ioctl, so even the
        // failed calls here leave the buffer refused.
        assert_eq!(errno(node.qbuf(0)), Some(libc::ENOTTY));
        assert_eq!(errno(node.copy_mapping(&m)), Some(libc::EBUSY));
        node.buffers().dequeue(0);
        assert_eq!(errno(node.streamoff()), Some(libc::ENOTTY));
        assert_eq!(errno(node.copy_mapping(&m)), Some(libc::EBUSY));
        node.buffers().dequeue(0);
        assert_eq!(errno(node.reqbufs(0)), Some(libc::ENOTTY));
        assert_eq!(errno(node.copy_mapping(&m)), Some(libc::EBUSY));
        // A failed DQBUF marks nothing.
        node.buffers().query(0, 0);
        let fresh = mapping(node.buffers().at(0));
        assert_eq!(errno(node.dqbuf()), Some(libc::ENOTTY));
        assert_eq!(errno(node.copy_mapping(&fresh)), Some(libc::EBUSY));
    }

    #[test]
    fn buffer_argument_names_the_mmap_memory_type() {
        // QUERYBUF and DQBUF use this argument as QBUF does.
        let mut plane: V4l2Plane = zeroed();
        let buf = SysNode::buffer(3, &mut plane);
        assert_eq!(buf.memory, V4L2_MEMORY_MMAP);
        assert_eq!(buf.index, 3);
        assert_eq!(buf.type_, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE);
        assert_eq!(buf.length, 1);
    }

    #[test]
    fn dequeued_timestamp_saturates() {
        let tv = |tv_sec, tv_usec| libc::timeval { tv_sec, tv_usec };
        assert_eq!(timestamp_ns(&tv(2, 500)), 2_000_500_000);
        assert_eq!(timestamp_ns(&tv(-1, -1)), 0);
        assert_eq!(timestamp_ns(&tv(libc::time_t::MAX, 0)), u64::MAX);
        assert_eq!(timestamp_ns(&tv(0, libc::suseconds_t::MAX)), u64::MAX);
    }

    #[test]
    fn poll_reports_ready_only_for_pollin_and_errors_for_err_hup_and_nval() {
        let errno = |r: io::Result<bool>| r.map_err(|e| e.raw_os_error());
        assert_eq!(errno(poll_outcome(0, 0)), Ok(false));
        assert_eq!(errno(poll_outcome(1, libc::POLLIN)), Ok(true));
        // vb2_core_poll answers EPOLLERR alone when nothing can arrive
        // (videobuf2-core.c L2731-L2742); it never means a buffer is ready.
        assert_eq!(errno(poll_outcome(1, libc::POLLERR)), Err(Some(libc::EIO)));
        assert_eq!(
            errno(poll_outcome(1, libc::POLLERR | libc::POLLIN)),
            Err(Some(libc::EIO))
        );
        assert_eq!(
            errno(poll_outcome(1, libc::POLLHUP)),
            Err(Some(libc::ENODEV))
        );
        assert_eq!(
            errno(poll_outcome(1, libc::POLLNVAL)),
            Err(Some(libc::EBADF))
        );
        assert_eq!(errno(poll_outcome(1, libc::POLLPRI)), Ok(false));
    }
}
