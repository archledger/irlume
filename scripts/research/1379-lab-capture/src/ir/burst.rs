// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Steps 6 to 9 of the IR phase: request, map and queue four buffers,
//! stream, obtain clearance and arm an armed burst, capture and validate
//! the frames, disarm and stop.
//!
//! Each fault takes the matching row of the IR fault policy. Until
//! `STREAMON` is attempted a `Buffers` fault releases what it allocated and
//! restores the link. From `Queue` on every stop is a drain: `ports-query`,
//! then `STREAMOFF`, `munmap` and `REQBUFS(0)` only after `ports-idle`, and
//! the link waits for `finish`. A fault after the strobe write of 1 first
//! writes 0 and reads it back; a failed cleanup call holds and writes
//! nothing further.

use std::io;
use std::time::Duration;

use super::bind::{errno, refuse, video_is, Stop};
use super::{IrFault, IrPhase, IrStep, Observed, PhaseIo};
use crate::channel::{Channel, ProtocolError, SupervisorLine, WorkerLine};
use crate::dev::{zeroed, Mapping};
use crate::ip3y::{Frame, Plane};
use crate::sha256;
use crate::uapi::{V4l2PixFormatMplane, V4L2_BUF_FLAG_ERROR, V4L2_CID_FLASH_STROBE_OE};

/// The buffers the phase requests.
const BUFFERS: u32 = 4;
/// The longest `poll` of the clearance wait, so the channel is read at
/// least this often.
pub(super) const CLEAR_POLL_SLICE: Duration = Duration::from_millis(10);

/// One frame of a burst: its metadata and the SHA-256 of its payload,
/// never the pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFrame {
    /// The driver's sequence number.
    pub sequence: u32,
    /// The driver's stamp: `CLOCK_MONOTONIC` nanoseconds when it serviced
    /// the completion's interrupt. Recorded, never compared.
    pub timestamp: u64,
    /// SHA-256 of the `sizeimage` payload bytes.
    pub digest: [u8; 32],
}

/// What one burst captured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Burst {
    /// The `ir-frames` frames of the burst, in sequence order.
    pub frames: Vec<IrFrame>,
    /// Frames validated and requeued while an armed burst waited for
    /// clearance, or dequeued after the strobe write of 1 from a buffer
    /// last queued before it; not counted. At most four come after the
    /// write, one per buffer.
    pub pre_arm: u32,
    /// The first frame from a buffer queued after the strobe write of 1:
    /// it completed after the write but may have been exposed partly
    /// before it; validated, not counted.
    pub partial: u32,
    /// Sequence numbers skipped over every frame dequeued in the stream.
    pub gaps: u32,
    /// Chunks of the burst's frames whose padding bits are not zero.
    pub padding_chunks: u32,
    /// The burst issued the strobe write of 1.
    pub armed: bool,
}

/// The schedule of one burst, from the operation line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstPlan {
    /// `ir-frames`.
    pub frames: u32,
    /// `ir-first-frame-ms`, from `STREAMON`.
    pub first_frame: Duration,
    /// `ir-frame-ms`, between frames.
    pub per_frame: Duration,
    /// `clearance-ms`, from `arm-request`.
    pub clearance: Duration,
    /// `ports-ms`, from `ports-query`.
    pub ports: Duration,
}

/// The state of one burst while it runs.
struct Run<'p> {
    plan: &'p BurstPlan,
    /// The mapping of each buffer, by index, until it is unmapped.
    maps: Vec<Mapping>,
    /// `REQBUFS` granted a count, so the buffers must be released.
    granted: bool,
    /// The strobe write of 1 was issued and no disarm has read back 0
    /// since, so a stop must disarm first.
    armed: bool,
    /// The strobe write of 1 was issued; set once, never cleared.
    issued: bool,
    streamon: Duration,
    /// When the clearance window closes: `arm-request` sent plus
    /// `clearance-ms`, on the phase clock; `None` before `arm-request`.
    clearance_deadline: Option<Duration>,
    /// When the strobe write of 1 read back 1.
    armed_at: Option<Duration>,
    /// Bit `i` set: buffer `i` was queued after the strobe write of 1 was
    /// issued. The hardware fills only a buffer the worker has queued, so a
    /// frame from a buffer whose bit is clear may have completed before the
    /// write, and one from a buffer whose bit is set completed after it.
    queued_after_arm: u32,
    /// When the last buffer was dequeued; `None` before the first.
    last_dequeue: Option<Duration>,
    last_sequence: Option<u32>,
    burst: Burst,
}

impl Run<'_> {
    /// Whether the frame dequeued from buffer `index` belongs to the
    /// pre-arm era: the strobe write of 1 was issued and the buffer was
    /// last queued before it. No timestamp is compared: the pinned driver
    /// stamps a buffer when it services the interrupt (ipu3-cio2.c:558,
    /// :586) and only then makes it pollable (:593, videobuf2-core.c:1207),
    /// so a stamp cannot tell a frame completed before the write from one
    /// completed after it. `false` before the write.
    fn pre_arm_buffer(&self, index: u32) -> bool {
        self.issued && self.queued_after_arm & (1 << index) == 0
    }

    /// When the next frame is due: `ir-first-frame-ms` after `STREAMON`
    /// until the first frame, then `ir-frame-ms` after the later of the
    /// last dequeue and the strobe write of 1.
    fn due(&self) -> Duration {
        match self.last_dequeue {
            None => self.streamon + self.plan.first_frame,
            Some(last) => last.max(self.armed_at.unwrap_or(last)) + self.plan.per_frame,
        }
    }
}

/// One validated buffer.
struct Taken {
    index: u32,
    frame: IrFrame,
    padding_chunks: u32,
}

/// The errno of a failed line, when the descriptor gave one.
fn protocol_errno(error: &ProtocolError) -> Option<i32> {
    match error {
        ProtocolError::Io(error) => errno(error),
        ProtocolError::Malformed(_) => None,
    }
}

/// A hold at `step` for a failed call.
fn hold(step: IrStep) -> impl Fn(io::Error) -> Stop {
    move |error| Stop::held(step, errno(&error))
}

fn invalid() -> Stop {
    Stop::refused(IrStep::Capture, None)
}

impl IrPhase {
    /// Steps 6 to 9 of design section 4 on a bound phase: requests and
    /// maps four buffers, queues them, reads the video format back and
    /// streams. An `armed` burst then asks the supervisor for clearance,
    /// writes and syncs `arm.<ordinal>`, sends `arm-recorded` and writes the
    /// strobe 1 while streaming, each write only while the clearance window
    /// of `clearance-ms` from `arm-request` is still open. Every dequeued
    /// buffer is validated; one from a buffer last queued before the strobe
    /// write is pre-arm, at most one per buffer after the write; the first
    /// from a buffer queued after it is `partial`, then `plan.frames`
    /// frames are the burst. The stop disarms an armed burst while streaming,
    /// reads the format back, asks whether the ports are idle, then stops,
    /// unmaps, releases and reads the strobe back.
    ///
    /// The link stays enabled and the undo record stays: [`IrPhase::finish`]
    /// restores them after the supervisor's confirmation.
    ///
    /// # Errors
    ///
    /// An [`IrFault`] with the outcome of the IR fault policy's row for its
    /// step. A `Buffers` refusal has already restored the link. On a hold
    /// [`IrFault::parked`] is `None`: the phase still owns its nodes, and
    /// the caller keeps them open with [`IrPhase::park`]. A failed cleanup
    /// holds at the cleanup's step. A held burst keeps the buffer mappings
    /// it still has: they are never unmapped, which is right for a hold.
    pub fn burst(
        &mut self,
        io: &mut PhaseIo<'_>,
        channel: &mut Channel,
        armed: bool,
        plan: &BurstPlan,
    ) -> Result<Burst, IrFault> {
        let mut run = Run {
            plan,
            maps: Vec::new(),
            granted: false,
            armed: false,
            issued: false,
            streamon: Duration::ZERO,
            clearance_deadline: None,
            armed_at: None,
            queued_after_arm: 0,
            last_dequeue: None,
            last_sequence: None,
            burst: Burst {
                frames: Vec::new(),
                pre_arm: 0,
                partial: 0,
                gaps: 0,
                padding_chunks: 0,
                armed: false,
            },
        };
        let into_fault = |stop: Stop, run: &Run<'_>| IrFault {
            step: stop.step,
            errno: stop.errno,
            outcome: stop.outcome,
            parked: None,
            armed: run.issued,
            observed: Observed {
                pre_arm: run.burst.pre_arm,
                partial: run.burst.partial,
                gaps: run.burst.gaps,
                padding_chunks: run.burst.padding_chunks,
            },
        };
        if let Err(stop) = self.buffers(&mut run) {
            let stop = self.release(io, &mut run, stop);
            return Err(into_fault(stop, &run));
        }
        let streamed = self
            .start(io, &mut run)
            .and_then(|()| self.capture(io, channel, armed, &mut run));
        match streamed {
            Ok(()) => {
                if let Err(stop) = self.stop(channel, &mut run) {
                    return Err(into_fault(stop, &run));
                }
            }
            Err(stop) => {
                let stop = self.abort(channel, &mut run, stop);
                return Err(into_fault(stop, &run));
            }
        }
        run.burst.armed = run.issued;
        Ok(run.burst)
    }

    /// Design step 6, the buffers: four MMAP buffers, each plane mapped.
    fn buffers(&self, run: &mut Run<'_>) -> Result<(), Stop> {
        let step = IrStep::Buffers;
        let granted = self.video.reqbufs(BUFFERS).map_err(refuse(step))?;
        run.granted = granted > 0;
        if granted != BUFFERS {
            return Err(Stop::refused(step, None));
        }
        for index in 0..BUFFERS {
            let plane = self.video.querybuf(index).map_err(refuse(step))?;
            if plane.length < self.geometry.size_image() {
                return Err(Stop::refused(step, None));
            }
            let map = self
                .video
                .mmap(plane.mem_offset, plane.length)
                .map_err(refuse(step))?;
            run.maps.push(map);
        }
        Ok(())
    }

    /// The cleanup of a `Buffers` fault, before any stream: unmaps what was
    /// mapped, releases a granted count, restores the link. A completed
    /// cleanup returns the fault as it was; a failed cleanup call holds at
    /// its own step: `Unmap`, `Release`, or the restore's step.
    fn release(&mut self, io: &PhaseIo<'_>, run: &mut Run<'_>, stop: Stop) -> Stop {
        if let Err(e) = self.unmap_all(run) {
            return Stop::held(IrStep::Unmap, errno(&e));
        }
        if run.granted {
            if let Err(e) = self.video.reqbufs(0) {
                return Stop::held(IrStep::Release, errno(&e));
            }
        }
        match self.restore_link(io) {
            Ok(()) => stop,
            Err(failed) => failed,
        }
    }

    /// Unmaps every mapping in `run.maps`, in order. The first that fails
    /// stops it: that mapping, which the failed call handed back, and every
    /// one after it stay in `run.maps`, as a hold keeps them.
    fn unmap_all(&self, run: &mut Run<'_>) -> io::Result<()> {
        let mut maps = std::mem::take(&mut run.maps).into_iter();
        while let Some(map) = maps.next() {
            if let Err(failed) = self.video.munmap(map) {
                run.maps.push(failed.mapping);
                run.maps.extend(maps);
                return Err(failed.error);
            }
        }
        Ok(())
    }

    /// Design step 6, the start: every buffer queued, the video format read
    /// back, then `STREAMON`.
    fn start(&self, io: &PhaseIo<'_>, run: &mut Run<'_>) -> Result<(), Stop> {
        for index in 0..BUFFERS {
            self.video.qbuf(index).map_err(refuse(IrStep::Queue))?;
        }
        self.readback()?;
        self.video.streamon().map_err(refuse(IrStep::Start))?;
        run.streamon = io.clock.now();
        Ok(())
    }

    /// `G_FMT` must still be the format `bind` set.
    fn readback(&self) -> Result<(), Stop> {
        let mut format: V4l2PixFormatMplane = zeroed();
        self.video
            .g_fmt(&mut format)
            .map_err(refuse(IrStep::Readback))?;
        if !video_is(&format, self.geometry) {
            return Err(Stop::refused(IrStep::Readback, None));
        }
        Ok(())
    }

    /// Design steps 7 and 8: clearance and the arm for an armed burst, then
    /// the partial frame and the burst.
    fn capture(
        &self,
        io: &PhaseIo<'_>,
        channel: &mut Channel,
        armed: bool,
        run: &mut Run<'_>,
    ) -> Result<(), Stop> {
        if armed {
            let token = self.clearance(io, channel, run)?;
            self.arm(io, channel, run, token)?;
        }
        let mut partial = run.armed;
        while run.burst.frames.len() < run.plan.frames as usize {
            let now = io.clock.now();
            let due = run.due();
            if now >= due || !self.poll(due - now)? {
                return Err(invalid());
            }
            let taken = self.take(io, run)?;
            if run.pre_arm_buffer(taken.index) {
                // Its buffer was queued before the strobe write of 1, so the
                // frame may have completed before it. The requeue moves the
                // buffer into the armed era: at most one such frame per
                // buffer.
                run.burst.pre_arm += 1;
                self.requeue(run, taken.index)?;
                continue;
            }
            if partial {
                partial = false;
                run.burst.partial += 1;
                self.requeue(run, taken.index)?;
                continue;
            }
            run.burst.padding_chunks = run
                .burst
                .padding_chunks
                .saturating_add(taken.padding_chunks);
            run.burst.frames.push(taken.frame);
            if run.burst.frames.len() < run.plan.frames as usize {
                self.requeue(run, taken.index)?;
            }
        }
        Ok(())
    }

    /// Holds when a supervisor line is already waiting
    /// ([`Channel::quiet`]); else sends `arm-request` and waits for this
    /// ordinal's `clear` within
    /// `clearance-ms` on the phase clock, reading the channel without
    /// blocking between polls of at most [`CLEAR_POLL_SLICE`]. A frame that
    /// arrives is validated, counted as `pre_arm` and requeued. After the
    /// `clear`, no other line may be waiting and the token must be in no
    /// `arm.*` record, else it holds. Returns the token; [`IrPhase::arm`]
    /// then judges whether the clearance window and the frame deadline are
    /// still open.
    fn clearance(
        &self,
        io: &PhaseIo<'_>,
        channel: &mut Channel,
        run: &mut Run<'_>,
    ) -> Result<u64, Stop> {
        let step = IrStep::Clearance;
        let lost = |e: &ProtocolError| Stop::held(step, protocol_errno(e));
        // An answer already waiting was not given to this request.
        channel.quiet().map_err(|e| lost(&e))?;
        channel
            .send(&WorkerLine::ArmRequest {
                ordinal: self.ordinal,
            })
            .map_err(|e| lost(&e))?;
        let deadline = io.clock.now() + run.plan.clearance;
        run.clearance_deadline = Some(deadline);
        let token = loop {
            match channel.recv(Duration::ZERO) {
                Ok(None) => {}
                Ok(Some(SupervisorLine::Clear { ordinal, token })) if ordinal == self.ordinal => {
                    break token;
                }
                Ok(Some(SupervisorLine::Deny { ordinal, .. })) if ordinal == self.ordinal => {
                    return Err(Stop::refused(step, None));
                }
                Ok(Some(_)) => return Err(Stop::held(step, None)),
                Err(e) => return Err(lost(&e)),
            }
            let now = io.clock.now();
            if now >= deadline {
                return Err(Stop::refused(step, None));
            }
            let due = run.due();
            if now >= due {
                return Err(invalid());
            }
            let slice = CLEAR_POLL_SLICE.min(deadline - now).min(due - now);
            if self.poll(slice)? {
                let taken = self.take(io, run)?;
                run.burst.pre_arm += 1;
                self.requeue(run, taken.index)?;
            }
        };
        // A second answer or a reused token holds before the deadlines are
        // judged, so a late clear that also breaks either rule holds.
        match channel.recv(Duration::ZERO) {
            Ok(None) => {}
            Ok(Some(_)) => return Err(Stop::held(step, None)),
            Err(e) => return Err(lost(&e)),
        }
        match io.journal.clearance_used(token) {
            Ok(false) => {}
            Ok(true) => return Err(Stop::held(step, None)),
            Err(e) => return Err(Stop::held(step, errno(&e))),
        }
        Ok(token)
    }

    /// Whether the burst may still arm, on the phase clock: the clearance
    /// window (`arm-request` plus `clearance-ms`) must still be open, else
    /// a refusal at `Clearance`; and the frame deadline must not have
    /// lapsed, else the capture refusal: a stream with no frame, or a
    /// stalled one, is never armed. A time at a deadline is past it.
    fn window(&self, io: &PhaseIo<'_>, run: &Run<'_>) -> Result<(), Stop> {
        let now = io.clock.now();
        if run
            .clearance_deadline
            .is_none_or(|deadline| now >= deadline)
        {
            return Err(Stop::refused(IrStep::Clearance, None));
        }
        if now >= run.due() {
            return Err(invalid());
        }
        Ok(())
    }

    /// Judges the window ([`IrPhase::window`]), writes and syncs
    /// `arm.<ordinal>`, sends `arm-recorded`, holds at `Clearance` when a
    /// supervisor line is waiting ([`Channel::quiet`]), judges the window
    /// again, then writes the strobe 1 while streaming and reads it back.
    /// The first judgement leaves no arm record for a burst that cannot
    /// arm. A waiting answer holds before the window is judged again, as
    /// after the `clear`, so the drain that follows sends its own
    /// `ports-query`; the second judgement, immediately before the strobe
    /// write, is the one that binds. A window that closed by then leaves
    /// the arm record, writes nothing to the sensor, and the burst is not
    /// armed.
    fn arm(
        &self,
        io: &PhaseIo<'_>,
        channel: &mut Channel,
        run: &mut Run<'_>,
        token: u64,
    ) -> Result<(), Stop> {
        self.window(io, run)?;
        let step = IrStep::ArmRecord;
        let record = io
            .journal
            .write_arm(self.ordinal, io.nonce, token, &io.digest)
            .map_err(hold(step))?;
        channel
            .send(&WorkerLine::ArmRecorded {
                ordinal: self.ordinal,
                digest: record,
            })
            .map_err(|e| Stop::held(step, protocol_errno(&e)))?;
        // A second answer, sent while the record was written or the line
        // sent, holds as at `Clearance`, before the window is judged and
        // before any strobe write: the answer takes precedence over the
        // deadline, as after the `clear`.
        channel
            .quiet()
            .map_err(|e| Stop::held(IrStep::Clearance, protocol_errno(&e)))?;
        // A window that closed while the record was written or the line
        // sent refuses here.
        self.window(io, run)?;
        // Issued from here on, even when the call fails: a stop disarms,
        // and every buffer queued now belongs to the pre-arm era.
        run.armed = true;
        run.issued = true;
        let step = IrStep::Arm;
        self.sensor
            .s_ctrl(V4L2_CID_FLASH_STROBE_OE, 1)
            .map_err(refuse(step))?;
        match self.sensor.g_ctrl(V4L2_CID_FLASH_STROBE_OE) {
            Ok(1) => {}
            Ok(_) => return Err(Stop::refused(step, None)),
            Err(e) => return Err(Stop::refused(step, errno(&e))),
        }
        run.armed_at = Some(io.clock.now());
        Ok(())
    }

    fn poll(&self, timeout: Duration) -> Result<bool, Stop> {
        self.video.poll(timeout).map_err(refuse(IrStep::Capture))
    }

    /// Queues buffer `index` again; after the strobe write of 1 was
    /// issued, its frames from now on belong to the armed era. `index` is
    /// below [`BUFFERS`]: [`IrPhase::take`] refused any other.
    fn requeue(&self, run: &mut Run<'_>, index: u32) -> Result<(), Stop> {
        self.video.qbuf(index).map_err(refuse(IrStep::Capture))?;
        if run.issued {
            run.queued_after_arm |= 1 << index;
        }
        Ok(())
    }

    /// Dequeues one buffer and validates it: the successful dequeue is the
    /// completion, since `vb2_ioctl_dqbuf` clears `V4L2_BUF_FLAG_DONE`
    /// before it returns (videobuf2-v4l2.c:845-850 at Linux `988117cc`), so
    /// `DONE` is never looked at; then `ERROR` clear, one plane, a sequence
    /// above the last, and a payload of exactly `sizeimage` within its
    /// mapping. Skipped sequences are counted. A frame dequeued at or after
    /// the deadline that applied before the dequeue is late and refuses,
    /// even when `poll` reported it ready at that instant.
    fn take(&self, io: &PhaseIo<'_>, run: &mut Run<'_>) -> Result<Taken, Stop> {
        // The deadline this frame had to meet, before the dequeue moves it.
        let due = run.due();
        let d = self.video.dqbuf().map_err(refuse(IrStep::Capture))?;
        let now = io.clock.now();
        if now >= due {
            return Err(invalid());
        }
        run.last_dequeue = Some(now);
        if d.flags & V4L2_BUF_FLAG_ERROR != 0 || d.plane_count != 1 {
            return Err(invalid());
        }
        if let Some(last) = run.last_sequence {
            if d.sequence <= last {
                return Err(invalid());
            }
            run.burst.gaps = run.burst.gaps.saturating_add(d.sequence - last - 1);
        }
        run.last_sequence = Some(d.sequence);
        let map = run.maps.get(d.index as usize).ok_or_else(invalid)?;
        let plane = Plane {
            flags: d.flags,
            length: map.length(),
            data_offset: d.data_offset,
            bytes_used: d.bytes_used,
        };
        // An owned copy, read before the buffer is requeued.
        let bytes = self
            .video
            .copy_mapping(map)
            .map_err(refuse(IrStep::Capture))?;
        let Ok(frame) = Frame::from_plane(self.geometry, plane, &bytes) else {
            return Err(invalid());
        };
        let padding_chunks = frame.padding_chunks();
        let digest = sha256::digest(&bytes[plane.data_offset..plane.bytes_used]);
        Ok(Taken {
            index: d.index,
            frame: IrFrame {
                sequence: d.sequence,
                timestamp: d.timestamp,
                digest,
            },
            padding_chunks,
        })
    }

    /// Writes the strobe 0 and reads it back; `Err` carries the failed
    /// call's errno, `None` for a readback other than 0.
    fn disarm(&self, run: &mut Run<'_>) -> Result<(), Option<i32>> {
        self.sensor
            .s_ctrl(V4L2_CID_FLASH_STROBE_OE, 0)
            .map_err(|e| errno(&e))?;
        match self.sensor.g_ctrl(V4L2_CID_FLASH_STROBE_OE) {
            Ok(0) => {
                run.armed = false;
                Ok(())
            }
            Ok(_) => Err(None),
            Err(e) => Err(errno(&e)),
        }
    }

    /// Design step 9 after a complete burst: disarm while streaming, read
    /// the format back, then the drain.
    fn stop(&self, channel: &mut Channel, run: &mut Run<'_>) -> Result<(), Stop> {
        if run.armed {
            self.disarm(run)
                .map_err(|errno| Stop::held(IrStep::Disarm, errno))?;
        }
        if let Err(stop) = self.readback() {
            return Err(self.abort(channel, run, stop));
        }
        self.drain(channel, run)
    }

    /// The writes of a fault from `Queue` on: the disarm when this burst
    /// issued the strobe write of 1, then the drain. A completed cleanup
    /// returns the fault as it was. A failed cleanup holds at the cleanup's
    /// own step, as [`IrFault::step`] names the step that failed: a failed
    /// disarm at `Disarm`, an incomplete drain at the step the drain
    /// stopped at.
    fn abort(&self, channel: &mut Channel, run: &mut Run<'_>, stop: Stop) -> Stop {
        if run.armed {
            if let Err(errno) = self.disarm(run) {
                return Stop::held(IrStep::Disarm, errno);
            }
        }
        match self.drain(channel, run) {
            Ok(()) => stop,
            Err(drained) => drained,
        }
    }

    /// A quiet channel ([`Channel::quiet`]) and `ports-query`, then, only
    /// after `ports-idle` within `ports-ms` in
    /// real time, `STREAMOFF`, `munmap` of every buffer, `REQBUFS(0)` and a
    /// strobe readback of 0. Anything else holds and writes nothing more.
    fn drain(&self, channel: &mut Channel, run: &mut Run<'_>) -> Result<(), Stop> {
        let ports = |e: &ProtocolError| Stop::held(IrStep::PortsIdle, protocol_errno(e));
        channel.quiet().map_err(|e| ports(&e))?;
        channel
            .send(&WorkerLine::PortsQuery)
            .map_err(|e| ports(&e))?;
        match channel.recv(run.plan.ports) {
            Ok(Some(SupervisorLine::PortsIdle)) => {}
            Ok(_) => return Err(Stop::held(IrStep::PortsIdle, None)),
            Err(e) => return Err(ports(&e)),
        }
        self.video.streamoff().map_err(hold(IrStep::Stop))?;
        self.unmap_all(run).map_err(hold(IrStep::Unmap))?;
        self.video.reqbufs(0).map_err(hold(IrStep::Release))?;
        match self.sensor.g_ctrl(V4L2_CID_FLASH_STROBE_OE) {
            Ok(0) => Ok(()),
            Ok(_) => Err(Stop::held(IrStep::Stop, None)),
            Err(e) => Err(Stop::held(IrStep::Stop, errno(&e))),
        }
    }
}

#[cfg(test)]
pub(super) mod rig {
    //! The test rig the burst and finish tests share.

    use std::fs;
    use std::sync::{Arc, PoisonError};
    use std::time::Duration;

    use super::BurstPlan;
    use crate::channel::Channel;
    use crate::dev::fake::Sim;
    use crate::dev::{NodeFactory, NodeIo};
    use crate::ip3y::Geometry;
    use crate::ir::{IrPhase, IrSpec, PhaseIo};
    use crate::journal::Journal;
    use crate::reservation::{parse_reservation, BindMedia, BindNode, Reservation};
    use crate::testing::{CaseDir, FakeClock, ScriptStep, ScriptedSupervisor, Timeline};
    use crate::topology::{graph_records, read_topology};

    const LAB: &str = include_str!("../../fixtures/reservation/valid-lab.txt");
    pub(in crate::ir) const SENSOR: &str = "ov7251_4-0060";
    /// The strobe control's id, as the `dev` lines print it.
    pub(in crate::ir) const STROBE: &str = "0x9c090e";

    /// One fake lab, a watched journal in a case directory and the IR spec
    /// of the lab schedule.
    pub(in crate::ir) struct Rig {
        pub timeline: Timeline,
        pub clock: FakeClock,
        pub sim: Sim,
        pub nonce: String,
        pub digest: [u8; 32],
        pub case: CaseDir,
        pub journal: Journal,
        pub media: Box<dyn NodeIo>,
        pub spec: IrSpec,
    }

    pub(in crate::ir) fn lab() -> Reservation {
        parse_reservation(LAB).expect("the lab reservation parses")
    }

    pub(in crate::ir) fn node(r: &Reservation, entity: &str) -> BindNode {
        r.nodes
            .iter()
            .find(|n| n.entity == entity)
            .cloned()
            .expect("bound entity")
    }

    fn cio2(r: &Reservation) -> &BindMedia {
        r.media.iter().find(|m| m.role == "cio2").expect("cio2")
    }

    /// The lab schedule's burst.
    pub(in crate::ir) fn plan() -> BurstPlan {
        BurstPlan {
            frames: 8,
            first_frame: Duration::from_millis(500),
            per_frame: Duration::from_millis(200),
            clearance: Duration::from_millis(1000),
            ports: Duration::from_millis(2000),
        }
    }

    /// The two steps that let a drain complete.
    pub(in crate::ir) fn idle() -> Vec<ScriptStep> {
        vec![
            ScriptStep::Expect("ports-query".into()),
            ScriptStep::Reply("ports-idle".into()),
        ]
    }

    /// `reply` to `arm-request <ordinal>` once `after` has passed, then the
    /// steps of a completed drain: for a burst that never sends
    /// `arm-recorded`.
    pub(in crate::ir) fn answered(ordinal: u8, reply: &str, after: u64) -> Vec<ScriptStep> {
        let mut script = vec![ScriptStep::GatedReply {
            prefix: format!("arm-request {ordinal}"),
            reply: reply.into(),
            after: Duration::from_millis(after),
        }];
        script.extend(idle());
        script
    }

    /// As [`answered`], with the `arm-recorded` line of a burst that arms
    /// read before the drain.
    pub(in crate::ir) fn cleared(ordinal: u8, reply: &str, after: u64) -> Vec<ScriptStep> {
        let mut script = answered(ordinal, reply, after);
        script.insert(1, ScriptStep::Expect(format!("arm-recorded {ordinal}")));
        script
    }

    impl Rig {
        pub fn new() -> Rig {
            Rig::with_ordinal(2)
        }

        pub fn with_ordinal(ordinal: u8) -> Rig {
            let timeline = Timeline::default();
            let clock = FakeClock::new();
            clock.set_watchdog(Duration::from_secs(5));
            let sim = Sim::lab(Arc::clone(&timeline), clock.clone());
            let r = lab();
            let case = CaseDir::new();
            sim.watch_journal(case.to_path_buf());
            let journal = Journal::open(&case).expect("journal");
            journal.set_tape(Arc::clone(&timeline));
            let media = sim.open_media(cio2(&r)).expect("media");
            let spec = IrSpec {
                sensor: node(&r, &r.ir.sensor),
                csi2: node(&r, &r.ir.csi2),
                video: node(&r, &r.ir.video),
                topology_version: cio2(&r).version,
                code: r.ir.code,
                geometry: Geometry::new(640, 480).expect("geometry"),
                ordinal,
                exposure: 32,
                gain: 16,
            };
            Rig {
                timeline,
                clock,
                sim,
                nonce: r.nonce.clone(),
                digest: crate::sha256::digest(b"operation v1 lab"),
                case,
                journal,
                media,
                spec,
            }
        }

        pub fn io(&self) -> PhaseIo<'_> {
            PhaseIo {
                media: &*self.media,
                journal: &self.journal,
                nonce: &self.nonce,
                digest: self.digest,
                clock: &self.clock,
            }
        }

        pub fn bind(&self) -> IrPhase {
            self.bind_with(&self.sim)
        }

        pub fn bind_with(&self, factory: &dyn NodeFactory) -> IrPhase {
            IrPhase::bind(&self.spec, &mut self.io(), factory).expect("bind")
        }

        /// A scripted supervisor on the rig's clock, its channel taped.
        pub fn supervisor(&self, script: Vec<ScriptStep>) -> (ScriptedSupervisor, Channel) {
            let (supervisor, mut channel) =
                ScriptedSupervisor::start(script, self.clock.clone()).expect("supervisor");
            channel.set_tape(Arc::clone(&self.timeline));
            (supervisor, channel)
        }

        pub fn lines(&self) -> Vec<String> {
            self.timeline
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn mark(&self) -> usize {
            self.lines().len()
        }

        /// The lines from `mark` on without `dev poll` lines.
        pub fn raw(&self, mark: usize) -> Vec<String> {
            self.lines()
                .into_iter()
                .skip(mark)
                .filter(|l| !l.starts_with("dev poll"))
                .collect()
        }

        /// The lines from `mark` on without `dev poll` and `dev qbuf` lines:
        /// the view every whole-sequence assertion uses.
        pub fn view(&self, mark: usize) -> Vec<String> {
            self.raw(mark)
                .into_iter()
                .filter(|l| !l.starts_with("dev qbuf"))
                .collect()
        }

        pub fn closes(&self) -> usize {
            self.lines()
                .iter()
                .filter(|l| l.starts_with("dev close"))
                .count()
        }

        pub fn undo(&self) -> Option<String> {
            fs::read_to_string(self.case.join(format!("undo.{}", self.spec.ordinal))).ok()
        }

        /// The flags of the sensor's link as the graph reports them now.
        pub fn link(&self) -> u32 {
            let top = read_topology(&*self.media).expect("topology");
            let prefix = format!("link cio2 {SENSOR}:0 ");
            let records = graph_records(&top).expect("records");
            let record = records
                .iter()
                .find(|r| r.starts_with(&prefix))
                .expect("link record");
            let flags = record.rsplit(' ').next().expect("flags");
            u32::from_str_radix(flags.trim_start_matches("0x"), 16).expect("hex flags")
        }

        /// The closing checks of a phase that does not end in `Held`: the
        /// strobe pair (0, 0), the sensor idle, never armed outside a stream.
        pub fn settled(&self) {
            assert_eq!(self.sim.strobe(), (0, 0));
            assert!(!self.sim.streaming());
            assert!(!self.sim.armed_outside_stream());
        }

        /// The checks of a held phase: no node closed while held, the
        /// caller parks the phase, and only dropping the parked nodes
        /// closes them.
        pub fn park(&self, phase: IrPhase) {
            assert!(!self.sim.armed_outside_stream());
            assert_eq!(self.closes(), 0, "a node closed while held");
            let parked = phase.park();
            assert_eq!(parked.len(), 3);
            assert_eq!(self.closes(), 0, "a node closed while parked");
            drop(parked);
            assert_eq!(self.closes(), 3);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use super::rig::{answered, cleared, idle, lab, node, plan, Rig, STROBE};
    use super::{Burst, BurstPlan};
    use crate::dev::fake::{Call, FailMode, FrameScript, Sim, DEQUEUED_FLAGS};
    use crate::dev::{zeroed, Dequeued, Mapping, MunmapError, NodeFactory, NodeIo, PlaneQuery};
    use crate::ip3y::{Frame, Geometry, Plane};
    use crate::ir::{FaultOutcome, IrFault, IrStep, Observed};
    use crate::reservation::{BindMedia, BindNode};
    use crate::testing::ScriptStep;
    use crate::uapi::{
        V4l2Capability, V4l2PixFormatMplane, MEDIA_LNK_FL_ENABLED, V4L2_BUF_FLAG_MAPPED,
    };

    const SIZE_IMAGE: usize = 399_360;
    const CLEAR: &str = "clear 2 0000000000000007";

    /// The tail of every refusal before a stream that restores the link: the
    /// restore's read at the reserved topology version, the write, its
    /// readback and the undo record's removal.
    const RESTORED: [&str; 6] = [
        "dev topology",
        "dev topology",
        "dev setup-link 0x0",
        "dev topology",
        "dev topology",
        "jrn remove undo.2",
    ];

    fn s(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| (*l).to_string()).collect()
    }

    /// `REQBUFS` and the four `QUERYBUF` and `mmap` pairs.
    fn maps() -> Vec<String> {
        let mut lines = vec!["dev reqbufs 4".to_string()];
        for i in 0..4 {
            lines.push(format!("dev querybuf {i}"));
            lines.push(format!("dev mmap {i}"));
        }
        lines
    }

    /// The setup up to and including `STREAMON`, without `qbuf` lines.
    fn setup() -> Vec<String> {
        let mut lines = maps();
        lines.extend(s(&["dev g-fmt", "dev streamon"]));
        lines
    }

    /// A completed drain.
    fn drain() -> Vec<String> {
        let mut lines = s(&["wrk> ports-query", "wrk< ports-idle", "dev streamoff"]);
        lines.extend((0..4).map(|i| format!("dev munmap {i}")));
        lines.extend(s(&["dev reqbufs 0", &format!("dev g-ctrl {STROBE}")]));
        lines
    }

    fn dqbufs(sequences: std::ops::RangeInclusive<u32>) -> Vec<String> {
        sequences.map(|n| format!("dev dqbuf {n}")).collect()
    }

    /// The SHA-256 of the bytes of `arm.<ordinal>` in the case directory.
    fn arm_record_digest(rig: &Rig, ordinal: u8) -> [u8; 32] {
        let bytes = std::fs::read(rig.case.join(format!("arm.{ordinal}"))).expect("arm record");
        crate::sha256::digest(&bytes)
    }

    /// The arming lines from `arm-request` through the readback of 1;
    /// `arm-recorded` carries the digest of the arm record's bytes.
    fn arming(rig: &Rig, ordinal: u8, clear: &str) -> Vec<String> {
        let hex = crate::sha256::hex(&arm_record_digest(rig, ordinal));
        vec![
            format!("wrk> arm-request {ordinal}"),
            format!("wrk< {clear}"),
            format!("jrn write arm.{ordinal}"),
            format!("jrn sync arm.{ordinal}"),
            "jrn dirsync".into(),
            format!("wrk> arm-recorded {ordinal} {hex}"),
            format!("dev s-ctrl {STROBE} 1 arm-record-present=true"),
            format!("dev g-ctrl {STROBE}"),
        ]
    }

    fn disarm() -> Vec<String> {
        s(&[
            &format!("dev s-ctrl {STROBE} 0"),
            &format!("dev g-ctrl {STROBE}"),
        ])
    }

    fn strobe_writes(rig: &Rig, mark: usize) -> Vec<String> {
        rig.raw(mark)
            .into_iter()
            .filter(|l| l.starts_with(&format!("dev s-ctrl {STROBE}")))
            .collect()
    }

    fn run(
        rig: &Rig,
        script: Vec<ScriptStep>,
        armed: bool,
        plan: &BurstPlan,
    ) -> (crate::ir::IrPhase, Result<Burst, IrFault>, usize) {
        let mut phase = rig.bind();
        let mark = rig.mark();
        let (supervisor, mut channel) = rig.supervisor(script);
        let result = phase.burst(&mut rig.io(), &mut channel, armed, plan);
        supervisor.finish(channel);
        (phase, result, mark)
    }

    fn refused(result: Result<Burst, IrFault>, step: IrStep) -> IrFault {
        let fault = result.expect_err("a fault");
        assert_eq!((fault.step, fault.outcome), (step, FaultOutcome::Refused));
        assert!(fault.parked.is_none());
        fault
    }

    fn held(result: Result<Burst, IrFault>, step: IrStep) -> IrFault {
        let fault = result.expect_err("a fault");
        assert_eq!((fault.step, fault.outcome), (step, FaultOutcome::Held));
        assert!(fault.parked.is_none(), "the phase keeps its nodes");
        fault
    }

    /// A refusal from `Queue` on: the drain completed, the link waits for
    /// `finish` and the undo record stays.
    fn awaits_evidence(rig: &Rig) {
        assert_eq!(rig.link(), MEDIA_LNK_FL_ENABLED);
        assert!(rig.undo().is_some());
        rig.settled();
    }

    /// The payload the fake writes for `sequence`.
    fn payload(sequence: u32) -> Vec<u8> {
        (0..SIZE_IMAGE)
            .map(|i| (sequence as u8).wrapping_add(i as u8))
            .collect()
    }

    fn ok_frame() -> FrameScript {
        FrameScript {
            sequence: None,
            timestamp: None,
            error: false,
            plane_count: 1,
            bytes_used: None,
            data_offset: 0,
        }
    }

    #[test]
    fn stream_order_for_an_unarmed_burst() {
        let rig = Rig::new();
        let (phase, result, mark) = run(&rig, idle(), false, &plan());
        let burst = result.expect("burst");

        let mut expected = setup();
        expected.extend(dqbufs(0..=7));
        expected.push("dev g-fmt".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);

        // Every buffer is queued before STREAMON, then each frame but the
        // last is requeued.
        let raw = rig.raw(mark);
        let streamon = raw
            .iter()
            .position(|l| l == "dev streamon")
            .expect("streamon");
        let mut start = maps();
        start.extend((0..4).map(|i| format!("dev qbuf {i}")));
        start.extend(s(&["dev g-fmt", "dev streamon"]));
        assert_eq!(raw[..=streamon], start[..]);
        let requeues = raw[streamon..]
            .iter()
            .filter(|l| l.starts_with("dev qbuf"))
            .count();
        assert_eq!(requeues, 7);
        assert!(!rig
            .lines()
            .iter()
            .any(|l| l.starts_with(&format!("dev s-ctrl {STROBE}"))));

        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (0, 0, 0));
        assert_eq!(burst.frames.len(), 8);
        let geometry = Geometry::new(640, 480).expect("geometry");
        let mut padding = 0;
        for (i, frame) in burst.frames.iter().enumerate() {
            let n = i as u32;
            assert_eq!(frame.sequence, n);
            assert_eq!(frame.timestamp, 33_000_000 * u64::from(n + 1));
            let bytes = payload(n);
            assert_eq!(frame.digest, crate::sha256::digest(&bytes));
            let plane = Plane {
                flags: DEQUEUED_FLAGS | V4L2_BUF_FLAG_MAPPED,
                length: SIZE_IMAGE,
                data_offset: 0,
                bytes_used: SIZE_IMAGE,
            };
            padding += Frame::from_plane(geometry, plane, &bytes)
                .expect("frame")
                .padding_chunks();
        }
        assert!(padding > 0);
        assert_eq!(burst.padding_chunks, padding);
        awaits_evidence(&rig);
        drop(phase);
        assert_eq!(rig.closes(), 3);
    }

    #[test]
    fn armed_burst_arms_only_after_clearance_and_a_synced_record() {
        let rig = Rig::new();
        let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan());
        let burst = result.expect("burst");

        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR));
        expected.extend(dqbufs(0..=12));
        expected.extend(disarm());
        expected.push("dev g-fmt".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);

        // No frame before the clear, but the four buffers were queued
        // before the strobe write: their frames are pre-arm, the next is
        // partial.
        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (4, 1, 0));
        let sequences: Vec<u32> = burst.frames.iter().map(|f| f.sequence).collect();
        assert_eq!(sequences, (5..=12).collect::<Vec<_>>());
        // arm-recorded carries the digest of the arm record's own bytes,
        // not the operation line's.
        let recorded = crate::sha256::hex(&arm_record_digest(&rig, 2));
        assert_ne!(arm_record_digest(&rig, 2), rig.digest);
        assert!(rig
            .lines()
            .contains(&format!("wrk> arm-recorded 2 {recorded}")));
        let record = std::fs::read_to_string(rig.case.join("arm.2")).expect("arm.2");
        assert!(
            record.contains("\nclearance 0000000000000007\n"),
            "{record}"
        );
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn pre_arm_frames_are_validated_requeued_and_not_counted() {
        let rig = Rig::new();
        let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 100), true, &plan());
        let burst = result.expect("burst");

        let raw = rig.raw(mark);
        let streamon = raw
            .iter()
            .position(|l| l == "dev streamon")
            .expect("streamon");
        let clear = raw
            .iter()
            .position(|l| l == &format!("wrk< {CLEAR}"))
            .expect("clear");
        let wait = s(&[
            "wrk> arm-request 2",
            "dev dqbuf 0",
            "dev qbuf 0",
            "dev dqbuf 1",
            "dev qbuf 1",
            "dev dqbuf 2",
            "dev qbuf 2",
        ]);
        assert_eq!(raw[streamon + 1..clear], wait[..]);

        let mut expected = setup();
        expected.push("wrk> arm-request 2".into());
        expected.extend(dqbufs(0..=2));
        expected.extend(arming(&rig, 2, CLEAR).into_iter().skip(1));
        expected.extend(dqbufs(3..=15));
        expected.extend(disarm());
        expected.push("dev g-fmt".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);

        // Three in the clearance wait; after the strobe write, four more
        // from the buffers queued before it (buffer 3, and 0 to 2 as the
        // wait requeued them), then the partial frame.
        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (7, 1, 0));
        let sequences: Vec<u32> = burst.frames.iter().map(|f| f.sequence).collect();
        assert_eq!(sequences, (8..=15).collect::<Vec<_>>());
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn clearance_denied_or_late_refuses_without_arming() {
        let late = BurstPlan {
            clearance: Duration::from_millis(100),
            ..plan()
        };
        let mut stalled = vec![ScriptStep::Stall {
            prefix: "arm-request 2".into(),
        }];
        stalled.extend(idle());
        let cases = [
            (answered(2, "deny 2 operator-stop", 50), plan(), 1),
            (stalled, late, 3),
        ];
        for (script, plan, pre_arm) in cases {
            let rig = Rig::new();
            let (phase, result, mark) = run(&rig, script, true, &plan);
            refused(result, IrStep::Clearance);
            let view = rig.view(mark);
            let mut expected = setup();
            expected.push("wrk> arm-request 2".into());
            expected.extend(dqbufs(0..=pre_arm - 1));
            if pre_arm == 1 {
                expected.push("wrk< deny 2 operator-stop".into());
            }
            expected.extend(drain());
            assert_eq!(view, expected);
            assert!(strobe_writes(&rig, mark).is_empty());
            awaits_evidence(&rig);
            drop(phase);
        }
    }

    #[test]
    fn supervisor_loss_before_arm_never_arms() {
        let short = BurstPlan {
            ports: Duration::from_millis(100),
            ..plan()
        };

        // The send of arm-request fails.
        let rig = Rig::new();
        let mut phase = rig.bind();
        let mark = rig.mark();
        let (supervisor, mut channel) = rig.supervisor(vec![]);
        channel.fail_nth_send(1, libc::EPIPE);
        let result = phase.burst(&mut rig.io(), &mut channel, true, &short);
        supervisor.finish(channel);
        // The drain's ports-query goes unanswered: the hold names it.
        held(result, IrStep::PortsIdle);
        let mut expected = setup();
        expected.push("wrk> ports-query".into());
        assert_eq!(rig.view(mark), expected);
        assert!(strobe_writes(&rig, mark).is_empty());
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(rig.sim.streaming());
        rig.park(phase);

        // The supervisor closes while the worker waits.
        let rig = Rig::new();
        let script = vec![ScriptStep::GatedClose {
            prefix: "arm-request 2".into(),
            after: Duration::from_millis(100),
        }];
        let (phase, result, mark) = run(&rig, script, true, &short);
        held(result, IrStep::PortsIdle);
        // The drain's quiet check finds the end of file: no `ports-query`.
        let mut expected = setup();
        expected.push("wrk> arm-request 2".into());
        expected.extend(dqbufs(0..=2));
        assert_eq!(rig.view(mark), expected);
        assert!(strobe_writes(&rig, mark).is_empty());
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(rig.sim.streaming());
        rig.park(phase);
    }

    /// The checks of a hold whose drain completed without any strobe write.
    fn drained_hold(rig: &Rig, mark: usize, phase: crate::ir::IrPhase) {
        let view = rig.view(mark);
        assert!(view.ends_with(&drain()), "{view:?}");
        assert!(strobe_writes(rig, mark).is_empty());
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(!rig.sim.streaming());
        assert!(rig.undo().is_some());
        rig.park(phase);
    }

    #[test]
    fn foreign_or_second_clear_holds_without_arming() {
        // A clear for another ordinal; through run_operation an unread
        // `clear 1` cannot exist, so this is a unit test only.
        let rig = Rig::with_ordinal(3);
        let (phase, result, mark) = run(
            &rig,
            answered(3, "clear 1 0000000000000007", 0),
            true,
            &plan(),
        );
        held(result, IrStep::Clearance);
        assert!(rig
            .view(mark)
            .contains(&"wrk< clear 1 0000000000000007".to_string()));
        drained_hold(&rig, mark, phase);

        // Two answers in one write.
        let rig = Rig::new();
        let both = format!("{CLEAR}\nclear 2 0000000000000008");
        let (phase, result, mark) = run(&rig, answered(2, &both, 0), true, &plan());
        held(result, IrStep::Clearance);
        let mut expected = setup();
        expected.extend(s(&[
            "wrk> arm-request 2",
            &format!("wrk< {CLEAR}"),
            "wrk< clear 2 0000000000000008",
        ]));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        assert!(!rig.case.join("arm.2").exists());
        drained_hold(&rig, mark, phase);

        // The send of arm-recorded fails after the record is synced.
        let rig = Rig::new();
        let mut phase = rig.bind();
        let mark = rig.mark();
        let (supervisor, mut channel) = rig.supervisor(answered(2, CLEAR, 0));
        channel.fail_nth_send(2, libc::EPIPE);
        let result = phase.burst(&mut rig.io(), &mut channel, true, &plan());
        supervisor.finish(channel);
        let fault = held(result, IrStep::ArmRecord);
        assert_eq!(fault.errno, Some(libc::EPIPE));
        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR).into_iter().take(5));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        drained_hold(&rig, mark, phase);
    }

    #[test]
    fn second_clear_after_arm_recorded_holds_without_arming() {
        // The second answer is written as arm-recorded is sent, so the line
        // is waiting when the worker checks the channel before the strobe
        // write.
        let rig = Rig::new();
        let mut script = answered(2, CLEAR, 0);
        script.insert(
            1,
            ScriptStep::ReplyOnSend {
                prefix: "arm-recorded 2".into(),
                reply: "clear 2 0000000000000008".into(),
            },
        );
        let (phase, result, mark) = run(&rig, script, true, &plan());
        assert!(strobe_writes(&rig, mark).is_empty(), "{:?}", rig.raw(mark));
        let fault = held(result, IrStep::Clearance);
        assert_eq!(fault.errno, None);
        assert!(!fault.armed);
        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR).into_iter().take(6));
        expected.push("wrk< clear 2 0000000000000008".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        drained_hold(&rig, mark, phase);
    }

    #[test]
    fn second_clear_while_the_window_closes_holds_before_the_window_is_judged() {
        // While arm-recorded is sent, a second answer arrives and the
        // clearance window closes. The answer holds first, at Clearance,
        // and the drain then completes with its own ports-query; the frame
        // deadline stays far off.
        let rig = Rig::new();
        let far = BurstPlan {
            first_frame: Duration::from_millis(5000),
            ..plan()
        };
        let mut script = answered(2, CLEAR, 0);
        script.insert(
            1,
            ScriptStep::ReplyAndAdvanceOnSend {
                prefix: "arm-recorded 2".into(),
                reply: "clear 2 0000000000000008".into(),
                by: Duration::from_millis(1000),
            },
        );
        let (phase, result, mark) = run(&rig, script, true, &far);
        assert!(strobe_writes(&rig, mark).is_empty(), "{:?}", rig.raw(mark));
        let fault = held(result, IrStep::Clearance);
        assert_eq!(fault.errno, None);
        assert!(!fault.armed);
        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR).into_iter().take(6));
        expected.push("wrk< clear 2 0000000000000008".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        drained_hold(&rig, mark, phase);
    }

    /// Runs a burst on a channel that already holds the first `Reply` of
    /// `script` when `burst` starts.
    fn run_answered_early(
        rig: &Rig,
        script: Vec<ScriptStep>,
        armed: bool,
    ) -> (crate::ir::IrPhase, Result<Burst, IrFault>, usize) {
        let mut phase = rig.bind();
        let mark = rig.mark();
        let (supervisor, mut channel) = rig.supervisor(script);
        assert!(
            channel.await_input(Duration::from_secs(5)),
            "the early line"
        );
        let result = phase.burst(&mut rig.io(), &mut channel, armed, &plan());
        supervisor.finish(channel);
        (phase, result, mark)
    }

    #[test]
    fn clear_buffered_before_the_request_holds_without_arming() {
        let rig = Rig::new();
        let mut script = vec![ScriptStep::Reply(CLEAR.into())];
        script.extend(idle());
        let (phase, result, mark) = run_answered_early(&rig, script, true);
        no_arming(&rig);
        let fault = held(result, IrStep::Clearance);
        assert_eq!(fault.errno, None);
        assert!(!fault.armed);
        let mut expected = setup();
        expected.push(format!("wrk< {CLEAR}"));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        assert!(!rig.lines().contains(&"wrk> arm-request 2".to_owned()));
        drained_hold(&rig, mark, phase);
    }

    #[test]
    fn ports_idle_before_the_request_holds() {
        let rig = Rig::new();
        let (phase, result, mark) =
            run_answered_early(&rig, vec![ScriptStep::Reply("ports-idle".into())], false);
        let fault = held(result, IrStep::PortsIdle);
        assert_eq!(fault.errno, None);
        let mut expected = setup();
        expected.extend(dqbufs(0..=7));
        expected.extend(s(&["dev g-fmt", "wrk< ports-idle"]));
        assert_eq!(rig.view(mark), expected);
        assert!(!rig.lines().iter().any(|l| l == "dev streamoff"));
        assert!(!rig.lines().iter().any(|l| l == "wrk> ports-query"));
        assert!(rig.sim.streaming());
        assert_eq!(rig.sim.strobe(), (0, 0));
        rig.park(phase);
    }

    #[test]
    fn reused_clearance_token_holds_without_arming() {
        let rig = Rig::with_ordinal(3);
        rig.journal
            .write_arm(1, &rig.nonce, 7, &rig.digest)
            .expect("arm.1");
        let (phase, result, mark) = run(
            &rig,
            answered(3, "clear 3 0000000000000007", 0),
            true,
            &plan(),
        );
        held(result, IrStep::Clearance);
        let mut expected = setup();
        expected.extend(s(&["wrk> arm-request 3", "wrk< clear 3 0000000000000007"]));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        assert!(!rig.case.join("arm.3").exists());
        drained_hold(&rig, mark, phase);
    }

    #[test]
    fn format_drift_before_streamon_refuses() {
        let rig = Rig::new();
        let mut phase = rig.bind();
        {
            // Another client sets the format: S_FMT has no busy check.
            let video = rig
                .sim
                .open_node(&node(&lab(), "ipu3-cio2_1"))
                .expect("video");
            let mut f: V4l2PixFormatMplane = zeroed();
            video.g_fmt(&mut f).expect("g-fmt");
            f.height += 2;
            video.s_fmt(&mut f).expect("s-fmt");
        }
        let mark = rig.mark();
        let (supervisor, mut channel) = rig.supervisor(idle());
        let result = phase.burst(&mut rig.io(), &mut channel, false, &plan());
        supervisor.finish(channel);
        let fault = refused(result, IrStep::Readback);
        assert_eq!(fault.errno, None);
        let mut expected = maps();
        expected.push("dev g-fmt".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        assert!(!rig.lines().iter().any(|l| l == "dev streamon"));
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn buffers_failure_releases_and_restores() {
        let restored = |mut lines: Vec<String>| {
            lines.extend(s(&RESTORED));
            lines
        };
        let cases = [
            (Call::Reqbufs, 1, restored(s(&["dev reqbufs 4"]))),
            (
                Call::Querybuf,
                2,
                restored(s(&[
                    "dev reqbufs 4",
                    "dev querybuf 0",
                    "dev mmap 0",
                    "dev querybuf 1",
                    "dev munmap 0",
                    "dev reqbufs 0",
                ])),
            ),
            (
                Call::Mmap,
                3,
                restored(s(&[
                    "dev reqbufs 4",
                    "dev querybuf 0",
                    "dev mmap 0",
                    "dev querybuf 1",
                    "dev mmap 1",
                    "dev querybuf 2",
                    "dev mmap 2",
                    "dev munmap 0",
                    "dev munmap 1",
                    "dev reqbufs 0",
                ])),
            ),
        ];
        for (call, n, expected) in cases {
            let rig = Rig::new();
            rig.sim.fail_nth(call, n, FailMode::Before, libc::EIO);
            let (phase, result, mark) = run(&rig, vec![], false, &plan());
            let fault = refused(result, IrStep::Buffers);
            assert_eq!(fault.errno, Some(libc::EIO), "{call:?}");
            assert_eq!(rig.view(mark), expected, "{call:?}");
            assert!(phase.link_restored());
            assert_eq!(rig.undo(), None);
            assert_eq!(rig.link(), 0);

            // finish has nothing left to do: it only closes the nodes.
            let mark = rig.mark();
            phase.finish(&mut rig.io(), true).expect("finish");
            let closes = s(&[
                "dev close ov7251_4-0060",
                "dev close ipu3-csi2_1",
                "dev close ipu3-cio2_1",
            ]);
            assert_eq!(rig.lines()[mark..], closes[..]);
            rig.settled();
        }
    }

    #[test]
    fn queue_failure_drains_and_awaits_evidence() {
        let rig = Rig::new();
        rig.sim.fail_nth(Call::Qbuf, 2, FailMode::Before, libc::EIO);
        let (phase, result, mark) = run(&rig, idle(), false, &plan());
        let fault = refused(result, IrStep::Queue);
        assert_eq!(fault.errno, Some(libc::EIO));
        let mut expected = maps();
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        let raw = rig.raw(mark);
        assert_eq!(raw.iter().filter(|l| l.starts_with("dev qbuf")).count(), 2);
        awaits_evidence(&rig);

        phase.finish(&mut rig.io(), true).expect("finish");
        assert_eq!(rig.link(), 0);
        assert_eq!(rig.undo(), None);
        rig.settled();
    }

    #[test]
    fn start_failure_drains_and_awaits_evidence_before_restoring() {
        let mut expected = setup();
        expected.extend(drain());
        for mode in [FailMode::Before, FailMode::After] {
            let rig = Rig::new();
            rig.sim.fail_nth(Call::Streamon, 1, mode, libc::EIO);
            let (phase, result, mark) = run(&rig, idle(), false, &plan());
            let fault = refused(result, IrStep::Start);
            assert_eq!(fault.errno, Some(libc::EIO));
            assert_eq!(rig.view(mark), expected, "{mode:?}");
            awaits_evidence(&rig);
            phase.finish(&mut rig.io(), true).expect("finish");
            assert_eq!(rig.link(), 0);
            assert_eq!(rig.undo(), None);
            rig.settled();
        }

        // A busy port leaves the queue untouched.
        for (mode, streaming) in [(FailMode::Before, false), (FailMode::After, true)] {
            let rig = Rig::new();
            rig.sim.fail_nth(Call::Streamon, 1, mode, libc::EIO);
            let script = vec![
                ScriptStep::Expect("ports-query".into()),
                ScriptStep::Reply("ports-busy ipu3-cio2_0".into()),
            ];
            let (phase, result, mark) = run(&rig, script, false, &plan());
            held(result, IrStep::PortsIdle);
            let mut busy = setup();
            busy.extend(s(&["wrk> ports-query", "wrk< ports-busy ipu3-cio2_0"]));
            assert_eq!(rig.view(mark), busy, "{mode:?}");
            assert_eq!(rig.sim.strobe(), (0, 0));
            assert_eq!(rig.sim.streaming(), streaming, "{mode:?}");
            rig.park(phase);
        }
    }

    #[test]
    fn arm_record_write_failure_holds_after_the_drain() {
        let rig = Rig::new();
        // An arm.2 left in place with another token: the write must not
        // replace it.
        rig.journal
            .write_arm(2, &rig.nonce, 99, &rig.digest)
            .expect("arm.2");
        let (phase, result, mark) = run(&rig, answered(2, CLEAR, 0), true, &plan());
        let fault = held(result, IrStep::ArmRecord);
        assert_eq!(fault.errno, Some(libc::EEXIST));
        let mut expected = setup();
        expected.extend(s(&["wrk> arm-request 2", &format!("wrk< {CLEAR}")]));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        drained_hold(&rig, mark, phase);
    }

    #[test]
    fn arm_write_failure_disarms() {
        for case in ["before", "after", "readback"] {
            let rig = Rig::new();
            let mut phase = rig.bind();
            match case {
                // The exposure and gain writes are the first two.
                "before" => rig
                    .sim
                    .fail_nth(Call::SCtrl, 3, FailMode::Before, libc::EIO),
                "after" => rig.sim.fail_nth(Call::SCtrl, 3, FailMode::After, libc::EIO),
                _ => rig.sim.strobe_readback(vec![0]),
            }
            let mark = rig.mark();
            let (supervisor, mut channel) = rig.supervisor(cleared(2, CLEAR, 0));
            let result = phase.burst(&mut rig.io(), &mut channel, true, &plan());
            supervisor.finish(channel);
            refused(result, IrStep::Arm);
            let mut expected = setup();
            let mut arm = arming(&rig, 2, CLEAR);
            if case != "readback" {
                arm.pop();
            }
            expected.extend(arm);
            expected.extend(disarm());
            expected.extend(drain());
            assert_eq!(rig.view(mark), expected, "{case}");
            awaits_evidence(&rig);
            drop(phase);
        }
    }

    #[test]
    fn ports_busy_holds() {
        let rig = Rig::new();
        let script = vec![
            ScriptStep::GatedReply {
                prefix: "arm-request 2".into(),
                reply: CLEAR.into(),
                after: Duration::ZERO,
            },
            ScriptStep::Expect("arm-recorded 2".into()),
            ScriptStep::Expect("ports-query".into()),
            ScriptStep::Reply("ports-busy ipu3-cio2_0".into()),
        ];
        let (phase, result, mark) = run(&rig, script, true, &plan());
        held(result, IrStep::PortsIdle);
        let view = rig.view(mark);
        let mut tail = disarm();
        tail.extend(s(&[
            "dev g-fmt",
            "wrk> ports-query",
            "wrk< ports-busy ipu3-cio2_0",
        ]));
        assert!(view.ends_with(&tail), "{view:?}");
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(rig.sim.streaming());
        rig.park(phase);
    }

    #[test]
    fn ports_timeout_holds() {
        let rig = Rig::new();
        let script = vec![
            ScriptStep::GatedReply {
                prefix: "arm-request 2".into(),
                reply: CLEAR.into(),
                after: Duration::ZERO,
            },
            ScriptStep::Expect("arm-recorded 2".into()),
            ScriptStep::Stall {
                prefix: "ports-query".into(),
            },
        ];
        let short = BurstPlan {
            ports: Duration::from_millis(100),
            ..plan()
        };
        let (phase, result, mark) = run(&rig, script, true, &short);
        held(result, IrStep::PortsIdle);
        let view = rig.view(mark);
        let mut tail = disarm();
        tail.extend(s(&["dev g-fmt", "wrk> ports-query"]));
        assert!(view.ends_with(&tail), "{view:?}");
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(rig.sim.streaming());
        rig.park(phase);
    }

    /// A video node whose `nth` `G_FMT` reports two more lines than the
    /// driver's format: another client's `S_FMT` during the burst.
    struct Tampered {
        inner: Box<dyn NodeIo>,
        calls: AtomicU32,
        nth: u32,
    }

    impl NodeIo for Tampered {
        fn querycap(&self, cap: &mut V4l2Capability) -> io::Result<()> {
            self.inner.querycap(cap)
        }
        fn g_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
            self.inner.g_fmt(f)?;
            if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.nth {
                f.height += 2;
                f.plane_fmt[0].sizeimage = f.plane_fmt[0].bytesperline * f.height;
            }
            Ok(())
        }
        fn s_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
            self.inner.s_fmt(f)
        }
        fn reqbufs(&self, count: u32) -> io::Result<u32> {
            self.inner.reqbufs(count)
        }
        fn querybuf(&self, index: u32) -> io::Result<PlaneQuery> {
            self.inner.querybuf(index)
        }
        fn mmap(&self, offset: u64, length: usize) -> io::Result<Mapping> {
            self.inner.mmap(offset, length)
        }
        fn copy_mapping(&self, m: &Mapping) -> io::Result<Vec<u8>> {
            self.inner.copy_mapping(m)
        }
        fn munmap(&self, m: Mapping) -> Result<(), MunmapError> {
            self.inner.munmap(m)
        }
        fn qbuf(&self, index: u32) -> io::Result<()> {
            self.inner.qbuf(index)
        }
        fn poll(&self, timeout: Duration) -> io::Result<bool> {
            self.inner.poll(timeout)
        }
        fn dqbuf(&self) -> io::Result<Dequeued> {
            self.inner.dqbuf()
        }
        fn streamon(&self) -> io::Result<()> {
            self.inner.streamon()
        }
        fn streamoff(&self) -> io::Result<()> {
            self.inner.streamoff()
        }
    }

    struct Tamper {
        sim: Sim,
        nth: u32,
    }

    impl NodeFactory for Tamper {
        fn open_media(&self, bind: &BindMedia) -> io::Result<Box<dyn NodeIo>> {
            self.sim.open_media(bind)
        }
        fn open_node(&self, bind: &BindNode) -> io::Result<Box<dyn NodeIo>> {
            let inner = self.sim.open_node(bind)?;
            if bind.entity != "ipu3-cio2_1" {
                return Ok(inner);
            }
            Ok(Box::new(Tampered {
                inner,
                calls: AtomicU32::new(0),
                nth: self.nth,
            }))
        }
    }

    #[test]
    fn format_readback_failure_refuses() {
        // Bind reads the format three times and the burst once before
        // STREAMON; the fifth read is the one after the burst.
        for (case, errno) in [("fails", Some(libc::EIO)), ("differs", None)] {
            let rig = Rig::new();
            let mut phase = if case == "fails" {
                rig.sim.fail_nth(Call::GFmt, 5, FailMode::Before, libc::EIO);
                rig.bind()
            } else {
                rig.bind_with(&Tamper {
                    sim: rig.sim.clone(),
                    nth: 5,
                })
            };
            let mark = rig.mark();
            let (supervisor, mut channel) = rig.supervisor(cleared(2, CLEAR, 0));
            let result = phase.burst(&mut rig.io(), &mut channel, true, &plan());
            supervisor.finish(channel);
            let fault = refused(result, IrStep::Readback);
            assert_eq!(fault.errno, errno, "{case}");
            let mut expected = setup();
            expected.extend(arming(&rig, 2, CLEAR));
            expected.extend(dqbufs(0..=12));
            expected.extend(disarm());
            expected.push("dev g-fmt".into());
            expected.extend(drain());
            assert_eq!(rig.view(mark), expected, "{case}");
            awaits_evidence(&rig);
            drop(phase);
        }
    }

    #[test]
    fn stop_or_release_failure_holds() {
        // The pair each case leaves is (0, 0): the disarm came first.
        let cases = [
            (Call::Streamoff, 1, IrStep::Stop, "dev streamoff", true),
            (Call::Munmap, 1, IrStep::Unmap, "dev munmap 0", false),
            (Call::Reqbufs, 2, IrStep::Release, "dev reqbufs 0", false),
        ];
        for (call, n, step, last, streaming) in cases {
            let rig = Rig::new();
            rig.sim.fail_nth(call, n, FailMode::Before, libc::EIO);
            let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan());
            let fault = held(result, step);
            assert_eq!(fault.errno, Some(libc::EIO));
            let view = rig.view(mark);
            assert_eq!(view.last().map(String::as_str), Some(last), "{call:?}");
            assert_eq!(rig.sim.strobe(), (0, 0), "{call:?}");
            assert_eq!(rig.sim.streaming(), streaming, "{call:?}");
            assert!(rig.undo().is_some());
            rig.park(phase);
        }
    }

    #[test]
    fn strobe_nonzero_after_stop_holds() {
        let rig = Rig::new();
        let mut phase = rig.bind();
        // The arm readback, the disarm readback, then the final one.
        rig.sim.strobe_readback(vec![1, 0, 1]);
        let mark = rig.mark();
        let (supervisor, mut channel) = rig.supervisor(cleared(2, CLEAR, 0));
        let result = phase.burst(&mut rig.io(), &mut channel, true, &plan());
        supervisor.finish(channel);
        held(result, IrStep::Stop);
        let view = rig.view(mark);
        assert!(view.ends_with(&drain()), "{view:?}");
        // The readback lied; the pair the fake holds is (0, 0).
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(!rig.sim.streaming());
        rig.park(phase);
    }

    #[test]
    fn failed_disarm_makes_no_further_writes() {
        let rig = Rig::new();
        // Exposure, gain, the strobe write of 1, then the disarm.
        rig.sim
            .fail_nth(Call::SCtrl, 4, FailMode::Before, libc::EIO);
        let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan());
        let fault = held(result, IrStep::Disarm);
        assert_eq!(fault.errno, Some(libc::EIO));
        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR));
        expected.extend(dqbufs(0..=12));
        expected.push(format!("dev s-ctrl {STROBE} 0"));
        assert_eq!(rig.view(mark), expected);
        // The view hides QBUF and poll: nothing at all follows the write.
        assert_eq!(
            rig.raw(mark).last(),
            Some(&format!("dev s-ctrl {STROBE} 0"))
        );
        assert_eq!(rig.sim.strobe(), (1, 1));
        assert!(rig.sim.streaming());
        // Parking keeps the stream running armed and every node open.
        assert!(!rig.sim.armed_outside_stream());
        assert_eq!(rig.closes(), 0);
        let parked = phase.park();
        assert_eq!(parked.len(), 3);
        assert_eq!(rig.closes(), 0);
        assert!(rig.sim.streaming());
        assert!(!rig.sim.armed_outside_stream());
        // This drop stands for the process exit; library code never drops a
        // `Parked`.
        drop(parked);
    }

    /// One invalid buffer, or one failing call, of the `Capture` row.
    struct CaptureCase {
        name: &'static str,
        /// Sets the fault on the fake; `armed` tells whether the clearance
        /// wait made one `poll` first.
        apply: fn(&Sim, bool),
        per_frame: Duration,
        /// The fault lands in the clearance wait, before the strobe write:
        /// only an armed burst has one.
        in_clearance: bool,
    }

    fn bad(edit: fn(&mut FrameScript)) -> Vec<FrameScript> {
        let mut frame = ok_frame();
        edit(&mut frame);
        vec![frame]
    }

    fn capture_cases() -> Vec<CaptureCase> {
        let lab = Duration::from_millis(200);
        vec![
            CaptureCase {
                name: "error-flag",
                apply: |sim, _| sim.frames(bad(|f| f.error = true)),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "two-planes",
                apply: |sim, _| sim.frames(bad(|f| f.plane_count = 2)),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "sequence-repeat",
                apply: |sim, _| {
                    let mut repeat = ok_frame();
                    repeat.sequence = Some(0);
                    sim.frames(vec![ok_frame(), repeat]);
                },
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "sequence-lower",
                apply: |sim, _| {
                    let (mut high, mut low) = (ok_frame(), ok_frame());
                    high.sequence = Some(5);
                    low.sequence = Some(3);
                    sim.frames(vec![high, low]);
                },
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "payload",
                apply: |sim, _| sim.frames(bad(|f| f.bytes_used = Some(SIZE_IMAGE - 32))),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "offset-payload",
                apply: |sim, _| {
                    sim.frames(bad(|f| {
                        f.data_offset = 64;
                        f.bytes_used = Some(SIZE_IMAGE);
                    }))
                },
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                // A data offset no payload extent can follow: the worker
                // refuses it, the fake must not panic computing a default.
                name: "offset-max",
                apply: |sim, _| {
                    sim.frames(bad(|f| {
                        f.data_offset = usize::MAX;
                        f.bytes_used = Some(5);
                    }))
                },
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "offset-max-default-extent",
                apply: |sim, _| sim.frames(bad(|f| f.data_offset = usize::MAX)),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "poll-timeout",
                apply: |_, _| {},
                per_frame: Duration::from_millis(20),
                in_clearance: false,
            },
            CaptureCase {
                name: "poll-error",
                // Armed, the clearance wait polls once, so the second poll
                // is the first after the strobe write.
                apply: |sim, armed| {
                    sim.fail_nth(
                        Call::Poll,
                        if armed { 2 } else { 1 },
                        FailMode::Before,
                        libc::EIO,
                    )
                },
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "dqbuf-error",
                apply: |sim, _| sim.fail_nth(Call::Dqbuf, 1, FailMode::Before, libc::EIO),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "qbuf-error",
                // Four QBUF before STREAMON; the fifth requeues the first frame.
                apply: |sim, _| sim.fail_nth(Call::Qbuf, 5, FailMode::Before, libc::EIO),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "mapping-error",
                apply: |sim, _| sim.fail_nth(Call::CopyMapping, 1, FailMode::Before, libc::EIO),
                per_frame: lab,
                in_clearance: false,
            },
            CaptureCase {
                name: "clearance-poll-error",
                // The poll of the clearance wait, before the strobe write.
                apply: |sim, _| sim.fail_nth(Call::Poll, 1, FailMode::Before, libc::EIO),
                per_frame: lab,
                in_clearance: true,
            },
        ]
    }

    /// A dequeue as the pinned vb2 returns it, `V4L2_BUF_FLAG_DONE` clear
    /// (the fake's flags are [`DEQUEUED_FLAGS`] and `MAPPED`, as its own
    /// test pins), is a completed frame; `V4L2_BUF_FLAG_ERROR` set refuses.
    #[test]
    fn a_dequeue_with_done_clear_is_a_frame_and_error_refuses() {
        let rig = Rig::new();
        let (phase, result, _) = run(&rig, idle(), false, &plan());
        let burst = result.expect("frames with DONE clear are accepted");
        assert_eq!(burst.frames.len(), 8);
        drop(phase);
        let dequeued: Vec<String> = rig
            .lines()
            .into_iter()
            .filter(|l| l.starts_with("dev dqbuf "))
            .collect();
        assert_eq!(dequeued.len(), 8);

        let rig = Rig::new();
        let mut error = ok_frame();
        error.error = true;
        rig.sim.frames(vec![ok_frame(), error]);
        let (phase, result, mark) = run(&rig, idle(), false, &plan());
        refused(result, IrStep::Capture);
        let view = rig.view(mark);
        assert!(view.ends_with(&drain()), "{view:?}");
        assert_eq!(
            view.iter().filter(|l| l.starts_with("dev dqbuf ")).count(),
            2
        );
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn capture_rejects_each_invalid_buffer() {
        for case in capture_cases().into_iter().filter(|c| !c.in_clearance) {
            let rig = Rig::new();
            (case.apply)(&rig.sim, false);
            let plan = BurstPlan {
                per_frame: case.per_frame,
                ..plan()
            };
            let (phase, result, mark) = run(&rig, idle(), false, &plan);
            let fault = refused(result, IrStep::Capture);
            if case.name == "dqbuf-error" {
                // A refusal before any dequeue observed nothing.
                assert_eq!(fault.observed, Observed::default());
            }
            let view = rig.view(mark);
            assert!(view.ends_with(&drain()), "{}: {view:?}", case.name);
            // The only G_FMT is the one before STREAMON: a drain reads none.
            assert_eq!(
                view.iter().filter(|l| *l == "dev g-fmt").count(),
                1,
                "{}",
                case.name
            );
            assert!(strobe_writes(&rig, mark).is_empty(), "{}", case.name);
            awaits_evidence(&rig);
            drop(phase);
        }

        // Buffers completed in one interrupt share one timestamp.
        let rig = Rig::new();
        let mut shared = ok_frame();
        shared.timestamp = Some(5_000);
        rig.sim.frames(vec![shared, shared]);
        let (phase, result, _) = run(&rig, idle(), false, &plan());
        let burst = result.expect("a shared timestamp is accepted");
        assert_eq!(burst.frames[0].timestamp, 5_000);
        assert_eq!(burst.frames[1].timestamp, 5_000);
        assert_eq!(burst.frames[1].sequence, 1);
        drop(phase);
        rig.settled();

        // A gap is counted, not refused.
        let rig = Rig::new();
        let mut frames = vec![ok_frame(); 7];
        let mut gap = ok_frame();
        gap.sequence = Some(10);
        frames.push(gap);
        rig.sim.frames(frames);
        let (phase, result, _) = run(&rig, idle(), false, &plan());
        let burst = result.expect("a gap is accepted");
        assert_eq!(burst.gaps, 3);
        assert_eq!(burst.frames.last().map(|f| f.sequence), Some(10));
        drop(phase);
        rig.settled();
    }

    #[test]
    fn capture_fault_while_armed_disarms_before_stopping() {
        for case in capture_cases() {
            let rig = Rig::new();
            (case.apply)(&rig.sim, true);
            let plan = BurstPlan {
                per_frame: case.per_frame,
                ..plan()
            };
            if case.in_clearance {
                // The supervisor never answers, so the fault comes first:
                // a refusal at `Capture`, no strobe write, no disarm, and
                // the drain completes on `ports-idle`.
                let mut script = vec![ScriptStep::Stall {
                    prefix: "arm-request 2".into(),
                }];
                script.extend(idle());
                let (phase, result, mark) = run(&rig, script, true, &plan);
                let fault = refused(result, IrStep::Capture);
                assert_eq!(fault.errno, Some(libc::EIO), "{}", case.name);
                assert_eq!(fault.observed, Observed::default(), "{}", case.name);
                let mut expected = setup();
                expected.push("wrk> arm-request 2".into());
                expected.extend(drain());
                assert_eq!(rig.view(mark), expected, "{}", case.name);
                assert!(rig.lines().iter().any(|l| l == "dev poll error"));
                assert!(strobe_writes(&rig, mark).is_empty(), "{}", case.name);
                assert!(!rig.case.join("arm.2").exists(), "{}", case.name);
                awaits_evidence(&rig);
                drop(phase);
                continue;
            }
            let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan);
            refused(result, IrStep::Capture);
            let view = rig.view(mark);
            let mut tail = disarm();
            tail.extend(drain());
            assert!(view.ends_with(&tail), "{}: {view:?}", case.name);
            let armed = format!("dev s-ctrl {STROBE} 1 arm-record-present=true");
            let at = view.iter().position(|l| *l == armed).expect("armed");
            assert_eq!(
                view[at + 1],
                format!("dev g-ctrl {STROBE}"),
                "{}",
                case.name
            );
            assert_eq!(
                view.iter().filter(|l| *l == "dev g-fmt").count(),
                1,
                "{}",
                case.name
            );
            awaits_evidence(&rig);
            drop(phase);
        }

        // The disarm itself fails: no further write at all.
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::Dqbuf, 1, FailMode::Before, libc::EIO);
        rig.sim
            .fail_nth(Call::SCtrl, 4, FailMode::Before, libc::EIO);
        let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan());
        let fault = held(result, IrStep::Disarm);
        assert_eq!(fault.errno, Some(libc::EIO));
        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR));
        expected.push("dev dqbuf error".into());
        expected.push(format!("dev s-ctrl {STROBE} 0"));
        assert_eq!(rig.view(mark), expected);
        // The view hides QBUF and poll: nothing at all follows the write.
        assert_eq!(
            rig.raw(mark).last(),
            Some(&format!("dev s-ctrl {STROBE} 0"))
        );
        assert_eq!(rig.sim.strobe(), (1, 1));
        assert!(rig.sim.streaming());
        assert!(!rig.sim.armed_outside_stream());
        assert_eq!(rig.closes(), 0);
        let parked = phase.park();
        assert_eq!(rig.closes(), 0);
        assert!(!rig.sim.armed_outside_stream());
        // This drop stands for the process exit; library code never drops a
        // `Parked`.
        drop(parked);
    }

    #[test]
    fn failed_release_after_a_buffers_fault_holds() {
        // A Buffers fault after one mapping, then each cleanup call fails;
        // the hold names the failed call's step.
        let cases = [
            (Call::Munmap, 1, "dev munmap 0", IrStep::Unmap),
            (Call::Reqbufs, 2, "dev reqbufs 0", IrStep::Release),
            (
                Call::SetupLink,
                2,
                "dev setup-link 0x0",
                IrStep::RestoreLink,
            ),
        ];
        for (call, n, last, step) in cases {
            let rig = Rig::new();
            let mut phase = rig.bind();
            rig.sim
                .fail_nth(Call::Querybuf, 2, FailMode::Before, libc::EIO);
            rig.sim.fail_nth(call, n, FailMode::Before, libc::EIO);
            let mark = rig.mark();
            let (supervisor, mut channel) = rig.supervisor(vec![]);
            let result = phase.burst(&mut rig.io(), &mut channel, false, &plan());
            supervisor.finish(channel);
            let fault = held(result, step);
            assert_eq!(fault.errno, Some(libc::EIO), "{call:?}");
            let view = rig.view(mark);
            assert_eq!(view.last().map(String::as_str), Some(last), "{call:?}");
            assert!(!view.iter().any(|l| l == "wrk> ports-query"), "{call:?}");
            assert!(!rig.sim.streaming());
            rig.park(phase);
        }

        // The restore's link setup and readback succeed, and the undo
        // record is gone, so clear_undo fails.
        let rig = Rig::new();
        let mut phase = rig.bind();
        std::fs::remove_file(rig.case.join("undo.2")).expect("undo.2");
        rig.sim
            .fail_nth(Call::Reqbufs, 1, FailMode::Before, libc::EIO);
        let (supervisor, mut channel) = rig.supervisor(vec![]);
        let result = phase.burst(&mut rig.io(), &mut channel, false, &plan());
        supervisor.finish(channel);
        let fault = held(result, IrStep::ClearUndo);
        assert_eq!(fault.errno, Some(libc::ENOENT));
        assert_eq!(rig.link(), 0);
        rig.park(phase);
    }

    #[test]
    fn disarm_readback_other_than_zero_holds_in_stop_and_abort() {
        for case in ["stop", "abort"] {
            let rig = Rig::new();
            let mut phase = rig.bind();
            if case == "abort" {
                rig.sim
                    .fail_nth(Call::Dqbuf, 1, FailMode::Before, libc::EIO);
            }
            // The arm readback, then the disarm's.
            rig.sim.strobe_readback(vec![1, 1]);
            let mark = rig.mark();
            let (supervisor, mut channel) = rig.supervisor(cleared(2, CLEAR, 0));
            let result = phase.burst(&mut rig.io(), &mut channel, true, &plan());
            supervisor.finish(channel);
            let fault = held(result, IrStep::Disarm);
            assert_eq!(fault.errno, None, "{case}");
            let raw = rig.raw(mark);
            assert_eq!(raw.last(), Some(&format!("dev g-ctrl {STROBE}")), "{case}");
            assert!(!raw.iter().any(|l| l == "wrk> ports-query"), "{case}");
            assert!(rig.sim.streaming(), "{case}");
            rig.park(phase);
        }
    }

    /// No arm record, no `arm-recorded` and no strobe write anywhere in the
    /// timeline: checked before the outcome, so a breach shows as one.
    fn no_arming(rig: &Rig) {
        let lines = rig.lines();
        assert!(
            !lines.iter().any(|l| l.starts_with("jrn write arm.")),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("wrk> arm-recorded")),
            "{lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.starts_with(&format!("dev s-ctrl {STROBE}"))),
            "{lines:?}"
        );
        assert!(!rig.case.join("arm.2").exists());
    }

    /// The checks of a refusal during the clearance wait: nothing armed,
    /// the drain completed.
    fn never_armed(rig: &Rig, mark: usize) {
        no_arming(rig);
        assert!(rig.view(mark).ends_with(&drain()));
        awaits_evidence(rig);
    }

    #[test]
    fn clear_at_the_first_frame_deadline_never_arms() {
        // The first frame completes at 33 ms; the first-frame deadline and
        // the clear both fall at 20 ms, so the stream has delivered nothing.
        let rig = Rig::new();
        let short = BurstPlan {
            first_frame: Duration::from_millis(20),
            ..plan()
        };
        let (phase, result, mark) = run(&rig, answered(2, CLEAR, 20), true, &short);
        no_arming(&rig);
        let fault = refused(result, IrStep::Capture);
        assert_eq!(fault.errno, None);
        let mut expected = setup();
        expected.extend(s(&["wrk> arm-request 2", &format!("wrk< {CLEAR}")]));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        never_armed(&rig, mark);
        drop(phase);
    }

    /// `CLEAR` at once on `arm-request 2`, the clock moved `by` ms while
    /// `arm-recorded 2` is sent, then a completed drain.
    fn advanced_on_record(by: u64) -> Vec<ScriptStep> {
        let mut script = answered(2, CLEAR, 0);
        script.insert(
            1,
            ScriptStep::Advance {
                prefix: "arm-recorded 2".into(),
                by: Duration::from_millis(by),
            },
        );
        script
    }

    /// The checks of a burst that recorded its arm and then refused before
    /// the strobe write: `arm.2` stays, no strobe write, never armed.
    fn recorded_not_armed(rig: &Rig, mark: usize, fault: &IrFault) {
        assert!(!fault.armed);
        assert!(rig.case.join("arm.2").exists());
        assert!(rig
            .lines()
            .iter()
            .any(|l| l.starts_with("wrk> arm-recorded 2")));
        assert!(strobe_writes(rig, mark).is_empty(), "{:?}", rig.raw(mark));
        assert!(rig.view(mark).ends_with(&drain()));
        awaits_evidence(rig);
    }

    #[test]
    fn clearance_window_closed_at_the_strobe_write_refuses_without_arming() {
        // The frame deadline stays far off, so only the window closes.
        let rig = Rig::new();
        let far = BurstPlan {
            first_frame: Duration::from_millis(5000),
            ..plan()
        };
        let (phase, result, mark) = run(&rig, advanced_on_record(1000), true, &far);
        let fault = refused(result, IrStep::Clearance);
        assert_eq!(fault.errno, None);
        recorded_not_armed(&rig, mark, &fault);
        drop(phase);
    }

    #[test]
    fn frame_deadline_lapsed_at_the_strobe_write_refuses_without_arming() {
        // The clearance window stays open; the first-frame deadline of
        // 500 ms passes while arm-recorded is sent.
        let rig = Rig::new();
        let open = BurstPlan {
            clearance: Duration::from_millis(5000),
            ..plan()
        };
        let (phase, result, mark) = run(&rig, advanced_on_record(600), true, &open);
        let fault = refused(result, IrStep::Capture);
        assert_eq!(fault.errno, None);
        recorded_not_armed(&rig, mark, &fault);
        drop(phase);
    }

    #[test]
    fn clearance_window_still_open_at_the_strobe_write_arms() {
        let rig = Rig::new();
        let (phase, result, mark) = run(&rig, advanced_on_record(100), true, &plan());
        let burst = result.expect("burst");
        assert!(burst.armed);
        assert_eq!(
            strobe_writes(&rig, mark),
            [
                format!("dev s-ctrl {STROBE} 1 arm-record-present=true"),
                format!("dev s-ctrl {STROBE} 0"),
            ]
        );
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn frames_completed_before_the_strobe_write_are_pre_arm() {
        // The arm record's sync and the send take 150 ms: four frames
        // complete (33, 66, 99 and 132 ms) before the strobe write at
        // 160 ms, and none of them may enter the burst.
        let rig = Rig::new();
        let (phase, result, _) = run(&rig, advanced_on_record(150), true, &plan());
        let burst = result.expect("burst");
        assert!(burst.armed);
        let strobe_ns = 160_000_000;
        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (4, 1, 0));
        assert!(burst.frames.iter().all(|f| f.timestamp > strobe_ns));
        let sequences: Vec<u32> = burst.frames.iter().map(|f| f.sequence).collect();
        assert_eq!(sequences, (5..=12).collect::<Vec<_>>());
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn frames_completed_before_the_strobe_write_and_serviced_after_are_pre_arm() {
        // The arm record's sync and the send take 150 ms, and every
        // interrupt is serviced 200 ms after its frame completes. The four
        // frames that complete at 33, 66, 99 and 132 ms, before the strobe
        // write, fill the four buffers queued before it, but no poll sees
        // them before 233 to 332 ms, after the write, and those later times
        // are their stamps. None of them may enter the burst.
        let rig = Rig::new();
        rig.sim.interrupt_lag(Duration::from_millis(200));
        let (phase, result, mark) = run(&rig, advanced_on_record(150), true, &plan());
        let burst = result.expect("burst");
        assert!(burst.armed);
        // While every queued buffer waits 200 ms for its service, the
        // frames due then find no buffer, land in the dummy buffer and
        // still advance the sequence (ipu3-cio2.c:595): nine are skipped.
        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (4, 1, 9));
        let sequences: Vec<u32> = burst.frames.iter().map(|f| f.sequence).collect();
        assert_eq!(sequences, [8, 9, 10, 14, 15, 16, 17, 21]);

        // No frame was pollable before the write: the four are the first
        // dequeues after it.
        let view = rig.view(mark);
        let recorded = view
            .iter()
            .position(|l| l.starts_with("wrk> arm-recorded 2"))
            .expect("arm-recorded");
        let write = format!("dev s-ctrl {STROBE} 1 arm-record-present=true");
        assert_eq!(view[recorded + 1], write);
        assert_eq!(view[recorded + 3..recorded + 7], dqbufs(0..=3)[..]);
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn at_most_four_frames_are_set_aside_and_zero_stamps_still_count() {
        // Every frame reports timestamp 0, as from a clock other than the
        // monotonic one. No stamp is compared: the four frames from the
        // buffers queued before the strobe write are pre-arm, the fifth,
        // from a buffer requeued after it, is partial, and the next eight
        // are the burst. The script holds 64 such frames and then the
        // fake's ordinary ones, so a rule that set aside more ends once
        // they run out instead of hanging, and fails on the counts.
        const SCRIPTED: usize = 64;
        let rig = Rig::new();
        let mut zero = ok_frame();
        zero.timestamp = Some(0);
        rig.sim.frames(vec![zero; SCRIPTED]);
        let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan());
        let burst = result.expect("burst");
        assert!(burst.armed);
        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (4, 1, 0));
        let sequences: Vec<u32> = burst.frames.iter().map(|f| f.sequence).collect();
        assert_eq!(sequences, (5..=12).collect::<Vec<_>>());
        assert!(burst.frames.iter().all(|f| f.timestamp == 0));

        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR));
        expected.extend(dqbufs(0..=12));
        expected.extend(disarm());
        expected.push("dev g-fmt".into());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn an_unarmed_burst_sets_no_frame_aside() {
        // No strobe write, so no buffer was queued before one: zero stamps
        // change nothing and every frame counts from the first.
        let rig = Rig::new();
        let mut zero = ok_frame();
        zero.timestamp = Some(0);
        rig.sim.frames(vec![zero; 8]);
        let (phase, result, mark) = run(&rig, idle(), false, &plan());
        let burst = result.expect("burst");
        assert!(!burst.armed);
        assert_eq!((burst.pre_arm, burst.partial, burst.gaps), (0, 0, 0));
        let sequences: Vec<u32> = burst.frames.iter().map(|f| f.sequence).collect();
        assert_eq!(sequences, (0..=7).collect::<Vec<_>>());
        assert!(strobe_writes(&rig, mark).is_empty());
        rig.settled();
        drop(phase);
    }

    #[test]
    fn a_stream_stalled_after_the_strobe_write_refuses_at_its_deadline() {
        // A clear at once; every interrupt is serviced 10 s late, so after
        // the strobe write no frame becomes pollable before the first-frame
        // deadline of 500 ms. The capture refuses, the abort disarms, and
        // the drain completes.
        let rig = Rig::new();
        rig.sim.interrupt_lag(Duration::from_secs(10));
        let (phase, result, mark) = run(&rig, cleared(2, CLEAR, 0), true, &plan());
        let fault = refused(result, IrStep::Capture);
        assert_eq!(fault.errno, None);
        assert!(fault.armed);
        assert_eq!(fault.observed, Observed::default());
        let mut expected = setup();
        expected.extend(arming(&rig, 2, CLEAR));
        expected.extend(disarm());
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        assert_eq!(rig.clock.now(), Duration::from_millis(500));
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn a_frame_at_its_deadline_is_late() {
        // The fake's first frame completes at 33 ms.
        let at = BurstPlan {
            first_frame: Duration::from_millis(33),
            ..plan()
        };
        let rig = Rig::new();
        let (phase, result, mark) = run(&rig, idle(), false, &at);
        let fault = refused(result, IrStep::Capture);
        assert_eq!(fault.errno, None);
        assert!(rig.view(mark).ends_with(&drain()));
        awaits_evidence(&rig);
        drop(phase);

        // One tick (1 ns) later the same frame is on time.
        let after = BurstPlan {
            first_frame: Duration::from_millis(33) + Duration::from_nanos(1),
            ..plan()
        };
        let rig = Rig::new();
        let (phase, result, _) = run(&rig, idle(), false, &after);
        assert_eq!(result.expect("burst").frames.len(), 8);
        drop(phase);
    }

    #[test]
    fn a_pre_arm_frame_at_its_deadline_is_late() {
        // The rule of a_frame_at_its_deadline_is_late in the clearance wait.
        let at = BurstPlan {
            first_frame: Duration::from_millis(33),
            ..plan()
        };
        let rig = Rig::new();
        let mut stalled = vec![ScriptStep::Stall {
            prefix: "arm-request 2".into(),
        }];
        stalled.extend(idle());
        let (phase, result, mark) = run(&rig, stalled, true, &at);
        refused(result, IrStep::Capture);
        no_arming(&rig);
        let mut expected = setup();
        expected.extend(s(&["wrk> arm-request 2", "dev dqbuf 0"]));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        drop(phase);
    }

    #[test]
    fn clear_at_the_clearance_deadline_is_late() {
        let rig = Rig::new();
        let short = BurstPlan {
            clearance: Duration::from_millis(100),
            ..plan()
        };
        let (phase, result, mark) = run(&rig, answered(2, CLEAR, 100), true, &short);
        no_arming(&rig);
        let fault = refused(result, IrStep::Clearance);
        assert_eq!(fault.errno, None);
        let mut expected = setup();
        expected.push("wrk> arm-request 2".into());
        expected.extend(dqbufs(0..=2));
        expected.push(format!("wrk< {CLEAR}"));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        never_armed(&rig, mark);
        drop(phase);
    }

    #[test]
    fn late_clear_with_a_reused_token_or_a_second_answer_holds() {
        let short = BurstPlan {
            clearance: Duration::from_millis(100),
            ..plan()
        };
        let second = format!("{CLEAR}\nclear 2 0000000000000008");
        for case in ["reused", "second"] {
            let rig = Rig::new();
            let reply = if case == "reused" {
                rig.journal
                    .write_arm(1, &rig.nonce, 7, &rig.digest)
                    .expect("arm.1");
                CLEAR
            } else {
                second.as_str()
            };
            let (phase, result, mark) = run(&rig, answered(2, reply, 100), true, &short);
            // `no_arming` reads every line, and `arm.1` is written above.
            assert!(!rig.case.join("arm.2").exists(), "{case}");
            assert!(!rig
                .raw(mark)
                .iter()
                .any(|l| l.starts_with("jrn write arm.") || l.starts_with("wrk> arm-recorded")));
            let fault = held(result, IrStep::Clearance);
            assert_eq!(fault.errno, None, "{case}");
            let mut expected = setup();
            expected.push("wrk> arm-request 2".into());
            expected.extend(dqbufs(0..=2));
            expected.push(format!("wrk< {CLEAR}"));
            if case == "second" {
                expected.push("wrk< clear 2 0000000000000008".into());
            }
            expected.extend(drain());
            assert_eq!(rig.view(mark), expected, "{case}");
            drained_hold(&rig, mark, phase);
        }
    }

    #[test]
    fn first_frame_deadline_refuses_a_stream_that_delivers_nothing() {
        // The first frame completes at 33 ms, after the deadline.
        let short = BurstPlan {
            first_frame: Duration::from_millis(20),
            ..plan()
        };
        let mut stalled = vec![ScriptStep::Stall {
            prefix: "arm-request 2".into(),
        }];
        stalled.extend(idle());
        for (armed, script) in [(false, idle()), (true, stalled)] {
            let rig = Rig::new();
            let (phase, result, mark) = run(&rig, script, armed, &short);
            let fault = refused(result, IrStep::Capture);
            assert_eq!(fault.errno, None);
            let mut expected = setup();
            if armed {
                expected.push("wrk> arm-request 2".into());
            }
            expected.extend(drain());
            assert_eq!(rig.view(mark), expected, "armed {armed}");
            assert!(!rig.lines().iter().any(|l| l.starts_with("dev dqbuf")));
            never_armed(&rig, mark);
            drop(phase);
        }
    }

    #[test]
    fn capture_fault_before_any_arm_write_makes_no_strobe_write() {
        let rig = Rig::new();
        let mut late = ok_frame();
        late.error = true;
        rig.sim.frames(vec![ok_frame(), late]);
        let mut script = vec![ScriptStep::Stall {
            prefix: "arm-request 2".into(),
        }];
        script.extend(idle());
        let (phase, result, mark) = run(&rig, script, true, &plan());
        refused(result, IrStep::Capture);
        let mut expected = setup();
        expected.push("wrk> arm-request 2".into());
        expected.extend(dqbufs(0..=1));
        expected.extend(drain());
        assert_eq!(rig.view(mark), expected);
        assert!(!rig
            .lines()
            .iter()
            .any(|l| l.starts_with(&format!("dev s-ctrl {STROBE}"))));
        awaits_evidence(&rig);
        drop(phase);
    }

    #[test]
    fn a_hold_never_closes_a_node() {
        // bind: an undo record already there holds with the nodes parked.
        let rig = Rig::new();
        std::fs::write(rig.case.join("undo.2"), "left behind\n").expect("undo.2");
        let fault =
            crate::ir::IrPhase::bind(&rig.spec, &mut rig.io(), &rig.sim).expect_err("a hold");
        assert_eq!(fault.outcome, FaultOutcome::Held);
        assert_eq!(fault.parked.as_ref().map(crate::dev::Parked::len), Some(3));
        assert_eq!(rig.closes(), 0);
        drop(fault);
        assert_eq!(rig.closes(), 3);

        // burst: the phase keeps its nodes and the caller parks it.
        let rig = Rig::new();
        let script = vec![
            ScriptStep::Expect("ports-query".into()),
            ScriptStep::Reply("ports-busy ipu3-cio2_0".into()),
        ];
        let (phase, result, _) = run(&rig, script, false, &plan());
        held(result, IrStep::PortsIdle);
        assert_eq!(rig.sim.strobe(), (0, 0));
        assert!(rig.sim.streaming());
        rig.park(phase);

        // finish: an unconfirmed phase returns its nodes in the fault.
        let rig = Rig::new();
        let (phase, result, _) = run(&rig, idle(), false, &plan());
        result.expect("burst");
        let fault = phase.finish(&mut rig.io(), false).expect_err("a hold");
        assert_eq!(fault.outcome, FaultOutcome::Held);
        assert_eq!(fault.parked.as_ref().map(crate::dev::Parked::len), Some(3));
        assert_eq!(rig.closes(), 0);
        drop(fault);
        assert_eq!(rig.closes(), 3);
        rig.settled();
    }
}
