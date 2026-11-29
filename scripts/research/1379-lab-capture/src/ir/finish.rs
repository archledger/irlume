// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The end of the IR phase, after the supervisor's `phase-confirmed`:
//! restore the link only if it is still in the state this phase set, read
//! it back, remove the undo record, then close the nodes.
//!
//! A phase whose link a refusal before any stream already restored has
//! nothing left to do. Without the confirmation, with a link in another
//! state, a topology of another version than the reserved one, or a
//! readback that differs, the phase holds: nothing is
//! written, the undo record stays and the nodes are parked.

use super::bind::{errno, link_flags};
use super::{FaultOutcome, IrFault, IrPhase, IrStep, Observed, PhaseIo};
use crate::uapi::MEDIA_LNK_FL_ENABLED;

impl IrPhase {
    /// Ends the phase once the supervisor's `phase-confirmed` arrived or
    /// did not (`confirmed`): reads the sensor link, which must be in the
    /// enabled state this phase set in a topology of the reserved version,
    /// restores its prior flags, reads it
    /// back and removes `undo.<ordinal>`, then closes the nodes. After a
    /// refusal that already restored the link, it only closes them.
    ///
    /// # Errors
    ///
    /// A [`FaultOutcome::Held`] fault at [`IrStep::RestoreLink`] without
    /// the confirmation, for a link in another state or a topology of
    /// another version, or when a link call fails or a readback differs; at [`IrStep::ClearUndo`] when removing
    /// the undo record fails. Nothing further is written and
    /// [`IrFault::parked`] holds the three nodes. A hold at `RestoreLink`
    /// leaves `undo.<ordinal>` in place. A hold at `ClearUndo` preserves the
    /// open nodes, not necessarily that file: `clear_undo` unlinks the
    /// record before the directory sync that may fail, or found it already
    /// gone. The undo record is not the attempt record: `attempt.unresolved`
    /// stays in place on any hold.
    pub fn finish(mut self, io: &mut PhaseIo<'_>, confirmed: bool) -> Result<(), IrFault> {
        if self.link_restored {
            return Ok(());
        }
        if !confirmed {
            return Err(self.held(None));
        }
        let enabled = self.link.flags | MEDIA_LNK_FL_ENABLED;
        // A read of another topology version fails here, before any write.
        match link_flags(io.media, self.link_id, self.version) {
            Ok(flags) if flags == enabled => {}
            Ok(_) => return Err(self.held(None)),
            Err(e) => return Err(self.held(errno(&e))),
        }
        if let Err(failed) = self.put_link_back(io) {
            return Err(self.held_at(failed.step, failed.errno));
        }
        drop(self);
        Ok(())
    }

    /// A hold of `finish` at `RestoreLink`, with the nodes parked.
    fn held(self, errno: Option<i32>) -> IrFault {
        self.held_at(IrStep::RestoreLink, errno)
    }

    /// A hold of `finish` at `step`, with the nodes parked.
    fn held_at(self, step: IrStep, errno: Option<i32>) -> IrFault {
        IrFault {
            step,
            errno,
            outcome: FaultOutcome::Held,
            parked: Some(self.park()),
            armed: false,
            observed: Observed::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::burst::rig::{idle, plan, Rig, SENSOR};
    use crate::ir::{FaultOutcome, IrStep};
    use crate::uapi::MEDIA_LNK_FL_ENABLED;

    const CLOSES: [&str; 3] = [
        "dev close ov7251_4-0060",
        "dev close ipu3-csi2_1",
        "dev close ipu3-cio2_1",
    ];

    /// A bound phase after a completed unarmed burst.
    fn streamed(rig: &Rig) -> crate::ir::IrPhase {
        let mut phase = rig.bind();
        let (supervisor, mut channel) = rig.supervisor(idle());
        phase
            .burst(&mut rig.io(), &mut channel, false, &plan())
            .expect("burst");
        supervisor.finish(channel);
        phase
    }

    #[test]
    fn unconfirmed_phase_keeps_the_link_and_the_undo_record() {
        let rig = Rig::new();
        let phase = streamed(&rig);
        let mark = rig.mark();
        let fault = phase
            .finish(&mut rig.io(), false)
            .expect_err("an unconfirmed phase holds");
        assert_eq!(fault.outcome, FaultOutcome::Held);
        assert_eq!(fault.step, IrStep::RestoreLink);
        assert_eq!(fault.parked.as_ref().map(crate::dev::Parked::len), Some(3));
        assert_eq!(rig.lines()[mark..], [] as [String; 0]);
        assert!(rig.undo().is_some());
        assert_eq!(rig.link(), MEDIA_LNK_FL_ENABLED);
        assert_eq!(rig.closes(), 0);
        rig.settled();
        drop(fault);
        assert_eq!(rig.closes(), 3);
    }

    #[test]
    fn confirmed_phase_restores_the_link_and_clears_the_undo_record() {
        let rig = Rig::new();
        let phase = streamed(&rig);
        let mark = rig.mark();
        phase.finish(&mut rig.io(), true).expect("finish");
        let mut expected: Vec<String> = [
            "dev topology",
            "dev topology",
            "dev setup-link 0x0",
            "dev topology",
            "dev topology",
            "jrn remove undo.2",
        ]
        .map(String::from)
        .to_vec();
        expected.extend(CLOSES.map(String::from));
        assert_eq!(rig.lines()[mark..], expected[..]);
        assert_eq!(rig.undo(), None);
        assert_eq!(rig.link(), 0);
        rig.settled();
    }

    #[test]
    fn failed_undo_clear_in_finish_holds_at_clear_undo() {
        let rig = Rig::new();
        let phase = streamed(&rig);
        std::fs::remove_file(rig.case.join("undo.2")).expect("undo.2");
        let fault = phase
            .finish(&mut rig.io(), true)
            .expect_err("a failed clear_undo holds");
        assert_eq!(
            (fault.step, fault.outcome),
            (IrStep::ClearUndo, FaultOutcome::Held)
        );
        assert_eq!(fault.errno, Some(libc::ENOENT));
        assert_eq!(rig.link(), 0);
        assert_eq!(rig.closes(), 0);
        drop(fault);
        assert_eq!(rig.closes(), 3);
    }

    #[test]
    fn finish_after_a_changed_topology_version_holds() {
        // The graph re-registered during the burst: the link id the phase
        // read at bind may name another link now, so finish writes nothing
        // by id.
        let rig = Rig::new();
        let mut phase = rig.bind();
        rig.sim
            .bump_topology_version_before_nth(crate::dev::fake::Call::Dqbuf, 1, "cio2");
        let (supervisor, mut channel) = rig.supervisor(idle());
        phase
            .burst(&mut rig.io(), &mut channel, false, &plan())
            .expect("burst");
        supervisor.finish(channel);
        let mark = rig.mark();
        let fault = phase
            .finish(&mut rig.io(), true)
            .expect_err("a changed topology version holds");
        assert_eq!(
            (fault.step, fault.outcome),
            (IrStep::RestoreLink, FaultOutcome::Held)
        );
        assert_eq!(fault.errno, None);
        assert_eq!(rig.lines()[mark..], ["dev topology", "dev topology"]);
        assert!(rig.undo().is_some());
        assert_eq!(rig.link(), MEDIA_LNK_FL_ENABLED);
        assert_eq!(rig.closes(), 0);
        rig.settled();
        drop(fault);
        assert_eq!(rig.closes(), 3);
    }

    #[test]
    fn finish_with_a_foreign_link_state_holds() {
        let rig = Rig::new();
        let phase = streamed(&rig);
        // Another client disabled the link this phase enabled.
        rig.sim.mutate_link(SENSOR, 0, 0);
        let mark = rig.mark();
        let fault = phase
            .finish(&mut rig.io(), true)
            .expect_err("a foreign link state holds");
        assert_eq!(
            (fault.step, fault.outcome),
            (IrStep::RestoreLink, FaultOutcome::Held)
        );
        assert_eq!(fault.errno, None);
        assert_eq!(rig.lines()[mark..], ["dev topology", "dev topology"]);
        assert!(rig.undo().is_some());
        assert_eq!(rig.closes(), 0);
        rig.settled();
        drop(fault);
        assert_eq!(rig.closes(), 3);
    }
}
