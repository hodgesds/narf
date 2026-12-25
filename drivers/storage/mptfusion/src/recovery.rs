// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptbase.c (mpt_do_ioc_recovery,
//   mpt_SoftResetHandler, mpt_HardResetHandler, mpt_fault_reset_work,
//   mpt_suspend, mpt_resume) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// - drivers/message/fusion/mptscsih.c (mptscsih_IssueTaskMgmt,
//   mptscsih_abort, mptscsih_dev_reset, mptscsih_target_reset,
//   mptscsih_bus_reset, mptscsih_host_reset) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptscsih.c
// Modified 2026-12-24: rewritten in Rust for NARF; the steps from an abort to
// a reset of the adapter are the driver's own, and suspend and shutdown drain
// the disks' write caches.
// Linux kernel credits: see LICENSES.md.

//! What happens when commands do not end, or the controller fails: task
//! management, resets, and the way into and out of a suspend.
//!
//! All of it runs with the chip's recovery gate held, which the two functions
//! of a dual chip share: a reset of one is a reset of the other.

use core::fmt::Write;
use core::sync::atomic::Ordering;

use narf_block::scsi_device::ResetScope;

use crate::adapter::{held, Adapter, Chip, Gate, Lost, OwnFrame, Pass, SlotState, MEMBER};
use crate::ioc::{Ioc, IocError};
use crate::mpi::{self, db, func, Context, Kind, Reply, Task};
use crate::units::WORK;

/// How long suspend and shutdown wait for outstanding commands.
pub(crate) const DRAIN_MS: u64 = 10_000;
/// How long the reply to a command may take that task management ended.
const ENDED_MS: u64 = 1_000;

impl Adapter {
    pub(crate) fn hold(&self, why: u8) {
        self.hw.lock().held |= why;
    }

    pub(crate) fn release(&self, why: u8) {
        let mut hw = self.hw.lock();
        hw.held &= !why;
        if hw.held == 0 {
            hw.wake_waiters();
        }
    }

    // ── task management ───────────────────────────────────────────

    /// Have the controller end or look for commands. The recovery gate's
    /// owner only.
    pub(crate) fn task(
        &self,
        task: Task,
        (target, lun): (u32, u8),
        link_reset: bool,
        context: u32,
    ) -> Result<Reply, Lost> {
        let raw = self.ioc.doorbell();
        if raw & db::STATE != db::OPERATIONAL
            || raw & db::ACTIVE != 0 && !self.ioc.facts().hi_pri_queue
        {
            return Err(Lost::Busy);
        }
        let ms = if self.ioc.model.sas { 30_000 } else { 10_000 };
        let [id, bus, ..] = target.to_le_bytes();
        self.hold(held::TASK);
        let r = self.exchange(
            OwnFrame::Task,
            &mpi::task_mgmt(task, bus, id, lun, link_reset, context),
            ms,
        );
        self.release(held::TASK);
        r
    }

    /// [`Self::task`] to end commands: whether it did. A controller that does
    /// not even answer is reset, which ends them as well.
    fn end_by(&self, task: Task, at: (u32, u8), context: u32) -> bool {
        if self.ioc.state() != db::OPERATIONAL {
            return self.host_reset(false);
        }
        // A bus reset resets a SAS link, too.
        match self.task(task, at, task == Task::BusReset, context) {
            Ok(r) => mpi::task_done(task, &r),
            Err(Lost::TimedOut) => {
                self.host_reset(!self.ioc.model.sas);
                false
            }
            Err(Lost::Busy | Lost::Reset) => false,
        }
    }

    /// Wait for the command that timed out in `slot` to end.
    fn wait_ended(&self, slot: usize) -> bool {
        self.ioc.regs.wait(ENDED_MS, &mut || {
            self.process_replies();
            // The mark goes with the command: another may get the slot.
            let hw = self.hw.lock();
            hw.slots[slot].state != SlotState::InFlight || !hw.slots[slot].timed_out
        })
    }

    /// End the command in `slot` if it is overdue, by the mildest means that
    /// works. Process context, no lock held.
    pub(crate) fn recover(&self, slot: u16) {
        let _g = self.recovery();
        // Several overdue commands may queue here; an earlier recovery may
        // have ended this one, even reused its slot.
        self.process_replies();
        let i = usize::from(slot);
        let (at, volume) = {
            let mut hw = self.hw.lock();
            let s = &hw.slots[i];
            if s.state != SlotState::InFlight || s.deadline_ns > narf_time::monotonic_ns() {
                return;
            }
            let t = Self::index_of(s.target).map(|t| hw.targets[t]);
            let extend = t.is_some_and(|t| t.delayed);
            let s = &mut hw.slots[i];
            if extend {
                // The controller waits for the device to come back, and ends
                // the command if it does not (`mptsas_eh_timed_out`).
                s.deadline_ns = Self::deadline(s.timeout_ms.max(1_000));
                return;
            }
            s.timed_out = true;
            ((s.target, s.lun), t.is_some_and(|t| t.volume))
        };
        let name = self.name();
        let _ = writeln!(
            narf_console::Writer,
            "  {name}: command timed out on target {:#x}, aborting",
            at.0
        );
        let context = Context {
            kind: Kind::Scsi,
            index: slot,
        };
        // Neither volumes nor their members take aborts, and members no
        // resets of their own.
        let member = at.0 & MEMBER != 0;
        if !volume && !member {
            self.end_by(Task::Abort, at, context.encode());
            if self.wait_ended(i) {
                return;
            }
        }
        if !member {
            for task in [Task::LunReset, Task::TargetReset] {
                self.end_by(task, at, 0);
                if self.wait_ended(i) {
                    return;
                }
            }
        }
        self.end_by(Task::BusReset, (at.0 & 0xFF00, 0), 0);
        if self.wait_ended(i) {
            return;
        }
        let _ = writeln!(narf_console::Writer, "  {name}: resetting the adapter");
        self.host_reset(true);
    }

    /// Recover every command past its deadline.
    pub(crate) fn recover_overdue(&self) {
        let now = narf_time::monotonic_ns();
        loop {
            let overdue = {
                let hw = self.hw.lock();
                hw.slots
                    .iter()
                    .position(|s| s.state == SlotState::InFlight && s.deadline_ns <= now)
            };
            match overdue {
                Some(slot) => self.recover(slot as u16),
                None => return,
            }
        }
    }

    /// Reset what `scope` says, for `SG_SCSI_RESET`. What is in flight there
    /// ends with a reset status, and whoever sent it tries again.
    pub(crate) fn reset(&self, target: u32, scope: ResetScope) -> bool {
        let _g = self.recovery();
        match self.hw.lock().gate {
            Gate::Open => {}
            Gate::Dead if scope == ResetScope::Host => {}
            _ => return false,
        }
        match scope {
            // A reset of the target is one of each of its units, whichever
            // was meant.
            ResetScope::Device | ResetScope::Target => {
                target & MEMBER == 0 && self.end_by(Task::TargetReset, (target, 0), 0)
            }
            // The firmware negotiates again what it had been asked for.
            ResetScope::Bus => self.end_by(Task::BusReset, (target & 0xFF00, 0), 0),
            ResetScope::Host => self.host_reset(true),
        }
    }

    // ── resets ────────────────────────────────────────────────────

    /// Keep everybody off the controller, which is about to be reset. False
    /// if it is stopped anyway.
    fn hold_for_reset(&self) -> bool {
        let hw = &mut *self.hw.lock();
        if !hw.running {
            return false;
        }
        hw.held |= held::RESET;
        self.ioc.quiet();
        true
    }

    /// Make `ioc` ready for bring-up, and see to the other function if that
    /// took a reset of the whole chip. The recovery gate's owner only.
    pub(crate) fn ready_chip(
        ioc: &Ioc,
        chip: &Chip,
        peer: Option<&Self>,
        force: bool,
    ) -> Result<(), IocError> {
        let peer = peer.filter(|p| p.hold_for_reset());
        let hard = ioc.make_ready(force, chip.firmware().as_deref());
        if let Some(p) = peer {
            if matches!(hard, Ok(false) | Err(IocError::Gone | IocError::Peer)) {
                p.unmask();
                p.release(held::RESET);
            } else {
                let up = p
                    .ioc
                    .make_ready(false, chip.firmware().as_deref())
                    .and_then(|_| p.start_over());
                p.end_reset(up);
            }
        }
        hard.map(drop)
    }

    /// Bring a controller that is ready back into operation.
    fn start_over(&self) -> Result<(), IocError> {
        // It lost all it knew, and touches no memory of ours.
        self.flush();
        self.ioc.retry_facts()?;
        self.prime();
        self.ioc.start()?;
        self.ioc.enable_events()
    }

    fn end_reset(&self, up: Result<(), IocError>) -> bool {
        if let Err(e) = up {
            let _ = writeln!(
                narf_console::Writer,
                "  {}: the adapter does not come back: {e:?}",
                self.name()
            );
            // It may still write to memory of commands about to end.
            self.ioc.quiet();
            self.ioc.regs.bus_master(false);
        }
        self.flush();
        {
            let hw = &mut *self.hw.lock();
            if up.is_err() {
                hw.running = false;
                if hw.gate != Gate::Closed {
                    hw.gate = Gate::Dead;
                }
            } else if hw.gate == Gate::Dead {
                hw.gate = Gate::Open;
            }
            // Discovery, if one was under way, starts over.
            hw.held = 0;
            hw.wake_waiters();
        }
        self.resets.fetch_add(1, Ordering::AcqRel);
        if up.is_ok() {
            self.unmask();
            self.after_reset();
        }
        up.is_ok()
    }

    /// Reset the controller and bring it up again: every command in flight
    /// ends. `mild`: try a reset of its message queues before one of the
    /// chip. The recovery gate's owner only.
    pub(crate) fn host_reset(&self, mild: bool) -> bool {
        {
            let mut hw = self.hw.lock();
            if hw.gate == Gate::Dead {
                // Another chance.
                hw.running = true;
                self.ioc.regs.bus_master(true);
            }
        }
        // What is done already need not be done again.
        self.process_replies();
        if !self.hold_for_reset() {
            return false;
        }
        let mut up = Err(IocError::NotReady);
        if mild && !matches!(self.ioc.state(), db::FAULT | db::RESET) {
            up = self
                .ioc
                .send_reset(func::MESSAGE_UNIT_RESET)
                .and_then(|()| self.start_over());
        }
        if up.is_err() {
            up = Self::ready_chip(&self.ioc, &self.chip, self.peer().as_deref(), true)
                .and_then(|()| self.start_over());
        }
        self.end_reset(up)
    }

    /// The controller did not answer a request of the driver's own, sent when
    /// it had been reset `seen` times. Process context, no gate held.
    pub(crate) fn unstick(&self, seen: u64) {
        let _g = self.recovery();
        if self.resets.load(Ordering::Acquire) == seen {
            let _ = writeln!(
                narf_console::Writer,
                "  {}: no answer, resetting the adapter",
                self.name()
            );
            self.host_reset(true);
        }
    }

    /// Look whether the controller is well (`mpt_fault_reset_work`).
    pub(crate) fn check_health(&self) {
        let raw = self.ioc.doorbell();
        if raw & db::STATE != db::FAULT && raw != u32::MAX {
            return;
        }
        let _g = self.recovery();
        // Whoever had the gate may have seen to it.
        let raw = self.ioc.doorbell();
        if raw == u32::MAX {
            if self.hold_for_reset() {
                self.end_reset(Err(IocError::Gone));
            }
        } else if raw & db::STATE == db::FAULT {
            let _ = writeln!(
                narf_console::Writer,
                "  {}: the adapter reports fault {:#06x}, resetting it",
                self.name(),
                raw & db::DATA
            );
            self.host_reset(false);
        }
    }

    // ── power management ──────────────────────────────────────────

    /// Stop taking commands, finish those in flight, drain every disk's
    /// write cache and stop the controller. `Err`: a cache could not be
    /// drained; the adapter runs on.
    pub(crate) fn quiesce(&self, to: Gate) -> Result<(), ()> {
        let dead = {
            let mut hw = self.hw.lock();
            let dead = hw.gate == Gate::Dead;
            if !dead {
                hw.gate = Gate::Suspended;
            }
            dead
        };
        if dead {
            // Nothing is left to save.
            if to == Gate::Closed {
                self.hw.lock().gate = to;
            }
            return Ok(());
        }
        let mut drained = self
            .ioc
            .regs
            .wait(self.drain_ms.load(Ordering::Relaxed), &mut || {
                self.process_replies();
                self.in_flight() == 0
            });
        if !drained && to == Gate::Closed {
            // There is no later. What is still under way, a user's command
            // most likely, matters less than the caches.
            let _g = self.recovery();
            self.host_reset(true);
            drained = self.in_flight() == 0;
        }
        let flushed = drained
            && self.units.disks().iter().all(|d| {
                d.drain_cache_via(&mut |c| self.execute_inner(c, Pass::Suspend))
                    .is_ok()
            });
        if !flushed && to == Gate::Suspended {
            self.reopen();
            return Err(());
        }
        self.stop(to);
        if flushed {
            Ok(())
        } else {
            Err(())
        }
    }

    /// Stop the controller: it interrupts no more, and touches no memory.
    fn stop(&self, to: Gate) {
        let _g = self.recovery();
        // A page being read or written comes first.
        let _b = self.base();
        let running = self.hold_for_reset();
        if running && self.ioc.send_reset(func::MESSAGE_UNIT_RESET).is_err() {
            let _ = writeln!(
                narf_console::Writer,
                "  {}: the adapter does not stop",
                self.name()
            );
        }
        self.ioc.quiet();
        if to == Gate::Suspended {
            self.ioc.regs.save();
        }
        self.ioc.regs.bus_master(false);
        self.flush();
        let hw = &mut *self.hw.lock();
        hw.running = false;
        hw.gate = to;
        hw.held = 0;
        if to == Gate::Closed {
            hw.wake_waiters();
        }
    }

    /// Take commands again, unless recovery failed meanwhile.
    fn reopen(&self) {
        let mut hw = self.hw.lock();
        if hw.gate == Gate::Suspended {
            hw.gate = Gate::Open;
        }
        hw.wake_waiters();
    }

    pub(crate) fn resume(&self) {
        if self.hw.lock().gate != Gate::Suspended {
            return;
        }
        let _g = self.recovery();
        self.ioc.regs.restore();
        self.ioc.regs.bus_master(true);
        if self.ioc.model.ports_off() {
            self.ioc.regs.decode_ports(false);
        }
        {
            let mut hw = self.hw.lock();
            hw.running = true;
            hw.held = held::RESET;
        }
        self.ioc.quiet();
        // It says ready before its firmware is. The outcome shows below.
        if self.ioc.model.stale_doorbell() {
            let _ = self.ioc.kick_start(true, self.chip.firmware().as_deref());
        }
        let up = Self::ready_chip(&self.ioc, &self.chip, self.peer().as_deref(), false)
            .and_then(|()| self.start_over());
        if self.end_reset(up) {
            self.reopen();
        }
    }

    /// The parallel bus's agreements and the SAS topology have to be gone
    /// over again.
    fn after_reset(&self) {
        self.spi.bus_was_reset();
        if self.ioc.model.sas {
            self.units.look_again();
        }
        WORK.kick();
    }

    /// Whether the command in `slot` is still one at `target`.
    pub(crate) fn is_outstanding(&self, slot: u16, target: u32) -> bool {
        let hw = self.hw.lock();
        let s = &hw.slots[usize::from(slot)];
        s.state == SlotState::InFlight && s.target == target
    }

    /// Slots and units of the commands in flight at `target`.
    pub(crate) fn outstanding(&self, target: u32) -> alloc::vec::Vec<(u16, u8)> {
        let hw = self.hw.lock();
        hw.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state == SlotState::InFlight && s.target == target)
            .map(|(i, s)| (i as u16, s.lun))
            .collect()
    }
}
