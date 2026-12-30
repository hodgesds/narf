// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_input.c (__tcp_ack_snd_check,
// tcp_sack_compress_send_ack, tcp_sack_new_ofo_skb), net/ipv4/tcp_output.c
// (tcp_event_ack_sent), net/ipv4/tcp_timer.c (tcp_compressed_ack_kick) of v7.4.

//! ACKs for data past a gap: one for several segments (SACK compression).
//!
//! The first three segments past a gap are acknowledged one by one, since that many
//! duplicate ACKs tell the peer of a loss. After those, one ACK names what came within a
//! twentieth of a round trip, and at most `net.ipv4.tcp_comp_sack_nr` segments. It waits
//! for a timer of its own, which is finer than the timer wheel, or goes with whatever is
//! sent before.

use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::hrtimer::{
    hrtimer_cancel, hrtimer_start_range_ns, hrtimer_try_to_cancel, ClockId, HrTimer, HrtimerMode,
    HrtimerRestart,
};
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

use super::congestion::seq_gt;
use super::core::{self as tcp_core, Tcb};
use super::mib::{self, Mib};
use super::state_machine::TcpState;
use crate::pkt_tcp::{TcpHeader, FLAG_FIN};

/// `TCP_FASTRETRANS_THRESH`.
const DUP_THRESH: u8 = 3;
/// `TCP_SACK_BLOCKS_EXPECTED`: how many blocks surely fit the option, "conservative".
const BLOCKS_EXPECTED: usize = 2;
const MODE: HrtimerMode = HrtimerMode::REL_PINNED.union(HrtimerMode::SOFT);

/// How far the ACKs of a connection are held back.
#[derive(Clone, Copy, Debug, Default)]
pub struct State {
    /// `compressed_ack`: the ACKs that wait, as one.
    held: u8,
    /// `dup_ack_counter`: the duplicate ACKs sent at once for the gap at `rcv_nxt`
    /// (`compressed_ack_rcv_nxt`).
    dups: u8,
    rcv_nxt: u32,
}

impl State {
    /// How many ACKs wait. Test-only.
    #[doc(hidden)]
    pub fn __held(&self) -> u8 {
        self.held
    }
}

/// `compressed_ack_timer`. Started, it holds one reference to its connection, which goes
/// to the work that its end queues: a timer's callback runs with interrupts masked, where
/// nothing can be sent.
pub(super) struct Timer {
    hrtimer: HrTimer,
    work: WorkStruct,
    /// `TcbArc::as_ptr` of the connection; null until it is published.
    owner: AtomicPtr<IrqSafeSpinLock<Tcb>>,
    /// Started, and the work has not run since.
    armed: AtomicBool,
}

impl Timer {
    pub(super) const fn new() -> Self {
        Self {
            hrtimer: HrTimer::new(expired, ClockId::Monotonic, MODE),
            work: WorkStruct::new(WorkFn::Sync(send_from_work)),
            owner: AtomicPtr::new(core::ptr::null_mut()),
            armed: AtomicBool::new(false),
        }
    }

    pub(super) fn set_owner(&self, owner: *const IrqSafeSpinLock<Tcb>) {
        self.owner.store(owner.cast_mut(), Ordering::Release);
    }

    /// `sock_hold` and `hrtimer_start_range_ns`, unless it runs. The caller has the
    /// connection locked.
    fn start(&self, delay_ns: u64, slack_ns: u64) {
        let owner = self.owner.load(Ordering::Acquire);
        if owner.is_null() || self.armed.swap(true, Ordering::AcqRel) {
            return;
        }
        // SAFETY: `owner` is a connection's `TcbArc::as_ptr`, and the caller holds a
        // reference to it, so the count is not zero.
        unsafe { TcbArc::increment_strong_count(owner) };
        // SAFETY: the reference just taken keeps the connection, and this timer in its
        // allocation at the same place, until the work ran or `stop` took it off.
        unsafe { hrtimer_start_range_ns(&self.hrtimer, delay_ns, slack_ns, MODE) };
    }

    /// `hrtimer_try_to_cancel` and `__sock_put`. What the timer has queued already finds
    /// no ACK that waits. The caller holds a reference to the connection.
    pub(super) fn stop(&self) {
        if hrtimer_try_to_cancel(&self.hrtimer) == 1 {
            self.armed.store(false, Ordering::Release);
            // SAFETY: the reference `start` took, which the timer did not pass on; not
            // the last, since the caller has its own.
            unsafe { TcbArc::decrement_strong_count(self.owner.load(Ordering::Acquire)) };
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        // It does not run, for that takes a reference to the connection. The callback
        // that has queued the work may be about to return on another CPU.
        hrtimer_cancel(&self.hrtimer);
    }
}

/// The first half of `tcp_compressed_ack_kick`.
fn expired(hrtimer: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `Timer::new` uses this callback, for the timer in a `Timer`, which
    // lives as long as the reference that `start` took.
    let timer = unsafe {
        &*core::ptr::from_ref(hrtimer)
            .byte_sub(offset_of!(Timer, hrtimer))
            .cast::<Timer>()
    };
    // Not pending, since the timer is started again only once the work ran.
    // SAFETY: as above; the work takes that reference along, and frees the `Timer` itself
    // if it is the last.
    let _ = unsafe { workqueue::queue_work(workqueue::system_highpri_wq(), &timer.work) };
    HrtimerRestart::NoRestart
}

/// The second half of `tcp_compressed_ack_kick`.
fn send_from_work(work: WorkRef) {
    // SAFETY: only `Timer::new` uses this function, for the work in a `Timer`, which
    // lives as long as the reference that comes with it.
    let timer = unsafe {
        &*work
            .as_ptr()
            .byte_sub(offset_of!(Timer, work))
            .cast::<Timer>()
    };
    let owner = timer.owner.load(Ordering::Acquire);
    timer.armed.store(false, Ordering::Release);
    // SAFETY: the reference that `start` took. `timer` is not used after it.
    let arc = unsafe { TcbArc::from_raw(owner) };
    send(&arc);
}

/// `__tcp_ack_snd_check` with data past a gap: whether the ACK waits for more of it.
pub(super) fn holds_back(t: &mut Tcb) -> bool {
    let most = t.ctl.comp_sack_nr.unsigned();
    if !t.opts.sack_active || u32::from(t.sacks.held) >= most || t.removed {
        return false;
    }
    if t.sacks.rcv_nxt != t.rcv_nxt {
        t.sacks.rcv_nxt = t.rcv_nxt;
        t.sacks.dups = 0;
    }
    if t.sacks.dups < DUP_THRESH {
        t.sacks.dups += 1;
        return false;
    }
    t.sacks.held = t.sacks.held.saturating_add(1);
    let slack = t.ctl.comp_sack_slack_ns.unsigned_long();
    t.sack_timer().start(delay_ns(t), slack);
    true
}

/// "comp_sack_rtt_percent of rtt", by the estimate of the receiver or, if that is less,
/// of the sender, "but no more than tcp_comp_sack_delay_ns".
pub(crate) fn delay_ns(t: &Tcb) -> u64 {
    // Eighths of a microsecond, as `rcv_rtt_est.rtt_us` and `srtt_us`.
    let received = u64::from(t.rcv_space.rtt_us8);
    let rtt = match t.rtt.srtt_ns / 125 {
        0 => received,
        sent => received.min(sent),
    };
    (rtt + rtt / 4)
        .saturating_mul(u64::from(t.ctl.comp_sack_rtt_percent.unsigned()))
        .min(t.ctl.comp_sack_delay_ns.unsigned_long())
}

/// `tcp_event_ack_sent`: a segment that goes out takes the ACKs along. Whether any waited.
pub(super) fn sent(t: &mut Tcb) -> bool {
    let held = core::mem::take(&mut t.sacks.held);
    if held != 0 {
        mib::count(t, Mib::AckCompressed, u32::from(held));
        t.sack_timer().stop();
    }
    held != 0
}

/// Take the ACKs that wait, one of which is sent now.
#[inline(never)]
fn take(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> bool {
    let mut t = arc.lock();
    let held = core::mem::take(&mut t.sacks.held);
    if held == 0 || t.removed || matches!(t.state, TcpState::Closed | TcpState::Listen) {
        return false;
    }
    mib::count(&t, Mib::AckCompressed, u32::from(held) - 1);
    t.sack_timer().stop();
    true
}

/// `tcp_sack_compress_send_ack`: the ACK that waits goes out now. Whether there was one.
pub(super) fn send(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> bool {
    let waits = take(arc);
    if waits {
        tcp_core::send_ack(arc, 0);
    }
    waits
}

/// `tcp_sack_new_ofo_skb` for a segment that is about to be queued: "before a range is in
/// third or fourth position, at least one ACK packet included it in first/second
/// position."
pub(super) fn before_queueing(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    payload_len: usize,
) {
    let len = payload_len as u32 + u32::from(hdr.flags & FLAG_FIN != 0);
    let moves_others = len != 0 && {
        let t = arc.lock();
        t.sacks.held != 0
            && seq_gt(hdr.sequence, t.rcv_nxt)
            && t.sack_book
                .blocks_before(hdr.sequence, hdr.sequence.wrapping_add(len))
                >= BLOCKS_EXPECTED
    };
    if moves_others {
        send(arc);
    }
}
