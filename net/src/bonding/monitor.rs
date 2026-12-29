// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The delayed works of `drivers/net/bonding/bond_main.c`: the MII link
//! monitor (`bond_mii_monitor`), the timers of the ARP monitor
//! (`bond_arp_monitor`, in `arp`), of the load balancing
//! (`bond_alb_monitor`, in `alb`) and of the 802.3ad state machines
//! (`bond_3ad_state_machine_handler`, in `ad`), and the resending of IGMP
//! joins (`bond_resend_igmp_join_requests_delayed`).
//!
//! Each bond has an ordered workqueue, as in Linux, so that no bond waits for
//! another one's works. A queued work holds a strong reference on its
//! [`BondDev`], taken when it is queued and given back by the work function or
//! by the cancel that took it off its timer. Nothing waits for a running
//! work: it checks `open` under the state lock, and only tries rtnl.

use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_scheduler::narf_time::timer::msecs_to_jiffies;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef, Workqueue};

use super::main::{
    bond_peer_notify_may_events, bond_select_active_slave, bond_set_carrier, bond_update_slave_arr,
    lower_state_changed, set_slave_inactive_flags, slaves_up, update_speed_duplex, UpSet,
};
use super::{
    ad, alb, arp, netdev_event, BondDev, BondState, BOND_LINK_BACK, BOND_LINK_DOWN, BOND_LINK_FAIL,
    BOND_LINK_UP, BOND_MODE_8023AD, BOND_MODE_ACTIVEBACKUP,
};
use crate::iface;
use crate::netdev_notifier as nn;
use crate::rtnl::rtnl_trylock;

/// Workqueues of bonds that are gone. NARF does not free a workqueue, so the
/// next bond takes one of these, and there are never more than there were
/// bonds at one time.
static FREE_WQS: IrqSafeSpinLock<TcbVec<&'static Workqueue>> = IrqSafeSpinLock::new(TcbVec::new());

/// `alloc_ordered_workqueue` of `bond_init`. Task context.
pub(super) fn alloc_workqueue() -> &'static Workqueue {
    let free = FREE_WQS.lock().pop();
    free.unwrap_or_else(|| workqueue::alloc_ordered_workqueue("bonding", 0))
}

/// `destroy_workqueue` of `bond_uninit`, when the last reference on the bond
/// is gone and with it the last work.
pub(super) fn free_workqueue(wq: &'static Workqueue) {
    lock_with_spare(|| FREE_WQS.lock(), 1).push(wq);
}

/// Workqueues that no bond has (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __free_workqueues_for_test() -> usize {
    FREE_WQS.lock().len()
}

/// `INIT_DELAYED_WORK(&bond->mii_work, bond_mii_monitor)`.
pub(super) fn mii_work() -> DelayedWork {
    DelayedWork::new(WorkFn::Sync(mii_work_fn), false)
}

/// `INIT_DELAYED_WORK(&bond->arp_work, bond_arp_monitor)`.
pub(super) fn arp_work() -> DelayedWork {
    DelayedWork::new(WorkFn::Sync(arp_work_fn), false)
}

/// `INIT_DELAYED_WORK(&bond->alb_work, bond_alb_monitor)`.
pub(super) fn alb_work() -> DelayedWork {
    DelayedWork::new(WorkFn::Sync(alb_work_fn), false)
}

/// `INIT_DELAYED_WORK(&bond->ad_work, bond_3ad_state_machine_handler)`.
pub(super) fn ad_work() -> DelayedWork {
    DelayedWork::new(WorkFn::Sync(ad_work_fn), false)
}

/// `INIT_DELAYED_WORK(&bond->mcast_work,
/// bond_resend_igmp_join_requests_delayed)`.
pub(super) fn mcast_work() -> DelayedWork {
    DelayedWork::new(WorkFn::Sync(mcast_work_fn), false)
}

/// Works are left to the test (tests).
#[cfg(any(test, feature = "kernel-test"))]
static MANUAL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn manual() -> bool {
    #[cfg(any(test, feature = "kernel-test"))]
    if MANUAL.load(core::sync::atomic::Ordering::Acquire) {
        return true;
    }
    false
}

/// `queue_delayed_work(bond->wq, dw, delay)`, `dw` being one of `bond`'s: a
/// work already pending keeps its time. The state lock is held across it so
/// that nothing is queued behind `bond_close`, which clears `open` and then
/// cancels.
fn queue(bond: &TcbArc<BondDev>, dw: &DelayedWork, delay_jiffies: u64) {
    if manual() {
        return;
    }
    let s = bond.state.lock();
    if !s.open {
        return;
    }
    // SAFETY: `dw` lives in the `Arc` allocation of `bond`, which the
    // reference a pending work holds (taken below) keeps in place.
    if unsafe { workqueue::queue_delayed_work(bond.wq, dw, delay_jiffies) } {
        // SAFETY: the caller holds a strong reference, so the count is not
        // zero even if the work ran and gave this one back already.
        unsafe { TcbArc::increment_strong_count(TcbArc::as_ptr(bond)) };
    }
}

/// `cancel_delayed_work` for one of `bond`'s works, without waiting.
fn cancel(bond: &TcbArc<BondDev>, dw: &DelayedWork) {
    if workqueue::cancel_delayed_work(dw) {
        // SAFETY: the pending work's reference; its function will not run to
        // give it back. `bond` is another one.
        unsafe { TcbArc::decrement_strong_count(TcbArc::as_ptr(bond)) };
    }
}

/// The bond of a running work, with the reference the queued work held.
///
/// # Safety
/// `work` must be the work of the `DelayedWork` at `offset` in a [`BondDev`]
/// that [`queue`] queued.
unsafe fn from_work(work: WorkRef, offset: usize) -> TcbArc<BondDev> {
    let dw = work.as_ptr() as *const u8;
    // SAFETY: `work` is the first field of the repr(C) `DelayedWork`, which is
    // `offset` bytes into the `BondDev` whose strong reference this takes over
    // (caller contract).
    unsafe { TcbArc::from_raw(dw.sub(offset) as *const BondDev) }
}

/// Queue the MII monitor.
pub(super) fn queue_mii_work(bond: &TcbArc<BondDev>, delay_jiffies: u64) {
    queue(bond, &bond.mii_work, delay_jiffies);
}

/// Queue the ARP monitor.
pub(super) fn queue_arp_work(bond: &TcbArc<BondDev>, delay_jiffies: u64) {
    queue(bond, &bond.arp_work, delay_jiffies);
}

/// Queue the load balancing.
pub(super) fn queue_alb_work(bond: &TcbArc<BondDev>, delay_jiffies: u64) {
    queue(bond, &bond.alb_work, delay_jiffies);
}

/// Queue the 802.3ad state machines.
pub(super) fn queue_ad_work(bond: &TcbArc<BondDev>, delay_jiffies: u64) {
    queue(bond, &bond.ad_work, delay_jiffies);
}

/// Queue the IGMP resend.
pub(super) fn queue_mcast_work(bond: &TcbArc<BondDev>, delay_jiffies: u64) {
    queue(bond, &bond.mcast_work, delay_jiffies);
}

/// Take the MII monitor off its timer.
pub(super) fn cancel_mii_work(bond: &TcbArc<BondDev>) {
    cancel(bond, &bond.mii_work);
}

/// Take the ARP monitor off its timer.
pub(super) fn cancel_arp_work(bond: &TcbArc<BondDev>) {
    cancel(bond, &bond.arp_work);
}

/// `bond_work_cancel_all`.
pub(super) fn bond_work_cancel_all(bond: &TcbArc<BondDev>) {
    cancel_mii_work(bond);
    cancel_arp_work(bond);
    cancel(bond, &bond.alb_work);
    cancel(bond, &bond.ad_work);
    cancel(bond, &bond.mcast_work);
}

fn mii_work_fn(work: WorkRef) {
    // SAFETY: only `BondDev::mii_work` uses this function.
    let bond = unsafe { from_work(work, core::mem::offset_of!(BondDev, mii_work)) };
    if let Some(delay) = bond_mii_monitor(&bond) {
        queue_mii_work(&bond, delay);
    }
}

fn arp_work_fn(work: WorkRef) {
    // SAFETY: only `BondDev::arp_work` uses this function.
    let bond = unsafe { from_work(work, core::mem::offset_of!(BondDev, arp_work)) };
    if let Some(delay) = arp::bond_arp_monitor(&bond) {
        queue_arp_work(&bond, delay);
    }
}

fn alb_work_fn(work: WorkRef) {
    // SAFETY: only `BondDev::alb_work` uses this function.
    let bond = unsafe { from_work(work, core::mem::offset_of!(BondDev, alb_work)) };
    if let Some(delay) = alb::bond_alb_monitor(&bond) {
        queue_alb_work(&bond, delay);
    }
}

fn ad_work_fn(work: WorkRef) {
    // SAFETY: only `BondDev::ad_work` uses this function.
    let bond = unsafe { from_work(work, core::mem::offset_of!(BondDev, ad_work)) };
    if let Some(delay) = ad::bond_3ad_state_machine_handler(&bond) {
        queue_ad_work(&bond, delay);
    }
}

fn mcast_work_fn(work: WorkRef) {
    // SAFETY: only `BondDev::mcast_work` uses this function.
    let bond = unsafe { from_work(work, core::mem::offset_of!(BondDev, mcast_work)) };
    bond_resend_igmp_join_requests_delayed(&bond);
}

/// `bond_resend_igmp_join_requests_delayed`: `NETDEV_RESEND_IGMP` on the
/// bond, `resend_igmp` times, 200 ms apart.
fn bond_resend_igmp_join_requests_delayed(bond: &TcbArc<BondDev>) {
    let Some(_rtnl) = rtnl_trylock() else {
        queue_mcast_work(bond, 1);
        return;
    };
    let again = {
        let mut s = bond.state.lock();
        if !s.open || s.igmp_retrans == 0 {
            return;
        }
        s.igmp_retrans -= 1;
        s.igmp_retrans != 0
    };
    netdev_event(&bond.name, nn::NETDEV_RESEND_IGMP);
    if again {
        queue_mcast_work(bond, msecs_to_jiffies(200));
    }
}

/// `bond_miimon_inspect`: compare each slave's device (`up`: those that are
/// up) with its link state and propose the next one, counting the up and
/// down delays in monitor intervals. Returns whether there is something to
/// commit.
fn bond_miimon_inspect(s: &mut BondState, up: &UpSet) -> bool {
    let (updelay, downdelay) = (s.params.updelay, s.params.downdelay);
    // With no slave to send on, one that comes up is used at once.
    let mut ignore_updelay = if s.params.mode == BOND_MODE_ACTIVEBACKUP {
        s.curr_active == iface::DevUid::NONE
    } else {
        s.params.can_use_xmit_hash() && s.usable.is_empty()
    };
    let mut commit = false;
    for sl in &mut s.slaves {
        sl.link_new_state = None;
        let link_state = up.has(sl.uid);
        match sl.link {
            BOND_LINK_UP | BOND_LINK_FAIL => {
                if sl.link == BOND_LINK_UP {
                    if link_state {
                        continue;
                    }
                    sl.link_new_state = Some(BOND_LINK_FAIL);
                    commit = true;
                    sl.delay = downdelay;
                }
                if link_state {
                    // "recovered before downdelay expired"
                    sl.link_new_state = Some(BOND_LINK_UP);
                    sl.arp.last_link_up = arp::now();
                    commit = true;
                } else if sl.delay == 0 {
                    sl.link_new_state = Some(BOND_LINK_DOWN);
                    commit = true;
                } else {
                    sl.delay -= 1;
                }
            }
            _ => {
                if sl.link == BOND_LINK_DOWN {
                    if !link_state {
                        continue;
                    }
                    sl.link_new_state = Some(BOND_LINK_BACK);
                    commit = true;
                    sl.delay = updelay;
                }
                if !link_state {
                    sl.link_new_state = Some(BOND_LINK_DOWN);
                    commit = true;
                    continue;
                }
                if ignore_updelay {
                    sl.delay = 0;
                }
                if sl.delay == 0 {
                    sl.link_new_state = Some(BOND_LINK_UP);
                    commit = true;
                    ignore_updelay = false;
                } else {
                    sl.delay -= 1;
                }
            }
        }
    }
    commit
}

/// `bond_miimon_commit`: take over what [`bond_miimon_inspect`] proposed
/// (`up`: the slaves whose device is up), choose another active slave where
/// that calls for it, and set the bond's carrier. rtnl held.
fn bond_miimon_commit(bond: &TcbArc<BondDev>, up: &UpSet) {
    let mut devs: Vec<iface::NetIfaceSnapshot> = {
        let ids: TcbChunks<iface::DevUid> = {
            let s = bond.state.lock();
            s.slaves
                .iter()
                .filter(|sl| sl.link_new_state == Some(BOND_LINK_UP))
                .map(|sl| sl.uid)
                .collect()
        };
        ids.into_iter().filter_map(iface::lookup_uid).collect()
    };
    devs.sort_unstable_by_key(|dev| dev.uid);
    let mut actions = ad::Actions::default();
    let mut lb_changes: TcbChunks<(iface::DevUid, bool)> = TcbChunks::new();
    let (do_failover, hashes, changed) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let mut do_failover = false;
        let mut changed: TcbChunks<String> = TcbChunks::new();
        let mut ad_changes: TcbChunks<(usize, bool)> = TcbChunks::new();
        let mode = s.params.mode;
        let active_prio = s.slave(s.curr_active).map(|sl| sl.prio);
        for at in 0..s.slaves.len() {
            let sl = &mut s.slaves[at];
            let Some(mut new) = sl.link_new_state.take() else {
                // "check current slave speed and duplex again in case its
                // port was disabled after invalid speed/duplex reporting"
                if mode == BOND_MODE_8023AD && sl.link == BOND_LINK_UP {
                    ad::adapter_speed_duplex_changed(sl);
                }
                continue;
            };
            let before = (sl.link, sl.backup);
            if new == BOND_LINK_UP {
                let dev = devs.binary_search_by_key(&sl.uid, |dev| dev.uid);
                let dev = dev.ok().map(|at| &devs[at]);
                if !update_speed_duplex(sl, dev) && s.params.needs_speed_duplex() {
                    // "failed to get link speed/duplex": a slave in use goes
                    // through the whole down path, another stays down.
                    if matches!(sl.link, BOND_LINK_FAIL | BOND_LINK_UP) {
                        new = BOND_LINK_DOWN;
                    } else {
                        sl.link = BOND_LINK_DOWN;
                        if before.0 != sl.link {
                            changed.push(sl.name.clone());
                        }
                        continue;
                    }
                }
            }
            match new {
                BOND_LINK_UP => {
                    sl.link = BOND_LINK_UP;
                    sl.arp.last_link_up = arp::now();
                    if mode == BOND_MODE_8023AD {
                        // "prevent it from being the active one"
                        sl.backup = true;
                    } else if mode != BOND_MODE_ACTIVEBACKUP {
                        // "make it immediately active"
                        sl.backup = false;
                    }
                    if active_prio.is_none_or(|prio| sl.prio > prio) || sl.uid == s.primary {
                        do_failover = true;
                    }
                }
                BOND_LINK_DOWN => {
                    // `bond_miimon_slave_down`.
                    sl.link_failure_count = sl.link_failure_count.saturating_add(1);
                    sl.link = BOND_LINK_DOWN;
                    if matches!(mode, BOND_MODE_ACTIVEBACKUP | BOND_MODE_8023AD) {
                        set_slave_inactive_flags(&s.params, sl);
                    }
                    if sl.uid == s.curr_active {
                        do_failover = true;
                    }
                }
                other => sl.link = other,
            }
            if before != (sl.link, sl.backup) {
                changed.push(sl.name.clone());
            }
            // `bond_miimon_link_change`.
            if matches!(new, BOND_LINK_UP | BOND_LINK_DOWN) {
                let link_up = new == BOND_LINK_UP;
                if s.params.is_lb() {
                    lb_changes.push((sl.uid, link_up));
                } else if mode == BOND_MODE_8023AD {
                    ad_changes.push((at, link_up));
                }
            }
        }
        ad::handle_link_changes(s, &ad_changes, up, &mut actions);
        (do_failover, s.params.can_use_xmit_hash(), changed)
    };
    actions.run(bond);
    for (uid, link_up) in lb_changes {
        alb::handle_link_change(bond, uid, link_up);
    }
    if hashes {
        bond_update_slave_arr(bond);
    }
    lower_state_changed(&changed);
    if do_failover {
        bond_select_active_slave(bond);
    }
    bond_set_carrier(bond);
}

/// `bond_mii_monitor`: one round. The next one is due after the returned
/// jiffies; `None` when the bond is closed or `miimon` is 0.
fn bond_mii_monitor(bond: &TcbArc<BondDev>) -> Option<u64> {
    let up = slaves_up(bond);
    let (miimon, commit, notify) = {
        let mut s = bond.state.lock();
        if !s.open || s.params.miimon == 0 {
            return None;
        }
        let commit = bond_miimon_inspect(&mut s, &up);
        (s.params.miimon, commit, s.send_peer_notif != 0)
    };
    if commit || notify {
        // "Race avoidance with bond_close cancel of workqueue"
        let Some(_rtnl) = rtnl_trylock() else {
            return Some(1);
        };
        if !bond.state.lock().open {
            return None;
        }
        if commit {
            bond_miimon_commit(bond, &up);
        }
        let notify = bond.state.lock().send_peer_notif != 0;
        if notify {
            bond_peer_notify_may_events(bond, true);
        }
    }
    Some(msecs_to_jiffies(u64::from(miimon)).max(1))
}

/// Run one round of the MII monitor of `bond_name` (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __mii_monitor_for_test(bond_name: &str) -> Option<u64> {
    let bond = super::bond_by_name(bond_name)?;
    bond_mii_monitor(&bond)
}

/// Run one round of the ARP monitor of `bond_name` (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __arp_monitor_for_test(bond_name: &str) -> Option<u64> {
    let bond = super::bond_by_name(bond_name)?;
    arp::bond_arp_monitor(&bond)
}

/// Run one tick (100 ms) of the load balancing of `bond_name` (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __alb_monitor_for_test(bond_name: &str) -> Option<u64> {
    let bond = super::bond_by_name(bond_name)?;
    alb::bond_alb_monitor(&bond)
}

/// Run one tick of the 802.3ad state machines of `bond_name` (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __ad_work_for_test(bond_name: &str) -> Option<u64> {
    let bond = super::bond_by_name(bond_name)?;
    ad::bond_3ad_state_machine_handler(&bond)
}

/// Leave the works to the test (`true`) or to their timers.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __set_manual_works_for_test(on: bool) {
    MANUAL.store(on, core::sync::atomic::Ordering::Release);
}

/// Whether a work of `bond_name` is pending (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __works_pending_for_test(bond_name: &str) -> bool {
    super::bond_by_name(bond_name).is_some_and(|b| {
        [
            &b.mii_work,
            &b.arp_work,
            &b.alb_work,
            &b.ad_work,
            &b.mcast_work,
        ]
        .iter()
        .any(|work| work.is_pending())
    })
}
