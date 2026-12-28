// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Receive modes that wait for `rtnl_lock`.
//!
//! Linux changes a device's promiscuity and address lists from any context:
//! `ndo_set_rx_mode` runs under `netif_addr_lock_bh`, and `bond_set_rx_mode`
//! walks the slaves under RCU. NARF's bond and MACsec devices change their
//! lower devices with [`crate::rtnl::rtnl_lock`] held. A receive mode comes
//! from the receive path too (IPv6 autoconfiguration joins a group), and
//! nothing there may wait for rtnl: its holder may be closing a lower device
//! and waiting for that very poll pass.
//!
//! So `DeviceControl::configure` of such a device never waits. It tries rtnl;
//! while another owner has it, the registry keeps the new mode, the device is
//! put on the list here ([`defer`]), and a work passes the mode on once rtnl
//! is free. The same happens to a mode that changes while the device is being
//! configured. A change of the MTU or the address does not come this way: its
//! callers take rtnl before the transaction starts
//! ([`crate::iface::DeviceControl::configures_under_rtnl`]).
//!
//! A lower device can be busy too. Linux's `dev_mc_sync` waits for its lock;
//! here the device above keeps account of what the lower device has and is put
//! on the list ([`defer_busy`]), or tries again at once when it is going away
//! ([`retry_busy`]).

extern crate alloc;

#[cfg(any(test, feature = "kernel-test"))]
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::timer::msecs_to_jiffies;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use crate::iface::{self, DevUid};
use crate::rtnl::{rtnl_trylock, wait_for};

const ENOENT: i32 = 2;
const EBUSY: i32 = 16;

/// The devices whose mode is still to be passed on, each once.
static PENDING: IrqSafeSpinLock<TcbVec<DevUid>> = IrqSafeSpinLock::new(TcbVec::new());
static WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(work_fn), false);

/// Pass the receive mode of device `uid` on to its lower devices from a
/// work, `delay` jiffies from now or when an earlier one runs. Callable from
/// anywhere.
pub(crate) fn defer(uid: DevUid, delay: u64) {
    {
        let mut pending = PENDING.lock();
        if !pending.contains(&uid) {
            pending.push(uid);
        }
    }
    schedule(delay);
}

/// How long a lower device that was busy is left alone.
const RETRY_MS: u64 = 10;

/// [`defer`] after a lower device answered -EBUSY.
pub(crate) fn defer_busy(uid: DevUid) {
    defer(uid, msecs_to_jiffies(RETRY_MS));
}

/// Add the result of one more `step` to that of a whole receive mode: the
/// first error, except that -EBUSY, which is worth another try, comes before
/// any other.
pub(crate) fn note_result(result: &mut Result<(), i32>, step: Result<(), i32>) {
    if step == Err(EBUSY) || result.is_ok() {
        *result = step;
    }
}

/// Repeat `step` while it answers -EBUSY, for at most about 100 ms: for a
/// change that nobody is left to make later. Callable with rtnl held.
pub(crate) fn retry_busy(mut step: impl FnMut() -> Result<(), i32>) -> Result<(), i32> {
    let done = || Some(step()).filter(|r| *r != Err(EBUSY));
    wait_for(100, done).unwrap_or(Err(EBUSY))
}

/// `dev_uc_sync` / `dev_mc_sync` and their counterparts: bring what an upper
/// device has on the address lists of lower device `ifindex` from `have` to
/// `want`, both `(address, unicast)`. `have` follows every step that worked.
/// The result is as [`note_result`] says.
pub(crate) fn push_addrs(
    net_ns_id: u64,
    ifindex: u32,
    have: &mut TcbVec<([u8; 6], bool)>,
    want: &[([u8; 6], bool)],
) -> Result<(), i32> {
    let mut result = Ok(());
    let mut kept = TcbVec::new();
    kept.reserve(want.len());
    for (addr, unicast) in core::mem::take(have) {
        if want.contains(&(addr, unicast)) {
            kept.push((addr, unicast));
            continue;
        }
        match iface::dev_hw_addr_del(net_ns_id, ifindex, addr, unicast) {
            // The device's lists were flushed (a namespace move).
            Ok(()) | Err(ENOENT) => {}
            r => {
                kept.push((addr, unicast));
                note_result(&mut result, r);
            }
        }
    }
    for (addr, unicast) in want {
        if kept.contains(&(*addr, *unicast)) {
            continue;
        }
        let r = iface::dev_hw_addr_add(net_ns_id, ifindex, *addr, *unicast);
        if r.is_ok() {
            kept.push((*addr, *unicast));
        }
        note_result(&mut result, r);
    }
    *have = kept;
    result
}

fn schedule(delay: u64) {
    // SAFETY: a static work stays in place for ever.
    unsafe { workqueue::schedule_delayed_work(&WORK, delay) };
}

fn work_fn(_: WorkRef) {
    if !run() {
        schedule(1);
    }
}

/// One round over the list; `false` when it has to be repeated because rtnl
/// or a device is in use.
fn run() -> bool {
    let Some(_rtnl) = rtnl_trylock() else {
        return false;
    };
    let pending = core::mem::take(&mut *PENDING.lock());
    let mut done = true;
    for uid in pending {
        // -EBUSY: a transaction on the device is on its way, perhaps the one
        // that put it here and has not committed yet.
        if iface::netif_rx_mode_sync(uid) == Err(EBUSY) {
            done = false;
            let mut again = PENDING.lock();
            if !again.contains(&uid) {
                again.push(uid);
            }
        }
    }
    done
}

/// A driver that is in the middle of another change for the next `.0` calls
/// (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[derive(Debug, Default)]
pub(crate) struct BusyDriver(pub(crate) AtomicU32);

#[cfg(any(test, feature = "kernel-test"))]
impl iface::DeviceControl for BusyDriver {
    fn configure(&self, _: &iface::DeviceConfig) -> Result<(), i32> {
        let busy = self
            .0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        if busy.is_ok() {
            return Err(EBUSY);
        }
        Ok(())
    }
}

/// Pass on what is deferred now, not from the work (tests). `false` when rtnl
/// or a device stays in use for 200 ms.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __run_for_test() -> bool {
    wait_for(200, || run().then_some(())).is_some()
}
