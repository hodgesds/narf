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

extern crate alloc;

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use crate::iface;
use crate::rtnl::rtnl_trylock;

const EBUSY: i32 = 16;

/// The devices whose mode is still to be passed on, by ifindex, each once.
static PENDING: IrqSafeSpinLock<Vec<u32>> = IrqSafeSpinLock::new(Vec::new());
static WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(work_fn), false);

/// Pass the receive mode of device `ifindex` on to its lower devices from a
/// work, `delay` jiffies from now or when an earlier one runs. Callable from
/// anywhere.
pub(crate) fn defer(ifindex: u32, delay: u64) {
    {
        let mut pending = PENDING.lock();
        if !pending.contains(&ifindex) {
            pending.push(ifindex);
        }
    }
    schedule(delay);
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
    for ifindex in pending {
        // -EBUSY: a transaction on the device is on its way, perhaps the one
        // that put it here and has not committed yet.
        if iface::netif_rx_mode_sync(ifindex) == Err(EBUSY) {
            done = false;
            let mut again = PENDING.lock();
            if !again.contains(&ifindex) {
                again.push(ifindex);
            }
        }
    }
    done
}

/// Pass on what is deferred now, not from the work (tests). `false` when rtnl
/// or a device stays in use for 200 ms.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __run_for_test() -> bool {
    crate::rtnl::wait_for(200, || run().then_some(())).is_some()
}
