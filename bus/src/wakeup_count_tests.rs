// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `wakeup_count` semantics (`drivers/base/power/wakeup.c`): a saved count
//! goes stale with the next registered event, an event in progress refuses
//! the save, and the armed check reports a later event once.

use crate::wakeup;
use crate::wakeup_count::{pm_get_wakeup_count, pm_save_wakeup_count, pm_wakeup_pending};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_bus_wakeup_count_save_and_pending() -> TestResult {
    let addr = crate::addr::PcieAddr::new(0x7f44, 0, 1, 0);
    let dev = crate::BusDevice {
        addr: crate::addr::BusAddr::Pcie(addr),
        id: crate::DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: crate::BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let was_armed = wakeup::events_check_enabled();
    // A synthetic device must not reach the live sysfs projections.
    let saved_sysfs = wakeup::__test_swap_sysfs_hook(None);
    let saved_class = wakeup::__test_swap_class_hook(None);
    let r = (|| {
        if wakeup::device_init_wakeup(&cap, &dev, true).is_err() {
            return Err("could not attach a wakeup source");
        }
        let (count, idle) = pm_get_wakeup_count();
        if !idle {
            // Another source is mid-event; nothing here can be pinned.
            return Ok(());
        }
        if pm_save_wakeup_count(count.wrapping_add(1)) {
            return Err("a stale count must not arm the check");
        }
        if !pm_save_wakeup_count(count) || pm_wakeup_pending() {
            return Err("the current count must arm the check with nothing pending");
        }
        // An immediate event registers at once: the armed check reports
        // it, then disarms; the old count is stale.
        wakeup::pm_wakeup_event(&dev, 0);
        let (after, _) = pm_get_wakeup_count();
        if after == count {
            return Err("a relaxed event must register");
        }
        if !pm_wakeup_pending() || pm_wakeup_pending() {
            return Err("the armed check must report the event once");
        }
        if pm_save_wakeup_count(count) {
            return Err("the count read before the event must be refused");
        }
        // An event in progress (a 1 s timer) refuses even the current count.
        wakeup::pm_wakeup_event(&dev, 1000);
        let (now, idle) = pm_get_wakeup_count();
        if idle || pm_save_wakeup_count(now) {
            return Err("an event in progress must refuse the save");
        }
        Ok(())
    })();
    // Detaching relaxes the active source, so nothing stays in progress.
    let _ = wakeup::device_init_wakeup(&cap, &dev, false);
    wakeup::set_events_check_enabled(was_armed);
    wakeup::__test_swap_class_hook(saved_class);
    wakeup::__test_swap_sysfs_hook(saved_sysfs);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/wakeup_count", smoke_bus_wakeup_count_save_and_pending);

struct Counter(core::sync::atomic::AtomicUsize);
impl alloc::task::Wake for Counter {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

/// `pm_get_wakeup_count(&count, true)`'s wait: a reader registered on
/// `wakeup_count_wait_queue` while an event is in progress is woken when
/// the source deactivates, and then finds no event in progress.
fn smoke_bus_wakeup_count_wait_wakes_on_deactivate() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    let addr = crate::addr::PcieAddr::new(0x7f45, 0, 1, 0);
    let dev = crate::BusDevice {
        addr: crate::addr::BusAddr::Pcie(addr),
        id: crate::DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: crate::BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let saved_sysfs = wakeup::__test_swap_sysfs_hook(None);
    let saved_class = wakeup::__test_swap_class_hook(None);
    let count = Arc::new(Counter(AtomicUsize::new(0)));
    let waker = core::task::Waker::from(count.clone());
    const ID: u64 = 0x7f45_0001;
    let r = (|| {
        if wakeup::device_init_wakeup(&cap, &dev, true).is_err() {
            return Err("could not attach a wakeup source");
        }
        if !pm_get_wakeup_count().1 {
            // Another source is mid-event; the wake cannot be pinned.
            return Ok(());
        }
        // A 10 s event stays in progress for the whole test.
        wakeup::pm_wakeup_event(&dev, 10_000);
        if pm_get_wakeup_count().1 {
            return Err("an event with a running timer must be in progress");
        }
        let before = crate::wakeup_count::waiter_count();
        crate::wakeup_count::arm_wait(ID, &waker);
        if crate::wakeup_count::waiter_count() != before + 1 {
            return Err("arm_wait must register on the wait queue");
        }
        // Detaching relaxes the active source (wakeup_source_destroy →
        // __pm_relax → wakeup_source_deactivate → wake_up).
        if wakeup::device_init_wakeup(&cap, &dev, false).is_err() {
            return Err("could not detach the wakeup source");
        }
        if count.0.load(Ordering::SeqCst) == 0 {
            return Err("the deactivation did not wake the waiter");
        }
        if !pm_get_wakeup_count().1 {
            return Err("no event may be in progress after the deactivation");
        }
        Ok(())
    })();
    crate::wakeup_count::disarm_wait(ID);
    let _ = wakeup::device_init_wakeup(&cap, &dev, false);
    wakeup::__test_swap_class_hook(saved_class);
    wakeup::__test_swap_sysfs_hook(saved_sysfs);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "bus/wakeup_count",
    smoke_bus_wakeup_count_wait_wakes_on_deactivate
);
