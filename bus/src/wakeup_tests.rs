// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device wakeup flags (`drivers/base/power/wakeup.c`) and the PCI core's
//! PME helpers (`__pci_pme_active`, the wake half of `pci_pm_init`).

use super::{fake_pcie, FakeWindow};
use crate::pci::pme;
use crate::wakeup::{self, WakeupError};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

/// PM capability at 0x80: PMC version 3 with `pme` in PME_Support.
fn pm_window(cfg: &FakeWindow, pme_support: u16, pmcsr: u16) {
    cfg.write32(0x04, 0x0010_0000); // Status.CAP_LIST
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, (u32::from(pme_support << 11 | 3) << 16) | 0x0001);
    cfg.write32(0x84, u32::from(pmcsr));
}

fn smoke_bus_pci_pm_init_marks_wakeup_capable_and_quiets_pme() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the owned page stays live until this mapping guard drops.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let dev = fake_pcie(0x7f41, 1, 0x1d6a, 0x04c0, 0x020000, cfg.phys);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    // PME from D0, D3hot and D3cold (PMC 0xc803); PMCSR in D3hot with a
    // stale PME_Status and PME_En left on by firmware.
    pm_window(&cfg, 0b11001, 0x8103);
    match pme::registers(&cap, &dev) {
        Ok(pm) if pm.pmc == 0xc803 && pm.pmcsr == 0x8103 && pm.pme_support() == 0b11001 => {}
        _ => return TestResult::Fail("PMC/PMCSR words read back wrong"),
    }
    if wakeup::device_can_wakeup(&dev) {
        return TestResult::Fail("a fresh function was already wakeup-capable");
    }
    if pme::pm_init(&cap, &dev) != Ok(true) {
        return TestResult::Fail("pci_pm_init's wake half did not see PME support");
    }
    // __pci_pme_active(dev, false): PME_Status written 1, PME_En cleared,
    // PowerState kept.
    if cfg.read16(0x84) != 0x8003 {
        return TestResult::Fail("pci_pme_active(false) wrote the wrong PMCSR");
    }
    if !wakeup::device_can_wakeup(&dev) || wakeup::device_may_wakeup(&dev) {
        return TestResult::Fail("pci_pm_init must make the function capable but not enabled");
    }
    if pme::pme_active(&cap, &dev, true).is_err() || cfg.read16(0x84) != 0x8103 {
        return TestResult::Fail("pci_pme_active(true) wrote the wrong PMCSR");
    }
    // No PME_Support: pci_pm_init leaves the function alone.
    let quiet = fake_pcie(0x7f41, 2, 0x1d6a, 0x04c0, 0x020000, cfg.phys);
    pm_window(&cfg, 0, 0x0100);
    if pme::pm_init(&cap, &quiet) != Ok(false)
        || cfg.read16(0x84) != 0x0100
        || wakeup::device_can_wakeup(&quiet)
    {
        return TestResult::Fail("a function without PME support was touched");
    }
    if pme::pme_active(&cap, &quiet, true).is_err() || cfg.read16(0x84) != 0x0100 {
        return TestResult::Fail("__pci_pme_active must do nothing without PME support");
    }
    let _ = wakeup::device_init_wakeup(&cap, &dev, false);
    TestResult::Pass
}
kernel_test_in!(
    "bus/pme",
    smoke_bus_pci_pm_init_marks_wakeup_capable_and_quiets_pme
);

fn smoke_bus_device_wakeup_flags_match_linux() -> TestResult {
    let dev = fake_pcie(0x7f42, 1, 0x1d6a, 0x94c0, 0x020000, 0);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    // device_wakeup_enable on a device that cannot wake: -EINVAL.
    if wakeup::device_set_wakeup_enable(&cap, &dev, true) != Err(WakeupError::NotCapable)
        || WakeupError::NotCapable.errno() != 22
    {
        return TestResult::Fail("enable without can_wakeup must be -EINVAL");
    }
    // Disabling a non-capable device is a quiet success.
    if wakeup::device_set_wakeup_enable(&cap, &dev, false) != Ok(()) {
        return TestResult::Fail("disable of a non-capable device must succeed");
    }
    if wakeup::device_set_wakeup_capable(&cap, &dev, true).is_err()
        || wakeup::device_set_wakeup_enable(&cap, &dev, true) != Ok(())
        || !wakeup::device_may_wakeup(&dev)
    {
        return TestResult::Fail("capable + enable must make the device may-wakeup");
    }
    // A second attach: device_wakeup_attach's -EEXIST.
    if wakeup::device_set_wakeup_enable(&cap, &dev, true) != Err(WakeupError::Exists)
        || WakeupError::Exists.errno() != 17
    {
        return TestResult::Fail("a second enable must be -EEXIST");
    }
    // Clearing can_wakeup keeps the source: may_wakeup follows can_wakeup.
    let _ = wakeup::device_set_wakeup_capable(&cap, &dev, false);
    if wakeup::device_may_wakeup(&dev) || wakeup::device_can_wakeup(&dev) {
        return TestResult::Fail("may_wakeup must need can_wakeup");
    }
    let _ = wakeup::device_set_wakeup_capable(&cap, &dev, true);
    if !wakeup::device_may_wakeup(&dev) {
        return TestResult::Fail("the attached source was lost with can_wakeup");
    }
    if wakeup::device_set_wakeup_enable(&cap, &dev, false) != Ok(())
        || wakeup::device_may_wakeup(&dev)
        || !wakeup::device_can_wakeup(&dev)
    {
        return TestResult::Fail("disable must detach the source and keep can_wakeup");
    }
    if wakeup::device_init_wakeup(&cap, &dev, true) != Ok(()) || !wakeup::device_may_wakeup(&dev) {
        return TestResult::Fail("device_init_wakeup(true) must enable");
    }
    if wakeup::device_init_wakeup(&cap, &dev, false) != Ok(())
        || wakeup::device_can_wakeup(&dev)
        || wakeup::device_may_wakeup(&dev)
    {
        return TestResult::Fail("device_init_wakeup(false) must clear both flags");
    }
    // A revoked device capability changes nothing.
    let revoked = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    revoked.revoke();
    if wakeup::device_set_wakeup_capable(&revoked, &dev, true) != Err(WakeupError::AuthorityRevoked)
        || wakeup::device_can_wakeup(&dev)
    {
        return TestResult::Fail("a revoked capability changed the wakeup flags");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pme", smoke_bus_device_wakeup_flags_match_linux);

/// Wakeup-source statistics (`pm_wakeup_ws_event`,
/// `wakeup_source_activate` / `_deactivate`, `pm_wakeup_timer_fn`), the
/// `power/wakeup` show / store and `dpm_sysfs_wakeup_change`.
fn smoke_bus_wakeup_source_stats_and_sysfs() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    static HOOK_CALLS: AtomicU32 = AtomicU32::new(0);
    fn hook(_: &crate::BusDevice, capable: bool) {
        HOOK_CALLS.fetch_add(if capable { 1 } else { 0x100 }, Ordering::AcqRel);
    }
    let dev = fake_pcie(0x7f43, 1, 0x1d6a, 0x04c0, 0x020000, 0);
    let saved_devices = crate::registry::devices();
    crate::registry::install(alloc::vec![dev]);
    let saved_hook = wakeup::__test_swap_sysfs_hook(Some(hook));
    HOOK_CALLS.store(0, Ordering::Release);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let r = (|| {
        // Not capable: `wakeup` is an empty line, writes are -EINVAL.
        if wakeup::wakeup_show(&dev) != "\n"
            || wakeup::wakeup_store(&dev, b"enabled\n") != Err(WakeupError::NotCapable)
        {
            return Err("an incapable device's power/wakeup differs from Linux");
        }
        // Capable: the group is merged once (a repeat is no change).
        let _ = wakeup::device_set_wakeup_capable(&cap, &dev, true);
        let _ = wakeup::device_set_wakeup_capable(&cap, &dev, true);
        if HOOK_CALLS.load(Ordering::Acquire) != 1 || wakeup::wakeup_show(&dev) != "disabled\n" {
            return Err("wakeup_sysfs_add or wakeup_show differs from Linux");
        }
        if wakeup::wakeup_store(&dev, b"on") != Err(WakeupError::NotCapable)
            || wakeup::wakeup_store(&dev, b"enabled\n").is_err()
            || wakeup::wakeup_show(&dev) != "enabled\n"
        {
            return Err("wakeup_store differs from Linux");
        }
        let stats = wakeup::wakeup_stats(&dev).ok_or("no source after enable")?;
        if stats != wakeup::WakeupStats::default() {
            return Err("a new source must start with zero statistics");
        }
        // pm_wakeup_event(dev, 0): reported, activated and relaxed at once.
        wakeup::pm_wakeup_event(&dev, 0);
        let s = wakeup::wakeup_stats(&dev).ok_or("source lost")?;
        if s.event_count != 1
            || s.active_count != 1
            || s.relax_count != 1
            || s.active
            || s.wakeup_count != 0
        {
            return Err("an immediate event differs from pm_wakeup_ws_event");
        }
        // pm_wakeup_event(dev, 100) while events count as wakeups: active
        // until the 100 ms timer expires (expire_count).
        wakeup::set_events_check_enabled(true);
        wakeup::pm_wakeup_event(&dev, 100);
        wakeup::set_events_check_enabled(false);
        let s = wakeup::wakeup_stats(&dev).ok_or("source lost")?;
        if !s.active || s.event_count != 2 || s.active_count != 2 || s.wakeup_count != 1 {
            return Err("a timed event must keep the source active and count the wakeup");
        }
        let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(120));
        let s = wakeup::wakeup_stats(&dev).ok_or("source lost")?;
        if s.active || s.expire_count != 1 || s.relax_count != 2 || s.total_time_ns < 90_000_000 {
            return Err("pm_wakeup_timer_fn's expiry differs from Linux");
        }
        // Disabled: the source and its statistics go.
        if wakeup::wakeup_store(&dev, b"disabled").is_err() || wakeup::wakeup_stats(&dev).is_some()
        {
            return Err("disabling must unregister the source");
        }
        wakeup::pm_wakeup_event(&dev, 0);
        let _ = wakeup::device_set_wakeup_capable(&cap, &dev, false);
        if HOOK_CALLS.load(Ordering::Acquire) != 0x101 {
            return Err("wakeup_sysfs_remove missing");
        }
        Ok(())
    })();
    let _ = wakeup::device_init_wakeup(&cap, &dev, false);
    wakeup::__test_swap_sysfs_hook(saved_hook);
    crate::registry::install(saved_devices);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/pme", smoke_bus_wakeup_source_stats_and_sysfs);

/// `dev_pm_qos_flags` (`__dev_pm_qos_flags`): undefined without a request,
/// the union of the live requests against the mask, a dropped request gone.
fn smoke_bus_pm_qos_flags_follow_requests() -> TestResult {
    use crate::pm_qos::{self, PmQosFlagsStatus, PM_QOS_FLAG_NO_POWER_OFF};
    let dev = fake_pcie(0x7f42, 1, 0x1d6a, 0x04c0, 0x020000, 0);
    if pm_qos::dev_pm_qos_flags(&dev, PM_QOS_FLAG_NO_POWER_OFF) != PmQosFlagsStatus::Undefined {
        return TestResult::Fail("no request is PM_QOS_FLAGS_UNDEFINED");
    }
    let a = pm_qos::dev_pm_qos_add_request(&dev, 0);
    if pm_qos::dev_pm_qos_flags(&dev, PM_QOS_FLAG_NO_POWER_OFF) != PmQosFlagsStatus::None
        || pm_qos::no_power_off(&dev)
    {
        return TestResult::Fail("a request without the flag is PM_QOS_FLAGS_NONE");
    }
    let b = pm_qos::dev_pm_qos_add_request(&dev, PM_QOS_FLAG_NO_POWER_OFF);
    if !pm_qos::no_power_off(&dev)
        || pm_qos::dev_pm_qos_flags(&dev, PM_QOS_FLAG_NO_POWER_OFF | 1 << 1)
            != PmQosFlagsStatus::Some
    {
        return TestResult::Fail("the union of requests decides ALL / SOME");
    }
    b.update(0);
    if pm_qos::no_power_off(&dev) {
        return TestResult::Fail("dev_pm_qos_update_request must take effect");
    }
    b.update(PM_QOS_FLAG_NO_POWER_OFF);
    drop(b);
    if pm_qos::no_power_off(&dev) {
        return TestResult::Fail("dev_pm_qos_remove_request must drop the flag");
    }
    drop(a);
    if pm_qos::dev_pm_qos_flags(&dev, PM_QOS_FLAG_NO_POWER_OFF) != PmQosFlagsStatus::Undefined {
        return TestResult::Fail("no request left is undefined again");
    }
    TestResult::Pass
}
kernel_test_in!("bus/wakeup", smoke_bus_pm_qos_flags_follow_requests);

/// `dev_pm_set_wake_irq` (`-EEXIST` twice) and `device_wakeup_arm_wake_irqs`
/// / `device_wakeup_disarm_wake_irqs`: only a device that may wake gets its
/// wake IRQ armed, and the disarm undoes exactly that.
fn smoke_bus_wake_irq_arms_only_devices_that_may_wake() -> TestResult {
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let dev = fake_pcie(0x7f42, 2, 0x1d6a, 0x04c0, 0x020000, 0);
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        wakeup::dev_pm_set_wake_irq(&cap, &dev, v).map_err(|_| "set wake irq")?;
        if wakeup::dev_pm_set_wake_irq(&cap, &dev, v) != Err(WakeupError::Exists)
            || wakeup::device_wake_irq(&dev) != Some(v)
        {
            return Err("a second wake IRQ is -EEXIST");
        }
        // Not wakeup-capable: nothing is armed.
        wakeup::device_wakeup_arm_wake_irqs();
        let armed = narf_interrupts::wake::wake_armed(v);
        wakeup::device_wakeup_disarm_wake_irqs();
        if armed {
            return Err("a device that may not wake has its wake IRQ armed");
        }
        wakeup::device_init_wakeup(&cap, &dev, true).map_err(|_| "init wakeup")?;
        wakeup::device_wakeup_arm_wake_irqs();
        let armed = narf_interrupts::wake::wake_armed(v);
        wakeup::device_wakeup_disarm_wake_irqs();
        let disarmed = !narf_interrupts::wake::wake_armed(v);
        // A second disarm without an arm must not unbalance the depth.
        wakeup::device_wakeup_disarm_wake_irqs();
        if !armed || !disarmed {
            return Err("dev_pm_arm_wake_irq / dev_pm_disarm_wake_irq differ from Linux");
        }
        Ok(())
    })();
    let _ = wakeup::dev_pm_clear_wake_irq(&cap, &dev);
    let _ = wakeup::device_init_wakeup(&cap, &dev, false);
    let _ = narf_interrupts::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if wakeup::device_wake_irq(&dev).is_some() {
        return TestResult::Fail("dev_pm_clear_wake_irq must detach it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/wakeup",
    smoke_bus_wake_irq_arms_only_devices_that_may_wake
);

/// Wakeup source ids (`wakeup_ida`: the lowest free, released with the
/// source) and `wakeup_source_sysfs_add` / `_remove`, which put
/// `/sys/class/wakeup/wakeup<id>` in place; the name is `dev_name(dev)`.
fn smoke_bus_wakeup_source_ids_and_class() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    static ADDS: AtomicU32 = AtomicU32::new(0);
    static REMOVES: AtomicU32 = AtomicU32::new(0);
    fn hook(_: wakeup::WakeupDevice, _: u32, add: bool) {
        if add {
            ADDS.fetch_add(1, Ordering::AcqRel);
        } else {
            REMOVES.fetch_add(1, Ordering::AcqRel);
        }
    }
    let a = fake_pcie(0x7f44, 1, 0x1d6a, 0x04c0, 0x020000, 0);
    let b = fake_pcie(0x7f44, 2, 0x1d6a, 0x04c0, 0x020000, 0);
    let saved_hook = wakeup::__test_swap_class_hook(Some(hook));
    ADDS.store(0, Ordering::Release);
    REMOVES.store(0, Ordering::Release);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let r = (|| {
        wakeup::device_init_wakeup(&cap, &a, true).map_err(|_| "enable a")?;
        wakeup::device_init_wakeup(&cap, &b, true).map_err(|_| "enable b")?;
        let (ia, name) = wakeup::wakeup_source(&a).ok_or("a has a source")?;
        let (ib, _) = wakeup::wakeup_source(&b).ok_or("b has a source")?;
        if ia == ib || name != "7f44:00:01.0" || ADDS.load(Ordering::Acquire) != 2 {
            return Err("each source gets its own id, named dev_name(dev)");
        }
        wakeup::device_wakeup_disable(&cap, &a).map_err(|_| "disable a")?;
        if wakeup::wakeup_source(&a).is_some() || REMOVES.load(Ordering::Acquire) != 1 {
            return Err("unregistering the source removes its class device");
        }
        wakeup::device_wakeup_enable(&cap, &a).map_err(|_| "re-enable a")?;
        if wakeup::wakeup_source(&a).map(|(id, _)| id) != Some(ia) {
            return Err("ida_alloc hands out the lowest free id again");
        }
        Ok(())
    })();
    let _ = wakeup::device_init_wakeup(&cap, &a, false);
    let _ = wakeup::device_init_wakeup(&cap, &b, false);
    wakeup::__test_swap_class_hook(saved_hook);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/wakeup", smoke_bus_wakeup_source_ids_and_class);

/// A platform device is a wakeup device like any other: a source named after
/// it, its class entry, events, and a `power/wakeup` file that takes the source
/// away and brings it back.
fn smoke_bus_wakeup_platform_device() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    const NAME: &str = "narf-test.0.auto";
    static CHANGES: AtomicU32 = AtomicU32::new(0);
    fn hook(device: wakeup::WakeupDevice, _: u32, add: bool) {
        if device == wakeup::WakeupDevice::Platform(NAME) {
            CHANGES.fetch_add(if add { 1 } else { 0x100 }, Ordering::AcqRel);
        }
    }
    CHANGES.store(0, Ordering::Release);
    let device = wakeup::WakeupDevice::Platform(NAME);
    let saved_hook = wakeup::__test_swap_class_hook(Some(hook));
    let r = (|| {
        if wakeup::wakeup_source(device).is_some()
            || wakeup::wakeup_store(device, b"enabled") != Err(WakeupError::NotCapable)
        {
            return Err("a device nobody made can wake");
        }
        if wakeup::platform_device_init_wakeup(NAME) != Ok(device) {
            return Err("platform_device_init_wakeup");
        }
        if wakeup::platform_device_init_wakeup(NAME) != Err(WakeupError::Exists) {
            return Err("a second source on the device is not EEXIST");
        }
        if wakeup::wakeup_source(device)
            .map(|(_, name)| name)
            .as_deref()
            != Some(NAME)
            || !wakeup::wakeup_sources().iter().any(|(d, _)| *d == device)
        {
            return Err("the source is not named after the device");
        }
        wakeup::pm_wakeup_event(device, 1000);
        if !wakeup::wakeup_stats(device).is_some_and(|s| s.active && s.event_count == 1) {
            return Err("an event did not activate the source");
        }
        if wakeup::wakeup_show(device) != "enabled\n"
            || wakeup::wakeup_store(device, b"disabled\n").is_err()
            || wakeup::wakeup_show(device) != "disabled\n"
            || wakeup::wakeup_source(device).is_some()
        {
            return Err("power/wakeup did not take the source away");
        }
        if CHANGES.load(Ordering::Acquire) != 0x101 {
            return Err("the class entry did not come and go with the source");
        }
        // Once more is no change, and an event without a source is nothing.
        wakeup::pm_wakeup_event(device, 1000);
        if wakeup::wakeup_store(device, b"disabled").is_err()
            || wakeup::wakeup_store(device, b"enabled").is_err()
            || wakeup::wakeup_store(device, b"enabled").is_err()
            || CHANGES.load(Ordering::Acquire) != 0x102
            || wakeup::wakeup_stats(device).is_none_or(|s| s.event_count != 0)
        {
            return Err("power/wakeup did not bring a fresh source back");
        }
        Ok(())
    })();
    let _ = wakeup::wakeup_store(device, b"disabled");
    wakeup::__test_swap_class_hook(saved_hook);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/wakeup", smoke_bus_wakeup_platform_device);

/// The wake line of an I2C client is armed only while the client may wake the
/// system, turned on after that, and disarmed once, also if the device has gone
/// meanwhile.
fn smoke_bus_wakeup_wake_line() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    /// Arms count 1, enables 0x100 and disarms 0x10000.
    struct Line(AtomicU32);
    impl wakeup::WakeLine for Line {
        fn set_wake(&self, on: bool) -> bool {
            let step = if on { 1 } else { 0x10000 };
            self.0.fetch_add(step, Ordering::AcqRel);
            true
        }
        fn enable(&self) {
            self.0.fetch_add(0x100, Ordering::AcqRel);
        }
    }
    let saved_hook = wakeup::__test_swap_class_hook(None);
    let device = wakeup::i2c_wakeup_device("i2c-narf-test:00");
    let line = alloc::sync::Arc::new(Line(AtomicU32::new(0)));
    let calls = || line.0.swap(0, Ordering::AcqRel);
    let r = (|| {
        wakeup::dev_pm_set_wake_line(device, line.clone()).map_err(|_| "set wake line")?;
        if wakeup::dev_pm_set_wake_line(device, line.clone()) != Err(WakeupError::Exists) {
            return Err("a second wake line is not EEXIST");
        }
        wakeup::device_wakeup_arm_wake_irqs();
        wakeup::device_wakeup_enable_wake_irqs();
        wakeup::device_wakeup_disarm_wake_irqs();
        if calls() != 0 {
            return Err("a client that may not wake the system has its line armed");
        }
        wakeup::i2c_device_init_wakeup(device, true);
        if wakeup::wakeup_show(device) != "enabled\n" {
            return Err("the client is no wakeup device");
        }
        wakeup::device_wakeup_arm_wake_irqs();
        // A second suspend after one with no resume.
        wakeup::device_wakeup_arm_wake_irqs();
        wakeup::device_wakeup_enable_wake_irqs();
        if calls() != 0x101 {
            return Err("the line was not armed once and turned on");
        }
        wakeup::dev_pm_clear_wake_line(device);
        wakeup::i2c_device_init_wakeup(device, false);
        wakeup::device_wakeup_disarm_wake_irqs();
        wakeup::device_wakeup_disarm_wake_irqs();
        if calls() != 0x10000 {
            return Err("the line was not disarmed once");
        }
        Ok(())
    })();
    wakeup::dev_pm_clear_wake_line(device);
    wakeup::i2c_device_init_wakeup(device, false);
    wakeup::__test_swap_class_hook(saved_hook);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/wakeup", smoke_bus_wakeup_wake_line);

/// A USB device is known by its place. It wakes only if it can, and only once
/// its driver or its file enables it. The next device at its place starts
/// anew.
fn smoke_bus_wakeup_usb_device() -> TestResult {
    let name = wakeup::UsbName::new(250, [12, 1, 23]);
    if alloc::format!("{name}") != "250-12.1.23"
        || alloc::format!("{}", wakeup::UsbName::new(250, [12])) != "250-12"
        || alloc::format!("{}", wakeup::UsbName::new(250, [])) != "usb250"
    {
        return TestResult::Fail("the name is not the device's dev_name");
    }
    let saved_hook = wakeup::__test_swap_class_hook(None);
    let r = (|| {
        let device = wakeup::usb_device_init_wakeup(name, false, true);
        if wakeup::device_may_wakeup(device) || wakeup::wakeup_store(device, b"enabled").is_ok() {
            return Err("a device without remote wakeup was enabled");
        }
        let device = wakeup::usb_device_init_wakeup(name, true, false);
        if wakeup::device_may_wakeup(device) || wakeup::wakeup_show(device) != "disabled\n" {
            return Err("a device may wake the system by default");
        }
        if wakeup::wakeup_store(device, b"enabled\n").is_err() || !wakeup::device_may_wakeup(device)
        {
            return Err("power/wakeup did not enable the device");
        }
        wakeup::pm_wakeup_event(device, 0);
        if wakeup::wakeup_stats(device).is_none_or(|s| s.event_count != 1) {
            return Err("the event was not counted");
        }
        let device = wakeup::usb_device_init_wakeup(name, true, true);
        if !wakeup::device_may_wakeup(device)
            || wakeup::wakeup_stats(device).is_none_or(|s| s.event_count != 0)
        {
            return Err("the next device kept the wakeup source of the last");
        }
        wakeup::usb_device_remove_wakeup(name);
        if wakeup::wakeup_show(device) != "\n" {
            return Err("a removed device can still wake the system");
        }
        Ok(())
    })();
    wakeup::usb_device_remove_wakeup(name);
    wakeup::__test_swap_class_hook(saved_hook);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/wakeup", smoke_bus_wakeup_usb_device);

/// `pm_wakeup_hard_event` ends the suspend in progress whether or not anyone
/// saved the event count, until the next one begins. A device without a source
/// has no events.
fn smoke_bus_wakeup_hard_event() -> TestResult {
    use crate::wakeup_count::{pm_wakeup_clear, pm_wakeup_pending};
    const NAME: &str = "narf-test.1.auto";
    let device = wakeup::WakeupDevice::Platform(NAME);
    let armed = wakeup::events_check_enabled();
    let saved_hook = wakeup::__test_swap_class_hook(None);
    wakeup::set_events_check_enabled(false);
    pm_wakeup_clear();
    let r = (|| {
        wakeup::pm_wakeup_hard_event(device);
        if pm_wakeup_pending() {
            return Err("an event of a device that cannot wake the system counts");
        }
        if wakeup::platform_device_init_wakeup(NAME).is_err() {
            return Err("platform_device_init_wakeup");
        }
        wakeup::pm_wakeup_event(device, 0);
        if pm_wakeup_pending() {
            return Err("an ordinary event ends a suspend nobody armed the check for");
        }
        wakeup::pm_wakeup_hard_event(device);
        if !pm_wakeup_pending() || !pm_wakeup_pending() {
            return Err("a hard event does not end the suspend");
        }
        if !wakeup::wakeup_stats(device).is_some_and(|s| !s.active && s.event_count == 2) {
            return Err("a hard event is not one event of the source");
        }
        pm_wakeup_clear();
        if pm_wakeup_pending() {
            return Err("the event ends the next suspend too");
        }
        Ok(())
    })();
    pm_wakeup_clear();
    let _ = wakeup::wakeup_store(device, b"disabled");
    wakeup::__test_swap_class_hook(saved_hook);
    wakeup::set_events_check_enabled(armed);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/wakeup", smoke_bus_wakeup_hard_event);

/// `acpi_pm_wakeup_event` wakes the system only while suspend-to-idle handles
/// ACPI events (`acpi_s2idle_wakeup`), and `pm_system_cancel_wakeup` takes back
/// one wakeup, not two.
fn smoke_bus_acpi_wakeup_event_in_s2idle() -> TestResult {
    use crate::wakeup_count::{
        pm_system_cancel_wakeup, pm_system_wakeup, pm_wakeup_clear, pm_wakeup_pending,
    };
    const NAME: &str = "NARFTEST:01";
    let armed = wakeup::events_check_enabled();
    let saved_hook = wakeup::__test_swap_class_hook(None);
    wakeup::set_events_check_enabled(false);
    pm_wakeup_clear();
    let _ = wakeup::acpi_device_init_wakeup(NAME, true);
    wakeup::acpi_pm_wakeup_event(NAME);
    let awake = pm_wakeup_pending();
    wakeup::set_acpi_s2idle_wakeup(true);
    wakeup::acpi_pm_wakeup_event(NAME);
    let asleep = pm_wakeup_pending();
    wakeup::set_acpi_s2idle_wakeup(false);
    pm_system_wakeup();
    pm_system_cancel_wakeup();
    let one_left = pm_wakeup_pending();
    pm_system_cancel_wakeup();
    pm_system_cancel_wakeup();
    let none_left = !pm_wakeup_pending();
    pm_system_wakeup();
    let counts_from_zero = pm_wakeup_pending();
    pm_wakeup_clear();
    let _ = wakeup::acpi_device_init_wakeup(NAME, false);
    wakeup::__test_swap_class_hook(saved_hook);
    wakeup::set_events_check_enabled(armed);
    if awake || !asleep {
        return TestResult::Fail("an ACPI wakeup event must be hard only in suspend-to-idle");
    }
    if !one_left || !none_left || !counts_from_zero {
        return TestResult::Fail("a cancel must take back exactly one wakeup");
    }
    TestResult::Pass
}
kernel_test_in!("bus/wakeup", smoke_bus_acpi_wakeup_event_in_s2idle);
