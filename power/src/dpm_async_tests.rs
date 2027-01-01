// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Async device suspend / resume (`dpm_async`): ordering, the in-order
//! path at `pm_async` 0, the error abort, and `power/async`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::device_link::{self, DL_FLAG_STATELESS};
use narf_bus::BusAddr;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// One callback: who, which phase, and the sequence numbers at its start
/// and end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Step {
    name: &'static str,
    phase: &'static str,
    start: u64,
    end: u64,
}

type Log = Arc<IrqSafeSpinLock<Vec<Step>>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dev {
    name: &'static str,
    log: Log,
    fail_suspend: bool,
}

impl Dev {
    fn step(&self, phase: &'static str) {
        let start = SEQ.fetch_add(1, Ordering::SeqCst);
        // Long enough for a helper on another CPU to overlap.
        for _ in 0..20_000 {
            core::hint::spin_loop();
        }
        let end = SEQ.fetch_add(1, Ordering::SeqCst);
        self.log.lock().push(Step {
            name: self.name,
            phase,
            start,
            end,
        });
    }
}

impl DevicePmOps for Dev {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.step("suspend");
        if self.fail_suspend {
            return Err(DevicePmError::Busy);
        }
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.step("resume");
        Ok(())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        self.step("suspend_late");
        Ok(())
    }
    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        self.step("suspend_noirq");
        Ok(())
    }
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        self.step("resume_noirq");
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        self.step("resume_early");
        Ok(())
    }
    fn complete(&self) {
        self.step("complete");
    }
}

fn addr(device: u8) -> BusAddr {
    device_link::pci(0xfffd, 0x50, device, 0)
}

/// Puts `pm_async`, the async settings and the links back.
struct Restore {
    pm_async: u32,
    addrs: Vec<BusAddr>,
}

impl Restore {
    fn new(pm_async: u32, addrs: &[BusAddr]) -> Self {
        let saved = crate::pm_sync::__pm_async_raw();
        crate::pm_sync::set_pm_async(pm_async);
        Self {
            pm_async: saved,
            addrs: addrs.to_vec(),
        }
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        crate::pm_sync::__set_pm_async_raw(self.pm_async);
        for &a in &self.addrs {
            device_link::__remove_links_of_for_test(a);
            __forget_async_suspend_for_test(a);
        }
    }
}

fn register(log: &Log, name: &'static str, fail_suspend: bool) {
    register_device_pm_ops(
        name,
        TcbArc::new(Dev {
            name,
            log: log.clone(),
            fail_suspend,
        }),
    );
}

/// The fixture: `free` (async, unrelated), the async chain root → mid →
/// leaf, `supplier` with its async `consumer` (a device link), and
/// `barrier`, which has no device and was registered last.
fn chain_fixture(log: &Log) -> Vec<BusAddr> {
    let names = ["free", "root", "mid", "leaf", "supplier", "consumer"];
    let addrs: Vec<BusAddr> = (0..names.len() as u8).map(addr).collect();
    for (name, &a) in names.iter().zip(&addrs) {
        register(log, name, false);
        device_pm_add_device(name, a);
    }
    register(log, "barrier", false);
    set_device_pm_parent("mid", "root");
    set_device_pm_parent("leaf", "mid");
    let _ = device_link::device_link_add(addrs[5], addrs[4], DL_FLAG_STATELESS);
    addrs
}

fn step_of(log: &[Step], name: &str, phase: &str) -> Option<Step> {
    let mut found = log.iter().filter(|s| s.name == name && s.phase == phase);
    let first = found.next().copied();
    if found.next().is_some() {
        return None;
    }
    first
}

/// `a`'s `phase` callback ended before `b`'s started.
fn before(log: &[Step], a: &str, b: &str, phase: &str) -> bool {
    match (step_of(log, a, phase), step_of(log, b, phase)) {
        (Some(a), Some(b)) => a.end < b.start,
        _ => false,
    }
}

const ASYNC_NAMES: [&str; 6] = ["free", "root", "mid", "leaf", "supplier", "consumer"];

/// With `pm_async` 1, children and consumers suspend before their parent
/// and supplier and resume after them, in every phase; the barrier keeps
/// its registration-order place against every async device.
fn smoke_dpm_async_orders_by_parent_and_link() -> TestResult {
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let addrs = chain_fixture(&log);
    let _restore = Restore::new(1, &addrs);
    if !suspend_all_devices().ok() {
        return TestResult::Fail("the async suspend must succeed");
    }
    let suspended = core::mem::take(&mut *log.lock());
    for phase in ["suspend", "suspend_late", "suspend_noirq"] {
        if !before(&suspended, "leaf", "mid", phase)
            || !before(&suspended, "mid", "root", phase)
            || !before(&suspended, "consumer", "supplier", phase)
        {
            return TestResult::Fail("a child or consumer suspended after its superior");
        }
        if ASYNC_NAMES
            .iter()
            .any(|n| !before(&suspended, "barrier", n, phase))
        {
            return TestResult::Fail("an async device overtook the barrier on suspend");
        }
    }
    // Each phase finishes before the next one starts (dpm_suspend_late
    // after dpm_suspend).
    let last_suspend = suspended
        .iter()
        .filter(|s| s.phase == "suspend")
        .map(|s| s.end)
        .max();
    let first_late = suspended
        .iter()
        .filter(|s| s.phase == "suspend_late")
        .map(|s| s.start)
        .min();
    if suspended.len() != 21 || last_suspend >= first_late {
        return TestResult::Fail("every device must run every suspend phase once, phase by phase");
    }
    if !resume_all_devices().ok() {
        return TestResult::Fail("the async resume must succeed");
    }
    let resumed = core::mem::take(&mut *log.lock());
    for phase in ["resume_noirq", "resume_early", "resume"] {
        if !before(&resumed, "root", "mid", phase)
            || !before(&resumed, "mid", "leaf", phase)
            || !before(&resumed, "supplier", "consumer", phase)
        {
            return TestResult::Fail("a child or consumer resumed before its superior");
        }
        if ASYNC_NAMES
            .iter()
            .any(|n| !before(&resumed, n, "barrier", phase))
        {
            return TestResult::Fail("the barrier resumed before an async device");
        }
    }
    // dpm_complete stays in reverse registration order.
    let completes: Vec<&str> = resumed
        .iter()
        .filter(|s| s.phase == "complete")
        .map(|s| s.name)
        .collect();
    if completes
        != [
            "barrier", "consumer", "supplier", "leaf", "mid", "root", "free",
        ]
    {
        return TestResult::Fail("complete must run in reverse order");
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_async_orders_by_parent_and_link);

/// With `pm_async` 0, the same fixture runs in registration order: every
/// suspend phase in reverse, every resume phase forward, on this CPU.
fn smoke_dpm_async_off_keeps_list_order() -> TestResult {
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let addrs = chain_fixture(&log);
    let _restore = Restore::new(0, &addrs);
    let order = [
        "free", "root", "mid", "leaf", "supplier", "consumer", "barrier",
    ];
    let names = |log: &[Step]| -> Vec<(&'static str, &'static str)> {
        log.iter().map(|s| (s.name, s.phase)).collect()
    };
    let mut want = Vec::new();
    for phase in ["suspend", "suspend_late", "suspend_noirq"] {
        want.extend(order.iter().rev().map(|n| (*n, phase)));
    }
    if !suspend_all_devices().ok() || names(&core::mem::take(&mut *log.lock())) != want {
        return TestResult::Fail("pm_async=0 must suspend in reverse registration order");
    }
    let mut want = Vec::new();
    for phase in ["resume_noirq", "resume_early", "resume"] {
        want.extend(order.iter().map(|n| (*n, phase)));
    }
    want.extend(order.iter().rev().map(|n| (*n, "complete")));
    if !resume_all_devices().ok() || names(&core::mem::take(&mut *log.lock())) != want {
        return TestResult::Fail("pm_async=0 must resume in registration order");
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_async_off_keeps_list_order);

/// `dpm_suspend_start` alone, with and without async devices: every device
/// suspends and resumes, and no late or noirq callback runs.
fn smoke_dpm_suspend_start_ends_before_late() -> TestResult {
    for pm_async in [0, 1] {
        let _isolated = __test_isolate_registry();
        let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let addrs = chain_fixture(&log);
        let _restore = Restore::new(pm_async, &addrs);
        let suspended = suspend_devices_start().ok();
        let resumed = resume_all_devices().ok();
        let log = log.lock();
        let count = |phase| log.iter().filter(|s| s.phase == phase).count();
        if !suspended || !resumed || count("suspend") != 7 || count("resume") != 7 {
            return TestResult::Fail("not every device suspended and resumed");
        }
        if log.len() != 7 + 7 + count("complete") {
            return TestResult::Fail("a late or noirq callback ran");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_suspend_start_ends_before_late);

/// `async_error`: a failing suspend stops new suspends; the failing
/// device's parent never suspends; what did suspend resumes; nothing else
/// does.
fn smoke_dpm_async_error_aborts() -> TestResult {
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let (free, parent) = (addr(10), addr(11));
    let _restore = Restore::new(1, &[free, parent]);
    // free (async), parent (async), failing (the parent device's second
    // registration: its sync child), barrier (no device).
    register(&log, "free", false);
    device_pm_add_device("free", free);
    register(&log, "parent", false);
    device_pm_add_device("parent", parent);
    register(&log, "failing", true);
    device_pm_add_device("failing", parent);
    register(&log, "barrier", false);
    let report = suspend_all_devices();
    let suspended = core::mem::take(&mut *log.lock());
    let failed: Vec<&str> = report
        .outcomes
        .iter()
        .filter(|o| o.result.is_err())
        .map(|o| o.name.as_str())
        .collect();
    if report.failure_count != 1 || failed != ["failing"] {
        return TestResult::Fail("the failing device must be the one failure");
    }
    if step_of(&suspended, "parent", "suspend").is_some()
        || suspended.iter().any(|s| s.phase != "suspend")
    {
        return TestResult::Fail("no parent suspend and no late / noirq phase after a failure");
    }
    if step_of(&suspended, "barrier", "suspend").is_none() {
        return TestResult::Fail("the barrier suspends first");
    }
    // free may have finished before the failure (it is in flight on
    // another CPU) or never started.
    let free_suspended = step_of(&suspended, "free", "suspend").is_some();
    let _ = resume_all_devices();
    let resumed: Vec<&str> = log
        .lock()
        .iter()
        .filter(|s| s.phase == "resume")
        .map(|s| s.name)
        .collect();
    let want: &[&str] = if free_suspended {
        &["free", "barrier"]
    } else {
        &["barrier"]
    };
    if resumed != want {
        return TestResult::Fail("only the devices that suspended may resume, in order");
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_async_error_aborts);

/// The `dpm_list` a transition builds: a parent or supplier registered
/// after its child moves ahead of it (`device_reorder_to_tail`), a second
/// registration of a device is its child, and only a known place makes a
/// device async.
fn smoke_dpm_async_list_order() -> TestResult {
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let (child_dev, parent_dev, consumer_dev, supplier_dev) =
        (addr(20), addr(21), addr(22), addr(23));
    let _restore = Restore::new(1, &[child_dev, parent_dev, consumer_dev, supplier_dev]);
    register(&log, "child", false);
    device_pm_add_device("child", child_dev);
    register(&log, "consumer", false);
    device_pm_add_device("consumer", consumer_dev);
    register(&log, "parent", false);
    device_pm_add_device("parent", parent_dev);
    register(&log, "supplier", false);
    device_pm_add_device("supplier", supplier_dev);
    register(&log, "class-dev", false);
    device_pm_add_device("class-dev", parent_dev);
    register(&log, "usb-fn", false);
    set_device_pm_parent("child", "parent");
    set_device_pm_parent("usb-fn", "supplier");
    set_device_pm_async("usb-fn", true);
    let _ = device_link::device_link_add(consumer_dev, supplier_dev, DL_FLAG_STATELESS);
    // power/async off for the consumer.
    device_set_async_suspend(consumer_dev, false);
    let graph = dpm_async::build(&registered_devices());
    let order: Vec<&str> = graph.entries.iter().map(|e| e.name.as_str()).collect();
    if order
        != [
            "parent",
            "child",
            "supplier",
            "consumer",
            "class-dev",
            "usb-fn",
        ]
    {
        return TestResult::Fail("superiors must come first, registration order otherwise");
    }
    let is_async: Vec<bool> = graph.is_async.iter().copied().collect();
    if is_async != [true, true, true, false, false, true] {
        return TestResult::Fail("async: bus devices with power/async set and named opt-ins");
    }
    // class-dev is parent's child; usb-fn is supplier's child.
    let sup = |k: usize| -> Vec<&str> {
        graph.superiors[k]
            .iter()
            .map(|&j| graph.entries[j].name.as_str())
            .collect()
    };
    if sup(1) != ["parent"]
        || sup(3) != ["supplier"]
        || sup(4) != ["parent"]
        || sup(5) != ["supplier"]
    {
        return TestResult::Fail("parents, suppliers and second registrations are wrong");
    }
    // An unknown place makes a barrier, and a named opt-in without a parent
    // stays sync.
    register(&log, "loose", false);
    set_device_pm_async("loose", true);
    let graph = dpm_async::build(&registered_devices());
    let loose = graph.entries.len() - 1;
    if graph.is_async[loose] || graph.superiors[loose].len() != 4 {
        return TestResult::Fail(
            "a device without a place is a sync barrier after every async one",
        );
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_async_list_order);

/// drivers/base/power/sysfs.c `async_show` / `async_store`: "enabled" /
/// "disabled", `sysfs_streq`, `-EINVAL` otherwise; a PCI function starts
/// enabled (`pci_pm_init`).
fn smoke_dpm_async_power_async_file() -> TestResult {
    use narf_filesystem::sysfs::Kobject;
    use narf_filesystem::FsError;
    let dev = addr(30);
    let _restore = Restore::new(1, &[dev]);
    let power = Kobject::new_root("power");
    crate::runtime_pm_sysfs::add_async_attr(&power, dev);
    if power.attr_show("async").as_deref() != Some("enabled\n") {
        return TestResult::Fail("a PCI function's power/async starts enabled");
    }
    if power.attr_store("async", b"disabled\n") != Some(Ok(()))
        || power.attr_show("async").as_deref() != Some("disabled\n")
        || device_async_suspend_enabled(dev)
    {
        return TestResult::Fail("\"disabled\" must clear power.async_suspend");
    }
    if power.attr_store("async", b"enabled") != Some(Ok(())) || !device_async_suspend_enabled(dev) {
        return TestResult::Fail("\"enabled\" must set power.async_suspend");
    }
    for bad in [&b"maybe"[..], b"", b"enabled\n\n", b"Enabled"] {
        if power.attr_store("async", bad) != Some(Err(FsError::InvalidData)) {
            return TestResult::Fail("other strings must be EINVAL");
        }
    }
    if !device_async_suspend_enabled(device_link::pci(0xfffd, 0x50, 31, 0))
        || device_async_suspend_enabled(BusAddr::Mmio(narf_memory::PhysAddr::new(0x1000)))
    {
        return TestResult::Fail("PCI functions default async, other devices sync");
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_async_power_async_file);

/// A pending wakeup (`device_suspend`'s `-EBUSY`) stops the pass before any
/// device suspends, with no device at fault.
fn smoke_dpm_async_wakeup_aborts() -> TestResult {
    use narf_bus::wakeup_count::{pm_system_wakeup, pm_wakeup_clear};
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let (one, two) = (addr(12), addr(13));
    let _restore = Restore::new(1, &[one, two]);
    register(&log, "one", false);
    device_pm_add_device("one", one);
    register(&log, "two", false);
    device_pm_add_device("two", two);
    pm_system_wakeup();
    let report = suspend_all_devices();
    pm_wakeup_clear();
    let suspended = core::mem::take(&mut *log.lock());
    let _ = resume_all_devices();
    if report.ok() || !report.wakeup_pending || report.failure_count != 0 {
        return TestResult::Fail("a pending wakeup must end the suspend, and is no failure");
    }
    if !suspended.is_empty() || log.lock().iter().any(|s| s.phase == "resume") {
        return TestResult::Fail("no device may suspend, or resume, with a wakeup pending");
    }
    TestResult::Pass
}
kernel_test_in!("power/dpm_async", smoke_dpm_async_wakeup_aborts);
