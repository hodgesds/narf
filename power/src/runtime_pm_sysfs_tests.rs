// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `power/` runtime-PM group smokes (`power/runtime-sysfs`): the
//! drivers/base/power/sysfs.c formats over a core device driven by a fake
//! clock, the unmanaged-function answers, a driver-claimed policy, and the
//! group on the live PCI functions.

use super::*;
use alloc::boxed::Box;
use alloc::string::ToString;
use core::future::Future;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use crate::runtime_pm::{ManualEnv, RpmFuture, RuntimePmOps};

fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}

struct Ops;
impl RuntimePmOps for Ops {
    fn runtime_suspend(&self) -> RpmFuture<'_> {
        Box::pin(async { Ok(()) })
    }
    fn runtime_resume(&self) -> RpmFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

fn read(k: &Kobject, name: &str) -> String {
    k.attr_show_result(name)
        .unwrap_or_else(|_| String::from("<err>"))
}
fn write(k: &Kobject, name: &str, value: &str) -> Result<(), FsError> {
    k.attr_store(name, value.as_bytes())
        .unwrap_or(Err(FsError::NotFound))
}
fn is_eio(r: Result<String, FsError>) -> bool {
    matches!(r, Err(FsError::Io(narf_block::BlockError::IOError)))
}

/// A device as `pci_pm_init` + probe leave it: active, enabled, runtime PM
/// forbidden and the probe's usage reference held.
fn probed(env: &TcbArc<ManualEnv>) -> TcbArc<RuntimePmDevice> {
    let dev = RuntimePmDevice::new(
        "rpm-sysfs",
        Some(narf_lib::tcb_arena::TcbArc::new(Ops)),
        None,
        env.clone(),
    );
    let _ = dev.set_active();
    dev.enable();
    dev.get_noresume();
    let _ = dev.set_forbidden_active();
    dev
}

fn group_over(dev: &TcbArc<RuntimePmDevice>) -> TcbArc<Kobject> {
    let power = Kobject::new_root("power");
    let dev = dev.clone();
    populate_group(
        &power,
        Arc::new(move || {
            Arc::new(CoreRpm {
                device: dev.clone(),
                driver_policy: false,
            }) as Arc<dyn RuntimePmSysfs>
        }),
    );
    power
}

fn runtime_pm_sysfs_core_formats_and_control() -> TestResult {
    let env = ManualEnv::new();
    let dev = probed(&env);
    let power = group_over(&dev);
    for name in ATTRS {
        if !power.has_attr(name) {
            return TestResult::Fail("group attribute missing");
        }
    }
    if read(&power, "runtime_status") != "active\n"
        || read(&power, "control") != "on\n"
        || read(&power, "runtime_enabled") != "forbidden\n"
        || read(&power, "runtime_usage") != "2\n"
        || read(&power, "runtime_active_kids") != "0\n"
        || read(&power, "async") != "disabled\n"
    {
        return TestResult::Fail("probed device: wrong initial group values");
    }
    // Time accrues only while enabled, in whole milliseconds.
    env.advance_ms(7);
    if read(&power, "runtime_active_time") != "7\n"
        || read(&power, "runtime_suspended_time") != "0\n"
    {
        return TestResult::Fail("active time not accounted in ms");
    }
    // autosuspend_delay_ms_show / _store: EIO without use_autosuspend.
    if !is_eio(power.attr_show_result("autosuspend_delay_ms"))
        || !matches!(
            write(&power, "autosuspend_delay_ms", "100"),
            Err(FsError::Io(_))
        )
    {
        return TestResult::Fail("autosuspend_delay_ms must be EIO without autosuspend");
    }
    // control_store: sysfs_streq, anything else EINVAL.
    for bad in ["bogus", "auto ", " on", "on\n\n", ""] {
        if write(&power, "control", bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("control accepted a non-Linux spelling");
        }
    }
    if write(&power, "control", "auto\n").is_err()
        || read(&power, "control") != "auto\n"
        || read(&power, "runtime_usage") != "1\n"
        || read(&power, "runtime_enabled") != "enabled\n"
    {
        return TestResult::Fail("control=auto did not pm_runtime_allow");
    }
    // Drop the probe reference: the idle check suspends the device.
    let _ = dev.put();
    run(env.run_pending());
    if read(&power, "runtime_status") != "suspended\n" {
        return TestResult::Fail("allowed idle device did not suspend");
    }
    env.advance_ms(3);
    if read(&power, "runtime_suspended_time") != "3\n" {
        return TestResult::Fail("suspended time not accounted");
    }
    // control=on: forbid takes a reference and resumes (queued).
    if write(&power, "control", "on").is_err()
        || read(&power, "control") != "on\n"
        || read(&power, "runtime_usage") != "1\n"
    {
        return TestResult::Fail("control=on did not pm_runtime_forbid");
    }
    run(env.run_pending());
    if read(&power, "runtime_status") != "active\n" {
        return TestResult::Fail("control=on did not resume the device");
    }
    // With autosuspend: show the delay, kstrtol semantics on store, and a
    // negative delay holds a usage reference (update_autosuspend).
    run(dev.use_autosuspend(true));
    if read(&power, "autosuspend_delay_ms") != "0\n" {
        return TestResult::Fail("autosuspend_delay_ms should read 0");
    }
    if write(&power, "autosuspend_delay_ms", "+1500\n").is_err()
        || read(&power, "autosuspend_delay_ms") != "1500\n"
    {
        return TestResult::Fail("autosuspend_delay_ms store");
    }
    for bad in ["x", "15 00", "2147483648", "1500\n\n", ""] {
        if write(&power, "autosuspend_delay_ms", bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("autosuspend_delay_ms accepted junk");
        }
    }
    let usage = dev.state().usage_count;
    if write(&power, "autosuspend_delay_ms", "-1").is_err()
        || read(&power, "autosuspend_delay_ms") != "-1\n"
        || dev.state().usage_count != usage + 1
    {
        return TestResult::Fail("negative delay must prevent runtime suspend");
    }
    if write(&power, "autosuspend_delay_ms", "2000").is_err() || dev.state().usage_count != usage {
        return TestResult::Fail("non-negative delay must drop the prevention");
    }
    run(env.run_pending());
    if write(&power, "async", "enabled") != Err(FsError::Unsupported)
        || write(&power, "async", "disabled\n").is_err()
        || write(&power, "async", "maybe") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("async store semantics");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/runtime-sysfs",
    runtime_pm_sysfs_core_formats_and_control
);

fn runtime_pm_sysfs_unmanaged_registered_and_claimed() -> TestResult {
    let addr = BusAddr::Pcie(narf_bus::PcieAddr {
        segment: 0xfffe,
        bus: 0xfe,
        device: 0x1f,
        function: 7,
    });
    __forget_for_test(addr);
    let power = Kobject::new_root("power");
    populate_group(&power, Arc::new(move || owner_of(addr)));
    // A function with no runtime-PM owner: Linux's disabled-device answers.
    if read(&power, "runtime_status") != "unsupported\n"
        || read(&power, "control") != "on\n"
        || read(&power, "runtime_enabled") != "disabled & forbidden\n"
        || read(&power, "runtime_usage") != "1\n"
        || read(&power, "runtime_active_time") != "0\n"
        || read(&power, "runtime_suspended_time") != "0\n"
        || !is_eio(power.attr_show_result("autosuspend_delay_ms"))
    {
        return TestResult::Fail("unmanaged function: wrong answers");
    }
    if write(&power, "control", "auto").is_err()
        || read(&power, "control") != "auto\n"
        || read(&power, "runtime_enabled") != "disabled\n"
        || read(&power, "runtime_usage") != "0\n"
        || read(&power, "runtime_status") != "unsupported\n"
    {
        return TestResult::Fail("unmanaged control=auto not recorded");
    }
    // An owner registers: its state is what the same files show now, and
    // the recorded "auto" carries into it (Linux keeps
    // `dev->power.runtime_auto` across the bind): the probe's forbid
    // reference is dropped, so usage falls from 2 to the probe reference
    // alone and the file does not flip back to "on".
    let env = ManualEnv::new();
    let dev = probed(&env);
    register(addr, &dev);
    if read(&power, "runtime_status") != "active\n"
        || read(&power, "control") != "auto\n"
        || read(&power, "runtime_enabled") != "enabled\n"
        || read(&power, "runtime_usage") != "1\n"
        || !dev.state().runtime_auto
    {
        __forget_for_test(addr);
        return TestResult::Fail("recorded control=auto did not carry into the owner");
    }
    // The carried policy is the owner's now: "on" forbids and takes the
    // reference back, "auto" allows again through the same files.
    if write(&power, "control", "on").is_err()
        || dev.state().runtime_auto
        || read(&power, "runtime_usage") != "2\n"
        || write(&power, "control", "auto").is_err()
        || !dev.state().runtime_auto
        || read(&power, "runtime_usage") != "1\n"
    {
        __forget_for_test(addr);
        return TestResult::Fail("control store did not reach the owner");
    }
    // A driver-owned policy refuses the generic stores, reads still work.
    claim_policy(&dev);
    let claimed = write(&power, "control", "on") == Err(FsError::Busy)
        && dev.state().runtime_auto
        && read(&power, "control") == "auto\n";
    __forget_for_test(addr);
    if !claimed {
        return TestResult::Fail("claimed policy must refuse with EBUSY");
    }
    // With no recorded "auto", a registering owner keeps its own policy:
    // forbidden, probe and forbid references both held.
    let addr2 = BusAddr::Pcie(narf_bus::PcieAddr {
        segment: 0xfffe,
        bus: 0xfe,
        device: 0x1f,
        function: 6,
    });
    __forget_for_test(addr2);
    let dev2 = probed(&env);
    register(addr2, &dev2);
    let untouched = read(&power, "control") == "auto\n"
        && !dev2.state().runtime_auto
        && dev2.state().usage_count == 2;
    __forget_for_test(addr2);
    if !untouched {
        return TestResult::Fail("owner without a recorded auto must stay forbidden");
    }
    // A power/ directory that already carries a driver group is left alone.
    let driver = Kobject::new_root("power");
    narf_filesystem::sysfs::kobject_add_attr(&driver, DRIVER_GROUP_MARKER, || {
        "ready\n".to_string()
    });
    populate_group(&driver, Arc::new(move || owner_of(addr)));
    if driver.has_attr("runtime_status") || driver.has_attr("control") {
        return TestResult::Fail("generic group overwrote a driver group");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/runtime-sysfs",
    runtime_pm_sysfs_unmanaged_registered_and_claimed
);

/// Every PCI function published in sysfs carries the group after
/// [`install`] (`dpm_sysfs_add`).
fn runtime_pm_sysfs_pci_functions_have_group() -> TestResult {
    install();
    let Some(devices) = narf_filesystem::sysfs::get_root().get_child("devices") else {
        return TestResult::Pass;
    };
    for device in narf_bus::snapshot() {
        let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
            continue;
        };
        let Some(kobj) = devices
            .get_child(&format!("pci{:04x}:{:02x}", addr.segment, addr.bus))
            .and_then(|h| {
                h.get_child(&format!(
                    "{:04x}:{:02x}:{:02x}.{}",
                    addr.segment, addr.bus, addr.device, addr.function
                ))
            })
        else {
            continue;
        };
        let Some(power) = kobj.get_child("power") else {
            return TestResult::Fail("PCI function without power/");
        };
        if power.has_attr(DRIVER_GROUP_MARKER) {
            continue;
        }
        let status = read(&power, "runtime_status");
        if !matches!(
            status.as_str(),
            "active\n"
                | "suspended\n"
                | "suspending\n"
                | "resuming\n"
                | "unsupported\n"
                | "error\n"
        ) || !matches!(read(&power, "control").as_str(), "on\n" | "auto\n")
            || !power.attr_is_writable("control")
        {
            return TestResult::Fail("PCI function power/ group malformed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/runtime-sysfs",
    runtime_pm_sysfs_pci_functions_have_group
);
