// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the rest of the `usb_device` attributes
//! (`drivers/usb/sysfs-ext`): quirks, urbnum, lanes, removable, the
//! `power/` group driving the idle pass, and authorization.

use alloc::string::String;
use alloc::sync::Arc;
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::hub::HubDescriptor;
use crate::usb_sysfs::{self, publish_device_at, publish_root_hub_at, unpublish_device};
use crate::usb_sysfs_ext::{self, removable_text};
use crate::usbdev::{self, RootHub, UsbDev, UsbDevSpec};
use crate::xhci::PortSpeed;
use crate::{usb_authorization, usb_power};
use narf_lib::tcb_arena::TcbArc;

const PCI: &str = "devices/pci0000:c6/0000:c6:00.4";
const CONTROLLER: u8 = 6;

fn lookup(path: &str) -> Option<TcbArc<Kobject>> {
    let mut k = narf_filesystem::sysfs::sysfs_root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        k = k.get_child(part)?;
    }
    Some(k)
}

fn show(path: &str, attr: &str) -> String {
    lookup(path)
        .and_then(|k| k.attr_show(attr))
        .unwrap_or_else(|| String::from("<none>"))
}

fn store(path: &str, attr: &str, value: &str) -> Result<(), FsError> {
    lookup(path)
        .and_then(|k| k.attr_store(attr, value.as_bytes()))
        .unwrap_or(Err(FsError::NotFound))
}

fn reset() {
    narf_filesystem::sysfs::__reset_for_test();
    usbdev::__reset_for_test();
    usb_sysfs::__reset_for_test();
    usb_sysfs_ext::__reset_for_test();
    usb_power::__reset_for_test();
    usb_authorization::__reset_for_test();
}

/// A full-speed two-interface device in configuration 1, on root port 1
/// (`devpath` "1") or below hub slot 9's port 2 (`devpath` "1.2").
fn device(slot: u8, below_hub: bool) -> Arc<UsbDev> {
    let mut descriptor = [0u8; 18];
    descriptor[0] = 18;
    descriptor[1] = 1;
    descriptor[2..4].copy_from_slice(&0x0200u16.to_le_bytes());
    descriptor[7] = 64;
    descriptor[8..10].copy_from_slice(&0x1050u16.to_le_bytes());
    descriptor[10..12].copy_from_slice(&0x0407u16.to_le_bytes());
    descriptor[17] = 1;
    let mut cfg = alloc::vec![9, 2, 0, 0, 2, 1, 0, 0xa0, 15];
    cfg.extend_from_slice(&[9, 4, 0, 0, 1, 3, 1, 1, 0]);
    cfg.extend_from_slice(&[9, 4, 1, 0, 1, 3, 0, 0, 0]);
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    let mut dev = usbdev::__spec_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot,
        busnum: 7,
        devnum: slot,
        root_port: 1,
        route: if below_hub { 0x2 } else { 0 },
        devpath: String::from(if below_hub { "1.2" } else { "1" }),
        speed: PortSpeed::Full,
        descriptor,
        configs: alloc::vec![cfg],
        config: 1,
    });
    if below_hub {
        dev.parent_slot = Some(9);
    }
    Arc::new(dev)
}

fn smoke_usb_sysfs_ext_device_attributes() -> TestResult {
    reset();
    let dev = device(2, false);
    publish_device_at(PCI, &dev);
    let path = alloc::format!("{PCI}/usb7/7-1");
    let r = (|| {
        if show(&path, "bmAttributes") != "a0\n"
            || show(&path, "ltm_capable") != "no\n"
            || show(&path, "rx_lanes") != "1\n"
            || show(&path, "tx_lanes") != "1\n"
            || show(&path, "removable") != "unknown\n"
            || show(&path, "authorized") != "1\n"
        {
            return Err("device attributes differ from drivers/usb/core/sysfs.c");
        }
        // avoid_reset_quirk_store: kstrtobool, mirrored in quirks.
        if show(&path, "quirks") != "0x0\n" || show(&path, "avoid_reset_quirk") != "0\n" {
            return Err("a device starts without quirks");
        }
        store(&path, "avoid_reset_quirk", "Y\n").map_err(|_| "avoid_reset_quirk=Y refused")?;
        if show(&path, "quirks") != "0x10\n" || show(&path, "avoid_reset_quirk") != "1\n" {
            return Err("avoid_reset_quirk must set USB_QUIRK_RESET");
        }
        if store(&path, "avoid_reset_quirk", "maybe") != Err(FsError::InvalidData)
            || store(&path, "avoid_reset_quirk", "") != Err(FsError::InvalidData)
        {
            return Err("avoid_reset_quirk accepted a non-boolean");
        }
        store(&path, "avoid_reset_quirk", "off").map_err(|_| "avoid_reset_quirk=off refused")?;
        if show(&path, "quirks") != "0x0\n" {
            return Err("avoid_reset_quirk=off must clear the quirk");
        }
        // urbnum counts the slot's URBs and restarts with the slot.
        let base: u32 = show(&path, "urbnum")
            .trim()
            .parse()
            .map_err(|_| "urbnum unparsable")?;
        usb_sysfs_ext::count_urb(CONTROLLER, 2);
        usb_sysfs_ext::count_urb(CONTROLLER, 2);
        if show(&path, "urbnum") != alloc::format!("{}\n", base + 2) {
            return Err("urbnum did not count submissions");
        }
        usb_sysfs_ext::reset_urbnum(CONTROLLER, 2);
        if show(&path, "urbnum") != "0\n" {
            return Err("urbnum must restart for a new device");
        }
        // Root hub: authorized_default (authorized_default_store).
        publish_root_hub_at(
            PCI,
            "0000:c6:00.4",
            &RootHub {
                controller: CONTROLLER,
                busnum: 7,
                usb3: false,
                ports: 4,
            },
        );
        let rh = alloc::format!("{PCI}/usb7");
        if show(&rh, "authorized_default") != "1\n"
            || show(&rh, "bmAttributes") != "e0\n"
            || show(&rh, "removable") != "unknown\n"
            || show(&rh, "ltm_capable") != "no\n"
        {
            return Err("root hub attributes differ from Linux's");
        }
        for (write, want) in [("0", "0\n"), (" 2\n", "2\n"), ("7", "1\n"), ("-1", "1\n")] {
            store(&rh, "authorized_default", write).map_err(|_| "authorized_default refused")?;
            if show(&rh, "authorized_default") != want {
                return Err("authorized_default store differs from Linux's");
            }
        }
        if store(&rh, "authorized_default", "x") != Err(FsError::InvalidData) {
            return Err("authorized_default accepted a non-number");
        }
        unpublish_device(&dev);
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/usb/sysfs-ext",
    smoke_usb_sysfs_ext_device_attributes
);

fn smoke_usb_sysfs_ext_removable() -> TestResult {
    // USB 2 hub descriptor, 4 ports, compound, port 2 not removable.
    let hs = [9u8, 0x29, 4, 0x04, 0x00, 50, 100, 0b0000_0100, 0xff];
    let Some(d) = HubDescriptor::decode(&hs) else {
        return TestResult::Fail("USB 2 hub descriptor did not decode");
    };
    if d.device_removable != 0x04
        || removable_text(Some(d), 2) != "fixed"
        || removable_text(Some(d), 3) != "removable"
    {
        return TestResult::Fail("compound hub DeviceRemovable not honoured");
    }
    // SuperSpeed hub descriptor: DeviceRemovable is a 16-bit field.
    let ss = [12u8, 0x2a, 4, 0x04, 0x00, 50, 100, 0, 0, 0, 0b0000_1000, 0];
    let Some(s) = HubDescriptor::decode(&ss) else {
        return TestResult::Fail("SuperSpeed hub descriptor did not decode");
    };
    if s.device_removable != 0x8 || removable_text(Some(s), 3) != "fixed" {
        return TestResult::Fail("SuperSpeed DeviceRemovable not decoded");
    }
    // set_usb_port_removable: a non-compound hub, or a root port, says
    // nothing.
    let plain = HubDescriptor {
        characteristics: 0,
        ..d
    };
    if removable_text(Some(plain), 2) != "unknown" || removable_text(None, 1) != "unknown" {
        return TestResult::Fail("non-compound ports must be unknown");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/sysfs-ext", smoke_usb_sysfs_ext_removable);

fn smoke_usb_sysfs_ext_power_group() -> TestResult {
    reset();
    let dev = device(3, true);
    publish_device_at(PCI, &dev);
    let power = alloc::format!("{PCI}/usb7/7-1.2/power");
    let delay = || {
        let d = usb_power::idle_delays(CONTROLLER);
        usb_power::delay_for(&d, 9, 2)
    };
    let r = (|| {
        // NARF's default for a non-HID device on a hub port: autosuspend
        // allowed after usbcore.autosuspend's delay.
        let default_s = usb_power::AUTOSUSPEND_DELAY_S.load(core::sync::atomic::Ordering::Relaxed);
        if show(&power, "control") != "auto\n"
            || show(&power, "level") != "auto\n"
            || show(&power, "runtime_status") != "active\n"
            || show(&power, "runtime_enabled") != "enabled\n"
            || show(&power, "runtime_usage") != "0\n"
            || show(&power, "runtime_active_kids") != "2\n"
            || show(&power, "persist") != "1\n"
            || show(&power, "autosuspend") != alloc::format!("{default_s}\n")
            || show(&power, "autosuspend_delay_ms") != alloc::format!("{}\n", default_s * 1000)
        {
            return Err("power/ defaults wrong");
        }
        if delay() != Some(default_s as u64 * 1_000_000_000) {
            return Err("idle pass does not see the device's delay");
        }
        if usb_power::delay_for(&usb_power::idle_delays(CONTROLLER), 9, 3)
            != Some(crate::attach::IDLE_SUSPEND_NS)
        {
            return Err("an untracked port must keep the default window");
        }
        // control=on keeps the port out of the idle pass.
        store(&power, "control", "on\n").map_err(|_| "control=on refused")?;
        if show(&power, "control") != "on\n"
            || show(&power, "level") != "on\n"
            || show(&power, "runtime_enabled") != "forbidden\n"
            || show(&power, "runtime_usage") != "1\n"
            || delay().is_some()
        {
            return Err("control=on must forbid idle suspend");
        }
        store(&power, "level", "auto\n").map_err(|_| "level=auto refused")?;
        if show(&power, "control") != "auto\n" || delay().is_none() {
            return Err("level=auto must allow idle suspend");
        }
        if store(&power, "level", "Auto") != Err(FsError::InvalidData) {
            return Err("level accepted a non-Linux spelling");
        }
        // Delays: ms through the runtime-PM group, seconds through
        // autosuspend; a negative delay forbids suspend.
        store(&power, "autosuspend_delay_ms", "2000").map_err(|_| "delay refused")?;
        if show(&power, "autosuspend") != "2\n" || delay() != Some(2_000_000_000) {
            return Err("autosuspend_delay_ms did not reach the idle pass");
        }
        store(&power, "autosuspend", " -1x").map_err(|_| "autosuspend=-1 refused")?;
        if show(&power, "autosuspend_delay_ms") != "-1000\n"
            || show(&power, "autosuspend") != "-1\n"
            || delay().is_some()
        {
            return Err("a negative autosuspend must forbid suspend");
        }
        for bad in ["x", "", "2147483", "-2147483"] {
            if store(&power, "autosuspend", bad) != Err(FsError::InvalidData) {
                return Err("autosuspend accepted an out-of-range value");
            }
        }
        store(&power, "autosuspend", "1").map_err(|_| "autosuspend=1 refused")?;
        // The idle pass suspends and resumes the port: status, kids and
        // the accounting follow.
        usb_power::__note_port_suspend_for_test(CONTROLLER, 9, 2, true);
        if show(&power, "runtime_status") != "suspended\n"
            || show(&power, "runtime_active_kids") != "0\n"
        {
            return Err("a suspended port must read suspended");
        }
        store(&power, "control", "on").map_err(|_| "control=on refused")?;
        // level_show reports a suspended device as "auto".
        if show(&power, "level") != "auto\n" {
            return Err("level of a suspended device must read auto");
        }
        usb_power::__note_port_suspend_for_test(CONTROLLER, 9, 2, false);
        if show(&power, "runtime_status") != "active\n" || show(&power, "level") != "on\n" {
            return Err("a resumed port must read active");
        }
        // persist_store.
        store(&power, "persist", "0").map_err(|_| "persist=0 refused")?;
        if show(&power, "persist") != "0\n"
            || store(&power, "persist", "maybe") != Err(FsError::InvalidData)
        {
            return Err("persist store semantics");
        }
        unpublish_device(&dev);
        if usb_power::idle_delays(CONTROLLER)
            .iter()
            .any(|(p, _)| *p == (9, 2))
        {
            return Err("an unplugged device must leave the idle policy");
        }
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/sysfs-ext", smoke_usb_sysfs_ext_power_group);

/// Who may wake the system: a boot keyboard from the start, and any other
/// device that offers remote wakeup once its `power/wakeup` says so. A device
/// that runtime PM has suspended is listed for the resume before the sleep.
fn smoke_usb_sysfs_ext_wakeup() -> TestResult {
    reset();
    let keyboard = device(3, true);
    let with = |slot: u8, attributes: u8| {
        let mut dev = Arc::into_inner(device(slot, false)).expect("one owner");
        dev.busnum = slot;
        dev.configs[0][7] = attributes;
        // The boot protocol of a mouse.
        dev.configs[0][9 + 7] = 2;
        Arc::new(dev)
    };
    let mouse = with(4, 0xa0);
    let disk = with(5, 0x80);
    let r = (|| {
        for dev in [&keyboard, &mouse, &disk] {
            publish_device_at(PCI, dev);
        }
        let files = [
            alloc::format!("{PCI}/usb7/7-1.2/power"),
            alloc::format!("{PCI}/usb4/4-1/power"),
            alloc::format!("{PCI}/usb5/5-1/power"),
        ];
        if show(&files[0], "wakeup") != "enabled\n"
            || show(&files[1], "wakeup") != "disabled\n"
            || show(&files[2], "wakeup") != "<none>"
        {
            return Err("power/wakeup has the wrong default");
        }
        let wakers = || -> alloc::vec::Vec<u8> {
            let devices = usb_power::wakeup_devices(CONTROLLER);
            devices.iter().map(|d| d.slot).collect()
        };
        if wakers() != [3] {
            return Err("only the keyboard may wake the system at first");
        }
        store(&files[0], "wakeup", "disabled").map_err(|_| "disabled refused")?;
        store(&files[1], "wakeup", "enabled").map_err(|_| "enabled refused")?;
        if wakers() != [4] {
            return Err("power/wakeup does not decide who wakes the system");
        }
        usb_power::__note_port_suspend_for_test(CONTROLLER, 9, 2, true);
        let suspended = usb_power::suspended_devices(CONTROLLER);
        if suspended.len() != 1 || suspended[0].hub_port != Some((9, 2)) {
            return Err("the device that runtime PM suspended was missed");
        }
        for dev in [&keyboard, &mouse, &disk] {
            unpublish_device(dev);
        }
        if !wakers().is_empty() {
            return Err("an unplugged device may still wake the system");
        }
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/sysfs-ext", smoke_usb_sysfs_ext_wakeup);

fn smoke_usb_sysfs_ext_authorization() -> TestResult {
    reset();
    let r = (|| {
        // Default policy: authorize everything.
        if !usb_authorization::__admit_for_test(7, (CONTROLLER, 1, 0)) {
            return Err("authorized_default=1 must authorize");
        }
        publish_root_hub_at(
            PCI,
            "0000:c6:00.4",
            &RootHub {
                controller: CONTROLLER,
                busnum: 7,
                usb3: false,
                ports: 4,
            },
        );
        let rh = alloc::format!("{PCI}/usb7");
        store(&rh, "authorized_default", "0").map_err(|_| "authorized_default=0 refused")?;
        // A device behind hub port 2 of root port 1 arrives unauthorized.
        if usb_authorization::__admit_for_test(7, (CONTROLLER, 1, 0x2)) {
            return Err("authorized_default=0 must not authorize");
        }
        let dev = device(4, true);
        publish_device_at(PCI, &dev);
        let path = alloc::format!("{PCI}/usb7/7-1.2");
        if show(&path, "authorized") != "0\n" {
            return Err("an unauthorized device must read 0");
        }
        // authorized=1: reads 1 at once, and the supervisor configures the
        // device in place.
        store(&path, "authorized", "1\n").map_err(|_| "authorized=1 refused")?;
        if show(&path, "authorized") != "1\n"
            || usb_authorization::__device_work_for_test(CONTROLLER) != alloc::vec![(1, 0x2, true)]
        {
            return Err("authorized=1 must queue an in-place authorization");
        }
        usb_authorization::__mark_applied_for_test((CONTROLLER, 1, 0x2), true);
        if !usb_authorization::__device_work_for_test(CONTROLLER).is_empty() {
            return Err("an applied decision must leave no work");
        }
        if !usb_authorization::__admit_for_test(7, (CONTROLLER, 1, 0x2)) {
            return Err("the decision must survive re-enumeration");
        }
        if store(&path, "authorized", "x") != Err(FsError::InvalidData) {
            return Err("authorized accepted a non-boolean");
        }
        // Deauthorize, then change our mind before the supervisor acts.
        store(&path, "authorized", "0").map_err(|_| "authorized=0 refused")?;
        if show(&path, "authorized") != "0\n" {
            return Err("authorized=0 must read 0 at once");
        }
        store(&path, "authorized", "1").map_err(|_| "authorized=1 refused")?;
        if !usb_authorization::__device_work_for_test(CONTROLLER).is_empty() {
            return Err("a withdrawn decision must leave no work");
        }
        // Writing the current value does nothing.
        store(&path, "authorized", "y").map_err(|_| "authorized=y refused")?;
        if !usb_authorization::__device_work_for_test(CONTROLLER).is_empty() {
            return Err("an unchanged decision must leave no work");
        }
        // Unplugging root port 1 ends every decision below it.
        usb_authorization::__port_disconnected_for_test(CONTROLLER, 1, 0);
        if usb_authorization::__admit_for_test(7, (CONTROLLER, 1, 0x2)) {
            return Err("a replugged device must meet the bus policy again");
        }
        unpublish_device(&dev);
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/sysfs-ext", smoke_usb_sysfs_ext_authorization);

/// `/sys/module/usbcore/parameters/{autosuspend,authorized_default}`
/// apply to devices and buses that appear afterwards.
fn smoke_usb_sysfs_ext_usbcore_params() -> TestResult {
    use core::sync::atomic::Ordering;
    reset();
    usb_authorization::register_module_params();
    let params = "module/usbcore/parameters";
    let saved_delay = usb_power::AUTOSUSPEND_DELAY_S.load(Ordering::Relaxed);
    let saved_auth = usb_authorization::AUTHORIZED_DEFAULT.load(Ordering::Relaxed);
    let r = (|| {
        if show(params, "autosuspend") != alloc::format!("{saved_delay}\n")
            || show(params, "authorized_default") != alloc::format!("{saved_auth}\n")
        {
            return Err("usbcore parameters do not show the live values");
        }
        store(params, "autosuspend", "2\n").map_err(|_| "autosuspend=2 refused")?;
        if store(params, "autosuspend", "2s") != Err(FsError::InvalidData) {
            return Err("autosuspend accepted a non-integer");
        }
        let dev = device(5, true);
        publish_device_at(PCI, &dev);
        let delay = show(
            &alloc::format!("{PCI}/usb7/7-1.2/power"),
            "autosuspend_delay_ms",
        );
        unpublish_device(&dev);
        if delay != "2000\n" {
            return Err("a new device must take usbcore.autosuspend's delay");
        }
        // A bus that appears after the write takes the new policy; -1
        // means "authorize all" (usb_add_hcd).
        store(params, "authorized_default", "0").map_err(|_| "authorized_default refused")?;
        if usb_authorization::bus_policy(9) != usb_authorization::AUTHORIZE_NONE {
            return Err("a new bus must take authorized_default");
        }
        store(params, "authorized_default", "-1").map_err(|_| "authorized_default refused")?;
        if usb_authorization::bus_policy(10) != usb_authorization::AUTHORIZE_ALL
            || usb_authorization::bus_policy(9) != usb_authorization::AUTHORIZE_NONE
        {
            return Err("authorized_default must only reach buses added later");
        }
        Ok(())
    })();
    usb_power::AUTOSUSPEND_DELAY_S.store(saved_delay, Ordering::Relaxed);
    usb_authorization::AUTHORIZED_DEFAULT.store(saved_auth, Ordering::Relaxed);
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/sysfs-ext", smoke_usb_sysfs_ext_usbcore_params);
