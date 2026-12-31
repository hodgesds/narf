// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for usbcore's quirks (`drivers/usb/quirks`): the
//! `usbcore.quirks` parameter, detection from the static, AMD and
//! interface tables, the bInterval fix, and the `quirks` / `power/`
//! files a quirked device shows.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::usb_quirks::{self, flags::*};
use crate::usb_sysfs::{self, publish_device_at};
use crate::usbdev::{self, UsbDevSpec};
use crate::xhci::{EndpointConfig, EndpointKind, PortSpeed};

fn verdict(r: Result<(), &'static str>) -> TestResult {
    usb_quirks::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn descriptor(vid: u16, pid: u16) -> [u8; 18] {
    let mut d = [0u8; 18];
    d[0] = 18;
    d[1] = 1;
    d[8..10].copy_from_slice(&vid.to_le_bytes());
    d[10..12].copy_from_slice(&pid.to_le_bytes());
    d
}

/// `quirks_param_set` / `param_get_string`.
fn smoke_usb_quirks_param() -> TestResult {
    usb_quirks::__reset_for_test();
    let r = (|| {
        usb_quirks::quirks_param_set(b"0bda:8153:k,+0x1234:5678:abz\n")
            .map_err(|_| "a valid list refused")?;
        if usb_quirks::parse_quirks_param(b"0bda:8153:k,+0x1234:5678:abz\n")
            != [
                (0x0bda, 0x8153, NO_LPM),
                (0x1234, 0x5678, STRING_FETCH_255 | RESET_RESUME),
            ]
        {
            return Err("entries are VID:PID:letters, hex ids, unknown letters ignored");
        }
        // The text is kept as written, newline included.
        if usb_quirks::quirks_param_get() != "0bda:8153:k,+0x1234:5678:abz\n\n" {
            return Err("param_get_string prints the stored text and a newline");
        }
        if usb_quirks::dynamic_quirks(0x1234, 0x5678) != STRING_FETCH_255 | RESET_RESUME {
            return Err("the stored list must be the parsed one");
        }
        // The first malformed entry ends the list.
        for (text, want) in [
            (&b"0bda:8153:k,zz:1:a,1:2:b"[..], 1usize),
            (b"0bda:8153:k,1:2", 1),
            (b"0bda:8153:k,1:2:", 1),
            (b"10000:1:a", 0),
            (b"1:2:a,", 1),
            (b"a:b:cdefghijklmnopqr", 1),
        ] {
            if usb_quirks::parse_quirks_param(text).len() != want {
                return Err("parsing must stop at the first bad entry");
            }
        }
        let every = usb_quirks::parse_quirks_param(b"a:b:abcdefghijklmnopqr");
        if every[0].2 != 0xd_7fff {
            return Err("letters a-r are bits 0-14, 16, 18 and 19");
        }
        // param_set_copystring: 127 bytes fit, 128 do not.
        let long = [b'0'; 128];
        if usb_quirks::quirks_param_set(&long) != Err(FsError::NoSpace) {
            return Err("128 bytes must be ENOSPC");
        }
        usb_quirks::quirks_param_set(&long[..127]).map_err(|_| "127 bytes must fit")?;
        usb_quirks::quirks_param_set(b"").map_err(|_| "empty refused")?;
        if usb_quirks::quirks_param_get() != "\n" || usb_quirks::dynamic_quirks(0x0bda, 0x8153) != 0
        {
            return Err("an empty value clears the list");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_param);

/// `usb_detect_quirks` and `usb_detect_interface_quirks`.
fn smoke_usb_quirks_detect() -> TestResult {
    usb_quirks::__reset_for_test();
    let r = (|| {
        // Logitech HD Webcam C270: RESET_RESUME | NO_LPM.
        let c270 = descriptor(0x046d, 0x0825);
        if usb_quirks::detect(&c270, false) != RESET_RESUME | NO_LPM {
            return Err("the static table entry must match");
        }
        if usb_quirks::detect(&descriptor(0x1050, 0x0407), false) != 0 {
            return Err("an unlisted device has no quirks");
        }
        // The dynamic entry toggles the static flags.
        usb_quirks::quirks_param_set(b"046d:0825:bn").map_err(|_| "param refused")?;
        if usb_quirks::detect(&c270, false) != NO_LPM | DELAY_CTRL_MSG {
            return Err("usbcore.quirks must XOR the static flags");
        }
        // Pixart mouse: only on an AMD Yangtze/Taishan root port.
        let pixart = descriptor(0x093a, 0x2510);
        if usb_quirks::detect(&pixart, false) != 0
            || usb_quirks::detect(&pixart, true) != RESET_RESUME
        {
            return Err("the AMD resume list applies only with amd_resume_bug");
        }
        usb_quirks::__set_amd_resume_bug_for_test(Some(true));
        if !usb_quirks::amd_resume_quirk(true, PortSpeed::Full)
            || usb_quirks::amd_resume_quirk(false, PortSpeed::Full)
            || usb_quirks::amd_resume_quirk(true, PortSpeed::Super)
        {
            return Err("the AMD quirk is for level-1 devices of the USB 2 HCD");
        }
        // Logitech UVC: vendor plus an interface of class 0e/01/00.
        let mut cfg = alloc::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
        cfg.extend_from_slice(&[9, 4, 0, 0, 0, 0x03, 0, 0, 0]);
        cfg.extend_from_slice(&[9, 4, 1, 0, 0, 0x0e, 1, 0, 0]);
        let n = cfg.len() as u16;
        cfg[2..4].copy_from_slice(&n.to_le_bytes());
        let configs: Vec<Vec<u8>> = alloc::vec![cfg.clone()];
        if usb_quirks::interface_quirks(0x046d, &configs, false) != RESET_RESUME
            || usb_quirks::interface_quirks(0x046e, &configs, false) != 0
        {
            return Err("interface quirks match vendor and class triple");
        }
        // HONOR_BNUMINTERFACES: declaring one interface hides the second.
        cfg[4] = 1;
        if usbdev::parse_interfaces(&cfg, false).len() != 2
            || usbdev::parse_interfaces(&cfg, true).len() != 1
            || usb_quirks::interface_quirks(0x046d, &[cfg.clone()], true) != 0
        {
            return Err("HONOR_BNUMINTERFACES ignores interfaces past bNumInterfaces");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_detect);

/// `usb_parse_endpoint`'s LINEAR_*_INTR_BINTERVAL fixes.
fn smoke_usb_quirks_interval() -> TestResult {
    let r = (|| {
        // 8 ms as bInterval 8: fls(8) + 3 = 7 (2^6 microframes).
        if usb_quirks::interrupt_interval(LINEAR_FRAME_INTR_BINTERVAL, PortSpeed::High, 8) != 7 {
            return Err("LINEAR_FRAME: fls(bInterval) + 3");
        }
        // 8 microframes as bInterval 8: fls(8) = 4 (2^3 microframes).
        if usb_quirks::interrupt_interval(LINEAR_UFRAME_INTR_BINTERVAL, PortSpeed::Super, 8) != 4 {
            return Err("LINEAR_UFRAME: fls(bInterval)");
        }
        if usb_quirks::interrupt_interval(LINEAR_FRAME_INTR_BINTERVAL, PortSpeed::High, 255) != 11
            || usb_quirks::interrupt_interval(LINEAR_UFRAME_INTR_BINTERVAL, PortSpeed::High, 0) != 1
        {
            return Err("the exponent is clamped to 1..=16");
        }
        if usb_quirks::interrupt_interval(LINEAR_FRAME_INTR_BINTERVAL, PortSpeed::Full, 8) != 8
            || usb_quirks::interrupt_interval(0, PortSpeed::High, 8) != 8
        {
            return Err("full speed and unquirked devices keep bInterval");
        }
        let mut int = EndpointConfig {
            ep_addr: 0x81,
            max_packet: 8,
            kind: EndpointKind::InterruptIn,
            interval: 10,

            companion: None,
        };
        let mut bulk = EndpointConfig {
            kind: EndpointKind::BulkIn,
            ..int
        };
        usb_quirks::fix_endpoint(LINEAR_FRAME_INTR_BINTERVAL, PortSpeed::High, &mut int);
        usb_quirks::fix_endpoint(LINEAR_FRAME_INTR_BINTERVAL, PortSpeed::High, &mut bulk);
        if int.interval != 7 || bulk.interval != 10 {
            return Err("only interrupt endpoints are fixed");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_interval);

/// AMD's Yangtze has the SMBus of its forerunners at a revision of its own.
fn smoke_usb_quirks_yangtze_revision() -> TestResult {
    // Hudson-2, Bolton, and what comes after Yangtze.
    if [0x14, 0x18, 0x38, 0x3b]
        .into_iter()
        .any(usb_quirks::is_yangtze)
    {
        return TestResult::Fail("another chipset counts as Yangtze");
    }
    if ![0x39, 0x3a].into_iter().all(usb_quirks::is_yangtze) {
        return TestResult::Fail("Yangtze is not recognised");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_yangtze_revision);

/// The port of a DISCONNECT_SUSPEND device goes off in a sleep, unless it is a
/// SuperSpeed one.
fn smoke_usb_quirks_disconnect_suspend() -> TestResult {
    usbdev::__reset_for_test();
    crate::usb_power::__reset_for_test();
    usb_quirks::__reset_for_test();
    for (slot, speed, quirks) in [
        (3, PortSpeed::High, usb_quirks::flags::DISCONNECT_SUSPEND),
        (4, PortSpeed::Super, usb_quirks::flags::DISCONNECT_SUSPEND),
        (5, PortSpeed::High, 0),
    ] {
        let dev = usbdev::__spec_for_test(UsbDevSpec {
            controller: 6,
            slot,
            busnum: 7,
            devnum: slot,
            root_port: slot,
            route: 0,
            devpath: alloc::format!("{slot}"),
            speed,
            descriptor: descriptor(0x12d1, 0x15bb),
            configs: alloc::vec![alloc::vec![9, 2, 9, 0, 0, 1, 0, 0x80, 50]],
            config: 1,
        });
        usb_quirks::set((dev.controller, dev.slot, dev.generation), quirks);
        crate::usb_power::track(&dev);
    }
    let cut: Vec<u8> = crate::usb_power::devices_to_cut_off(6)
        .iter()
        .map(|device| device.slot)
        .collect();
    usb_quirks::__reset_for_test();
    crate::usb_power::__reset_for_test();
    if cut != [3] {
        return TestResult::Fail("the wrong ports go off in a sleep");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_disconnect_suspend);

/// A quirked device's `quirks`, `avoid_reset_quirk` and `power/` files.
fn smoke_usb_quirks_device_files() -> TestResult {
    const PCI: &str = "devices/pci0000:c6/0000:c6:00.4";
    narf_filesystem::sysfs::__reset_for_test();
    usbdev::__reset_for_test();
    usb_sysfs::__reset_for_test();
    crate::usb_sysfs_ext::__reset_for_test();
    crate::usb_power::__reset_for_test();
    usb_quirks::__reset_for_test();
    let mut d = descriptor(0x046d, 0x0825);
    d[2..4].copy_from_slice(&0x0200u16.to_le_bytes());
    d[17] = 1;
    let mut dev = usbdev::__spec_for_test(UsbDevSpec {
        controller: 6,
        slot: 3,
        busnum: 7,
        devnum: 3,
        root_port: 1,
        route: 0x2,
        devpath: String::from("1.2"),
        speed: PortSpeed::High,
        descriptor: d,
        configs: alloc::vec![alloc::vec![9, 2, 9, 0, 0, 1, 0, 0x80, 50]],
        config: 1,
    });
    dev.parent_slot = Some(9);
    let dev = Arc::new(dev);
    let key = (dev.controller, dev.slot, dev.generation);
    usb_quirks::set(key, usb_quirks::detect(&d, false) | RESET);
    publish_device_at(PCI, &dev);
    let path = "devices/pci0000:c6/0000:c6:00.4/usb7/7-1.2";
    let lookup = |p: &str| {
        let mut k = narf_filesystem::sysfs::sysfs_root();
        for part in p.split('/') {
            k = k.get_child(part)?;
        }
        Some(k)
    };
    let show = |p: &str, a: &str| lookup(p).and_then(|k| k.attr_show(a)).unwrap_or_default();
    let r = (|| {
        if show(path, "quirks") != "0x412\n" || show(path, "avoid_reset_quirk") != "1\n" {
            return Err("quirks shows the whole udev->quirks mask");
        }
        if show(&alloc::format!("{path}/power"), "persist") != "0\n" {
            return Err("a RESET device starts with persist off");
        }
        let delays = crate::usb_power::idle_delays(6);
        if crate::usb_power::delay_for(&delays, 9, 2).is_none() {
            return Err("a RESET_RESUME device without a driver may suspend");
        }
        lookup(path)
            .and_then(|k| k.attr_store("avoid_reset_quirk", b"0"))
            .ok_or("no avoid_reset_quirk")?
            .map_err(|_| "avoid_reset_quirk=0 refused")?;
        if show(path, "quirks") != "0x402\n" {
            return Err("avoid_reset_quirk clears only USB_QUIRK_RESET");
        }
        Ok(())
    })();
    usb_sysfs::__reset_for_test();
    usbdev::__reset_for_test();
    crate::usb_power::__reset_for_test();
    verdict(r)
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_device_files);

/// The endpoints of `usb_endpoint_ignore` are left out of what drivers see. The
/// raw descriptors keep them, and so does any other device.
fn smoke_usb_quirks_endpoint_ignore() -> TestResult {
    #[rustfmt::skip]
    let raw: Vec<u8> = alloc::vec![
        9, 2, 57, 0, 2, 1, 0, 0x80, 50,
        // Interface 0 has an endpoint with the same address.
        9, 4, 0, 0, 1, 1, 2, 0, 0,
        7, 5, 0x85, 1, 0x40, 0, 1,
        9, 4, 1, 0, 2, 1, 2, 0, 0,
        7, 5, 0x85, 1, 0x40, 0, 1,
        // Belongs to the endpoint before it.
        9, 0x25, 1, 0, 0, 0, 0, 0, 0,
        7, 5, 0x02, 2, 0x40, 0, 0,
    ];
    let device = |pid| {
        usbdev::__spec_for_test(UsbDevSpec {
            controller: 6,
            slot: 3,
            busnum: 7,
            devnum: 3,
            root_port: 1,
            route: 0,
            devpath: String::from("1"),
            speed: PortSpeed::High,
            descriptor: descriptor(0x0926, pid),
            configs: alloc::vec![raw.clone()],
            config: 1,
        })
    };
    let quirked = device(0x0202);
    let Some(config) = quirked.active_config() else {
        return TestResult::Fail("no active configuration");
    };
    let addresses = |config: &[u8], iface| -> Vec<u8> {
        let endpoints = crate::usb_intf::alt_endpoints(config, iface, 0);
        endpoints.iter().map(|ep| ep[2]).collect()
    };
    if addresses(config, 0) != [0x85] || addresses(config, 1) != [0x02] {
        return TestResult::Fail("the wrong endpoints are ignored");
    }
    let count = crate::usb_intf::alt_descriptor(config, 1, 0).map(|d| d[4]);
    if count != Some(1) || config.len() != raw.len() - 16 || usize::from(config[2]) != config.len()
    {
        return TestResult::Fail("the configuration does not match what is left of it");
    }
    if quirked.configs[0] != raw {
        return TestResult::Fail("the raw descriptors changed");
    }
    if device(0x0203).active_config() != Some(raw.as_slice()) {
        return TestResult::Fail("another device lost an endpoint");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_endpoint_ignore);

/// `autosuspend_check`.
fn smoke_usb_quirks_autosuspend_check() -> TestResult {
    use crate::usb_power::{autosuspend_check, DriverPm};
    let driver = |needs_remote_wakeup, reset_resume| DriverPm {
        idle: true,
        needs_remote_wakeup,
        reset_resume,
    };
    let (disk, card, plain) = (
        driver(false, true),
        driver(true, true),
        driver(false, false),
    );
    // The drivers, USB_QUIRK_RESET_RESUME, `device_can_wakeup`, and the answer.
    let cases: [(&[DriverPm], bool, bool, Option<bool>); 11] = [
        (&[], false, false, Some(false)),
        (&[], true, false, Some(false)),
        (&[plain], false, false, Some(false)),
        (&[disk, DriverPm::ACTIVE], false, true, None),
        // A wakeup that the device cannot give.
        (&[disk, card], false, true, Some(true)),
        (&[disk, card], false, false, None),
        // A reset at the resume: every driver has to go on, and no wakeup.
        (&[disk], true, false, Some(false)),
        (&[disk, disk], true, true, Some(false)),
        (&[disk, plain], true, true, None),
        (&[card], true, true, None),
        (&[DriverPm::ACTIVE], true, true, None),
    ];
    for (drivers, resets, can_wake, want) in cases {
        if autosuspend_check(drivers, resets, can_wake) != want {
            return TestResult::Fail("wrong autosuspend_check");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_autosuspend_check);

/// The drivers of a hub's device decide whether the idle pass may suspend it.
fn smoke_usb_quirks_drivers_keep_awake() -> TestResult {
    use crate::usbdev::Owner;
    usbdev::__reset_for_test();
    crate::usb_power::__reset_for_test();
    usb_quirks::__reset_for_test();
    let mut dev = usbdev::__spec_for_test(UsbDevSpec {
        controller: 6,
        slot: 3,
        busnum: 7,
        devnum: 3,
        root_port: 1,
        route: 0x2,
        devpath: String::from("1.2"),
        speed: PortSpeed::High,
        descriptor: descriptor(0x0204, 0x6025),
        configs: alloc::vec![alloc::vec![9, 2, 9, 0, 0, 1, 0, 0x80, 50]],
        config: 1,
    });
    dev.parent_slot = Some(9);
    let dev = usbdev::__insert_dev_for_test(dev);
    let key = (dev.controller, dev.slot, dev.generation);
    let suspends = |driver: &'static str, quirks| {
        usb_quirks::set(key, quirks);
        crate::usb_power::track(&dev);
        let owner = Owner::Driver(driver);
        let _ = dev.claim(0, owner.clone());
        let delays = crate::usb_power::idle_delays(6);
        dev.release(0, &owner);
        crate::usb_power::delay_for(&delays, 9, 2).is_some()
    };
    let cases = [
        ("usb-storage", 0, true),
        ("usb-storage", RESET_RESUME, true),
        ("uvcvideo", RESET_RESUME, true),
        // The device has no remote wakeup.
        ("cdc_ether", 0, false),
        // These do not resume their port, so it stays on.
        ("usbkbd", 0, false),
        ("narf_module", 0, false),
        ("snd-usb-audio", RESET_RESUME, true),
        // A hub needs the wakeup too.
        ("hub", 0, false),
    ];
    let wrong = cases
        .iter()
        .any(|&(driver, quirks, want)| suspends(driver, quirks) != want);
    let resets = (
        crate::usb_power::resets_on_resume(6, 9, 2),
        crate::usb_power::slot_on(6, 9, 2),
    );
    usbdev::__reset_for_test();
    crate::usb_power::__reset_for_test();
    usb_quirks::__reset_for_test();
    if wrong {
        return TestResult::Fail("the idle pass does not follow the drivers");
    }
    if resets != (None, Some(3)) {
        return TestResult::Fail("a device without the quirk gets a reset at its resume");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/quirks", smoke_usb_quirks_drivers_keep_awake);
