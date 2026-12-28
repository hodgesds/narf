// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which devices get USB 2 link power management, and what their port is told.
//! No hardware is used.
use super::*;
use crate::bos::{self, supports_lpm};
use crate::usb_quirks::flags::NO_LPM;
use crate::usb_sysfs::{self, publish_device_at};
use crate::usbdev::UsbDevSpec;
use narf_kernel_test::{kernel_test_in, TestResult};

const LPM: u32 = 1 << 1;
/// BESL with baseline 3 and deep 9.
const BESL_BOTH: u32 =
    LPM | BESL_SUPPORT | BESL_BASELINE_VALID | BESL_DEEP_VALID | 3 << 8 | 9 << 12;

fn smoke_usb2_lpm_settings() -> TestResult {
    let settings = |attributes, port, u2_exit_us| {
        Usb2Lpm::new(true, attributes, port).map(|lpm| lpm.settings(attributes, u2_exit_us))
    };
    let extended = |besl, exit_us, porthlpmc| {
        Some(Settings {
            besl,
            extended: Some((exit_us, porthlpmc)),
        })
    };
    let plain = |besl| {
        Some(Settings {
            besl,
            extended: None,
        })
    };
    // 512 us are two steps of the port's timer.
    if settings(BESL_BOTH, L1Port::Besl, 0) != extended(3, 300, 9 << 10 | 2 << 2 | 1)
        || settings(LPM, L1Port::Besl, 0) != extended(4, 400, 2 << 2)
    {
        return TestResult::Fail("wrong values for a port with BESL");
    }
    // The first BESL that is long enough for the controller, plus the device's.
    if settings(BESL_BOTH, L1Port::Hird, 512) != plain(6 + 3)
        || settings(LPM | BESL_SUPPORT, L1Port::Hird, 20_000) != plain(15)
        || settings(LPM, L1Port::Hird, 50) != plain(0)
        || settings(LPM, L1Port::Hird, 126) != plain(2)
        || settings(LPM, L1Port::Hird, 0xFFFF) != plain(15)
    {
        return TestResult::Fail("wrong value for a port with HIRD");
    }
    if settings(BESL_BOTH, L1Port::None, 0).is_some() {
        return TestResult::Fail("L1 on a port that cannot do it");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/usb2-lpm", smoke_usb2_lpm_settings);

/// `USB_QUIRK_NO_LPM` keeps L1 off. Without it a device that knows BESL gets
/// L1, and any other only when somebody asks.
fn smoke_usb2_lpm_honours_the_quirk() -> TestResult {
    let set = |attributes: u32| {
        let [a, b, c, d] = attributes.to_le_bytes();
        bos::parse(alloc::vec![5, 0x0f, 12, 0, 1, 7, 0x10, 0x02, a, b, c, d])
    };
    let of = |attributes, quirks| {
        let bos = set(attributes);
        let capable = supports_lpm(PortSpeed::High, quirks, bos.as_ref(), true);
        Usb2Lpm::new(capable, attributes, L1Port::Besl)
    };
    if of(BESL_BOTH, NO_LPM).is_some() {
        return TestResult::Fail("L1 for a device that has trouble with it");
    }
    let allowed = |attributes| of(attributes, 0).map(|lpm| lpm.state.lock().allowed);
    if allowed(BESL_BOTH) != Some(true) || allowed(LPM) != Some(false) {
        return TestResult::Fail("wrong policy at the start");
    }
    if allowed(0).is_some() {
        return TestResult::Fail("L1 for a device that does not offer it");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/usb2-lpm", smoke_usb2_lpm_honours_the_quirk);

fn smoke_usb2_lpm_files() -> TestResult {
    const PCI: &str = "devices/pci0000:c7/0000:c7:00.3";
    // No controller has this number.
    const CONTROLLER: u8 = 6;
    let mut descriptor = [0u8; 18];
    descriptor[..8].copy_from_slice(&[18, 1, 0x01, 0x02, 0, 0, 0, 64]);
    let mut dev = usbdev::__spec_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot: 1,
        busnum: 7,
        devnum: 2,
        root_port: 1,
        route: 0,
        devpath: String::from("1"),
        speed: PortSpeed::High,
        descriptor,
        configs: alloc::vec![alloc::vec![9, 2, 9, 0, 0, 1, 0, 0x80, 50]],
        config: 1,
    });
    dev.usb2_lpm = Usb2Lpm::new(true, BESL_BOTH, L1Port::Besl);
    let dev = Arc::new(dev);
    publish_device_at(PCI, &dev);
    let r = (|| {
        let mut power = narf_filesystem::sysfs::sysfs_root();
        for part in format!("{PCI}/usb7/7-1/power").split('/') {
            power = power.get_child(part).ok_or("no power directory")?;
        }
        let shows = |attr, text: &str| power.attr_show(attr).as_deref() == Some(text);
        if !shows("usb2_hardware_lpm", "enabled\n")
            || !shows("usb2_lpm_l1_timeout", "512\n")
            || !shows("usb2_lpm_besl", "4\n")
        {
            return Err("the files do not show how it starts");
        }
        let store = |attr, text: &[u8]| power.attr_store(attr, text) == Some(Ok(()));
        if store("usb2_lpm_besl", b"16") || store("usb2_lpm_l1_timeout", b"65536") {
            return Err("a value that is too large was taken");
        }
        if !store("usb2_lpm_besl", b"0xa\n") || !shows("usb2_lpm_besl", "10\n") {
            return Err("a new BESL was not taken");
        }
        if has_pending(CONTROLLER)
            || !store("usb2_hardware_lpm", b"0\n")
            || !shows("usb2_hardware_lpm", "disabled\n")
            || !has_pending(CONTROLLER)
        {
            return Err("the supervisor is not asked to turn it off");
        }
        Ok(())
    })();
    WRITTEN.lock().retain(|key| key.0 != CONTROLLER);
    usb_sysfs::unpublish_device(&dev);
    usb_sysfs::__reset_for_test();
    crate::usb_power::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/usb2-lpm", smoke_usb2_lpm_files);
