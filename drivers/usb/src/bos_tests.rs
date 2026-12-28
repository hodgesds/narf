// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the BOS descriptor (`drivers/usb/bos`): the capability
//! walk of `usb_get_bos_descriptor`, `usb_device_supports_ltm` /
//! `usb_device_supports_lpm`, and the `ltm_capable` / lane files they
//! feed.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::bos::{self, Bos};
use crate::usb_quirks::flags::NO_LPM;
use crate::usb_sysfs::{self, publish_device_at};
use crate::usbdev::{self, UsbDevSpec};
use crate::xhci::PortSpeed;

const EXT_LPM: [u8; 7] = [7, 0x10, 0x02, 0x02, 0, 0, 0];
/// SuperSpeed capability: LTM, U1 exit 10 us, U2 exit 0x20 us.
const SS_LTM: [u8; 10] = [10, 0x10, 0x03, 0x02, 0x0e, 0, 1, 0x0a, 0x20, 0];
const SS_NO_EXIT: [u8; 10] = [10, 0x10, 0x03, 0x00, 0x0e, 0, 1, 0, 0, 0];

/// A SuperSpeedPlus capability with `ssac + 1` sublink attributes,
/// `len` bytes long.
fn ssp(ssac: u8, len: u8) -> Vec<u8> {
    let mut c = alloc::vec![0u8; usize::from(len)];
    c[..4].copy_from_slice(&[len, 0x10, 0x0a, 0]);
    c[4] = ssac;
    c
}

fn set(caps: &[&[u8]]) -> Vec<u8> {
    let mut raw = alloc::vec![5, 0x0f, 0, 0, caps.len() as u8];
    for c in caps {
        raw.extend_from_slice(c);
    }
    let total = raw.len() as u16;
    raw[2..4].copy_from_slice(&total.to_le_bytes());
    raw
}

fn smoke_bos_parse() -> TestResult {
    let r = (|| {
        let container: [u8; 20] = [
            20, 0x10, 0x04, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let ptm: [u8; 3] = [3, 0x10, 0x0b];
        let raw = set(&[&EXT_LPM, &SS_LTM, &ssp(1, 20), &container, &ptm]);
        let b = bos::parse(raw.clone()).ok_or("a valid set refused")?;
        if b.ext_cap != Some(5)
            || b.ss_cap != Some(12)
            || b.ssp_cap != Some(22)
            || b.ss_id != Some(42)
            || b.ptm_cap != Some(62)
            || b.raw != raw
        {
            return Err("each kept capability is found where it starts");
        }
        if b.ext_attributes() != Some(0x02) || b.ss() != Some((0x02, 0x0a, 0x20)) {
            return Err("capability fields read wrong");
        }
        // A SuperSpeed capability under USB_DT_USB_SS_CAP_SIZE ends the
        // walk there: bNumDeviceCaps and wTotalLength say what was kept.
        let mut short = SS_LTM[..8].to_vec();
        short[0] = 8;
        let raw = set(&[&EXT_LPM, &short, &ptm]);
        let b = bos::parse(raw).ok_or("a short capability refuses the set")?;
        if b.ss_cap.is_some() || b.ptm_cap.is_some() || b.ext_cap != Some(5) {
            return Err("the walk stops at a too-short capability");
        }
        if b.raw[4] != 1 || b.raw[2..4] != [12, 0] || b.raw.len() != 12 {
            return Err("bNumDeviceCaps / wTotalLength must name the walked part");
        }
        // An SSP capability too short for its sublink count is skipped,
        // and so is a capability of the wrong descriptor type.
        let mut not_cap = SS_LTM;
        not_cap[1] = 0x30;
        let b = bos::parse(set(&[&ssp(2, 20), &not_cap, &EXT_LPM])).ok_or("set refused")?;
        if b.ssp_cap.is_some() || b.ss_cap.is_some() || b.ext_cap != Some(35) {
            return Err("unusable capabilities are stepped over");
        }
        // wTotalLength below bLength, or past what was read.
        let mut bad = set(&[&EXT_LPM]);
        bad[2] = 4;
        if bos::parse(bad).is_some() || bos::parse(set(&[&EXT_LPM])[..10].to_vec()).is_some() {
            return Err("an inconsistent header must be refused");
        }
        Ok(())
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/bos", smoke_bos_parse);

fn smoke_bos_ltm_and_lpm() -> TestResult {
    let with = |caps: &[&[u8]]| bos::parse(set(caps)).unwrap_or_default();
    let ltm = with(&[&SS_LTM]);
    let r = (|| {
        if !bos::supports_ltm(PortSpeed::Super, Some(&ltm))
            || !bos::supports_ltm(PortSpeed::SuperPlus, Some(&ltm))
            || bos::supports_ltm(PortSpeed::High, Some(&ltm))
            || bos::supports_ltm(PortSpeed::Super, Some(&with(&[&SS_NO_EXIT])))
            || bos::supports_ltm(PortSpeed::Super, None)
        {
            return Err("usb_device_supports_ltm: SuperSpeed and the LTM bit");
        }
        let lpm2 = with(&[&EXT_LPM]);
        if !bos::supports_lpm(PortSpeed::High, 0, Some(&lpm2), false)
            || bos::supports_lpm(PortSpeed::High, NO_LPM, Some(&lpm2), true)
            || bos::supports_lpm(PortSpeed::High, 0, None, true)
            || bos::supports_lpm(PortSpeed::High, 0, Some(&ltm), true)
        {
            return Err("USB 2 LPM comes from the extension's LPM bit");
        }
        if !bos::supports_lpm(PortSpeed::Super, 0, Some(&ltm), true)
            || bos::supports_lpm(PortSpeed::Super, 0, Some(&ltm), false)
            || bos::supports_lpm(PortSpeed::Super, 0, Some(&with(&[&SS_NO_EXIT])), true)
            || bos::supports_lpm(PortSpeed::Super, 0, Some(&lpm2), true)
        {
            return Err("USB 3 LPM needs exit latencies and an LPM-capable parent");
        }
        Ok(())
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/bos", smoke_bos_ltm_and_lpm);

/// `ltm_capable` and the lane files of a SuperSpeedPlus device.
fn smoke_bos_device_files() -> TestResult {
    const PCI: &str = "devices/pci0000:c6/0000:c6:00.4";
    narf_filesystem::sysfs::__reset_for_test();
    usbdev::__reset_for_test();
    usb_sysfs::__reset_for_test();
    crate::usb_sysfs_ext::__reset_for_test();
    crate::usb_power::__reset_for_test();
    let device = |slot: u8, speed: PortSpeed, bos: Option<Bos>, lanes: u8| {
        let mut d = [0u8; 18];
        d[0] = 18;
        d[1] = 1;
        d[2..4].copy_from_slice(&0x0320u16.to_le_bytes());
        d[17] = 1;
        let mut dev = usbdev::__spec_for_test(UsbDevSpec {
            controller: 6,
            slot,
            busnum: 8,
            devnum: slot,
            root_port: slot,
            route: 0,
            devpath: alloc::format!("{slot}"),
            speed,
            descriptor: d,
            configs: alloc::vec![alloc::vec![9, 2, 9, 0, 0, 1, 0, 0x80, 50]],
            config: 1,
        });
        dev.bos = bos;
        dev.set_link(usbdev::Link {
            speed,
            lanes: (lanes, lanes),
        });
        let dev = Arc::new(dev);
        publish_device_at(PCI, &dev);
        dev
    };
    let fast = device(1, PortSpeed::SuperPlus, bos::parse(set(&[&SS_LTM])), 2);
    let plain = device(2, PortSpeed::Super, None, 1);
    let show = |dev: &str, attr: &str| {
        let mut k = narf_filesystem::sysfs::sysfs_root();
        for part in alloc::format!("{PCI}/usb8/{dev}").split('/') {
            match k.get_child(part) {
                Some(c) => k = c,
                None => return String::from("<none>"),
            }
        }
        k.attr_show(attr).unwrap_or_else(|| String::from("<none>"))
    };
    let r = (|| {
        if show("8-1", "ltm_capable") != "yes\n"
            || show("8-1", "rx_lanes") != "2\n"
            || show("8-1", "tx_lanes") != "2\n"
        {
            return Err("an LTM-capable x2 device must say so");
        }
        if show("8-2", "ltm_capable") != "no\n" || show("8-2", "rx_lanes") != "1\n" {
            return Err("without a BOS, LTM is \"no\"");
        }
        Ok(())
    })();
    usb_sysfs::unpublish_device(&fast);
    usb_sysfs::unpublish_device(&plain);
    usb_sysfs::__reset_for_test();
    usbdev::__reset_for_test();
    crate::usb_power::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/bos", smoke_bos_device_files);
