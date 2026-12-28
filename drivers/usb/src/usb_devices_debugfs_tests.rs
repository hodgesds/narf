// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `usb/devices` against Linux 7.4-rc6 `drivers/usb/core/devices.c`, with
//! fake device records (never registered) and synthetic root hubs.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{DirOps, FileOps, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{device_record, record, root_hub_record, Record};
use crate::usb_quirks::flags::LINEAR_FRAME_INTR_BINTERVAL;
use crate::usb_sysfs::{KERNEL_RELEASE, ROOT_HUB_BCD_DEVICE};
use crate::usbdev::{Owner, RootHub, UsbDevSpec};
use crate::xhci::PortSpeed;

/// A configuration: its descriptor (with wTotalLength filled in) and body.
fn config(num_ifs: u8, value: u8, attributes: u8, max_power: u8, body: &[&[u8]]) -> Vec<u8> {
    let mut c = alloc::vec![9, 0x02, 0, 0, num_ifs, value, 0, attributes, max_power];
    for d in body {
        c.extend_from_slice(d);
    }
    let total = (c.len() as u16).to_le_bytes();
    c[2] = total[0];
    c[3] = total[1];
    c
}

fn spec(speed: PortSpeed, descriptor: [u8; 18], configs: Vec<Vec<u8>>) -> UsbDevSpec {
    UsbDevSpec {
        controller: 0xee,
        slot: 0xfe,
        busnum: 3,
        devnum: 5,
        root_port: 2,
        route: 0x2,
        devpath: String::from("2.2"),
        speed,
        descriptor,
        configs,
        config: 1,
    }
}

/// A high-speed composite camera: an IAD, an interrupt endpoint whose
/// bInterval 0 is fixed up, a second interface with two altsettings
/// (a high-bandwidth isochronous endpoint, a duplicate that is dropped,
/// a bulk OUT endpoint), claims by a driver and by usbfs, and a second,
/// inactive configuration.
fn check_record() -> Result<(), &'static str> {
    let descriptor = [
        0x12, 0x01, 0x00, 0x02, 0xef, 0x02, 0x01, 0x40, 0x34, 0x12, 0x78, 0x56, 0x02, 0x01, 1, 2,
        3, 2,
    ];
    let first = config(
        2,
        1,
        0x80,
        50,
        &[
            &[8, 0x0b, 0, 2, 0x0e, 0x03, 0x00, 0],
            &[9, 0x04, 0, 0, 1, 0x0e, 0x01, 0x00, 0],
            &[5, 0x24, 0x01, 0, 0],
            &[7, 0x05, 0x83, 0x03, 16, 0, 0],
            &[9, 0x04, 1, 0, 0, 0x0e, 0x02, 0x00, 0],
            &[9, 0x04, 1, 1, 3, 0x0e, 0x02, 0x00, 0],
            &[7, 0x05, 0x81, 0x05, 0x00, 0x14, 1],
            &[7, 0x05, 0x81, 0x02, 0x00, 0x02, 0],
            &[7, 0x05, 0x02, 0x02, 0x00, 0x02, 1],
        ],
    );
    let second = config(
        1,
        2,
        0xc0,
        0,
        &[
            &[9, 0x04, 0, 0, 1, 0xff, 0, 0, 0],
            &[7, 0x05, 0x81, 0x02, 0x00, 0x02, 0],
        ],
    );
    let mut dev = crate::usbdev::__spec_for_test(spec(
        PortSpeed::High,
        descriptor,
        alloc::vec![first, second],
    ));
    dev.manufacturer = Some(String::from("NARF"));
    dev.product = Some(String::from("Test Camera"));
    dev.claim(0, Owner::Driver("uvcvideo"))
        .map_err(|_| "claim 0")?;
    dev.claim(1, Owner::File(7)).map_err(|_| "claim 1")?;
    dev.set_alt_setting(1, 1);
    let want = "\nT:  Bus=03 Lev=02 Prnt=03 Port=01 Cnt=01 Dev#=  5 Spd=480  MxCh= 0\n\
        D:  Ver= 2.00 Cls=ef(misc ) Sub=02 Prot=01 MxPS=64 #Cfgs=  2\n\
        P:  Vendor=1234 ProdID=5678 Rev= 1.02\n\
        S:  Manufacturer=NARF\n\
        S:  Product=Test Camera\n\
        C:* #Ifs= 2 Cfg#= 1 Atr=80 MxPwr=100mA\n\
        A:  FirstIf#= 0 IfCount= 2 Cls=0e(video) Sub=03 Prot=00\n\
        I:* If#= 0 Alt= 0 #EPs= 1 Cls=0e(video) Sub=01 Prot=00 Driver=uvcvideo\n\
        E:  Ad=83(I) Atr=03(Int.) MxPS=  16 Ivl=8ms\n\
        I:  If#= 1 Alt= 0 #EPs= 0 Cls=0e(video) Sub=02 Prot=00 Driver=usbfs\n\
        I:* If#= 1 Alt= 1 #EPs= 2 Cls=0e(video) Sub=02 Prot=00 Driver=usbfs\n\
        E:  Ad=81(I) Atr=05(Isoc) MxPS=3072 Ivl=125us\n\
        E:  Ad=02(O) Atr=02(Bulk) MxPS= 512 Ivl=125us\n\
        C:  #Ifs= 1 Cfg#= 2 Atr=c0 MxPwr=  0mA\n\
        I:  If#= 0 Alt= 0 #EPs= 1 Cls=ff(vend.) Sub=00 Prot=00 Driver=\n\
        E:  Ad=81(I) Atr=02(Bulk) MxPS= 512 Ivl=0ms\n";
    if device_record(&dev, 2, 3, 1, 1, 0) != want {
        return Err("composite device record");
    }
    Ok(())
}

fn smoke_usb_debugfs_devices_record() -> TestResult {
    match check_record() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usb/debugfs_devices",
    smoke_usb_debugfs_devices_record
);

/// usb_parse_endpoint's fix-ups: a low-speed bulk endpoint becomes
/// interrupt, a low-speed interrupt bInterval 0 becomes 10, and a
/// LINEAR_FRAME_INTR_BINTERVAL device's millisecond bInterval becomes an
/// exponent.
fn check_fixups() -> Result<(), &'static str> {
    let descriptor = [
        0x12, 0x01, 0x10, 0x01, 0x00, 0x00, 0x00, 0x08, 0x6d, 0x04, 0x2b, 0xc0, 0x00, 0x01, 0, 0,
        0, 1,
    ];
    let cfg = config(
        1,
        1,
        0xa0,
        50,
        &[
            &[9, 0x04, 0, 0, 2, 0x03, 0x01, 0x01, 0],
            &[9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x3f, 0],
            &[7, 0x05, 0x81, 0x02, 64, 0, 0],
            &[7, 0x05, 0x82, 0x03, 8, 0, 0],
        ],
    );
    let dev = crate::usbdev::__spec_for_test(spec(PortSpeed::Low, descriptor, alloc::vec![cfg]));
    let want = "\nT:  Bus=03 Lev=01 Prnt=01 Port=01 Cnt=02 Dev#=  5 Spd=1.5  MxCh= 0\n\
        D:  Ver= 1.10 Cls=00(>ifc ) Sub=00 Prot=00 MxPS= 8 #Cfgs=  1\n\
        P:  Vendor=046d ProdID=c02b Rev= 1.00\n\
        C:* #Ifs= 1 Cfg#= 1 Atr=a0 MxPwr=100mA\n\
        I:* If#= 0 Alt= 0 #EPs= 2 Cls=03(HID  ) Sub=01 Prot=01 Driver=(none)\n\
        E:  Ad=81(I) Atr=03(Int.) MxPS=   8 Ivl=1ms\n\
        E:  Ad=82(I) Atr=03(Int.) MxPS=   8 Ivl=10ms\n";
    if device_record(&dev, 1, 1, 1, 2, 0) != want {
        return Err("low-speed fix-ups");
    }
    // High speed, bInterval 8: 2^7 microframes as given, 2^6 once the
    // LINEAR_FRAME quirk reads it as milliseconds.
    let cfg = config(
        1,
        1,
        0x80,
        0,
        &[
            &[9, 0x04, 0, 0, 1, 0x03, 0x00, 0x00, 0],
            &[7, 0x05, 0x81, 0x03, 8, 0, 8],
        ],
    );
    let mut descriptor = descriptor;
    descriptor[2] = 0x00;
    descriptor[3] = 0x02;
    let interface = |_: u8| (0, "usbhid");
    for (quirks, ivl) in [(0, "Ivl=16ms"), (LINEAR_FRAME_INTR_BINTERVAL, "Ivl=8ms")] {
        let text = record(&Record {
            busnum: 1,
            level: 1,
            parent: 1,
            port: 0,
            count: 1,
            devnum: 2,
            speed: PortSpeed::High,
            maxchild: 0,
            descriptor: &descriptor,
            configs: alloc::vec![cfg.as_slice()],
            manufacturer: None,
            product: None,
            serial: None,
            quirks,
            active_config: 1,
            interface: &interface,
        });
        let want = format!("E:  Ad=81(I) Atr=03(Int.) MxPS=   8 {ivl}\n");
        if !text.ends_with(&want) {
            return Err("LINEAR_FRAME_INTR_BINTERVAL");
        }
    }
    Ok(())
}

fn smoke_usb_debugfs_devices_fixups() -> TestResult {
    match check_fixups() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usb/debugfs_devices",
    smoke_usb_debugfs_devices_fixups
);

fn poll_once<F: Future>(mut fut: F) -> Option<F::Output> {
    fn raw_waker() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable's no-op fns are sound for a single-threaded test poll.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local that outlives this block and is not moved.
    match unsafe { Pin::new_unchecked(&mut fut) }.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Both root hubs' records as xHCI's hcd.c root hubs print, and the live
/// file: 0444, one level-0 record per bus.
fn check_root_hubs() -> Result<(), &'static str> {
    let rev = format!(
        "{:2x}.{:02x}",
        ROOT_HUB_BCD_DEVICE >> 8,
        ROOT_HUB_BCD_DEVICE & 0xff
    );
    let usb2 = RootHub {
        controller: 0,
        busnum: 7,
        usb3: false,
        ports: 4,
    };
    let want = format!(
        "\nT:  Bus=07 Lev=00 Prnt=00 Port=00 Cnt=00 Dev#=  1 Spd=480  MxCh= 4\n\
         B:  Alloc=  0/800 us ( 0%), #Int=  0, #Iso=  0\n\
         D:  Ver= 2.00 Cls=09(hub  ) Sub=00 Prot=01 MxPS=64 #Cfgs=  1\n\
         P:  Vendor=1d6b ProdID=0002 Rev={rev}\n\
         S:  Manufacturer=Linux {KERNEL_RELEASE} xhci-hcd\n\
         S:  Product=xHCI Host Controller\n\
         S:  SerialNumber=0000:00:14.0\n\
         C:* #Ifs= 1 Cfg#= 1 Atr=e0 MxPwr=  0mA\n\
         I:* If#= 0 Alt= 0 #EPs= 1 Cls=09(hub  ) Sub=00 Prot=00 Driver=hub\n\
         E:  Ad=81(I) Atr=03(Int.) MxPS=   4 Ivl=256ms\n"
    );
    if root_hub_record(&usb2, "0000:00:14.0") != want {
        return Err("USB 2 root hub");
    }
    let usb3 = RootHub {
        controller: 0,
        busnum: 8,
        usb3: true,
        ports: 2,
    };
    let text = root_hub_record(&usb3, "0000:00:14.0");
    if !text.starts_with(
        "\nT:  Bus=08 Lev=00 Prnt=00 Port=00 Cnt=00 Dev#=  1 Spd=5000 MxCh= 2\n\
         B:  Alloc=  0/800 us ( 0%), #Int=  0, #Iso=  0\n\
         D:  Ver= 3.00 Cls=09(hub  ) Sub=00 Prot=03 MxPS= 9 #Cfgs=  1\n\
         P:  Vendor=1d6b ProdID=0003 ",
    ) || !text.ends_with("E:  Ad=81(I) Atr=03(Int.) MxPS=   4 Ivl=256ms\n")
    {
        return Err("USB 3 root hub");
    }
    let usb: TcbArc<dyn DirOps> = narf_filesystem::debugfs::DebugFs::new()
        .root()
        .lookup_dir("usb")
        .ok_or("usb/ missing")?;
    let file: TcbArc<dyn FileOps> = usb.lookup("devices").ok_or("usb/devices missing")?;
    if file.stat().mode.perms != 0o444 {
        return Err("usb/devices mode");
    }
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let n = poll_once(file.read(0, &mut buf))
        .ok_or("read pending")?
        .map_err(|_| "read failed")?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let buses = text.matches(" Lev=00 ").count();
    if buses != crate::usbdev::root_hubs().len() {
        return Err("one root-hub record per bus");
    }
    Ok(())
}

fn smoke_usb_debugfs_devices_root_hubs() -> TestResult {
    match check_root_hubs() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usb/debugfs_devices",
    smoke_usb_debugfs_devices_root_hubs
);
