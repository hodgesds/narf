// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Galaxy Book battery extension against a `CSFI` / `SDLS` model: the
//! `sawb` buffers sent, the reply checks, the 0 ↔ 100 mapping, the
//! probe's order, and the extension on a published battery.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_aml::AmlError;
use narf_filesystem::sysfs::{class_device_register, class_register, Kobject};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use narf_lib::tcb_arena::TcbArc;

const DEV: &str = "\\_SB.SCAI";

/// Corrupts a reply buffer.
type Fault = fn(&mut Vec<u8>);

/// The firmware: `SDLS` records its argument, `CSFI` answers the power
/// management requests from a stored limit. `reply` can corrupt replies.
struct Firmware {
    limit: IrqSafeSpinLock<u8>,
    sdls: IrqSafeSpinLock<Vec<u64>>,
    sent: IrqSafeSpinLock<Vec<Vec<u8>>>,
    fault: IrqSafeSpinLock<Option<Fault>>,
}

impl Firmware {
    fn new(limit: u8) -> Arc<Self> {
        Arc::new(Self {
            limit: IrqSafeSpinLock::new(limit),
            sdls: IrqSafeSpinLock::new(Vec::new()),
            sent: IrqSafeSpinLock::new(Vec::new()),
            fault: IrqSafeSpinLock::new(None),
        })
    }
}

impl AcpiMethods for Firmware {
    fn has_method(&self, path: &str) -> bool {
        path == method_path(DEV, "SDLS") || path == method_path(DEV, "CSFI")
    }

    fn evaluate(&self, path: &str, args: &[Value]) -> Result<Option<Value>, AmlError> {
        if path == method_path(DEV, "SDLS") {
            if let Some(Value::Integer(v)) = args.first() {
                self.sdls.lock().push(*v);
            }
            return Ok(None);
        }
        if path != method_path(DEV, "CSFI") {
            return Err(AmlError::MethodNotFound);
        }
        let Some(Value::Buffer(b)) = args.first() else {
            return Err(AmlError::OperandValue);
        };
        self.sent.lock().push(b.to_vec());
        let mut out = b.clone();
        out[4] = 0xaa;
        match (b[5], b[6], b[7]) {
            // Feature enable: both success codes.
            (0xbb, 0xaa, _) => {
                out[5] = 0xdd;
                out[6] = 0xcc;
            }
            (0x82, 0xe9, 0x91) => out[7] = *self.limit.lock(),
            (0x82, 0xe9, 0x90) => *self.limit.lock() = b[8],
            _ => out[5] = 0xff,
        }
        let f = *self.fault.lock();
        if let Some(f) = f {
            let mut corrupted = out.to_vec();
            f(&mut corrupted);
            out = narf_aml::shared_bytes(&corrupted);
        }
        Ok(Some(Value::Buffer(out)))
    }
}

/// The 21-byte `sawb` Linux builds.
fn sawb(gunm: u8, guds: &[u8]) -> Vec<u8> {
    let mut b = alloc::vec![0x43, 0x58, 0x7a, 0x00, 0x00, gunm];
    b.extend_from_slice(guds);
    b.resize(GB_SAWB_LEN_SETTINGS, 0);
    b
}

fn smoke_galaxybook_threshold_calls() -> TestResult {
    let fw = Firmware::new(80);
    let gb = Galaxybook::new(fw.clone(), DEV);
    if gb.acpi_init().is_err() || *fw.sdls.lock() != [1] {
        return TestResult::Fail("SDLS(1) on init");
    }
    if gb.get_property("BAT1", Prop::ChargeControlEndThreshold) != Ok(80) {
        return TestResult::Fail("threshold read");
    }
    if gb
        .set_property("BAT1", Prop::ChargeControlEndThreshold, 60)
        .is_err()
        || *fw.limit.lock() != 60
    {
        return TestResult::Fail("threshold write");
    }
    // 100 is stored as 0 ("no limit") and 0 reads back as 100.
    if gb
        .set_property("BAT1", Prop::ChargeControlEndThreshold, 100)
        .is_err()
        || *fw.limit.lock() != 0
        || gb.get_property("BAT1", Prop::ChargeControlEndThreshold) != Ok(100)
    {
        return TestResult::Fail("100 <-> 0");
    }
    let want = [
        sawb(0xbb, &[0xaa]),
        sawb(0x82, &[0xe9, 0x91]),
        sawb(0x82, &[0xe9, 0x90, 60]),
        sawb(0x82, &[0xe9, 0x90, 0]),
        sawb(0x82, &[0xe9, 0x91]),
    ];
    if *fw.sent.lock() != want {
        return TestResult::Fail("sawb buffers: safn 0x5843, sasb 0x7a, gunm, guds");
    }
    // 0 and 101 are refused; the u8 truncation lets 356 through as 100.
    for v in [0, 101, -1] {
        if gb.set_property("BAT1", Prop::ChargeControlEndThreshold, v) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("threshold outside 1-100 must be EINVAL");
        }
    }
    *fw.limit.lock() = 7;
    if gb
        .set_property("BAT1", Prop::ChargeControlEndThreshold, 356)
        .is_err()
        || *fw.limit.lock() != 0
    {
        return TestResult::Fail("the value is taken as a u8");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/samsung_galaxybook",
    smoke_galaxybook_threshold_calls
);

fn smoke_galaxybook_reply_checks() -> TestResult {
    let fw = Firmware::new(80);
    let gb = Galaxybook::new(fw.clone(), DEV);
    let cases: [(Fault, i32); 3] = [
        (|b| b.truncate(20), EPROTO),
        (|b| b[4] = 0x00, ENXIO),
        (|b| b[5] = 0xff, ENXIO),
    ];
    for (fault, want) in cases {
        *fw.fault.lock() = Some(fault);
        if gb.end_threshold_acpi_get() != Err(want) {
            *fw.fault.lock() = None;
            return TestResult::Fail("reply length / rflg / gunm checks");
        }
    }
    *fw.fault.lock() = None;
    // A feature enable answered with neither success code: ENODEV.
    *fw.fault.lock() = Some(|b| {
        b[5] = 0x00;
        b[6] = 0x00;
    });
    let r = gb.enable_acpi_feature(0x7a);
    *fw.fault.lock() = None;
    if r != Err(ENODEV) {
        return TestResult::Fail("feature enable without success code");
    }
    // A device without CSFI: no hook, though the probe itself succeeds.
    let none = TcbArc::new(Galaxybook::new(fw.clone(), "\\_SB.NONE"));
    if battery_threshold_init(none).is_some() {
        return TestResult::Fail("no hook without a readable threshold");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/samsung_galaxybook",
    smoke_galaxybook_reply_checks
);

/// A battery published for the hook smoke, removed again on drop.
struct TestBattery {
    name: &'static str,
    kobj: TcbArc<Kobject>,
}

impl TestBattery {
    fn publish(name: &'static str, acpi_path: &str) -> Self {
        let kobj = class_device_register(class_register("power_supply"), name);
        ext::battery_published(name, acpi_path, &kobj);
        Self { name, kobj }
    }

    fn show(&self, attr: &str) -> Result<String, FsError> {
        self.kobj.attr_show_result(attr)
    }

    fn store(&self, attr: &str, buf: &str) -> Option<Result<(), FsError>> {
        self.kobj.attr_store(attr, buf.as_bytes())
    }
}

impl Drop for TestBattery {
    fn drop(&mut self) {
        ext::battery_unpublished(self.name);
        class_register("power_supply").remove_child(self.name);
    }
}

fn smoke_galaxybook_battery_extension() -> TestResult {
    let fw = Firmware::new(0);
    let bat = TestBattery::publish("BATGB-1", "\\_SB.PCI0.BAT1");
    let id = match probe(fw.clone(), DEV) {
        Ok(Some(id)) => id,
        _ => return TestResult::Fail("probe did not register the hook"),
    };
    let r = (|| {
        if bat.show("charge_control_end_threshold").as_deref() != Ok("100\n") {
            return Err("unlimited reads 100");
        }
        if bat.store("charge_control_end_threshold", "85\n") != Some(Ok(()))
            || *fw.limit.lock() != 85
            || bat.show("charge_control_end_threshold").as_deref() != Ok("85\n")
        {
            return Err("store through the extension");
        }
        Ok(())
    })();
    crate::battery_hook::battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if bat.show("charge_control_end_threshold").is_ok() {
        return TestResult::Fail("unregister removes the extension");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/samsung_galaxybook",
    smoke_galaxybook_battery_extension
);
