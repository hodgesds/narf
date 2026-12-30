// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dell battery charge control against a token-store firmware model: the
//! `dell_device_table` gate, the supported modes, `charge_types`, the
//! threshold clamps and the token calls they make, and the hook's
//! attributes on `BAT0` only.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{class_device_register, class_register, Kobject};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::dell_laptop::DellSmbiosCmd;
use crate::dell_smbios::{SmbiosBackend, Token, TokenTable, CLASS_TOKEN_WRITE};
use narf_lib::tcb_arena::TcbArc;

const LOC_STANDARD: u16 = 0x0346;
const LOC_ADAPTIVE: u16 = 0x0342;
const LOC_CUSTOM: u16 = 0x0343;
const LOC_START: u16 = 0x0349;
const LOC_END: u16 = 0x034a;
/// The mode tokens' locations, which the model keeps exclusive.
const MODE_LOCS: [u16; 3] = [LOC_STANDARD, LOC_ADAPTIVE, LOC_CUSTOM];

/// A BIOS token store: a write sets a location (a mode clears the other
/// modes), a read returns it in output[1]. Every call is logged.
struct Firmware {
    values: IrqSafeSpinLock<Vec<(u16, u32)>>,
    log: IrqSafeSpinLock<Vec<(u16, u16, [u32; 4])>>,
}

impl Firmware {
    fn new(values: &[(u16, u32)]) -> Arc<Self> {
        Arc::new(Self {
            values: IrqSafeSpinLock::new(values.to_vec()),
            log: IrqSafeSpinLock::new(Vec::new()),
        })
    }

    fn get(&self, loc: u16) -> u32 {
        self.values
            .lock()
            .iter()
            .find(|(l, _)| *l == loc)
            .map_or(0, |(_, v)| *v)
    }

    fn set(&self, loc: u16, val: u32) {
        let mut v = self.values.lock();
        v.retain(|(l, _)| *l != loc);
        v.push((loc, val));
    }

    fn take_log(&self) -> Vec<(u16, u16, [u32; 4])> {
        core::mem::take(&mut *self.log.lock())
    }
}

impl SmbiosBackend for Firmware {
    fn call(&self, cmd: &DellSmbiosCmd) -> Result<[u32; 4], i32> {
        self.log.lock().push((cmd.class, cmd.select, cmd.input));
        let loc = cmd.input[0] as u16;
        if cmd.class == CLASS_TOKEN_WRITE {
            if MODE_LOCS.contains(&loc) {
                for m in MODE_LOCS {
                    self.set(m, 0);
                }
            }
            self.set(loc, cmd.input[1]);
            Ok([0; 4])
        } else {
            Ok([0, self.get(loc), 0, 0])
        }
    }
}

/// Standard, Adaptive and Custom (no Trickle / Fast tokens), each mode
/// token's value 1, and the custom thresholds.
fn tokens() -> TokenTable {
    let t = |id: u16, value: u16| Token {
        id,
        location: id,
        value,
    };
    TokenTable {
        tokens: alloc::vec![
            t(BAT_STANDARD_MODE_TOKEN, 1),
            t(BAT_ADAPTIVE_MODE_TOKEN, 1),
            t(BAT_CUSTOM_MODE_TOKEN, 1),
            t(BAT_CUSTOM_CHARGE_START, 0),
            t(BAT_CUSTOM_CHARGE_END, 0),
        ],
        supported_cmds: 3,
    }
}

fn battery(fw: &Arc<Firmware>) -> DellBattery {
    DellBattery::new(Arc::new(DellSmbios::new(tokens(), fw.clone())))
}

fn smoke_dell_battery_device_table() -> TestResult {
    let cases = [
        ("Dell Inc.", Some(9), true),
        ("Dell Inc.", Some(10), true),
        ("Dell Inc.", Some(31), true),
        // The lock bit (0x80) is masked off.
        ("Dell Inc.", Some(0x80 | 10), true),
        // DMI_MATCH is strstr: "18" contains "8".
        ("Dell Inc.", Some(18), true),
        ("Dell Inc.", Some(3), false),
        ("Dell Computer Corporation", Some(8), true),
        ("Dell Computer Corporation", Some(9), false),
        ("Dell", Some(9), false),
        ("Dell Inc.", None, false),
    ];
    for (vendor, chassis, want) in cases {
        if dell_device_table_matches(vendor, chassis) != want {
            return TestResult::Fail("dell_device_table");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_battery",
    smoke_dell_battery_device_table
);

fn smoke_dell_battery_charge_types() -> TestResult {
    let fw = Firmware::new(&[(LOC_ADAPTIVE, 1)]);
    let b = battery(&fw);
    let want_modes =
        bit(CHARGE_TYPE_STANDARD) | bit(CHARGE_TYPE_ADAPTIVE) | bit(CHARGE_TYPE_CUSTOM);
    if b.supported_modes() != want_modes {
        return TestResult::Fail("supported modes from the token table");
    }
    // Standard is read first (inactive), then Adaptive (active).
    if b.charge_types_show().as_deref() != Ok("Standard [Adaptive] Custom\n") {
        return TestResult::Fail("charge_types shows the active mode");
    }
    let reads = fw.take_log();
    let want = [
        (
            CLASS_TOKEN_READ,
            SELECT_TOKEN_STD,
            [LOC_STANDARD as u32, 0, 0, 0],
        ),
        (
            CLASS_TOKEN_READ,
            SELECT_TOKEN_STD,
            [LOC_ADAPTIVE as u32, 0, 0, 0],
        ),
    ];
    if reads != want {
        return TestResult::Fail("mode reads: CLASS_TOKEN_READ/SELECT_TOKEN_STD, location");
    }
    // Selecting a mode writes its token's own value.
    if b.charge_types_store("Custom\n").is_err() {
        return TestResult::Fail("charge_types store Custom");
    }
    if fw.take_log()
        != [(
            CLASS_TOKEN_WRITE,
            SELECT_TOKEN_STD,
            [LOC_CUSTOM as u32, 1, 0, 0],
        )]
    {
        return TestResult::Fail("mode write: CLASS_TOKEN_WRITE, location, token value");
    }
    if b.charge_types_show().as_deref() != Ok("Standard Adaptive [Custom]\n") {
        return TestResult::Fail("charge_types after the write");
    }
    // A mode without a token is not offered.
    if b.charge_types_store("Fast") != Err(FsError::InvalidData) {
        return TestResult::Fail("unsupported mode must be EINVAL");
    }
    // No mode active: EIO.
    for m in MODE_LOCS {
        fw.set(m, 0);
    }
    if b.charge_types_show().is_ok() {
        return TestResult::Fail("no active mode must be EIO");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_battery",
    smoke_dell_battery_charge_types
);

fn smoke_dell_battery_thresholds() -> TestResult {
    let fw = Firmware::new(&[(LOC_START, 60), (LOC_END, 90)]);
    let b = battery(&fw);
    if b.start_show().as_deref() != Ok("60\n") || b.end_show().as_deref() != Ok("90\n") {
        return TestResult::Fail("threshold shows");
    }
    fw.take_log();
    // 92 is under the 95 cap but within 5 of the end (90): 85.
    if b.start_store("92\n").is_err() || fw.get(LOC_START) != 85 {
        return TestResult::Fail("start keeps the 5% gap below the end");
    }
    let want = [
        (
            CLASS_TOKEN_READ,
            SELECT_TOKEN_STD,
            [LOC_END as u32, 0, 0, 0],
        ),
        (
            CLASS_TOKEN_WRITE,
            SELECT_TOKEN_STD,
            [LOC_START as u32, 85, 0, 0],
        ),
    ];
    if fw.take_log() != want {
        return TestResult::Fail("start store: read end, write start");
    }
    // 10 clamps to 50.
    if b.start_store("10").is_err() || fw.get(LOC_START) != 50 {
        return TestResult::Fail("start clamps to 50");
    }
    // 40 clamps to 55, then rises to start + 5.
    fw.set(LOC_START, 85);
    if b.end_store("40").is_err() || fw.get(LOC_END) != 90 {
        return TestResult::Fail("end keeps the 5% gap above the start");
    }
    fw.set(LOC_START, 60);
    if b.end_store("100").is_err() || fw.get(LOC_END) != 100 {
        return TestResult::Fail("end 100");
    }
    // Out of 0-100, or past INT_MAX through kstrtouint: EINVAL.
    for (store, buf) in [(0, "101"), (0, "-1"), (1, "101"), (1, "4294967295")] {
        let r = if store == 0 {
            b.start_store(buf)
        } else {
            b.end_store(buf)
        };
        if r != Err(FsError::InvalidData) {
            return TestResult::Fail("threshold outside 0-100 must be EINVAL");
        }
    }
    // A reading past the attribute's maximum, or past INT_MAX, is EIO.
    fw.set(LOC_START, 96);
    fw.set(LOC_END, 0x8000_0000);
    if b.start_show().is_ok() || b.end_show().is_ok() {
        return TestResult::Fail("out-of-range readings must be EIO");
    }
    // Without the threshold tokens the calls are ENODEV.
    let none = DellBattery::new(Arc::new(DellSmbios::new(
        TokenTable {
            tokens: alloc::vec![Token {
                id: BAT_STANDARD_MODE_TOKEN,
                location: LOC_STANDARD,
                value: 1,
            }],
            supported_cmds: 0,
        },
        fw.clone(),
    )));
    if none.start_show() != Err(FsError::NoDevice) || none.end_store("80") != Err(FsError::NoDevice)
    {
        return TestResult::Fail("missing threshold tokens must be ENODEV");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_battery",
    smoke_dell_battery_thresholds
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
}

impl Drop for TestBattery {
    fn drop(&mut self) {
        ext::battery_unpublished(self.name);
        class_register("power_supply").remove_child(self.name);
    }
}

fn smoke_dell_battery_hook_primary_only() -> TestResult {
    let fw = Firmware::new(&[(LOC_STANDARD, 1), (LOC_START, 70), (LOC_END, 80)]);
    let primary = TestBattery::publish("BATDL-0", "\\_SB.PCI0.BAT0");
    let second = TestBattery::publish("BATDL-1", "\\_SB.PCI0.BAT1");
    let Some(id) = register(Arc::new(DellSmbios::new(tokens(), fw.clone()))) else {
        return TestResult::Fail("hook not registered with mode tokens present");
    };
    let r = (|| {
        if primary.show("charge_control_start_threshold").as_deref() != Ok("70\n")
            || primary.show("charge_control_end_threshold").as_deref() != Ok("80\n")
            || primary.show("charge_types").as_deref() != Ok("[Standard] Adaptive Custom\n")
        {
            return Err("BAT0 attributes");
        }
        if second.show("charge_types").is_ok() {
            return Err("only the primary battery gets the attributes");
        }
        if !crate::battery_hook::battery_hook_registered(id) {
            return Err("BAT1 must not unload the hook");
        }
        Ok(())
    })();
    crate::battery_hook::battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if primary.show("charge_types").is_ok() {
        return TestResult::Fail("unregister removes the attributes");
    }
    // No mode token: no hook (`battery_supported_modes == 0`).
    let bare = TokenTable {
        tokens: alloc::vec![Token {
            id: BAT_CUSTOM_CHARGE_START,
            location: LOC_START,
            value: 0,
        }],
        supported_cmds: 0,
    };
    if register(Arc::new(DellSmbios::new(bare, fw))).is_some() {
        return TestResult::Fail("no mode tokens must not register the hook");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_battery",
    smoke_dell_battery_hook_primary_only
);
