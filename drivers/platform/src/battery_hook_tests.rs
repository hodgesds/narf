// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Battery hooks against a fake ACPI method table: the registry's Linux
//! failure semantics, and each vendor backend's firmware calls and sysfs
//! formats.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_aml::{AmlError, Value};
use narf_filesystem::sysfs::{class_device_register, class_register, Kobject};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::power_supply_ext as ext;

use super::*;
use crate::battery_charge::{acer, asus, hp, ideapad, system76, thinkpad};
use narf_lib::tcb_arena::TcbArc;

type Handler = Box<dyn Fn(&[Value]) -> Result<Option<Value>, AmlError> + Send + Sync>;

/// A fake ACPI namespace: method path → handler, plus a call log.
struct FakeAcpi {
    table: Vec<(String, Handler)>,
    calls: IrqSafeSpinLock<Vec<(String, Vec<Value>)>>,
}

impl FakeAcpi {
    fn new() -> Self {
        Self {
            table: Vec::new(),
            calls: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    fn method<F>(mut self, path: &str, f: F) -> Self
    where
        F: Fn(&[Value]) -> Result<Option<Value>, AmlError> + Send + Sync + 'static,
    {
        self.table.push((String::from(path), Box::new(f)));
        self
    }

    /// The argument lists `path` was called with, oldest first.
    fn calls_to(&self, path: &str) -> Vec<Vec<Value>> {
        self.calls
            .lock()
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, a)| a.clone())
            .collect()
    }
}

impl AcpiMethods for FakeAcpi {
    fn has_method(&self, path: &str) -> bool {
        self.table.iter().any(|(p, _)| p == path)
    }

    fn evaluate(&self, path: &str, args: &[Value]) -> Result<Option<Value>, AmlError> {
        self.calls.lock().push((String::from(path), args.to_vec()));
        match self.table.iter().find(|(p, _)| p == path) {
            Some((_, f)) => f(args),
            None => Err(AmlError::MethodNotFound),
        }
    }
}

fn int(args: &[Value], i: usize) -> u64 {
    match args.get(i) {
        Some(Value::Integer(v)) => *v,
        _ => u64::MAX,
    }
}

fn ret(v: u64) -> Result<Option<Value>, AmlError> {
    Ok(Some(Value::Integer(v)))
}

/// A battery published for one test, removed again on drop.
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

/// Milliseconds the ThinkPad backend asked to sleep.
static SLEPT_MS: AtomicU64 = AtomicU64::new(0);

fn record_msleep(ms: u64) {
    SLEPT_MS.fetch_add(ms, Ordering::AcqRel);
}

fn eio() -> FsError {
    ext::eio()
}

// ── Registry ──────────────────────────────────────────────────────────

struct CountingHook {
    adds: AtomicU32,
    removes: AtomicU32,
    /// Fail `add_battery` for this ACPI name.
    fail_on: &'static str,
}

impl BatteryHook for CountingHook {
    fn name(&self) -> &'static str {
        "test counting hook"
    }
    fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
        self.adds.fetch_add(1, Ordering::AcqRel);
        if acpi_bid(battery) == self.fail_on {
            return Err(FsError::NoDevice);
        }
        Ok(())
    }
    fn remove_battery(&self, _battery: &Battery) -> Result<(), FsError> {
        self.removes.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn counting(fail_on: &'static str) -> Arc<CountingHook> {
    Arc::new(CountingHook {
        adds: AtomicU32::new(0),
        removes: AtomicU32::new(0),
        fail_on,
    })
}

/// `battery_hook_register` / `battery_hook_add_battery` /
/// `battery_hook_unregister` failure semantics.
fn smoke_battery_hook_registry_semantics() -> TestResult {
    let bat_a = TestBattery::publish("BATHK-a", "\\_SB.PCI0.BATA");
    if acpi_bid(
        &ext::batteries()
            .into_iter()
            .find(|b| b.name == "BATHK-a")
            .unwrap(),
    ) != "BATA"
    {
        return TestResult::Fail("acpi_bid is not the ACPI device name");
    }
    // A hook failing on an existing battery never loads, and is removed
    // from every battery.
    let bad = counting("BATA");
    let id = battery_hook_register(bad.clone());
    if battery_hook_registered(id) || bad.removes.load(Ordering::Acquire) == 0 {
        return TestResult::Fail("a hook failing at register must unload");
    }
    battery_hook_unregister(id); // already gone: ignored
                                 // A good hook sees the existing battery, then a new one.
    let good = counting("BATC");
    let id = battery_hook_register(good.clone());
    let adds = good.adds.load(Ordering::Acquire);
    if !battery_hook_registered(id) || adds == 0 {
        drop(bat_a);
        return TestResult::Fail("a good hook must load and see the battery");
    }
    let bat_b = TestBattery::publish("BATHK-b", "\\_SB.PCI0.BATB");
    if good.adds.load(Ordering::Acquire) != adds + 1 || !battery_hook_registered(id) {
        return TestResult::Fail("a new battery is offered to the loaded hook");
    }
    // Removing a battery tells the hook.
    let removes = good.removes.load(Ordering::Acquire);
    drop(bat_b);
    if good.removes.load(Ordering::Acquire) != removes + 1 {
        return TestResult::Fail("battery removal must reach the hook");
    }
    // A hook failing on a later battery is unloaded.
    let _bat_c = TestBattery::publish("BATHK-c", "\\_SB.PCI0.BATC");
    if battery_hook_registered(id) {
        return TestResult::Fail("a hook failing on a new battery must unload");
    }
    battery_hook_unregister(id);
    drop(bat_a);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/battery_hook",
    smoke_battery_hook_registry_semantics
);

// ── ThinkPad ──────────────────────────────────────────────────────────

const HKEY: &str = "\\_SB.PCI0.LPC0.EC0.HKEY";

struct TpFw {
    start: AtomicU64,
    stop: AtomicU64,
    discharge: AtomicU64,
    inhibit: AtomicU64,
    /// The EC ignores writes (`set_validate` must give EIO).
    stuck: AtomicBool,
}

fn thinkpad_fake(fw: &Arc<TpFw>) -> FakeAcpi {
    let m = |name: &str| alloc::format!("{HKEY}.{name}");
    let (a, b, c, d, e, f, g, h) = (
        fw.clone(),
        fw.clone(),
        fw.clone(),
        fw.clone(),
        fw.clone(),
        fw.clone(),
        fw.clone(),
        fw.clone(),
    );
    let set = |cell: &AtomicU64, fw: &TpFw, v: u64| {
        if !fw.stuck.load(Ordering::Acquire) {
            cell.store(v, Ordering::Release);
        }
        ret(0)
    };
    FakeAcpi::new()
        // Support in bit 8, individual addressing in bit 9.
        .method(&m("BCTG"), move |_| {
            ret(0x300 | a.start.load(Ordering::Acquire))
        })
        .method(&m("BCSG"), move |_| {
            ret(0x100 | b.stop.load(Ordering::Acquire))
        })
        .method(&m("BDSG"), move |_| {
            ret(0x100 | c.discharge.load(Ordering::Acquire))
        })
        .method(&m("BICG"), move |_| {
            ret(0x20 | d.inhibit.load(Ordering::Acquire))
        })
        .method(&m("BCCS"), move |x| set(&e.start, &e, int(x, 0) & 0xFF))
        .method(&m("BCSS"), move |x| set(&f.stop, &f, int(x, 0) & 0xFF))
        .method(&m("BDSS"), move |x| set(&g.discharge, &g, int(x, 0) & 1))
        .method(&m("BICS"), move |x| set(&h.inhibit, &h, int(x, 0) & 1))
}

/// thinkpad_acpi's battery hook: probe, thresholds (and their aliases),
/// the stop-100-is-0 rule, `charge_behaviour`, and validation failure.
fn smoke_battery_hook_thinkpad() -> TestResult {
    let fw = Arc::new(TpFw {
        start: AtomicU64::new(40),
        stop: AtomicU64::new(0),
        discharge: AtomicU64::new(0),
        inhibit: AtomicU64::new(0),
        stuck: AtomicBool::new(false),
    });
    let acpi = Arc::new(thinkpad_fake(&fw));
    let bat = TestBattery::publish("BATHK-tp", "\\_SB.PCI0.LPC0.EC0.BAT0");
    SLEPT_MS.store(0, Ordering::Release);
    let tp = thinkpad::Thinkpad::new(acpi.clone(), HKEY, false, record_msleep);
    let id = battery_hook_register(Arc::new(thinkpad::Hook(tp)));
    let result = (|| {
        if !battery_hook_registered(id) {
            return TestResult::Fail("ThinkPad hook did not load");
        }
        if bat.show("charge_control_start_threshold").as_deref() != Ok("40\n")
            || bat.show("charge_start_threshold").as_deref() != Ok("40\n")
            || bat.show("charge_control_end_threshold").as_deref() != Ok("100\n")
            || bat.show("charge_behaviour").as_deref()
                != Ok("[auto] inhibit-charge force-discharge\n")
        {
            return TestResult::Fail("ThinkPad attributes after probe");
        }
        // BCSS gets value | battery << 8 (BAT0 = primary = 1).
        if bat.store("charge_control_end_threshold", "80\n") != Some(Ok(()))
            || fw.stop.load(Ordering::Acquire) != 80
            || acpi.calls_to(&alloc::format!("{HKEY}.BCSS")) != vec![vec![Value::Integer(0x150)]]
            || bat.show("charge_stop_threshold").as_deref() != Ok("80\n")
        {
            return TestResult::Fail("end threshold store");
        }
        if bat.store("charge_control_start_threshold", "90") != Some(Err(FsError::InvalidData))
            || bat.store("charge_control_start_threshold", "100") != Some(Err(FsError::InvalidData))
            || bat.store("charge_control_start_threshold", "-1") != Some(Err(FsError::InvalidData))
            || bat.store("charge_control_end_threshold", "0") != Some(Err(FsError::InvalidData))
            || bat.store("charge_control_end_threshold", "39") != Some(Err(FsError::InvalidData))
        {
            return TestResult::Fail("threshold validation");
        }
        // 100 is written as 0, the firmware default.
        if bat.store("charge_stop_threshold", "100") != Some(Ok(()))
            || fw.stop.load(Ordering::Acquire) != 0
            || bat.show("charge_control_end_threshold").as_deref() != Ok("100\n")
        {
            return TestResult::Fail("stop 100 must be written as 0");
        }
        // force-discharge clears inhibit (battery << 4, forever << 8),
        // then sets discharge.
        if bat.store("charge_behaviour", "force-discharge\n") != Some(Ok(()))
            || fw.discharge.load(Ordering::Acquire) != 1
            || acpi.calls_to(&alloc::format!("{HKEY}.BICS"))
                != vec![vec![Value::Integer(0x10 | 0xFFFF << 8)]]
            || bat.show("charge_behaviour").as_deref()
                != Ok("auto inhibit-charge [force-discharge]\n")
        {
            return TestResult::Fail("charge_behaviour force-discharge");
        }
        if bat.store("charge_behaviour", "inhibit-charge-awake") != Some(Err(FsError::InvalidData))
        {
            return TestResult::Fail("an unavailable behaviour must be EINVAL");
        }
        // Every write so far read back at once: no sleep.
        if SLEPT_MS.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("a confirmed write must not sleep");
        }
        // The EC ignores the write: read back, msleep(500), read back
        // again, then EIO. Only force-discharge (1 → 0) misses;
        // inhibit is already 0.
        fw.stuck.store(true, Ordering::Release);
        if bat.store("charge_behaviour", "auto") != Some(Err(eio())) {
            return TestResult::Fail("an unconfirmed behaviour must be EIO");
        }
        if SLEPT_MS.load(Ordering::Acquire) != 500 {
            return TestResult::Fail("an unconfirmed write must msleep(500) once");
        }
        fw.stuck.store(false, Ordering::Release);
        if bat.store("charge_behaviour", "auto") != Some(Ok(()))
            || bat.show("charge_behaviour").as_deref()
                != Ok("[auto] inhibit-charge force-discharge\n")
        {
            return TestResult::Fail("charge_behaviour auto");
        }
        // Firmware acknowledges but ignores both writes. The driver
        // must not report success or use the requested values as bounds
        // for the next store. Start and stop are still 40 and 100.
        SLEPT_MS.store(0, Ordering::Release);
        fw.stuck.store(true, Ordering::Release);
        if bat.store("charge_start_threshold", "75") != Some(Err(eio()))
            || bat.store("charge_stop_threshold", "60") != Some(Err(eio()))
            || SLEPT_MS.load(Ordering::Acquire) != 1000
        {
            return TestResult::Fail(
                "ignored threshold writes must retry read-back once then fail",
            );
        }
        fw.stuck.store(false, Ordering::Release);
        if bat.store("charge_control_start_threshold", "70") != Some(Ok(()))
            || bat.show("charge_start_threshold").as_deref() != Ok("70\n")
        {
            return TestResult::Fail("ignored stop threshold poisoned the next start write");
        }
        TestResult::Pass
    })();
    battery_hook_unregister(id);
    if bat.kobj.has_attr("charge_control_start_threshold") || bat.kobj.has_attr("charge_behaviour")
    {
        return TestResult::Fail("unregister left the ThinkPad attributes");
    }
    if !thinkpad::force_primary(true, "G8ET93WW (2.53 )")
        || thinkpad::force_primary(true, "N2HET77W (1.60 )")
        || thinkpad::bios_model("R0BET60W (1.60 )") != Some(0x52_30_42)
    {
        return TestResult::Fail("battery_quirk_table match");
    }
    result
}
kernel_test_in!("drivers/platform/battery_hook", smoke_battery_hook_thinkpad);

// ── System76, ASUS, IdeaPad ───────────────────────────────────────────

/// system76_acpi, asus-wmi and ideapad-laptop backends.
fn smoke_battery_hook_system76_asus_ideapad() -> TestResult {
    const EC: &str = "\\_SB.PCI0.LPCB.EC";
    const ASUS_WM: &str = "\\_SB.ATKD.WMNB";
    const VPC: &str = "\\_SB.PCI0.LPC0.EC0.VPC0";
    let s76_end = Arc::new(AtomicU64::new(0xFF));
    let (g, s) = (s76_end.clone(), s76_end.clone());
    let gbmd = Arc::new(AtomicU64::new(1 << 17 | 1 << 5));
    let (gb, sb) = (gbmd.clone(), gbmd.clone());
    let acpi = Arc::new(
        FakeAcpi::new()
            .method(&alloc::format!("{EC}.GBCT"), move |a| match int(a, 0) {
                0 => ret(40),
                _ => ret(g.load(Ordering::Acquire)),
            })
            .method(&alloc::format!("{EC}.SBCT"), move |a| {
                s.store(int(a, 1), Ordering::Release);
                Ok(None)
            })
            .method(ASUS_WM, |a| match a.get(2) {
                // DSTS(RSOC): present; DEVS(RSOC, v): 1 = done.
                Some(Value::Buffer(b))
                    if int(a, 1) == u64::from(crate::asus_wmi::METHODID_DSTS) =>
                {
                    ret(if b[0..4] == asus::DEVID_RSOC.to_le_bytes() {
                        0x0001_0000
                    } else {
                        0
                    })
                }
                Some(Value::Buffer(_))
                    if int(a, 1) == u64::from(crate::asus_wmi::METHODID_DEVS) =>
                {
                    ret(1)
                }
                _ => ret(0xFFFF_FFFE),
            })
            .method(&alloc::format!("{VPC}.GBMD"), move |_| {
                ret(gb.load(Ordering::Acquire))
            })
            .method(&alloc::format!("{VPC}.SBMC"), move |a| {
                let v = sb.load(Ordering::Acquire);
                let v = match int(a, 0) {
                    3 => v | 1 << 5,
                    5 => v & !(1 << 5),
                    7 => v | 1 << 2,
                    8 => v & !(1 << 2),
                    _ => return Err(AmlError::OperandValue),
                };
                sb.store(v, Ordering::Release);
                Ok(None)
            }),
    );
    let bat = TestBattery::publish("BATHK-v", "\\_SB.PCI0.BAT0");

    // System76: GBCT/SBCT on the EC; 0xFF reads as EINVAL.
    let id = battery_hook_register(Arc::new(system76::Hook(system76::System76::new(
        acpi.clone(),
        Some(EC),
    ))));
    let r = (|| {
        if bat.show("charge_control_start_threshold").as_deref() != Ok("40\n")
            || bat.show("charge_control_end_threshold") != Err(FsError::InvalidData)
            || bat.store("charge_control_end_threshold", "101") != Some(Err(FsError::InvalidData))
            || bat.store("charge_control_end_threshold", "80\n") != Some(Ok(()))
            || bat.show("charge_control_end_threshold").as_deref() != Ok("80\n")
        {
            return Err("System76 thresholds");
        }
        Ok(())
    })();
    battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }

    // ASUS: the threshold is reset to 100 at add, then cached.
    let a = asus::Asus::new(acpi.clone(), ASUS_WM, crate::asus_wmi::METHODID_DSTS);
    if !a.dev_is_present(asus::DEVID_RSOC) {
        return TestResult::Fail("ASUS RSOC presence");
    }
    let id = battery_hook_register(Arc::new(asus::Hook(a)));
    let devs = acpi.calls_to(ASUS_WM);
    let reset = devs.last().cloned().unwrap_or_default();
    let mut args = [0u8; 24];
    args[0..4].copy_from_slice(&asus::DEVID_RSOC.to_le_bytes());
    args[4..8].copy_from_slice(&100u32.to_le_bytes());
    let r = (|| {
        if reset
            != vec![
                Value::Integer(0),
                Value::Integer(u64::from(crate::asus_wmi::METHODID_DEVS)),
                Value::Buffer(narf_aml::shared_bytes(&args)),
            ]
            || bat.show("charge_control_end_threshold").as_deref() != Ok("100\n")
            || bat.store("charge_control_end_threshold", "60") != Some(Ok(()))
            || bat.show("charge_control_end_threshold").as_deref() != Ok("60\n")
            || bat.store("charge_control_end_threshold", "-5") != Some(Err(FsError::InvalidData))
        {
            return Err("ASUS end threshold");
        }
        Ok(())
    })();
    battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }

    // IdeaPad: charge_types from GBMD, written through SBMC.
    let id = battery_hook_register(Arc::new(ideapad::Hook(ideapad::Ideapad::new(
        acpi.clone(),
        VPC,
        true,
    ))));
    let r = (|| {
        if bat.show("charge_types").as_deref() != Ok("Fast Standard [Long_Life]\n") {
            return Err("IdeaPad charge_types show");
        }
        if bat.store("charge_types", "Fast\n") != Some(Ok(()))
            || acpi
                .calls_to(&alloc::format!("{VPC}.SBMC"))
                .iter()
                .map(|a| int(a, 0))
                .collect::<Vec<_>>()
                != vec![5, 7]
            || bat.show("charge_types").as_deref() != Ok("[Fast] Standard Long_Life\n")
        {
            return Err("IdeaPad Fast");
        }
        if bat.store("charge_types", "Bypass") != Some(Err(FsError::InvalidData))
            || bat.store("charge_types", "Standard") != Some(Ok(()))
            || ext::uevent_lines("BATHK-v") != "POWER_SUPPLY_CHARGE_TYPES=Standard\n"
        {
            return Err("IdeaPad Standard / uevent");
        }
        gbmd.store(1 << 2 | 1 << 5, Ordering::Release);
        if bat.show("charge_types") != Err(FsError::InvalidData) {
            return Err("IdeaPad both Fast and Long_Life must be EINVAL");
        }
        Ok(())
    })();
    battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if bat.kobj.has_attr("charge_types") {
        return TestResult::Fail("IdeaPad extension left on unregister");
    }

    // System76 drives only BAT0: another battery unloads the hook.
    let id = battery_hook_register(Arc::new(system76::Hook(system76::System76::new(
        acpi.clone(),
        Some(EC),
    ))));
    let other = TestBattery::publish("BATHK-v1", "\\_SB.PCI0.BAT1");
    let unloaded = !battery_hook_registered(id);
    battery_hook_unregister(id);
    drop(other);
    if !unloaded {
        return TestResult::Fail("System76 hook must unload on BAT1");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/battery_hook",
    smoke_battery_hook_system76_asus_ideapad
);

// ── HP, Acer ──────────────────────────────────────────────────────────

/// hp-wmi charge control and acer-wmi-battery.
fn smoke_battery_hook_hp_acer() -> TestResult {
    const HP_WM: &str = "\\_SB.WMID.WMAA";
    const ACER_WM: &str = "\\_SB.WMI4.WMBD";
    // HP firmware: a read reports 0x04 (inhibit) in the low byte; a
    // write takes the mode in bits 8-15.
    let mode = Arc::new(AtomicU64::new(0x04));
    let m = mode.clone();
    let health = Arc::new(AtomicU64::new(0));
    let hl = health.clone();
    let acpi = Arc::new(
        FakeAcpi::new()
            .method(HP_WM, move |a| {
                let Some(Value::Buffer(args)) = a.get(2) else {
                    return Err(AmlError::OperandValue);
                };
                let verb = u32::from_le_bytes([args[4], args[5], args[6], args[7]]);
                let mut out = narf_aml::shared_vec_of([0u8; 8]);
                if verb == 2 {
                    m.store(u64::from(args[17]), Ordering::Release);
                } else {
                    out.extend_from_slice(&(m.load(Ordering::Acquire) as u32).to_le_bytes());
                }
                Ok(Some(Value::Buffer(out)))
            })
            .method(ACER_WM, move |a| match int(a, 1) {
                19 => ret(3031),
                20 => Ok(Some(Value::Buffer(narf_aml::shared_vec_of([
                    1,
                    0,
                    0,
                    hl.load(Ordering::Acquire) as u8,
                    0,
                    0,
                    0,
                    0,
                ])))),
                21 => {
                    if let Some(Value::Buffer(b)) = a.get(2) {
                        hl.store(u64::from(b[2]), Ordering::Release);
                    }
                    Ok(Some(Value::Buffer(narf_aml::shared_vec_of([0; 4]))))
                }
                _ => Err(AmlError::MethodNotFound),
            }),
    );
    let bat = TestBattery::publish("BATHK-w", "\\_SB.PCI0.BAT0");

    // HP: the cache is seeded from the firmware, writes go to bits 8-15.
    let id = match hp::setup(hp::Hp::new(acpi.clone(), HP_WM)) {
        Some(id) => id,
        None => return TestResult::Fail("HP setup did not register"),
    };
    let r = (|| {
        if bat.show("charge_behaviour").as_deref() != Ok("auto [inhibit-charge] force-discharge\n")
        {
            return Err("HP behaviour not seeded from the firmware");
        }
        if bat.store("charge_behaviour", "force-discharge") != Some(Ok(()))
            || mode.load(Ordering::Acquire) != 0x02
            || bat.show("charge_behaviour").as_deref()
                != Ok("auto inhibit-charge [force-discharge]\n")
            || bat.store("charge_behaviour", "inhibit-charge-awake")
                != Some(Err(FsError::InvalidData))
        {
            return Err("HP behaviour store");
        }
        if !hp::quirk_match("HP", "8C17") || hp::quirk_match("HP", "8A3E") {
            return Err("HP charge-control quirk table");
        }
        Ok(())
    })();
    battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }

    // Acer: temp in decidegrees (3031 - 2731), health mode as Long Life.
    let id = battery_hook_register(Arc::new(acer::Hook(acer::Acer::new(
        acpi.clone(),
        ACER_WM,
        true,
    ))));
    let r = (|| {
        if bat.show("temp").as_deref() != Ok("300\n")
            || bat.show("charge_types").as_deref() != Ok("[Standard] Long_Life\n")
            || bat.store("charge_types", "Long Life\n") != Some(Ok(()))
            || health.load(Ordering::Acquire) != 1
            || bat.show("charge_types").as_deref() != Ok("Standard [Long_Life]\n")
            || bat.store("temp", "1").is_some()
        {
            return Err("Acer temp / charge_types");
        }
        if !acer::health_mode("Acer", "Swift SF314-43") || acer::health_mode("Acer", "Aspire 5") {
            return Err("Acer health-mode table");
        }
        Ok(())
    })();
    battery_hook_unregister(id);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/battery_hook", smoke_battery_hook_hp_acer);
