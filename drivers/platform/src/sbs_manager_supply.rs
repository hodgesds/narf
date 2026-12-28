// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
//! The System Manager's mains supply: `online` and `charge_type`, read live
//! from the manager at 0x0A. Register layout: SBS Forum, Smart Battery
//! System Manager Specification 1.0, `BatterySystemState()` (0x01) and
//! `BatterySystemStateCont()` (0x02).
//! Properties, name and the LTC1760 turbo register follow Karl-Heinz
//! Schneider's [Linux sbs-manager.c](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-manager.c)
//! (`sbsm_get_property`).

use super::{
    IchSmbusTransport, ManagerKind, SbsError, SbsTransport, SelectorKind, ADDR_MANAGER_OR_SELECTOR,
    CMD_SELECTOR_STATE,
};
use alloc::{format, string::String, sync::Arc};
use narf_filesystem::sysfs::{
    acpi_bus, class_glue, kobject_add_attr, kobject_add_fallible_attr, kobject_add_uevent_attr,
    Kobject,
};
use narf_lib::tcb_arena::TcbArc;
use narf_power::{register_source, PowerSource, PowerSourceType};

/// `BatterySystemStateCont()` (Linux `SBSM_CMD_BATSYSSTATECONT`).
const CMD_STATE_CONT: u8 = 0x02;
/// LTC1760 vendor register (Linux `SBSM_CMD_LTC`).
const CMD_LTC: u8 = 0x3c;
/// `BatterySystemStateCont()` bit 0 (Linux `SBSM_BIT_AC_PRESENT`).
const AC_PRESENT: u16 = 1 << 0;
/// `BatterySystemState()` bits 4–7, one per battery being charged
/// (Linux `SBSM_MASK_CHARGE_BAT`).
const CHARGE_BAT_MASK: u16 = 0x00f0;
/// LTC1760 register 0x3c bit 7 (Linux `SBSM_BIT_TURBO`).
const TURBO: u16 = 1 << 7;

/// Linux names the supply `sbsm-<i2c client>`; the ICH host is NARF's only
/// SMBus adapter and the manager sits at 0x0A.
const NAME: &str = "sbsm-0-000a";

/// Linux binds sbs-manager to the device at 0x0A that answers its system
/// state commands; a charger-embedded selector is the sbs-charger's job.
pub(super) fn has_manager(kind: ManagerKind) -> bool {
    matches!(
        kind,
        ManagerKind::Selector(SelectorKind::Standalone) | ManagerKind::SystemManager
    )
}

/// Linux sets `is_ltc1760` from the device-tree compatible, which ACPI0002
/// does not carry; `sbs.ltc1760=1` states it instead. Arguments after
/// Linux's `--` belong to init.
pub(super) fn ltc1760_requested(cmdline: &str) -> bool {
    narf_boot::KernelCmdline::new(cmdline)
        .tokens()
        .take_while(|t| *t != "--")
        .filter_map(|t| t.strip_prefix("sbs.ltc1760="))
        .last()
        == Some("1")
}

fn online(read: impl Fn(u8) -> Result<u16, SbsError>) -> Result<bool, SbsError> {
    Ok(read(CMD_STATE_CONT)? & AC_PRESENT != 0)
}

/// `POWER_SUPPLY_CHARGE_TYPE_TEXT` labels: no pack charging is `N/A`
/// (NONE); otherwise `Trickle`, or `Fast` while an LTC1760 runs turbo.
fn charge_type(
    read: impl Fn(u8) -> Result<u16, SbsError>,
    ltc1760: bool,
) -> Result<&'static str, SbsError> {
    if read(CMD_SELECTOR_STATE)? & CHARGE_BAT_MASK == 0 {
        return Ok("N/A");
    }
    if ltc1760 && read(CMD_LTC)? & TURBO != 0 {
        return Ok("Fast");
    }
    Ok("Trickle")
}

fn attach(
    node: &Arc<Kobject>,
    ltc1760: bool,
    read: impl Fn(u8) -> Result<u16, SbsError> + Copy + Send + Sync + 'static,
) {
    kobject_add_attr(node, "type", || String::from("Mains\n"));
    kobject_add_fallible_attr(node, "online", move || {
        let on = online(read).map_err(|_| narf_power::power_supply_ext::eio())?;
        Ok(format!("{}\n", u8::from(on)))
    });
    kobject_add_fallible_attr(node, "charge_type", move || {
        let kind = charge_type(read, ltc1760).map_err(|_| narf_power::power_supply_ext::eio())?;
        Ok(format!("{kind}\n"))
    });
    kobject_add_uevent_attr(node, String::new());
    kobject_add_attr(node, "uevent", move || {
        use core::fmt::Write as _;
        let mut event = format!("POWER_SUPPLY_NAME={NAME}\nPOWER_SUPPLY_TYPE=Mains\n");
        if let Ok(on) = online(read) {
            let _ = writeln!(event, "POWER_SUPPLY_ONLINE={}", u8::from(on));
        }
        if let Ok(kind) = charge_type(read, ltc1760) {
            let _ = writeln!(event, "POWER_SUPPLY_CHARGE_TYPE={kind}");
        }
        event
    });
}

fn read_manager(cmd: u8) -> Result<u16, SbsError> {
    IchSmbusTransport.read_word(ADDR_MANAGER_OR_SELECTOR, cmd)
}

/// The manager's mains supply on the shared power-source list, read live
/// like the ACPI AC adapter's `_PSR`.
#[derive(Debug)]
struct ManagerMains;

impl PowerSource for ManagerMains {
    fn source_type(&self) -> PowerSourceType {
        PowerSourceType::AcAdaptor
    }

    /// No capacity: 100 on-line, 0 off-line, as `ac_adapter` reports.
    fn capacity_percent(&self) -> u8 {
        if self.is_charging() {
            100
        } else {
            0
        }
    }

    /// On-line; a failed read is not reported as mains present.
    fn is_charging(&self) -> bool {
        online(read_manager).unwrap_or(false)
    }

    fn name(&self) -> &'static str {
        NAME
    }
}

pub(super) fn publish(path: &str, ltc1760: bool) {
    let node = match acpi_bus::acpi_device_kobj(path) {
        Some(parent) => class_glue::class_device_with_parent(&parent, "power_supply", NAME),
        None => class_glue::class_device_virtual("power_supply", NAME),
    };
    if let Some(node) = node {
        attach(&node, ltc1760, read_manager);
    }
    register_source(TcbArc::new(ManagerMains));
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Words above `u16::MAX` read as a NAK.
    static STATE: AtomicU32 = AtomicU32::new(0);
    static CONT: AtomicU32 = AtomicU32::new(0);
    static LTC: AtomicU32 = AtomicU32::new(0);

    fn fake(cmd: u8) -> Result<u16, SbsError> {
        let word = match cmd {
            CMD_SELECTOR_STATE => &STATE,
            CMD_STATE_CONT => &CONT,
            CMD_LTC => &LTC,
            _ => return Err(SbsError::NotPresent),
        };
        u16::try_from(word.load(Ordering::Relaxed)).map_err(|_| SbsError::NotPresent)
    }

    fn smoke_sbs_manager_mains() -> TestResult {
        let plain = Kobject::new_root("test-sbsm");
        let ltc = Kobject::new_root("test-sbsm-ltc1760");
        attach(&plain, false, fake);
        attach(&ltc, true, fake);
        let shows = |node: &Arc<Kobject>, key: &str, value: &str| {
            node.attr_show_result(key).as_deref() == Ok(value)
        };
        let set = |state: u32, cont: u32, turbo: u32| {
            STATE.store(state, Ordering::Relaxed);
            CONT.store(cont, Ordering::Relaxed);
            LTC.store(turbo, Ordering::Relaxed);
        };
        if !shows(&plain, "type", "Mains\n") {
            return TestResult::Fail("manager supply must be Mains");
        }
        // AC_PRESENT is bit 0 of BatterySystemStateCont; POWER_NOT_GOOD
        // (bit 1) alone is not on-line.
        set(0, 0x0001, 0);
        if !shows(&plain, "online", "1\n") {
            return TestResult::Fail("AC_PRESENT must read on-line");
        }
        set(0, 0x0002, 0);
        if !shows(&plain, "online", "0\n") {
            return TestResult::Fail("only AC_PRESENT means on-line");
        }
        // Packs present (bits 0-3) but none charging: NONE, before the
        // LTC1760 register is ever consulted.
        set(0x000f, 0x0001, u32::MAX);
        if !shows(&plain, "charge_type", "N/A\n") || !shows(&ltc, "charge_type", "N/A\n") {
            return TestResult::Fail("no CHARGE bit must read N/A");
        }
        for (turbo, plain_kind, ltc_kind) in [
            (0x0080, "Trickle\n", "Fast\n"),
            (0x007f, "Trickle\n", "Trickle\n"),
        ] {
            set(0x0021, 0x0001, turbo);
            if !shows(&plain, "charge_type", plain_kind) || !shows(&ltc, "charge_type", ltc_kind) {
                return TestResult::Fail("charging is Trickle, Fast only with LTC1760 turbo");
            }
        }
        set(0x0021, u32::MAX, u32::MAX);
        if plain.attr_show_result("online") != Err(narf_power::power_supply_ext::eio())
            || ltc.attr_show_result("charge_type") != Err(narf_power::power_supply_ext::eio())
            || !shows(&plain, "charge_type", "Trickle\n")
        {
            return TestResult::Fail("a failed read must be an I/O error, not off-line");
        }
        set(0x0021, u32::MAX, 0x0080);
        if !shows(
            &ltc,
            "uevent",
            "POWER_SUPPLY_NAME=sbsm-0-000a\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_CHARGE_TYPE=Fast\n",
        ) {
            return TestResult::Fail("uevent must omit only the unreadable property");
        }
        set(0, 0x0001, 0);
        if !shows(
            &plain,
            "uevent",
            "POWER_SUPPLY_NAME=sbsm-0-000a\nPOWER_SUPPLY_TYPE=Mains\n\
             POWER_SUPPLY_ONLINE=1\nPOWER_SUPPLY_CHARGE_TYPE=N/A\n",
        ) {
            return TestResult::Fail("uevent must carry ONLINE and CHARGE_TYPE");
        }
        if !has_manager(ManagerKind::SystemManager)
            || !has_manager(ManagerKind::Selector(SelectorKind::Standalone))
            || has_manager(ManagerKind::Selector(SelectorKind::ChargerEmbedded))
            || has_manager(ManagerKind::None)
        {
            return TestResult::Fail("only a device at 0x0A is the SBS manager");
        }
        if !ltc1760_requested("quiet sbs.ltc1760=1")
            || ltc1760_requested("sbs.ltc1760=1 sbs.ltc1760=0")
            || ltc1760_requested("-- sbs.ltc1760=1")
            || ltc1760_requested("")
        {
            return TestResult::Fail("sbs.ltc1760=1 before -- opts in, last one wins");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_manager_mains);
}
