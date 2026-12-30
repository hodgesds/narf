// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
//! Read-only charger telemetry, independent of battery presence and selection.
//! Register layout: [SBS Forum, Smart Battery Charger Specification 1.1,
//! §§5.1.5–5.1.6](https://sbs-forum.org/specs/sbc110.pdf). Standard supply
//! properties follow Nicolas Saenz Julienne / Prodys S.L.'s
//! [Linux sbs-charger.c](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-charger.c).

use super::{
    IchSmbusTransport, SbsError, SbsTransport, ADDR_CHARGER, CHARGER_SPEC_INFO_SELECTOR_SUPPORT,
};
use alloc::{format, string::String};
use narf_filesystem::sysfs::{class_glue, kobject_add_attr, kobject_add_fallible_attr, Kobject};
use narf_lib::tcb_arena::TcbArc;

#[derive(Clone, Copy, Debug)]
pub(super) struct SpecInfo(pub(super) u16);

impl SpecInfo {
    pub(super) fn selector(self) -> bool {
        self.0 & CHARGER_SPEC_INFO_SELECTOR_SUPPORT != 0
    }
    fn revision(self) -> &'static str {
        match self.0 & 0xf {
            1 => "1.0",
            2 => "1.1",
            3 => "1.1+PEC",
            _ => "unknown",
        }
    }
}

const CMD_CHARGER_STATUS: u8 = 0x13;
const AC_PRESENT: u16 = 1 << 15;
const BATTERY_PRESENT: u16 = 1 << 14;
const CHARGE_INHIBITED: u16 = 1;

fn status_text(word: u16) -> &'static str {
    if word & BATTERY_PRESENT == 0 {
        "Not charging"
    } else if word & (AC_PRESENT | CHARGE_INHIBITED) == AC_PRESENT {
        "Charging"
    } else {
        "Discharging"
    }
}

fn attach(
    node: &TcbArc<Kobject>,
    info: SpecInfo,
    read: impl Fn() -> Result<u16, SbsError> + Copy + Send + Sync + 'static,
) {
    kobject_add_attr(node, "type", || String::from("Mains\n"));
    kobject_add_attr(node, "sbs_revision", move || {
        format!("{}\n", info.revision())
    });
    kobject_add_attr(node, "sbs_selector_support", move || {
        format!("{}\n", u8::from(info.selector()))
    });
    for name in [
        "online",
        "present",
        "status",
        "sbs_charger_level",
        "sbs_status_word",
    ] {
        kobject_add_fallible_attr(node, name, move || {
            let word = read().map_err(|_| narf_power::power_supply_ext::eio())?;
            Ok(match name {
                "online" => format!("{}\n", u8::from(word & AC_PRESENT != 0)),
                "present" => format!("{}\n", u8::from(word & BATTERY_PRESENT != 0)),
                "status" => format!("{}\n", status_text(word)),
                "sbs_charger_level" => String::from(match (word >> 4) & 3 {
                    1 => "2\n",
                    3 => "3\n",
                    _ => "unknown\n",
                }),
                _ => format!("0x{word:04x}\n"),
            })
        });
    }
    narf_filesystem::sysfs::kobject_add_uevent_attr(node, String::new());
    kobject_add_attr(node, "uevent", move || {
        let mut event = String::from("POWER_SUPPLY_NAME=sbs-charger\nPOWER_SUPPLY_TYPE=Mains\n");
        if let Ok(word) = read() {
            use core::fmt::Write as _;
            let _ = write!(
                event,
                "POWER_SUPPLY_ONLINE={}\nPOWER_SUPPLY_PRESENT={}\nPOWER_SUPPLY_STATUS={}\n",
                u8::from(word & AC_PRESENT != 0),
                u8::from(word & BATTERY_PRESENT != 0),
                status_text(word)
            );
        }
        event
    });
}

pub(super) fn publish(path: &str, info: SpecInfo) {
    const NAME: &str = "sbs-charger";
    let node = match narf_filesystem::sysfs::acpi_bus::acpi_device_kobj(path) {
        Some(parent) => class_glue::class_device_with_parent(&parent, "power_supply", NAME),
        None => class_glue::class_device_virtual("power_supply", NAME),
    };
    if let Some(node) = node {
        attach(&node, info, || {
            IchSmbusTransport.read_word(ADDR_CHARGER, CMD_CHARGER_STATUS)
        });
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_charger_properties() -> TestResult {
        static WORD: AtomicU32 = AtomicU32::new(0);
        let node = Kobject::new_root("test-charger");
        attach(&node, SpecInfo(0xfff3), || {
            u16::try_from(WORD.load(Ordering::Relaxed)).map_err(|_| SbsError::NotPresent)
        });
        let shows = |key: &str, value: &str| node.attr_show_result(key).as_deref() == Ok(value);
        if !shows("sbs_revision", "1.1+PEC\n")
            || !shows("sbs_selector_support", "1\n")
            || SpecInfo(1).revision() != "1.0"
            || SpecInfo(2).revision() != "1.1"
            || SpecInfo(0xf).revision() != "unknown"
            || SpecInfo(3).selector()
        {
            return TestResult::Fail("revision nibble and selector support must be independent");
        }
        for (word, online, present, status, level) in [
            (0x0010, "0\n", "0\n", "Not charging\n", "2\n"),
            (0xc030, "1\n", "1\n", "Charging\n", "3\n"),
            (0xc031, "1\n", "1\n", "Discharging\n", "3\n"),
            (0x4020, "0\n", "1\n", "Discharging\n", "unknown\n"),
            (0x8000, "1\n", "0\n", "Not charging\n", "unknown\n"),
        ] {
            WORD.store(word, Ordering::Relaxed);
            if !shows("online", online)
                || !shows("present", present)
                || !shows("status", status)
                || !shows("sbs_charger_level", level)
                || !shows("sbs_status_word", &format!("0x{word:04x}\n"))
            {
                return TestResult::Fail("live charger state mismatch");
            }
        }
        WORD.store(u32::MAX, Ordering::Relaxed);
        if node.attr_show_result("online") != Err(narf_power::power_supply_ext::eio())
            || !shows(
                "uevent",
                "POWER_SUPPLY_NAME=sbs-charger\nPOWER_SUPPLY_TYPE=Mains\n",
            )
        {
            return TestResult::Fail("failed read must not imply offline or stale status");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_charger_properties);
}
