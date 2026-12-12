// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Control Method Battery driver — clean-room.
//!
//! Spec: ACPI 6.5 §10.2 Control Method Batteries.
//!   <https://uefi.org/specs/ACPI/>
//!
//! Walks the AML namespace for `PNP0C0A` (Control Method Battery)
//! devices and registers one `AcpiBattery` per device. Live state
//! (charge level, charging flag) is sourced from the AML
//! `_BST` method on each call; the last-full-charge denominator
//! for `capacity_percent()` comes from the shared info path
//! (`narf_power::battery::BatteryDevice::info`: `_BIX` first,
//! `_BIF` fallback — Refs #2725), so a `_BIX`-only firmware
//! populates the denominator exactly like a `_BIF`-only one
//! instead of falling back to the fabricated 100/50.
//!
//! `_BST` returns `Package(4)` of integers (ACPI 6.5 §10.2.2.6):
//!     0  Battery State           bit0=discharging, bit1=charging,
//!                                 bit2=critical
//!     1  Present Rate            mA or mW
//!     2  Remaining Capacity      mAh or mWh
//!     3  Present Voltage         mV
//!
//! Static info comes from `_BIX` (`Package(20)`, ACPI 6.5
//! §10.2.2.2) with `_BIF` fallback (`Package(13)`, §10.2.2.1) —
//! see `narf_power::battery::decode_bix` / `decode_bif` for the
//! field layouts.

use alloc::string::String;
use alloc::sync::Arc;

use narf_aml::eval::evaluate_method;
use narf_aml::{find_all_devices_by_hid, Value};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::battery::BatteryDevice;
use narf_power::{register_source, PowerSource, PowerSourceType};

/// Per-battery state pulled at init time. The full-charge capacity
/// is the denominator for `capacity_percent`; we cache it in a
/// `IrqSafeSpinLock` rather than `AtomicU64` because a future
/// resample (post charge cycle) wants to refresh it without
/// reordering vs the path string.
#[derive(Debug)]
pub struct AcpiBattery {
    /// Fully-qualified namespace path of the battery device, e.g.
    /// `"\\_SB.PCI0.LPC0.EC0.BAT0"`. `_BST` / `_BIX` / `_BIF` are
    /// evaluated against `<path>._BST` / `<path>._BIX` /
    /// `<path>._BIF`.
    path: String,
    /// `LastFullChargeCapacity` from the shared info path
    /// (`_BIX` first, `_BIF` fallback); the units (mAh vs mWh)
    /// are determined by the info's PowerUnit but cancel in the
    /// percentage ratio so we don't need to keep them.
    /// `0` means "neither `_BIX` nor `_BIF` yielded info — fall
    /// back to design capacity-based heuristic" (which we don't
    /// have either, so we just report 100% if charging / 50%
    /// otherwise; that fabrication is #2728's scope).
    full_capacity: IrqSafeSpinLock<u64>,
    /// `DesignCapacity` from the same info path; the denominator
    /// fallback when `LastFullChargeCapacity` is unknown (Linux
    /// `acpi_battery_get_property`, drivers/acpi/battery.c).
    design_capacity: IrqSafeSpinLock<u64>,
    /// Static name leaked once per battery so the `&'static str`
    /// PowerSource API is honoured. `BAT0`, `BAT1`, ... per device
    /// index — readable enough for the boot log without needing
    /// per-instance namespace inspection.
    name: &'static str,
}

impl AcpiBattery {
    fn new(path: String, name: &'static str) -> Self {
        Self {
            path,
            full_capacity: IrqSafeSpinLock::new(0),
            design_capacity: IrqSafeSpinLock::new(0),
            name,
        }
    }

    /// Evaluate `<path>._BST` and return the raw 4-tuple. `None` if
    /// the method is missing or returned the wrong shape, and when
    /// `_STA` does not report the battery installed: Linux reads a
    /// battery's state only while it is present
    /// (`acpi_battery_get_property`, drivers/acpi/battery.c), so a
    /// pulled battery reads as unknown, never as its last state.
    fn read_bst(&self) -> Option<[u64; 4]> {
        let bat = BatteryDevice {
            path: self.path.clone(),
        };
        if bat.present() != Ok(true) {
            return None;
        }
        let mut method = self.path.clone();
        method.push_str("._BST");
        let v = evaluate_method(&method, &[]).ok()?;
        let pkg = match v {
            Value::Package(p) => p,
            _ => return None,
        };
        if pkg.len() < 4 {
            return None;
        }
        Some([
            pkg[0].as_integer(),
            pkg[1].as_integer(),
            pkg[2].as_integer(),
            pkg[3].as_integer(),
        ])
    }

    /// Refresh `full_capacity` from the shared info path
    /// (`_BIX` first, `_BIF` fallback). Called at init; any
    /// caller can re-invoke after a known charge-cycle event.
    /// A `0` / `0xFFFF_FFFF` last-full-charge is "unknown" and
    /// leaves the cached value untouched rather than caching a
    /// denominator that would divide every later poll by zero.
    pub fn refresh_full_capacity(&self) {
        let bat = BatteryDevice {
            path: self.path.clone(),
        };
        if let Ok(info) = bat.info() {
            let full = info.last_full_charge;
            if full != 0 && full != 0xFFFF_FFFF {
                *self.full_capacity.lock() = full;
            }
            let design = info.design_capacity;
            if design != 0 && design != 0xFFFF_FFFF {
                *self.design_capacity.lock() = design;
            }
        }
    }
}

impl PowerSource for AcpiBattery {
    fn source_type(&self) -> PowerSourceType {
        PowerSourceType::Battery
    }

    fn capacity_percent(&self) -> u8 {
        let bst = match self.read_bst() {
            Some(b) => b,
            None => return 0,
        };
        let remaining = bst[2];
        if *self.full_capacity.lock() == 0 && *self.design_capacity.lock() == 0 {
            // No info yet: the battery may have been absent at init and
            // inserted since. Linux reads the info on (re-)insertion.
            self.refresh_full_capacity();
        }
        let mut full = *self.full_capacity.lock();
        if full == 0 {
            // Linux falls back to design capacity when the last-full
            // capacity is unknown.
            full = *self.design_capacity.lock();
        }
        if full == 0 || remaining == 0xFFFF_FFFF {
            // No usable denominator or an unknown remaining value: report
            // 0 ("unknown") instead of inventing 100%/50% (#2728). The
            // sysfs `capacity` attribute returns an error in this case.
            return 0;
        }
        // Round to nearest like Linux's DIV_ROUND_CLOSEST_ULL.
        let pct = remaining.saturating_mul(100).saturating_add(full / 2) / full;
        pct.min(100) as u8
    }

    fn is_charging(&self) -> bool {
        match self.read_bst() {
            Some(bst) => (bst[0] & 0x02) != 0, // bit 1 = charging
            None => false,
        }
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// Stage::Subsys init. Scans the AML namespace for PNP0C0A
/// (Control Method Battery) devices and registers a `PowerSource`
/// for each. No-op when no batteries are present (desktop /
/// virtual host without battery). A source whose battery `_STA`
/// reports absent reads as unknown until the battery is inserted.
pub fn init() {
    // The static-name set lets us keep `PowerSource::name -> &'static
    // str` while still exposing one slot per detected battery. Most
    // laptops have one battery; bumping past 4 is unheard-of so the
    // small fixed table is fine.
    const NAMES: &[&str] = &["BAT0", "BAT1", "BAT2", "BAT3"];
    let devices = find_all_devices_by_hid("PNP0C0A");
    for (i, dev) in devices.iter().enumerate() {
        let name: &'static str = NAMES.get(i).copied().unwrap_or("BATX");
        let bat = Arc::new(AcpiBattery::new(dev.path.clone(), name));
        bat.refresh_full_capacity();
        register_source(bat);
    }
}
