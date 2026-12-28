// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Alexey Starikovskiy <astarikovskiy@suse.de>
// Copyright (C) 2004-2007 Vladimir Lebedev <vladimir.p.lebedev@intel.com>
// Copyright (C) 2001, 2002 Andy Grover <andrew.grover@intel.com>
// Copyright (C) 2001, 2002 Paul Diefenbaugh <paul.s.diefenbaugh@intel.com>
// Linux sources for portions of this file:
// - drivers/acpi/battery.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/acpi/battery.c
//   Original authors: Alexey Starikovskiy, Vladimir Lebedev, Andy Grover, Paul Diefenbaugh
// Linux kernel credits: see LICENSES.md.

//! ACPI battery DMI / firmware quirks — Linux `acpi_battery_quirks()`
//! and the battery DMI table (`drivers/acpi/battery.c`).
//!
//! Some firmware reports battery values that are wrong in a known,
//! recognisable way. Linux corrects them after every successful
//! `_BIX` / `_BIF` + `_BST` update, before any property is served;
//! [`apply`] does the same to a [`BatteryInfo`] / [`BatteryStatus`]
//! pair:
//!
//! - **Percentage capacity** (`ACPI_BATTERY_QUIRK_PERCENTAGE_CAPACITY`):
//!   a last-full capacity of exactly 100, an unknown present rate and a
//!   remaining capacity of 0..=100 mean the firmware reports a
//!   percentage, not a capacity. The last-full capacity becomes the
//!   design capacity and the remaining capacity that percentage of it.
//! - **ThinkPad mAh / mWh unit switch** (`ACPI_BATTERY_QUIRK_THINKPAD_MAH`):
//!   2010 / 2011 ThinkPads report charge units (mAh) on battery while the
//!   values stay in 10 mWh. Detected on a `LENOVO` system whose DMI
//!   product version starts with `ThinkPad` when an SMBIOS Portable
//!   Battery (type 22) design capacity is ten times the `_BIX` design
//!   capacity and not its energy (Linux `find_battery`); the design,
//!   last-full, warning and remaining capacities are then rescaled by
//!   `10000 / design_voltage`. The low capacity is left alone, as in
//!   Linux ("Curiously, design_capacity_low ... is correct").
//! - **Degraded full charge** (`ACPI_BATTERY_QUIRK_DEGRADED_FULL_CHARGE`):
//!   a battery whose last-full capacity has worn below its design
//!   capacity but whose remaining capacity still climbs past it on a
//!   full charge has the remaining capacity clamped to the last-full
//!   capacity, so it reads 100% and `Full`.
//! - **`_BIX` without its revision** (`battery_bix_broken_package`, DMI
//!   table entry for the NEC LZ750/LS): the firmware's `_BIX` package
//!   omits field 0, so it is decoded one field over
//!   ([`crate::battery::decode_bix_without_revision`]).
//!
//! The remaining Linux DMI-table entries change behaviour NARF does not
//! have: notification merging delays (NARF does not delay notifies), the
//! Cherry Trail PMIC bind check (NARF has none to skip), and the
//! "not charging" status for an idle battery (NARF's default already
//! reads `Not charging`). The AC-side `battery_ac_is_broken` quirk
//! belongs to the AC driver.
//!
//! # Differences from Linux
//!
//! - Linux keeps the quirk flags on the battery once set; here the
//!   detection runs on every reading, always against the raw firmware
//!   values, so a reading kept across a transient failure can never be
//!   adjusted twice. For the batteries the quirks target (a percentage
//!   battery never reports a rate; the ThinkPad test depends only on
//!   the info and DMI) the outcome is the same.
//! - Unknown values (`0xFFFF_FFFF`) are never scaled: Linux holds the
//!   capacities in `int`s, where the marker is -1 and its arithmetic
//!   produces garbage.
//! - The SMBIOS design-capacity multiplier (type 22 offset `0x15`) is
//!   read only when the structure's formatted area reaches it.
//!
//! Linux reference: drivers/acpi/battery.c::{acpi_battery_quirks,
//! find_battery, acpi_battery_is_degraded, acpi_battery_get_state,
//! bat_dmi_table}; drivers/firmware/dmi_scan.c::dmi_name_in_vendors.

use alloc::vec::Vec;

use narf_firmware_smbios::{DmiField, DmiIdent, RawStructure, RawTable};
use narf_lib::sync::OnceLock;

use crate::battery::{BatteryInfo, BatteryStatus};

/// `ACPI_BATTERY_VALUE_UNKNOWN`.
const UNKNOWN: u64 = 0xFFFF_FFFF;

/// SMBIOS `DMI_ENTRY_PORTABLE_BATTERY`.
const PORTABLE_BATTERY: u8 = 22;

/// Type 22 Design Capacity (WORD) offset in the formatted area.
const DESIGN_CAPACITY: usize = 0x0A;

/// Type 22 Design Capacity Multiplier (BYTE) offset (SMBIOS 2.2+).
const DESIGN_CAPACITY_MULTIPLIER: usize = 0x15;

/// `ACPI_BATTERY_CAPACITY_VALID`: neither zero nor unknown.
const fn capacity_valid(capacity: u64) -> bool {
    capacity != 0 && capacity != UNKNOWN
}

/// The platform identity the battery quirks consult: the DMI strings
/// Linux matches with `dmi_name_in_vendors` / `dmi_get_system_info` /
/// `bat_dmi_table`, and the SMBIOS Portable Battery design capacities
/// `find_battery` walks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatteryQuirkPlatform {
    /// `DMI_SYS_VENDOR`.
    pub sys_vendor: Option<Vec<u8>>,
    /// `DMI_BOARD_VENDOR`.
    pub board_vendor: Option<Vec<u8>>,
    /// `DMI_PRODUCT_NAME`.
    pub product_name: Option<Vec<u8>>,
    /// `DMI_PRODUCT_VERSION`.
    pub product_version: Option<Vec<u8>>,
    /// The design capacity of every SMBIOS Portable Battery (type 22)
    /// structure, multiplier applied: `find_battery`'s `dmi_capacity`.
    pub portable_battery_capacities: Vec<u64>,
}

impl BatteryQuirkPlatform {
    /// A platform with no DMI data: no quirk that needs DMI applies.
    pub const EMPTY: Self = Self {
        sys_vendor: None,
        board_vendor: None,
        product_name: None,
        product_version: None,
        portable_battery_capacities: Vec::new(),
    };

    /// Decode the quirk identity from an SMBIOS structure table.
    pub fn from_table(table: &RawTable) -> Self {
        let ident = DmiIdent::decode(table);
        let field = |field| ident.get(field).map(<[u8]>::to_vec);
        Self {
            sys_vendor: field(DmiField::SysVendor),
            board_vendor: field(DmiField::BoardVendor),
            product_name: field(DmiField::ProductName),
            product_version: field(DmiField::ProductVersion),
            portable_battery_capacities: table
                .structures_of_type(PORTABLE_BATTERY)
                .iter()
                .filter_map(portable_battery_capacity)
                .collect(),
        }
    }

    /// The boot SMBIOS table's identity, decoded once. Before the
    /// boot-time DMI scan has found a table — or on a machine without
    /// one — this is [`Self::EMPTY`], and is not cached, so a later
    /// call still sees the table.
    pub fn boot() -> &'static Self {
        static NONE: BatteryQuirkPlatform = BatteryQuirkPlatform::EMPTY;
        static BOOT: OnceLock<BatteryQuirkPlatform> = OnceLock::new();
        match narf_firmware_smbios::boot_table() {
            Some(table) => BOOT.get_or_init(|| Self::from_table(table)),
            None => &NONE,
        }
    }

    /// `dmi_name_in_vendors`: `name` occurs in the system or board
    /// vendor string.
    pub fn name_in_vendors(&self, name: &[u8]) -> bool {
        [&self.sys_vendor, &self.board_vendor]
            .into_iter()
            .any(|vendor| vendor.as_deref().is_some_and(|v| contains(v, name)))
    }

    /// The `acpi_battery_quirks` ThinkPad gate: a `LENOVO` vendor and a
    /// product version that starts with `ThinkPad`, case ignored
    /// (`strncasecmp(s, "ThinkPad", 8)`).
    pub fn is_thinkpad(&self) -> bool {
        const THINKPAD: &[u8] = b"ThinkPad";
        self.name_in_vendors(b"LENOVO")
            && self.product_version.as_deref().is_some_and(|version| {
                version.len() >= THINKPAD.len()
                    && version[..THINKPAD.len()].eq_ignore_ascii_case(THINKPAD)
            })
    }

    /// `bat_dmi_table`'s `battery_bix_broken_package` entry: the NEC
    /// LZ750/LS (`DMI_MATCH(DMI_SYS_VENDOR, "NEC")`,
    /// `DMI_MATCH(DMI_PRODUCT_NAME, "PC-LZ750LS")`), whose `_BIX`
    /// package lacks its revision field.
    pub fn bix_broken_package(&self) -> bool {
        let matches = |field: &Option<Vec<u8>>, name: &[u8]| {
            field.as_deref().is_some_and(|value| contains(value, name))
        };
        matches(&self.sys_vendor, b"NEC") && matches(&self.product_name, b"PC-LZ750LS")
    }

    /// Linux `find_battery` over every Portable Battery structure: the
    /// ThinkPad quirk applies when one structure's design capacity is
    /// ten times the `_BIX` design capacity (10 mWh units) and is not
    /// the design energy (`design_capacity * design_voltage / 1000`).
    fn thinkpad_mah_battery(&self, info: &BatteryInfo) -> bool {
        let energy = info.design_capacity.saturating_mul(info.design_voltage) / 1000;
        let tenfold = info.design_capacity.saturating_mul(10);
        self.portable_battery_capacities
            .iter()
            .any(|&dmi_capacity| energy != dmi_capacity && tenfold == dmi_capacity)
    }
}

/// `strstr` on DMI bytes. An empty needle matches.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// One Portable Battery structure's `dmi_capacity`: the Design Capacity
/// word times the Design Capacity Multiplier when the structure has one.
/// `None` when the formatted area does not reach the Design Capacity.
fn portable_battery_capacity(structure: &RawStructure<'_>) -> Option<u64> {
    let formatted = structure.formatted();
    let capacity = u16::from_le_bytes([
        *formatted.get(DESIGN_CAPACITY)?,
        *formatted.get(DESIGN_CAPACITY + 1)?,
    ]);
    let multiplier = formatted
        .get(DESIGN_CAPACITY_MULTIPLIER)
        .copied()
        .unwrap_or(1);
    Some(u64::from(capacity) * u64::from(multiplier))
}

/// Which quirks [`apply`] found and applied to one reading.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BatteryQuirks {
    /// `ACPI_BATTERY_QUIRK_PERCENTAGE_CAPACITY`.
    pub percentage_capacity: bool,
    /// `ACPI_BATTERY_QUIRK_THINKPAD_MAH`.
    pub thinkpad_mah: bool,
    /// `ACPI_BATTERY_QUIRK_DEGRADED_FULL_CHARGE`.
    pub degraded_full_charge: bool,
}

/// Linux `acpi_battery_quirks()` (with the `acpi_battery_get_state`
/// follow-ups it implies) on one raw firmware reading: detect each
/// quirk in Linux's order and correct `info` / `status` in place.
/// Returns what was found. Call it only with values read straight from
/// the firmware — never on an already corrected pair — and only when
/// both reads succeeded, as Linux runs the quirks only after a
/// successful update.
pub fn apply(
    info: &mut BatteryInfo,
    status: &mut BatteryStatus,
    platform: &BatteryQuirkPlatform,
) -> BatteryQuirks {
    let mut quirks = BatteryQuirks::default();

    // Capacity reported as a percentage: full = design, now = now% of
    // it. A battery with no valid design capacity is left as reported
    // rather than scaled by the unknown marker.
    if info.last_full_charge == 100
        && status.present_rate == UNKNOWN
        && status.remaining_capacity <= 100
        && capacity_valid(info.design_capacity)
    {
        quirks.percentage_capacity = true;
        info.last_full_charge = info.design_capacity;
        status.remaining_capacity = status
            .remaining_capacity
            .saturating_mul(info.last_full_charge)
            / 100;
    }

    // ThinkPad mAh <-> mWh unit switch: values in 10 mWh while the unit
    // says mAh; rescale by 10000 / design_voltage (mV).
    if info.power_unit == 1 && platform.is_thinkpad() && platform.thinkpad_mah_battery(info) {
        quirks.thinkpad_mah = true;
        let voltage = info.design_voltage;
        if voltage != 0 && voltage != UNKNOWN {
            let rescale = |capacity: u64| {
                if capacity == UNKNOWN {
                    capacity
                } else {
                    capacity.saturating_mul(10_000) / voltage
                }
            };
            info.design_capacity = rescale(info.design_capacity);
            info.last_full_charge = rescale(info.last_full_charge);
            info.design_capacity_warning = rescale(info.design_capacity_warning);
            status.remaining_capacity = rescale(status.remaining_capacity);
        }
    }

    // Worn battery whose remaining capacity overshoots its last-full
    // capacity on a full charge (`acpi_battery_is_degraded`).
    if capacity_valid(info.last_full_charge)
        && capacity_valid(info.design_capacity)
        && info.last_full_charge < info.design_capacity
        && status.remaining_capacity != UNKNOWN
        && status.remaining_capacity > info.last_full_charge
    {
        quirks.degraded_full_charge = true;
        status.remaining_capacity = info.last_full_charge;
    }

    quirks
}

// ── Tests ───────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use crate::battery::{decode_bix, decode_bix_without_revision, BatteryStateBits};
    use alloc::string::ToString;
    use alloc::vec;
    use narf_aml::Value;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn info(power_unit: u64, design: u64, full: u64, voltage: u64) -> BatteryInfo {
        BatteryInfo {
            revision: 0,
            power_unit,
            design_capacity: design,
            last_full_charge: full,
            technology: 1,
            design_voltage: voltage,
            design_capacity_warning: design / 10,
            design_capacity_low: design / 20,
            cycle_count: UNKNOWN,
            measurement_accuracy: UNKNOWN,
            max_sampling_time_ms: UNKNOWN,
            min_sampling_time_ms: UNKNOWN,
            max_averaging_interval_ms: UNKNOWN,
            min_averaging_interval_ms: UNKNOWN,
            capacity_granularity_1: 1,
            capacity_granularity_2: 1,
            model_number: "M".to_string(),
            serial_number: "S".to_string(),
            battery_type: "LION".to_string(),
            oem_info: "OEM".to_string(),
        }
    }

    fn status(rate: u64, remaining: u64) -> BatteryStatus {
        BatteryStatus {
            state: BatteryStateBits::DISCHARGING,
            present_rate: rate,
            remaining_capacity: remaining,
            present_voltage: 11_100,
        }
    }

    fn thinkpad() -> BatteryQuirkPlatform {
        BatteryQuirkPlatform {
            sys_vendor: Some(b"LENOVO".to_vec()),
            board_vendor: Some(b"LENOVO".to_vec()),
            product_name: Some(b"4290W4H".to_vec()),
            product_version: Some(b"ThinkPad X220".to_vec()),
            // 56 Wh in 10 mWh units: ten times the _BIX design capacity.
            portable_battery_capacities: vec![56_000],
        }
    }

    /// #2744: a battery that reports a percentage reads as a 100 mWh
    /// battery without the quirk; Linux turns it into a share of the
    /// design capacity.
    fn smoke_battery_quirk_percentage_capacity() -> TestResult {
        let platform = BatteryQuirkPlatform::EMPTY;
        let mut i = info(0, 50_000, 100, 11_100);
        let mut s = status(UNKNOWN, 57);
        let quirks = apply(&mut i, &mut s, &platform);
        if !quirks.percentage_capacity || quirks.thinkpad_mah || quirks.degraded_full_charge {
            return TestResult::Fail("percentage battery not detected as only that quirk");
        }
        if i.last_full_charge != 50_000 || s.remaining_capacity != 28_500 {
            return TestResult::Fail("percentage battery not rescaled to its design capacity");
        }
        // A known rate, a full charge other than 100 or a remaining
        // capacity above 100 is a real capacity (the last case is then
        // a degraded battery, clamped to 100 by the next quirk).
        for (full, rate, remaining) in
            [(100, 1_000, 57), (47_000, UNKNOWN, 57), (100, UNKNOWN, 101)]
        {
            let mut i = info(0, 50_000, full, 11_100);
            let mut s = status(rate, remaining);
            if apply(&mut i, &mut s, &platform).percentage_capacity
                || i.last_full_charge != full
                || s.remaining_capacity != remaining.min(full)
            {
                return TestResult::Fail("a real capacity was read as a percentage");
            }
        }
        // No valid design capacity: left as reported, never scaled by
        // the unknown marker.
        let mut i = info(0, UNKNOWN, 100, 11_100);
        let mut s = status(UNKNOWN, 57);
        if apply(&mut i, &mut s, &platform).percentage_capacity || s.remaining_capacity != 57 {
            return TestResult::Fail("percentage battery scaled by an unknown design capacity");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery_quirks",
        smoke_battery_quirk_percentage_capacity
    );

    /// #2744: 2010/2011 ThinkPads report mAh while the values are in
    /// 10 mWh; Linux rescales them by 10000 / design_voltage.
    fn smoke_battery_quirk_thinkpad_unit_switch() -> TestResult {
        let platform = thinkpad();
        let mut i = info(1, 5_600, 5_000, 11_100);
        let mut s = status(1_000, 2_500);
        let quirks = apply(&mut i, &mut s, &platform);
        if !quirks.thinkpad_mah {
            return TestResult::Fail("ThinkPad mAh battery not detected");
        }
        // 5600 * 10000 / 11100 = 5045, 5000 -> 4504, 560 -> 504,
        // 2500 -> 2252; the low capacity is untouched, as in Linux.
        if i.design_capacity != 5_045
            || i.last_full_charge != 4_504
            || i.design_capacity_warning != 504
            || i.design_capacity_low != 280
            || s.remaining_capacity != 2_252
        {
            return TestResult::Fail("ThinkPad mAh values not rescaled by 10000/design_voltage");
        }
        // Not a ThinkPad, an energy battery, or a DMI capacity that is
        // the real design energy (5600 mAh * 11.1 V = 62160 mWh): no quirk.
        let not_thinkpad = BatteryQuirkPlatform {
            product_version: Some(b"IdeaPad 5".to_vec()),
            ..thinkpad()
        };
        let other_vendor = BatteryQuirkPlatform {
            sys_vendor: Some(b"Dell Inc.".to_vec()),
            board_vendor: Some(b"Dell Inc.".to_vec()),
            ..thinkpad()
        };
        let real_energy = BatteryQuirkPlatform {
            portable_battery_capacities: vec![62_160],
            ..thinkpad()
        };
        for (platform, unit) in [
            (&not_thinkpad, 1),
            (&other_vendor, 1),
            (&real_energy, 1),
            (&BatteryQuirkPlatform::EMPTY, 1),
            (&thinkpad(), 0),
        ] {
            let mut i = info(unit, 5_600, 5_000, 11_100);
            let mut s = status(1_000, 2_500);
            if apply(&mut i, &mut s, platform).thinkpad_mah
                || i.design_capacity != 5_600
                || s.remaining_capacity != 2_500
            {
                return TestResult::Fail("ThinkPad unit quirk applied outside its match");
            }
        }
        // The product-version prefix is compared case-insensitively;
        // an unknown remaining capacity stays unknown.
        let lower = BatteryQuirkPlatform {
            product_version: Some(b"thinkpad T410".to_vec()),
            ..thinkpad()
        };
        let mut i = info(1, 5_600, 5_000, 11_100);
        let mut s = status(1_000, UNKNOWN);
        if !apply(&mut i, &mut s, &lower).thinkpad_mah || s.remaining_capacity != UNKNOWN {
            return TestResult::Fail("ThinkPad match or unknown remaining capacity mishandled");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery_quirks",
        smoke_battery_quirk_thinkpad_unit_switch
    );

    /// #2744: a worn battery that reports its design capacity as
    /// remaining on a full charge is clamped to its last-full capacity.
    fn smoke_battery_quirk_degraded_full_charge() -> TestResult {
        let platform = BatteryQuirkPlatform::EMPTY;
        let mut i = info(0, 50_000, 40_000, 11_100);
        let mut s = status(0, 50_000);
        if !apply(&mut i, &mut s, &platform).degraded_full_charge
            || s.remaining_capacity != 40_000
            || i.last_full_charge != 40_000
        {
            return TestResult::Fail("degraded battery remaining capacity not clamped");
        }
        // Below the last-full capacity, an unknown remaining capacity,
        // or a battery that is not degraded: untouched.
        for (full, remaining) in [(40_000, 39_000), (40_000, UNKNOWN), (50_000, 50_000)] {
            let mut i = info(0, 50_000, full, 11_100);
            let mut s = status(0, remaining);
            if apply(&mut i, &mut s, &platform).degraded_full_charge
                || s.remaining_capacity != remaining
            {
                return TestResult::Fail("degraded clamp applied outside its condition");
            }
        }
        // An unknown last-full capacity is not degraded.
        let mut i = info(0, 50_000, UNKNOWN, 11_100);
        let mut s = status(0, 45_000);
        if apply(&mut i, &mut s, &platform).degraded_full_charge || s.remaining_capacity != 45_000 {
            return TestResult::Fail("unknown last-full capacity counted as degraded");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery_quirks",
        smoke_battery_quirk_degraded_full_charge
    );

    /// Append one SMBIOS structure: header, formatted body, string set.
    fn push(table: &mut Vec<u8>, kind: u8, handle: u16, body: &[u8], strings: &[&[u8]]) {
        table.push(kind);
        table.push((4 + body.len()) as u8);
        table.extend_from_slice(&handle.to_le_bytes());
        table.extend_from_slice(body);
        for string in strings {
            table.extend_from_slice(string);
            table.push(0);
        }
        if strings.is_empty() {
            table.push(0);
        }
        table.push(0);
    }

    /// The quirk identity comes from the SMBIOS table the way Linux's
    /// DMI layer reads it, and the ThinkPad detection consults the
    /// type-22 capacity with its multiplier.
    fn smoke_battery_quirk_platform_from_smbios() -> TestResult {
        let mut table = Vec::new();
        // Type 1 (System): manufacturer, product name, version.
        push(
            &mut table,
            1,
            0x0100,
            &[1, 2, 3, 0],
            &[b"LENOVO", b"4290W4H", b"ThinkPad X220"],
        );
        // Type 22 (Portable Battery), SMBIOS 2.2 length 0x1A: design
        // capacity 5600 x multiplier 10.
        let mut battery = [0u8; 0x1A - 4];
        battery[DESIGN_CAPACITY - 4..DESIGN_CAPACITY - 2].copy_from_slice(&5_600u16.to_le_bytes());
        battery[DESIGN_CAPACITY_MULTIPLIER - 4] = 10;
        push(&mut table, PORTABLE_BATTERY, 0x1600, &battery, &[]);
        // A pre-2.2 type 22 (length 0x10) has no multiplier.
        let mut short = [0u8; 0x10 - 4];
        short[DESIGN_CAPACITY - 4..DESIGN_CAPACITY - 2].copy_from_slice(&4_400u16.to_le_bytes());
        push(&mut table, PORTABLE_BATTERY, 0x1601, &short, &[]);
        // A type 22 too short to carry a design capacity is skipped.
        push(&mut table, PORTABLE_BATTERY, 0x1602, &[0, 0, 0, 0], &[]);
        push(&mut table, 127, 0x7F00, &[], &[]);
        let platform = BatteryQuirkPlatform::from_table(&RawTable::from_bytes(table, 0));
        if platform.sys_vendor.as_deref() != Some(&b"LENOVO"[..])
            || platform.product_name.as_deref() != Some(&b"4290W4H"[..])
            || platform.product_version.as_deref() != Some(&b"ThinkPad X220"[..])
            || platform.board_vendor.is_some()
        {
            return TestResult::Fail("DMI identity strings mis-decoded for the battery quirks");
        }
        if platform.portable_battery_capacities != [56_000, 4_400] {
            return TestResult::Fail("SMBIOS portable battery capacities mis-decoded");
        }
        if !platform.is_thinkpad() || platform.bix_broken_package() {
            return TestResult::Fail("DMI quirk matches wrong for a ThinkPad");
        }
        let mut i = info(1, 5_600, 5_000, 11_100);
        let mut s = status(1_000, 2_500);
        if !apply(&mut i, &mut s, &platform).thinkpad_mah {
            return TestResult::Fail("ThinkPad quirk not detected from the SMBIOS table");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery_quirks",
        smoke_battery_quirk_platform_from_smbios
    );

    /// The NEC LZ750/LS `_BIX` lacks its revision field; the DMI table
    /// entry has it decoded one field over.
    fn smoke_battery_quirk_bix_broken_package() -> TestResult {
        let nec = BatteryQuirkPlatform {
            sys_vendor: Some(b"NEC".to_vec()),
            product_name: Some(b"PC-LZ750LS".to_vec()),
            ..BatteryQuirkPlatform::EMPTY
        };
        if !nec.bix_broken_package() || nec.is_thinkpad() {
            return TestResult::Fail("NEC LZ750/LS DMI match failed");
        }
        let other = BatteryQuirkPlatform {
            product_name: Some(b"PC-LZ550LS".to_vec()),
            ..nec.clone()
        };
        if other.bix_broken_package() {
            return TestResult::Fail("broken-_BIX quirk matched another product");
        }
        // _BIX fields 1..=19 with field 0 (revision) missing.
        let mut fields = vec![
            Value::Integer(0),      // power_unit
            Value::Integer(50_000), // design_capacity
            Value::Integer(47_000), // last_full_charge
            Value::Integer(1),      // technology
            Value::Integer(12_000), // design_voltage
            Value::Integer(5_000),  // warning
            Value::Integer(2_500),  // low
            Value::Integer(312),    // cycle_count
        ];
        // measurement accuracy, sampling / averaging times, granularity 1
        fields.resize(fields.len() + 6, Value::Integer(0));
        fields.push(Value::Integer(100)); // capacity_granularity_2
        for text in ["Model-X", "SN-1", "LIon", "NEC"] {
            fields.push(Value::String(narf_aml::SharedString::from(text)));
        }
        let package = Value::Package(narf_aml::shared_vec_of(fields));
        if decode_bix(&package) != Err(crate::battery::BatteryError::PackageTooShort) {
            return TestResult::Fail("a 19-field _BIX decoded without the quirk");
        }
        let Ok(decoded) = decode_bix_without_revision(&package) else {
            return TestResult::Fail("revision-less _BIX rejected under the quirk");
        };
        if decoded.revision != 0
            || decoded.design_capacity != 50_000
            || decoded.last_full_charge != 47_000
            || decoded.design_voltage != 12_000
            || decoded.cycle_count != 312
            || decoded.capacity_granularity_2 != 100
            || decoded.model_number != "Model-X"
            || decoded.oem_info != "NEC"
        {
            return TestResult::Fail("revision-less _BIX fields decoded at the wrong offsets");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery_quirks",
        smoke_battery_quirk_bix_broken_package
    );
}
