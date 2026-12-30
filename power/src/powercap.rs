// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/powercap/intel-rapl`: the RAPL power zones of
//! drivers/powercap/intel_rapl_msr.c (Intel and AMD) in the powercap class
//! of drivers/powercap/powercap_sys.c.
//!
//! ```text
//! /sys/devices/virtual/powercap/intel-rapl/       control type: `enabled`
//!     intel-rapl:0/                               "package-0"
//!         intel-rapl:0:<n>/                       core, uncore, dram (hex ids, in that order)
//!     intel-rapl:1/                               "psys", when the platform counts it
//! /sys/class/powercap/<each of them>              -> the device above
//! ```
//!
//! A zone carries `name`, `energy_uj` (0400), `max_energy_range_uj`,
//! `enabled` and, per valid power limit, `constraint_<i>_{power_limit_uw,
//! time_window_us, name, max_power_uw}` (`create_power_zone_common_attributes`,
//! `create_constraints`). Every value is read from its MSR on each access
//! and converted with the units of the RAPL unit MSR as
//! `rapl_default_check_unit` / `rapl_unit_xlate` do: energy in picojoules,
//! so `energy_uj` keeps Linux's precision rather than the whole-µJ unit of
//! [`crate::rapl`], whose MSR map this module shares.
//!
//! Gaps against Linux (each `// LINUX-GAP` below):
//! - NARF does not program RAPL limits. `enabled`, `power_limit_uw` and
//!   `time_window_us` keep their 0644 mode, but a store fails the way Linux
//!   fails one on a BIOS-locked limit (ENOSYS / ENODATA).
//! - The MSRs are read on the CPU that runs the read, not on the package's
//!   lead CPU (`rdmsrq_safe_on_cpu`). Only package 0 is published, and the
//!   AMD core zone (`MSR_AMD_CORE_ENERGY_STATUS`, a per-core counter) is
//!   left out because successive reads could come from different cores.
//! - Silvermont / Airmont Atoms (`rapl_check_unit_atom`) are not covered,
//!   nor is the Sapphire / Emerald Rapids psys layout (`spr_psys_bits`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_arch::x86_64::microcode::Vendor;
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_attr_mode, kobject_add_fallible_attr,
    kobject_add_uevent_attr, kobject_add_writable_attr, Kobject,
};
use narf_filesystem::FsError;

use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use crate::rapl::{
    MSR_DRAM_ENERGY_STATUS, MSR_PKG_ENERGY_STATUS, MSR_PKG_POWER_INFO, MSR_PP0_ENERGY_STATUS,
    MSR_PP1_ENERGY_STATUS, MSR_RAPL_POWER_UNIT,
};

const MSR_VR_CURRENT_CONFIG: u32 = 0x601;
const MSR_PKG_POWER_LIMIT: u32 = 0x610;
const MSR_DRAM_POWER_LIMIT: u32 = 0x618;
const MSR_DRAM_POWER_INFO: u32 = 0x61C;
const MSR_PP0_POWER_LIMIT: u32 = 0x638;
const MSR_PP1_POWER_LIMIT: u32 = 0x640;
const MSR_PLATFORM_ENERGY_STATUS: u32 = 0x64D;
const MSR_PLATFORM_POWER_LIMIT: u32 = 0x65C;
const MSR_AMD_RAPL_POWER_UNIT: u32 = 0xC001_0299;
const MSR_AMD_PKG_ENERGY_STATUS: u32 = 0xC001_029B;

/// The control type's name (`powercap_register_control_type`).
const CONTROL_TYPE: &str = "intel-rapl";
/// `ENERGY_STATUS_MASK`: the energy counters are 32 bits wide.
const ENERGY_STATUS_MASK: u64 = 0xFFFF_FFFF;
/// `ENERGY_UNIT_SCALE`: picojoules per powercap microjoule, over 1000.
const ENERGY_UNIT_SCALE: u64 = 1000;

/// An MSR read that answers `None` where `rdmsrq_safe_on_cpu` fails.
pub type ReadMsr = fn(u32) -> Option<u64>;

/// The `rapl_defaults` a CPU gets in `rapl_ids`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defaults {
    /// `rapl_defaults_core`.
    Core,
    /// `rapl_defaults_core_pl4` / `_core_pl4_pmu`: PL4 in `MSR_VR_CURRENT_CONFIG`.
    CorePl4,
    /// `rapl_defaults_hsw_server`: DRAM counts in 15.3 µJ.
    HswServer,
    /// `rapl_defaults_spr_server`; its psys zone is not published.
    SprServer,
    /// `rapl_defaults_amd`.
    Amd,
}

/// `rapl_ids` (intel_rapl_msr.c) for `vendor` / `family` / `model`.
pub fn defaults_for(vendor: Vendor, family: u32, model: u32) -> Option<Defaults> {
    use Defaults::*;
    match (vendor, family) {
        (Vendor::Amd, 0x17 | 0x19 | 0x1A) => Some(Amd),
        (Vendor::Intel, 18) => matches!(model, 0x01 | 0x03).then_some(CorePl4),
        (Vendor::Intel, 6) => match model {
            0x2A | 0x2D | 0x3A | 0x3E | 0x3C | 0x45 | 0x46 | 0x3D | 0x47 | 0x56 | 0x5E | 0x4E
            | 0x8E | 0x9E | 0x66 | 0x7D | 0x9D | 0xA6 | 0xA5 | 0x8D | 0xA7 | 0xBF | 0xD7 | 0xBD
            | 0xC6 | 0x8A | 0x5C | 0x7A | 0x5F | 0x96 | 0x86 | 0x9C => Some(Core),
            0x7E | 0x8C | 0x97 | 0x9A | 0xBE | 0xB7 | 0xBA | 0xAC | 0xAA | 0xCC | 0xE5 | 0xD5
            | 0xC5 | 0xB5 => Some(CorePl4),
            0x3F | 0x4F | 0x55 | 0x6A | 0x6C | 0x57 | 0x85 => Some(HswServer),
            0x8F | 0xCF => Some(SprServer),
            // LINUX-GAP: Silvermont, Airmont, Merrifield and Moorefield
            // (0x37, 0x4C, 0x4A, 0x5A) decode their units with
            // `rapl_check_unit_atom`, which NARF does not do.
            _ => None,
        },
        _ => None,
    }
}

/// `x86_family` / `x86_model` of CPUID(1).EAX.
fn family_model() -> (u32, u32) {
    // SAFETY: CPUID leaf 1 exists on every x86_64 CPU.
    let (eax, _, _, _) = unsafe { narf_arch::x86_64::cpuid::cpuid(1, 0) };
    let base = (eax >> 8) & 0xF;
    let family = if base == 0xF {
        base + ((eax >> 20) & 0xFF)
    } else {
        base
    };
    let mut model = (eax >> 4) & 0xF;
    if family >= 6 {
        model |= ((eax >> 16) & 0xF) << 4;
    }
    (family, model)
}

/// A power limit (`enum rapl_power_limit` order is the constraint order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pl {
    Pl1,
    Pl2,
    Pl4,
}

impl Pl {
    /// `pl_names`.
    fn name(self) -> &'static str {
        match self {
            Pl::Pl1 => "long_term",
            Pl::Pl2 => "short_term",
            Pl::Pl4 => "peak_power",
        }
    }
}

/// `rapl_default_check_unit`: µW, pJ and µs per raw unit.
#[derive(Clone, Copy, Debug)]
struct Units {
    power_uw: u64,
    energy_pj: u64,
    time_us: u64,
}

impl Units {
    fn decode(raw: u64) -> Self {
        Units {
            power_uw: 1_000_000u64 >> (raw & 0xF),
            energy_pj: (ENERGY_UNIT_SCALE * 1_000_000) >> ((raw >> 8) & 0x1F),
            time_us: 1_000_000u64 >> ((raw >> 16) & 0xF),
        }
    }
}

/// One RAPL domain (`struct rapl_domain`) and its registers.
struct Domain {
    name: TcbString,
    status: u32,
    limit: Option<u32>,
    info: Option<u32>,
    pl4: Option<u32>,
    units: Units,
    /// The power limits `rapl_detect_powerlimit` kept, in constraint order.
    pls: TcbVec<Pl>,
    pl1_locked: bool,
    read: ReadMsr,
}

impl Domain {
    fn field(&self, reg: Option<u32>, shift: u32, bits: u32) -> Option<u64> {
        Some(((self.read)(reg?)? >> shift) & ((1u64 << bits) - 1))
    }

    /// `get_energy_counter`, in µJ.
    fn energy_uj(&self) -> Option<u64> {
        let raw = (self.read)(self.status)? & ENERGY_STATUS_MASK;
        Some(raw * self.units.energy_pj / ENERGY_UNIT_SCALE)
    }

    /// `get_max_energy_counter`.
    fn max_energy_range_uj(&self) -> u64 {
        ENERGY_STATUS_MASK * self.units.energy_pj / ENERGY_UNIT_SCALE
    }

    /// `get_domain_enable`: PL1's enable bit, false when PL1 is locked or
    /// cannot be read.
    fn enabled(&self) -> bool {
        self.pls.contains(&Pl::Pl1) && !self.pl1_locked && self.field(self.limit, 15, 1) == Some(1)
    }

    /// `get_current_power_limit`: `POWER_LIMIT1` / `2` / `4`.
    fn power_limit_uw(&self, pl: Pl) -> Option<u64> {
        let raw = match pl {
            Pl::Pl1 => self.field(self.limit, 0, 15),
            Pl::Pl2 => self.field(self.limit, 32, 15),
            Pl::Pl4 => self.field(self.pl4, 0, 13),
        }?;
        Some(raw * self.units.power_uw)
    }

    /// `get_time_window`: `TIME_WINDOW1` / `2`; PL4 has none.
    fn time_window_us(&self, pl: Pl) -> Option<u64> {
        let raw = match pl {
            Pl::Pl1 => self.field(self.limit, 17, 7),
            Pl::Pl2 => self.field(self.limit, 49, 7),
            Pl::Pl4 => None,
        }?;
        // rapl_default_compute_time_window: 2^Y * (1 + F/4) time units.
        let (f, y) = ((raw & 0x60) >> 5, raw & 0x1F);
        Some((1u64 << y) * (4 + f) * self.units.time_us / 4)
    }

    /// `get_max_power`: `THERMAL_SPEC_POWER` for PL1, `MAX_POWER` for PL2,
    /// twice that for PL4.
    fn max_power_uw(&self, pl: Pl) -> Option<u64> {
        let raw = match pl {
            Pl::Pl1 => self.field(self.info, 0, 15),
            Pl::Pl2 | Pl::Pl4 => self.field(self.info, 32, 15),
        }?;
        let uw = raw * self.units.power_uw;
        Some(if pl == Pl::Pl4 { uw * 2 } else { uw })
    }
}

/// A domain's registers before detection.
struct Regs {
    name: &'static str,
    status: u32,
    limit: Option<u32>,
    info: Option<u32>,
    pl4: Option<u32>,
    has_pl2: bool,
    energy_pj: Option<u64>,
}

/// The domains `rapl_detect_domains` finds (`rapl_check_domain`: the
/// status register reads and is not zero) with the units and power limits
/// `rapl_get_domain_unit` / `rapl_detect_powerlimit` give them. Package
/// first, then the rest in `enum rapl_domain_type` order.
fn detect(defaults: Defaults, read: ReadMsr) -> Option<Vec<Domain>> {
    let (unit_msr, regs) = match defaults {
        Defaults::Amd => (
            MSR_AMD_RAPL_POWER_UNIT,
            alloc::vec![Regs {
                name: "package-0",
                status: MSR_AMD_PKG_ENERGY_STATUS,
                limit: None,
                info: None,
                pl4: None,
                has_pl2: false,
                energy_pj: None,
            }],
        ),
        _ => {
            let mut v = alloc::vec![
                Regs {
                    name: "package-0",
                    status: MSR_PKG_ENERGY_STATUS,
                    limit: Some(MSR_PKG_POWER_LIMIT),
                    info: Some(MSR_PKG_POWER_INFO),
                    pl4: (defaults == Defaults::CorePl4).then_some(MSR_VR_CURRENT_CONFIG),
                    has_pl2: true,
                    energy_pj: None,
                },
                Regs {
                    name: "core",
                    status: MSR_PP0_ENERGY_STATUS,
                    limit: Some(MSR_PP0_POWER_LIMIT),
                    info: None,
                    pl4: None,
                    has_pl2: false,
                    energy_pj: None,
                },
                Regs {
                    name: "uncore",
                    status: MSR_PP1_ENERGY_STATUS,
                    limit: Some(MSR_PP1_POWER_LIMIT),
                    info: None,
                    pl4: None,
                    has_pl2: false,
                    energy_pj: None,
                },
                Regs {
                    name: "dram",
                    status: MSR_DRAM_ENERGY_STATUS,
                    limit: Some(MSR_DRAM_POWER_LIMIT),
                    info: Some(MSR_DRAM_POWER_INFO),
                    pl4: None,
                    has_pl2: false,
                    // dram_domain_energy_unit.
                    energy_pj: (defaults == Defaults::HswServer).then_some(15_300),
                },
            ];
            // LINUX-GAP: spr_psys_bits lays the psys limit out differently.
            if defaults != Defaults::SprServer {
                v.push(Regs {
                    name: "psys",
                    status: MSR_PLATFORM_ENERGY_STATUS,
                    limit: Some(MSR_PLATFORM_POWER_LIMIT),
                    info: None,
                    pl4: None,
                    has_pl2: true,
                    energy_pj: None,
                });
            }
            (MSR_RAPL_POWER_UNIT, v)
        }
    };
    let units = Units::decode(read(unit_msr)?);
    let domains: Vec<Domain> = regs
        .into_iter()
        .filter(|r| read(r.status).is_some_and(|v| v & ENERGY_STATUS_MASK != 0))
        .map(|r| {
            // PL1 always, PL2 / PL4 where `limits[]` has them; each kept
            // only if its limit register reads.
            let candidates = [
                (Pl::Pl1, r.limit),
                (Pl::Pl2, r.limit.filter(|_| r.has_pl2)),
                (Pl::Pl4, r.pl4),
            ];
            let pls = candidates
                .into_iter()
                .filter(|(_, reg)| reg.is_some_and(|m| read(m).is_some()))
                .map(|(pl, _)| pl)
                .collect();
            // get_pl_lock_prim: the high lock bit where `limits[]` has PL2.
            let lock_bit = if r.has_pl2 { 63 } else { 31 };
            let pl1_locked = r
                .limit
                .and_then(read)
                .is_some_and(|v| v & (1u64 << lock_bit) != 0);
            Domain {
                name: TcbString::copy_from_str(r.name),
                status: r.status,
                limit: r.limit,
                info: r.info,
                pl4: r.pl4,
                units: Units {
                    energy_pj: r.energy_pj.unwrap_or(units.energy_pj),
                    ..units
                },
                pls,
                pl1_locked,
                read,
            }
        })
        .collect();
    // "no package domain found, unknown topology!"
    domains
        .first()
        .is_some_and(|d| d.name == "package-0")
        .then_some(domains)
}

/// `kstrtobool`.
fn kstrtobool(buf: &[u8]) -> Result<bool, FsError> {
    match (buf.first(), buf.get(1)) {
        (Some(b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1'), _) => Ok(true),
        (Some(b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0'), _) => Ok(false),
        (Some(b'o' | b'O'), Some(b'n' | b'N')) => Ok(true),
        (Some(b'o' | b'O'), Some(b'f' | b'F')) => Ok(false),
        _ => Err(FsError::InvalidData),
    }
}

/// `enabled_store`: the value must parse, and then nothing applies it.
fn enabled_store(buf: &[u8]) -> Result<(), FsError> {
    kstrtobool(buf)?;
    // LINUX-GAP: NARF does not program RAPL limits; Linux answers ENOSYS
    // the same way when `set_enable` fails (a BIOS-locked PL1).
    Err(FsError::NotImplemented)
}

/// `store_constraint_*`: `kstrtoull(buf, 10)`, then the setter.
fn constraint_store(buf: &[u8]) -> Result<(), FsError> {
    core::str::from_utf8(buf)
        .ok()
        .and_then(|s| narf_filesystem::fsopts::kstrtou64(s, 10))
        .ok_or(FsError::InvalidData)?;
    // LINUX-GAP: NARF does not program RAPL limits; a failed setter (a
    // locked limit, say) is ENODATA in Linux too.
    Err(FsError::NoData)
}

/// `constraint_<i>_<attr>` names (`create_constraint_attribute`).
const CONSTRAINT_ATTRS: [[&str; 4]; 3] = [
    [
        "constraint_0_power_limit_uw",
        "constraint_0_time_window_us",
        "constraint_0_name",
        "constraint_0_max_power_uw",
    ],
    [
        "constraint_1_power_limit_uw",
        "constraint_1_time_window_us",
        "constraint_1_name",
        "constraint_1_max_power_uw",
    ],
    [
        "constraint_2_power_limit_uw",
        "constraint_2_time_window_us",
        "constraint_2_name",
        "constraint_2_max_power_uw",
    ],
];

fn uw_text(v: Option<u64>) -> Result<String, FsError> {
    // define_power_zone_constraint_show: "%lld\n", or ENODATA.
    v.map(|v| format!("{v}\n")).ok_or(FsError::NoData)
}

/// The device side every powercap device shares: an (empty) `uevent`, its
/// `subsystem` link, and the `/sys/class/powercap/<name>` link to it.
/// `rel` is its path below `/sys/devices/virtual/powercap`.
fn add_device(k: &TcbArc<Kobject>, class: &Kobject, rel: &str) {
    kobject_add_uevent_attr(k, String::new());
    let up = "../".repeat(3 + rel.split('/').count());
    k.add_symlink("subsystem", format!("{up}class/powercap"));
    class.add_symlink(k.name(), format!("../../devices/virtual/powercap/{rel}"));
}

/// `powercap_register_zone` for `d` with id `id` under `parent`.
fn add_zone(parent: &TcbArc<Kobject>, class: &Kobject, rel: &str, d: Domain) -> TcbArc<Kobject> {
    let id = rel.rsplit('/').next().unwrap_or(rel);
    let k = get_or_create_child(parent, id);
    add_device(&k, class, rel);
    let d = Arc::new(d);
    let name = format!("{}\n", d.name);
    kobject_add_attr(&k, "name", move || name.clone());
    let range = format!("{}\n", d.max_energy_range_uj());
    kobject_add_attr(&k, "max_energy_range_uj", move || range.clone());
    // S_IRUSR: there is no reset_energy_uj. The mode goes in first; the
    // fallible show then replaces the placeholder.
    kobject_add_attr_mode(&k, "energy_uj", 0o400, String::new);
    {
        let d = d.clone();
        // define_power_zone_show: a failed read is EINVAL.
        kobject_add_fallible_attr(&k, "energy_uj", move || {
            d.energy_uj()
                .map(|v| format!("{v}\n"))
                .ok_or(FsError::InvalidData)
        });
    }
    {
        let d = d.clone();
        kobject_add_writable_attr(
            &k,
            "enabled",
            move || format!("{}\n", u8::from(d.enabled())),
            enabled_store,
        );
    }
    for (i, &pl) in d.pls.iter().enumerate() {
        let [limit, window, name, max] = CONSTRAINT_ATTRS[i];
        let (d1, d2, d3) = (d.clone(), d.clone(), d.clone());
        // The writable attribute goes in with a placeholder show, which
        // the fallible one then replaces (the store stays).
        kobject_add_writable_attr(&k, limit, String::new, constraint_store);
        kobject_add_fallible_attr(&k, limit, move || uw_text(d1.power_limit_uw(pl)));
        kobject_add_writable_attr(&k, window, String::new, constraint_store);
        kobject_add_fallible_attr(&k, window, move || uw_text(d2.time_window_us(pl)));
        let text = format!("{}\n", pl.name());
        kobject_add_attr(&k, name, move || text.clone());
        kobject_add_fallible_attr(&k, max, move || uw_text(d3.max_power_uw(pl)));
    }
    k
}

/// Publish the `intel-rapl` control type and its zones under `root` (a
/// sysfs root), reading MSRs through `read`. False, with nothing
/// published, when the unit register or the package counter is missing.
pub fn publish(root: &TcbArc<Kobject>, defaults: Defaults, read: ReadMsr) -> bool {
    let Some(domains) = detect(defaults, read) else {
        return false;
    };
    let devices = get_or_create_child(root, "devices");
    let powercap = get_or_create_child(&get_or_create_child(&devices, "virtual"), "powercap");
    let class = get_or_create_child(&get_or_create_child(root, "class"), "powercap");
    powercap.remove_child(CONTROL_TYPE);
    for link in class.symlink_names() {
        if link == CONTROL_TYPE || link.starts_with("intel-rapl:") {
            class.remove_symlink(&link);
        }
    }

    let control = get_or_create_child(&powercap, CONTROL_TYPE);
    add_device(&control, &class, CONTROL_TYPE);
    // No control-type ops: always enabled, and a store is ENOSYS.
    kobject_add_writable_attr(&control, "enabled", || String::from("1\n"), enabled_store);

    // The package zone takes id 0 of the control type, its subzones ids
    // 0.. of its own, and psys (parented to the control type) the next.
    let mut domains = domains.into_iter();
    let Some(package) = domains.next() else {
        return false;
    };
    let package_rel = format!("{CONTROL_TYPE}/{CONTROL_TYPE}:0");
    let package = add_zone(&control, &class, &package_rel, package);
    let (mut sub, mut top) = (0u32, 1u32);
    for d in domains {
        if d.name == "psys" {
            add_zone(
                &control,
                &class,
                &format!("{CONTROL_TYPE}/{CONTROL_TYPE}:{top:x}"),
                d,
            );
            top += 1;
        } else {
            add_zone(
                &package,
                &class,
                &format!("{package_rel}/{CONTROL_TYPE}:0:{sub:x}"),
                d,
            );
            sub += 1;
        }
    }
    true
}

/// Publish the zones of the running CPU (`rapl_msr_probe`), if `rapl_ids`
/// has it and its RAPL registers read.
pub fn install() -> bool {
    use narf_arch::x86_64::microcode::vendor;
    let (family, model) = family_model();
    let Some(defaults) = defaults_for(vendor(), family, model) else {
        return false;
    };
    publish(&narf_filesystem::sysfs::get_root(), defaults, |msr| {
        narf_arch::x86_64::msr::rdmsr_or_gp(msr).ok()
    })
}

#[cfg(feature = "kernel-test")]
#[path = "powercap_tests.rs"]
mod tests;
