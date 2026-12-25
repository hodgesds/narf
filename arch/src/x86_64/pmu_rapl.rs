// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/rapl.c (GPL-2.0-only)
//   Copyright (C) 2013 Google, Inc., Stephane Eranian
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. Which energy counters each CPU model has, their
// units and how often they have to be read are adapted from that file.

//! The energy counters of the RAPL interface, for the PMUs `power` and
//! `power_core`.
//!
//! They count by themselves, 32 bits of a unit that the CPU names, and are only
//! read. Events count 2^-32 J.

use super::microcode::{vendor, Vendor};
use super::msr::rdmsr_or_gp_nested;
use super::pmu_events::PmuModel;
use super::pmu_extra::{cpuid_or_zero, probe_msr, FreeCounter, FreeEvents, FreeSource, FreeUnit};

const MSR_RAPL_POWER_UNIT: u32 = 0x0000_0606;
const MSR_PKG_ENERGY_STATUS: u32 = 0x0000_0611;
const MSR_DRAM_ENERGY_STATUS: u32 = 0x0000_0619;
const MSR_PP0_ENERGY_STATUS: u32 = 0x0000_0639;
const MSR_PP1_ENERGY_STATUS: u32 = 0x0000_0641;
const MSR_PLATFORM_ENERGY_STATUS: u32 = 0x0000_064d;
const MSR_AMD_RAPL_POWER_UNIT: u32 = 0xc001_0299;
const MSR_AMD_CORE_ENERGY_STATUS: u32 = 0xc001_029a;
const MSR_AMD_PKG_ENERGY_STATUS: u32 = 0xc001_029b;

/// `enum perf_rapl_pkg_events`. The event's number is one more.
const PP0: usize = 0;
const PKG: usize = 1;
const RAM: usize = 2;
const PP1: usize = 3;
const PSYS: usize = 4;
const DOMAINS: usize = 5;

/// `intel_rapl_msrs`.
const INTEL_MSRS: [u32; DOMAINS] = [
    MSR_PP0_ENERGY_STATUS,
    MSR_PKG_ENERGY_STATUS,
    MSR_DRAM_ENERGY_STATUS,
    MSR_PP1_ENERGY_STATUS,
    MSR_PLATFORM_ENERGY_STATUS,
];

/// `struct rapl_model`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Model {
    /// The domains, a bit each.
    domains: u8,
    /// `RAPL_UNIT_QUIRK_INTEL_*`: a domain whose unit is this and not what the
    /// CPU says.
    unit_quirk: Option<(usize, u8)>,
}

/// `rapl_model_match` for Intel's family 6.
fn intel_model(model: u8) -> Option<Model> {
    const CORES: u8 = 1 << PP0;
    const PACKAGE: u8 = 1 << PKG;
    const DRAM: u8 = 1 << RAM;
    const GPU: u8 = 1 << PP1;
    const PLATFORM: u8 = 1 << PSYS;
    let (domains, unit_quirk) = match model {
        // model_snb: SANDYBRIDGE, IVYBRIDGE
        0x2a | 0x3a => (CORES | PACKAGE | GPU, None),
        // model_snbep: SANDYBRIDGE_X, IVYBRIDGE_X
        0x2d | 0x3e => (CORES | PACKAGE | DRAM, None),
        // model_hsw: HASWELL, _L, _G, BROADWELL, _G, ATOM_GOLDMONT, _D, _PLUS
        0x3c | 0x45 | 0x46 | 0x3d | 0x47 | 0x5c | 0x5f | 0x7a => {
            (CORES | PACKAGE | DRAM | GPU, None)
        }
        // model_hsx: HASWELL_X, BROADWELL_X, _D, SKYLAKE_X, ICELAKE_D, _X. "DRAM
        // domain on HSW server and KNL has fixed energy unit".
        0x3f | 0x4f | 0x56 | 0x55 | 0x6c | 0x6a => (CORES | PACKAGE | DRAM, Some((RAM, 16))),
        // model_knl: XEON_PHI_KNL, _KNM
        0x57 | 0x85 => (PACKAGE | DRAM, Some((RAM, 16))),
        // model_skl: SKYLAKE_L, SKYLAKE, KABYLAKE_L, KABYLAKE, CANNONLAKE_L,
        // ICELAKE_L, ICELAKE, COMETLAKE_L, COMETLAKE, TIGERLAKE_L, TIGERLAKE
        0x4e | 0x5e | 0x8e | 0x9e | 0x66 | 0x7e | 0x7d | 0xa6 | 0xa5 | 0x8c | 0x8d
        // ALDERLAKE, _L, ATOM_GRACEMONT, RAPTORLAKE, _P, _S, METEORLAKE, _L,
        // ARROWLAKE_H, ARROWLAKE, _U, LUNARLAKE_M
        | 0x97 | 0x9a | 0xbe | 0xb7 | 0xba | 0xbf | 0xac | 0xaa | 0xc5 | 0xc6 | 0xb5 | 0xbd => {
            (CORES | PACKAGE | DRAM | GPU | PLATFORM, None)
        }
        // model_spr: SAPPHIRERAPIDS_X, EMERALDRAPIDS_X. "SPR uses a fixed energy
        // unit for Psys domain."
        0x8f | 0xcf => (CORES | PACKAGE | DRAM | PLATFORM, Some((PSYS, 0))),
        _ => return None,
    };
    Some(Model {
        domains,
        unit_quirk,
    })
}

/// `rapl_pkg_hw_unit`: the units of the domains, 2^-n J each, from the power
/// unit register.
fn domain_units(power_unit: u64, quirk: Option<(usize, u8)>) -> [u8; DOMAINS] {
    let mut units = [((power_unit >> 8) & 0x1f) as u8; DOMAINS];
    if let Some((domain, unit)) = quirk {
        units[domain] = unit;
    }
    units
}

const fn energy(msr: u32, unit: u8) -> FreeCounter {
    FreeCounter {
        source: FreeSource::Msr(msr),
        unit: FreeUnit::Energy { shift: 32 - unit },
    }
}

/// `rapl_timer_ms`: "Use reference of 200W for scaling the timeout to avoid
/// counter overflows."
const fn update_interval_ms(unit: u8) -> u64 {
    (1000 / (2 * 100)) * (1 << (32 - unit - 1))
}

/// The energy counters of this machine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rapl {
    /// The events of `power`: energy-cores is 1, then -pkg, -ram, -gpu and
    /// -psys.
    pub package: FreeEvents,
    /// The event of `power_core`, energy-core, which is 1.
    pub core: Option<FreeEvents>,
    /// The package's counter is one for the package and not for a die.
    pub whole_package: bool,
    /// How often an event has to be brought up to date.
    pub update_interval_ms: u64,
}

/// `rapl_pmu_init`: `None` on a CPU that has none, or whose hypervisor does not
/// let it look.
pub fn init() -> Option<Rapl> {
    // Only the low 32 bits of each register are the counter; one that reads 0
    // counts as absent.
    let counts = |msr| probe_msr(msr, 0xffff_ffff, false);
    let model = PmuModel::current();
    if model.amd {
        // X86_FEATURE_RAPL
        if cpuid_or_zero(0x8000_0007, 0).3 & (1 << 14) == 0 {
            return None;
        }
        let [unit, ..] = domain_units(rdmsr_or_gp_nested(MSR_AMD_RAPL_POWER_UNIT).ok()?, None);
        let mut package = FreeEvents::NONE;
        if counts(MSR_AMD_PKG_ENERGY_STATUS) {
            package.set(PKG + 1, energy(MSR_AMD_PKG_ENERGY_STATUS, unit));
        }
        let mut core = FreeEvents::NONE;
        if counts(MSR_AMD_CORE_ENERGY_STATUS) {
            core.set(1, energy(MSR_AMD_CORE_ENERGY_STATUS, unit));
        }
        return Some(Rapl {
            package,
            core: Some(core),
            whole_package: true,
            update_interval_ms: update_interval_ms(unit),
        });
    }
    if vendor() != Vendor::Intel || model.family != 6 {
        return None;
    }
    let known = intel_model(model.model)?;
    let units = domain_units(
        rdmsr_or_gp_nested(MSR_RAPL_POWER_UNIT).ok()?,
        known.unit_quirk,
    );
    let mut package = FreeEvents::NONE;
    for (domain, (msr, unit)) in INTEL_MSRS.into_iter().zip(units).enumerate() {
        // intel_rapl_spr_msrs has Psys without a look (`no_check`).
        let given = known.unit_quirk == Some((PSYS, 0)) && domain == PSYS;
        if known.domains & (1 << domain) != 0 && (given || counts(msr)) {
            package.set(domain + 1, energy(msr, unit));
        }
    }
    Some(Rapl {
        package,
        core: None,
        whole_package: false,
        update_interval_ms: update_interval_ms(units[PP0]),
    })
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// rapl_model_match, rapl_check_hw_unit.
    fn rapl_models() -> TestResult {
        // SKYLAKE, HASWELL_X, SAPPHIRERAPIDS_X, and one that is not listed.
        let domains = |model| intel_model(model).map(|model| model.domains);
        if domains(0x5e) != Some(0b11111)
            || domains(0x3f) != Some(0b00111)
            || domains(0x8f) != Some(0b10111)
            || domains(0x9a) != Some(0b11111)
            || domains(0x1a).is_some()
        {
            return TestResult::Fail("the energy domains of a CPU model");
        }
        // 2^-14 J, and the domain with a unit of its own.
        if domain_units(0xa_0e03, None) != [14; DOMAINS]
            || domain_units(0xa_0e03, Some((RAM, 16))) != [14, 14, 16, 14, 14]
            || domain_units(0xa_1003, Some((PSYS, 0))) != [16, 16, 16, 16, 0]
        {
            return TestResult::Fail("the energy units of the domains");
        }
        if update_interval_ms(16) != 163_840 || update_interval_ms(31) != 5 {
            return TestResult::Fail("rapl_timer_ms");
        }
        // The register's 100 units of 2^-16 J as 2^-32 J.
        if energy(MSR_AMD_PKG_ENERGY_STATUS, 16).delta(50, 150) != 100 << 16
            || energy(MSR_PLATFORM_ENERGY_STATUS, 0).delta(0, 3) != 3 << 32
        {
            return TestResult::Fail("rapl_scale");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_rapl", rapl_models);
}
