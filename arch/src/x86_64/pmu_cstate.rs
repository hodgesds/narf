// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/intel/cstate.c (GPL-2.0)
//   Copyright (C) 2015 Intel Corp., Kan Liang (kan.liang@intel.com)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. Which idle states each Intel model counts, and
// in which registers, is adapted from that file.

//! Intel's idle-state residency counters, for the PMUs `cstate_core`,
//! `cstate_pkg` and `cstate_module`. They count by themselves, at the rate of the
//! TSC, and are only read.

use super::microcode::{vendor, Vendor};
use super::pmu_events::PmuModel;
use super::pmu_extra::{cpuid_or_zero, probe_msr, FreeCounter, FreeEvents, FreeSource, FreeUnit};

const MSR_PKG_C3_RESIDENCY: u32 = 0x0000_03f8;
const MSR_PKG_C6_RESIDENCY: u32 = 0x0000_03f9;
const MSR_PKG_C7_RESIDENCY: u32 = 0x0000_03fa;
const MSR_CORE_C3_RESIDENCY: u32 = 0x0000_03fc;
const MSR_CORE_C6_RESIDENCY: u32 = 0x0000_03fd;
const MSR_CORE_C7_RESIDENCY: u32 = 0x0000_03fe;
const MSR_KNL_CORE_C6_RESIDENCY: u32 = 0x0000_03ff;
const MSR_PKG_C2_RESIDENCY: u32 = 0x0000_060d;
const MSR_PKG_C8_RESIDENCY: u32 = 0x0000_0630;
const MSR_PKG_C9_RESIDENCY: u32 = 0x0000_0631;
const MSR_PKG_C10_RESIDENCY: u32 = 0x0000_0632;
const MSR_CORE_C1_RES: u32 = 0x0000_0660;
const MSR_MODULE_C6_RES_MS: u32 = 0x0000_0664;

/// `core_msr`, by event: C1, C3, C6, C7.
const CORE_MSRS: [u32; 4] = [
    MSR_CORE_C1_RES,
    MSR_CORE_C3_RESIDENCY,
    MSR_CORE_C6_RESIDENCY,
    MSR_CORE_C7_RESIDENCY,
];

/// `pkg_msr`, by event: C2, C3, C6, C7, C8, C9, C10.
const PACKAGE_MSRS: [u32; 7] = [
    MSR_PKG_C2_RESIDENCY,
    MSR_PKG_C3_RESIDENCY,
    MSR_PKG_C6_RESIDENCY,
    MSR_PKG_C7_RESIDENCY,
    MSR_PKG_C8_RESIDENCY,
    MSR_PKG_C9_RESIDENCY,
    MSR_PKG_C10_RESIDENCY,
];

/// `perf_cstate_core_events`, a bit each.
const CORE_C1: u8 = 1 << 0;
const CORE_C3: u8 = 1 << 1;
const CORE_C6: u8 = 1 << 2;
const CORE_C7: u8 = 1 << 3;
/// `perf_cstate_pkg_events`, a bit each.
const PKG_C2: u8 = 1 << 0;
const PKG_C3: u8 = 1 << 1;
const PKG_C6: u8 = 1 << 2;
const PKG_C7: u8 = 1 << 3;
const PKG_C8: u8 = 1 << 4;
const PKG_C9: u8 = 1 << 5;
const PKG_C10: u8 = 1 << 6;
/// The event of C6 in [`PACKAGE_MSRS`].
const PKG_C6_EVENT: usize = 2;

/// `struct cstate_model`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Model {
    core: u8,
    package: u8,
    /// C6 of a cluster of cores.
    module: bool,
    /// Where the package's C6 is instead.
    package_c6: Option<u32>,
}

impl Model {
    const fn new(core: u8, package: u8) -> Self {
        Self {
            core,
            package,
            module: false,
            package_c6: None,
        }
    }
}

/// `intel_cstates_match`.
fn intel_model(family: u8, model: u8) -> Option<Model> {
    const DEEP: u8 = PKG_C2 | PKG_C3 | PKG_C6 | PKG_C7 | PKG_C8 | PKG_C9 | PKG_C10;
    let snb = Model::new(
        CORE_C3 | CORE_C6 | CORE_C7,
        PKG_C2 | PKG_C3 | PKG_C6 | PKG_C7,
    );
    let icx = Model::new(CORE_C1 | CORE_C6, PKG_C2 | PKG_C6);
    let srf = Model {
        module: true,
        ..icx
    };
    let lnl = Model::new(CORE_C1 | CORE_C6 | CORE_C7, PKG_C2 | PKG_C6 | PKG_C10);
    Some(match (family, model) {
        // nhm_cstates: NEHALEM, _EP, _EX, WESTMERE, _EP, _EX
        (6, 0x1e | 0x1a | 0x2e | 0x25 | 0x2c | 0x2f) => {
            Model::new(CORE_C3 | CORE_C6, PKG_C3 | PKG_C6 | PKG_C7)
        }
        // snb_cstates: SANDYBRIDGE, _X, IVYBRIDGE, _X, HASWELL, _X, _G, BROADWELL,
        // _D, _G, _X, SKYLAKE_L, SKYLAKE, _X
        (
            6,
            0x2a | 0x2d | 0x3a | 0x3e | 0x3c | 0x3f | 0x46 | 0x3d | 0x56 | 0x47 | 0x4f | 0x4e
            | 0x5e | 0x55,
        ) => snb,
        // hswult_cstates: HASWELL_L, KABYLAKE_L, KABYLAKE, COMETLAKE_L, COMETLAKE
        (6, 0x45 | 0x8e | 0x9e | 0xa6 | 0xa5) => Model::new(CORE_C3 | CORE_C6 | CORE_C7, DEEP),
        // slm_cstates: ATOM_SILVERMONT, _D, ATOM_AIRMONT, _NP. "SLM has different
        // MSR for PKG C6".
        (6, 0x37 | 0x4d | 0x4c | 0x75) => Model {
            package_c6: Some(MSR_PKG_C7_RESIDENCY),
            ..Model::new(CORE_C1 | CORE_C6, PKG_C6)
        },
        // cnl_cstates: CANNONLAKE_L
        (6, 0x66) => Model::new(CORE_C1 | CORE_C3 | CORE_C6 | CORE_C7, DEEP),
        // knl_cstates: XEON_PHI_KNL, _KNM. cstate_probe has the register "for CORE
        // C6" as the package's C6, and so has this.
        (6, 0x57 | 0x85) => Model {
            package_c6: Some(MSR_KNL_CORE_C6_RESIDENCY),
            ..Model::new(CORE_C6, PKG_C2 | PKG_C3 | PKG_C6)
        },
        // glm_cstates: ATOM_GOLDMONT, _D, _PLUS, ATOM_TREMONT_D, ATOM_TREMONT, _L
        (6, 0x5c | 0x5f | 0x7a | 0x86 | 0x96 | 0x9c) => Model::new(
            CORE_C1 | CORE_C3 | CORE_C6,
            PKG_C2 | PKG_C3 | PKG_C6 | PKG_C10,
        ),
        // srf_cstates: ATOM_CRESTMONT_X, ATOM_DARKMONT_X, DIAMONDRAPIDS_X
        (6, 0xaf | 0xdd) | (19, 0x01) => srf,
        // grr_cstates: ATOM_CRESTMONT
        (6, 0xb6) => Model { package: 0, ..srf },
        // icl_cstates: ICELAKE_L, ICELAKE, TIGERLAKE_L, TIGERLAKE, ROCKETLAKE
        (6, 0x7e | 0x7d | 0x8c | 0x8d | 0xa7) => Model::new(CORE_C6 | CORE_C7, DEEP),
        // icx_cstates: ICELAKE_X, _D, SAPPHIRERAPIDS_X, EMERALDRAPIDS_X,
        // GRANITERAPIDS_X, _D
        (6, 0x6a | 0x6c | 0x8f | 0xcf | 0xad | 0xae) => icx,
        // adl_cstates: ATOM_GRACEMONT, ALDERLAKE, _L, RAPTORLAKE, _P, _S,
        // METEORLAKE, _L, ARROWLAKE, _H, _U
        (6, 0xbe | 0x97 | 0x9a | 0xb7 | 0xba | 0xbf | 0xac | 0xaa | 0xc6 | 0xc5 | 0xb5) => {
            Model::new(
                CORE_C1 | CORE_C6 | CORE_C7,
                PKG_C2 | PKG_C3 | PKG_C6 | PKG_C8 | PKG_C10,
            )
        }
        // lnl_cstates: LUNARLAKE_M, PANTHERLAKE_L, WILDCATLAKE_L
        (6, 0xbd | 0xcc | 0xd5) => lnl,
        // nvl_cstates: NOVALAKE, _L
        (18, 0x01 | 0x03) => Model {
            module: true,
            ..lnl
        },
        _ => return None,
    })
}

/// The residency counters of this machine, by event number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Cstates {
    /// c1-, c3-, c6- and c7-residency of a core.
    pub core: FreeEvents,
    /// c2-, c3-, c6-, c7-, c8-, c9- and c10-residency of a package.
    pub package: FreeEvents,
    /// c6-residency of a module.
    pub module: FreeEvents,
}

/// The counters of `msrs` that the `mask` has a bit for and that `present` finds.
fn events(msrs: &[u32], mask: u8, present: impl Fn(u32) -> bool) -> FreeEvents {
    let mut events = FreeEvents::NONE;
    for (event, &msr) in msrs.iter().enumerate() {
        if mask & (1 << event) != 0 && present(msr) {
            events.set(
                event,
                FreeCounter {
                    source: FreeSource::Msr(msr),
                    unit: FreeUnit::Full,
                },
            );
        }
    }
    events
}

/// `cstate_probe`.
fn probe(model: &Model, present: impl Fn(u32) -> bool) -> Cstates {
    let mut package = PACKAGE_MSRS;
    if let Some(msr) = model.package_c6 {
        package[PKG_C6_EVENT] = msr;
    }
    Cstates {
        core: events(&CORE_MSRS, model.core, &present),
        package: events(&package, model.package, &present),
        module: events(&[MSR_MODULE_C6_RES_MS], u8::from(model.module), &present),
    }
}

/// `cstate_pmu_init`: `None` on a CPU without such counters, and under a
/// hypervisor.
pub fn init() -> Option<Cstates> {
    // X86_FEATURE_HYPERVISOR
    if vendor() != Vendor::Intel || cpuid_or_zero(1, 0).2 & (1 << 31) != 0 {
        return None;
    }
    let cpu = PmuModel::current();
    let model = intel_model(cpu.family, cpu.model)?;
    Some(probe(&model, |msr| probe_msr(msr, u64::MAX, true)))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// intel_cstates_match and cstate_probe.
    fn cstate_models() -> TestResult {
        let msr_of = |events: &FreeEvents, event: u64| events.get(event).map(|event| event.source);
        let of = |family, model| intel_model(family, model).map(|model| probe(&model, |_| true));
        // ALDERLAKE_L: C1, C6, C7 of a core; C2, C3, C6, C8, C10 of the package.
        let Some(alder) = of(6, 0x9a) else {
            return TestResult::Fail("Alder Lake has no residency counters");
        };
        let core = [0, 1, 2, 3].map(|event| alder.core.get(event).is_some());
        let package = [0, 1, 2, 3, 4, 5, 6, 7].map(|event| alder.package.get(event).is_some());
        if core != [true, false, true, true]
            || package != [true, true, true, false, true, false, true, false]
            || !alder.module.is_empty()
            || msr_of(&alder.package, 6) != Some(FreeSource::Msr(MSR_PKG_C10_RESIDENCY))
        {
            return TestResult::Fail("Alder Lake's residency counters");
        }
        // ATOM_SILVERMONT: the package's C6 is in C7's register.
        let Some(silvermont) = of(6, 0x37) else {
            return TestResult::Fail("Silvermont has no residency counters");
        };
        if msr_of(&silvermont.package, 2) != Some(FreeSource::Msr(MSR_PKG_C7_RESIDENCY)) {
            return TestResult::Fail("Silvermont's package C6");
        }
        // ATOM_CRESTMONT: of a module, and none of the package.
        let Some(crestmont) = of(6, 0xb6) else {
            return TestResult::Fail("Crestmont has no residency counters");
        };
        if !crestmont.package.is_empty() || crestmont.module.get(0).is_none() {
            return TestResult::Fail("Crestmont's module C6");
        }
        if of(6, 0x0f).is_some() || of(18, 0x9a).is_some() {
            return TestResult::Fail("a CPU without counters has some");
        }
        // What cannot be read is not there.
        let none = intel_model(6, 0x9a).map(|model| probe(&model, |_| false));
        if none.is_none_or(|none| !none.core.is_empty() || !none.package.is_empty()) {
            return TestResult::Fail("a register that cannot be read is an event");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_cstate", cstate_models);
}
