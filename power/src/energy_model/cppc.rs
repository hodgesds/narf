// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2014, 2015 Linaro Ltd.
// Linux sources for portions of this file:
// - drivers/cpufreq/cppc_cpufreq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/cpufreq/cppc_cpufreq.c
//   Original author: Ashwin Chaugule
// - drivers/acpi/cppc_acpi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/acpi/cppc_acpi.c
//   Original author: Ashwin Chaugule
// - drivers/base/arch_topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/base/arch_topology.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. cppc_get_cpu_power, cppc_get_cpu_cost,
// populate_efficiency_class, cppc_perf_to_khz, cppc_khz_to_perf, acpi_get_psd,
// acpi_get_psd_map and topology_init_cpu_capacity_cppc are adapted from those
// files.

//! Energy models of Arm machines with ACPI, which has no power figures (Linux
//! `cppc_cpufreq_register_em`).
//!
//! The model is artificial. A CPU has a state for every 20 units of capacity,
//! and each costs one more than the one below. The MADT puts the CPUs into
//! classes of power efficiency, and a state of a class costs more than those of
//! four CPUs of the class below together. So small CPUs fill up before big ones.
//! A machine with one class has no model.
//!
//! What the CPUs reach is in the ACPI `_CPC`, which is also where the capacities
//! of such a machine come from.

use alloc::vec::Vec;

use narf_aml::Value;
use narf_lib::cpumask::CpuMask;

use super::{ActivePower, EmError, Source};
use crate::acpi_cpc::PerfCaps;

const SCHED_CAPACITY_SCALE: u64 = narf_scheduler::cpu_capacity::SCHED_CAPACITY_SCALE as u64;
/// `CPPC_EM_CAP_STEP`: a state for every so much capacity.
const CAP_STEP: u64 = 20;
/// `CPPC_EM_COST_STEP`: what a state costs more than the one below.
const COST_STEP: u64 = 1;
/// `CPPC_EM_COST_GAP`: the energy of 4 CPUs, between two classes.
const COST_GAP: u64 = 4 * SCHED_CAPACITY_SCALE * COST_STEP / CAP_STEP;

/// `KHZ_PER_MHZ`.
const KHZ_PER_MHZ: i128 = 1000;

/// How performance and frequency belong together, as a line: `mul / div` for a
/// step and an offset.
struct Line {
    mul: i128,
    div: i128,
    offset: i128,
}

impl Line {
    fn at(&self, value: u64) -> u64 {
        let value = self.offset + i128::from(value) * self.mul / self.div.max(1);
        value.clamp(0, i128::from(u32::MAX)) as u64
    }
}

/// `cppc_get_dmi_max_khz`, from the maximum speeds of the processors in MHz: 1
/// MHz if none says any.
#[cfg(target_arch = "aarch64")]
fn dmi_max_khz() -> u64 {
    use narf_firmware_smbios::{copy_processors, SmbiosProcessor, MAX_PROCESSORS};
    let mut processors = [SmbiosProcessor::ZERO; MAX_PROCESSORS];
    let count = copy_processors(&mut processors);
    let speeds = processors.iter().take(count);
    let most = speeds
        .map(|processor| u64::from(processor.max_speed_mhz))
        .max();
    most.unwrap_or(0).max(1) * KHZ_PER_MHZ as u64
}

/// What a CPU can do, and every CPU that shares its frequency.
#[derive(Clone, Copy, Debug)]
pub struct CppcCpu {
    pub caps: PerfCaps,
    /// `cppc_get_dmi_max_khz`, for a `_CPC` without frequencies.
    pub dmi_max_khz: u64,
    /// `arch_scale_cpu_capacity`.
    pub capacity: u64,
    /// The efficiency class, counted from 0 without gaps.
    pub class: u32,
}

impl CppcCpu {
    /// The performance and frequency between which the line runs, or `None` if
    /// the firmware gives no frequencies.
    fn slope(&self) -> Option<(i128, i128)> {
        let caps = &self.caps;
        let (low, nominal) = (i128::from(caps.lowest_freq), i128::from(caps.nominal_freq));
        if low == 0 || nominal == 0 {
            return None;
        }
        let (low_perf, nominal_perf) =
            (i128::from(caps.lowest_perf), i128::from(caps.nominal_perf));
        Some(if low == nominal {
            (nominal, nominal_perf)
        } else {
            (nominal - low, nominal_perf - low_perf)
        })
    }

    /// `cppc_perf_to_khz`.
    fn perf_to_khz(&self, perf: u64) -> u64 {
        let line = match self.slope() {
            Some((freq, div)) => {
                let mul = freq * KHZ_PER_MHZ;
                let nominal = i128::from(self.caps.nominal_perf) * mul / div.max(1);
                Line {
                    mul,
                    div,
                    offset: i128::from(self.caps.nominal_freq) * KHZ_PER_MHZ - nominal,
                }
            }
            None => Line {
                mul: i128::from(self.dmi_max_khz),
                div: i128::from(self.caps.highest_perf),
                offset: 0,
            },
        };
        line.at(perf)
    }

    /// `cppc_khz_to_perf`.
    fn khz_to_perf(&self, khz: u64) -> u64 {
        let line = match self.slope() {
            Some((freq, mul)) => Line {
                mul,
                div: freq * KHZ_PER_MHZ,
                offset: i128::from(self.caps.nominal_perf)
                    - i128::from(self.caps.nominal_freq) * mul / freq.max(1),
            },
            None => Line {
                mul: i128::from(self.caps.highest_perf),
                div: i128::from(self.dmi_max_khz),
                offset: 0,
            },
        };
        line.at(khz)
    }

    /// The lowest capacity (`min_cap`).
    fn lowest_capacity(&self) -> u64 {
        (self.capacity * self.caps.lowest_perf)
            .checked_div(self.caps.highest_perf)
            .unwrap_or(0)
    }

    /// `get_perf_level_count`.
    fn states(&self) -> usize {
        let lowest = self.lowest_capacity();
        if lowest == 0 || self.capacity < lowest {
            return 0;
        }
        (1 + self.capacity / CAP_STEP - lowest / CAP_STEP) as usize
    }

    /// The performance of a step of capacity (`perf_step`). `None` if that is
    /// less than one.
    fn perf_step(&self) -> Option<u64> {
        (CAP_STEP * self.caps.highest_perf)
            .checked_div(self.capacity)
            .filter(|&step| step != 0)
    }

    /// `compute_cost`.
    fn cost_of_step(&self, step: u64) -> u64 {
        COST_GAP * u64::from(self.class) + step * COST_STEP
    }

    /// `cppc_get_cpu_power`: the state above `khz`. Only the cost of an
    /// artificial model counts, but the power has to be in range.
    pub fn power(&self, khz: u64) -> Option<ActivePower> {
        let perf_step = self.perf_step()?;
        let lowest_step = self.lowest_capacity() / CAP_STEP;
        let highest_step = self.capacity / CAP_STEP;
        let mut step = self.khz_to_perf(khz) / perf_step;
        if step > highest_step {
            return None;
        }
        let mut perf = if lowest_step == highest_step {
            step = highest_step;
            self.caps.highest_perf
        } else if step < lowest_step {
            step = lowest_step;
            self.caps.lowest_perf
        } else {
            step += 1;
            if step == highest_step {
                self.caps.highest_perf
            } else {
                step * perf_step
            }
        };
        // Rounding must not give the frequency that was asked for, or one that
        // belongs to another step. Linux looks further until that is so, without
        // an end where the highest performance rounds to more than the highest
        // step. That one is taken as it is here, and the next step is as far as
        // it goes.
        let belongs = |at: u64| at == step || (step == highest_step && at > step);
        for _ in 0..=perf_step.saturating_mul(2) {
            let frequency = self.perf_to_khz(perf);
            if frequency != khz && belongs(self.khz_to_perf(frequency) / perf_step) {
                return Some(ActivePower {
                    power: self.cost_of_step(step),
                    frequency,
                });
            }
            perf += 1;
        }
        None
    }

    /// `cppc_get_cpu_cost`.
    pub fn cost(&self, khz: u64) -> Option<u64> {
        Some(self.cost_of_step(self.khz_to_perf(khz) / self.perf_step()?))
    }
}

/// `populate_efficiency_class`: the classes in the MADT, counted from 0 without
/// gaps. `None` if all CPUs are of one class.
pub fn squeeze_classes(classes: &[u8]) -> Option<Vec<u32>> {
    let mut used = classes.to_vec();
    used.sort_unstable();
    used.dedup();
    if used.len() <= 1 {
        return None;
    }
    let index = |class: &u8| used.partition_point(|other| other < class) as u32;
    Some(classes.iter().map(index).collect())
}

/// `cppc_cpufreq_register_em`: `cpus`, `cpu` among them, share their frequency.
pub fn register(cpu: u32, cpus: &CpuMask, cppc: &CppcCpu) -> Result<(), EmError> {
    let power = |khz: u64| cppc.power(khz);
    let cost = |khz: u64| cppc.cost(khz);
    let source = Source {
        nr_states: cppc.states(),
        active_power: &power,
        get_cost: Some(&cost),
        microwatts: false,
        set_inefficient: None,
    };
    super::register_perf_domain(cpu, cpus, &source)
}

/// `struct acpi_psd_package`: which CPUs change their performance together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Psd {
    domain: u64,
    coordination: u64,
    processors: u64,
}

/// `acpi_get_psd`. `None` if it makes no sense.
pub fn decode_psd(value: &Value) -> Option<Psd> {
    /// `ACPI_PSD_REV0_ENTRIES` and `ACPI_PSD_REV0_REVISION`.
    const ENTRIES: u64 = 5;
    const REVISION: u64 = 0;
    /// `DOMAIN_COORD_TYPE_SW_ALL`, `_SW_ANY` and `_HW_ALL`.
    const COORDINATION: core::ops::RangeInclusive<u64> = 0xfc..=0xfe;
    let Value::Package(domains) = value else {
        return None;
    };
    let [Value::Package(package)] = &domains[..] else {
        return None;
    };
    let number = |at: usize| match package.get(at) {
        Some(Value::Integer(number)) => Some(*number),
        _ => None,
    };
    let psd = Psd {
        domain: number(2)?,
        coordination: number(3)?,
        processors: number(4)?,
    };
    let known =
        number(0)? == ENTRIES && number(1)? == REVISION && COORDINATION.contains(&psd.coordination);
    known.then_some(psd)
}

/// `acpi_get_psd_map`: the CPUs of the domain of `cpu`. It is alone if the CPUs
/// do not agree about it.
pub fn sharing_cpus(cpu: usize, psds: &[Psd]) -> CpuMask {
    let alone = CpuMask::single(cpu);
    let Some(own) = psds.get(cpu).filter(|own| own.processors > 1) else {
        return alone;
    };
    let members = || {
        let all = psds.iter().enumerate();
        all.filter(move |(_, psd)| psd.domain == own.domain)
    };
    if members().any(|(_, psd)| psd != own) {
        return alone;
    }
    members().map(|(at, _)| at).collect()
}

/// The capacities (`topology_init_cpu_capacity_cppc`) and the models of a
/// machine whose CPUs ACPI describes. False if it does not describe them.
#[cfg(target_arch = "aarch64")]
pub(super) fn register_acpi(madt: &narf_acpi::madt_gic::MadtGic) -> bool {
    use core::fmt::Write as _;
    use narf_scheduler::cpu_capacity::{cpu_capacity, rebuild_sched_domains, set_cpu_capacity};
    let cpus = found::cpus(madt);
    // `acpi_cpc_valid`: a machine without `_CPC` has nothing to say.
    if cpus.is_empty() || cpus.iter().any(|cpu| cpu.cpc.is_none()) {
        return !cpus.is_empty();
    }
    let mut known = Vec::with_capacity(cpus.len());
    for (at, cpu) in cpus.iter().enumerate() {
        let caps = cpu.cpc.as_ref().and_then(found::caps);
        let caps = caps.filter(|caps| caps.highest_perf >= caps.nominal_perf);
        let Some(caps) = caps else {
            let _ = writeln!(
                narf_console::Writer,
                "  cpu_capacity: CPU{at} missing/invalid highest performance.\n  \
                 cpu_capacity: partial information: fallback to 1024 for all CPUs"
            );
            return true;
        };
        known.push(caps);
    }
    let most = known.iter().map(|caps| caps.highest_perf).max();
    for (cpu, caps) in (0u32..).zip(&known) {
        set_cpu_capacity(cpu, caps.highest_perf, most.unwrap_or(1));
    }
    rebuild_sched_domains();
    let classes: Vec<u8> = cpus.iter().map(|cpu| cpu.class).collect();
    let Some(classes) = squeeze_classes(&classes) else {
        return true;
    };
    let psds: Vec<Psd> = cpus.iter().map(|cpu| cpu.psd).collect();
    let dmi_max_khz = dmi_max_khz();
    let mut done = CpuMask::new();
    for (cpu, (caps, class)) in known.into_iter().zip(classes).enumerate() {
        if done.contains(cpu) {
            continue;
        }
        let sharing = sharing_cpus(cpu, &psds);
        done |= sharing;
        let cppc = CppcCpu {
            caps,
            dmi_max_khz,
            capacity: u64::from(cpu_capacity(cpu as u32)),
            class,
        };
        let _ = register(cpu as u32, &sharing, &cppc);
    }
    true
}

/// What ACPI says of each CPU.
#[cfg(target_arch = "aarch64")]
mod found {
    use alloc::format;
    use alloc::vec::Vec;

    use narf_acpi::madt_gic::MadtGic;
    use narf_arch::aarch64::cpu::{aff_of_mpidr, mpidr_aff_of};

    use super::{decode_psd, Psd};
    use crate::acpi_cpc::{
        decode_cpc, perf_caps_with, processor_objects, Cpc, CpcReg, CppcError, PerfCaps,
        SPACE_SYSTEM_MEMORY,
    };

    pub(super) struct AcpiCpu {
        /// The efficiency class in the MADT.
        pub(super) class: u8,
        pub(super) cpc: Option<Cpc>,
        pub(super) psd: Psd,
    }

    /// Every possible CPU in the order of their numbers, or none if the MADT
    /// does not have one of them.
    pub(super) fn cpus(madt: &MadtGic) -> Vec<AcpiCpu> {
        let objects = processor_objects();
        let count = narf_lib::smp::cpu_count();
        let cpus = (0..count).map(|cpu| {
            let aff = mpidr_aff_of(cpu)?;
            let gicc = madt
                .cpu_interfaces
                .iter()
                .find(|gicc| aff_of_mpidr(gicc.mpidr) == aff)?;
            let object = objects
                .iter()
                .find(|(_, uid)| *uid == gicc.acpi_processor_uid);
            let evaluate = |name: &str| {
                let (path, _) = object?;
                narf_aml::eval::strict::evaluate_object(&format!("{path}.{name}"), &[]).ok()
            };
            // `_PSD` need not be there. A bad one makes the `_CPC` useless too.
            let psd = match evaluate("_PSD") {
                Some(value) => decode_psd(&value),
                None => Some(Psd::default()),
            };
            Some(AcpiCpu {
                class: gicc.processor_power_efficiency_class,
                cpc: psd.and_then(|_| decode_cpc(&evaluate("_CPC")?)),
                psd: psd.unwrap_or_default(),
            })
        });
        cpus.collect::<Option<Vec<_>>>().unwrap_or_default()
    }

    /// `cppc_get_perf_caps`.
    pub(super) fn caps(cpc: &Cpc) -> Option<PerfCaps> {
        perf_caps_with(cpc, &read).ok()
    }

    /// `cpc_read` of a register in memory.
    ///
    /// LINUX-GAP: one in a PCC subspace cannot be read (`send_pcc_cmd`). The PCC
    /// driver (`drivers/platform/src/pcc.rs`) does not serve the subspaces of
    /// the types 0 to 2, which CPPC uses.
    fn read(reg: CpcReg) -> Result<u64, CppcError> {
        if reg.space_id != SPACE_SYSTEM_MEMORY {
            return Err(CppcError::Unreadable);
        }
        // `GET_BIT_WIDTH`.
        let bits = match reg.access_width {
            0 => u32::from(reg.bit_width),
            width => 8u32.checked_shl(u32::from(width) - 1).unwrap_or(0),
        };
        if !matches!(bits, 8 | 16 | 32 | 64) {
            return Err(CppcError::Invalid);
        }
        // SAFETY: the firmware says that the register is there.
        let mapping = unsafe {
            narf_memory::ioremap::ioremap(
                reg.address,
                u64::from(bits / 8),
                narf_memory::ioremap::MmioAttrs::Device,
            )
        };
        let va = mapping.map_err(|_| CppcError::Unreadable)?.va();
        // SAFETY: `bits` of it are mapped, and the firmware aligns registers.
        let value = unsafe {
            match bits {
                8 => u64::from(core::ptr::read_volatile(va as *const u8)),
                16 => u64::from(core::ptr::read_volatile(va as *const u16)),
                32 => u64::from(core::ptr::read_volatile(va as *const u32)),
                _ => core::ptr::read_volatile(va as *const u64),
            }
        };
        // `MASK_VAL_READ`.
        let mask = match u32::from(reg.bit_width) {
            width @ 1..=63 => (1 << width) - 1,
            _ => u64::MAX,
        };
        Ok(value.checked_shr(u32::from(reg.bit_offset)).unwrap_or(0) & mask)
    }
}
