// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: 2017 ARM Ltd.
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file (Linux 7.3, GPL-2.0-only):
// - drivers/perf/arm_pmu_acpi.c, drivers/perf/arm_pmu_platform.c,
//   drivers/perf/arm_pmu.c
//   Original authors: Mark Rutland, Will Deacon
// Rewritten in Rust for NARF, 2026-12-24.
// Linux kernel credits: see LICENSES.md.

//! Which PMUs firmware describes, with the CPUs and the interrupts of each.
//!
//! ACPI has one interrupt per CPU in the MADT and no word on the PMU itself,
//! so the CPUs of one model (MIDR) make one PMU. A devicetree has one node per
//! PMU, whose interrupt is a PPI, of all CPUs or of a GIC partition, or one
//! SPI per CPU. [`probe`] registers what it finds and enables the interrupts,
//! once the secondary CPUs are up.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_arch::aarch64::cpu::{aff_of_mpidr, mpidr_aff_of};
use narf_arch::aarch64::pmu::{register, PmuDesc};
use narf_arch::aarch64::pmu_events::{CacheMap, GENERIC_NAME, OF_DEVICE_IDS};
use narf_firmware_fdt as fdt;
use narf_lib::cpumask::CpuMask;
use narf_lib::smp_call::call_on_cpu;

use super::gic;

/// The first PPI.
const PPI_BASE: u32 = 16;

/// A PMU as firmware describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FwPmu {
    pub(crate) name: String,
    pub(crate) cache_map: CacheMap,
    pub(crate) cpus: CpuMask,
    /// No `PERF_PMU_CAP_NO_INTERRUPT`.
    pub(crate) has_irq: bool,
    /// The interrupt (INTID) of each CPU that has one.
    pub(crate) irqs: Vec<(usize, u32)>,
}

/// One interrupt of a devicetree PMU node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DtIrq {
    /// A PPI, with the phandle of its partition if it has one.
    Ppi(u32, Option<u32>),
    Spi(u32),
}

fn be_words(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|word| u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
}

fn prop<'a>(mut props: fdt::PropIter<'a>, name: &str) -> Option<&'a [u8]> {
    props
        .find(|&(prop, _)| prop == name)
        .map(|(_, value)| value)
}

/// `of_cpu_node_to_id` of the CPU node with this phandle.
fn cpu_of_phandle(
    blob: &[u8],
    phandle: u32,
    cpu_of: &impl Fn(u32) -> Option<usize>,
) -> Option<usize> {
    let mut mpidr = None;
    fdt::for_phandle(blob, phandle, |_, props, cells| {
        let reg = prop(props, "reg").unwrap_or(&[]);
        let mut words = be_words(reg);
        mpidr = match cells.address {
            1 => words.next().map(u64::from),
            2 => words
                .next()
                .zip(words.next())
                .map(|(high, low)| (u64::from(high) << 32) | u64::from(low)),
            _ => None,
        };
    });
    cpu_of(aff_of_mpidr(mpidr?))
}

/// The CPUs of a GICv3 PPI partition (`interrupt-partition-N`'s `affinity`).
fn partition_cpus(blob: &[u8], phandle: u32, cpu_of: &impl Fn(u32) -> Option<usize>) -> CpuMask {
    let mut cpus = CpuMask::EMPTY;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        cpus = be_words(prop(props, "affinity").unwrap_or(&[]))
            .filter_map(|cpu| cpu_of_phandle(blob, cpu, cpu_of))
            .collect();
    });
    cpus
}

/// `pmu_parse_irqs`: the CPUs of a PMU and their interrupts. `None` is
/// `-EINVAL`, and the node registers nothing.
fn parse_irqs(
    blob: &[u8],
    irqs: &[DtIrq],
    affinity: Option<&[u8]>,
    all: CpuMask,
    cpu_of: &impl Fn(u32) -> Option<usize>,
) -> Option<(CpuMask, Vec<(usize, u32)>)> {
    match irqs {
        // "In this case we have no idea which CPUs are covered by the PMU. To
        // match our prior behaviour, we assume all CPUs in this case."
        &[] => return Some((all, Vec::new())),
        &[DtIrq::Ppi(intid, partition)] => {
            let cpus = partition.map_or(all, |phandle| partition_cpus(blob, phandle, cpu_of));
            return Some((cpus, cpus.iter().map(|cpu| (cpu, intid)).collect()));
        }
        _ => {}
    }
    let mut found: Vec<(usize, u32)> = Vec::new();
    for (index, irq) in irqs.iter().enumerate() {
        // "multiple PPIs or mismatched SPI/PPI detected".
        let DtIrq::Spi(intid) = *irq else {
            return None;
        };
        let cpu = match affinity {
            Some(list) => cpu_of_phandle(blob, be_words(list).nth(index)?, cpu_of),
            // "we guess irq affinity matches our logical CPU order".
            None => all.contains(index).then_some(index),
        };
        let Some(cpu) = cpu else {
            continue;
        };
        // "multiple PMU IRQs for the same CPU detected".
        if found.iter().any(|&(other, _)| other == cpu) {
            return None;
        }
        found.push((cpu, intid));
    }
    Some((found.iter().map(|&(cpu, _)| cpu).collect(), found))
}

/// The PMU nodes of a devicetree (`armv8_pmu_of_device_ids`), in tree order.
/// `all` are the CPUs of the machine and `cpu_of` gives the one with an MPIDR
/// affinity (as [`aff_of_mpidr`] packs it).
pub(crate) fn dt_pmus(
    blob: &[u8],
    all: CpuMask,
    cpu_of: impl Fn(u32) -> Option<usize>,
) -> Vec<FwPmu> {
    let mut out = Vec::new();
    // `interrupt-parent` is inherited: the one in effect at each level.
    let mut parents = alloc::vec![fdt::root_props(blob).and_then(fdt::prop_interrupt_parent)];
    fdt::walk_nodes(blob, |path, props| {
        parents.truncate(usize::from(path.depth()));
        let inherited = parents.last().copied().flatten();
        parents.push(fdt::prop_interrupt_parent(props).or(inherited));

        // of_device_get_match_data: the first of the node's strings, which go
        // from the special to the general, that the driver knows.
        let mut matched = None;
        fdt::for_each_compatible_string(prop(props, "compatible").unwrap_or(&[]), |compatible| {
            if matched.is_none() {
                matched = OF_DEVICE_IDS.iter().find(|id| id.0 == compatible);
            }
        });
        let Some(&(_, name, cache_map)) = matched else {
            return;
        };
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut irqs = Vec::new();
        fdt::for_each_interrupt(blob, props, inherited, |_, cells| match *cells {
            [1, number, _, ..] if number < 16 => irqs.push(DtIrq::Ppi(
                PPI_BASE + number,
                cells.get(3).copied().filter(|&phandle| phandle != 0),
            )),
            [0, number, _, ..] => irqs.push(DtIrq::Spi(gic::SPI_BASE.saturating_add(number))),
            _ => {}
        });
        let affinity = prop(props, "interrupt-affinity");
        if let Some((cpus, cpu_irqs)) = parse_irqs(blob, &irqs, affinity, all, &cpu_of) {
            out.push(FwPmu {
                name: String::from(name),
                cache_map,
                cpus,
                has_irq: !irqs.is_empty(),
                irqs: cpu_irqs,
            });
        }
    });
    out
}

/// A CPU for [`acpi_pmus`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct AcpiCpu {
    pub(crate) cpu: usize,
    /// `MIDR_EL1`.
    pub(crate) midr: u32,
    /// `performance_interrupt` of its GICC, 0 for none: "QEMU advertises this
    /// by using a GSI of zero, which is not known to be valid on any hardware".
    pub(crate) gsi: u32,
}

/// `pmu_irq_matches`: a PPI has one number on all CPUs of a PMU; each may have
/// an SPI of its own.
fn irq_matches(others: &[(usize, u32)], intid: u32) -> bool {
    others
        .iter()
        .all(|&(_, other)| other == intid || (intid >= gic::SPI_BASE && other >= gic::SPI_BASE))
}

/// `arm_pmu_acpi_probe`: one PMU for each model among the CPUs that are up.
/// The caller numbers those that turn out to be there.
pub(crate) fn acpi_pmus(cpus: &[AcpiCpu]) -> Vec<FwPmu> {
    let mut out: Vec<(u32, FwPmu)> = Vec::new();
    for &AcpiCpu { cpu, midr, gsi } in cpus {
        let at = match out.iter().position(|(cpuid, _)| *cpuid == midr) {
            Some(at) => at,
            None => {
                out.push((
                    midr,
                    FwPmu {
                        name: String::from(GENERIC_NAME),
                        cache_map: CacheMap::Generic,
                        cpus: CpuMask::EMPTY,
                        has_irq: true,
                        irqs: Vec::new(),
                    },
                ));
                out.len() - 1
            }
        };
        let pmu = &mut out[at].1;
        pmu.cpus.set(cpu);
        if gsi != 0 && irq_matches(&pmu.irqs, gsi) {
            pmu.irqs.push((cpu, gsi));
        }
    }
    out.into_iter().map(|(_, pmu)| pmu).collect()
}

fn midr_here(_: u64) -> u64 {
    let midr: u64;
    // SAFETY: MIDR_EL1 is readable at EL1.
    unsafe {
        core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack));
    }
    midr
}

fn enable_irq_here(_: u64) -> u64 {
    gic::enable_pmu_irq();
    1
}

/// `cpu_pmu_init`: register the PMU and enable the interrupts of its CPUs. The
/// PMU of each has been reset when the CPU came up.
fn install(pmu: FwPmu) -> bool {
    let registered = register(PmuDesc {
        name: pmu.name,
        cpus: pmu.cpus,
        has_irq: pmu.has_irq,
        cache_map: pmu.cache_map,
    });
    if registered.is_none() {
        return false;
    }
    for (cpu, intid) in pmu.irqs {
        if gic::set_pmu_irq(cpu, intid).is_err() {
            continue;
        }
        // The dispatch slot is the interrupt's for good; all CPUs share the
        // one of a PPI, so it may be taken already.
        let _ = crate::vector::reserve(gic::spi_vector(intid));
        // A CPU that is not up enables it when it comes up.
        let _ = call_on_cpu(cpu as u32, enable_irq_here, 0);
    }
    true
}

/// `armv8_pmu_driver_init`: register the PMUs that ACPI describes, or on a
/// devicetree machine those of the tree at `dtb`. How many there are.
///
/// # Safety
/// On the boot CPU at EL1, once, after the secondary CPUs were started and the
/// interrupt controller is up. `dtb` is the physical address of the tree that
/// boot validated.
pub unsafe fn probe(dtb: Option<u64>) -> usize {
    const MAX_DTB_BYTES: usize = 2 * 1024 * 1024;
    let cpus = narf_lib::smp::cpu_count();
    let aff = |cpu: u32| mpidr_aff_of(cpu).unwrap_or(cpu);
    if let Some(madt) = narf_acpi::madt_gic::discovered() {
        let online: Vec<AcpiCpu> = (0..cpus)
            .filter_map(|cpu| {
                let midr = call_on_cpu(cpu, midr_here, 0).ok()?;
                let gicc = madt
                    .cpu_interfaces
                    .iter()
                    .find(|gicc| aff_of_mpidr(gicc.mpidr) == aff(cpu));
                Some(AcpiCpu {
                    cpu: cpu as usize,
                    midr: midr as u32,
                    gsi: gicc.map_or(0, |gicc| gicc.performance_interrupt_gsiv),
                })
            })
            .collect();
        let mut index = 0;
        for mut pmu in acpi_pmus(&online) {
            pmu.name = format!("{}_{}", pmu.name, index);
            index += usize::from(install(pmu));
        }
        return index;
    }
    // SAFETY: the caller's contract; `discover` validates the header and caps
    // what is read.
    let Some(blob) = dtb.and_then(|dtb| unsafe { fdt::discover(dtb as usize, MAX_DTB_BYTES) })
    else {
        return 0;
    };
    let cpu_of = |want: u32| {
        (0..cpus)
            .find(|&cpu| aff(cpu) == want)
            .map(|cpu| cpu as usize)
    };
    dt_pmus(blob, CpuMask::first_n(cpus as usize), cpu_of)
        .into_iter()
        .map(|pmu| usize::from(install(pmu)))
        .sum()
}
