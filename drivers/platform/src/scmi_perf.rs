// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2018-2023 ARM Ltd.
// Linux sources for portions of this file:
// - drivers/cpufreq/scmi-cpufreq.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/cpufreq/scmi-cpufreq.c
//   Original authors: Sudeep Holla
// - drivers/firmware/arm_scmi/perf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/firmware/arm_scmi/perf.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. scmi_cpu_domain_id, scmi_get_sharing_cpus,
// scmi_cpufreq_init, scmi_perf_domain_attributes_get,
// scmi_perf_describe_levels_get and scmi_dvfs_device_opps_add are adapted from
// those files.

//! The performance domains of the CPUs behind SCMI (the `protocol@13` node).
//!
//! The devicetree says which CPU is in which domain, the firmware says at which
//! levels a domain runs and what power each takes. That gives the CPUs their
//! energy model ([`ScmiPolicy::register_energy_model`]). The levels stay with
//! the firmware: NARF has no cpufreq core on Arm that would request one.

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::of_cpu;
use narf_firmware::scmi::ScmiError;
use narf_firmware::scmi_perf::{
    ScmiPerfDomainAttributes, ScmiPerfLevel, ScmiPerfPowerScale, MAX_OPPS,
};
use narf_firmware_fdt as fdt;
use narf_lib::cpumask::CpuMask;
use narf_power::cpufreq_scmi_admission::{
    admit_scmi_domain, ScmiDomainFacts, ScmiLevel, ScmiPolicy, ScmiPowerScale,
};

use super::{cells_of, ChannelDesc, NodeInfo, ScmiHandle};

/// The `protocol@13` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerfNode {
    pub channel: Option<ChannelDesc>,
    /// The CPUs whose performance it controls, in the order of the tree.
    pub cpus: Vec<PerfCpu>,
}

/// What the node of a CPU says.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PerfCpu {
    /// Packed MPIDR affinity.
    pub affinity: u32,
    pub domain_id: u32,
    /// Its `operating-points-v2`, and whether that table is `opp-shared`.
    pub table: Option<(u32, bool)>,
}

/// `of_parse_phandle_with_args`: the phandle and the first argument of entry
/// `index` of a list whose providers say in `cells_name` how many arguments
/// each entry has.
fn entry(nodes: &[NodeInfo], list: &[u32], cells_name: &str, index: usize) -> Option<(u32, u32)> {
    let mut at = 0;
    for position in 0..=index {
        let phandle = *list.get(at)?;
        let provider = nodes.iter().find(|node| node.phandle() == Some(phandle));
        let count = match provider {
            Some(provider) => provider.u32_prop(cells_name)? as usize,
            // An empty entry.
            None if phandle == 0 => 0,
            None => return None,
        };
        if position == index {
            return (count > 0).then_some((phandle, *list.get(at + 1)?));
        }
        at = at.checked_add(count + 1)?;
    }
    None
}

/// `scmi_cpu_domain_id`. Linux takes the first of `clocks` whatever clock that
/// is, once one CPU has the performance node there or in `power-domains`. Here
/// only an entry with the performance node counts, except on the old Broadcom
/// machines whose `clocks` name another one.
fn domain_id(
    nodes: &[NodeInfo],
    props: fdt::PropIter<'_>,
    performance: Option<u32>,
    any_clock: bool,
) -> Option<u32> {
    let list = |name: &str| of_cpu::prop(props, name).map(cells_of);
    let clock = list("clocks").and_then(|clocks| entry(nodes, &clocks, "#clock-cells", 0));
    if let Some((phandle, id)) = clock {
        if any_clock || Some(phandle) == performance {
            return Some(id);
        }
    }
    let names = of_cpu::prop(props, "power-domain-names")?;
    let index = names
        .split(|&byte| byte == 0)
        .position(|name| name == b"perf")?;
    let (phandle, id) = entry(nodes, &list("power-domains")?, "#power-domain-cells", index)?;
    (Some(phandle) == performance).then_some(id)
}

/// The CPUs whose performance the node with the phandle `performance` controls.
pub(super) fn parse_cpus(
    blob: &[u8],
    nodes: &[NodeInfo],
    performance: Option<u32>,
) -> Vec<PerfCpu> {
    // `scmi_dev_used_by_cpus`.
    let any_clock = fdt::root_props(blob)
        .and_then(|props| of_cpu::prop(props, "compatible"))
        .is_some_and(|value| fdt::compatible_matches(value, "brcm,brcmstb"));
    let mut cpus = Vec::new();
    of_cpu::for_each_cpu(blob, |cpu| {
        let (Some(affinity), Some(domain_id)) = (
            cpu.aff(),
            domain_id(nodes, cpu.props, performance, any_clock),
        ) else {
            return;
        };
        let table = of_cpu::prop(cpu.props, "operating-points-v2")
            .and_then(|value| cells_of(value).first().copied());
        let shared = |table: u32| {
            let mut found = nodes.iter().filter(|node| node.phandle() == Some(table));
            found.any(|node| node.prop("opp-shared").is_some())
        };
        cpus.push(PerfCpu {
            affinity,
            domain_id,
            table: table.map(|table| (table, shared(table))),
        });
    });
    cpus
}

/// One domain as the firmware describes it (`struct perf_dom_info`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerfDomain {
    pub id: u32,
    pub attributes: ScmiPerfDomainAttributes,
    /// Levels are abstract, their frequency stands beside them.
    pub level_indexing: bool,
    /// Ascending by level.
    pub levels: Vec<ScmiPerfLevel>,
}

/// The domains that CPUs are in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Performance {
    pub power_scale: ScmiPowerScale,
    pub domains: Vec<PerfDomain>,
}

/// `scmi_perf_describe_levels_get`.
fn describe_levels(
    handle: &ScmiHandle,
    version: u16,
    id: u32,
) -> Result<Vec<ScmiPerfLevel>, ScmiError> {
    let mut levels: Vec<ScmiPerfLevel> = Vec::new();
    let mut index = 0;
    loop {
        // Firmware that repeats a level is wrong. The first one counts.
        let mut add = |level: ScmiPerfLevel| {
            let known = |other: &ScmiPerfLevel| other.level == level.level;
            if levels.len() < MAX_OPPS && !levels.iter().any(known) {
                levels.push(level);
            }
        };
        let (returned, remaining) =
            handle.with_client(|c| c.perf_describe_levels(version, id, index, &mut add))?;
        index += returned;
        if index as usize > MAX_OPPS {
            return Err(ScmiError::MalformedReply);
        }
        if returned == 0 || remaining == 0 {
            break;
        }
    }
    levels.sort_by_key(|level| level.level);
    Ok(levels)
}

/// `scmi_perf_protocol_init` for the domains that CPUs are in. A domain that the
/// firmware does not describe is left out.
pub(super) fn discover(handle: &ScmiHandle, node: &PerfNode) -> Result<Performance, ScmiError> {
    let version = handle.with_client(|c| c.perf_version())?;
    let attributes = handle.with_client(|c| c.perf_attributes(version))?;
    let mut ids: Vec<u32> = node.cpus.iter().map(|cpu| cpu.domain_id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.retain(|&id| id < attributes.num_domains);
    let mut domains = Vec::new();
    for id in ids {
        let Ok(attributes) = handle.with_client(|c| c.perf_domain_attributes(id)) else {
            continue;
        };
        let Ok(levels) = describe_levels(handle, version, id) else {
            continue;
        };
        domains.push(PerfDomain {
            id,
            attributes,
            level_indexing: version >= 4 && attributes.level_indexing_supported(),
            levels,
        });
    }
    Ok(Performance {
        power_scale: match attributes.power_scale {
            ScmiPerfPowerScale::BogoWatts => ScmiPowerScale::BogoWatts,
            ScmiPerfPowerScale::MilliWatts => ScmiPowerScale::MilliWatts,
            ScmiPerfPowerScale::MicroWatts => ScmiPowerScale::MicroWatts,
        },
        domains,
    })
}

impl PerfDomain {
    /// `mult_factor`: how many Hz a step of the level is.
    fn hz_per_level(&self) -> u64 {
        let level = u64::from(self.attributes.sustained_level);
        let hz = u64::from(self.attributes.sustained_freq_khz) * 1000;
        if hz == 0 || level == 0 || self.level_indexing {
            return 1000;
        }
        let mut out = narf_console::Writer;
        if hz % level != 0 {
            let _ = writeln!(out, "  arm-scmi: multiplier for domain {} rounded", self.id);
        }
        if hz < level {
            let _ = writeln!(
                out,
                "  arm-scmi: Wrong sustained perf/frequency(domain {})",
                self.id
            );
        }
        hz / level
    }

    /// `scmi_dvfs_device_opps_add`: the operating points of a domain of
    /// `cpu_count` CPUs.
    fn admit(&self, cpu_count: usize) -> Option<ScmiPolicy> {
        let (lowest, highest) = (self.levels.first()?, self.levels.last()?);
        let factor = self.hz_per_level();
        let levels: Vec<ScmiLevel> = self
            .levels
            .iter()
            .map(|level| {
                let value = if self.level_indexing {
                    level.indicative_freq_khz
                } else {
                    level.level
                };
                ScmiLevel {
                    level: level.level,
                    freq_khz: u32::try_from(u64::from(value).saturating_mul(factor) / 1000)
                        .unwrap_or(0),
                    latency_us: level.latency_us,
                    power: level.power,
                }
            })
            .collect();
        let facts = ScmiDomainFacts {
            domain_id: self.id,
            cpu_count: cpu_count as u32,
            // 0 where the firmware does not say.
            sustained_level: match self.attributes.sustained_level {
                0 => highest.level,
                level => level,
            },
            max_level: highest.level,
            min_level: lowest.level,
            fast_channel: self.attributes.fast_channel_supported(),
            // The channels are not mapped.
            fast_switch: false,
        };
        admit_scmi_domain(&facts, &levels).ok()
    }
}

/// CPUs that share one energy model.
#[derive(Clone, Debug)]
pub struct CpuDomain {
    /// The first CPU of the policy, which Linux registers the model for.
    pub cpu: u32,
    pub cpus: CpuMask,
    pub policy: ScmiPolicy,
}

/// `scmi_cpufreq_init` for every policy: which CPUs get a model, and of what
/// domain. `logical` gives the CPU of an affinity.
///
/// The CPUs of a policy are those of its domain. An operating point table in
/// the devicetree, which can be empty, may say that other CPUs share the
/// levels: with firmware that has a domain for each CPU, the model is for all of
/// them.
pub fn cpu_domains(
    performance: &Performance,
    node: &PerfNode,
    logical: &dyn Fn(u32) -> Option<u32>,
) -> Vec<CpuDomain> {
    let mut cpus: Vec<(u32, PerfCpu)> = node
        .cpus
        .iter()
        .filter_map(|cpu| Some((logical(cpu.affinity)?, *cpu)))
        .collect();
    cpus.sort_unstable_by_key(|(cpu, _)| *cpu);
    let those = |wanted: &dyn Fn(&PerfCpu) -> bool| -> CpuMask {
        let of = cpus.iter().filter(|(_, other)| wanted(other));
        of.map(|(cpu, _)| *cpu as usize).collect()
    };
    let mut governed = CpuMask::new();
    let mut described = CpuMask::new();
    let mut found = Vec::new();
    for (cpu, of) in &cpus {
        if governed.contains(*cpu as usize) {
            continue;
        }
        let policy_cpus = those(&|other| other.domain_id == of.domain_id);
        governed |= policy_cpus;
        // `dev_pm_opp_get_opp_count`.
        if described.contains(*cpu as usize) {
            continue;
        }
        let sharing = match of.table {
            Some((_, true)) => those(&|other| other.table == of.table),
            Some((_, false)) => CpuMask::single(*cpu as usize),
            None => policy_cpus,
        };
        let mut domains = performance.domains.iter();
        let Some(policy) = domains
            .find(|domain| domain.id == of.domain_id)
            .and_then(|domain| domain.admit(policy_cpus.count()))
        else {
            continue;
        };
        described |= sharing;
        found.push(CpuDomain {
            cpu: *cpu,
            cpus: sharing,
            policy,
        });
    }
    found
}

/// `scmi_cpufreq_register_em` for every policy.
pub(super) fn register_energy_models(performance: &Performance, node: &PerfNode) {
    for domain in cpu_domains(performance, node, &logical_cpu) {
        // Whether there is a model is up to the firmware.
        let _ =
            domain
                .policy
                .register_energy_model(domain.cpu, &domain.cpus, performance.power_scale);
    }
}

/// `of_cpu_node_to_id`, by the packed MPIDR affinity.
#[cfg(target_arch = "aarch64")]
fn logical_cpu(affinity: u32) -> Option<u32> {
    let of = narf_arch::aarch64::cpu::mpidr_aff_of;
    (0..narf_lib::smp::cpu_count()).find(|&cpu| of(cpu) == Some(affinity))
}

#[cfg(not(target_arch = "aarch64"))]
fn logical_cpu(_affinity: u32) -> Option<u32> {
    None
}
