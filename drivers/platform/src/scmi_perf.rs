// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2018-2023 ARM Ltd.
// Linux sources for portions of this file:
// - drivers/cpufreq/scmi-cpufreq.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/scmi-cpufreq.c
//   Original authors: Sudeep Holla
// - drivers/firmware/arm_scmi/perf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/firmware/arm_scmi/perf.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. scmi_cpu_domain_id,
// scmi_perf_domain_attributes_get, scmi_perf_describe_levels_get and
// scmi_dvfs_device_opps_add are adapted from those files.

//! The performance domains of the CPUs behind SCMI (the `protocol@13` node).
//!
//! The devicetree says which CPU is in which domain, the firmware says at which
//! levels a domain runs and what power each takes. The driver that sets those
//! levels, and gives the CPUs their energy model, is in [`super::cpufreq`].

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::of_cpu;
use narf_firmware::scmi::{BaseInfo, ScmiError};
use narf_firmware::scmi_perf::{
    perf_msg, ScmiPerfDomainAttributes, ScmiPerfLevel, ScmiPerfPowerScale, MAX_OPPS,
};
use narf_firmware_fdt as fdt;
use narf_power::cpufreq_policy::Frequency;
use narf_power::cpufreq_scmi_admission::{
    admit_scmi_domain, ScmiDomainFacts, ScmiLevel, ScmiPolicy, ScmiPowerScale,
};

use super::perf_ops::FastChannels;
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
#[derive(Clone, Debug)]
pub struct PerfDomain {
    pub id: u32,
    pub attributes: ScmiPerfDomainAttributes,
    /// Levels are abstract, their frequency stands beside them.
    pub level_indexing: bool,
    /// Ascending by level.
    pub levels: Vec<ScmiPerfLevel>,
    /// `mult_factor`: how many Hz a step of the level is.
    pub hz_per_level: u64,
    pub(super) channels: FastChannels,
}

/// The performance protocol of one firmware, with the domains that CPUs are in.
#[derive(Clone, Debug)]
pub struct Performance {
    pub power_scale: ScmiPowerScale,
    pub domains: Vec<PerfDomain>,
    pub(super) handle: Arc<ScmiHandle>,
    pub(super) version: u16,
    /// `notify_lim_cmd`: the firmware knows the message that asks to be told of new
    /// limits.
    pub(super) notifies_limits: bool,
    /// [`level_get_quirk`].
    pub(super) level_get_quirk: bool,
}

/// `perf_level_get_fc_force`: firmware of Qualcomm that has a fast channel to read
/// the level, and does not say so.
pub(super) fn level_get_quirk(handle: &ScmiHandle, base: &BaseInfo) -> bool {
    let version = || handle.with_client(|c| c.implementation_version());
    base.vendor_str() == b"Qualcomm" && version().is_ok_and(|version| version >= 0x2_0000)
}

/// `scmi_perf_describe_levels_get`.
fn describe_levels(
    handle: &ScmiHandle,
    version: u16,
    id: u32,
    indexing: bool,
) -> Result<Vec<ScmiPerfLevel>, ScmiError> {
    let mut levels: Vec<ScmiPerfLevel> = Vec::new();
    let mut index = 0;
    loop {
        // Firmware that repeats a level is wrong. The first one counts.
        let mut add = |level: ScmiPerfLevel| {
            let known = |other: &ScmiPerfLevel| {
                other.level == level.level || (indexing && other.level_index == level.level_index)
            };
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
pub(super) fn discover(
    handle: &Arc<ScmiHandle>,
    node: &PerfNode,
    level_get_quirk: bool,
) -> Result<Performance, ScmiError> {
    let version = handle.with_client(|c| c.perf_version())?;
    let attributes = handle.with_client(|c| c.perf_attributes(version))?;
    let notifies = handle.with_client(|c| c.perf_message_attributes(perf_msg::NOTIFY_LIMITS));
    let mut ids: Vec<u32> = node.cpus.iter().map(|cpu| cpu.domain_id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.retain(|&id| id < attributes.num_domains);
    let mut domains = Vec::new();
    for id in ids {
        let Ok(attributes) = handle.with_client(|c| c.perf_domain_attributes(id)) else {
            continue;
        };
        let level_indexing = version >= 4 && attributes.level_indexing_supported();
        let Ok(levels) = describe_levels(handle, version, id, level_indexing) else {
            continue;
        };
        domains.push(PerfDomain {
            id,
            attributes,
            level_indexing,
            levels,
            hz_per_level: hz_per_level(id, &attributes, level_indexing),
            channels: FastChannels::default(),
        });
    }
    Ok(Performance {
        power_scale: match attributes.power_scale {
            ScmiPerfPowerScale::BogoWatts => ScmiPowerScale::BogoWatts,
            ScmiPerfPowerScale::MilliWatts => ScmiPowerScale::MilliWatts,
            ScmiPerfPowerScale::MicroWatts => ScmiPowerScale::MicroWatts,
        },
        domains,
        handle: handle.clone(),
        version,
        notifies_limits: notifies.is_ok(),
        level_get_quirk,
    })
}

/// `mult_factor` as `scmi_perf_domain_attributes_get` works it out.
fn hz_per_level(id: u32, attributes: &ScmiPerfDomainAttributes, level_indexing: bool) -> u64 {
    let level = u64::from(attributes.sustained_level);
    let hz = u64::from(attributes.sustained_freq_khz) * 1000;
    if hz == 0 || level == 0 || level_indexing {
        return 1000;
    }
    let mut out = narf_console::Writer;
    if hz % level != 0 {
        let _ = writeln!(out, "  arm-scmi: multiplier for domain {id} rounded");
    }
    if hz < level {
        let _ = writeln!(
            out,
            "  arm-scmi: Wrong sustained perf/frequency(domain {id})"
        );
    }
    hz / level
}

impl PerfDomain {
    fn hz(&self, level: &ScmiPerfLevel) -> u64 {
        let value = match self.level_indexing {
            true => level.indicative_freq_khz,
            false => level.level,
        };
        u64::from(value).saturating_mul(self.hz_per_level)
    }

    /// The frequency of `level`, in kHz.
    fn khz(&self, level: &ScmiPerfLevel) -> u32 {
        u32::try_from(self.hz(level) / 1000).unwrap_or(0)
    }

    /// What `level` is called in a message.
    fn wire(&self, level: &ScmiPerfLevel) -> u32 {
        match self.level_indexing {
            true => level.level_index,
            false => level.level,
        }
    }

    /// `scmi_perf_xlate_opp_to_freq`: the frequency of what a message calls `wire`.
    pub(super) fn khz_of(&self, wire: u32) -> Option<u32> {
        let mut levels = self.levels.iter();
        let level = levels.find(|level| self.wire(level) == wire)?;
        Some(self.khz(level))
    }

    /// What a limit leaves that a message calls `wire`: the frequency of that level,
    /// or of the next lower one if the firmware has not listed it.
    pub(super) fn highest_khz(&self, wire: u32) -> Option<u32> {
        if self.level_indexing {
            return self.khz_of(wire);
        }
        let mut below = self.levels.iter().rev().filter(|level| level.level <= wire);
        let level = below.next().or(self.levels.first())?;
        Some(self.khz(level))
    }

    /// `scmi_dvfs_device_opps_add` and `dev_pm_opp_init_cpufreq_table`: what the
    /// domain can run at, ascending, with what a message calls it. Those above the
    /// sustained frequency are for boost. Firmware that names no sustained frequency
    /// has none of these; in Linux it would have nothing else, and no policy.
    pub(super) fn frequencies(&self) -> Vec<Frequency> {
        let sustained = match self.attributes.sustained_freq_khz {
            0 => u64::MAX,
            khz => u64::from(khz) * 1000,
        };
        let mut table: Vec<Frequency> = Vec::with_capacity(self.levels.len());
        for level in &self.levels {
            let khz = self.khz(level);
            // Of two levels with one frequency the lower one stays.
            if khz != 0 && !table.iter().any(|known| known.khz == khz) {
                table.push(Frequency {
                    khz,
                    data: self.wire(level),
                    boost: self.hz(level) > sustained,
                });
            }
        }
        table.sort_unstable_by_key(|frequency| frequency.khz);
        table
    }

    /// The operating points of a domain of `cpu_count` CPUs with their power.
    pub(super) fn admit(&self, cpu_count: usize) -> Option<ScmiPolicy> {
        let (lowest, highest) = (self.levels.first()?, self.levels.last()?);
        let levels: Vec<ScmiLevel> = self
            .levels
            .iter()
            .map(|level| ScmiLevel {
                level: level.level,
                freq_khz: self.khz(level),
                latency_us: level.latency_us,
                power: level.power,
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
            fast_switch: self.channels.sets_level(),
        };
        admit_scmi_domain(&facts, &levels).ok()
    }
}

/// `of_cpu_node_to_id`, by the packed MPIDR affinity.
#[cfg(target_arch = "aarch64")]
pub(crate) fn logical_cpu(affinity: u32) -> Option<u32> {
    let of = narf_arch::aarch64::cpu::mpidr_aff_of;
    (0..narf_lib::smp::cpu_count()).find(|&cpu| of(cpu) == Some(affinity))
}

#[cfg(not(target_arch = "aarch64"))]
pub(crate) fn logical_cpu(_affinity: u32) -> Option<u32> {
    None
}
