// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2009-2010 Texas Instruments Incorporated.
// Linux sources for portions of this file:
// - drivers/opp/of.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/opp/of.c
//   Original authors: Nishanth Menon, Romit Dasgupta, Kevin Hilman
// - drivers/cpufreq/cpufreq-dt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/cpufreq/cpufreq-dt.c
//   Original authors: Shawn Guo, Viresh Kumar
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. dev_pm_opp_of_register_em,
// dev_pm_opp_calc_power, _get_dt_power and dev_pm_opp_of_get_sharing_cpus are
// adapted from those files.

//! Energy models from operating points: the power is what the devicetree says
//! (`opp-microwatt`), or comes from the voltage and the CPU's
//! `dynamic-power-coefficient` (Linux `dev_pm_opp_of_register_em`).
//!
//! In Linux a cpufreq driver asks for this when it sets up a policy. NARF has
//! no cpufreq driver for a devicetree machine, so [`register_devicetree`] does
//! what `cpufreq-dt` does as far as the model needs it: which CPUs share a
//! table, and the table.

use alloc::string::String;
use alloc::vec::Vec;

use narf_bus::of_cpu;
use narf_bus::opp::{Opp, OppTable};
use narf_lib::cpumask::CpuMask;

use super::{ActivePower, EmError, Source};

/// `dev_pm_opp_get_power`: of all regulators, in microwatts.
fn opp_power(opp: &Opp) -> u64 {
    opp.supplies.iter().map(|supply| supply.u_watt).sum()
}

/// `_get_dt_power`: the point of at least `khz`, whose power the devicetree
/// has.
fn given_power(table: &OppTable, khz: u64) -> Option<ActivePower> {
    let opp = table.find_freq_ceil(khz * 1000).ok()?;
    let power = opp_power(&opp);
    (power != 0).then_some(ActivePower {
        power,
        frequency: opp.freq() / 1000,
    })
}

/// `dev_pm_opp_calc_power`: the point of at least `khz`, with a power of
/// `coefficient * V^2 * f`. The coefficient is in uW/MHz/V^2.
pub fn calc_power(table: &OppTable, coefficient: u32, khz: u64) -> Option<ActivePower> {
    let opp = table.find_freq_ceil(khz * 1000).ok()?;
    let millivolt = opp.supplies.first()?.u_volt / 1000;
    if millivolt == 0 {
        return None;
    }
    let megahertz = opp.freq() / 1_000_000;
    Some(ActivePower {
        power: u64::from(coefficient) * millivolt * millivolt * megahertz / 1_000_000,
        frequency: opp.freq() / 1000,
    })
}

/// `dev_pm_opp_of_register_em`: `cpus`, `cpu` among them, run at the points of
/// `table`. `coefficient` is their `dynamic-power-coefficient`.
pub fn register(
    cpu: u32,
    cpus: &CpuMask,
    table: &OppTable,
    coefficient: Option<u32>,
) -> Result<(), EmError> {
    // `_of_has_opp_microwatt_property`.
    let first = table.find_freq_ceil(0).map_err(|_| EmError::Invalid)?;
    let given = |khz: u64| given_power(table, khz);
    let calculated = |khz: u64| calc_power(table, coefficient.unwrap_or(0), khz);
    let active_power: &dyn Fn(u64) -> Option<ActivePower> = if opp_power(&first) != 0 {
        &given
    } else if coefficient.is_some_and(|coefficient| coefficient != 0) {
        &calculated
    } else {
        return Err(EmError::Invalid);
    };
    let source = Source {
        nr_states: table.count(),
        active_power,
        get_cost: None,
        microwatts: true,
        set_inefficient: None,
    };
    super::register_perf_domain(cpu, cpus, &source)
}

/// What the node of a CPU says of its performance.
struct CpuNode {
    cpu: u32,
    path: String,
    /// `operating-points-v2`.
    table: Option<u32>,
    coefficient: Option<u32>,
}

/// The nodes of the CPUs that `logical` knows by their packed MPIDR affinity,
/// in the order of the CPUs.
fn cpu_nodes(blob: &[u8], logical: &dyn Fn(u32) -> Option<u32>) -> Vec<CpuNode> {
    let mut nodes = Vec::new();
    of_cpu::for_each_cpu(blob, |node| {
        if let Some(cpu) = node.aff().and_then(logical) {
            nodes.push(CpuNode {
                cpu,
                path: alloc::format!("/cpus/{}", node.name),
                table: of_cpu::phandles(node.props, "operating-points-v2")
                    .first()
                    .copied(),
                coefficient: of_cpu::prop_u32(node.props, "dynamic-power-coefficient"),
            });
        }
    });
    nodes.sort_unstable_by_key(|node| node.cpu);
    nodes
}

/// `dt_cpufreq_early_init` and `cpufreq_register_em_with_opp` for every CPU of
/// the devicetree `blob`.
pub fn register_devicetree(blob: &[u8], logical: &dyn Fn(u32) -> Option<u32>) {
    let nodes = cpu_nodes(blob, logical);
    let all: CpuMask = nodes.iter().map(|node| node.cpu as usize).collect();
    let mut done = CpuMask::new();
    for node in &nodes {
        if done.contains(node.cpu as usize) {
            continue;
        }
        let Ok(table) = narf_bus::opp::of::add_table(blob, &node.path) else {
            continue;
        };
        // `dev_pm_opp_of_get_sharing_cpus`.
        let cpus = match node.table {
            Some(shared) if table.shared() => nodes
                .iter()
                .filter(|other| other.table == Some(shared))
                .map(|other| other.cpu as usize)
                .collect(),
            Some(_) => CpuMask::single(node.cpu as usize),
            // Without `operating-points-v2` all CPUs share their points.
            None => all,
        };
        done |= cpus;
        // Whether there is a model is up to the devicetree.
        let _ = register(node.cpu, &cpus, &table, node.coefficient);
    }
}
