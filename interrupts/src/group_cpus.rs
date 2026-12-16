// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Adapted from Linux lib/group_cpus.c (Copyright (C) 2016 Thomas Gleixner,
// Copyright (C) 2016-2017 Christoph Hellwig), kernel/irq/affinity.c (same
// authors) and the heapsort of lib/sort.c, at ~/git/linux ecd997b0189a.
// Modified 2026-12-14 for NARF: topology is passed in as a `CpuTopology`
// instead of read from globals, and masks are returned in a `Vec`.

//! Multiqueue interrupt spreading: Linux `group_cpus_evenly`
//! (`lib/group_cpus.c`), `irq_create_affinity_masks` and
//! `irq_calc_affinity_vectors` (`kernel/irq/affinity.c`).
//!
//! `group_cpus_evenly(n)` splits the CPUs into `n` groups, NUMA node by NUMA
//! node, keeping SMT siblings and L2 clusters together, present CPUs first
//! and the other possible CPUs second, so every possible CPU is in exactly
//! one group. `irq_create_affinity_masks` turns that into one
//! [`IrqAffinityDesc`] per vector of a device's block: the `pre_vectors`
//! and `post_vectors` take `irq_default_affinity` and stay unmanaged, the
//! ones in between get a group each and are managed (their CPU is chosen
//! inside the group by the vector matrix, and they cannot be moved from
//! user space; see [`crate::affinity`]).
//!
//! The topology is a [`CpuTopology`]: the live one ([`CpuTopology::live`])
//! reads the SRAT node of each CPU, the scheduler's SMT masks and the L2
//! cluster; tests build a synthetic multi-node one.

use alloc::vec;
use alloc::vec::Vec;

use narf_lib::cpumask::CpuMask;

use crate::affinity::IrqAffinityDesc;

/// Linux `IRQ_AFFINITY_MAX_SETS`.
pub const IRQ_AFFINITY_MAX_SETS: usize = 4;

/// What `group_cpus_evenly` reads of the machine: `cpu_present_mask`,
/// `cpu_possible_mask`, `cpu_to_node`, `topology_sibling_cpumask` and
/// `topology_cluster_cpumask`.
pub struct CpuTopology<'a> {
    /// `cpu_present_mask`.
    pub present: CpuMask,
    /// `cpu_possible_mask`.
    pub possible: CpuMask,
    /// `nr_node_ids`: nodes are `0..nr_node_ids`.
    pub nr_node_ids: u32,
    /// `cpu_to_node(cpu)`.
    pub node_of: &'a dyn Fn(usize) -> u32,
    /// `topology_sibling_cpumask(cpu)`.
    pub sibling: &'a dyn Fn(usize) -> CpuMask,
    /// `topology_cluster_cpumask(cpu)`.
    pub cluster: &'a dyn Fn(usize) -> CpuMask,
}

impl core::fmt::Debug for CpuTopology<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CpuTopology")
            .field("present", &self.present)
            .field("possible", &self.possible)
            .field("nr_node_ids", &self.nr_node_ids)
            .finish_non_exhaustive()
    }
}

/// `cpu_to_node(cpu)` on this machine: the SRAT proximity domain's dense
/// node, node 0 without one (Linux's dummy NUMA init puts every CPU on node
/// 0).
pub fn cpu_to_node(cpu: usize) -> u32 {
    narf_acpi::cpu_node(cpu as u32).unwrap_or(0)
}

/// `topology_sibling_cpumask(cpu)`: the scheduler's SMT mask.
fn live_sibling(cpu: usize) -> CpuMask {
    narf_scheduler::current().smt_mask(cpu)
}

/// `topology_cluster_cpumask(cpu)`. x86 `cpu_clustergroup_mask` is
/// `cpu_l2c_shared_mask`, which `match_l2c` builds from the L2 cache id and,
/// without one (AMD), from the SMT siblings. Elsewhere the generic
/// `cpumask_of(cpu)` (NARF has no arm64 cluster topology yet).
fn live_cluster(cpu: usize) -> CpuMask {
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::cache_topology::cpu_cluster_id;
        match cpu_cluster_id(cpu) {
            Some(id) => narf_lib::smp::possible_mask()
                .iter()
                .filter(|&c| cpu_cluster_id(c) == Some(id))
                .collect::<CpuMask>()
                .with(cpu),
            None => live_sibling(cpu),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        CpuMask::single(cpu)
    }
}

fn live_node_of(cpu: usize) -> u32 {
    cpu_to_node(cpu)
}

impl CpuTopology<'static> {
    /// This machine. NARF's present CPUs are its possible ones (no
    /// physically hot-added CPUs).
    pub fn live() -> Self {
        let possible = narf_lib::smp::possible_mask();
        let nr_node_ids = possible.iter().map(cpu_to_node).max().map_or(1, |n| n + 1);
        Self {
            present: possible,
            possible,
            nr_node_ids,
            node_of: &live_node_of,
            sibling: &live_sibling,
            cluster: &live_cluster,
        }
    }
}

/// `grp_spread_init_one`: move `cpus_per_grp` CPUs of `nmsk` into `irqmsk`,
/// each CPU's SMT siblings first.
fn grp_spread_init_one(
    topo: &CpuTopology<'_>,
    irqmsk: &mut CpuMask,
    nmsk: &mut CpuMask,
    mut cpus_per_grp: u32,
) {
    while cpus_per_grp > 0 {
        let Some(cpu) = nmsk.first() else {
            return;
        };
        nmsk.clear(cpu);
        irqmsk.set(cpu);
        cpus_per_grp -= 1;
        // If the cpu has siblings, use them first.
        for sibl in (topo.sibling)(cpu).iter() {
            if cpus_per_grp == 0 {
                break;
            }
            if !nmsk.contains(sibl) {
                continue;
            }
            nmsk.clear(sibl);
            irqmsk.set(sibl);
            cpus_per_grp -= 1;
        }
    }
}

/// `struct node_groups`: `n` is `ncpus` before [`alloc_groups_to_nodes`]
/// and `ngroups` after (Linux's union).
#[derive(Copy, Clone, Debug)]
struct NodeGroups {
    id: u32,
    n: u32,
}

/// `ncpus_cmp_func`: `ln->ncpus - rn->ncpus` as an `int`, which puts the
/// `UINT_MAX` (empty) entries first.
fn ncpus_cmp(l: &NodeGroups, r: &NodeGroups) -> i32 {
    l.n.wrapping_sub(r.n) as i32
}

/// Linux `sort()` (`lib/sort.c` `__sort_r`): the bottom-up heapsort, so
/// that nodes or clusters with equal CPU counts are visited in the order
/// Linux visits them.
fn linux_sort(v: &mut [NodeGroups]) {
    let num = v.len();
    let mut n = num;
    let mut a = num / 2;
    if a == 0 {
        return;
    }
    // `parent(i, lsbit, size)` with size 1.
    let parent = |i: usize| {
        let i = i - 1;
        let i = i - (i & 1);
        i / 2
    };
    let mut shift = 0usize;
    loop {
        if a != 0 {
            a -= 1 << shift;
        } else if n > 3 {
            n -= 1;
            v.swap(0, n);
            shift = usize::from(ncpus_cmp(&v[1], &v[2]) <= 0);
            a = 1 << shift;
            n -= 1;
            v.swap(a, n);
        } else {
            break;
        }
        let mut b = a;
        let (mut c, mut d);
        loop {
            c = 2 * b + 1;
            d = c + 1;
            if d >= n {
                break;
            }
            b = if ncpus_cmp(&v[c], &v[d]) > 0 { c } else { d };
        }
        if d == n {
            b = c;
        }
        while b != a && ncpus_cmp(&v[a], &v[b]) >= 0 {
            b = parent(b);
        }
        let c = b;
        while b != a {
            b = parent(b);
            v.swap(b, c);
        }
    }
    n -= 1;
    v.swap(0, n);
    if n == 2 && ncpus_cmp(&v[0], &v[1]) > 0 {
        v.swap(0, 1);
    }
}

/// `alloc_groups_to_nodes`: give each node (or cluster) groups in
/// proportion to its CPUs, smallest first, at least one each, never more
/// than its CPUs.
fn alloc_groups_to_nodes(mut numgrps: u32, numcpus: u32, groups: &mut [NodeGroups]) {
    let mut remaining_ncpus = numcpus;
    linux_sort(groups);
    for g in groups.iter_mut() {
        if g.n == u32::MAX {
            continue;
        }
        let ncpus = g.n;
        let ngroups = 1.max(
            (u64::from(numgrps) * u64::from(ncpus) / u64::from(remaining_ncpus.max(1))) as u32,
        );
        g.n = ngroups;
        remaining_ncpus -= ncpus;
        numgrps = numgrps.saturating_sub(ngroups);
    }
}

/// `alloc_nodes_groups`: the groups of every node of `nodemsk` that has
/// CPUs in `cpu_mask`; `UINT_MAX` for the others.
fn alloc_nodes_groups(
    numgrps: u32,
    node_to_cpumask: &[CpuMask],
    cpu_mask: &CpuMask,
    nodemsk: &[bool],
) -> Vec<NodeGroups> {
    let mut groups: Vec<NodeGroups> = (0..node_to_cpumask.len() as u32)
        .map(|id| NodeGroups { id, n: u32::MAX })
        .collect();
    let mut numcpus = 0u32;
    for (n, &set) in nodemsk.iter().enumerate() {
        if !set {
            continue;
        }
        let ncpus = (*cpu_mask & node_to_cpumask[n]).count() as u32;
        if ncpus == 0 {
            continue;
        }
        numcpus += ncpus;
        groups[n].n = ncpus;
    }
    let numgrps = numcpus.min(numgrps);
    alloc_groups_to_nodes(numgrps, numcpus, &mut groups);
    groups
}

/// `assign_cpus_to_groups`: spread `nv.n` groups over the `ncpus` CPUs of
/// `nmsk`, starting at `*curgrp` and wrapping at `last_grp`.
fn assign_cpus_to_groups(
    topo: &CpuTopology<'_>,
    ncpus: u32,
    nmsk: &mut CpuMask,
    ngroups: u32,
    masks: &mut [CpuMask],
    curgrp: &mut usize,
    last_grp: usize,
) {
    // Account for rounding errors.
    let mut extra_grps = ncpus - ngroups * (ncpus / ngroups);
    for _ in 0..ngroups {
        let mut cpus_per_grp = ncpus / ngroups;
        if extra_grps != 0 {
            cpus_per_grp += 1;
            extra_grps -= 1;
        }
        if *curgrp >= last_grp {
            *curgrp = 0;
        }
        grp_spread_init_one(topo, &mut masks[*curgrp], nmsk, cpus_per_grp);
        *curgrp += 1;
    }
}

/// `alloc_cluster_groups`: the clusters of `node_cpumask` and their group
/// counts; empty when the node has more clusters than groups (crossing
/// clusters is then inevitable).
fn alloc_cluster_groups(
    topo: &CpuTopology<'_>,
    ncpus: u32,
    ngroups: u32,
    node_cpumask: &CpuMask,
) -> Option<(Vec<CpuMask>, Vec<NodeGroups>)> {
    let mut msk = *node_cpumask;
    let mut ncluster = 0u32;
    // Probe how many clusters in this node.
    while let Some(cpu) = msk.first() {
        let cluster_mask = (topo.cluster)(cpu);
        if cluster_mask.is_empty() {
            return None;
        }
        msk = msk.and_not(&cluster_mask);
        ncluster += 1;
    }
    if ncluster == 0 || ncluster > ngroups {
        return None;
    }
    let mut clusters = Vec::with_capacity(ncluster as usize);
    let mut groups = Vec::with_capacity(ncluster as usize);
    let mut msk = *node_cpumask;
    for n in 0..ncluster {
        let cpu = msk.first()?;
        let cluster_mask = (topo.cluster)(cpu);
        let nc = (cluster_mask & *node_cpumask).count() as u32;
        clusters.push(cluster_mask);
        groups.push(NodeGroups { id: n, n: nc });
        msk = msk.and_not(&cluster_mask);
    }
    alloc_groups_to_nodes(ngroups, ncpus, &mut groups);
    Some((clusters, groups))
}

/// `__try_group_cluster_cpus`: group a node cluster by cluster.
fn try_group_cluster_cpus(
    topo: &CpuTopology<'_>,
    ncpus: u32,
    ngroups: u32,
    node_cpumask: &CpuMask,
    masks: &mut [CpuMask],
    curgrp: &mut usize,
    last_grp: usize,
) -> bool {
    let Some((clusters, groups)) = alloc_cluster_groups(topo, ncpus, ngroups, node_cpumask) else {
        return false;
    };
    for nv in &groups {
        // Get the cpus on this cluster.
        let mut nmsk = *node_cpumask & clusters[nv.id as usize];
        let nc = nmsk.count() as u32;
        if nc == 0 {
            continue;
        }
        assign_cpus_to_groups(topo, nc, &mut nmsk, nv.n, masks, curgrp, last_grp);
    }
    true
}

/// `__group_cpus_evenly`: one stage (present or other possible CPUs).
/// Returns how many groups it filled.
fn group_cpus_evenly_stage(
    topo: &CpuTopology<'_>,
    startgrp: usize,
    numgrps: usize,
    node_to_cpumask: &[CpuMask],
    cpu_mask: &CpuMask,
    masks: &mut [CpuMask],
) -> usize {
    let last_grp = numgrps;
    let mut curgrp = startgrp;
    if cpu_mask.is_empty() {
        return 0;
    }
    // get_nodes_in_cpumask.
    let nodemsk: Vec<bool> = node_to_cpumask
        .iter()
        .map(|m| cpu_mask.intersects(m))
        .collect();
    let nodes = nodemsk.iter().filter(|&&s| s).count();
    // If the number of nodes in the mask is greater than or equal the
    // number of groups we just spread the groups across the nodes.
    if numgrps <= nodes {
        for (n, &set) in nodemsk.iter().enumerate() {
            if !set {
                continue;
            }
            masks[curgrp] |= *cpu_mask & node_to_cpumask[n];
            curgrp += 1;
            if curgrp == last_grp {
                curgrp = 0;
            }
        }
        return numgrps;
    }
    let groups = alloc_nodes_groups(numgrps as u32, node_to_cpumask, cpu_mask, &nodemsk);
    let mut done = 0usize;
    for nv in &groups {
        if nv.n == u32::MAX {
            continue;
        }
        // Get the cpus on this node which are in the mask.
        let mut nmsk = *cpu_mask & node_to_cpumask[nv.id as usize];
        let ncpus = nmsk.count() as u32;
        if ncpus == 0 {
            continue;
        }
        if try_group_cluster_cpus(topo, ncpus, nv.n, &nmsk, masks, &mut curgrp, last_grp) {
            done += nv.n as usize;
            continue;
        }
        assign_cpus_to_groups(topo, ncpus, &mut nmsk, nv.n, masks, &mut curgrp, last_grp);
        done += nv.n as usize;
    }
    done
}

/// `group_cpus_evenly(numgrps, &nummasks)` on `topo`: `numgrps` masks, of
/// which the first `nummasks` (the returned `Vec`'s length) are set; every
/// possible CPU is in exactly one of them. `None` for no group.
pub fn group_cpus_evenly_on(topo: &CpuTopology<'_>, numgrps: usize) -> Option<Vec<CpuMask>> {
    if numgrps == 0 {
        return None;
    }
    // build_node_to_cpumask.
    let mut node_to_cpumask = vec![CpuMask::EMPTY; topo.nr_node_ids.max(1) as usize];
    for cpu in topo.possible.iter() {
        let node = (topo.node_of)(cpu) as usize;
        if node >= node_to_cpumask.len() {
            node_to_cpumask.resize(node + 1, CpuMask::EMPTY);
        }
        node_to_cpumask[node].set(cpu);
    }
    let mut masks = vec![CpuMask::EMPTY; numgrps];
    let npresmsk = topo.present;
    // Grouping present CPUs first.
    let nr_present =
        group_cpus_evenly_stage(topo, 0, numgrps, &node_to_cpumask, &npresmsk, &mut masks);
    // Allocate non present CPUs starting from the next group to be handled.
    // If the grouping of present CPUs already exhausted the group space,
    // assign the non present CPUs to the already allocated out groups.
    let curgrp = if nr_present >= numgrps { 0 } else { nr_present };
    let others = topo.possible.and_not(&npresmsk);
    let nr_others =
        group_cpus_evenly_stage(topo, curgrp, numgrps, &node_to_cpumask, &others, &mut masks);
    let nummasks = (nr_present + nr_others).min(numgrps);
    masks.truncate(nummasks);
    Some(masks)
}

/// `group_cpus_evenly(numgrps, &nummasks)` on this machine.
pub fn group_cpus_evenly(numgrps: usize) -> Option<Vec<CpuMask>> {
    group_cpus_evenly_on(&CpuTopology::live(), numgrps)
}

/// Linux `struct irq_affinity`: how a device's vector block is spread.
#[derive(Copy, Clone, Debug, Default)]
pub struct IrqAffinity {
    /// Vectors at the start that are not spread (`irq_default_affinity`).
    pub pre_vectors: u32,
    /// Vectors at the end that are not spread.
    pub post_vectors: u32,
    /// Number of affinity sets.
    pub nr_sets: u32,
    /// Vectors of each set.
    pub set_size: [u32; IRQ_AFFINITY_MAX_SETS],
    /// `calc_sets(affd, affvecs)`: fill `nr_sets` / `set_size` for the
    /// spread vectors; `None` is `default_calc_sets`, one set of all.
    pub calc_sets: Option<fn(&mut IrqAffinity, u32)>,
}

/// `default_calc_sets`.
fn default_calc_sets(affd: &mut IrqAffinity, affvecs: u32) {
    affd.nr_sets = 1;
    affd.set_size[0] = affvecs;
}

/// `irq_create_affinity_masks(nvecs, affd)` on `topo`, with `default` as
/// `irq_default_affinity`.
pub fn irq_create_affinity_masks_on(
    topo: &CpuTopology<'_>,
    default: &CpuMask,
    nvecs: u32,
    affd: &mut IrqAffinity,
) -> Option<Vec<IrqAffinityDesc>> {
    // Determine the number of vectors which need interrupt affinities
    // assigned. If the pre/post request exhausts the available vectors
    // then nothing to do here except for invoking the calc_sets()
    // callback so the device driver can adjust to the situation.
    let affvecs = nvecs.saturating_sub(affd.pre_vectors + affd.post_vectors);
    let calc = affd.calc_sets.unwrap_or(default_calc_sets);
    calc(affd, affvecs);
    if affd.nr_sets as usize > IRQ_AFFINITY_MAX_SETS {
        return None;
    }
    // Nothing to assign?
    if affvecs == 0 {
        return None;
    }
    let unmanaged = IrqAffinityDesc {
        mask: *default,
        is_managed: false,
    };
    let mut masks = vec![
        IrqAffinityDesc {
            mask: CpuMask::EMPTY,
            is_managed: false,
        };
        nvecs as usize
    ];
    // Fill out vectors at the beginning that don't need affinity.
    let mut curvec = affd.pre_vectors as usize;
    for m in masks.iter_mut().take(curvec) {
        *m = unmanaged;
    }
    // Spread on present CPUs starting from affd->pre_vectors. If we have
    // multiple sets, build each sets affinity mask separately.
    let mut usedvecs = 0usize;
    for i in 0..affd.nr_sets as usize {
        let this_vecs = affd.set_size[i] as usize;
        let result = group_cpus_evenly_on(topo, this_vecs)?;
        for (j, m) in result.iter().enumerate() {
            masks.get_mut(curvec + j)?.mask = *m;
        }
        curvec += result.len();
        usedvecs += result.len();
    }
    // Fill out vectors at the end that don't need affinity.
    let start = if usedvecs >= affvecs as usize {
        (affd.pre_vectors + affvecs) as usize
    } else {
        affd.pre_vectors as usize + usedvecs
    };
    for m in masks.iter_mut().skip(start) {
        *m = unmanaged;
    }
    // Mark the managed interrupts.
    let end = (nvecs - affd.post_vectors) as usize;
    for m in masks.iter_mut().take(end).skip(affd.pre_vectors as usize) {
        m.is_managed = true;
    }
    Some(masks)
}

/// `irq_create_affinity_masks(nvecs, affd)`: one descriptor per vector of
/// the block, `None` when nothing is spread.
pub fn irq_create_affinity_masks(
    nvecs: u32,
    affd: &mut IrqAffinity,
) -> Option<Vec<IrqAffinityDesc>> {
    irq_create_affinity_masks_on(
        &CpuTopology::live(),
        &crate::affinity::irq_default_affinity(),
        nvecs,
        affd,
    )
}

/// `irq_calc_affinity_vectors(minvec, maxvec, affd)` with `possible` CPUs:
/// the vectors worth allocating, 0 when the reserved ones exceed `minvec`.
pub fn irq_calc_affinity_vectors_on(
    possible: u32,
    minvec: u32,
    maxvec: u32,
    affd: &IrqAffinity,
) -> u32 {
    let resv = affd.pre_vectors + affd.post_vectors;
    if resv > minvec {
        return 0;
    }
    let set_vecs = if affd.calc_sets.is_some() {
        maxvec - resv
    } else {
        possible
    };
    resv + set_vecs.min(maxvec - resv)
}

/// `irq_calc_affinity_vectors(minvec, maxvec, affd)` on this machine.
pub fn irq_calc_affinity_vectors(minvec: u32, maxvec: u32, affd: &IrqAffinity) -> u32 {
    irq_calc_affinity_vectors_on(narf_lib::smp::cpu_count().max(1), minvec, maxvec, affd)
}
