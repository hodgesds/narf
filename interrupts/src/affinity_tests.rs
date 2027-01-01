// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for [`crate::affinity`], [`crate::group_cpus`] and
//! [`crate::irq_thread`]: Linux interrupt placement (activation, the
//! vector matrix, `irqaffinity=`, `IRQD_AFFINITY_SET`, managed spreading,
//! CPU hotplug migration, irq thread affinity), on synthetic multi-node
//! topologies where the machine has only one node.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_kernel_test::TestResult;
use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;

use crate::affinity::*;
use crate::group_cpus::{self, CpuTopology, IrqAffinity};

/// A CPU index that is never online here, in the last mask word.
fn never_online() -> Option<usize> {
    (1..MAX_CPUS)
        .rev()
        .find(|&c| !narf_lib::smp::ever_online_bitmap().contains(c))
}

fn smoke_interrupts_affinity_hint_follows_the_vector() -> TestResult {
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        // irq_update_affinity_hint(pci_irq_vector(pdev, i), aff_mask).
        irq_update_affinity_hint(v, Some(&CpuMask::single(2))).map_err(|_| "hint refused")?;
        if affinity_hint(v) != Some(CpuMask::single(2)) {
            return Err("hint not recorded");
        }
        let wide = CpuMask::single(MAX_CPUS - 1).with(1);
        irq_update_affinity_hint(v, Some(&wide)).map_err(|_| "update refused")?;
        if affinity_hint(v) != Some(wide) {
            return Err("hint not replaced");
        }
        // aq_pci_func_free_irqs: irq_update_affinity_hint(irq, NULL).
        irq_update_affinity_hint(v, None).map_err(|_| "clear refused")?;
        if affinity_hint(v).is_some() {
            return Err("hint not cleared");
        }
        irq_update_affinity_hint(v, Some(&CpuMask::single(0))).map_err(|_| "re-hint refused")?;
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    // A freed vector forgets its hint and refuses a new one (-EINVAL).
    if affinity_hint(v).is_some()
        || irq_update_affinity_hint(v, Some(&CpuMask::single(0))) != Err(AffinityError::NoVector)
        || AffinityError::NoVector.errno() != 22
    {
        return TestResult::Fail("a freed vector kept or accepted a hint");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_affinity_hint_follows_the_vector
);

fn smoke_interrupts_set_affinity_moves_through_the_chip() -> TestResult {
    static MOVED: AtomicU64 = AtomicU64::new(0);
    fn chip(cookie: u64, vector: u8, cpu: usize) -> bool {
        MOVED.store(
            cookie << 16 | u64::from(vector) << 8 | cpu as u64,
            Ordering::Release,
        );
        cookie != 0xbad
    }
    let Some(off) = never_online() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let cpu0 = CpuMask::single(0);
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        // No chip hook: irq_can_set_affinity is false.
        if irq_set_affinity(v, &cpu0) != Err(AffinityError::NotSettable) {
            return Err("a vector without a chip must refuse affinity");
        }
        // Programmed for `off`, which is never online here.
        set_retarget(
            v,
            Retarget {
                kind: "test",
                retarget: chip,
                cookie: 0x51,
            },
            off,
        );
        if irq_get_affinity(v) != irq_default_affinity() || irq_effective_cpu(v) != Some(off) {
            return Err("a fresh descriptor has the default affinity");
        }
        // CPU 0 (the BSP) is online: the chip moves the vector there.
        MOVED.store(0, Ordering::Release);
        let both = cpu0.with(off);
        if irq_set_affinity(v, &both).is_err()
            || MOVED.load(Ordering::Acquire) != 0x51 << 16 | u64::from(v) << 8
            || irq_get_affinity(v) != both
            || irq_effective_cpu(v) != Some(0)
            || !irqd_affinity_was_set(v)
        {
            return Err("irq_do_set_affinity must narrow to online CPUs and call the chip");
        }
        // Already on CPU 0, which the new mask holds: assign_vector_locked
        // keeps the vector there and its_set_affinity sends no MOVI.
        MOVED.store(0, Ordering::Release);
        if irq_set_affinity(v, &cpu0).is_err()
            || MOVED.load(Ordering::Acquire) != 0
            || irq_get_affinity(v) != cpu0
        {
            return Err("a vector already on a CPU of the mask must not move");
        }
        if irq_set_affinity(v, &CpuMask::single(off)) != Err(AffinityError::NoOnlineCpu) {
            return Err("a mask without an online CPU is -EINVAL");
        }
        // __irq_apply_affinity_hint(irq, m, true): hint, then affinity.
        if irq_set_affinity_and_hint(v, Some(&cpu0)).is_err()
            || affinity_hint(v) != Some(cpu0)
            || irq_get_affinity(v) != cpu0
        {
            return Err("irq_set_affinity_and_hint differs from Linux");
        }
        // A failing chip leaves the affinity as it was.
        set_retarget(
            v,
            Retarget {
                kind: "test",
                retarget: chip,
                cookie: 0xbad,
            },
            off,
        );
        if irq_set_affinity(v, &cpu0) != Err(AffinityError::Chip)
            || AffinityError::Chip.errno() != 5
            || irq_get_affinity(v) != cpu0
        {
            return Err("a chip failure must be -EIO and keep the affinity");
        }
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if irq_get_affinity(v) != CpuMask::FULL
        || irq_set_affinity(v, &cpu0) != Err(AffinityError::NoVector)
    {
        return TestResult::Fail("a freed vector must drop its descriptor");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_set_affinity_moves_through_the_chip
);

/// Synthetic per-CPU matrix entries with `allocated` unmanaged vectors.
fn maps_with(allocated: &[(usize, u16)]) -> alloc::vec::Vec<CpuMap> {
    let mut maps = alloc::vec![CpuMap::default(); MAX_CPUS];
    for &(cpu, n) in allocated {
        maps[cpu].allocated = n;
    }
    maps
}

/// The vector matrix's CPU choice, on synthetic per-CPU counts: Linux
/// `matrix_find_best_cpu` (most available, lowest CPU on a tie, never a CPU
/// with nothing free), `matrix_find_best_cpu_managed` (fewest managed,
/// highest on a tie) and the ITS's `cpumask_pick_least_loaded` (fewest
/// LPIs, lowest on a tie); then the accounting of one vector as it is
/// assigned, moved and freed.
fn smoke_interrupts_matrix_picks_the_least_loaded_cpu() -> TestResult {
    fn chip(_: u64, _: u8, _: usize) -> bool {
        true
    }
    let m = CpuMask::from_u64;
    let top = MAX_CPUS - 1;
    let mut maps = maps_with(&[(0, 3), (1, 1), (2, 1), (3, MATRIX_ALLOC_SIZE)]);
    if find_best_cpu(&maps, &m(0b1111)) != Some(1) {
        return TestResult::Fail("matrix_find_best_cpu: most available, lowest on a tie");
    }
    if find_best_cpu(&maps, &m(0b1001)) != Some(0) || find_best_cpu(&maps, &m(0b1000)).is_some() {
        return TestResult::Fail("matrix_find_best_cpu never picks a full CPU");
    }
    if find_best_cpu(&maps, &CpuMask::EMPTY).is_some() {
        return TestResult::Fail("an empty mask has no best CPU");
    }
    if pick_least_loaded(&maps, false, &m(0b0111)) != Some(1)
        || pick_least_loaded(&maps, false, &m(0b1001)) != Some(0)
        || pick_least_loaded(&maps, false, &CpuMask::EMPTY).is_some()
    {
        return TestResult::Fail("cpumask_pick_least_loaded: fewest, lowest on a tie");
    }
    // The last CPU index is a candidate like any other.
    if find_best_cpu(&maps, &m(0b1001).with(top)) != Some(top)
        || pick_least_loaded(&maps, false, &m(0b0001).with(top)) != Some(top)
    {
        return TestResult::Fail("the vector matrix skipped a CPU in a later mask word");
    }
    // Managed reservations shrink `available`; managed placement counts
    // only managed vectors.
    maps[1].managed = MATRIX_ALLOC_SIZE;
    if find_best_cpu(&maps, &m(0b0110)) != Some(2) {
        return TestResult::Fail("managed reservations must count against available");
    }
    maps[4].managed_allocated = 2;
    maps[5].managed_allocated = 1;
    maps[6].managed_allocated = 1;
    if find_best_cpu_managed(&maps, &m(0b111_0000)) != Some(6)
        || pick_least_loaded(&maps, true, &m(0b111_0000)) != Some(5)
    {
        return TestResult::Fail("managed: fewest managed, highest (x86) / lowest (ITS) on a tie");
    }
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let before = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    set_retarget(
        v,
        Retarget {
            kind: "test",
            retarget: chip,
            cookie: 0,
        },
        62,
    );
    let assigned = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    let moved = irq_set_affinity(v, &CpuMask::single(0)).is_ok();
    let after_move = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    let _ = crate::vector::free(v);
    let freed = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    if assigned != (before.0, before.1 + 1)
        || !moved
        || after_move != (before.0 + 1, before.1)
        || freed != before
    {
        return TestResult::Fail("irq_matrix accounting must follow the effective CPU");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_matrix_picks_the_least_loaded_cpu
);

/// Activation placement on a synthetic two-node machine (node 0 = CPUs
/// 0-3, node 1 = CPUs 4-7, all online): `irq_setup_affinity` narrows the
/// default affinity to the device's node and the matrix takes its
/// least-loaded CPU; a full node falls back as
/// `assign_irq_vector_any_locked` does; a user mask (`IRQD_AFFINITY_SET`)
/// wins while it has an online CPU and is dropped when it has none;
/// `irqaffinity=` restricts the default with the boot CPU forced in.
fn smoke_interrupts_activation_places_within_mask_and_node() -> TestResult {
    let node0 = CpuMask::from_u64(0x0f);
    let node1 = CpuMask::from_u64(0xf0);
    let online = node0 | node1;
    let maps = maps_with(&[(0, 9), (1, 4), (4, 3), (5, 1), (6, 1), (7, 2)]);
    let cpu_of = |c: Result<Choice, AffinityError>| match c {
        Ok(Choice::Cpu { cpu, .. }) => Some(cpu),
        _ => None,
    };
    let p = Placement {
        online,
        default: CpuMask::FULL,
        node_mask: Some(node1),
        maps: &maps,
    };
    // Least loaded in the node, lowest on a tie (both CPU 5 and 6 hold one).
    if cpu_of(startup_choice(&CpuMask::FULL, false, false, &p)) != Some(5) {
        return TestResult::Fail("activation must take the node's least-loaded CPU");
    }
    // No node: the least-loaded online CPU (2 and 3 hold none).
    let flat = Placement {
        node_mask: None,
        ..p
    };
    if cpu_of(startup_choice(&CpuMask::FULL, false, false, &flat)) != Some(2) {
        return TestResult::Fail("without a node the whole online mask is searched");
    }
    // A node with no online CPU is ignored (`cpumask_intersects` fails).
    let away = Placement { online: node0, ..p };
    if cpu_of(startup_choice(&CpuMask::FULL, false, false, &away)) != Some(2) {
        return TestResult::Fail("an offline node must not narrow the mask");
    }
    // User mask on node 0 wins over the device's node 1.
    let user = CpuMask::from_u64(0b0011);
    match startup_choice(&user, false, true, &p) {
        Ok(Choice::Cpu {
            cpu: 1,
            affinity,
            clear_set: false,
            broken: false,
        }) if affinity == user => {}
        _ => return TestResult::Fail("an IRQD_AFFINITY_SET mask must survive startup"),
    }
    // A user mask with no online CPU falls back to the default and the
    // flag is cleared.
    let gone = CpuMask::single(40);
    match startup_choice(&gone, false, true, &p) {
        Ok(Choice::Cpu {
            cpu: 5,
            clear_set: true,
            ..
        }) => {}
        _ => return TestResult::Fail("a user mask without online CPUs must be dropped"),
    }
    // irqaffinity=2-3: CPU 0 is forced in, the node does not intersect, so
    // the least-loaded of {0, 2, 3} is taken.
    let default = irq_affinity_setup(Some("2-3"));
    if default != CpuMask::from_u64(0b1101)
        || irq_affinity_setup(None) != CpuMask::FULL
        || irq_affinity_setup(Some("x")) != CpuMask::single(0)
    {
        return TestResult::Fail("irq_affinity_setup must add the boot CPU");
    }
    let restricted = Placement { default, ..p };
    if cpu_of(startup_choice(&default, false, false, &restricted)) != Some(2) {
        return TestResult::Fail("irqaffinity= must restrict activation");
    }
    // Vector space exhaustion in the node: x86 falls back to any CPU of the
    // affinity ("Affinity broken" only when it leaves the mask).
    #[cfg(not(target_arch = "aarch64"))]
    {
        let full = MATRIX_ALLOC_SIZE;
        let maps = maps_with(&[(4, full), (5, full), (6, full), (7, full), (0, 9), (1, 1)]);
        let p = Placement { maps: &maps, ..p };
        match startup_choice(&CpuMask::FULL, false, false, &p) {
            Ok(Choice::Cpu {
                cpu: 2,
                broken: false,
                ..
            }) => {}
            _ => return TestResult::Fail("a full node must fall back to the affinity"),
        }
        match startup_choice(&node1, false, true, &p) {
            Ok(Choice::Cpu {
                cpu: 2,
                broken: true,
                ..
            }) => {}
            _ => return TestResult::Fail("a full user mask must break affinity"),
        }
        if assign_irq_vector_any(&node1, &p) != Some(2) {
            return TestResult::Fail("assign_irq_vector_any_locked fallback order");
        }
    }
    // Managed: only its mask, shut down without an online CPU of it.
    let managed = CpuMask::from_u64(0b1100_0000);
    // Fewest managed vectors: highest CPU on a tie on x86, lowest on the ITS.
    let tie = if cfg!(target_arch = "aarch64") { 6 } else { 7 };
    if cpu_of(startup_choice(&managed, true, false, &p)) != Some(tie)
        || startup_choice(&CpuMask::single(40), true, false, &p) != Ok(Choice::ManagedShutdown)
    {
        return TestResult::Fail("managed activation must stay in its mask");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_activation_places_within_mask_and_node
);

/// The live path a bus driver takes: `irq_domain_alloc_desc` +
/// `irq_startup` program the chip for a CPU the core chose; a
/// `/proc/irq` move goes through the chip's hook and sets
/// `IRQD_AFFINITY_SET`, which survives shutdown and re-activation; a mask
/// stored before startup is honoured.
fn smoke_interrupts_startup_and_user_mask_survive_resetup() -> TestResult {
    static AIMED: AtomicU64 = AtomicU64::new(u64::MAX);
    fn hook(_: u64, _: u8, cpu: usize) -> bool {
        AIMED.store(cpu as u64, Ordering::Release);
        true
    }
    let online = irq_online_mask();
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let mut chip = |cpu: usize, masked: bool| {
        if masked {
            return Err(AffinityError::Chip);
        }
        AIMED.store(cpu as u64, Ordering::Release);
        Ok(Some(Retarget {
            kind: "test",
            retarget: hook,
            cookie: 0,
        }))
    };
    let r = (|| {
        irq_domain_alloc_desc(v, None, None).map_err(|_| "alloc_desc refused")?;
        // Before startup the mask is only stored (irq_set_affinity_deactivated).
        let last = online.last().ok_or("no online CPU")?;
        irq_set_affinity(v, &CpuMask::single(last)).map_err(|_| "deactivated set refused")?;
        if irqd_is_started(v) || !irqd_affinity_was_set(v) || !irq_can_set_affinity_usr(v) {
            return Err("an unstarted domain vector stores the mask");
        }
        let Startup::Cpu(cpu) = irq_startup(v, &mut chip).map_err(|_| "startup failed")? else {
            return Err("an unmanaged vector is never shut down");
        };
        if cpu != last
            || AIMED.load(Ordering::Acquire) != last as u64
            || irq_effective_cpu(v) != Some(last)
        {
            return Err("startup must honour the stored user mask");
        }
        // /proc/irq/N/smp_affinity write to CPU 0.
        irq_set_affinity(v, &CpuMask::single(0)).map_err(|_| "move refused")?;
        if irq_effective_cpu(v) != Some(0) || AIMED.load(Ordering::Acquire) != 0 {
            return Err("the chip hook must move the vector");
        }
        // free_irq + request_irq: the user mask stays.
        irq_shutdown(v);
        if irq_effective_cpu(v).is_some() || !irqd_affinity_was_set(v) {
            return Err("shutdown keeps IRQD_AFFINITY_SET");
        }
        let again = irq_startup(v, &mut chip).map_err(|_| "restart failed")?;
        if again != Startup::Cpu(0) || irq_get_affinity(v) != CpuMask::single(0) {
            return Err("IRQD_AFFINITY_SET must survive re-setup");
        }
        // Re-activation of a started vector keeps its CPU.
        if irq_startup(v, &mut chip) != Ok(Startup::Cpu(0)) {
            return Err("a started vector is reprogrammed for its CPU");
        }
        Ok(())
    })();
    let _ = crate::vector::free(v);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_startup_and_user_mask_survive_resetup
);

/// `group_cpus_evenly` and `irq_create_affinity_masks` on a synthetic
/// machine: two nodes of four CPUs, SMT pairs. Every possible CPU lands
/// in exactly one group; siblings and nodes stay together; pre vectors
/// take the default affinity unmanaged; sets are spread separately.
fn smoke_interrupts_group_cpus_spreads_nodes_and_siblings() -> TestResult {
    fn node(cpu: usize) -> u32 {
        (cpu / 4) as u32
    }
    fn sibling(cpu: usize) -> CpuMask {
        CpuMask::from_u64(0b11 << (cpu & !1))
    }
    fn cluster(cpu: usize) -> CpuMask {
        CpuMask::single(cpu)
    }
    let topo = CpuTopology {
        present: CpuMask::from_u64(0xff),
        possible: CpuMask::from_u64(0xff),
        nr_node_ids: 2,
        node_of: &node,
        sibling: &sibling,
        cluster: &cluster,
    };
    let m = CpuMask::from_u64;
    let Some(four) = group_cpus::group_cpus_evenly_on(&topo, 4) else {
        return TestResult::Fail("four groups");
    };
    // `alloc_groups_to_nodes` heap-sorts the nodes by CPU count, which
    // swaps two equal ones: node 1 is grouped first.
    if four != [m(0x30), m(0xc0), m(0x03), m(0x0c)] {
        return TestResult::Fail("four groups must be the SMT pairs, node by node");
    }
    let Some(two) = group_cpus::group_cpus_evenly_on(&topo, 2) else {
        return TestResult::Fail("two groups");
    };
    if two != [m(0x0f), m(0xf0)] {
        return TestResult::Fail("one group per node when groups == nodes");
    }
    let Some(three) = group_cpus::group_cpus_evenly_on(&topo, 3) else {
        return TestResult::Fail("three groups");
    };
    let union = three.iter().fold(CpuMask::EMPTY, |a, b| a | *b);
    let total: u32 = three.iter().map(|g| g.count() as u32).sum();
    if three.len() != 3 || union != m(0xff) || total != 8 {
        return TestResult::Fail("every CPU must be in exactly one group");
    }
    if three
        .iter()
        .any(|g| g.intersects(&m(0x0f)) && g.intersects(&m(0xf0)))
    {
        return TestResult::Fail("a group must not cross nodes");
    }
    // Present CPUs first: 6 present of 8 possible, 3 groups.
    let partial = CpuTopology {
        present: m(0x3f),
        ..topo
    };
    let Some(p3) = group_cpus::group_cpus_evenly_on(&partial, 3) else {
        return TestResult::Fail("present groups");
    };
    if p3.iter().fold(CpuMask::EMPTY, |a, b| a | *b) != m(0xff) {
        return TestResult::Fail("non-present possible CPUs must still be grouped");
    }
    // NVMe: one admin vector + four I/O vectors.
    let default = m(0b1);
    let mut affd = IrqAffinity {
        pre_vectors: 1,
        ..IrqAffinity::default()
    };
    let Some(masks) = group_cpus::irq_create_affinity_masks_on(&topo, &default, 5, &mut affd)
    else {
        return TestResult::Fail("affinity masks");
    };
    if masks.len() != 5
        || masks[0].is_managed
        || masks[0].mask != default
        || masks[1..].iter().any(|d| !d.is_managed)
        || masks[1..]
            .iter()
            .map(|d| d.mask)
            .collect::<alloc::vec::Vec<_>>()
            != four
    {
        return TestResult::Fail("pre_vectors unmanaged + default, the rest spread and managed");
    }
    // Two sets of two (default + read queues), one post vector.
    fn sets(affd: &mut IrqAffinity, n: u32) {
        affd.nr_sets = 2;
        affd.set_size[0] = n / 2;
        affd.set_size[1] = n - n / 2;
    }
    let mut affd = IrqAffinity {
        post_vectors: 1,
        calc_sets: Some(sets),
        ..IrqAffinity::default()
    };
    let Some(masks) = group_cpus::irq_create_affinity_masks_on(&topo, &default, 5, &mut affd)
    else {
        return TestResult::Fail("set masks");
    };
    if masks[0].mask != two[0]
        || masks[1].mask != two[1]
        || masks[2].mask != two[0]
        || masks[3].mask != two[1]
        || masks[4].is_managed
        || masks[4].mask != default
    {
        return TestResult::Fail("each set must be spread on its own");
    }
    let plain = IrqAffinity {
        pre_vectors: 1,
        ..IrqAffinity::default()
    };
    if group_cpus::irq_calc_affinity_vectors_on(8, 1, 33, &plain) != 9
        || group_cpus::irq_calc_affinity_vectors_on(8, 1, 4, &plain) != 4
        || group_cpus::irq_calc_affinity_vectors_on(8, 0, 4, &plain) != 0
    {
        return TestResult::Fail("irq_calc_affinity_vectors");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_group_cpus_spreads_nodes_and_siblings
);

static HW_MASKED: AtomicBool = AtomicBool::new(false);
static MANAGED_AIM: AtomicU64 = AtomicU64::new(u64::MAX);

fn test_hw_mask(_: u64, masked: bool) {
    HW_MASKED.store(masked, Ordering::Release);
}

fn managed_hook(_: u64, _: u8, cpu: usize) -> bool {
    MANAGED_AIM.store(cpu as u64, Ordering::Release);
    true
}

/// A managed vector: reserved on every CPU of its mask, refused to user
/// space, moved by the kernel only within its mask; shut down (masked)
/// when no CPU of its mask is online and started on the first one that
/// comes back (`irq_affinity_online_cpu`); its reservation goes with it.
fn smoke_interrupts_managed_vector_refuses_user_and_restarts() -> TestResult {
    let Some(off) = never_online() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let before = irq_matrix_cpu(off).managed;
    let desc = IrqAffinityDesc {
        mask: CpuMask::single(off),
        is_managed: true,
    };
    let r = (|| {
        irq_domain_alloc_desc(v, Some(0), Some(&desc)).map_err(|_| "alloc_desc refused")?;
        if irq_matrix_cpu(off).managed != before + 1 || !irqd_affinity_is_managed(v) {
            return Err("a managed vector is reserved on its mask");
        }
        if irq_can_set_affinity_usr(v) || irq_desc_get_node(v) != Some(0) {
            return Err("user space cannot move a managed vector");
        }
        let mut masked_write = None;
        let started = irq_startup(v, &mut |cpu, masked| {
            masked_write = Some((cpu, masked));
            Ok(Some(Retarget {
                kind: "test",
                retarget: managed_hook,
                cookie: 0,
            }))
        });
        if started != Ok(Startup::ManagedShutdown)
            || !matches!(masked_write, Some((_, true)))
            || !irqd_is_managed_and_shutdown(v)
            || irq_effective_cpu(v).is_some()
        {
            return Err("no online CPU in the mask: IRQ_STARTUP_ABORT, programmed masked");
        }
        crate::dispatch::set_hw_mask(
            v,
            crate::dispatch::HwMask {
                kind: "test",
                mask: test_hw_mask,
                cookie: 0,
            },
        );
        HW_MASKED.store(true, Ordering::Release);
        // irq_affinity_online_cpu(off): started on `off` and unmasked.
        let restarted = irq_affinity_online_cpu(off);
        if !restarted.contains(&v)
            || MANAGED_AIM.load(Ordering::Acquire) != off as u64
            || irq_effective_cpu(v) != Some(off)
            || HW_MASKED.load(Ordering::Acquire)
            || irqd_is_managed_and_shutdown(v)
        {
            return Err("a managed vector restarts on its CPU coming online");
        }
        if irq_matrix_cpu(off).managed_allocated == 0 {
            return Err("a started managed vector is counted as managed");
        }
        // irq_migrate_all_off_this_cpu(off): its whole mask goes away, so it
        // shuts down masked, its affinity untouched.
        let moved = irq_migrate_all_off_cpu(off);
        if !moved.iter().any(|m| m.vector == v && m.cpu.is_none())
            || !HW_MASKED.load(Ordering::Acquire)
            || !irqd_is_managed_and_shutdown(v)
            || irq_get_affinity(v) != CpuMask::single(off)
        {
            return Err("a managed vector shuts down when its mask goes offline");
        }
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if irq_matrix_cpu(off).managed != before || irq_matrix_cpu(off).managed_allocated != 0 {
        return TestResult::Fail("freeing a managed vector releases its reservation");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_managed_vector_refuses_user_and_restarts
);

/// `migrate_one_irq` for an unmanaged vector: it moves to an online CPU of
/// its affinity, or, when none is left, to any online CPU with its affinity
/// broken (and reset to the online CPUs, as Linux does).
fn smoke_interrupts_hotplug_moves_unmanaged_off_a_dying_cpu() -> TestResult {
    static AIM: AtomicU64 = AtomicU64::new(u64::MAX);
    fn hook(_: u64, _: u8, cpu: usize) -> bool {
        AIM.store(cpu as u64, Ordering::Release);
        true
    }
    let Some(off) = never_online() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let Ok(a) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let Ok(b) = crate::vector::alloc() else {
        let _ = crate::vector::free(a);
        return TestResult::Skip("no free vector");
    };
    let online = irq_online_mask();
    let r = (|| {
        let hook = Retarget {
            kind: "test",
            retarget: hook,
            cookie: 0,
        };
        // `a` may go anywhere; `b` only to `off`.
        set_retarget(a, hook, off);
        let only_off = IrqAffinityDesc {
            mask: CpuMask::single(off),
            is_managed: false,
        };
        irq_domain_alloc_desc(b, None, Some(&only_off)).map_err(|_| "alloc_desc refused")?;
        set_retarget(b, hook, off);
        let moved = irq_migrate_all_off_cpu(off);
        let of = |v: u8| moved.iter().find(|m| m.vector == v).copied();
        let ma = of(a).ok_or("a vector on the dying CPU must move")?;
        let mb = of(b).ok_or("a vector on the dying CPU must move")?;
        if !ma.cpu.is_some_and(|c| online.contains(c)) || ma.broken || ma.error.is_some() {
            return Err("an affinity with online CPUs keeps them");
        }
        if !mb.cpu.is_some_and(|c| online.contains(c)) || !mb.broken {
            return Err("an affinity without online CPUs is broken");
        }
        if irq_effective_cpu(a) != ma.cpu || irq_effective_cpu(b) != mb.cpu {
            return Err("the matrix must follow the migration");
        }
        Ok(())
    })();
    let _ = crate::vector::free(a);
    let _ = crate::vector::free(b);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_hotplug_moves_unmanaged_off_a_dying_cpu
);

/// `irq_thread_check_affinity`: an irq thread starts on its vector's
/// effective CPU and is re-pinned when the vector moves.
fn smoke_interrupts_irq_thread_follows_its_vector() -> TestResult {
    static DONE: AtomicBool = AtomicBool::new(false);
    fn hook(_: u64, _: u8, _: usize) -> bool {
        true
    }
    let online = irq_online_mask();
    let (Some(first), Some(last)) = (online.first(), online.last()) else {
        return TestResult::Skip("no online CPU");
    };
    if first == last {
        return TestResult::Skip("needs two online CPUs");
    }
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    set_retarget(
        v,
        Retarget {
            kind: "test",
            retarget: hook,
            cookie: 0,
        },
        last,
    );
    DONE.store(false, Ordering::Release);
    let id = crate::irq_thread::spawn_irq_thread(v, async {
        while !DONE.load(Ordering::Acquire) {
            narf_scheduler::yield_now().await;
        }
    });
    let pinned = |cpu: usize| {
        narf_scheduler::task_affinity(id)
            == Some(narf_scheduler::CpuSet::single(narf_scheduler::CpuId(
                cpu as u32,
            )))
    };
    let r = (|| {
        if !pinned(last) || !crate::irq_thread::irq_threads(v).contains(&id) {
            return Err("an irq thread starts on its vector's CPU");
        }
        // Pause a poll after sampling its placement. The hotplug path
        // finishes the move before that poll tries to commit the old pin.
        let generation = thread_affinity_generation(v);
        let old_cpu = irq_effective_cpu(v).ok_or("missing original target")?;
        irq_set_affinity(v, &CpuMask::single(first)).map_err(|_| "move refused")?;
        // Linux re-pins on the thread's next wake-up; the hotplug path
        // re-pins it directly.
        crate::irq_thread::follow_vectors(&[v]);
        if !pinned(first) {
            return Err("an irq thread must follow its vector");
        }
        if apply_thread_affinity(v, id, old_cpu, generation) != Ok(false) || !pinned(first) {
            return Err("a stale irq thread poll overwrote the new target");
        }
        Ok(())
    })();
    DONE.store(true, Ordering::Release);
    let _ = crate::vector::free(v);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("interrupts", smoke_interrupts_irq_thread_follows_its_vector);
