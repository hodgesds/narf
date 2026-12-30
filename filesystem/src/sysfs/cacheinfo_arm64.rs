// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux cacheinfo ABI on arm64: arch/arm64/kernel/cacheinfo.c
// (detect_cache_level, init_cache_level, populate_cache_leaves) and
// drivers/base/cacheinfo.c (cache_setup_of_node, of_check_cache_nodes,
// cache_of_set_props, cache_of_set_id, cache_leaves_are_shared,
// cache_shared_cpu_map_setup, cache_default_attrs_is_visible),
// drivers/of/base.c (of_find_last_cache_level). NARF per-CPU CLIDR record:
// arch/src/aarch64/cpu_facts.rs. Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/cpu/cpu<N>/cache/index<M>/` on aarch64.
//!
//! Like Linux 7.4, the leaves come from the CPU's own `CLIDR_EL1` (plus
//! the unified external levels a Devicetree cache chain adds past it) and
//! every geometry value comes from the Devicetree: `CCSIDR_EL1` is not
//! used, since the architecture does not promise it describes the real
//! cache. A CPU whose DT cache description is missing or incomplete falls
//! back to Linux's `use_arch_info`: no geometry, L1 private, every other
//! level shared by all online CPUs.

use super::{cpu_list, cpumask_pb, get_or_create_child, kobject_add_attr, Kobject};
use alloc::{format, sync::Arc, vec::Vec};
use narf_bus::of_cpu::{self, PropIter};
use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

/// arm64 `MAX_CACHE_LEVEL`.
const MAX_CACHE_LEVEL: u32 = 7;
/// Bound on a `next-level-cache` chain (Linux trusts the DT to be acyclic).
const MAX_CHAIN: usize = 16;

/// Linux `enum cache_type` values.
const CACHE_TYPE_NOCACHE: u8 = 0;
const CACHE_TYPE_INST: u8 = 1;
const CACHE_TYPE_DATA: u8 = 2;
const CACHE_TYPE_SEPARATE: u8 = 3;
const CACHE_TYPE_UNIFIED: u8 = 4;

/// `cacheinfo::fw_token`: the firmware node a leaf was read from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Token {
    #[default]
    None,
    /// An L1 leaf: the CPU node, by hwid.
    Cpu(u64),
    /// A cache node, by phandle.
    Node(u32),
}

/// One `struct cacheinfo` leaf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Leaf {
    level: u8,
    ctype: u8,
    size: u32,
    line: u32,
    sets: u32,
    ways: u32,
    /// `id` with `CACHE_ID` set.
    id: Option<u32>,
    token: Token,
}

/// One CPU's leaves, and whether its DT description was complete
/// (`cache_setup_of_node` returned 0).
#[derive(Debug, Default, PartialEq, Eq)]
struct CpuCache {
    leaves: Vec<Leaf>,
    from_dt: bool,
}

impl CpuCache {
    /// The last leaf as `last_level_cache_is_valid` and
    /// `last_level_cache_is_shared` see it (drivers/base/cacheinfo.c): an
    /// identity that the CPUs behind the same cache have in common, and the
    /// size in bytes. `None` when the firmware names no cache.
    fn last_level(&self) -> Option<(u64, u64)> {
        let leaf = self.leaves.last()?;
        let id = match (leaf.id, leaf.token) {
            (Some(id), _) => u64::from(id),
            (None, Token::Node(phandle)) => (1 << 40) | u64::from(phandle),
            // An L1 is the CPU's own; an affinity has 40 bits.
            (None, Token::Cpu(hwid)) => (2 << 40) | (hwid & ((1 << 40) - 1)),
            (None, Token::None) => return None,
        };
        Some(((u64::from(leaf.level) << 56) | id, u64::from(leaf.size)))
    }
}

static CACHES: IrqSafeSpinLock<[Option<Arc<CpuCache>>; MAX_CPUS]> =
    IrqSafeSpinLock::new([const { None }; MAX_CPUS]);

/// The cache properties of one DT node, read in a single pass.
#[derive(Clone, Copy, Debug, Default)]
struct NodeProps {
    /// `cache_type_info[]` order: unified, instruction, data.
    size: [Option<u32>; 3],
    line: [Option<u32>; 3],
    block: [Option<u32>; 3],
    sets: [Option<u32>; 3],
    unified: bool,
    next: Option<u32>,
    level: Option<u32>,
}

impl NodeProps {
    fn read(props: PropIter<'_>) -> Self {
        let mut out = Self {
            next: of_cpu::next_cache(props),
            ..Self::default()
        };
        for (name, value) in props {
            let cell = (value.len() >= 4)
                .then(|| u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            let (prefix, rest) = match name.split_once('-') {
                Some(("i", rest)) => (1, rest),
                Some(("d", rest)) => (2, rest),
                _ => (0, name),
            };
            match rest {
                "cache-size" => out.size[prefix] = cell,
                "cache-line-size" => out.line[prefix] = cell,
                "cache-block-size" => out.block[prefix] = cell,
                "cache-sets" => out.sets[prefix] = cell,
                _ if name == "cache-unified" => out.unified = true,
                _ if name == "cache-level" => out.level = cell,
                _ => {}
            }
        }
        out
    }

    /// `of_check_cache_nodes`.
    fn has_cache_info(&self) -> bool {
        self.size.iter().any(Option::is_some) || self.unified || self.next.is_some()
    }

    /// `cache_of_set_props` minus the id.
    fn apply(&self, leaf: &mut Leaf) {
        if leaf.ctype == CACHE_TYPE_NOCACHE && self.unified {
            leaf.ctype = CACHE_TYPE_UNIFIED;
        }
        // get_cacheinfo_idx: unified (and an untyped leaf) read the
        // un-prefixed properties.
        let idx = match leaf.ctype {
            CACHE_TYPE_INST => 1,
            CACHE_TYPE_DATA => 2,
            _ => 0,
        };
        if let Some(size) = self.size[idx] {
            leaf.size = size;
        }
        if let Some(line) = self.line[idx].or(self.block[idx]) {
            leaf.line = line;
        }
        if let Some(sets) = self.sets[idx] {
            leaf.sets = sets;
        }
        // cache_associativity: sets == 1 is fully associative.
        if leaf.sets != 1 && leaf.sets > 0 && leaf.size > 0 && leaf.line > 0 {
            leaf.ways = (leaf.size / leaf.sets) / leaf.line;
        }
    }
}

/// A DT node in a cache chain.
#[derive(Clone, Copy)]
enum NodeRef {
    Cpu(u32),
    Phandle(u32),
}

fn node_props(blob: &[u8], node: NodeRef) -> Option<NodeProps> {
    match node {
        NodeRef::Cpu(aff) => of_cpu::with_cpu(blob, aff, |cpu| NodeProps::read(cpu.props)),
        NodeRef::Phandle(ph) => of_cpu::with_phandle(blob, ph, |_, props| NodeProps::read(props)),
    }
}

/// The phandles of the cache nodes after a CPU node (`of_find_next_cache_node`
/// repeatedly), bounded.
fn chain(blob: &[u8], first: Option<u32>) -> Vec<(u32, NodeProps)> {
    let mut out = Vec::new();
    let mut next = first;
    while let Some(ph) = next {
        if out.len() == MAX_CHAIN {
            break;
        }
        let Some(props) = node_props(blob, NodeRef::Phandle(ph)) else {
            break;
        };
        next = props.next;
        out.push((ph, props));
    }
    out
}

/// `cache_of_set_id`: the smallest compacted hwid of the CPUs whose chain
/// reaches `node`; no id once any CPU node's hwid does not compact.
fn cache_id(blob: &[u8], node: u32) -> Option<u32> {
    let mut min = None;
    let mut give_up = false;
    of_cpu::for_each_cpu(blob, |cpu| {
        if give_up {
            return;
        }
        let Some(id) = of_cpu::compact_hwid(cpu.hwid) else {
            give_up = true;
            return;
        };
        let mut next = of_cpu::next_cache(cpu.props);
        for _ in 0..MAX_CHAIN {
            let Some(ph) = next else { break };
            if ph == node {
                min = Some(min.map_or(id, |m: u32| m.min(id)));
                break;
            }
            next = node_props(blob, NodeRef::Phandle(ph)).and_then(|p| p.next);
        }
    });
    if give_up {
        None
    } else {
        min
    }
}

/// `detect_cache_level` over `CLIDR_EL1`'s Ctype fields.
fn detect_cache_level(ctype: &dyn Fn(u32) -> u8) -> (u32, u32) {
    let mut leaves = 0;
    let mut level = 1;
    while level <= MAX_CACHE_LEVEL {
        let t = ctype(level);
        if t == CACHE_TYPE_NOCACHE {
            level -= 1;
            break;
        }
        leaves += if t == CACHE_TYPE_SEPARATE { 2 } else { 1 };
        level += 1;
    }
    (level, leaves)
}

/// Build one CPU's leaves: `init_cache_level` + `populate_cache_leaves`
/// from CLIDR, then `cache_setup_of_node` from the DT. `dt` is the boot
/// blob and the CPU's packed MPIDR affinity.
fn build(ctype: &dyn Fn(u32) -> u8, dt: Option<(&[u8], u32)>) -> CpuCache {
    let ctype = |level: u32| {
        if level > MAX_CACHE_LEVEL {
            CACHE_TYPE_NOCACHE
        } else {
            ctype(level)
        }
    };
    let (mut levels, mut nleaves) = detect_cache_level(&ctype);
    let cpu_node =
        dt.and_then(|(blob, aff)| Some((blob, aff, node_props(blob, NodeRef::Cpu(aff))?)));
    let chain = cpu_node
        .map(|(blob, _, props)| chain(blob, props.next))
        .unwrap_or_default();
    // of_find_last_cache_level: the last chain node's `cache-level` (the
    // CPU node itself has none).
    let fw_level = chain.last().and_then(|(_, p)| p.level).unwrap_or(0);
    if levels < fw_level {
        // External unified caches CLIDR does not describe.
        nleaves += fw_level - levels;
        levels = fw_level;
    }

    let mut leaves = Vec::new();
    let mut level = 1;
    while level <= levels && (leaves.len() as u32) < nleaves {
        let t = ctype(level);
        if t == CACHE_TYPE_SEPARATE {
            if leaves.len() as u32 + 1 >= nleaves {
                break;
            }
            for ctype in [CACHE_TYPE_DATA, CACHE_TYPE_INST] {
                leaves.push(Leaf {
                    level: level as u8,
                    ctype,
                    ..Leaf::default()
                });
            }
        } else {
            leaves.push(Leaf {
                level: level as u8,
                ctype: t,
                ..Leaf::default()
            });
        }
        level += 1;
    }

    // cache_setup_of_node.
    let Some((blob, _, cpu_props)) = cpu_node else {
        return CpuCache {
            leaves,
            from_dt: false,
        };
    };
    if !cpu_props.has_cache_info() {
        return CpuCache {
            leaves,
            from_dt: false,
        };
    }
    let hwid = dt.and_then(|(blob, aff)| of_cpu::with_cpu(blob, aff, |cpu| cpu.hwid));
    let mut node: Option<(Token, NodeProps)> =
        Some((Token::Cpu(hwid.unwrap_or(u64::MAX)), cpu_props));
    let mut next_in_chain = chain.iter();
    let mut done = 0;
    for leaf in leaves.iter_mut() {
        if leaf.level != 1 {
            node = next_in_chain
                .next()
                .map(|&(ph, props)| (Token::Node(ph), props));
        }
        let Some((token, props)) = node else { break };
        props.apply(leaf);
        if let Token::Node(ph) = token {
            leaf.id = cache_id(blob, ph);
        }
        leaf.token = token;
        done += 1;
    }
    let from_dt = done == leaves.len();
    CpuCache { leaves, from_dt }
}

/// Whether any CPU fell back to architectural information (Linux's
/// sticky `use_arch_info`).
fn use_arch_info(caches: &[Option<Arc<CpuCache>>]) -> bool {
    caches.iter().flatten().any(|c| !c.from_dt)
}

/// `cache_leaves_are_shared`.
fn leaves_shared(a: &Leaf, b: &Leaf, arch: bool) -> bool {
    if arch {
        return a.level != 1 && b.level != 1;
    }
    match (a.id, b.id) {
        (Some(x), Some(y)) => x == y,
        _ => a.token == b.token,
    }
}

/// `cache_shared_cpu_map_setup` for `cpu`'s leaf `index`, over the CPUs
/// online now; empty while `cpu` itself is offline.
fn shared_mask(
    caches: &[Option<Arc<CpuCache>>],
    cpu: usize,
    index: usize,
    online: CpuMask,
) -> CpuMask {
    if !online.contains(cpu) {
        return CpuMask::EMPTY;
    }
    let Some(this) = caches
        .get(cpu)
        .and_then(|c| c.as_ref()?.leaves.get(index).copied())
    else {
        return CpuMask::EMPTY;
    };
    let arch = use_arch_info(caches);
    let mut mask = CpuMask::single(cpu);
    for peer in online.iter() {
        if peer == cpu {
            continue;
        }
        let Some(Some(other)) = caches.get(peer) else {
            continue;
        };
        if other
            .leaves
            .iter()
            .filter(|sib| sib.level == this.level && sib.ctype == this.ctype)
            .any(|sib| leaves_shared(&this, sib, arch))
        {
            mask.set(peer);
        }
    }
    mask
}

/// Read the running CPU's leaves (its CLIDR, from `facts`) against the
/// boot DT and keep them for [`populate_cpu`]. Runs on `cpu`.
pub(super) fn record(cpu: u32, facts: &narf_arch::aarch64::cpu_facts::CpuFacts) {
    let blob = of_cpu::boot_blob();
    let aff = narf_arch::aarch64::cpu::mpidr_aff();
    let built = build(&|level| facts.ctype(level), blob.map(|b| (b, aff)));
    // The scheduler learns here which CPUs share a cache.
    if let Some((id, bytes)) = built.last_level() {
        narf_scheduler::steal::publish_firmware_llc(cpu, id, bytes);
    }
    if let Some(slot) = CACHES.lock().get_mut(cpu as usize) {
        *slot = Some(Arc::new(built));
    }
}

/// Whether [`record`] has run for `cpu`.
pub(super) fn recorded(cpu: u32) -> bool {
    CACHES.lock().get(cpu as usize).is_some_and(Option::is_some)
}

/// The records of every CPU id that can be live
/// ([`narf_lib::smp::cpu_id_bound`]), on the heap: a `MAX_CPUS` array by
/// value would be large on the stack and clone every slot.
fn snapshot() -> Vec<Option<Arc<CpuCache>>> {
    let bound = narf_lib::smp::cpu_id_bound();
    CACHES.lock()[..bound].to_vec()
}

/// `cpu<N>/cache/index<M>/` from what `cpu` recorded; nothing before it has
/// (Linux has no `cache/` for a CPU without leaves).
pub(super) fn populate_cpu(
    cpu_kobj: &TcbArc<Kobject>,
    cpu: u32,
    n: u32,
    online_mask: fn() -> CpuMask,
) {
    populate_from(cpu_kobj, cpu, n, online_mask, snapshot);
}

fn populate_from(
    cpu_kobj: &TcbArc<Kobject>,
    cpu: u32,
    n: u32,
    online_mask: fn() -> CpuMask,
    caches: fn() -> Vec<Option<Arc<CpuCache>>>,
) {
    let Some(mine) = caches().get(cpu as usize).cloned().flatten() else {
        return;
    };
    if mine.leaves.is_empty() {
        return;
    }
    let dir = get_or_create_child(cpu_kobj, "cache");
    for (index, leaf) in mine.leaves.iter().copied().enumerate() {
        let kobj = get_or_create_child(&dir, &format!("index{index}"));
        add_leaf_attrs(&kobj, leaf, n, move || {
            shared_mask(&caches(), cpu as usize, index, online_mask())
        });
    }
}

/// `cache_default_attrs_is_visible` + the `show` callbacks.
fn add_leaf_attrs(
    kobj: &Kobject,
    leaf: Leaf,
    n: u32,
    shared: impl Fn() -> CpuMask + Send + Sync + Clone + 'static,
) {
    if let Some(id) = leaf.id {
        kobject_add_attr(kobj, "id", move || format!("{id}\n"));
    }
    let ctype = match leaf.ctype {
        CACHE_TYPE_DATA => Some("Data\n"),
        CACHE_TYPE_INST => Some("Instruction\n"),
        CACHE_TYPE_UNIFIED => Some("Unified\n"),
        _ => None,
    };
    if let Some(ctype) = ctype {
        kobject_add_attr(kobj, "type", move || ctype.into());
    }
    let level = leaf.level;
    kobject_add_attr(kobj, "level", move || format!("{level}\n"));
    let map = shared.clone();
    kobject_add_attr(kobj, "shared_cpu_map", move || {
        format!("{}\n", cpumask_pb(&map(), n))
    });
    kobject_add_attr(kobj, "shared_cpu_list", move || {
        cpu_list(&shared(), n as usize)
    });
    for (name, value, visible) in [
        ("coherency_line_size", leaf.line, leaf.line != 0),
        // "allow 0 = full associativity": visible whenever size is.
        ("ways_of_associativity", leaf.ways, leaf.size != 0),
        ("number_of_sets", leaf.sets, leaf.sets != 0),
    ] {
        if visible {
            kobject_add_attr(kobj, name, move || format!("{value}\n"));
        }
    }
    if leaf.size != 0 {
        let size = leaf.size;
        kobject_add_attr(kobj, "size", move || format!("{}K\n", size >> 10));
    }
}

// ── tests ───────────────────────────────────────────────────────────

/// CLIDR of a Cortex-A72-like core: L1 separate, L2 unified.
fn clidr_l1_l2(level: u32) -> u8 {
    match level {
        1 => CACHE_TYPE_SEPARATE,
        2 => CACHE_TYPE_UNIFIED,
        _ => CACHE_TYPE_NOCACHE,
    }
}

/// Two clusters of two CPUs, each with private L1 (in the CPU node), a
/// per-cluster L2 and one L3 (only in the DT, not in CLIDR).
fn two_cluster_blob() -> Vec<u8> {
    let mut b = of_cpu::FdtBuilder::new();
    b.begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    for (i, hwid) in [0u32, 1, 0x100, 0x101].into_iter().enumerate() {
        let l2 = if i < 2 { 10 } else { 11 };
        b.begin(&format!("cpu@{hwid:x}"))
            .string("device_type", "cpu")
            .cells("reg", &[hwid])
            .cells("d-cache-size", &[0x8000])
            .cells("d-cache-line-size", &[64])
            .cells("d-cache-sets", &[256])
            .cells("i-cache-size", &[0xc000])
            .cells("i-cache-block-size", &[64])
            .cells("i-cache-sets", &[256])
            .cells("next-level-cache", &[l2])
            .end();
    }
    for (name, ph) in [("l2-cache0", 10u32), ("l2-cache1", 11)] {
        b.begin(name)
            .string("compatible", "cache")
            .prop("cache-unified", &[])
            .cells("cache-level", &[2])
            .cells("cache-size", &[0x10_0000])
            .cells("cache-line-size", &[64])
            .cells("cache-sets", &[1024])
            .cells("next-level-cache", &[12])
            .cells("phandle", &[ph])
            .end();
    }
    b.begin("l3-cache")
        .string("compatible", "cache")
        .prop("cache-unified", &[])
        .cells("cache-level", &[3])
        .cells("cache-size", &[0x40_0000])
        .cells("cache-line-size", &[64])
        .cells("cache-sets", &[1])
        .cells("phandle", &[12])
        .end();
    b.end();
    b.finish()
}

fn smoke_sysfs_cacheinfo_arm64_dt_leaves() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let blob = two_cluster_blob();
    let cpu0 = build(&clidr_l1_l2, Some((&blob, 0)));
    /// level, type, size, line, sets, ways, id.
    type Row = (u8, u8, u32, u32, u32, u32, Option<u32>);
    let kinds: Vec<Row> = cpu0
        .leaves
        .iter()
        .map(|l| (l.level, l.ctype, l.size, l.line, l.sets, l.ways, l.id))
        .collect();
    let want = [
        (1, CACHE_TYPE_DATA, 0x8000, 64, 256, 2, None),
        (1, CACHE_TYPE_INST, 0xc000, 64, 256, 3, None),
        (2, CACHE_TYPE_UNIFIED, 0x10_0000, 64, 1024, 16, Some(0)),
        // The DT adds an L3 past CLIDR; cache-sets = 1 is fully
        // associative (ways 0, still shown).
        (3, CACHE_TYPE_UNIFIED, 0x40_0000, 64, 1, 0, Some(0)),
    ];
    if !cpu0.from_dt || kinds != want {
        return TestResult::Fail("DT leaves differ from cache_setup_of_node");
    }
    let cpu3 = build(&clidr_l1_l2, Some((&blob, 0x101)));
    if cpu3.leaves[2].id != Some(0x100) || cpu3.leaves[3].id != Some(0) {
        return TestResult::Fail("cache id must be the smallest compacted hwid sharing it");
    }
    let mut caches: Vec<Option<Arc<CpuCache>>> = alloc::vec![None; 4];
    for (cpu, aff) in [0u32, 1, 0x100, 0x101].into_iter().enumerate() {
        caches[cpu] = Some(Arc::new(build(&clidr_l1_l2, Some((&blob, aff)))));
    }
    if shared_mask(&caches, 0, 0, CpuMask::from_u64(0b1111)) != CpuMask::from_u64(0b0001)
        || shared_mask(&caches, 0, 2, CpuMask::from_u64(0b1111)) != CpuMask::from_u64(0b0011)
        || shared_mask(&caches, 3, 2, CpuMask::from_u64(0b1111)) != CpuMask::from_u64(0b1100)
        || shared_mask(&caches, 1, 3, CpuMask::from_u64(0b1011)) != CpuMask::from_u64(0b1011)
        || shared_mask(&caches, 2, 3, CpuMask::from_u64(0b1011)) != CpuMask::from_u64(0)
    {
        return TestResult::Fail("shared_cpu_map differs from cache id / fw_token sharing");
    }
    // The scheduler's last-level cache: the L3 for all, and without it the L2 of
    // each cluster.
    let last = |cpu: usize, leaves: usize| {
        let mut cache = build(&clidr_l1_l2, Some((&blob, [0u32, 1, 0x100, 0x101][cpu])));
        cache.leaves.truncate(leaves);
        cache.last_level()
    };
    if (1..4).any(|cpu| last(cpu, 4) != last(0, 4))
        || last(0, 4).map(|(_, bytes)| bytes) != Some(0x40_0000)
    {
        return TestResult::Fail("the CPUs behind one L3 have different last-level caches");
    }
    if last(0, 3) != last(1, 3)
        || last(2, 3) != last(3, 3)
        || last(0, 3) == last(2, 3)
        || last(0, 3) == last(0, 4)
        || last(0, 2) == last(1, 2)
    {
        return TestResult::Fail("the clusters do not have a last-level cache each");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/cacheinfo",
    smoke_sysfs_cacheinfo_arm64_dt_leaves
);

fn smoke_sysfs_cacheinfo_arm64_arch_fallback() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // No cache properties in the CPU node (QEMU virt): CLIDR leaves, no
    // geometry, L1 private, L2 shared by every online CPU.
    let mut b = of_cpu::FdtBuilder::new();
    b.begin("cpus").cells("#address-cells", &[1]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0])
        .end();
    b.end();
    let blob = b.finish();
    let bare = build(&clidr_l1_l2, Some((&blob, 0)));
    let no_dt = build(&clidr_l1_l2, None);
    if bare.from_dt
        || bare != no_dt
        || bare.leaves.len() != 3
        || bare.leaves.iter().any(|l| l.size != 0 || l.id.is_some())
    {
        return TestResult::Fail("arch fallback must keep CLIDR leaves without geometry");
    }
    // A chain shorter than CLIDR is incomplete: L1 geometry stays, the
    // CPU falls back.
    let mut b = of_cpu::FdtBuilder::new();
    b.begin("cpus").cells("#address-cells", &[1]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0])
        .cells("d-cache-size", &[0x8000])
        .end();
    b.end();
    let blob = b.finish();
    let partial = build(&clidr_l1_l2, Some((&blob, 0)));
    if partial.from_dt || partial.leaves[0].size != 0x8000 || partial.leaves[2].size != 0 {
        return TestResult::Fail("incomplete DT chain must fall back with partial geometry");
    }
    let mut caches: Vec<Option<Arc<CpuCache>>> = alloc::vec![None; 2];
    caches[0] = Some(Arc::new(no_dt));
    caches[1] = Some(Arc::new(build(&clidr_l1_l2, None)));
    if shared_mask(&caches, 0, 0, CpuMask::from_u64(0b11)) != CpuMask::from_u64(0b01)
        || shared_mask(&caches, 0, 2, CpuMask::from_u64(0b11)) != CpuMask::from_u64(0b11)
    {
        return TestResult::Fail("use_arch_info sharing differs");
    }

    // Attribute visibility and formats.
    let index = Kobject::new_root("index2");
    add_leaf_attrs(&index, bare.leaves[2], 36, || {
        CpuMask::from_u64((1 << 35) | 1)
    });
    if index.attr_show("type").as_deref() != Some("Unified\n")
        || index.attr_show("level").as_deref() != Some("2\n")
        || index.attr_show("shared_cpu_map").as_deref() != Some("8,00000001\n")
        || index.attr_show("shared_cpu_list").as_deref() != Some("0,35\n")
        || [
            "id",
            "size",
            "ways_of_associativity",
            "number_of_sets",
            "coherency_line_size",
        ]
        .iter()
        .any(|name| index.has_attr(name))
        || index.has_attr("physical_line_partition")
        || index.has_attr("write_policy")
    {
        return TestResult::Fail("arch-fallback leaf attributes differ from Linux visibility");
    }
    let full = Kobject::new_root("index0");
    let blob = two_cluster_blob();
    add_leaf_attrs(
        &full,
        build(&clidr_l1_l2, Some((&blob, 0))).leaves[2],
        4,
        || CpuMask::first_n(2),
    );
    for (name, value) in [
        ("id", "0\n"),
        ("size", "1024K\n"),
        ("ways_of_associativity", "16\n"),
        ("number_of_sets", "1024\n"),
        ("coherency_line_size", "64\n"),
        ("shared_cpu_list", "0-1\n"),
    ] {
        if full.attr_show(name).as_deref() != Some(value) || full.attr_is_writable(name) {
            return TestResult::Fail("DT leaf attribute value or mode differs");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/cacheinfo",
    smoke_sysfs_cacheinfo_arm64_arch_fallback
);

fn smoke_sysfs_cacheinfo_arm64_live() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // The boot CPU recorded its facts while sysfs was populated; its cache
    // directory reflects its own CLIDR.
    let Some(facts) = narf_arch::aarch64::cpu_facts::facts(0) else {
        return TestResult::Skip("boot CPU has not recorded its facts");
    };
    if !recorded(0) {
        return TestResult::Skip("boot CPU has not recorded its cache leaves");
    }
    let cpu = Kobject::new_root("cpu0");
    populate_cpu(&cpu, 0, 1, || CpuMask::single(0));
    let (_, leaves) = detect_cache_level(&|level| facts.ctype(level));
    let dirs = cpu.get_child("cache").map_or(0, |c| {
        (0..8)
            .filter(|i| c.get_child(&format!("index{i}")).is_some())
            .count() as u32
    });
    if dirs < leaves {
        return TestResult::Fail("cache/ has fewer leaves than CLIDR describes");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/cacheinfo",
    smoke_sysfs_cacheinfo_arm64_live
);
